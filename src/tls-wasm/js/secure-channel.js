import init, { TlsClient } from "./tls.js";

const MAX_FRAME = 64 * 1024;
const MAX_MESSAGE = 128 * 1024;
const MAX_PENDING = 8;
const MAX_UPLOAD = 48 * 1024 * 1024;
const MAX_BINARY = 32 * 1024 * 1024;
const CHUNK = 32 * 1024;
const CHUNK_HEADER = 1 + 8 + 4; // Final flag, request id, stream offset.
const MAX_BUFFERED = 1024 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

// A wasm-bindgen module shares initialization across channels. Each connection
// owns its own TLS state, credentials and pending operations.
let loading;
function load(wasm) {
    return loading ??= init(wasm ? { module_or_path: wasm } : undefined).catch(error => {
        loading = undefined;
        throw error;
    });
}

function failure(unknownResult = false, identityFailure = false, status) {
    return Object.assign(new Error("Secure channel failed"), { unknownResult, identityFailure, status });
}

function checkOp(op) {
    if (typeof op !== "string" || !op || op.length > 128 || encoder.encode(op).length > 128) {
        throw failure();
    }
}

function frame(id, op, payload) {
    if (!Number.isSafeInteger(id) || payload === undefined) throw failure();
    const bytes = encoder.encode(JSON.stringify({ id, op, payload }));
    try {
        if (bytes.length > MAX_FRAME) throw failure();
        const result = new Uint8Array(4 + bytes.length);
        new DataView(result.buffer).setUint32(0, bytes.length);
        result.set(bytes, 4);
        return result;
    } finally {
        bytes.fill(0);
    }
}

// Measure before allocation. A lone surrogate would silently get replaced by
// TextEncoder, changing the caller's text.
function upload(id, op, text, binary, available) {
    if (typeof text !== "string" || !(binary instanceof Uint8Array)) throw failure();
    const bytes = binary.byteLength;
    const tooLarge = () => failure(false, false, 413);
    if (bytes > MAX_BINARY || text.length + bytes > MAX_UPLOAD) throw tooLarge();
    let meta = 0;
    for (let i = 0; i < text.length; i++) {
        const cp = text.codePointAt(i);
        if (cp >= 0xd800 && cp <= 0xdfff) throw failure();
        if (cp > 0xffff) i++;
        meta += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp <= 0xffff ? 3 : 4;
    }
    const total = meta + bytes;
    if (!total) throw failure(false, false, 400);
    if (total > MAX_UPLOAD) throw tooLarge();
    if (total > available) throw failure(false, false, 429);
    const header = frame(id, "$transfer", { op, meta, bytes });
    const body = new Uint8Array(total);
    body.set(binary, meta);
    encoder.encodeInto(text, body.subarray(0, meta));
    return { header, body };
}

function chunk(id, body, offset) {
    const end = Math.min(offset + CHUNK, body.length);
    const packet = new Uint8Array(4 + CHUNK_HEADER + end - offset);
    const view = new DataView(packet.buffer);
    view.setUint32(0, packet.length - 4);
    view.setUint8(4, Number(end === body.length));
    view.setBigUint64(5, BigInt(id));
    view.setUint32(13, offset);
    packet.set(body.subarray(offset, end), 4 + CHUNK_HEADER);
    return packet;
}

class Download {
    offset = 0;

    constructor({ kind, length, status }) {
        if (!Number.isInteger(length) || length < 1 || length > MAX_BINARY ||
            !Number.isInteger(status) || status < 200 || status > 599 || status === 206 ||
            !(kind === "json" || (kind === "bytes" && status === 200))) throw failure();
        this.kind = kind;
        this.status = status;
        this.body = new Uint8Array(length);
    }

    push(id, packet) {
        const view = new DataView(packet.buffer, packet.byteOffset, packet.length);
        const remaining = this.body.length - this.offset;
        const final = remaining <= CHUNK;
        if (packet.length !== CHUNK_HEADER + Math.min(CHUNK, remaining) ||
            view.getUint8(0) !== Number(final) || view.getBigUint64(1) !== BigInt(id) ||
            view.getUint32(9) !== this.offset) throw failure();
        this.body.set(packet.subarray(CHUNK_HEADER), this.offset);
        this.offset += packet.length - CHUNK_HEADER;
        return final;
    }
}

// A TLS read may contain a partial header, partial body or several responses.
class Responses {
    buffer = new Uint8Array(4 + MAX_FRAME);
    used = 0;

    push(bytes, dispatch) {
        let offset = 0;
        while (offset < bytes.length) {
            const length = this.used < 4 ? 0 : new DataView(this.buffer.buffer).getUint32(0);
            if (this.used >= 4 && (!length || length > MAX_FRAME)) throw failure();
            const count = Math.min(4 + length - this.used, bytes.length - offset);
            this.buffer.set(bytes.subarray(offset, offset + count), this.used);
            offset += count;
            this.used += count;
            if (length && this.used === 4 + length) {
                dispatch(this.buffer.subarray(4, this.used));
                this.buffer.fill(0, 0, this.used);
                this.used = 0;
            }
        }
    }
}

class Connection {
    queue = [];
    reserved = 0;
    responses = new Responses();
    next = 2; // 1 is always authentication, even when calls queue before open.
    closed = false;
    ready = new Promise((resolve, reject) => {
        this.resolve = resolve;
        this.reject = reject;
    });

    constructor(options) {
        // Direct requests can queue without an explicit connect() waiter.
        this.ready.catch(() => {});
        this.timeout = setTimeout(() => this.stop(), 30000);
        this.open(options).catch(error => this.stop(error));
    }

    async open({ url, publicKey, token, wasm }) {
        await load(wasm);
        if (this.closed) return;
        this.tls = new TlsClient(publicKey);
        const socket = this.socket = new WebSocket(url);
        socket.binaryType = "arraybuffer";
        socket.onerror = socket.onclose = () => this.stop();
        socket.onopen = () => {
            try {
                this.flush();
            } catch (error) {
                this.stop(error);
            }
        };
        socket.onmessage = ({ data }) => {
            try {
                if (!(data instanceof ArrayBuffer) || data.byteLength > MAX_MESSAGE) throw failure();
                const bytes = this.tls.receive(new Uint8Array(data));
                try {
                    this.flush();
                    if (!this.authSent && this.tls.ready()) {
                        if (bytes.length) throw failure();
                        this.authSent = true;
                        this.send(frame(1, "auth", token));
                        token = undefined;
                    }
                    this.responses.push(bytes, response => this.dispatch(response));
                } finally {
                    bytes.fill(0);
                }
            } catch (error) {
                this.stop(error);
            }
        };
    }

    flush() {
        if (this.socket.readyState !== WebSocket.OPEN) throw failure();
        const data = this.tls.drain();
        if (data.length > MAX_MESSAGE || this.socket.bufferedAmount > MAX_BUFFERED) {
            throw failure();
        }
        if (data.length) this.socket.send(data);
    }

    send(bytes) {
        try {
            this.tls.send(bytes);
            this.flush();
        } finally {
            bytes.fill(0);
        }
    }

    dispatch(packet) {
        const job = this.queue[0];
        if (job?.download) {
            const download = job.download;
            if (download.push(job.id, packet)) {
                const data = download.kind === "bytes" ? download.body :
                    JSON.parse(decoder.decode(download.body));
                if (download.kind === "bytes") job.download = undefined; // Ownership passes to caller.
                this.finish(job, download.status, data);
            }
            return;
        }
        const { id, status, data } = JSON.parse(decoder.decode(packet));
        if (!Number.isSafeInteger(id) || !Number.isInteger(status) ||
            status < 100 || status > 599 || data === undefined) throw failure();
        if (!this.authenticated) {
            if (!this.authSent || id !== 1) throw failure();
            if (status !== 200) throw failure(false, false, status);
            this.authenticated = true;
            clearTimeout(this.timeout);
            this.resolve();
            this.start();
            return;
        }
        if (!job?.started || job.id !== id) throw failure();
        if (job.transfer) {
            if (!job.sent) {
                if (job.offset !== undefined) throw failure(); // Reply during upload.
                if (status === 100 && data === null) {
                    job.offset = 0;
                    this.deadline(job);
                    this.pump(job);
                    return;
                }
                if (status < 400) throw failure();
            } else if (status === 206) {
                job.download = new Download(data);
                this.deadline(job);
                return;
            } else if (status < 200) throw failure();
        }
        this.finish(job, status, data);
    }

    finish(job, status, data) {
        this.release(job);
        job.resolve({ status, data });
        if (status === 401) this.stop();
        else this.start();
    }

    enqueue(op, payload, transfer, binary, signal) {
        checkOp(op);
        if (this.closed || signal?.aborted || op === "auth" || op === "$transfer") throw failure();
        if (this.queue.length >= MAX_PENDING) throw failure(false, false, 429);
        const id = this.next++;
        const input = transfer ? upload(id, op, payload, binary, MAX_UPLOAD - this.reserved) :
            { header: frame(id, op, payload) };
        return new Promise((resolve, reject) => {
            const job = { id, ...input, transfer, signal, resolve, reject, sent: false };
            job.cancel = () => {
                // An active stream cannot be safely skipped or resumed.
                if (job.started) return this.stop();
                this.release(job);
                reject(failure());
            };
            signal?.addEventListener("abort", job.cancel, { once: true });
            this.reserved += job.body?.length ?? 0;
            this.queue.push(job);
            this.deadline(job);
            this.start();
        });
    }

    deadline(job) {
        clearTimeout(job.timeout);
        job.timeout = setTimeout(job.cancel, 120000);
    }

    // One complete exchange at a time. Nothing else can be sent between a
    // transfer offer, its upload and its last response frame.
    start() {
        const job = this.queue[0];
        if (!this.authenticated || !job || job.started || this.closed) return;
        job.started = true;
        this.deadline(job);
        try {
            this.send(job.header);
            job.sent = !job.transfer;
        } catch (error) {
            this.stop(error);
        }
    }

    pump(job) {
        try {
            // WebSocket has no drain event. Yield even on a fast link to
            // process abort, timeout and close events between bursts.
            for (let n = 0; n < 16 && this.socket.bufferedAmount <= MAX_BUFFERED - MAX_MESSAGE; n++) {
                const packet = chunk(job.id, job.body, job.offset);
                this.send(packet);
                job.offset += packet.length - 4 - CHUNK_HEADER;
                if (job.offset === job.body.length) {
                    job.sent = true;
                    this.releaseUpload(job);
                    this.deadline(job);
                    return;
                }
            }
            job.resume = setTimeout(() => this.pump(job), 4);
        } catch (error) {
            this.stop(error);
        }
    }

    releaseUpload(job) {
        if (job.body) {
            this.reserved -= job.body.length;
            job.body.fill(0);
            job.body = undefined;
        }
    }

    release(job) {
        this.queue.splice(this.queue.indexOf(job), 1);
        clearTimeout(job.timeout);
        clearTimeout(job.resume);
        job.signal?.removeEventListener("abort", job.cancel);
        job.header.fill(0);
        this.releaseUpload(job);
        job.download?.body.fill(0);
    }

    stop(error) {
        if (this.closed) return;
        this.closed = true;
        clearTimeout(this.timeout);
        const reason = failure(false, error === "identity", error?.status);
        this.reject(reason);
        // Only a complete request could have reached the handler. Never replay.
        while (this.queue.length) {
            const job = this.queue[0];
            this.release(job);
            job.reject(job.sent ? failure(true) : reason);
        }
        this.responses.buffer.fill(0);
        if (this.socket) {
            this.socket.onopen = this.socket.onmessage = this.socket.onerror = this.socket.onclose = null;
            this.socket.close();
        }
        this.tls?.free();
    }
}

export class SecureChannel {
    #options;
    #connection;

    constructor({ url, publicKey, token, wasm }) {
        this.#options = { url, publicKey: new Uint8Array(publicKey), token, wasm };
    }

    #current() {
        if (!this.#options) throw failure();
        if (!this.#connection || this.#connection.closed) {
            this.#connection = new Connection(this.#options);
        }
        return this.#connection;
    }

    async connect() {
        await this.#current().ready;
    }

    async request(op, payload) {
        return this.#current().enqueue(op, payload, false);
    }

    async transfer(op, text, binary = new Uint8Array(), { signal } = {}) {
        if (signal != null && (signal.aborted || typeof signal.addEventListener !== "function" ||
            typeof signal.removeEventListener !== "function")) throw failure();
        return this.#current().enqueue(op, text, true, binary, signal);
    }

    close() {
        this.#options = undefined;
        this.#connection?.stop();
    }
}
