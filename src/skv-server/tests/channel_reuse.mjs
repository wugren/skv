import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SecureChannel } from "../console/wasm/secure-channel.js";

const [url, pin, rotatedUrl, rotatedPin] = process.argv.slice(2);
const wasm = readFileSync(new URL("../console/wasm/tls_bg.wasm", import.meta.url));
const secret = "test-payload-secret";
const deadline = setTimeout(() => process.exit(2), 120_000);

function login(epoch, endpoint = url, key = pin) {
    return new SecureChannel({
        url: endpoint,
        publicKey: Buffer.from(key, "base64"),
        token: `test-token-secret-${epoch}`,
        wasm,
    });
}

async function transfers(channel) {
    const input = new Uint8Array(32 * 1024 * 1024);
    for (let i = 0; i < input.length; i++) input[i] = (i * 17 + (i >>> 15)) & 255;
    const text = "密🔐".repeat(20_000);
    const cancel = new AbortController();
    const binary = channel.transfer("binary", secret, input);
    const queued = channel.transfer("json", secret, undefined, { signal: cancel.signal });
    cancel.abort();
    const normal = channel.request("size", "abc");
    const json = channel.transfer("json", text);
    const rest = Array.from({ length: 5 }, (_, i) => channel.request("size", "x".repeat(i)));
    const full = channel.transfer("json", secret);
    const [file, size, result, sizes] = await Promise.all([
        binary, normal, json, Promise.all(rest),
        assert.rejects(queued, { unknownResult: false }),
        assert.rejects(full, { status: 429, unknownResult: false }),
    ]);
    assert.ok(file.status === 200 && file.data instanceof Uint8Array && Buffer.from(input).equals(file.data));
    assert.deepEqual(size, { status: 200, data: 3 });
    assert.ok(result.status === 503 && result.data[0] === 3 && result.data[1] === text);
    assert.deepEqual(sizes.map(r => r.data), [0, 1, 2, 3, 4]);
    assert.deepEqual(await channel.transfer("forbidden", secret), { status: 403, data: null });

    // Abort after encrypted upload records start, before the next burst.
    const controller = new AbortController();
    const send = WebSocket.prototype.send;
    WebSocket.prototype.send = function (data) {
        send.call(this, data);
        if (data.byteLength > 32 * 1024 && !controller.signal.aborted) {
            queueMicrotask(() => controller.abort());
        }
    };
    try {
        await assert.rejects(channel.transfer("binary", secret, input, { signal: controller.signal }), {
            unknownResult: false,
        });
        assert.ok(controller.signal.aborted);
    } finally {
        WebSocket.prototype.send = send;
    }
    for (const op of ["invalid", "disconnect"]) {
        await assert.rejects(channel.transfer(op, secret), { unknownResult: true });
    }
    assert.deepEqual(await channel.request("size", "again"), { status: 200, data: 5 });
}

try {
    for (const [epoch, event] of ["refresh", "logout", "expire"].entries()) {
        const channel = login(epoch);
        // Both callers arrive before the first handshake has finished.
        const [echo, size] = await Promise.all([
            channel.request("echo", secret),
            channel.request("size", "abc"),
        ]);
        assert.deepEqual(echo, { status: 200, data: [epoch, secret] });
        assert.deepEqual(size, { status: 200, data: 3 });
        assert.deepEqual(await channel.request("forbidden", secret), { status: 403, data: null });
        assert.deepEqual(await channel.request(event, null), { status: 200, data: event });
        const staleCall = epoch === 2 ? channel.transfer("json", secret) : channel.request("echo", secret);
        assert.deepEqual(await staleCall, { status: 401, data: null });
        await assert.rejects(channel.connect(), { status: 401 });
        channel.close();
        await assert.rejects(channel.request("echo", secret));
    }

    const stale = login(3, rotatedUrl);
    await assert.rejects(stale.request("echo", secret), {
        identityFailure: true,
        unknownResult: false,
    });
    stale.close();
    const fresh = login(3, rotatedUrl, rotatedPin);
    assert.deepEqual(await fresh.request("echo", secret), { status: 200, data: [3, secret] });
    await transfers(fresh);
    fresh.close();
} finally {
    clearTimeout(deadline);
}
