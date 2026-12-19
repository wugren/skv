//! One contiguous upload followed by one result, owned by the authenticated
//! stream. The outer request ID advances once, never once per chunk.

use std::io;

use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use zeroize::Zeroizing;

use super::{Error, Handler, Request, Response, Server, TransferResponse, clear_strings};

const MAX_UPLOAD: usize = 48 * 1024 * 1024;
const MAX_BINARY: usize = 32 * 1024 * 1024;
const CHUNK: usize = 32 * 1024;
const HEADER: usize = 1 + 8 + 4; // final, request ID, byte offset

struct Offer<'a> {
    id: u64,
    op: &'a str,
    meta: usize,
    bytes: usize,
}

fn empty(status: u16) -> Response {
    Response { status, data: Value::Null }
}

impl<'a> Offer<'a> {
    fn parse(request: &'a Request, max_frame: usize) -> Result<Self, Response> {
        let payload = request.payload.as_object().filter(|p| p.len() == 3)
            .ok_or_else(|| empty(400))?;
        let op = payload.get("op").and_then(Value::as_str)
            .filter(|op| (1..=128).contains(&op.len()) && !matches!(*op, "auth" | "$transfer"))
            .ok_or_else(|| empty(400))?;
        let size = |key: &str| payload.get(key).and_then(Value::as_u64).ok_or_else(|| empty(400));
        let (meta, bytes) = (size("meta")?, size("bytes")?);
        if meta > MAX_UPLOAD as u64 || bytes > MAX_BINARY as u64 {
            return Err(empty(413));
        }
        let (meta, bytes) = (meta as usize, bytes as usize);
        if meta + bytes == 0 {
            return Err(empty(400));
        }
        if meta + bytes > MAX_UPLOAD || HEADER + CHUNK.min(meta + bytes) > max_frame {
            return Err(empty(413));
        }
        Ok(Self { id: request.id, op, meta, bytes })
    }

    async fn authorize<H: Handler>(
        &self,
        session: &H::Session,
        handler: &H,
    ) -> Result<H::Grant, Response> {
        handler.authorize_transfer(session, self.op, self.meta, self.bytes).await
    }

    // The size, offset, ID and final flag must all match the single expected
    // header. No allocation or indexing is based on a peer's chunk header.
    fn header(&self, offset: usize, total: usize) -> [u8; 4 + HEADER] {
        let len = CHUNK.min(total - offset);
        let mut header = [0; 4 + HEADER];
        header[..4].copy_from_slice(&((HEADER + len) as u32).to_be_bytes());
        header[4] = u8::from(offset + len == total);
        header[5..13].copy_from_slice(&self.id.to_be_bytes());
        header[13..].copy_from_slice(&(offset as u32).to_be_bytes());
        header
    }

    async fn receive(
        &self,
        io: &mut (impl AsyncRead + Unpin),
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), Error> {
        let mut meta = Zeroizing::new(vec![0; self.meta]);
        let mut bytes = Zeroizing::new(vec![0; self.bytes]);
        let total = self.meta + self.bytes;
        for offset in (0..total).step_by(CHUNK) {
            let expected = self.header(offset, total);
            let mut size = [0; 4];
            io.read_exact(&mut size).await.map_err(|_| Error::Transport)?;
            if size != expected[..4] {
                return Err(Error::Protocol);
            }
            let mut header = [0; HEADER];
            io.read_exact(&mut header).await.map_err(|_| Error::Transport)?;
            if header != expected[4..] {
                return Err(Error::Protocol);
            }
            let end = total.min(offset + CHUNK);
            if offset < self.meta {
                io.read_exact(&mut meta[offset..end.min(self.meta)]).await
                    .map_err(|_| Error::Transport)?;
            }
            if end > self.meta {
                io.read_exact(&mut bytes[offset.saturating_sub(self.meta)..end - self.meta]).await
                    .map_err(|_| Error::Transport)?;
            }
        }
        std::str::from_utf8(&meta).map_err(|_| Error::Protocol)?;
        Ok((meta, bytes))
    }
}

impl Server {
    /// False closes a revoked session. Framing and transport failures always
    /// close the channel, never attempt to resynchronize with a later request.
    pub(super) async fn serve_transfer<H: Handler>(
        &self,
        io: &mut (impl AsyncRead + AsyncWrite + Unpin),
        session: &H::Session,
        handler: &H,
        request: Request,
    ) -> Result<bool, Error> {
        let reject = async |io: &mut _, response: Response| {
            let keep = response.status != 401;
            self.reply(io, request.id, response).await?;
            Ok(keep)
        };
        let offer = match Offer::parse(&request, self.limits.max_frame) {
            Ok(offer) => offer,
            Err(response) => return reject(io, response).await,
        };
        let Ok(_slot) = self.transfers.try_acquire() else {
            return reject(io, empty(429)).await;
        };
        let deadline = self.limits.idle_timeout;
        if let Err(response) = timeout(deadline, offer.authorize(session, handler))
            .await.map_err(|_| Error::Timeout)?
        {
            return reject(io, response).await;
        }
        self.reply(io, offer.id, empty(100)).await?;
        let (meta, bytes) = timeout(deadline, offer.receive(io)).await.map_err(|_| Error::Timeout)??;

        // As for ordinary calls, once dispatched let the host finish even on
        // disconnect. Never hold an operation permit while waiting on peer I/O.
        let result = {
            let Ok(permit) = self.operations.try_acquire() else {
                return reject(io, empty(429)).await;
            };
            match timeout(deadline, offer.authorize(session, handler))
                .await.map_err(|_| Error::Timeout)?
            {
                Ok(grant) => handler.transfer(grant, offer.op, meta, bytes).await,
                Err(response) => {
                    drop(permit);
                    return reject(io, response).await;
                }
            }
        };
        let (kind, status, data) = match result {
            TransferResponse::Bytes(data) => ("bytes", 200, Zeroizing::new(data)),
            TransferResponse::Json(Response { status, mut data }) => {
                if data.is_null() {
                    return reject(io, empty(status)).await;
                }
                let mut buffer = JsonBuffer(Zeroizing::new(Vec::new()));
                let result = serde_json::to_writer(&mut buffer, &data);
                clear_strings(&mut data);
                result.map_err(|_| Error::Protocol)?;
                ("json", status, buffer.0)
            }
        };
        let length = data.len();
        if !(1..=MAX_BINARY).contains(&length) || HEADER + CHUNK.min(length) > self.limits.max_frame {
            return Err(Error::Protocol);
        }
        timeout(deadline, async {
            if kind == "bytes" {
                if let Err(response) = offer.authorize(session, handler).await {
                    return reject(io, response).await;
                }
            }
            let descriptor = json!({ "kind": kind, "length": length, "status": status });
            self.reply(io, offer.id, Response { status: 206, data: descriptor }).await?;
            for (index, chunk) in data.chunks(CHUNK).enumerate() {
                if kind == "bytes" {
                    // After the descriptor only binary frames are legal. Abort
                    // on revocation so the peer cannot complete its download.
                    offer.authorize(session, handler).await.map_err(|_| Error::Protocol)?;
                }
                let header = offer.header(index * CHUNK, length);
                timeout(self.limits.handshake_timeout, async {
                    io.write_all(&header).await?;
                    io.write_all(chunk).await?;
                    io.flush().await
                }).await.map_err(|_| Error::Timeout)?.map_err(|_| Error::Transport)?;
            }
            Ok(status != 401)
        }).await.map_err(|_| Error::Timeout)?
    }
}

/// Bound the serialized data even when JSON escaping expands the original.
struct JsonBuffer(Zeroizing<Vec<u8>>);

impl io::Write for JsonBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_BINARY - self.0.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
