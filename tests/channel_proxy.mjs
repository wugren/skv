// T-002. Forward a real WebSocket upgrade, with no access to the TLS keys.
import assert from 'node:assert/strict';
import { createECDH } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { SecureChannel } from '../src/skv-server/console/wasm/secure-channel.js';
import { cleanup, startVaultServer } from './agent_native_e2e.mjs';

const secret = 'Synthetic proxy 1-vault 密码';
const operation = 'vault.initialize';
const backupSecret = 'Synthetic-1proxy-export-口令';
const invalidToken = 'synthetic-revoked-token';

// Observe complete WebSocket payloads, including unmasking the client side.
// TCP chunk boundaries need not match frames or TLS records.
function forward(source, target, head, inspect) {
  let pending = head;
  function consume(chunk) {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 2) {
      const masked = (pending[1] & 128) !== 0;
      let length = pending[1] & 127;
      const offset = length === 126 ? 4 : length === 127 ? 10 : 2;
      if (pending.length < offset) return;
      if (offset === 4) length = pending.readUInt16BE(2);
      if (offset === 10) length = Number(pending.readBigUInt64BE(2));
      const start = offset + (masked ? 4 : 0);
      if (pending.length < start + length) return;
      const frame = pending.subarray(0, start + length);
      pending = pending.subarray(frame.length);
      if ((frame[0] & 15) < 8) {
        const bytes = Buffer.from(frame.subarray(start));
        if (masked) {
          for (let i = 0; i < length; i++) bytes[i] ^= frame[offset + i % 4];
        }
        const flip = inspect(bytes);
        if (flip !== undefined) frame[start + flip] ^= 1;
      }
      target.write(frame);
    }
  }
  source.on('data', consume);
  consume(Buffer.alloc(0));
}

async function viaProxy(fixture, mode, run) {
  const trace = { client: [], server: [] };
  const sockets = new Set();
  const proxy = http.createServer();
  proxy.on('upgrade', (req, client, head) => {
    sockets.add(client);
    client.on('error', () => client.destroy());
    trace.headers = Buffer.from(JSON.stringify([req.url, req.rawHeaders]));
    const origin = mode === 'cross-origin' ? 'https://other.invalid' : 'http://' + req.headers.host;
    const upgrade = http.request(fixture.baseUrl + req.url, {
      agent: false,
      headers: { ...req.headers, origin },
    });
    upgrade.on('error', () => client.destroy());
    upgrade.on('response', res => {
      trace.status = res.statusCode;
      res.resume();
      client.end(`HTTP/1.1 ${res.statusCode} Rejected\r\nContent-Length: 0\r\n\r\n`);
    });
    upgrade.on('upgrade', (res, server, rest) => {
      sockets.add(server);
      trace.status = res.statusCode;
      server.on('error', () => server.destroy());
      server.on('close', () => client.end());
      client.on('close', () => server.destroy());
      client.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${res.headers['sec-websocket-accept']}\r\n\r\n`);
      forward(client, server, head, bytes => {
        trace.client.push(bytes);
        if (trace.corruptNext) {
          trace.corruptNext = false;
          trace.corrupted = bytes;
          return bytes.length - 1;
        }
      });
      forward(server, client, rest, bytes => {
        trace.server.push(bytes);
        // Change the ServerHello random, leaving the wire format valid.
        if (mode === 'forged' && bytes[0] === 22 && bytes[5] === 2 && bytes.length > 11) {
          trace.forged = true;
          return 11;
        }
      });
    });
    upgrade.end();
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  const url = new URL(fixture.options.url);
  url.port = proxy.address().port;
  try {
    await run(url, trace);
    assert.equal(trace.status, mode === 'cross-origin' ? 403 : 101);
    for (const wire of [trace.headers, Buffer.concat(trace.client), Buffer.concat(trace.server)]) {
      for (const marker of [secret, operation, fixture.options.token, '"state"', 'unlocked',
        backupSecret, invalidToken, 'vault.backup.v2', 'vault.restore', '$transfer', '"key_ids"']) {
        assert.ok(!wire.includes(marker), 'plaintext in WebSocket transport');
      }
    }
  } finally {
    for (const socket of sockets) socket.destroy();
    proxy.close();
  }
}

// T-003. Restore into a fresh store. Deletion in the original store permanently
// revokes that key and must still prevent re-import.
async function testTransfers(fixture) {
  await exchange(fixture, 'normal', async channel => {
    assert.equal((await channel.request(operation, secret)).status, 200);
  });
  const key = await fixture.admin('/keys', 'POST', { algorithm: 'ssh-ed25519', comment: 'proxy test' });
  assert.ok(key.key_id);
  const source = fixture;
  let archive;
  for (const op of ['vault.backup.v2', 'vault.restore']) {
    for (const mode of ['wrong-key', 'invalid-token', 'normal']) {
      await viaProxy(fixture, mode, async (url, trace) => {
        const options = { ...fixture.options, url };
        if (mode === 'wrong-key') options.publicKey = createECDH('prime256v1').generateKeys();
        if (mode === 'invalid-token') options.token = invalidToken;
        const channel = new SecureChannel(options);
        try {
          const meta = op === 'vault.backup.v2'
            ? JSON.stringify({passphrase: secret, backup_passphrase: backupSecret})
            : backupSecret;
          const result = channel.transfer(op, meta, archive);
          if (mode !== 'normal') {
            await assert.rejects(result, {
              unknownResult: false,
              ...(mode === 'wrong-key' ? { identityFailure: true } : { status: 401 }),
            });
            return;
          }
          const { status, data } = await result;
          assert.equal(status, 200);
          if (op === 'vault.backup.v2') {
            assert.ok(data instanceof Uint8Array && data.length > 0);
            archive = data;
          } else {
            assert.equal(data.restored, 1);
            assert.deepEqual(data.key_ids, [key.key_id]);
          }
          for (const wire of [trace.headers, Buffer.concat(trace.client), Buffer.concat(trace.server)]) {
            assert.ok(!wire.includes(archive), 'archive visible to forwarding proxy');
          }
        } finally {
          channel.close();
        }
      });
    }
    if (op === 'vault.backup.v2') {
      await fixture.stop();
      fixture = await startVaultServer('target');
      await exchange(fixture, 'normal', async channel => {
        assert.equal((await channel.request(operation, secret)).status, 200);
      });
    }
  }
  const audit = await fixture.admin('/audit-events?limit=50');
  for (const action of ['vault_backup', 'vault_restore']) {
    assert.equal(audit.entries.filter(row => row.action === action).length, 1);
  }
  await fixture.stop();
  const stdout = source.output.stdout + fixture.output.stdout;
  const stderr = source.output.stderr + fixture.output.stderr;
  assert.ok(stdout.length + stderr.length > 0, 'server logs were not captured');
  for (const text of [stdout, stderr, JSON.stringify(audit)]) {
    for (const marker of [secret, backupSecret, source.options.token, fixture.options.token, invalidToken]) {
      assert.ok(!text.includes(marker), 'credential in server logs or audit events');
    }
  }
}

async function exchange(fixture, mode, exercise) {
  await viaProxy(fixture, mode, async (url, trace) => {
    const options = { ...fixture.options, url };
    if (mode === 'wrong-key') options.publicKey = createECDH('prime256v1').generateKeys();
    const channel = new SecureChannel(options);
    try {
      await exercise(channel, trace);
    } finally {
      channel.close();
    }
  });
  await fixture.checkState(mode === 'normal' ? 'unlocked' : 'uninitialized');
}

async function test(fixture) {
  for (const name of ['secure-channel.js', 'tls.js', 'tls_bg.wasm']) {
    const response = await fetch(`${fixture.baseUrl}/console/wasm/${name}`);
    assert.equal(response.status, 200);
    const local = readFileSync(new URL('../src/skv-server/console/wasm/' + name, import.meta.url));
    assert.ok(local.equals(Buffer.from(await response.arrayBuffer())), 'embedded bundle mismatch');
  }
  await fixture.checkState('uninitialized');
  for (const mode of ['cross-origin', 'wrong-key', 'forged']) {
    await exchange(fixture, mode, async (channel, trace) => {
      await assert.rejects(channel.request(operation, secret), {
        unknownResult: false,
        ...(mode === 'wrong-key' && { identityFailure: true }),
      });
      if (mode === 'forged') assert.ok(trace.forged);
      if (mode !== 'cross-origin') assert.ok(trace.server.length > 0);
    });
  }
  let hello, record;
  await exchange(fixture, 'tampered', async (channel, trace) => {
    await channel.connect();
    trace.corruptNext = true;
    await assert.rejects(channel.request(operation, secret), { unknownResult: true });
    hello = trace.client[0];
    record = trace.corrupted;
    assert.equal(hello[0], 22);
    assert.equal(record[0], 23);
  });

  // Replay the original, unmodified encrypted operation immediately after
  // ClientHello. The peer must drop it before the normal handshake timeout.
  await viaProxy(fixture, 'early', async (url, trace) => {
    const socket = new WebSocket(url);
    const signal = AbortSignal.timeout(4000);
    try {
      await once(socket, 'open', { signal });
      const closed = once(socket, 'close', { signal });
      socket.send(Buffer.concat([hello, record]));
      await closed;
      assert.ok(Buffer.concat(trace.client).equals(Buffer.concat([hello, record])));
    } finally {
      socket.close();
    }
  });
  await fixture.checkState('uninitialized');
  await exchange(fixture, 'normal', async (channel, trace) => {
    await channel.connect();
    const sent = trace.client.length, received = trace.server.length;
    const result = await channel.request(operation, secret);
    assert.equal(result.status, 200);
    assert.equal(result.data.state, 'unlocked');
    assert.ok(trace.client.length > sent && trace.server.length > received);
  });
}

try {
  if (process.argv.includes('--transfers')) {
    await testTransfers(await startVaultServer());
    console.log('PASS backup and restore proxy, pin, token, logs and audit');
  } else {
    await test(await startVaultServer());
    console.log('PASS channel proxy, origin, pin, handshake forgery, tamper and early data');
  }
} finally {
  await cleanup();
}
