import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  agentExchange, agentSignRequest, httpJson, loginData, readSshString,
  setPrivateFileAcl, spawnTracked, sshString, stopProcess, verifyEd25519Blob, waitForOutput,
} from './agent_native_e2e.mjs';

const shim = fileURLToPath(new URL('../src/target/debug/skv-shim.exe', import.meta.url));
const list = Buffer.from([11]);
const failure = Buffer.from([5]);

export function bindFrame(sessionId) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
  const blob = bytes => Buffer.concat([sshString('ssh-ed25519'), sshString(bytes)]);
  return Buffer.concat([
    Buffer.from([27]), sshString('session-bind@openssh.com'),
    sshString(blob(raw)), sshString(sessionId),
    sshString(blob(sign(null, sessionId, privateKey))), Buffer.from([0]),
  ]);
}

function publicBlob(key) {
  const [algorithm, encoded] = key.public_key.split(/\s+/);
  assert.equal(algorithm, 'ssh-ed25519');
  return Buffer.from(encoded, 'base64');
}

// The caller supplies an unlocked disposable Vault. Only the setup and
// revocation requests use its management session. The shim gets no cookies.
export async function testShim({ baseUrl, session, dir, fixture }) {
  assert.equal(process.platform, 'win32', 'the named pipe test needs Windows');
  assert.ok(existsSync(shim), 'missing native debug shim');
  const api = new URL('/api/admin/v1/', baseUrl);
  async function admin(path, body) {
    const { status, json } = await httpJson(new URL(path, api), {
      method: 'POST', token: session, body,
    });
    assert.equal(status, 200, 'fixture administration failed for ' + path + ': HTTP ' + status);
    assert.ok(json && !json.error);
    return json.result ?? json;
  }

  const id = randomBytes(8).toString('hex');
  const create = comment => admin('keys', { algorithm: 'ssh-ed25519', comment });
  const key = fixture?.key ?? await create('allowed-' + id);
  const other = await create('excluded-' + id);
  const allowed = publicBlob(key);
  const excluded = publicBlob(other);
  const issued = fixture?.issued ?? await admin('client-credentials', {
    label: 'synthetic-shim-' + id, environment: 'development',
    scopes: ['sign', 'list_keys'], allowed_keys: [key.key_id],
  });
  assert.ok(issued.token && issued.ak_id);
  const pipe = '\\\\.\\pipe\\skv-' + id;
  const config = join(dir, 'shim-' + id + '.yaml');
  let child;
  writeFileSync(config, '', { flag: 'wx', mode: 0o600 });
  try {
    const crossed = await httpJson(new URL('keys', api), { token: issued.token });
    assert.equal(crossed.status, 401, 'a client credential reached the admin API');

    setPrivateFileAcl(config);
    writeFileSync(config, [
      'server_url: ' + JSON.stringify(baseUrl),
      'auth_key: ' + JSON.stringify(issued.token),
      "socket_path: '" + pipe + "'", '',
    ].join('\n'));
    child = spawnTracked(shim, ['--config', config]);
    await waitForOutput(child, 'listening on ' + pipe).catch(() => {
      throw new Error('native shim failed to open the private pipe');
    });

    const sessionId = randomBytes(32);
    const data = loginData(sessionId, 'synthetic-user', allowed);
    const request = agentSignRequest(allowed, data);
    const [identities, unbound] = await agentExchange(pipe, [list, request]);
    assert.equal(identities[0], 12);
    assert.equal(identities.readUInt32BE(1), 1);
    const listed = readSshString(identities, 5);
    assert.deepEqual(listed.value, allowed);
    assert.equal(readSshString(identities, listed.next).next, identities.length);
    assert.deepEqual(unbound, failure, 'missing sign_unbound scope');

    const [bound, signed] = await agentExchange(pipe, [bindFrame(sessionId), request]);
    assert.deepEqual(bound, Buffer.from([6]));
    assert.equal(signed[0], 14);
    const signature = readSshString(signed, 1);
    assert.equal(signature.next, signed.length);
    assert.ok(verifyEd25519Blob(allowed, data, signature.value));

    const second = randomBytes(32);
    const [fresh, denied] = await agentExchange(pipe, [
      bindFrame(second), agentSignRequest(excluded, loginData(second, 'synthetic-user', excluded)),
    ]);
    assert.deepEqual(fresh, Buffer.from([6]));
    assert.deepEqual(denied, failure, 'key outside the whitelist');

    await admin('client-credentials/' + issued.ak_id + '/revoke');
    const last = randomBytes(32);
    const revoked = await agentExchange(pipe, [
      list, bindFrame(last), agentSignRequest(allowed, loginData(last, 'synthetic-user', allowed)),
    ]);
    assert.deepEqual(revoked, [failure, failure, failure], 'revoked shim retained access');
    return issued.token;
  } finally {
    await stopProcess(child);
    if (existsSync(config)) unlinkSync(config);
  }
}
