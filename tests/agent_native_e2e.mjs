import { spawn, spawnSync } from 'node:child_process';
import { createHash, createHmac, hkdfSync, createPublicKey, generateKeyPairSync, randomBytes, sign as signData, verify as verifyData, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { pathToFileURL } from 'node:url';
import { SecureChannel } from '../src/skv-server/console/wasm/secure-channel.js';

export {
  adminLogin, agentExchange, agentSignRequest, freePort, httpJson, loginData, readSshString,
  setPrivateFileAcl, spawnTracked, sshString, stopProcess, verifyEd25519Blob, waitForOutput,
};

const root = process.cwd();
const exeSuffix = process.platform === 'win32' ? '.exe' : '';
const targetDir = process.env.SKV_E2E_TARGET_DIR || process.env.CARGO_TARGET_DIR || '.harness/target036';
const serverBin = resolve(root, targetDir, 'debug', `skv-server${exeSuffix}`);
const shimBin = resolve(root, targetDir, 'debug', `skv-shim${exeSuffix}`);
const isWindows = process.platform === 'win32';
const openSshDir = isWindows ? 'C:/Windows/System32/OpenSSH' : '/usr/bin';

const ADMIN_USER = 'e2e-admin';
const ADMIN_PASSWORD = 'synthetic-admin-password';
const VAULT_PASSPHRASE = 'Synthetic vault 1-passphrase';
const CHILDREN = [];
const MOCKS = [];
let tempDir = null;

function fail(message) {
  throw new Error(message);
}

function log(message) {
  process.stdout.write(`[native-e2e] ${message}\n`);
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest();
}

function b64url(buffer) {
  return Buffer.from(buffer).toString('base64url');
}

function decodeB64url(text) {
  return Buffer.from(text, 'base64url');
}

function framed(parts) {
  const chunks = [];
  for (const part of parts) {
    const data = Buffer.isBuffer(part) ? part : Buffer.from(part, 'utf8');
    const length = Buffer.alloc(2);
    length.writeUInt16BE(data.length);
    chunks.push(length, data);
  }
  return Buffer.concat(chunks);
}

function sleep(ms) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

function freePort() {
  return new Promise((resolvePromise, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolvePromise(port));
    });
  });
}

async function waitPort(port, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const connected = await new Promise((resolvePromise) => {
      const socket = net.connect({ host: '127.0.0.1', port });
      socket.once('connect', () => {
        socket.destroy();
        resolvePromise(true);
      });
      socket.once('error', () => resolvePromise(false));
    });
    if (connected) return;
    await sleep(50);
  }
  fail(`port ${port} did not open in time`);
}

function spawnTracked(command, args, options = {}) {
  const child = spawn(command, args, {
    cwd: options.cwd ?? root,
    env: { ...process.env, ...(options.env ?? {}) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const output = { stdout: '', stderr: '' };
  child.stdout.on('data', (chunk) => {
    output.stdout += chunk.toString();
  });
  child.stderr.on('data', (chunk) => {
    output.stderr += chunk.toString();
  });
  child.output = output;
  CHILDREN.push(child);
  return child;
}

async function stopProcess(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  if (isWindows) {
    spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    child.kill('SIGTERM');
  }
  await Promise.race([
    new Promise((resolvePromise) => child.once('exit', resolvePromise)),
    sleep(2000),
  ]);
}

export async function cleanup() {
  for (const child of [...CHILDREN].reverse()) {
    try {
      await stopProcess(child);
    } catch {
      // best effort
    }
  }
  CHILDREN.length = 0;
  for (const server of MOCKS) {
    try {
      await new Promise((resolvePromise) => server.close(resolvePromise));
    } catch {
      // best effort
    }
  }
  MOCKS.length = 0;
  if (tempDir && existsSync(tempDir) && !process.env.SKV_E2E_KEEP) {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // best effort
    }
  }
}

async function httpJson(url, { method = 'GET', token, body } = {}) {
  // The server routes upgrades on fresh HTTP/1.1 connections. Undici shares
  // the HTTP pool with WebSocket, so do not leave a prior HTTP socket idle.
  const headers = { Connection: 'close' };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    redirect: 'manual',
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // leave null
  }
  return { status: response.status, headers: response.headers, json, text };
}

function requireOk(response, label) {
  if (response.status !== 200 || !response.json || response.json.error) {
    fail(`${label} failed: HTTP ${response.status} ${response.text}`);
  }
  return response.json.result ?? response.json;
}

async function adminLogin(baseUrl, username = ADMIN_USER, password = ADMIN_PASSWORD) {
  const nonce = randomBytes(32);
  const timestamp = Math.floor(Date.now() / 1000);
  const inner = sha256(Buffer.from(password, 'utf8'));
  const outer = sha256(Buffer.concat([inner, Buffer.from(String(timestamp), 'utf8')]));
  const response = await httpJson(`${baseUrl}/account/login`, {
    method: 'POST',
    body: {
      user_name: username,
      password: outer.toString('hex'),
      timestamp,
      login_nonce: b64url(nonce),
    },
  });
  if (response.status !== 200 || !response.json || response.json.err !== 0) {
    fail(`admin login failed: HTTP ${response.status}`);
  }
  const pair = response.json.result;
  const publicKey = decodeB64url(pair.proof_public_key);
  const key = hkdfSync('sha256', inner, nonce, 'skv-login-v1/server-proof', 32);
  const expected = createHmac('sha256', key).update(framed([
    'skv-login-v1', username, String(timestamp), nonce,
    sha256(pair.session), sha256(pair.refresh_session), publicKey,
  ])).digest();
  if (!timingSafeEqual(expected, decodeB64url(pair.server_proof))) fail('invalid login proof');
  return { token: pair.session, publicKey };
}

export async function startVaultServer(vaultDirectory = 'data', executable = serverBin) {
  if (!existsSync(executable)) fail(`server binary missing: ${executable}`);
  tempDir ??= mkdtempSync(join(tmpdir(), 'skv-native-'));
  const port = await freePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const serverConfig = [
    'account:',
    `  username: "${ADMIN_USER}"`,
    `  password: "${ADMIN_PASSWORD}"`,
    'login_rate_limit:',
    '  window_seconds: 60',
    '  max_attempts: 100',
    `port: ${port}`,
    'vault:',
    '  kdf:',
    '    memory_mib: 1',
    `  path: "${join(tempDir, vaultDirectory, 'vault.skv').replaceAll('\\', '/')}"`,
    '',
  ].join('\n');
  const serverConfigPath = join(tempDir, 'server.yaml');
  writeFileSync(serverConfigPath, serverConfig);
  const server = spawnTracked(executable, ['--config', serverConfigPath], { cwd: tempDir });
  await waitPort(port);
  const auth = await adminLogin(baseUrl);
  const wasm = readFileSync(new URL('../src/skv-server/console/wasm/tls_bg.wasm', import.meta.url));
  const url = `ws://127.0.0.1:${port}/api/admin/v1/secure-channel`;
  return {
    baseUrl,
    directory: tempDir,
    options: { ...auth, wasm, url },
    output: server.output,
    async admin(path, method = 'GET', body) {
      const result = await httpJson(baseUrl + '/api/admin/v1' + path, { method, body, token: auth.token });
      if (result.status !== 200) fail(`admin fixture HTTP ${result.status}`);
      return result.json.result ?? result.json;
    },
    async checkState(expected) {
      const result = await httpJson(`${baseUrl}/api/admin/v1/vault/state`, { token: auth.token });
      if (requireOk(result, 'vault state').state !== expected) fail(`expected vault ${expected}`);
    },
    stop: () => stopProcess(server),
  };
}

async function submitVault(fixture, operation) {
  const channel = new SecureChannel(fixture.options);
  try {
    const { status, data } = await channel.request(operation, VAULT_PASSPHRASE);
    if (status !== 200 || data?.state !== 'unlocked') fail(`${operation} failed: ${status}`);
    await fixture.checkState('unlocked');
  } finally {
    channel.close();
  }
}

async function vaultOnly() {
  const fresh = await startVaultServer();
  await fresh.checkState('uninitialized');
  await submitVault(fresh, 'vault.initialize');
  // Initialization is deferred until the first successful write.
  requireOk(await httpJson(fresh.baseUrl + '/api/admin/v1/keys', {
    method: 'POST', token: fresh.options.token,
    body: {algorithm: 'ssh-ed25519', comment: 'isolated channel migration'},
  }), 'persist synthetic key');
  await fresh.stop();

  // Restart with the persisted Vault and a new login proof and access token.
  const restarted = await startVaultServer();
  await restarted.checkState('locked');
  await submitVault(restarted, 'vault.unlock');
  log('initialized, restarted and unlocked via the bundled secure channel');
}

function setPrivateFileAcl(path) {
  if (!isWindows) return;
  const user = process.env.USERNAME;
  const result = spawnSync('icacls', [path, '/inheritance:r', '/grant:r', `${user}:F`], {
    encoding: 'utf8',
  });
  if (result.status !== 0) {
    fail(`icacls failed: ${result.stdout} ${result.stderr}`);
  }
}

function runChecked(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    env: { ...process.env, ...(options.env ?? {}) },
    encoding: 'utf8',
    timeout: options.timeout ?? 15000,
  });
  if (result.error) fail(`${command} failed to start: ${result.error.message}`);
  return result;
}


function runCheckedAsync(command, args, options = {}) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, {
      cwd: root,
      env: { ...process.env, ...(options.env ?? {}) },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });
    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // best effort
      }
      reject(new Error(`${command} timed out`));
    }, options.timeout ?? 15000);
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(new Error(`${command} failed to start: ${error.message}`));
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolvePromise({ status, stdout, stderr });
    });
  });
}

async function waitForOutput(child, needle, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.output.stderr.includes(needle) || child.output.stdout.includes(needle)) return;
    if (child.exitCode !== null) {
      fail(
        `process exited before ready (code ${child.exitCode}): ${child.output.stderr} ${child.output.stdout}`,
      );
    }
    await sleep(50);
  }
  fail(`process did not report ${needle}: ${child.output.stderr}`);
}

function agentFrame(payload) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(payload.length);
  return Buffer.concat([length, payload]);
}

function sshString(data) {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

function loginData(sessionId, username, keyBlob) {
  return Buffer.concat([
    sshString(sessionId),
    Buffer.from([50]),
    sshString(username),
    sshString('ssh-connection'),
    sshString('publickey'),
    Buffer.from([1]),
    sshString('ssh-ed25519'),
    sshString(keyBlob),
  ]);
}

function agentSignRequest(keyBlob, data, flags = 0) {
  const flag = Buffer.alloc(4);
  flag.writeUInt32BE(flags);
  return Buffer.concat([Buffer.from([13]), sshString(keyBlob), sshString(data), flag]);
}

function agentExchange(pipeName, payloads, afterFirstReply) {
  return new Promise((resolvePromise, reject) => {
    const socket = net.connect(pipeName);
    let buffer = Buffer.alloc(0);
    const replies = [];
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('agent pipe exchange timed out'));
    }, 10000);
    const sendRemaining = () => {
      for (const payload of payloads.slice(1)) socket.write(agentFrame(payload));
    };
    socket.on('connect', () => {
      socket.write(agentFrame(payloads[0]));
      if (!afterFirstReply) sendRemaining();
    });
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 4) {
        const length = buffer.readUInt32BE(0);
        if (buffer.length < 4 + length) break;
        replies.push(buffer.subarray(4, 4 + length));
        buffer = buffer.subarray(4 + length);
        // Keep the same Agent connection while the test changes server policy.
        if (replies.length === 1 && afterFirstReply) {
          afterFirstReply(replies[0]).then(sendRemaining).catch(error => socket.destroy(error));
        }
        if (replies.length === payloads.length) socket.end();
      }
    });
    socket.on('end', () => {
      clearTimeout(timer);
      resolvePromise(replies);
    });
    socket.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function readSshString(buffer, offset = 0) {
  const length = buffer.readUInt32BE(offset);
  return { value: buffer.subarray(offset + 4, offset + 4 + length), next: offset + 4 + length };
}

function verifyEd25519Blob(keyBlob, data, signatureBlob) {
  const keyAlg = readSshString(keyBlob);
  if (keyAlg.value.toString('utf8') !== 'ssh-ed25519') return false;
  const rawKey = readSshString(keyBlob, keyAlg.next).value;
  const sigAlg = readSshString(signatureBlob);
  if (sigAlg.value.toString('utf8') !== 'ssh-ed25519') return false;
  const signature = readSshString(signatureBlob, sigAlg.next).value;
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), rawKey]);
  const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return verifyData(null, data, publicKey, signature);
}

async function t015_native_openssh_login_and_ssh_add() {
  if (process.env.SKV_E2E_BUILD === '1') {
    const built = spawnSync(
      'cargo',
      ['build', '--manifest-path', join(root, 'src', 'Cargo.toml'), '-p', 'skv-server', '-p', 'skv-shim', '--bins', '--locked'],
      {
        cwd: root,
        env: { ...process.env, CARGO_TARGET_DIR: resolve(root, targetDir) },
        encoding: 'utf8',
        timeout: 300000,
      },
    );
    if (built.status !== 0) {
      fail(`cargo build failed: ${built.stdout} ${built.stderr}`);
    }
  }
  if (!existsSync(serverBin) || !existsSync(shimBin)) {
    fail(`binaries not built: ${serverBin} / ${shimBin}`);
  }
  const fixture = await startVaultServer();
  const { baseUrl, options: { token: session } } = fixture;
  await submitVault(fixture, 'vault.initialize');

  const keys = [];
  for (const [algorithm, comment] of [
    ['ssh-ed25519', 'e2e-ed25519'],
    ['ecdsa-sha2-nistp256', 'e2e-p256'],
    ['ssh-ed25519', 'e2e-unauthorized'],
  ]) {
    const key = requireOk(
      await httpJson(`${baseUrl}/api/admin/v1/keys`, {
        method: 'POST',
        token: session,
        body: { algorithm, comment },
      }),
      `create ${algorithm}`,
    );
    keys.push(key);
  }
  const [edKey, p256Key, unauthorizedKey] = keys;
  const shims = {};
  for (const [short, key, comment] of [
    ['ed', edKey, 'e2e-ed25519'],
    ['p256', p256Key, 'e2e-p256'],
  ]) {
    const issued = requireOk(
      await httpJson(`${baseUrl}/api/admin/v1/client-credentials`, {
        method: 'POST',
        token: session,
        body: {
          label: `native-e2e-shim-${short}`,
          environment: 'development',
          scopes: ['sign', 'list_keys'],
          allowed_keys: [key.key_id],
        },
      }),
      `issue credential ${short}`,
    );
    const pipeName = `\\\\.\\pipe\\skv-e2e-${short}-${process.pid}-${Date.now()}`;
    const shimConfig = [
      `server_url: ${baseUrl}`,
      `auth_key: "${issued.token}"`,
      `socket_path: '${pipeName}'`,
      'connect_timeout_ms: 5000',
      'request_timeout_ms: 15000',
      '',
    ].join('\n');
    const shimConfigPath = join(tempDir, `shim-${short}.yaml`);
    writeFileSync(shimConfigPath, shimConfig);
    setPrivateFileAcl(shimConfigPath);
    const shim = spawnTracked(shimBin, ['--config', shimConfigPath]);
    await waitForOutput(shim, `listening on ${pipeName}`);
    shims[short] = { pipeName, comment, akId: issued.ak_id, token: issued.token };
  }

  // Unbound path: a synthetic non-OpenSSH client never sends session-bind.
  const edBlobUnbound = Buffer.from(edKey.public_key.trim().split(/\s+/)[1], 'base64');
  const unboundData = loginData(randomBytes(32), 'unbound-user', edBlobUnbound);
  const deniedTransfers = await agentExchange(shims.ed.pipeName, [
    Buffer.from([11]),
    agentSignRequest(edBlobUnbound, unboundData),
  ]);
  if (deniedTransfers.length !== 2 || deniedTransfers[1][0] !== 5) {
    fail(`credential without sign_unbound should reject unbound signing: ${deniedTransfers.map((r) => r[0])}`);
  }
  log('synthetic agent without sign_unbound scope rejected unbound signature');

  const unboundIssued = requireOk(
    await httpJson(`${baseUrl}/api/admin/v1/client-credentials`, {
      method: 'POST',
      token: session,
      body: {
        label: 'native-e2e-unbound',
        environment: 'development',
        scopes: ['sign', 'list_keys', 'sign_unbound'],
        allowed_keys: [edKey.key_id],
      },
    }),
    'issue unbound credential',
  );
  const unboundPipe = `\\\\.\\pipe\\skv-e2e-unbound-${process.pid}-${Date.now()}`;
  const unboundShimConfig = [
    `server_url: ${baseUrl}`,
    `auth_key: "${unboundIssued.token}"`,
    `socket_path: '${unboundPipe}'`,
    'connect_timeout_ms: 5000',
    'request_timeout_ms: 15000',
    '',
  ].join('\n');
  const unboundShimConfigPath = join(tempDir, 'shim-unbound.yaml');
  writeFileSync(unboundShimConfigPath, unboundShimConfig);
  setPrivateFileAcl(unboundShimConfigPath);
  const unboundShim = spawnTracked(shimBin, ['--config', unboundShimConfigPath]);
  await waitForOutput(unboundShim, `listening on ${unboundPipe}`);
  const unboundReplies = await agentExchange(unboundPipe, [
    Buffer.from([11]),
    agentSignRequest(edBlobUnbound, unboundData),
  ]);
  if (unboundReplies.length !== 2 || unboundReplies[0][0] !== 12) {
    fail('unbound identities request failed');
  }
  if (unboundReplies[1][0] !== 14) {
    fail(`unbound sign failed with agent reply ${unboundReplies[1][0]}`);
  }
  const signatureBlob = readSshString(unboundReplies[1], 1).value;
  if (!verifyEd25519Blob(edBlobUnbound, unboundData, signatureBlob)) {
    fail('unbound signature did not verify with the requested public key');
  }
  log('synthetic non-session-bind agent signed via unbound path');

  const sshAdd = resolve(openSshDir, 'ssh-add.exe');
  const ssh = resolve(openSshDir, 'ssh.exe');
  const sshKeygen = resolve(openSshDir, 'ssh-keygen.exe');
  const sshd = resolve(openSshDir, 'sshd.exe');
  for (const [short, expectedComment, otherComment] of [
    ['ed', 'e2e-ed25519', 'e2e-p256'],
    ['p256', 'e2e-p256', 'e2e-ed25519'],
  ]) {
    const listed = runChecked(sshAdd, ['-L'], {
      env: { SSH_AUTH_SOCK: shims[short].pipeName },
    });
    if (listed.status !== 0) {
      fail(`ssh-add -L ${short} failed: ${listed.stdout} ${listed.stderr}`);
    }
    const lines = listed.stdout.split(/\r?\n/).filter((line) => line.trim().length > 0);
    if (lines.length !== 1) {
      fail(`ssh-add -L ${short} expected 1 key, got ${lines.length}: ${listed.stdout}`);
    }
    if (!listed.stdout.includes(expectedComment)) {
      fail(`ssh-add -L ${short} missing comment ${expectedComment}: ${listed.stdout}`);
    }
    if (
      listed.stdout.includes(otherComment) ||
      listed.stdout.includes('e2e-unauthorized') ||
      listed.stdout.includes(unauthorizedKey.key_id)
    ) {
      fail(`ssh-add -L ${short} leaked another key: ${listed.stdout}`);
    }
  }

  const hostKey = join(tempDir, 'sshd_ed25519');
  const keygen = runChecked(sshKeygen, ['-q', '-t', 'ed25519', '-f', hostKey, '-N', '']);
  if (keygen.status !== 0) fail(`ssh-keygen failed: ${keygen.stderr}`);
  writeFileSync(
    join(tempDir, 'authorized_keys'),
    `${edKey.public_key}\n${p256Key.public_key}\n`,
  );
  const sshdPort = await freePort();
  const winPath = (value) => value.replaceAll('\\', '/');
  const configPipe = (value) => value.split('\\').join('\\\\');
  const sshdConfig = [
    `Port ${sshdPort}`,
    'ListenAddress 127.0.0.1',
    `HostKey ${winPath(hostKey)}`,
    `PidFile ${winPath(join(tempDir, 'sshd.pid'))}`,
    `AuthorizedKeysFile ${winPath(join(tempDir, 'authorized_keys'))}`,
    'PubkeyAuthentication yes',
    'PasswordAuthentication no',
    'KbdInteractiveAuthentication no',
    'UseDNS no',
    'StrictModes no',
    'LogLevel VERBOSE',
    '',
  ].join('\n');
  const sshdConfigPath = join(tempDir, 'sshd_config');
  writeFileSync(sshdConfigPath, sshdConfig);
  const sshdProcess = spawnTracked(sshd, ['-D', '-e', '-f', sshdConfigPath]);
  await waitPort(sshdPort);

  const edBlob = Buffer.from(edKey.public_key.trim().split(/\s+/)[1], 'base64');
  const sshString = (data) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(data.length);
    return Buffer.concat([length, data]);
  };
  const badSigner = generateKeyPairSync('ed25519');
  if (!badSigner.privateKey) fail('could not generate corrupted-signature test key');
  let badSignCalls = 0;
  const mockAgent = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      try {
      let result;
      if (request.url === '/api/agent/v1/keys') {
        result = {
          keys: [
            {
              key_id: edKey.key_id,
              algorithm: 'ssh-ed25519',
              public_key_blob: b64url(edBlob),
              comment: 'e2e-bad-signature',
            },
          ],
        };
      } else if (request.url === '/api/agent/v1/bindings') {
        result = {
          binding_id: b64url(Buffer.alloc(32, 7)),
          expires_at: Math.floor(Date.now() / 1000) + 300,
        };
      } else if (request.url === '/api/agent/v1/sign') {
        badSignCalls += 1;
        const wrongSignature = signData(
          null,
          Buffer.from('not-the-login-data', 'utf8'),
          badSigner.privateKey,
        );
        const blob = Buffer.concat([
          sshString(Buffer.from('ssh-ed25519', 'utf8')),
          sshString(wrongSignature),
        ]);
        result = { signature_blob: b64url(blob) };
      } else {
        response.writeHead(404, { 'Content-Type': 'application/json' });
        response.end(JSON.stringify({ error: { code: 'INVALID_REQUEST' } }));
        return;
      }
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ result }));
      } catch (error) {
        response.writeHead(500, { 'Content-Type': 'application/json' });
        response.end(JSON.stringify({ error: { code: 'UNAVAILABLE' } }));
      }
    });
  });
  await new Promise((resolvePromise) => mockAgent.listen(0, '127.0.0.1', resolvePromise));
  MOCKS.push(mockAgent);
  const mockPort = mockAgent.address().port;
  const pipeBad = `\\\\.\\pipe\\skv-e2e-bad-${process.pid}-${Date.now()}`;
  const badShimConfig = [
    `server_url: http://127.0.0.1:${mockPort}`,
    `auth_key: "${shims.ed.token}"`,
    `socket_path: '${pipeBad}'`,
    'connect_timeout_ms: 5000',
    'request_timeout_ms: 15000',
    '',
  ].join('\n');
  const badShimConfigPath = join(tempDir, 'shim-bad.yaml');
  writeFileSync(badShimConfigPath, badShimConfig);
  setPrivateFileAcl(badShimConfigPath);
  const badShim = spawnTracked(shimBin, ['--config', badShimConfigPath]);
  await waitForOutput(badShim, `listening on ${pipeBad}`);

  writeFileSync(join(tempDir, 'known_hosts'), '');
  const sshConfig = [
    'Host e2e-ed',
    '  HostName 127.0.0.1',
    `  Port ${sshdPort}`,
    `  User ${process.env.USERNAME}`,
    `  IdentityAgent ${configPipe(shims.ed.pipeName)}`,
    '  IdentityFile none',
    '  PubkeyAcceptedAlgorithms ssh-ed25519',
    '  PreferredAuthentications publickey',
    '  PasswordAuthentication no',
    '  KbdInteractiveAuthentication no',
    '  PubkeyAuthentication yes',
    '  StrictHostKeyChecking no',
    `  UserKnownHostsFile ${winPath(join(tempDir, 'known_hosts'))}`,
    '  BatchMode yes',
    '',
    'Host e2e-p256',
    '  HostName 127.0.0.1',
    `  Port ${sshdPort}`,
    `  User ${process.env.USERNAME}`,
    `  IdentityAgent ${configPipe(shims.p256.pipeName)}`,
    '  IdentityFile none',
    '  PubkeyAcceptedAlgorithms ecdsa-sha2-nistp256',
    '  PreferredAuthentications publickey',
    '  PasswordAuthentication no',
    '  KbdInteractiveAuthentication no',
    '  PubkeyAuthentication yes',
    '  StrictHostKeyChecking no',
    `  UserKnownHostsFile ${winPath(join(tempDir, 'known_hosts'))}`,
    '  BatchMode yes',
    '',
    'Host e2e-bad',
    '  HostName 127.0.0.1',
    `  Port ${sshdPort}`,
    `  User ${process.env.USERNAME}`,
    `  IdentityAgent ${configPipe(pipeBad)}`,
    '  IdentityFile none',
    '  PubkeyAcceptedAlgorithms ssh-ed25519',
    '  PreferredAuthentications publickey',
    '  PasswordAuthentication no',
    '  KbdInteractiveAuthentication no',
    '  PubkeyAuthentication yes',
    '  StrictHostKeyChecking no',
    `  UserKnownHostsFile ${winPath(join(tempDir, 'known_hosts'))}`,
    '  BatchMode yes',
    '',
  ].join('\n');
  const sshConfigPath = join(tempDir, 'ssh_config');
  writeFileSync(sshConfigPath, sshConfig);

  for (const [alias, marker] of [
    ['e2e-ed', 'native-ed-ok'],
    ['e2e-p256', 'native-p256-ok'],
  ]) {
    const result = runChecked(
      ssh,
      ['-F', sshConfigPath, '-o', 'LogLevel=ERROR', alias, `echo ${marker}`],
      { env: { HOME: tempDir, USERPROFILE: tempDir } },
    );
    if (result.status !== 0 || !result.stdout.includes(marker)) {
      fail(
        `native ssh ${alias} failed (code ${result.status}): ${result.stdout} ${result.stderr}`,
      );
    }
    log(`native ssh ${alias} -> ${marker}`);
  }
  const badLogin = await runCheckedAsync(
    ssh,
    ['-F', sshConfigPath, '-o', 'LogLevel=ERROR', 'e2e-bad', 'echo native-bad-ok'],
    { env: { HOME: tempDir, USERPROFILE: tempDir } },
  );
  if (badLogin.status === 0 || badLogin.stdout.includes('native-bad-ok')) {
    fail(`corrupted signature login unexpectedly succeeded: ${badLogin.stdout} ${badLogin.stderr}`);
  }
  if (badSignCalls < 1) {
    fail('corrupted signature negative never reached the sign endpoint');
  }
  log('native ssh corrupted-signature negative rejected');

  const revoke = await httpJson(
    `${baseUrl}/api/admin/v1/client-credentials/${shims.ed.akId}/revoke`,
    { method: 'POST', token: session },
  );
  if (revoke.status !== 200) {
    fail(`revoke failed: HTTP ${revoke.status} ${revoke.text}`);
  }
  const revokedLogin = await runCheckedAsync(
    ssh,
    ['-F', sshConfigPath, '-o', 'LogLevel=ERROR', 'e2e-ed', 'echo native-ed-revoked'],
    { env: { HOME: tempDir, USERPROFILE: tempDir } },
  );
  if (revokedLogin.status === 0 || revokedLogin.stdout.includes('native-ed-revoked')) {
    fail(`revoked credential login unexpectedly succeeded: ${revokedLogin.stdout} ${revokedLogin.stderr}`);
  }
  log('native ssh revoked-credential negative rejected');
  log('native ssh-add -L listed only the authorized key for each credential');
}

async function managedRsaLogin() {
  const fixture = await startVaultServer();
  await submitVault(fixture, 'vault.initialize');
  const keys = [];
  for (const algorithm of ['ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256']) {
    keys.push(await fixture.admin('/keys', 'POST', {algorithm, comment: 'synthetic-' + algorithm}));
  }
  const credential = await fixture.admin('/client-credentials', 'POST', {
    label: 'mixed', environment: 'development', scopes: ['sign', 'list_keys'],
    allowed_keys: keys.map(key => key.key_id),
  });
  const pipe = '\\\\.\\pipe\\skv-e2e-mixed-' + process.pid + '-' + Date.now();
  const shimConfig = join(tempDir, 'mixed.yaml');
  writeFileSync(shimConfig, [
    'server_url: ' + fixture.baseUrl, 'auth_key: "' + credential.token + '"',
    "socket_path: '" + pipe + "'", 'request_timeout_ms: 15000', '',
  ].join('\n'));
  setPrivateFileAcl(shimConfig);
  const shim = spawnTracked(shimBin, ['--config', shimConfig]);
  await waitForOutput(shim, 'listening on ' + pipe);
  const listed = runChecked(resolve(openSshDir, 'ssh-add.exe'), ['-L'], {env:{SSH_AUTH_SOCK:pipe}});
  if (listed.status !== 0 || listed.stdout.trim().split(/\r?\n/).length !== keys.length ||
      !keys.every(key => listed.stdout.includes(key.public_key))) fail('mixed agent list mismatch');

  const host = join(tempDir, 'host');
  const keygen = runChecked(resolve(openSshDir, 'ssh-keygen.exe'), ['-q', '-t', 'ed25519', '-f', host, '-N', '']);
  if (keygen.status !== 0) fail('synthetic host key generation failed');
  const port = await freePort();
  const path = name => join(tempDir, name).replaceAll('\\', '/');
  const authorized = path('authorized_keys');
  writeFileSync(authorized, keys[1].public_key + '\n');
  writeFileSync(path('known_hosts'), '[127.0.0.1]:' + port + ' ' + readFileSync(host + '.pub', 'utf8'));
  writeFileSync(path('sshd_config'), [
    'Port ' + port, 'ListenAddress 127.0.0.1', 'HostKey "' + path('host') + '"',
    'PidFile "' + path('sshd.pid') + '"', 'AuthorizedKeysFile "' + authorized + '"',
    'PubkeyAuthentication yes', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no',
    'UseDNS no', 'StrictModes no', 'DisableForwarding yes', '',
  ].join('\n'));
  spawnTracked(resolve(openSshDir, 'sshd.exe'), ['-D', '-e', '-f', path('sshd_config')]);
  await waitPort(port);
  writeFileSync(path('ssh_config'), [
    'Host mixed', '  HostName 127.0.0.1', '  Port ' + port, '  User ' + process.env.USERNAME,
    '  IdentityAgent ' + pipe.replaceAll('\\', '\\\\'), '  IdentityFile none',
    '  PreferredAuthentications publickey', '  BatchMode yes', '  StrictHostKeyChecking yes',
    '  UserKnownHostsFile "' + path('known_hosts') + '"', '',
  ].join('\n'));
  const login = algorithm => runChecked(resolve(openSshDir, 'ssh.exe'), [
    '-vvv', '-F', path('ssh_config'), '-o', 'PubkeyAcceptedAlgorithms=' + algorithm,
    'mixed', 'echo mixed-ok',
  ], {env:{HOME:tempDir, USERPROFILE:tempDir}, timeout:30000});
  const rejected = login('rsa-sha2-512');
  if (rejected.status !== 255 || !rejected.stderr.includes('Offering public key') ||
      !rejected.stderr.includes('Permission denied') || rejected.stderr.includes('sign_and_send_pubkey')) {
    fail('unexpected RSA preflight result');
  }
  writeFileSync(authorized, keys.map(key => key.public_key + '\n').join(''));
  for (const algorithm of ['rsa-sha2-256', 'rsa-sha2-512', 'ssh-ed25519', 'ecdsa-sha2-nistp256']) {
    const result = login(algorithm);
    if (result.status !== 0 || !result.stdout.includes('mixed-ok') ||
        !result.stderr.includes('signing using ' + algorithm)) {
      fail('mixed agent login failed for ' + algorithm + ' exit ' + result.status);
    }
    log('mixed agent signed and logged in using ' + algorithm);
  }
}

async function main() {
  try {
    if (process.argv[2] === '--vault-only') {
      await vaultOnly();
    } else {
      if (!isWindows) {
        fail('native OpenSSH E2E evidence for Linux/macOS is not implemented in this harness revision; refusing to report a pass');
      }
      if (process.argv[2] === '--managed-rsa') await managedRsaLogin();
      else await t015_native_openssh_login_and_ssh_add();
    }
    log('PASS');
  } catch (error) {
    process.stderr.write(`[native-e2e] FAILED: ${error.message}\n`);
    process.exitCode = 1;
  } finally {
    await cleanup();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
