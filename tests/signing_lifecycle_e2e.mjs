// Windows, Node 24 and OpenSSH Client. From the repository root:
// python scripts/package.py --assets-only
// cargo build --manifest-path src/Cargo.toml --locked --release -p skv-server -p skv-shim --bins
// node --test --test-reporter=tap tests/signing_lifecycle_e2e.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { accessSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { SecureChannel } from '../src/skv-server/console/wasm/secure-channel.js';
import {
  adminLogin, agentExchange, agentSignRequest, cleanup, freePort, httpJson, loginData,
  readSshString, setPrivateFileAcl, spawnTracked, stopProcess, verifyEd25519Blob, waitForOutput,
} from './agent_native_e2e.mjs';
import { bindFrame } from './buckyos_shim.mjs';

assert.equal(process.platform, 'win32', 'these E2E cases use Windows named pipes');
const bin = fileURLToPath(new URL('../src/target/release/', import.meta.url));
const wasm = readFileSync(new URL('../src/skv-server/console/wasm/tls_bg.wasm', import.meta.url));
const list = Buffer.from([11]);
const failure = Buffer.from([5]);

async function start(name, dir, ready, config) {
  const exe = join(bin, name + '.exe');
  accessSync(exe);
  const path = join(dir, 'config.yaml');
  if (config !== undefined) {
    writeFileSync(path, '', { flag: 'wx' });
    setPrivateFileAcl(path);
    writeFileSync(path, config);
  }

  // Do not inherit a platform deployment or write to the user's shim logs.
  const env = { APPDATA: dir, USERPROFILE: dir, HOME: dir };
  for (const key of Object.keys(process.env)) {
    if (/^(BUCKYOS_|SKV_|app_instance_config)/i.test(key)) env[key] = undefined;
  }
  const child = spawnTracked(exe, ['--config', path], { cwd: dir, env });
  await waitForOutput(child, ready).catch(() => {
    throw new Error('test process did not become ready: ' + ready);
  });
  return child;
}

async function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'skv-signing-'));
  t.after(async () => {
    await cleanup();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  const port = await freePort();
  const base = 'http://127.0.0.1:' + port;
  const ready = 'Listening on ' + base;
  const accounts = ['alice', 'bob'].map(username => ({
    username, password: randomBytes(24).toString('hex'),
  }));
  let server = await start('skv-server', dir, ready, JSON.stringify({
    port, accounts, login_rate_limit: { window_seconds: 60, max_attempts: 10 },
    vault: { kdf: { memory_mib: 1 } },
  }));

  async function provision({ username, password }) {
    const passphrase = 'E2e-' + randomBytes(24).toString('hex');
    let auth = await adminLogin(base, username, password);
    async function admin(route, method = 'GET', body) {
      const { status, json } = await httpJson(base + '/api/admin/v1/' + route, {
        token: auth.token, method, body,
      });
      assert.equal(status, 200, route + ' HTTP ' + status);
      assert.ok(json && !json.error, route);
      return json.result ?? json;
    }
    async function vault(operation) {
      const channel = new SecureChannel({
        ...auth, wasm, url: 'ws://127.0.0.1:' + port + '/api/admin/v1/secure-channel',
      });
      try {
        const { status, data } = await channel.request(operation, passphrase);
        assert.equal(status, 200, operation);
        assert.equal(data.state, 'unlocked');
      } finally {
        channel.close();
      }
    }
    await vault('vault.initialize');
    const create = comment => admin('keys', 'POST', { algorithm: 'ssh-ed25519', comment });
    const key = await create(username + '-allowed');
    const issued = await admin('client-credentials', 'POST', {
      label: username, environment: 'development', scopes: ['list_keys', 'sign'],
      allowed_keys: [key.key_id],
    });
    const pipe = '\\\\.\\pipe\\skv-test-' + randomBytes(12).toString('hex');
    const home = join(dir, username);
    mkdirSync(home);
    await start('skv-shim', home, 'listening on ' + pipe, [
      'server_url: ' + base, 'auth_key: ' + JSON.stringify(issued.token),
      "socket_path: '" + pipe + "'", '',
    ].join('\n'));
    return {
      pipe, admin, create, vault, keyId: key.key_id, akId: issued.ak_id, clientId: issued.client_id,
      blob: Buffer.from(key.public_key.split(/\s+/)[1], 'base64'),
      async login() { auth = await adminLogin(base, username, password); },
    };
  }
  const alice = await provision(accounts[0]);
  const bob = await provision(accounts[1]);
  assert.ok(!alice.blob.equals(bob.blob), 'expected distinct personal keys');
  return {
    alice, bob,
    async restart() {
      await stopProcess(server);
      server = await start('skv-server', dir, ready);
      await alice.login();
      await bob.login();
    },
  };
}

function request(blob) {
  const session = randomBytes(32);
  const data = loginData(session, 'synthetic-user', blob);
  const sign = agentSignRequest(blob, data);
  return { data, bind: bindFrame(session), sign };
}

async function boundSign(user, blob = user.blob) {
  const { data, bind, sign } = request(blob);
  const [bound, reply] = await agentExchange(user.pipe, [bind, sign]);
  assert.deepEqual(bound, Buffer.from([6]), 'session binding must succeed before signing');
  return { data, reply };
}

async function verifyLogin(user) {
  const { data, reply } = await boundSign(user);
  assert.equal(reply[0], 14, 'expected SSH_AGENT_SIGN_RESPONSE');
  const signature = readSshString(reply, 1);
  assert.equal(signature.next, reply.length);
  assert.ok(verifyEd25519Blob(user.blob, data, signature.value), 'invalid login signature');
}

async function logs(user) {
  const now = Date.now();
  return (await user.admin('sign-logs?from_ms=' + (now - 600000) + '&to_ms=' + (now + 60000))).entries;
}

async function checkAudit(user, action, kind, hex) {
  const { entries } = await user.admin('audit-events?limit=100&action=' + action);
  const object = kind + ':' + Buffer.from(hex, 'hex').toString('base64url');
  assert.ok(entries.some(row => row.action === action && row.object === object), action);
}

test('lists_only_authorized_keys', async t => {
  const { alice, bob } = await fixture(t);
  for (const user of [alice, bob]) {
    await user.create('not-granted');
    const result = spawnSync(join(process.env.SystemRoot, 'System32/OpenSSH/ssh-add.exe'), ['-L'], {
      env: { ...process.env, SSH_AUTH_SOCK: user.pipe }, encoding: 'utf8', timeout: 15000,
    });
    assert.equal(result.status, 0, 'ssh-add -L failed');
    const lines = result.stdout.trim().split(/\r?\n/);
    assert.equal(lines.length, 1);
    assert.deepEqual(lines[0].split(/\s+/).slice(0, 2), ['ssh-ed25519', user.blob.toString('base64')]);
  }
});

test('bound_signatures_and_personal_logs', async t => {
  const { alice, bob } = await fixture(t);
  await verifyLogin(alice);
  await verifyLogin(bob);
  for (const user of [alice, bob]) {
    const rows = await logs(user);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].client_id, user.clientId);
    assert.equal(rows[0].key_id, user.keyId);
    assert.equal(rows[0].outcome, 'success');
    assert.equal(rows[0].signing_mode, 'bound');
    await checkAudit(user, 'sign_succeeded', 'key', user.keyId);
  }
});

test('denies_unbound_and_foreign_keys', async t => {
  const { alice, bob } = await fixture(t);
  await verifyLogin(bob);
  assert.deepEqual(await agentExchange(alice.pipe, [request(alice.blob).sign]), [failure]);
  assert.deepEqual((await boundSign(alice, bob.blob)).reply, failure);
  await verifyLogin(alice);
});

test('restart_locks_each_vault_until_personal_unlock', async t => {
  const { alice, bob, restart } = await fixture(t);
  await restart();
  for (const user of [alice, bob]) {
    assert.equal((await user.admin('vault/state')).state, 'locked');
    assert.deepEqual(await agentExchange(user.pipe, [list]), [failure]);
    assert.deepEqual((await boundSign(user)).reply, failure);
    const rows = await logs(user);
    assert.equal(rows.length, 2);
    for (const mode of [null, 'bound']) {
      assert.ok(rows.some(row => row.client_id === user.clientId && row.signing_mode === mode &&
        row.outcome === 'error' && row.reason_code === 'vault_locked'), 'expected locked Vault log');
    }
  }
  await alice.vault('vault.unlock');
  await verifyLogin(alice);
  assert.equal((await bob.admin('vault/state')).state, 'locked');
  assert.deepEqual((await boundSign(bob)).reply, failure);
});

test('revocation_stops_only_the_revoked_shim', async t => {
  const { alice, bob } = await fixture(t);
  await verifyLogin(alice);
  await verifyLogin(bob);
  const { bind, sign } = request(alice.blob);
  const [, signed, listed] = await agentExchange(alice.pipe, [bind, sign, list], async bound => {
    assert.deepEqual(bound, Buffer.from([6]), 'establish a valid binding before revocation');
    await alice.admin('client-credentials/' + alice.akId + '/revoke', 'POST');
  });
  assert.deepEqual(signed, failure, 'the existing binding must stop working immediately');
  assert.deepEqual(listed, failure);
  await checkAudit(alice, 'credential_revoked', 'credential', alice.akId);
  await verifyLogin(bob);
});
