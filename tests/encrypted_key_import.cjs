// Synthetic OpenSSH keys only. Never include input values in failure messages.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {tmpdir} = require('node:os');
const {pathToFileURL} = require('node:url');
const {generateKeyPairSync, randomBytes} = require('node:crypto');
const source = randomBytes(18).toString('hex');
const vault = 'Temporary1!vault';
const dir = fs.mkdtempSync(path.join(tmpdir(), 'skv-import-'));
const assets = path.resolve('src/skv-server/console');
const encode = text => new TextEncoder().encode(text);
let wasm;

function key(type, bits, pass = source, cipher = 'aes256-ctr') {
  const name = path.join(dir, randomBytes(6).toString('hex'));
  const args = ['-q', '-t', type, '-N', pass, '-f', name, '-a', '4', '-Z', cipher];
  if (bits) args.push('-b', String(bits));
  const result = require('node:child_process').spawnSync('ssh-keygen', args);
  assert.equal(result.status, 0, 'could not generate synthetic key');
  return {
    text: fs.readFileSync(name, 'utf8'),
    publicKey: fs.readFileSync(name + '.pub', 'utf8').trim().split(' ').slice(0, 2).join(' '),
  };
}

function writePrivate(file, bytes) {
  fs.writeFileSync(file, bytes, {mode: 0o600});
  bytes.fill(0);
  if (process.platform === 'win32') {
    execFileSync('icacls', [file, '/inheritance:r', '/grant:r', process.env.USERNAME + ':F']);
  }
}

function shortP256() {
  // Require a 31-byte positive mpint with no sign padding, not an arbitrary P-256 sample.
  let privateKey;
  for (;;) {
    ({privateKey} = generateKeyPairSync('ec', {namedCurve: 'prime256v1'}));
    const d = Buffer.from(privateKey.export({format: 'jwk'}).d, 'base64url');
    const short = d[0] === 0 && d[1] > 0 && d[1] < 128;
    d.fill(0);
    if (short) break;
  }
  const file = path.join(dir, 'short-p256');
  writePrivate(file, Buffer.from(privateKey.export({type: 'sec1', format: 'pem'})));
  const publicKey = execFileSync('ssh-keygen', ['-y', '-P', '', '-f', file], {encoding: 'utf8'}).trim();
  const convert = require('node:child_process').spawnSync('ssh-keygen',
    ['-p', '-P', '', '-N', source, '-o', '-a', '4', '-f', file]);
  assert.equal(convert.status, 0, 'could not encrypt synthetic P-256 key');
  return {text: fs.readFileSync(file, 'utf8'), publicKey};
}

function excessiveRounds(text) {
  const binary = Buffer.from(text.split(/\r?\n/).slice(1, -2).join(''), 'base64');
  const offset = binary.indexOf('bcrypt') + 6 + 4 + 4 + 16;
  assert.equal(binary.readUInt32BE(offset), 4);
  binary.writeUInt32BE(257, offset);
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n' +
    binary.toString('base64').match(/.{1,70}/g).join('\n') + '\n-----END OPENSSH PRIVATE KEY-----\n';
}

async function build() {
  execFileSync('python', ['src/tls-wasm/build.py'], {stdio: 'inherit'});
  for (const file of ['tls.js', 'tls_bg.wasm', 'secure-channel.js']) {
    const from = path.join('src/tls-wasm/pkg', file);
    const to = path.join(assets, 'wasm', file);
    if (!fs.existsSync(to) || !fs.readFileSync(from).equals(fs.readFileSync(to))) fs.copyFileSync(from, to);
  }
  wasm = await import('../src/skv-server/console/wasm/tls.js');
  wasm.initSync({module: fs.readFileSync(path.join(assets, 'wasm/tls_bg.wasm'))});
}

async function unit() {
  global.document = {documentElement: {}};
  const code = fs.readFileSync(path.join(assets, 'keys.js'), 'utf8')
    .replaceAll("from './", "from '" + pathToFileURL(assets).href + '/') + '\nexport {encryptedPrivateKey};';
  const {encryptedPrivateKey} = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
  for (const [type, bits] of [['ed25519'], ['ecdsa', 256], ['rsa', 2048], ['rsa', 3072], ['rsa', 4096]]) {
    const input = type === 'ecdsa' ? shortP256() : key(type, bits);
    assert.ok(encryptedPrivateKey(encode(input.text)));
    assert.ok(wasm.supportedOpenSsh(encode(input.text)));
    const bytes = wasm.decryptOpenSsh(encode(input.text), encode(source));
    assert.ok(!encryptedPrivateKey(bytes));
    if (type === 'ecdsa') {
      const raw = Buffer.from(new TextDecoder().decode(bytes).split(/\r?\n/).slice(1, -2).join(''), 'base64');
      const point = Buffer.from(input.publicKey.split(' ')[1], 'base64');
      // The second copy of the public fields is immediately followed by the private mpint.
      assert.equal(raw.readUInt32BE(raw.lastIndexOf(point) + point.length), 31);
      raw.fill(0);
    }
    const file = path.join(dir, 'converted');
    writePrivate(file, bytes);
    const pub = execFileSync('ssh-keygen', ['-y', '-P', '', '-f', file], {encoding: 'utf8'});
    assert.ok(pub.trim().split(' ').slice(0, 2).join(' ') === input.publicKey);
  }
  console.log('T-001 supported keys and public identity passed');
  const text = key('ed25519').text;
  for (const [input, pass = source, reason] of [
    [text, ''], [text, 'incorrect'], [text.slice(0, -50)], ['x'.repeat(16385)],
    [excessiveRounds(text), source, 'unsupported'], [key('ed25519', null, source, 'aes128-ctr').text, source, 'unsupported'],
    [key('ecdsa', 384).text, source, 'unsupported'], [key('rsa', 1024).text, source, 'unsupported'],
  ]) {
    if (reason) assert.ok(!wasm.supportedOpenSsh(encode(input)));
    let denied = false;
    try { wasm.decryptOpenSsh(encode(input), encode(pass)); }
    catch (error) { denied = error === (reason ?? null); }
    assert.ok(denied, 'unexpected decryption outcome');
  }
  console.log('T-002 invalid and excessive inputs rejected');
}

async function dv() {
  execFileSync('cargo', ['build', '--locked', '--release', '--manifest-path', 'src/Cargo.toml', '-p', 'skv-server', '--bin', 'skv-server'], {stdio: 'inherit'});
  const executable = path.resolve('src/target/release', process.platform === 'win32' ? 'skv-server.exe' : 'skv-server');
  const {startVaultServer, cleanup} = await import('./agent_native_e2e.mjs');
  const {SecureChannel} = await import('../src/skv-server/console/wasm/secure-channel.js');
  const {chromium} = require('playwright-core');
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  const input = shortP256();
  const plain = key('ecdsa', 256, '');
  try {
    const fixture = await startVaultServer('data', executable);
    const loginSecond = Math.floor(Date.now() / 1000);
    const init = new SecureChannel(fixture.options);
    assert.equal((await init.request('vault.initialize', vault)).status, 200);
    init.close();
    const page = await browser.newPage({locale: 'zh-CN'});
    page.setDefaultTimeout(10000);
    let leaked = false;
    page.on('console', msg => { leaked ||= msg.text().includes(source); });
    await page.goto(fixture.baseUrl);
    await page.fill('#user', 'e2e-admin');
    await page.fill('#password', 'synthetic-admin-password');
    // The fixture has just authenticated the same user using a timestamped proof.
    await page.waitForFunction(previous => Math.floor(Date.now() / 1000) > previous, loginSecond);
    await page.click('#login .abtn');
    await page.locator('#auth[hidden], #login-error:not(:empty)').waitFor({state: 'attached'});
    assert.equal(await page.locator('#login-error').textContent(), '');
    await page.click('a[href="#keys"]');
    await page.evaluate(async secret => {
      const {SecureChannel} = await import('/console/wasm/secure-channel.js');
      const original = SecureChannel.prototype.transfer;
      window.imports = 0;
      window.leak = false;
      SecureChannel.prototype.transfer = function(op, meta, bytes, ...rest) {
        if (op === 'key.import') {
          window.imports++;
          window.leak ||= meta.includes(secret) || new TextDecoder().decode(bytes).includes(secret)
            || Object.keys(JSON.parse(meta)).some(name => name !== 'passphrase');
        }
        return original.call(this, op, meta, bytes, ...rest);
      };
    }, source);
    const modal = page.locator('dialog[open][data-transfer="key.import"]');
    const password = modal.locator('[name=key_password]');
    const file = modal.locator('[name=file]');
    const text = modal.locator('[name=private_key]');
    const submit = modal.locator('[type=submit]');
    const upload = (data = input.text) => file.setInputFiles({name: 'test-key', mimeType: 'text/plain', buffer: Buffer.from(data)});
    const error = modal.locator('[role=alert]');
    const count = () => page.evaluate(() => window.imports);
    const records = async () => (await fixture.admin('/audit-events?limit=50&action=key_imported')).entries;
    const keys = async () => (await fixture.admin('/keys')).keys;
    async function send(pass = source, confirm = vault) {
      if (pass) await password.fill(pass);
      await modal.locator('[name=passphrase]').fill(confirm);
      await submit.click();
    }
    await page.click('[data-import]');
    await text.fill(excessiveRounds(input.text));
    await error.waitFor();
    assert.match(await error.innerText(), /256/);
    assert.ok(await password.isHidden() && await submit.isDisabled());
    await text.fill('');
    await upload(key('ed25519', null, source, 'aes128-ctr').text);
    await error.waitFor();
    assert.match(await error.innerText(), /AES-256-CTR/);
    assert.ok(await password.isHidden() && await submit.isDisabled());
    assert.equal(await count(), 0);
    await file.setInputFiles([]);
    await text.fill(input.text);
    await password.waitFor();
    await send(null);
    assert.ok(await password.evaluate(el => el.validity.valueMissing));
    await send('incorrect');
    await error.waitFor();
    assert.match(await error.innerText(), /私钥解密失败/);
    assert.equal(await count(), 0);
    await upload();
    await password.waitFor();
    await password.fill(source);
    await file.setInputFiles([]);
    await text.fill(plain.text);
    assert.ok(await password.isHidden());
    assert.ok(await password.inputValue() === '');
    await text.fill('');
    // Hold a file read across a change of input.
    await page.evaluate(() => {
      const read = Blob.prototype.arrayBuffer;
      Blob.prototype.arrayBuffer = function() {
        Blob.prototype.arrayBuffer = read;
        return new Promise(resolve => { window.finishRead = () => resolve(read.call(this)); });
      };
    });
    await upload();
    await page.waitForFunction(() => !!window.finishRead);
    await file.setInputFiles([]);
    await text.fill(plain.text);
    await page.evaluate(() => window.finishRead());
    await page.waitForTimeout(100);
    assert.ok(await password.isHidden());
    await text.fill(input.text);
    await password.waitFor();
    await page.route('**/key-decrypt.js', async route => {
      await new Promise(resolve => setTimeout(resolve, 250));
      await route.continue().catch(() => {});
    }, {times: 1});
    await send();
    await modal.locator('footer .close').click();
    await page.waitForTimeout(500);
    assert.equal(await count(), 0);
    assert.equal(await page.locator('[name=key_password]').count(), 0);
    console.log('T-004 switched input and cancelled worker passed');
    await page.click('[data-import]');
    await upload();
    await send(source, 'wrong vault');
    await error.waitFor();
    assert.match(await error.innerText(), /解锁口令/);
    assert.equal((await keys()).length, 0);
    assert.equal((await records()).length, 0);
    await upload();
    await send();
    const skip = page.getByRole('button', {name: '跳过', exact: true});
    await skip.click();
    assert.equal((await keys())[0].public_key, input.publicKey);
    assert.equal((await records()).length, 1);
    assert.equal(await count(), 2);
    assert.ok(!await page.evaluate(() => window.leak));
    assert.ok(!await page.evaluate(secret => JSON.stringify([localStorage, sessionStorage]).includes(secret), source));
    console.log('T-005 encrypted import and publish prompt passed');
    await page.click('[data-import]');
    await text.fill(input.text);
    await send();
    await error.waitFor();
    assert.match(await error.innerText(), /密钥已存在/);
    assert.equal((await keys()).length, 1);
    assert.equal((await records()).length, 1);
    await text.fill(plain.text);
    assert.ok(await password.isHidden());
    await send(null);
    await skip.click();
    assert.ok((await keys()).some(row => row.public_key === plain.publicKey));
    console.log('T-003 password requirement, rejection and plain import passed');
    await page.close();
    await fixture.stop();
    assert.ok(!leaked && !JSON.stringify(fixture.output).includes(source));
    for (const file of fs.readdirSync(fixture.directory, {recursive: true})) {
      const full = path.join(fixture.directory, file);
      if (fs.statSync(full).isFile()) assert.ok(!fs.readFileSync(full).includes(source));
    }
    const locked = await startVaultServer('data', executable);
    await locked.checkState('locked');
    const channel = new SecureChannel(locked.options);
    const bytes = wasm.decryptOpenSsh(encode(key('ed25519').text), encode(source));
    try {
      const denied = await channel.transfer('key.import', JSON.stringify({passphrase: vault}), bytes);
      assert.equal(denied.status, 423);
      assert.equal((await locked.admin('/audit-events?limit=50&action=key_imported')).entries.length, 2);
      assert.equal((await channel.request('vault.unlock', vault)).status, 200);
      assert.equal((await locked.admin('/keys')).keys.length, 2);
    } finally { bytes.fill(0); channel.close(); }
    console.log('T-006 vault password, duplicate and locked refusals passed');
  } finally {
    await browser.close();
    await cleanup();
  }
}

(async () => {
  try {
    await build();
    if (process.argv[2] === 'unit') await unit();
    else await dv();
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
})().catch(error => {
  console.error(String(error?.message ?? error).replaceAll(source, '[redacted]').slice(0, 500));
  process.exitCode = 1;
});
