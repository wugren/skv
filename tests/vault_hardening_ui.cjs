const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const asset = name => fs.readFileSync(path.join(__dirname, '../src/skv-server/console', name), 'utf8');

async function policy() {
  // Expose the separate byte check to this unit test without changing the shipped module.
  // A data URL has no base directory for the console's relative import.
  const {pathToFileURL} = require('node:url');
  const locale = pathToFileURL(path.join(__dirname, '../src/skv-server/console/i18n.js'));
  globalThis.document = {documentElement: {}};
  const code = asset('ui.js').replace("'./i18n.js'", JSON.stringify(locale.href)) + '\nexport {checkVaultPassphrase};';
  const {validateNewPassphrase: valid, checkVaultPassphrase} =
    await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
  for (const [label, value, expected] of [
    ['nine', 'Ab1!12345', false], ['ten', 'Ab1!123456', true],
    ['upper', 'ab1!123456', false], ['lower', 'AB1!123456', false],
    ['digit', 'Abc!abcdef', false], ['punctuation', 'Ab12123456', false],
    ['space', 'Ab1 123456', false], ['tab', 'Ab1\t123456', false],
    ['fullwidth punctuation', 'Ab1！123456', false], ['fullwidth digit', 'Ab１!abcdef', false],
    ['astral nine', 'Ab1!1234😀', false], ['astral ten', 'Ab1!12345😀', true],
    ['untrimmed', ' Ab1!1234 ', true], ['decomposed', 'Ab1!1234e\u0301', true],
  ]) assert.equal(valid(value), expected, label);
  for (let n = 0; n <= 127; n++) {
    const ch = String.fromCharCode(n);
    assert.equal(valid('Ab1234567' + ch), n > 32 && n < 127 && !/[A-Za-z0-9]/.test(ch), 'ASCII ' + n);
  }
  const full = 'Ab1!' + '界'.repeat(340);
  assert.equal(Buffer.byteLength(full), 1024);
  assert.doesNotThrow(() => checkVaultPassphrase(full));
  assert.throws(() => checkVaultPassphrase(full + 'a'), /1024/);
  assert.ok(valid(full + 'a'), 'backup strength has no vault byte limit');
  assert.doesNotThrow(() => checkVaultPassphrase('x'), 'legacy confirmation');
  console.log('T-007 console passphrase boundaries passed');
}

// The real forms, transfer serialization, status handling and download run in Chromium.
// Only the session, list response and secure channel endpoint are simulated.
const current = ' Demo1!界😀 ';
const backup = 'Demo2@界😀ab';
const session = `
session = {access: 'demo'};
window.calls = [];
api = async () => {
  if (!window.ready) throw Object.assign(Error('locked'), {status:423, state:'uninitialized'});
  const keys = [{key_id:'demo', alias:'demo', algorithm:'ssh-ed25519'}];
  return {keys, summary:{total:1, by_algorithm:{'ssh-ed25519':1}, expired:0, without_expiry:1}};
};
`;
const channel = `
export class SecureChannel {
  async connect() {}
  async request(op, value) {
    window.calls.push(op);
    if (op !== 'vault.initialize' || value !== ${JSON.stringify(current)}) throw Error('invalid request');
    if (window.calls.length === 1) return {status:503, data:{code:'MEMORY_PROTECTION_FAILED'}};
    window.ready = true;
    return {status:200, data:{state:'unlocked'}};
  }
  async transfer(op, text, body) {
    window.calls.push(op);
    const data = JSON.parse(text);
    if (op !== 'vault.backup.v2' || body?.length || Object.keys(data).length !== 2 ||
        data.backup_passphrase !== ${JSON.stringify(backup)}) throw Error('invalid transfer');
    if (data.passphrase === 'wrong') return {status:400};
    if (data.passphrase !== ${JSON.stringify(current)}) throw Error('invalid confirmation');
    if (window.throttle) return {status:429};
    await new Promise(resolve => { window.release = resolve; });
    return {status:200, data:new TextEncoder().encode('SKVX-demo')};
  }
}
`;

async function interaction() {
  const {chromium} = require('playwright-core');
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    const page = await browser.newPage({locale: 'zh-CN'});
    page.setDefaultTimeout(6000);
    let downloads = 0;
    let errors = 0;
    page.on('download', () => downloads++);
    page.on('pageerror', () => errors++);
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      const js = body => route.fulfill({contentType:'application/javascript; charset=utf-8', body});
      switch (url.pathname) {
        case '/': return route.fulfill({contentType:'text/html; charset=utf-8', body:`
          <!doctype html><link rel="stylesheet" href="/console.css">
          <main></main><div id="notice" popover="manual" hidden></div>
          <script type="module">
            import {keys} from './keys.js';
            keys(document.querySelector('main'), new URLSearchParams());
          </script>`});
        case '/console.css': return route.fulfill({contentType:'text/css', body:asset('console.css')});
        case '/keys.js': return js(asset('keys.js'));
        case '/i18n.js': return js(asset('i18n.js'));
        case '/ui.js': return js(asset('ui.js') + session);
        case '/wasm/secure-channel.js': return js(channel);
        default: return route.abort();
      }
    });
    await page.goto('http://127.0.0.1/');
    const init = page.locator('form[data-vault-unlock]');
    const dialog = page.getByRole('dialog', {name:'备份密钥库'});
    const submit = form => form.locator('[type=submit]').click();
    const message = (form, pattern) => form.getByRole('alert').filter({hasText:pattern}).waitFor();
    const inputs = form => form.locator('input[type=password]');
    const calls = () => page.evaluate(() => window.calls);
    async function initialize(value) {
      await init.locator('[name=passphrase]').fill(value);
      await init.locator('[name=confirm]').fill(value);
      await submit(init);
    }
    assert.match(await init.innerText(), /至少 10 个字符/);
    await initialize('weak');
    await message(init, /至少 10 个字符/);
    assert.deepEqual(await calls(), []);
    await initialize(current);
    await message(init, /内存保护失败/);
    assert.ok(await inputs(init).evaluateAll(nodes => nodes.every(n => !n.value)));
    await initialize(current);
    await page.locator('tbody tr').waitFor();
    assert.deepEqual(await calls(), ['vault.initialize', 'vault.initialize']);

    const open = () => page.locator('[data-backup]').click();
    async function fill(original = current, value = backup, confirm = value) {
      await dialog.getByLabel('密钥库解锁口令').fill(original);
      await dialog.getByLabel('新备份口令').fill(value);
      await dialog.getByLabel('确认备份口令').fill(confirm);
    }
    await open();
    assert.match(await dialog.innerText(), /新备份口令至少 10 个字符/);
    await fill();
    const fields = await inputs(dialog).elementHandles();
    assert.equal(fields.length, 3);
    await page.keyboard.press('Escape');
    await page.locator('dialog[data-transfer=backup]').waitFor({state:'detached'});
    for (const field of fields) assert.ok(await field.evaluate(node => !node.value));
    await open();
    for (const [args, reason, count] of [
      [[current, 'weak'], /至少 10 个字符/, 2],
      [[current, backup, 'different'], /不一致/, 2],
      [['wrong'], /检查密钥库解锁口令/, 3],
      [[], /尝试次数/, 4],
    ]) {
      await page.evaluate(enabled => { window.throttle = enabled; }, count === 4);
      await fill(...args);
      await submit(dialog);
      await message(dialog, reason);
      assert.ok(await inputs(dialog).evaluateAll(nodes => nodes.length === 3 && nodes.every(n => !n.value)));
      assert.equal((await calls()).length, count);
      assert.equal(downloads, 0);
    }
    await page.evaluate(() => { window.throttle = false; });
    await fill();
    await submit(dialog);
    await page.waitForFunction(() => Boolean(window.release));
    assert.ok(await dialog.locator('[type=submit]').isDisabled());
    await dialog.locator('form').dispatchEvent('submit');
    assert.ok(await dialog.locator('[type=submit]').isDisabled());
    const download = page.waitForEvent('download');
    await page.evaluate(() => window.release());
    const file = await download;
    assert.equal(file.suggestedFilename(), 'vault-backup.skvx');
    assert.equal(fs.readFileSync(await file.path(), 'utf8'), 'SKVX-demo');
    await dialog.waitFor({state:'hidden'});
    assert.deepEqual((await calls()).slice(2), Array(3).fill('vault.backup.v2'));
    assert.equal(downloads, 1);
    assert.equal(errors, 0);
    console.log('T-009 console initialization, backup and failure paths passed');
  } finally {
    await browser.close();
  }
}

(process.argv.includes('--unit') ? policy() : interaction()).catch(error => {
  console.error(error);
  process.exitCode = 1;
});
