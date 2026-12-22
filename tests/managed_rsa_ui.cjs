// Exercise the deployed console modules against an in-memory API in Chromium.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright-core');

const rsaId = 'a'.repeat(32);
const fixture = `
// Private-key dialogs inspect the session deadline even before submission.
const deadline = b64url(encoder.encode(JSON.stringify({exp: Math.floor(Date.now() / 1000) + 300})));
session = {access: 'demo.' + deadline + '.demo'};
const managed = [{key_id: 'b'.repeat(32), alias: 'existing', algorithm: 'ssh-ed25519'}];
api = async (path, options = {}) => {
  const url = new URL(path, location.href);
  if (url.pathname === '/client-credentials') {
    return {credentials: [], summary: {total: 0, by_environment: {}, by_status: {}}};
  }
  if (location.search === '?locked') throw Object.assign(Error('locked'), {status: 423, state: 'locked'});
  if (path === '/keys' && options.method === 'POST') {
    const {algorithm, comment} = options.body;
    if (algorithm !== 'ssh-rsa' || comment !== 'Demo RSA') throw Error('unexpected creation request');
    const row = {key_id: '${rsaId}', algorithm, comment, alias: 'demo-rsa',
      fingerprint: 'SHA256:synthetic', public_key: 'ssh-rsa synthetic'};
    managed.push(row);
    return row;
  }
  if (path === '/keys/${rsaId}') return managed.find(key => key.key_id === '${rsaId}');
  if (url.pathname !== '/keys' || options.method) throw Error('unexpected request');
  const algorithm = url.searchParams.get('algorithm');
  const keys = managed.filter(key => !algorithm || key.algorithm === algorithm);
  return {keys, summary: {total: managed.length, expired: 0, without_expiry: managed.length,
    by_algorithm: {'ssh-ed25519': 1, 'ecdsa-sha2-nistp256': 0, 'ssh-rsa': managed.length - 1}}};
};
`;

async function run() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    const page = await browser.newPage({locale: 'zh-CN'});
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/') return route.fulfill({contentType: 'text/html; charset=utf-8', body: `
        <main id="keys"></main><section id="clients"></section>
        <div id="notice" popover="manual" hidden></div>
        <script type="module">
          import {keys} from './keys.js';
          import {clients} from './clients.js';
          keys(document.querySelector('#keys'), new URLSearchParams());
          clients(document.querySelector('#clients'), new URLSearchParams());
        </script>`});
      if (!['/i18n.js', '/keys.js', '/clients.js', '/ui.js'].includes(path)) return route.abort();
      const body = fs.readFileSync('src/skv-server/console' + path, 'utf8');
      return route.fulfill({contentType: 'application/javascript; charset=utf-8',
        body: body + (path === '/ui.js' ? fixture : '')});
    });
    await page.goto('http://127.0.0.1/');
    const list = page.locator('#keys');
    const dialog = page.getByRole('dialog');
    const rsaCount = list.locator('.stat').filter({hasText: 'RSA'}).locator('strong');
    assert.equal(await rsaCount.innerText(), '0');
    await list.locator('[data-generate]').click();
    assert.match(await dialog.innerText(), /RSA 固定为 3072 位/);
    const algorithm = dialog.locator('[name=algorithm]');
    assert.equal(await algorithm.inputValue(), 'ssh-ed25519');
    await algorithm.selectOption({label: 'RSA'});
    await dialog.locator('[name=comment]').fill('Demo RSA');
    await dialog.locator('[type=submit]').click();
    await list.locator('tbody tr').nth(1).waitFor();
    assert.equal(await rsaCount.innerText(), '1');
    await list.locator('.filters [name=algorithm]').selectOption({label: 'RSA'});
    await list.getByRole('button', {name: '查询'}).click();
    await list.locator('tbody tr').nth(1).waitFor({state: 'detached'});
    assert.deepEqual(await list.locator('tbody strong').allTextContents(), ['Demo RSA']);
    assert.match(await list.locator('tbody').innerText(), /ssh-rsa/);
    await list.locator('[data-detail]').click();
    assert.match(await dialog.innerText(), /SHA256:synthetic/);
    assert.equal(await dialog.locator('textarea[readonly]').inputValue(), 'ssh-rsa synthetic');
    await dialog.locator('[data-view-private]').click();
    await page.locator('dialog[data-transfer="key.private_view"] [name=passphrase][required]').waitFor();
    await page.keyboard.press('Escape');
    await page.getByRole('dialog', {name: '密钥详情'}).locator('footer .close').click();
    await list.locator('[data-import]').click();
    assert.match(await dialog.innerText(), /未加密的 OpenSSH[\s\S]*RSA（2048、3072 或 4096 位）/);
    assert.equal(await dialog.locator('[name=passphrase][required]').count(), 1);
    await page.keyboard.press('Escape');

    await page.locator('[data-issue]').click();
    await dialog.locator('[data-load]').click();
    const choices = dialog.locator('[data-keys]');
    await choices.waitFor();
    assert.match(await choices.locator(`option[value="${rsaId}"]`).textContent(), /Demo RSA/);
    await choices.selectOption(rsaId);
    assert.equal(await dialog.locator('[name=allowed_keys]').inputValue(), rsaId);
    await page.keyboard.press('Escape');

    await page.goto('http://127.0.0.1/?locked');
    await list.locator('[data-vault-unlock]').waitFor();
    assert.equal(await list.locator('tbody tr').count(), 0);
    await list.locator('[data-import]').click();
    await page.getByRole('dialog', {name: '解锁密钥库'}).waitFor();
    assert.equal(await dialog.locator('[name=private_key]').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
