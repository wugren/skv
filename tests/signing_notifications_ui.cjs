// Exercise notification settings in the keys, clients and alarms console pages
// against an in-memory API in Chromium. No server or real credentials are used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

const consoleRoot = path.join(__dirname, '../src/skv-server/console');
const keyId = 'a'.repeat(32);
const akId = 'b'.repeat(32);
const clientId = 'c'.repeat(32);

const fixture = `
session = {access: 'fixture'};
window.calls = [];
window.failNextKeyPatch = 0;
window.channels = [
  {name: '值班 通知', kind: 'wecom', state: 'enabled'},
  {name: '备用通道', kind: 'feishu_lark', state: 'paused'},
];
window.key = {
  key_id: '${keyId}', alias: 'key-${keyId}', algorithm: 'ssh-ed25519',
  comment: 'Demo key', purpose: 'ops', fingerprint: 'SHA256:synthetic',
  public_key: 'ssh-ed25519 AAAAsynthetic', created_at: 1700000000,
  expires_at: null, expired: false, today_signatures: 2,
  notify_on_sign: false, notify_channels: [],
};
window.client = {
  ak_id: '${akId}', client_id: '${clientId}', label: 'Existing client',
  environment: 'development', issued_by: 'admin', issued_at: 1700000000,
  expires_at: null, rotated_at: null, revoked_at: null, status: 'active',
  expired: false, scopes: ['sign'], allowed_keys: [], all_keys: false,
  allowed_cidrs: [], device_id: null, rate_limit: null, last_used_at_ms: null,
  signatures: 0, denied: 0, notify_on_sign: true, notify_channels: ['值班 通知'],
};
window.loginSetting = {notify_on_login: false, notify_channels: []};
api = async (requestPath, opts = {}) => {
  window.calls.push([requestPath, opts]);
  const method = opts.method || 'GET';
  const url = new URL(requestPath, location.href);
  if (method === 'GET' && url.pathname === '/keys') {
    return {keys: [window.key], summary: {total: 1, expired: 0, without_expiry: 1,
      by_algorithm: {'ssh-ed25519': 1, 'ecdsa-sha2-nistp256': 0, 'ssh-rsa': 0}}, stats_available: false};
  }
  if (url.pathname === '/keys/${keyId}' && method === 'GET') return window.key;
  if (url.pathname === '/keys/${keyId}' && method === 'PATCH') {
    if (window.failNextKeyPatch) {
      const status = window.failNextKeyPatch;
      window.failNextKeyPatch = 0;
      throw Object.assign(new Error('locked'), {status, state: 'locked'});
    }
    window.key = {...window.key, ...opts.body};
    return window.key;
  }
  if (method === 'GET' && url.pathname === '/client-credentials') {
    return {credentials: [window.client], next_cursor: null, stats_available: false,
      summary: {total: 1, by_status: {active: 1, disabled: 0, expired: 0, revoked: 0},
        by_environment: {production: 0, staging: 0, development: 1},
        expiring_within_30_days: 0, without_expiry: 1}};
  }
  if (method === 'GET' && url.pathname === '/client-credentials/${akId}') return window.client;
  if (method === 'POST' && url.pathname === '/client-credentials') {
    window.client = {...window.client, label: opts.body.label,
      notify_on_sign: opts.body.notify_on_sign, notify_channels: opts.body.notify_channels};
    return {...window.client, token: 'skv_ak_token_fixture'};
  }
  if (method === 'PATCH' && url.pathname === '/client-credentials/${akId}') {
    window.client = {...window.client, ...opts.body};
    return window.client;
  }
  if (method === 'GET' && url.pathname === '/alarms/channels') {
    return {channels: window.channels, next_cursor: null,
      summary: {total: window.channels.length,
        enabled: window.channels.filter(c => c.state === 'enabled').length,
        paused: window.channels.filter(c => c.state === 'paused').length}};
  }
  if (method === 'GET' && url.pathname === '/alarms/admin-login-notification') {
    return window.loginSetting;
  }
  if (method === 'PATCH' && url.pathname === '/alarms/admin-login-notification') {
    window.loginSetting = {notify_on_login: opts.body.notify_on_login,
      notify_channels: opts.body.notify_channels};
    return window.loginSetting;
  }
  throw Error('unexpected request ' + method + ' ' + requestPath);
};
`;

const files = new Map([
  ['/keys.js', 'keys.js'],
  ['/clients.js', 'clients.js'],
  ['/alarms.js', 'alarms.js'],
  ['/ui.js', 'ui.js'],
  ['/i18n.js', 'i18n.js'],
  ['/locales/en.js', 'locales/en.js'],
  ['/console.css', 'console.css'],
]);

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.SKV_CHROME });
  try {
    const page = await browser.newPage({
      locale: 'zh-CN', timezoneId: 'UTC', reducedMotion: 'reduce', serviceWorkers: 'block',
    });
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'languages', { value: ['zh-CN'] });
    });
    page.setDefaultTimeout(6000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => {
      const requestUrl = new URL(route.request().url());
      if (route.request().isNavigationRequest()) {
        return route.fulfill({
          contentType: 'text/html; charset=utf-8',
          body: `<!doctype html><link rel="stylesheet" href="/console.css">
            <main id="keys"></main><section id="clients"></section><section id="alarms"></section>
            <div id="notice" popover="manual" hidden></div>
            <script type="module">
              import {keys} from './keys.js';
              import {clients} from './clients.js';
              import {alarms} from './alarms.js';
              keys(document.querySelector('#keys'), new URLSearchParams());
              clients(document.querySelector('#clients'), new URLSearchParams());
              alarms(document.querySelector('#alarms'), new URLSearchParams());
            </script>`,
        });
      }
      const file = files.get(requestUrl.pathname);
      if (!file) return route.abort();
      let body = fs.readFileSync(path.join(consoleRoot, file), 'utf8');
      if (file === 'ui.js') body += fixture;
      return route.fulfill({
        contentType: file.endsWith('.css') ? 'text/css' : 'application/javascript; charset=utf-8',
        body,
      });
    });
    await page.goto('http://127.0.0.1/');
    const keys = page.locator('#keys');
    const clients = page.locator('#clients');
    const alarms = page.locator('#alarms');
    await keys.locator('tbody tr').first().waitFor();
    await clients.locator('tbody tr').first().waitFor();
    await alarms.locator('[data-login-notify-body] form').waitFor();

    // Key detail shows notification settings; edit dialog submits PATCH with channels.
    await keys.locator('[data-detail]').click();
    let dialog = page.locator('dialog[open]');
    await dialog.getByText('密钥详情').waitFor();
    let text = await dialog.innerText();
    assert.match(text, /签名时发送通知/);
    assert.match(text, /已关闭/);
    assert.match(text, /通知通道/);
    await dialog.locator('[data-edit-notify]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('编辑签名通知').waitFor();
    await dialog.locator('[name=notify_on_sign]').check();
    await dialog.locator('[name=notify_channels][value="值班 通知"]').check();
    await dialog.getByRole('button', { name: '保存通知设置' }).click();
    await dialog.waitFor({ state: 'hidden' });
    const keyPatch = await page.evaluate(() =>
      window.calls.find(([requestPath, opts]) => opts.method === 'PATCH' && requestPath.startsWith('/keys/')));
    assert.equal(keyPatch[0], '/keys/' + keyId);
    assert.deepEqual(keyPatch[1].body, {notify_on_sign: true, notify_channels: ['值班 通知']});

    // A 423 from the key PATCH closes the dialog and opens the vault unlock flow.
    await keys.locator('[data-detail]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('密钥详情').waitFor();
    await page.evaluate(() => { window.failNextKeyPatch = 423; });
    await dialog.locator('[data-edit-notify]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('编辑签名通知').waitFor();
    await dialog.getByRole('button', { name: '保存通知设置' }).click();
    const unlock = page.locator('dialog[open]');
    await unlock.getByRole('heading', { name: '解锁密钥库' }).waitFor();
    await unlock.locator('header .close').click();
    await unlock.waitFor({ state: 'hidden' });

    // Client detail and edit dialog display and submit notification settings.
    await clients.locator('[data-action=detail]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('客户端授权详情').waitFor();
    text = await dialog.innerText();
    assert.match(text, /签名时发送通知/);
    assert.match(text, /已开启/);
    assert.match(text, /值班 通知/);
    await dialog.locator('header .close').click();
    await dialog.waitFor({ state: 'hidden' });
    await clients.locator('[data-action=edit]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('编辑客户端参数').waitFor();
    assert.equal(await dialog.locator('[name=notify_on_sign]').isChecked(), true);
    assert.equal(await dialog.locator('[name=notify_channels][value="值班 通知"]').isChecked(), true);
    await dialog.locator('[name=notify_on_sign]').uncheck();
    await dialog.getByRole('button', { name: '保存修改' }).click();
    await dialog.waitFor({ state: 'hidden' });
    const clientPatch = await page.evaluate(() =>
      window.calls.find(([requestPath, opts]) => opts.method === 'PATCH' && requestPath.startsWith('/client-credentials/')));
    assert.equal(clientPatch[0], '/client-credentials/' + akId);
    assert.equal(clientPatch[1].body.notify_on_sign, false);
    assert.deepEqual(clientPatch[1].body.notify_channels, ['值班 通知']);

    // Issuing a client credential includes notification fields in the request.
    await clients.locator('[data-issue]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('签发客户端凭据').waitFor();
    await dialog.locator('[name=label]').fill('New client');
    await dialog.locator('[name=environment]').selectOption('development');
    await dialog.locator('[name=notify_on_sign]').check();
    await dialog.locator('[name=notify_channels][value="备用通道"]').check();
    await dialog.getByRole('button', { name: '签发凭据' }).click();
    const tokenDialog = page.locator('dialog[open]');
    await tokenDialog.getByText('请立即保存客户端凭据').waitFor();
    const clientPost = await page.evaluate(() =>
      window.calls.find(([requestPath, opts]) => opts.method === 'POST' && requestPath === '/client-credentials'));
    assert.equal(clientPost[1].body.notify_on_sign, true);
    assert.deepEqual(clientPost[1].body.notify_channels, ['备用通道']);
    await tokenDialog.locator('header .close').click();
    await tokenDialog.waitFor({ state: 'hidden' });

    // Enabling needs one selected channel in the browser as well.
    await keys.locator('[data-detail]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('密钥详情').waitFor();
    await dialog.locator('[data-edit-notify]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('编辑签名通知').waitFor();
    const before = await page.evaluate(() => window.calls.length);
    await dialog.locator('[name=notify_on_sign]').check();
    for (const box of await dialog.locator('[name=notify_channels]').all()) await box.uncheck();
    await dialog.getByRole('button', { name: '保存通知设置' }).click();
    await dialog.locator('[role=alert]').getByText('开启通知时请至少选择一个通道').waitFor();
    assert.equal(await page.evaluate(() => window.calls.length), before);
    await dialog.locator('header .close').click();
    await dialog.waitFor({ state: 'hidden' });

    // Alarms page administrator sign-in notification settings load and save.
    const loginForm = alarms.locator('[data-login-notify-body] form');
    assert.equal(await loginForm.locator('[name=notify_on_login]').isChecked(), false);
    assert.equal(await loginForm.locator('[name=notify_channels]').count(), 2);
    await loginForm.locator('[name=notify_on_login]').check();
    await loginForm.locator('[name=notify_channels][value="值班 通知"]').check();
    await loginForm.getByRole('button', { name: '保存通知设置' }).click();
    await page.waitForFunction(() => window.calls.some(([requestPath, opts]) =>
      opts.method === 'PATCH' && requestPath === '/alarms/admin-login-notification'));
    await page.waitForFunction(() =>
      document.querySelector('[data-login-notify-body] [name=notify_on_login]')?.checked === true);
    const loginPatch = await page.evaluate(() =>
      window.calls.find(([requestPath, opts]) => opts.method === 'PATCH' && requestPath === '/alarms/admin-login-notification'));
    assert.deepEqual(loginPatch[1].body, {notify_on_login: true, notify_channels: ['值班 通知']});
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
  console.log('Signing and administrator login notification UI checks passed');
}

main().catch(error => { console.error(error); process.exit(1); });
