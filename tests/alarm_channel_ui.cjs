// Exercise the alarm channel create dialog and name-based actions with synthetic API data.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

const consoleRoot = path.join(__dirname, '../src/skv-server/console');
const WECOM_URL =
  'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=ui-wecom-token';
const FEISHU_URL =
  'https://open.feishu.cn/open-apis/bot/v2/hook/ui-feishu-token';
const encode = value => encodeURIComponent(value);

const fixture = `
session = {access: 'fixture'};
window.calls = [];
window.failNextCreate = false;
window.channels = [
  {name: '值班 通知', kind: 'wecom', state: 'enabled'},
  {name: '邮件 通知', kind: 'email', state: 'paused'},
];
api = async (requestPath, opts = {}) => {
  window.calls.push([requestPath, opts]);
  const method = opts.method || 'GET';
  if (method === 'GET' && requestPath.startsWith('/alarms/channels')) {
    return {
      channels: window.channels,
      next_cursor: null,
      summary: {
        total: window.channels.length,
        enabled: window.channels.filter(channel => channel.state === 'enabled').length,
        paused: window.channels.filter(channel => channel.state === 'paused').length,
      },
    };
  }
  if (method === 'POST' && requestPath === '/alarms/channels') {
    if (window.failNextCreate) {
      window.failNextCreate = false;
      throw Object.assign(new Error('参数错误'), {status: 400});
    }
    window.channels.push({name: opts.body.name, kind: opts.body.type, state: 'enabled'});
    return {name: opts.body.name, kind: opts.body.type, state: 'enabled'};
  }
  if (requestPath.startsWith('/alarms/channels/') && requestPath.endsWith('/test') && method === 'POST') {
    const name = decodeURIComponent(requestPath.split('/').slice(-2)[0]);
    return {name, outcome: 'sent'};
  }
  if (requestPath.startsWith('/alarms/channels/') && method === 'PATCH') {
    const name = decodeURIComponent(requestPath.split('/').pop());
    const channel = window.channels.find(item => item.name === name);
    if (channel) channel.state = opts.body.enabled ? 'enabled' : 'paused';
    return {name, kind: channel ? channel.kind : 'wecom', state: opts.body.enabled ? 'enabled' : 'paused'};
  }
  if (method === 'GET' && requestPath === '/alarms/admin-login-notification') {
    return {notify_on_login: false, notify_channels: []};
  }
  if (requestPath === '/alarms/test' && method === 'POST') {
    return {
      channels: [{name: '值班 通知', outcome: 'sent'}],
      summary: {sent: 1, failed: 0, skipped_paused: 0},
    };
  }
  throw Error('unexpected request ' + requestPath);
};
`;

const files = new Map([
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
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => {
      const requestUrl = new URL(route.request().url());
      if (route.request().isNavigationRequest()) {
        return route.fulfill({
          contentType: 'text/html; charset=utf-8',
          body: `<!doctype html><link rel="stylesheet" href="/console.css">
            <main></main><div id="notice" popover="manual" hidden></div>
            <script type="module">
              import {alarms} from './alarms.js';
              alarms(document.querySelector('main'), new URLSearchParams());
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
    await page.locator('[data-channel]').first().waitFor();

    const cards = await page.locator('[data-channel] h3').allInnerTexts();
    assert.deepEqual(cards, ['值班 通知', '邮件 通知']);
    assert.doesNotMatch(await page.locator('main').innerText(), /\bid\b/i);
    assert.equal(await page.locator('[data-channel] .mono').count(), 0);

    // Test send uses the encoded name path and displays the response name.
    await page.locator('[data-channel]').first().locator('[data-send]').click();
    let dialog = page.locator('dialog[open]');
    await dialog.waitFor();
    await dialog.getByRole('button', { name: '确认发送' }).click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('试发结果').waitFor();
    const resultText = await dialog.innerText();
    assert.match(resultText, /值班 通知/);
    assert.match(resultText, /已发送/);
    assert.doesNotMatch(resultText, /\bid\b/i);
    const testCall = await page.evaluate(() =>
      window.calls.find(([requestPath, opts]) => opts.method === 'POST' && requestPath.endsWith('/test')));
    assert.equal(testCall[0], '/alarms/channels/' + encode('值班 通知') + '/test');
    await dialog.locator('header .close').click();
    await dialog.waitFor({ state: 'hidden' });

    // Toggle uses the URL-encoded channel name as path parameter.
    await page.locator('[data-channel]').first().locator('[data-toggle]').click();
    const toggleDialog = page.locator('dialog[open]');
    await toggleDialog.waitFor();
    assert.match(await toggleDialog.innerText(), /值班 通知/);
    await toggleDialog.getByRole('button', { name: '确认暂停' }).click();
    await toggleDialog.waitFor({ state: 'hidden' });
    const patchCall = await page.evaluate(() =>
      window.calls.find(([requestPath, opts]) => opts.method === 'PATCH'));
    assert.equal(patchCall[0], '/alarms/channels/' + encode('值班 通知'));
    assert.deepEqual(patchCall[1], { method: 'PATCH', body: { enabled: false } });

    // Add dialog: no Channel ID or env-var field; webhook type shows direct URL input.
    await page.locator('[data-add]').click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('添加告警通道').waitFor();
    assert.equal(await dialog.locator('[name=id]').count(), 0);
    assert.equal(await dialog.locator('[name=ref]').count(), 0);
    assert.equal(await dialog.locator('[name=name]').count(), 1);
    assert.equal(await dialog.locator('[data-webhook]').isVisible(), true);
    assert.equal(await dialog.locator('[data-mail]').isVisible(), false);
    assert.match(await dialog.locator('[data-hint]').innerText(), /完整 HTTPS Webhook/);
    assert.doesNotMatch(await dialog.innerText(), /环境变量名|通道 ID/);

    // Invalid channel name is rejected client-side without an API request.
    const beforeCalls = await page.evaluate(() => window.calls.length);
    await dialog.locator('[name=name]').fill('.');
    await dialog.locator('[name=webhook]').fill(WECOM_URL);
    await dialog.getByRole('button', { name: '创建并启用' }).click();
    assert.match(await dialog.locator('[role=alert]').innerText(), /请填写有效的通道名称/);
    assert.equal(await page.evaluate(() => window.calls.length), beforeCalls);
    await dialog.locator('header .close').click();
    await dialog.waitFor({ state: 'hidden' });

    // Webhook create submits name/type/config without id.
    await page.locator('[data-add]').click();
    dialog = page.locator('dialog[open]');
    await dialog.locator('[name=name]').fill('  WeCom 通知  ');
    await dialog.locator('[name=type]').selectOption('wecom');
    assert.equal(await dialog.locator('[data-feishu-secret]').isVisible(), false);
    assert.equal(await dialog.locator('[name=secret]').isDisabled(), true);
    await dialog.locator('[name=webhook]').fill(WECOM_URL);
    await dialog.getByRole('button', { name: '创建并启用' }).click();
    await dialog.waitFor({ state: 'hidden' });
    let created = await page.evaluate(() =>
      window.calls.filter(([requestPath, opts]) => opts.method === 'POST' && requestPath === '/alarms/channels'));
    assert.deepEqual(created.at(-1)[1].body, {
      name: 'WeCom 通知', type: 'wecom', config: { webhook: WECOM_URL },
    });
    assert.equal('id' in created.at(-1)[1].body, false);

    // Feishu/Lark shows an optional masked signing secret and omits it when blank.
    await page.locator('[data-add]').click();
    dialog = page.locator('dialog[open]');
    await dialog.locator('[name=name]').fill('Feishu 通知');
    await dialog.locator('[name=type]').selectOption('feishu_lark');
    assert.equal(await dialog.locator('[data-feishu-secret]').isVisible(), true);
    assert.equal(await dialog.locator('[name=secret]').getAttribute('type'), 'password');
    assert.equal(await dialog.locator('[name=secret]').getAttribute('maxlength'), '256');
    assert.match(await dialog.locator('[data-feishu-secret]').innerText(), /签名密钥（可选）/);
    await dialog.locator('[name=webhook]').fill(FEISHU_URL);
    await dialog.locator('[name=secret]').fill('  feishu-ui-secret  ');
    await dialog.getByRole('button', { name: '创建并启用' }).click();
    await dialog.waitFor({ state: 'hidden' });
    created = await page.evaluate(() =>
      window.calls.filter(([requestPath, opts]) => opts.method === 'POST' && requestPath === '/alarms/channels'));
    assert.deepEqual(created.at(-1)[1].body, {
      name: 'Feishu 通知',
      type: 'feishu_lark',
      config: { webhook: FEISHU_URL, secret: 'feishu-ui-secret' },
    });

    await page.locator('[data-add]').click();
    dialog = page.locator('dialog[open]');
    await dialog.locator('[name=name]').fill('Feishu Plain');
    await dialog.locator('[name=type]').selectOption('feishu_lark');
    await dialog.locator('[name=webhook]').fill(FEISHU_URL);
    await dialog.getByRole('button', { name: '创建并启用' }).click();
    await dialog.waitFor({ state: 'hidden' });
    created = await page.evaluate(() =>
      window.calls.filter(([requestPath, opts]) => opts.method === 'POST' && requestPath === '/alarms/channels'));
    assert.deepEqual(created.at(-1)[1].body, {
      name: 'Feishu Plain',
      type: 'feishu_lark',
      config: { webhook: FEISHU_URL },
    });
    assert.equal('secret' in created.at(-1)[1].body.config, false);

    // Email type shows direct SMTP credential fields with masked password.
    await page.locator('[data-add]').click();
    dialog = page.locator('dialog[open]');
    await dialog.locator('[name=name]').fill('邮件通道');
    await dialog.locator('[name=type]').selectOption('email');
    assert.equal(await dialog.locator('[data-mail]').isVisible(), true);
    assert.equal(await dialog.locator('[data-webhook]').isVisible(), false);
    assert.equal(await dialog.locator('[data-feishu-secret]').isVisible(), false);
    assert.equal(await dialog.locator('[name=secret]').isDisabled(), true);
    assert.match(await dialog.locator('[data-hint]').innerText(), /直接输入 SMTP 用户名和密码/);
    assert.equal(await dialog.locator('[name=password]').getAttribute('type'), 'password');
    await dialog.locator('[name=host]').fill('smtp.example.com');
    await dialog.locator('[name=from]').fill('alerts@example.com');
    await dialog.locator('[name=recipients]').fill('ops@example.com, dev@example.com');
    await dialog.locator('[name=username]').fill('synthetic-user');
    await dialog.locator('[name=password]').fill('synthetic-secret');
    await dialog.getByRole('button', { name: '创建并启用' }).click();
    await dialog.waitFor({ state: 'hidden' });
    created = await page.evaluate(() =>
      window.calls.filter(([requestPath, opts]) => opts.method === 'POST' && requestPath === '/alarms/channels'));
    assert.deepEqual(created.at(-1)[1].body, {
      name: '邮件通道',
      type: 'email',
      config: {
        host: 'smtp.example.com',
        port: 465,
        from: 'alerts@example.com',
        recipients: ['ops@example.com', 'dev@example.com'],
        username: 'synthetic-user',
        password: 'synthetic-secret',
      },
    });
    assert.equal('id' in created.at(-1)[1].body, false);

    // Server 400 error is shown in the dialog.
    await page.evaluate(() => { window.failNextCreate = true; });
    await page.locator('[data-add]').click();
    dialog = page.locator('dialog[open]');
    await dialog.locator('[name=name]').fill('失败通道');
    await dialog.locator('[name=webhook]').fill(WECOM_URL);
    await dialog.getByRole('button', { name: '创建并启用' }).click();
    assert.equal(await dialog.locator('[role=alert]').innerText(), '参数错误');
    await dialog.locator('header .close').click();
    await dialog.waitFor({ state: 'hidden' });

    // English catalog renders the updated labels.
    await page.evaluate(async () => {
      const i18n = await import('./i18n.js');
      await i18n.applyLocalLanguage('en');
      document.querySelector('main').dispatchEvent(new Event('locale'));
    });
    await page.getByRole('button', { name: '＋ Add channel' }).waitFor();
    await page.getByRole('button', { name: '＋ Add channel' }).click();
    dialog = page.locator('dialog[open]');
    await dialog.getByText('Webhook URL', { exact: true }).waitFor();
    await dialog.locator('[name=type]').selectOption('feishu_lark');
    await dialog.getByText('Signing secret (optional)', { exact: true }).waitFor();
    assert.equal(await dialog.locator('[name=secret]').getAttribute('type'), 'password');
    await dialog.locator('[name=type]').selectOption('email');
    await dialog.getByText('SMTP username', { exact: true }).waitFor();
    await dialog.getByText('SMTP password', { exact: true }).waitFor();
    assert.equal(await dialog.locator('[name=password]').getAttribute('type'), 'password');
    await dialog.locator('header .close').click();
    await dialog.waitFor({ state: 'hidden' });

    assert.deepEqual(errors, []);
    console.log('alarm channel direct config UI passed');
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
