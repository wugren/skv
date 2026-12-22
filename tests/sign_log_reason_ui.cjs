// Exercise the deployed sign-log page reason rendering with synthetic API data.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

const consoleRoot = path.join(__dirname, '../src/skv-server/console');
const epoch = Date.parse('2026-12-20T13:14:15Z');
const rows = [
  {
    log_id: 1, occurred_at_ms: epoch, event_kind: 'sign_request', outcome: 'success',
    client_id: null, key_id: null, source_ip: '127.0.0.1', duration_ms: 4,
    reason_code: null, signing_mode: 'bound',
  },
  {
    log_id: 2, occurred_at_ms: epoch - 1000, event_kind: 'sign_request', outcome: 'denied',
    client_id: null, key_id: null, source_ip: '127.0.0.1', duration_ms: 3,
    reason_code: 'access_denied', signing_mode: 'bound',
  },
  {
    log_id: 3, occurred_at_ms: epoch - 2000, event_kind: 'sign_request', outcome: 'error',
    client_id: null, key_id: null, source_ip: '127.0.0.1', duration_ms: 2,
    reason_code: 'vault_locked', signing_mode: null,
  },
  {
    log_id: 4, occurred_at_ms: epoch - 3000, event_kind: 'sign_request', outcome: 'error',
    client_id: null, key_id: null, source_ip: '127.0.0.1', duration_ms: 2,
    reason_code: 'vault_uninitialized', signing_mode: 'unbound',
  },
  {
    log_id: 5, occurred_at_ms: epoch - 4000, event_kind: 'sign_request', outcome: 'error',
    client_id: null, key_id: null, source_ip: '127.0.0.1', duration_ms: 2,
    reason_code: 'service_failure', signing_mode: 'bound',
  },
];

const fixture = `
session = {access: 'fixture'};
window.rows = ${JSON.stringify(rows)};
api = async path => {
  const clean = path.split('?')[0];
  if (clean === '/sign-logs') return {entries: window.rows, next_cursor: null};
  if (clean.startsWith('/sign-logs/')) {
    const id = clean.split('/').pop();
    return window.rows.find(row => String(row.log_id) === id);
  }
  if (clean === '/client-credentials') return {credentials: [], summary: {total: 0}};
  throw Error('unexpected request ' + path);
};
`;

const files = new Map([
  ['/reports.js', 'reports.js'],
  ['/ui.js', 'ui.js'],
  ['/i18n.js', 'i18n.js'],
  ['/locales/en.js', 'locales/en.js'],
  ['/console.css', 'console.css'],
]);

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.SKV_CHROME });
  try {
    const page = await browser.newPage({
      locale: 'en-US', timezoneId: 'UTC', reducedMotion: 'reduce', serviceWorkers: 'block',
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
              import {logs} from './reports.js';
              logs(document.querySelector('main'), new URLSearchParams());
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
    await page.locator('tbody tr').first().waitFor();

    const headers = await page.locator('thead').innerText();
    assert.ok(headers.includes('结果'), headers);
    assert.doesNotMatch(headers, /原因/);

    const outcome = i => page.locator('tbody tr').nth(i).locator('td').nth(3).innerText();
    const mode = i => page.locator('tbody tr').nth(i).locator('td').nth(4).innerText();
    assert.equal(await outcome(0), '成功');
    assert.match(await outcome(1), /拒绝[\s\S]*访问被拒绝/);
    assert.match(await outcome(2), /失败[\s\S]*密钥库已锁定/);
    assert.match(await outcome(3), /失败[\s\S]*密钥库未初始化/);
    assert.match(await outcome(4), /失败[\s\S]*服务故障/);
    assert.equal(await mode(0), '绑定');
    assert.equal(await mode(2), '');
    assert.equal(await mode(3), '未绑定');

    const reasonOptions = await page.locator('select[name="reason_code"] option')
      .evaluateAll(options => options.map(option => option.value));
    assert.deepEqual(reasonOptions, [
      '', 'access_denied', 'vault_locked', 'vault_uninitialized', 'service_failure',
    ]);

    await page.locator('[data-log]').nth(2).click();
    const dialog = page.locator('dialog[open]');
    await dialog.waitFor();
    const detail = label => dialog.getByText(label, { exact: true }).locator('+ dd').innerText();
    assert.equal(await detail('原因'), '密钥库已锁定');
    assert.equal(await detail('原因代码'), 'vault_locked');
    assert.equal(await detail('签名模式'), '');
    await page.keyboard.press('Escape');

    await page.evaluate(async () => {
      const i18n = await import('./i18n.js');
      await i18n.applyLocalLanguage('en');
      document.querySelector('main').dispatchEvent(new Event('locale'));
    });
    await page.locator('thead').getByText('Result', { exact: true }).waitFor();
    assert.match(await outcome(0), /Success/);
    assert.match(await outcome(2), /Failed[\s\S]*Vault locked/);
    assert.match(await outcome(3), /Failed[\s\S]*Vault not initialized/);
    assert.deepEqual(errors, []);
    console.log('sign log result reason UI passed');
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
