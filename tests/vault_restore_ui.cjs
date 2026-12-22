// Run with playwright-core and its matching Chromium installed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright-core');

// Exercise the real list, dialog, form submission, reload and notifications.
// Supply only the session and server responses at the console's API boundary.
const fixture = `
session = {};
const rows = [{key_id: 'first', alias: 'first'}];
api = async () => ({
  keys: rows,
  summary: {total: rows.length, by_algorithm: {}, expired: 0, without_expiry: rows.length},
});
transferVault = async (op, passphrase, dialog, file) => {
  if (op !== 'restore' || !passphrase || file.name !== 'mixed.skvx') throw Error('invalid transfer');
  if (rows.length === 2) return {restored: 0, key_ids: []};
  rows.push({key_id: 'second', alias: 'second'});
  return {restored: 1, key_ids: ['second']};
};
`;

async function run() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    const page = await browser.newPage({locale: 'zh-CN'});
    page.setDefaultTimeout(5000);
    page.on('pageerror', error => console.error(error.message));
    await page.route('**/*', route => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/') return route.fulfill({contentType: 'text/html; charset=utf-8', body: `
        <main></main><div id="notice" popover="manual" hidden></div>
        <script type="module">
          import {keys} from './keys.js';
          keys(document.querySelector('main'), new URLSearchParams());
        </script>`});
      if (!['/i18n.js', '/keys.js', '/ui.js'].includes(path)) return route.abort();
      const body = fs.readFileSync('src/skv-server/console' + path, 'utf8');
      return route.fulfill({contentType: 'application/javascript; charset=utf-8',
        body: body + (path === '/ui.js' ? fixture : '')});
    });
    await page.goto('http://127.0.0.1/');
    await page.locator('tbody tr').waitFor();
    for (const message of ['已追加恢复 1 把密钥', '备份中的密钥均已存在，无需恢复']) {
      await page.getByRole('button', {name: '恢复密钥库'}).click();
      const dialog = page.getByRole('dialog');
      assert.match(await dialog.innerText(), /公钥相同的密钥会自动跳过/);
      await dialog.locator('[name=bundle]').setInputFiles({
        name: 'mixed.skvx', mimeType: 'application/octet-stream', buffer: Buffer.from('fixture'),
      });
      await dialog.locator('[name=passphrase]').fill('demo');
      await dialog.getByRole('checkbox', {name: /只恢复当前库中缺少的密钥/}).check();
      await dialog.getByRole('button', {name: '确认追加恢复'}).click();
      await page.locator('#notice').filter({hasText: message}).waitFor();
      await page.locator('tbody tr').nth(1).waitFor();
      assert.deepEqual(await page.locator('tbody strong').allTextContents(), ['first', 'second']);
    }
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
