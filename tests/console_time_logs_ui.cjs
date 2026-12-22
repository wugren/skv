// Exercise the deployed console with local, synthetic responses only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright-core');

const id = char => char.repeat(32);
const special = '开发 <b>team</b> & "test"';
const local = time => Date.parse(time + '+08:00');
const credentials = ['同名', '同名', special].map((label, i) => ({
  label, client_id: id('abc'[i]), ak_id: id('123'[i]), status: 'active',
  scopes: ['sign'], allowed_keys: [], allowed_cidrs: [], environment: 'development',
  expires_at: local('2030-01-02T13:14:15') / 1000,
}));
const entries = ['c', 'a', 'b', 'd', null].map((client, i) => ({
  log_id: String(i + 1), client_id: client && id(client), outcome: 'success',
  occurred_at_ms: local('2026-12-20T13:14:15.987'), duration_ms: 321,
}));

// Append to ui.js so the modules use their normal imports and form handlers.
const fixture = `
const exp = Math.floor(Date.now() / 1000) + 300;
session = {access: 'demo.' + b64url(encoder.encode(JSON.stringify({exp}))) + '.demo'};
const credentials = ${JSON.stringify(credentials)};
const entries = ${JSON.stringify(entries)};
window.queries = [];
window.writes = [];
const key = {key_id: '${id('f')}'};
function record(action, body) {
  window.writes.push([action, Object.hasOwn(body, 'expires_at') ? body.expires_at : 'omitted']);
}
transferKey = async (op, metadata) => {
  record(op, metadata);
  return key;
};
api = async (path, {method = 'GET', body} = {}) => {
  const {pathname, searchParams} = new URL(path, location.href);
  if (method !== 'GET') {
    record(method + ' ' + pathname, body);
    return pathname === '/keys' ? key : {...body, token: 'demo'};
  }
  if (pathname === '/keys') return {keys: [], summary: {total: 0, by_algorithm: {}}};
  if (pathname === '/client-credentials/' + credentials[0].ak_id) return credentials[0];
  if (pathname === '/client-credentials') {
    const summary = {total: credentials.length, by_environment: {}, by_status: {}};
    if (location.pathname === '/clients') return {summary, credentials};
    if (location.pathname === '/keys') return {summary, credentials: []};
    if (location.pathname === '/slow' && !window.releaseNames) {
      await new Promise(resolve => window.releaseNames = resolve);
    }
    if (location.pathname === '/failure') throw Error('client list unavailable');
    return searchParams.get('cursor') === 'more-clients'
      ? {summary, credentials: credentials.slice(1)}
      : {summary, credentials: credentials.slice(0, 1), next_cursor: 'more-clients'};
  }
  if (pathname === '/sign-logs') {
    window.queries.push(Object.fromEntries(searchParams));
    if (searchParams.has('outcome')) return {entries: []};
    return searchParams.has('cursor') ? {entries: entries.slice(3)}
      : {entries: entries.slice(0, 3), next_cursor: 'more-logs'};
  }
  if (pathname.startsWith('/sign-logs/')) return entries.find(row => path.endsWith('/' + row.log_id));
  throw Error('unexpected request ' + path);
};
`;

const field = (page, name) => page.locator('[name="' + name + '"]');
const query = page => page.getByRole('button', {name: '查询'}).click();
const next = page => page.getByRole('button', {name: '下一页'}).click();
const submit = page => page.locator('dialog[open] [type=submit]').click();
const preset = (page, value) => page.locator(`[data-range="${value}"]`);
const picker = page => page.getByRole('dialog', {name: '自定义时间范围'});
const day = (page, date) => picker(page).locator(`[data-date="${date}"]`);
const unit = (page, name) => picker(page).getByLabel(name, {exact: true});
const requests = page => page.evaluate(() => window.queries);
const bounds = (from, to) => ({from_ms: String(from), to_ms: String(to), limit: '50'});
const cell = (page, i) => page.locator('tbody tr').nth(i).locator('td').nth(1);
const detail = (page, label) => page.locator('dialog').getByText(label, {exact: true})
  .locator('+ dd').innerText();

async function checkHints(container) {
  assert.doesNotMatch(await container.evaluate(el => el.outerHTML), /24\s*小时制|12\s*小时制/);
}

async function enter(page, name, date, time) {
  const day = field(page, name);
  const clock = field(page, name + '_time');
  assert.match(await day.getAttribute('aria-label'), /日期/);
  assert.match(await clock.getAttribute('aria-label'), /时分/);
  await checkHints(page.locator('dialog[open]'));
  await day.fill(date);
  await clock.press('Control+a');
  await clock.pressSequentially(time);
  assert.equal(await clock.inputValue(), time);
}

async function quickRanges(page) {
  const end = local('2024-03-31T00:15:01');
  const oneDay = 86400000;
  await page.clock.setFixedTime(end - 877);
  await page.goto('http://127.0.0.1/logs');
  const expected = [];
  async function check(value, from, to = end) {
    expected.push(bounds(from, to));
    assert.deepEqual(await requests(page), expected);
    assert.equal(await preset(page, value).getAttribute('aria-pressed'), 'true');
    assert.ok(await picker(page).isHidden());
  }
  await check('1d', end - oneDay);
  for (const days of [3, 7, 1]) {
    await preset(page, days + 'd').click();
    await check(days + 'd', end - days * oneDay);
  }
  await preset(page, '1m').click();
  await check('1m', local('2024-02-29T00:15:01'));
  await page.clock.setFixedTime(local('2025-05-31T00:15:00.123'));
  await preset(page, '3m').click();
  await check('3m', local('2025-02-28T00:15:01'), local('2025-05-31T00:15:01'));
  await page.clock.setFixedTime(local('2025-06-01T00:15:00.123'));
  await query(page);
  await check('3m', local('2025-03-01T00:15:01'), local('2025-06-01T00:15:01'));
  await page.getByRole('button', {name: '重置'}).click();
  await check('1d', local('2025-05-31T00:15:01'), local('2025-06-01T00:15:01'));
}

async function customRange(page) {
  await page.goto('http://127.0.0.1/logs');
  await preset(page, 'custom').click();
  const panel = picker(page);
  const original = await panel.elementHandle();
  for (const [name, date, time] of [
    ['from_ms', '2026-12-20', '00:01:02'], ['to_ms', '2026-12-21', '23:59:59'],
  ]) {
    const button = panel.locator(`[data-bound="${name}"]`);
    await button.click();
    await day(page, date).click();
    for (const [i, value] of time.split(':').entries()) {
      await unit(page, '时分秒'[i]).selectOption(value);
    }
    assert.equal(await button.locator('strong').innerText(), date + ' ' + time);
  }
  assert.ok(await original.evaluate(el => el.open));
  assert.equal((await requests(page)).length, 1);
  await submit(page);
  assert.ok(await panel.isHidden());
  const custom = bounds(local('2026-12-20T00:01:02'), local('2026-12-21T23:59:59'));
  assert.deepEqual((await requests(page)).slice(1), [custom]);
  assert.match(await page.locator('main').innerText(), /包含开始.*不含结束/);
  const row = page.locator('tbody tr').first();
  const timestamp = await row.locator('td').first().innerText();
  assert.equal(timestamp, '2026-12-20 13:14:15');
  assert.match(await page.locator('thead').innerText(), /耗时（ms）/);
  assert.equal(await row.locator('td').nth(5).innerText(), '321');
  await row.locator('[data-log]').click();
  assert.equal(await detail(page, '时间'), timestamp);
  assert.equal(await detail(page, '耗时（ms）'), '321');
  await page.keyboard.press('Escape');
  await next(page);
  assert.deepEqual((await requests(page)).at(-1), {...custom, cursor: 'more-logs'});
}

async function invalidAndCancel(page) {
  const viewport = page.viewportSize();
  await page.setViewportSize({width: 360, height: 640});
  await page.goto('http://127.0.0.1/logs');
  const before = await requests(page);
  const panel = picker(page);
  await preset(page, 'custom').press('Enter');
  assert.ok(await panel.evaluate(el => {
    const box = el.getBoundingClientRect();
    return box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight
      && [el, el.querySelector('section')].every(node => node.scrollWidth <= node.clientWidth);
  }), 'The picker must fit the mobile viewport without horizontal scrolling');
  // Both endpoints have the same wall clock time, one day apart.
  for (const date of ['2026-12-19', '2026-12-20']) {
    await day(page, date).press('ArrowRight');
    await page.keyboard.press('Space');
    await panel.locator('[type=submit]').press('Enter');
    assert.match(await panel.getByRole('alert').innerText(), /结束时间.*开始时间/);
    assert.deepEqual(await requests(page), before);
  }
  await panel.getByRole('button', {name: '取消'}).click();
  assert.ok(await panel.isHidden());
  await preset(page, 'custom').press('Space');
  assert.equal(await panel.locator('[data-bound=from_ms] strong').innerText(), '2026-12-19 16:00:01');
  await unit(page, '时').press('ArrowDown');
  assert.equal(await unit(page, '时').inputValue(), '17');
  await page.keyboard.press('Escape');
  assert.ok(await panel.isHidden());
  assert.equal(await preset(page, '1d').getAttribute('aria-pressed'), 'true');
  assert.deepEqual(await requests(page), before);
  assert.ok((await cell(page, 0).innerText()).includes(id('c')));
  await query(page);
  assert.deepEqual(await requests(page), [...before, ...before]);
  await page.setViewportSize(viewport);
}

async function linksAndPaging(page) {
  const from = local('2026-12-20T13:00:00.345');
  const to = local('2026-12-20T14:00:00.678');
  const linked = {...bounds(from, to), client_id: id('c')};
  await page.goto(`http://127.0.0.1/logs?from_ms=${from}&to_ms=${to}&client_id=${id('c')}`);
  assert.ok(await picker(page).isHidden());
  const summary = await page.locator('.range-summary').innerText();
  assert.match(summary, /2026-12-20 13:00:00.*2026-12-20 14:00:00/s);
  assert.doesNotMatch(summary, /\.\d{3}/);
  await next(page);
  await field(page, 'source_ip').fill('192.0.2.1');
  await query(page);
  assert.deepEqual(await requests(page), [
    linked, {...linked, cursor: 'more-logs'}, {...linked, source_ip: '192.0.2.1'},
  ]);
  await preset(page, '3d').click();
  const applied = (await requests(page)).at(-1);
  assert.equal(applied.source_ip, '192.0.2.1');
  assert.equal(applied.to_ms - applied.from_ms, 3 * 86400000);
  await page.clock.setFixedTime(local('2026-12-20T17:00:00.123'));
  await next(page);
  await page.getByRole('button', {name: '上一页'}).click();
  assert.deepEqual((await requests(page)).slice(-2), [{...applied, cursor: 'more-logs'}, applied]);
  await names(page);
  await missingNames(page);
}

async function timeHints(page) {
  await page.goto('http://127.0.0.1/logs');
  assert.equal(await page.evaluate(() => new Intl.DateTimeFormat(undefined, {hour: 'numeric'})
    .resolvedOptions().hour12), true);
  await checkHints(page.locator('main'));
  await preset(page, 'custom').click();
  await checkHints(picker(page));
  const hours = await unit(page, '时').locator('option').allTextContents();
  assert.deepEqual(hours, Array.from({length: 24}, (_, i) => String(i).padStart(2, '0')));
  await page.keyboard.press('Escape');
  await clientExpiry(page);
  await keyExpiry(page);
}

async function rejectPast(page, name, time) {
  const count = await page.evaluate(() => window.writes.length);
  await enter(page, name, '2025-01-02', time);
  await submit(page);
  assert.match(await page.getByRole('alert').innerText(), /未来/);
  assert.equal(await page.evaluate(() => window.writes.length), count);
}

async function clientExpiry(page) {
  await page.goto('http://127.0.0.1/clients');
  for (const mode of ['default', 'never', 'at']) {
    await page.locator('[data-issue]').click();
    await page.locator('dialog [name=label]').fill('demo');
    await page.locator('dialog [name=environment]').selectOption('development');
    assert.equal(await field(page, 'expiry').inputValue(), 'default');
    await field(page, 'expiry').selectOption(mode);
    if (mode === 'at') {
      await rejectPast(page, 'deadline', '13:14:15');
      await enter(page, 'deadline', '2030-01-02', '13:14:15');
    } else {
      assert.ok(await field(page, 'deadline_time').isDisabled());
    }
    await submit(page);
    await page.locator('dialog textarea[readonly]').waitFor();
    await page.keyboard.press('Escape');
  }
  for (const mode of ['at', 'never']) {
    await page.locator('[data-action=edit]').first().click();
    assert.equal(await field(page, 'deadline').inputValue(), '2030-01-02');
    assert.equal(await field(page, 'deadline_time').inputValue(), '13:14:15');
    if (mode === 'at') {
      await rejectPast(page, 'deadline', '23:45:56');
      await enter(page, 'deadline', '2031-01-02', '23:45:56');
    } else await field(page, 'expiry').selectOption(mode);
    await submit(page);
  }
  const issue = 'POST /client-credentials';
  const edit = 'PATCH /client-credentials/' + credentials[0].ak_id;
  assert.deepEqual(await page.evaluate(() => window.writes), [
    [issue, 'omitted'], [issue, null], [issue, local('2030-01-02T13:14:15') / 1000],
    [edit, local('2031-01-02T23:45:56') / 1000], [edit, null],
  ]);
}

async function keyExpiry(page) {
  await page.goto('http://127.0.0.1/keys');
  async function fillImport() {
    await field(page, 'private_key').fill('synthetic placeholder');
    await field(page, 'passphrase').fill('demo');
  }
  for (const action of ['generate', 'import']) {
    for (const timed of [false, true]) {
      await page.locator('[data-' + action + ']').click();
      if (action === 'import') await fillImport();
      if (timed) {
        await rejectPast(page, 'expires_at', '23:45');
        if (action === 'import') await fillImport();
        await enter(page, 'expires_at', '2030-01-02', '23:45');
      }
      await submit(page);
      if (action === 'import') {
        await page.getByRole('dialog', {name: '发布到客户端'}).waitFor();
        await page.keyboard.press('Escape');
      }
    }
  }
  const expiry = local('2030-01-02T23:45:00') / 1000;
  assert.deepEqual(await page.evaluate(() => window.writes), [
    ['POST /keys', 'omitted'], ['POST /keys', expiry],
    ['key.import', 'omitted'], ['key.import', expiry],
  ]);
}

async function names(page) {
  await page.goto('http://127.0.0.1/logs');
  for (const [i, client] of [credentials[2], credentials[0], credentials[1]].entries()) {
    const content = await cell(page, i).innerText();
    assert.ok(content.includes(client.client_id) && content.includes(client.label), content);
    await page.locator('[data-log]').nth(i).click();
    assert.equal(await detail(page, '客户端名称'), client.label);
    assert.equal(await detail(page, '客户端 ID'), client.client_id);
    assert.equal(await page.locator('tbody b, dialog b').count(), 0);
    await page.keyboard.press('Escape');
  }
}

async function missingNames(page) {
  await page.goto('http://127.0.0.1/slow');
  assert.equal(await cell(page, 0).innerText(), id('c'));
  await page.locator('[data-log]').first().click();
  assert.equal(await detail(page, '客户端 ID'), id('c'));
  await page.keyboard.press('Escape');
  await page.locator('[data-log]').first().click();
  assert.equal(await detail(page, '客户端 ID'), id('c'));
  await page.evaluate(() => window.releaseNames());
  await page.locator('dialog').getByText(special, {exact: true}).waitFor();
  await page.keyboard.press('Escape');
  await next(page);
  assert.equal(await cell(page, 0).innerText(), id('d'));
  assert.equal(await cell(page, 1).innerText(), '—');
  await page.locator('[data-log]').nth(1).click();
  assert.equal(await detail(page, '客户端 ID'), '—');
  await page.keyboard.press('Escape');

  await page.goto('http://127.0.0.1/failure');
  assert.equal(await cell(page, 0).innerText(), id('c'));
  await page.locator('[data-log]').first().click();
  assert.equal(await detail(page, '客户端 ID'), id('c'));
  assert.equal(await detail(page, '客户端名称'), '—');
  await page.keyboard.press('Escape');
  await next(page);
  assert.equal(await cell(page, 0).innerText(), id('d'));
  await field(page, 'outcome').selectOption('error');
  await query(page);
  await page.getByText('没有符合条件的记录').waitFor();
  assert.equal(await page.locator('.pager button').count(), 0);
}

async function run() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    const page = await browser.newPage({locale: 'en-US', timezoneId: 'Asia/Shanghai'});
    // Exercise the Chinese labels with the original en-US native time controls.
    await page.addInitScript(() => Object.defineProperty(navigator, 'languages', {value: ['zh-CN', 'en-US']}));
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => {
      const path = new URL(route.request().url()).pathname;
      if (route.request().isNavigationRequest()) return route.fulfill({
        contentType: 'text/html; charset=utf-8', body: `
          <link rel="stylesheet" href="/console.css">
          <main></main><div id="notice" popover="manual" hidden></div>
          <script type="module">
            import {logs} from './reports.js';
            import {clients} from './clients.js';
            import {keys} from './keys.js';
            const render = ({'/clients': clients, '/keys': keys})[location.pathname] || logs;
            render(document.querySelector('main'), new URLSearchParams(location.search));
          </script>`,
      });
      if (!['/keys.js', '/clients.js', '/reports.js', '/ui.js', '/i18n.js', '/console.css'].includes(path)) return route.abort();
      const body = fs.readFileSync('src/skv-server/console' + path, 'utf8');
      return route.fulfill({contentType: path.endsWith('.css') ? 'text/css' : 'application/javascript; charset=utf-8',
        body: body + (path === '/ui.js' ? fixture : '')});
    });
    const cases = [quickRanges, customRange, invalidAndCancel, linksAndPaging, timeHints];
    for (const [index, test] of cases.entries()) {
      await page.clock.setFixedTime(local('2026-12-20T16:00:00.123'));
      await test(page);
      assert.deepEqual(errors, []);
      console.log('T-00' + (index + 1), test.name, 'passed');
    }
  } finally {
    await browser.close();
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
