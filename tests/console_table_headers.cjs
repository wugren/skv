// Verify table header alignment (071 T-001 / T-002) with local, synthetic responses.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {chromium} = require('playwright-core');

const root = 'src/skv-server/console/';
const origin = 'http://127.0.0.1';
const epoch = Date.parse('2026-12-20T12:15:00Z');
const hex = char => char.repeat(32);
const fixture = `
login = async () => {
  session = {access: 'fixture'};
  return 'tester';
};
`;

const signLog = {
  log_id: '1', occurred_at_ms: epoch, event_kind: 'sign_request', outcome: 'success',
  client_id: null, key_id: hex('a'), source_ip: '127.0.0.1', duration_ms: 4,
  reason_code: null, signing_mode: 'bound',
};
const audit = {recorded_at_ms: epoch, actor: 'admin:tester', action: 'admin_login',
  object: 'admin:tester', source: '192.0.2.0/24'};
const key = {
  key_id: hex('b'), alias: 'test-key', comment: 'test-key', purpose: 'sign',
  algorithm: 'ssh-ed25519', created_at: epoch / 1000, expires_at: null,
  expired: false, today_signatures: 0,
};
const credential = {
  label: 'test-client', client_id: hex('c'), ak_id: hex('d'), status: 'active',
  environment: 'development', allowed_cidrs: [], expires_at: null,
  signatures: null, denied: null,
};

async function serve(page, errors) {
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const json = body => route.fulfill({json: body});
    if (url.origin === origin && request.method() === 'GET') {
      if (path === '/') return route.fulfill({path: root + 'index.html', contentType: 'text/html; charset=utf-8'});
      if (/^\/console\/(?:locales\/)?[a-zA-Z0-9-]+\.(?:js|css)$/.test(path)) {
        const body = fs.readFileSync(root + path.slice('/console/'.length), 'utf8');
        return route.fulfill({
          contentType: path.endsWith('.css') ? 'text/css' : 'application/javascript; charset=utf-8',
          body: path === '/console/ui.js' ? body + fixture : body,
        });
      }
      if (path === '/account/auth_config') return json({mode: 'local'});
    }
    if (url.origin === origin && path === '/account/login' && request.method() === 'POST') {
      return json({err: 1}, 401);
    }
    if (url.origin === origin && path.startsWith('/api/admin/v1/') && await request.headerValue('authorization') === 'Bearer fixture') {
      switch (path.slice('/api/admin/v1'.length)) {
        case '/sign-logs': return json({entries: [signLog]});
        case '/audit-events': return json({entries: [audit]});
        case '/keys': return json({
          keys: [key],
          summary: {total: 1, by_algorithm: {[key.algorithm]: 1}, expired: 0, without_expiry: 1},
          stats_available: false,
        });
        case '/client-credentials': return json({
          credentials: [credential],
          summary: {
            total: 1, by_status: {active: 1, disabled: 0, expired: 0, revoked: 0},
            by_environment: {production: 0, staging: 0, development: 1},
            expiring_within_30_days: 0, without_expiry: 1,
          },
          stats_available: false,
        });
      }
    }
    errors.push(request.method() + ' ' + request.url());
    return route.abort();
  });
}

async function openPage(page, name) {
  await page.click(`nav a[href="#${name}"]`);
  await page.locator(`nav a.on[href="#${name}"]`).waitFor();
  const table = page.locator('#view .results table').first();
  await table.locator('tbody tr').first().waitFor();
  await table.evaluate(el => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  return table;
}

async function assertHeaderAlignment(table, expectedDirection) {
  const result = await table.evaluate(el => {
    const th = el.querySelector('thead th');
    const td = el.querySelector('tbody td');
    const header = getComputedStyle(th);
    const cell = getComputedStyle(td);
    const headers = [...el.querySelectorAll('thead th')].map(node => {
      const range = document.createRange();
      range.selectNodeContents(node);
      const text = range.getBoundingClientRect();
      const box = node.getBoundingClientRect();
      return {
        text: node.textContent.trim(),
        leftGap: text.left - box.left,
        rightGap: box.right - text.right,
        boxWidth: box.width,
        textWidth: text.width,
      };
    });
    return {
      direction: document.documentElement.dir,
      headerAlign: header.textAlign,
      cellAlign: cell.textAlign,
      background: header.backgroundColor,
      weight: header.fontWeight,
      padding: `${header.paddingTop} ${header.paddingLeft}`,
      whiteSpace: header.whiteSpace,
      headers,
    };
  });
  assert.equal(result.direction, expectedDirection, 'document direction');
  assert.equal(result.headerAlign, result.cellAlign, 'header matches cell alignment');
  assert.notEqual(result.headerAlign, 'center', 'header is not centered');
  const slacked = result.headers.filter(h => Math.abs(h.rightGap - h.leftGap) > 4);
  assert.ok(slacked.length > 0, `at least one header has slack to verify visual alignment: ${JSON.stringify(result.headers)}`);
  for (const h of slacked) {
    if (expectedDirection === 'ltr') {
      assert.ok(h.leftGap < h.rightGap,
        `${h.text} text sits at the left: left=${h.leftGap} right=${h.rightGap}`);
    } else {
      assert.ok(h.rightGap < h.leftGap,
        `${h.text} text sits at the right: left=${h.leftGap} right=${h.rightGap}`);
    }
  }
  assert.notEqual(result.background, 'rgba(0, 0, 0, 0)', 'header keeps its background');
  assert.equal(result.weight, '550', 'header keeps its font weight');
  assert.equal(result.padding, '12px 12px', 'header keeps its padding');
  assert.equal(result.whiteSpace, 'nowrap', 'header keeps single-line text');
}

async function main() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    const page = await browser.newPage({
      locale: 'zh-CN', timezoneId: 'UTC', reducedMotion: 'reduce', serviceWorkers: 'block',
    });
    page.setDefaultTimeout(5000);
    const errors = [];
    await serve(page, errors);
    await page.goto(origin + '/#logs');
    await page.fill('#user', 'tester');
    await page.fill('#password', 'synthetic');
    await page.click('#login .abtn');
    await page.locator('#view .results table').first().locator('tbody tr').first().waitFor();

    for (const name of ['logs', 'audit', 'keys', 'clients']) {
      const table = await openPage(page, name);
      await assertHeaderAlignment(table, 'ltr');
    }

    await page.locator('[data-language]').selectOption('ar');
    await page.locator('html[dir="rtl"]').waitFor();
    for (const name of ['logs', 'audit', 'keys', 'clients']) {
      const table = await openPage(page, name);
      await assertHeaderAlignment(table, 'rtl');
    }

    assert.deepEqual(errors, [], 'no page errors or unexpected requests');
    console.log('071 table header alignment passed (LTR and RTL)');
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exit(1); });
