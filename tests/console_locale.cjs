// Locale coverage (TC-005 / TC-008) and standalone switching (067 TC-001 to TC-004).
// All requests stop at Playwright. No server, desktop, or real accounts are used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {chromium} = require('playwright-core');

const root = 'src/skv-server/console/';
const origin = 'http://127.0.0.1';
const locales = {
  'zh-CN': 'zh-Hans-SG', 'zh-TW': 'zh-Hant-HK', en: 'en-GB', ja: 'ja-JP',
  ko: 'ko-KR', fr: 'fr-CA', de: 'de-AT', es: 'es-MX', ru: 'ru-RU', ar: 'ar-EG',
};
const raw = '开发 <b>登录</b> & "{0}"';
const keyId = 'b'.repeat(32);
const epoch = Date.parse('2026-12-20T12:15:00Z');

function catalog(lang) {
  const messages = lang === 'zh-CN' ? null : JSON.parse(
    fs.readFileSync(root + 'locales/' + lang + '.js', 'utf8').trim().slice('export default '.length, -1));
  return (key, ...values) => (messages ? messages[key] : key)
    .replace(/\{(\d+)\}/g, (_, i) => values[i]);
}

// Only replace a successful login in the in-memory response. The first login
// still exercises the actual account request, translated failure and recovery.
const fixture = `
const regularLogin = login;
login = async (user, password) => {
  if (password !== 'synthetic-success') return regularLogin(user, password);
  session = {access: 'fixture'};
  return user;
};
`;

async function serve(page, errors) {
  const state = {writes: [], queries: []};
  const pending = new Promise(resolve => { state.releaseOverview = resolve; });
  const credential = {
    label: raw, client_id: 'c'.repeat(32), ak_id: 'a'.repeat(32),
    status: 'active', environment: 'development', allowed_cidrs: [],
  };
  const summary = {total: 1, by_status: {active: 1}, by_environment: {development: 1}};
  const overview = {
    generated_at_ms: epoch, credentials: {available: true, summary},
    runtime: {version: '0.1.0', environment: '开发', region: 'eu', listeners: [],
      process: {pid: 42, started_at_ms: epoch}},
    keys: {available: false, reason: 'vault_unavailable'},
    signing: {available: false, reason: 'signing_events_unavailable'},
    alarms: {available: false, reason: 'not_configured'},
    pending: {unavailable: [], items: [{
      level: 'P1', kind: 'sign_error', title: '24 小时内有 7 次签名失败',
      detail: '诊断日志中 error 结果的签名请求', link: {page: 'sign-logs', query: {outcome: 'error'}},
    }]},
  };
  let failAudit = true;
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const json = (body, status = 200) => route.fulfill({json: body, status});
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
      const resource = path.slice('/api/admin/v1'.length);
      if (request.method() === 'GET') {
        state.queries.push([resource, Object.fromEntries(url.searchParams)]);
        switch (resource) {
          case '/overview':
            await pending;
            return json(overview);
          case '/keys':
            return json({keys: state.writes.map(body => ({...body, key_id: keyId, created_at: epoch / 1000})),
              summary: {total: state.writes.length, by_algorithm: {}}});
          case '/client-credentials':
            return json({credentials: [credential], summary});
          case '/sign-logs':
            return json({entries: []});
          case '/alarms/channels':
            return json({channels: [{name: raw, kind: 'email', state: 'enabled'}],
              summary: {enabled: 1, paused: 0, total: 1}});
          case '/alarms/admin-login-notification':
            return json({notify_on_login: false, notify_channels: []});
          case '/audit-events':
            if (failAudit) {
              failAudit = false;
              return json({}, 503);
            }
            return json({entries: [{recorded_at_ms: epoch, actor: 'admin:登录', action: 'admin_login',
              object: raw, source: '192.0.2.0/24'}]});
        }
      } else if (request.method() === 'POST' && resource === '/keys') {
        state.writes.push(request.postDataJSON());
        return json({key_id: keyId});
      }
    }
    errors.push(request.method() + ' ' + request.url());
    return route.abort();
  });
  return state;
}

const role = (scope, type, name) => scope.getByRole(type, {name, exact: true});
async function textIs(locator, expected) {
  await locator.waitFor();
  assert.equal(await locator.textContent(), expected);
}

// Playwright verifies hit testing. Also check that the full button is in view
// after scrolling, including in the horizontally scrollable RTL tables.
async function usable(button) {
  await button.click({trial: true});
  assert.ok(await button.evaluate(el => {
    const r = el.getBoundingClientRect();
    return r.left >= -1 && r.top >= -1 && r.bottom <= innerHeight + 1 && r.right <= innerWidth + 1
      && el.scrollWidth <= el.clientWidth + 1;
  }), String(button));
}

async function lateMessage(page, lang, input, value) {
  await input.focus();
  await page.evaluate(async locale => {
    for (const type of ['frame.init', 'frame.localeChanged']) {
      const done = new Promise(resolve => window.addEventListener('message', resolve, {once: true}));
      window.postMessage({protocol: 'buckyos.app-frame', version: 1, type,
        payload: {nonce: 'local', windowId: 'test', theme: {mode: 'light'}, locale}}, location.origin);
      await done;
    }
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  }, lang === 'ar' ? 'fr' : 'ar');
  assert.equal(await page.locator('html').getAttribute('lang'), lang);
  assert.equal(await input.inputValue(), value);
  assert.ok(await input.evaluate(el => el === document.activeElement));
}

async function exercise(browser, lang, tag) {
  const t = catalog(lang);
  const rtl = lang === 'ar';
  const narrow = ['de', 'fr', 'es', 'ru', 'ar'].includes(lang);
  const page = await browser.newPage({
    locale: 'en-US', timezoneId: 'UTC', reducedMotion: 'reduce', serviceWorkers: 'block',
    viewport: narrow ? {width: 360, height: 640} : {width: 1280, height: 850},
  });
  const errors = [];
  const state = await serve(page, errors);
  try {
    page.setDefaultTimeout(5000);
    await page.clock.setFixedTime(epoch);
    await page.addInitScript(pref => {
      Object.defineProperty(navigator, 'languages', {get: () => ['nl-NL', pref, 'fr']});
    }, tag);
    await page.goto(origin + '/?locale=' + (rtl ? 'de' : 'ar'));
    const user = page.getByLabel(t('管理员账号'), {exact: true});
    const password = page.getByLabel(t('密码'), {exact: true});
    await user.waitFor();
    assert.equal(await page.title(), t('skv-agent · 服务端管理台'));
    assert.equal(await page.locator('html').getAttribute('dir'), rtl ? 'rtl' : 'ltr');
    assert.equal(await user.getAttribute('placeholder'), t('请输入账号'));
    await textIs(page.locator('h1'), t('登录管理台'));
    await user.fill('登录');
    await password.fill('synthetic-error');
    await lateMessage(page, lang, password, 'synthetic-error');
    const reveal = role(page, 'button', t('显示密码'));
    await reveal.press('Space');
    assert.equal(await password.getAttribute('type'), 'text');
    await role(page, 'button', t('登录')).click();
    await textIs(page.locator('#login-error'), t('登录失败，请检查账号、密码及系统时间。'));
    assert.equal(await password.inputValue(), '');
    assert.equal(await password.getAttribute('type'), 'password');
    assert.ok(await password.evaluate(el => el === document.activeElement));
    await password.fill('synthetic-success');
    await password.press('Enter');
    const view = page.locator('#view');
    await textIs(view.getByRole('status'), t('正在加载…'));
    state.releaseOverview();
    await textIs(page.locator('#who'), '登录');
    await textIs(view.locator('.pending-item strong'), t('24 小时内有 {0} 次签名失败', 7));
    await textIs(view.locator('.pending-item .muted'), t('诊断日志中 error 结果的签名请求'));
    await view.getByText('开发', {exact: true}).waitFor();
    const nav = role(page, 'navigation', t('管理台'));
    const refresh = role(page, 'button', t('刷新'));
    assert.equal(await refresh.getAttribute('title'), t('重新加载当前页面数据'));
    async function visit(key, hash) {
      const label = t(key);
      const link = role(nav, 'link', label);
      assert.equal(await link.getAttribute('href'), '#' + hash);
      await usable(link);
      if (hash !== 'overview') await link.click();
      await page.locator('nav [href="#' + hash + '"][aria-current=page]').waitFor();
      await textIs(page.locator('#title'), label);
      assert.equal(await page.title(), label + ' · skv-agent');
    }
    await visit('概览', 'overview');
    await visit('托管密钥', 'keys');
    await textIs(view.locator('.results p.card'), t('密钥库为空，可生成密钥、导入单把私钥或从加密包恢复。'));
    await role(view, 'button', t('生成密钥')).press('Enter');
    const modal = role(page, 'dialog', t('生成密钥'));
    await modal.waitFor();
    const comment = modal.getByLabel(t('注释'), {exact: true});
    await comment.fill(raw);
    await lateMessage(page, lang, comment, raw);
    const date = modal.locator('[name=expires_at]');
    assert.equal(await date.getAttribute('aria-label'), t('{0} 日期', t('到期时间（本地时间，留空永不过期）')));
    await date.fill('2022-01-01');
    await modal.locator('[name=expires_at_time]').fill('13:00');
    const submit = role(modal, 'button', t('生成密钥'));
    await usable(submit);
    await submit.click();
    await textIs(modal.getByRole('alert'), t('请选择未来的到期时间'));
    assert.deepEqual(state.writes, []);
    await date.fill('2030-01-01');
    await submit.click();
    await textIs(view.locator('tbody strong'), raw);
    const expectedWrite = {algorithm: 'ssh-ed25519', comment: raw, expires_at: Date.parse('2030-01-01T13:00Z') / 1000};
    assert.deepEqual(state.writes, [expectedWrite]);
    await view.locator('[data-delete]').click();
    const remove = role(page, 'dialog', t('永久删除密钥'));
    await textIs(remove.locator('p.error'), t('删除后，所有客户端都将无法再使用此密钥签名。此操作无法撤销。'));
    await usable(role(remove, 'button', t('确认永久删除')));
    await role(remove, 'button', t('取消')).click();
    await remove.waitFor({state: 'hidden'});

    await visit('客户端授权', 'clients');
    await textIs(view.locator('tbody strong'), raw);
    await textIs(view.locator('tbody .pill'), t('已启用'));
    assert.equal(await view.locator('tbody b').count(), 0);
    await textIs(view.locator('tbody td').nth(1), t('开发'));
    await usable(view.locator('[data-issue]'));

    await visit('签名日志', 'logs');
    await textIs(view.locator('.results p.empty'), t('没有符合条件的记录'));
    const custom = role(view, 'button', t('自定义'));
    await usable(custom);
    await custom.press('Space');
    const picker = role(page, 'dialog', t('自定义时间范围'));
    await picker.getByLabel(t('月'), {exact: true}).waitFor();
    assert.equal((await picker.locator('.range-days > span').allTextContents()).join(''), t('一二三四五六日'));
    await picker.locator('[data-date="2026-12-19"]').press(rtl ? 'ArrowLeft' : 'ArrowRight');
    assert.equal(await page.evaluate(() => document.activeElement.dataset.date), '2026-12-20');
    await page.keyboard.press('Escape');
    await picker.waitFor({state: 'hidden'});
    await view.locator('[name=outcome]').selectOption('denied');
    const query = page.waitForResponse(response => new URL(response.url()).searchParams.get('outcome') === 'denied');
    await role(view, 'button', t('查询')).click();
    await query;
    await textIs(view.locator('.results p.empty'), t('没有符合条件的记录'));
    assert.equal(state.queries.at(-1)[1].outcome, 'denied');

    await visit('报警端', 'alarms');
    await textIs(view.locator('[data-channel] h3'), raw);
    await role(view, 'button', t('发送测试告警')).click();
    const send = role(page, 'dialog', t('发送测试告警'));
    await textIs(send.locator('p'), t('将向{0}实际发送测试消息，确认发送？', '“' + raw + '”'));
    await usable(role(send, 'button', t('确认发送')));
    await send.locator('header').getByRole('button', {name: t('关闭'), exact: true}).click();

    await visit('审计日志', 'audit');
    await textIs(view.getByRole('alert'), t('服务暂不可用，请检查服务配置和存储状态。'));
    await refresh.click();
    const cells = view.locator('tbody td');
    const formatted = await page.evaluate(([ms, locale]) =>
      new Date(ms).toLocaleString(locale, {hourCycle: 'h23'}), [epoch, lang]);
    await textIs(cells.nth(0), formatted);
    await textIs(cells.nth(1), 'admin:登录');
    await textIs(cells.nth(2).locator('.pill'), t('管理员登录'));
    await textIs(cells.nth(2).locator('.muted'), 'admin_login');
    await textIs(cells.nth(3), raw);
    assert.equal(await cells.nth(4).evaluate(el => getComputedStyle(el).direction), 'ltr');
    assert.equal(await page.locator('body').evaluate(el => getComputedStyle(el).direction), rtl ? 'rtl' : 'ltr');
    await role(page, 'button', t('退出')).click();
    await textIs(page.locator('#login-error'), t('已退出当前页面。'));
    assert.equal(await user.inputValue(), '');
    assert.deepEqual(state.writes, [expectedWrite]);
    assert.deepEqual(errors, []);
    console.log('TC-005 TC-008', lang, narrow ? '360px' : '1280px', 'passed');
  } catch (error) {
    console.error(lang, page.url(), errors);
    throw error;
  } finally {
    state.releaseOverview();
    await page.close();
  }
}

const preference = 'skv-agent.locale';
const picker = page => page.locator('select[data-language]');

async function checkLanguage(page, lang, selection = lang) {
  const t = catalog(lang);
  await page.locator('html[lang="' + lang + '"]').waitFor();
  assert.equal(await page.locator('html').getAttribute('dir'), lang === 'ar' ? 'rtl' : 'ltr');
  const control = role(page, 'combobox', t('语言'));
  assert.equal(await control.inputValue(), selection);
  assert.equal(await control.locator('option').first().textContent(), t('跟随浏览器'));
  return t;
}

async function checkLoginLanguage(page, lang, selection) {
  await page.locator('#login .abtn:enabled').waitFor();
  const t = await checkLanguage(page, lang, selection);
  assert.equal(await page.title(), t('skv-agent · 服务端管理台'));
  await textIs(page.locator('h1'), t('登录管理台'));
  await textIs(page.locator('#auth-hint'), t('使用服务端配置的管理员账号登录。'));
  await textIs(page.locator('#login .abtn'), t('登录'));
  assert.equal(await page.locator('#user').getAttribute('placeholder'), t('请输入账号'));
}

async function manualSwitch(browser) {
  const context = await browser.newContext({locale: 'fr-CA', serviceWorkers: 'block', reducedMotion: 'reduce'});
  const errors = [];
  try {
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    const state = await serve(page, errors);
    state.releaseOverview();
    await page.setViewportSize({width: 360, height: 640});
    await page.goto(origin);
    await checkLoginLanguage(page, 'fr', '');
    await page.evaluate(() => {
      window.submitted = [];
      document.addEventListener('submit', event => submitted.push(event.target.id), true);
    });
    const control = picker(page);
    const codes = await control.evaluate(el => [...el.options].map(option => option.value));
    assert.equal(codes[0], '');
    assert.deepEqual(codes.slice(1).sort(), Object.keys(locales).sort());
    const user = page.locator('#user');
    const password = page.locator('#password');
    await user.fill('tester');
    await password.fill('synthetic-success');
    await usable(control);
    await control.focus();
    for (const lang of codes.slice(1)) {
      await page.keyboard.press('ArrowDown');
      await checkLoginLanguage(page, lang);
      assert.ok(await control.evaluate(el => document.activeElement === el));
      assert.equal(await user.inputValue(), 'tester');
      assert.equal(await password.inputValue(), 'synthetic-success');
      assert.equal(await password.getAttribute('type'), 'password');
      assert.deepEqual(await page.evaluate(() => ({...localStorage})), {[preference]: lang});
    }
    assert.deepEqual(await page.evaluate(() => submitted), []);
    console.log('067 TC-001 keyboard switching in all ten languages passed');

    await password.press('Enter');
    await page.locator('#view .pending-item').waitFor();
    await page.locator('nav a[href="#logs"]').click();
    const view = page.locator('#view');
    await view.locator('.results p.empty').waitFor();
    const source = view.locator('[name=source_ip]');
    const outcome = view.locator('[name=outcome]');
    await source.fill('192.0.2.47');
    await outcome.selectOption('denied');
    const url = page.url();
    for (const [width, key, lang] of [[1280, 'Home', 'fr'], [360, 'End', codes.at(-1)]]) {
      await page.setViewportSize({width, height: 640});
      await usable(control);
      await control.press(key);
      const t = await checkLanguage(page, lang, key === 'Home' ? '' : lang);
      assert.equal(page.url(), url);
      assert.equal(await page.title(), t('签名日志') + ' · skv-agent');
      await textIs(page.locator('#title'), t('签名日志'));
      await textIs(page.locator('nav [aria-current=page]'), t('签名日志'));
      await textIs(view.locator('.results p.empty'), t('没有符合条件的记录'));
      assert.equal(await page.locator('#who').textContent(), 'tester');
      assert.equal(await source.inputValue(), '192.0.2.47');
      assert.equal(await outcome.inputValue(), 'denied');
      await usable(control);
      await usable(role(page, 'button', t('刷新')));
      await usable(role(page, 'button', t('退出')));
    }
    assert.deepEqual(await page.evaluate(() => submitted), ['login']);
    assert.deepEqual(state.writes, []);
    assert.ok(state.queries.every(([, query]) => !query.source_ip && !query.outcome));
    // Exercise an authenticated request after both switches.
    const queried = page.waitForResponse(r => new URL(r.url()).searchParams.get('source_ip') === '192.0.2.47');
    await view.locator('.filters .primary').click();
    await queried;
    assert.equal(state.queries.at(-1)[1].outcome, 'denied');
    console.log('067 TC-002 session and unsent filters at 1280px and 360px passed');

    await page.close();
    const reopened = await context.newPage();
    reopened.setDefaultTimeout(5000);
    await serve(reopened, errors);
    await reopened.goto(origin);
    await checkLoginLanguage(reopened, codes.at(-1));
    await picker(reopened).press('Home');
    await checkLoginLanguage(reopened, 'fr', '');
    assert.equal(await reopened.evaluate(key => localStorage.getItem(key), preference), null);
    await reopened.reload();
    await checkLoginLanguage(reopened, 'fr', '');
    assert.deepEqual(errors, []);
    console.log('067 TC-003 persisted and cleared preference passed');
  } finally {
    await context.close();
  }
}

async function unavailableStorage(browser, fault) {
  const page = await browser.newPage({locale: 'en-US', serviceWorkers: 'block'});
  const errors = [];
  try {
    page.setDefaultTimeout(5000);
    const state = await serve(page, errors);
    state.releaseOverview();
    await page.addInitScript(({fault, preference}) => {
      if (fault === 'invalid') localStorage.setItem(preference, '../ar');
      if (fault === 'blocked') Object.defineProperty(window, 'localStorage', {
        get() { throw new DOMException('Blocked', 'SecurityError'); },
      });
      if (fault === 'readonly') {
        Storage.prototype.setItem = Storage.prototype.removeItem = () => {
          throw new DOMException('Read only', 'QuotaExceededError');
        };
      }
    }, {fault, preference});
    await page.goto(origin);
    await checkLoginLanguage(page, 'en', '');
    for (const lang of ['ar', '', 'de']) {
      await picker(page).selectOption({value: lang});
      await checkLoginLanguage(page, lang || 'en', lang);
    }
    await page.locator('#user').fill('tester');
    await page.locator('#password').fill('synthetic-success');
    await page.locator('#login .abtn').click();
    await page.locator('#view .pending-item').waitFor();
    await checkLanguage(page, 'de');
    assert.deepEqual(errors, []);
    console.log('067 TC-003', fault, 'storage and subsequent login passed');
  } finally {
    await page.close();
  }
}

async function pendingMode(browser) {
  const page = await browser.newPage({locale: 'en-US', serviceWorkers: 'block'});
  const errors = [];
  try {
    page.setDefaultTimeout(5000);
    await serve(page, errors);
    await page.addInitScript(key => localStorage.setItem(key, 'ar'), preference);
    const gate = Promise.withResolvers();
    await page.route('**/account/auth_config', async route => {
      await gate.promise;
      await route.fulfill({status: 503, json: {}});
    }, {times: 1});
    const config = page.waitForRequest('**/account/auth_config');
    await page.goto(origin);
    await config;
    const noSwitch = async () => {
      assert.equal(await picker(page).isVisible(), false);
      assert.equal(await page.locator('html').getAttribute('lang'), 'en');
    };
    await noSwitch();
    gate.resolve();
    const retry = role(page, 'button', catalog('en')('重试'));
    await retry.waitFor();
    await noSwitch();
    await retry.click();
    await checkLoginLanguage(page, 'ar');
    assert.deepEqual(errors, []);
    console.log('067 TC-004 pending and failed mode detection, then local retry passed');
  } finally {
    await page.close();
  }
}

async function run() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    await manualSwitch(browser);
    for (const fault of ['invalid', 'blocked', 'readonly']) await unavailableStorage(browser, fault);
    await pendingMode(browser);
    for (const [lang, tag] of Object.entries(locales)) await exercise(browser, lang, tag);
  } finally {
    await browser.close();
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
