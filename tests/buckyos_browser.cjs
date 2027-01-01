// 062 T-08..11. Chromium runs the shipped console, SDK and TLS WASM against
// disposable SKV servers. Only the Zone cookie endpoint and explicit faults
// are simulated. Keep credentials, response bodies and browser traces private.
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright-core');

module.exports = async function testBrowser({origin, mode, token, claims, identity}) {
  const app = mode === 'buckyos';
  const browser = await chromium.launch({
    executablePath: process.env.SKV_CHROME,
    args: ['--no-proxy-server', '--host-resolver-rules=MAP ssh.lab.localhost 127.0.0.1', '--ignore-certificate-errors'],
  });
  let step = 'launch';
  try {
    const context = await browser.newContext({ignoreHTTPSErrors: true, locale: 'zh-CN'});
    context.setDefaultTimeout(20000);
    const page = await context.newPage();
    const requests = [];
    const sockets = [];
    let leaked = false;
    let status = 200;
    let switched = false;
    let refreshCount = 0;
    let hold;
    page.on('pageerror',e=>console.error('Page error',e.name));
    page.on('websocket', socket => sockets.push(socket));
    page.on('request', request => requests.push(request.url()));
    page.on('console', msg => {
      if (token && msg.text().includes(token)) leaked = true;
    });
    if (app) {
      await context.route(origin + '/sso_refresh', async route => {
        refreshCount++;
        if (hold) await hold;
        const account = switched ? {...identity, user_id: 'another-user'} : identity;
        await route.fulfill({status, json: status === 200 ?
          {session_token: token, identity: account} : {error: 'unavailable'}});
      });
    }
    const loginError = async pattern => {
      await page.locator('#login-error').filter({hasText: pattern}).waitFor();
      assert.equal(await page.locator('#exit').isVisible(), false);
    };
    const admin = async () => {
      await page.locator('#exit').waitFor();
      assert.equal(await page.locator('#who').textContent(), identity.user_id);
    };
    const start = () => page.goto(origin + '/#keys');
    const submit = () => page.locator('#login .abtn').press('Enter');
    const state = () => page.evaluate(async () => {
      const {api} = await import('/console/ui.js');
      return (await api('/vault/state')).state;
    });

    step = 'T-08 login';
    if (app) {
      status = 401;
      await page.goto(origin + '/?filter=omit#keys');
      await loginError(/先登录/);
      assert.equal(await page.locator('#user').isVisible(), false);
      const link = page.locator('#platform-login');
      await link.focus();
      const target = new URL(await link.getAttribute('href'));
      assert.equal(target.origin, 'https://sys.lab.localhost');
      assert.equal(target.searchParams.get('redirect_url'), origin + '/');
      assert.equal(requests.filter(url => url.startsWith(target.origin)).length, 0);
      status = 503;
      await submit();
      await loginError(/暂不可用/);
      status = 403;
      await submit();
      await loginError(/没有此应用/);
      status = 200;
    }
    const login = app && page.waitForResponse(origin + '/account/buckyos_login');
    await start();
    if (!app) {
      await page.locator('#user').fill('alice');
      await page.locator('#password').fill('local-password-062');
      await page.locator('#password').press('Enter');
    }
    await admin();
    if (app) {
      const {expires_at} = await (await login).json();
      const now = Math.floor(Date.now() / 1000);
      assert.ok(expires_at > now && expires_at <= Math.min(now + 300, claims.exp));
    }
    if (!app) assert.equal(requests.some(url => /buckyos\.js|sso_refresh/.test(url)), false);

    step = 'T-10/11 initial vault state and authenticated TLS';
    assert.equal(await state(), 'uninitialized');
    assert.equal(sockets.length, 0);
    const unlock = page.locator('form[data-vault-unlock]');
    await unlock.locator('[name=passphrase]').fill('Synthetic#062');
    await unlock.locator('[name=confirm]').fill('Synthetic#062');
    await unlock.locator('button[type=submit]').click();
    await page.locator('[data-import]:enabled').waitFor();
    await unlock.waitFor({state: 'detached'});
    assert.equal(await state(), 'unlocked');
    assert.ok(sockets.length > 0);
    assert.ok(sockets.every(s => s.url() === origin.replace(/^http/, 'ws') + '/api/admin/v1/secure-channel'));

    step = 'T-11 independent private operation confirmation';
    await page.locator('[data-generate]').click();
    await page.locator('dialog[open] [type=submit]').click();
    await page.locator('[data-detail]').first().click();
    await page.locator('[data-view-private]').click();
    const view = page.locator('dialog[data-transfer="key.private_view"][open]');
    await view.locator('[name=passphrase]').fill('Wrong#062xx');
    await view.locator('[type=submit]').click();
    await view.locator('[role=alert]').filter({hasText: /口令/}).waitFor();
    assert.equal(await page.locator('[data-private-key]').count(), 0);
    await page.keyboard.press('Escape');
    await view.waitFor({state: 'detached'});
    await page.keyboard.press('Escape');
    await page.locator('dialog[open]').waitFor({state: 'detached'});

    step = 'T-09/10 renewal and no write replay';
    let writes = 0;
    const path = origin + '/api/admin/v1/keys';
    await page.route(path, async route => {
      if (route.request().method() !== 'POST') return route.continue();
      writes++;
      return route.fulfill({status: 401, json: {}});
    });
    const before = refreshCount;
    const result = await page.evaluate(async () => {
      const {api} = await import('/console/ui.js');
      try {
        await api('/keys', {method: 'POST', body: {}});
      } catch (error) {
        return error.status;
      }
    });
    assert.equal(result, 401);
    assert.equal(writes, 1);
    assert.equal(await state(), 'unlocked');
    if (app) assert.equal(refreshCount, before + 1);
    else assert.ok(requests.some(url => url.endsWith('/account/refresh_session')));
    await page.unroute(path);
    if (!app) {
      await page.locator('#exit').click();
      await page.locator('#user').waitFor();
      assert.equal(await page.locator('#password').inputValue(), '');
      const language = page.locator('[data-language]');
      await language.selectOption({index:2});
      await language.selectOption({index:0});
      await page.locator('#user').fill('bob');
      await page.locator('#password').fill('bob-local-password-062');
      await page.locator('#password').press('Enter');
      await page.locator('#exit').waitFor();
      assert.equal(await page.locator('#who').textContent(),'bob');
      assert.equal(await state(),'uninitialized');
      assert.equal(await page.locator('[data-detail]').count(),0);
      await page.locator('#lock-exit').press('Enter');
      await page.locator('#user').waitFor();
      assert.equal(await page.locator('#password').inputValue(), '');
      return;
    }

    step = 'T-09 concurrent renewal and logout';
    await page.locator('[data-import]').click();
    await page.locator('dialog[open] [name=passphrase]').fill('Synthetic#062');
    await page.locator('dialog[open] [name=private_key]').fill('synthetic-form-data');
    const statePath = origin + '/api/admin/v1/vault/state';
    await page.route(statePath, route => route.fulfill({status: 401, json: {}}));
    let release;
    hold = new Promise(resolve => { release = resolve; });
    const count = refreshCount;
    const renewal = page.waitForRequest(origin + '/sso_refresh');
    await page.evaluate(async () => {
      const {api} = await import('/console/ui.js');
      window.pendingReads = Promise.allSettled([api('/vault/state'), api('/vault/state')]);
    });
    await renewal;
    await page.locator('dialog[open]').waitFor({state: 'detached'});
    await page.locator('#exit').click();
    release();
    hold = null;
    assert.ok(await page.evaluate(async () => (await window.pendingReads).every(r => r.status === 'rejected')));
    assert.equal(refreshCount, count + 1);
    await loginError(/退出/);
    assert.ok(sockets.every(s => s.isClosed()));
    assert.equal(await page.locator('[name=private_key], [name=passphrase]').count(), 0);
    assert.equal(requests.some(url => url.includes('sso_logout') || url.includes(token)), false);
    assert.ok(!leaked);
    assert.ok(await page.evaluate(value => !JSON.stringify([localStorage, sessionStorage]).includes(value), token));

    for (const change of [true, false]) {
      step = change ? 'T-09 account switch' : 'T-09 renewal denied';
      await submit();
      await admin();
      switched = change;
      status = change ? 200 : 403;
      await assert.rejects(state);
      await loginError(change ? /切换/ : /没有此应用/);
      switched = false;
      status = 200;
    }
    await page.unroute(statePath);

    step = 'T-10 tampered exchange';
    const oldSockets = sockets.length;
    const fault = await page.evaluate(async () => {
      const response = await fetch('/console/ui.js');
      return response.text();
    });
    await page.addInitScript(() => {
      const original = window.fetch;
      window.fetch = async (...args) => {
        const response = await original(...args);
        if (!response.url.endsWith('/account/buckyos_login') || !response.ok) return response;
        const data = await response.json();
        const field = location.search === '?key' ? 'proof_public_key' : 'signature';
        data[field] = (data[field][0] === 'A' ? 'B' : 'A') + data[field].slice(1);
        return Response.json(data);
      };
    });
    for (const field of ['key', 'signature']) {
      await page.goto(origin + '/?' + field);
      await loginError(/服务端身份/);
    }
    const exchangeCount = requests.filter(url => url.endsWith('/account/buckyos_login')).length;
    for (const missing of [true, false]) {
      step = missing ? 'T-10 absent pin' : 'T-10 wrong instance';
      const body = missing ?
        fault.replace(/const skvTrust = Object\.freeze\(.*?\);/, 'const skvTrust = null;') :
        fault.replace(/"instance_hash":"[^"]+"/, '"instance_hash":"' + 'A'.repeat(43) + '"');
      assert.ok(body !== fault);
      await page.route(origin + '/console/ui.js', route => route.fulfill({contentType: 'text/javascript', body}));
      await page.goto(origin + '/?fault');
      await loginError(missing ? /应用地址|服务端身份/ : /没有此应用/);
      await page.unroute(origin + '/console/ui.js');
    }
    assert.equal(sockets.length, oldSockets);
    assert.equal(requests.filter(url => url.endsWith('/account/buckyos_login')).length, exchangeCount);

    step = 'T-08 desktop embedding';
    await page.close();
    for (const allowed of [true, false]) {
      const parent = await context.newPage();
      const host = allowed ? 'https://sys.lab.localhost/' : 'https://foreign.lab.localhost/';
      // Intercepted top-level documents have unknown address space. Allow
      // both test origins to reach loopback so only frame-ancestors decides.
      await context.grantPermissions(['local-network-access'],{origin:host});
      let cspBlocked = false;
      parent.on('console', m=>{ if (m.text().includes('frame-ancestors')) cspBlocked = true; });
      await parent.route(host, route => route.fulfill({contentType: 'text/html', body: '<iframe width="1200" height="800" src="' + origin + '/"></iframe>'}));
      await parent.goto(host);
      if (allowed) {
        const embedded = parent.frameLocator('iframe');
        await embedded.locator('#exit').waitFor({timeout:35000}).catch(async error=>{
          const message = await embedded.locator('#login-error').textContent({timeout:500}).catch(()=>null);
          console.error('embedded state',parent.frames().map(f=>f.url().split('?')[0]),message?.match(/[\u4e00-\u9fa5]+/g)?.join(' ') ?? 'no error text');
          throw error;
        });
      }
      else {
        assert.equal(await parent.frameLocator('iframe').locator('#login').count(), 0);
        assert.ok(cspBlocked,'expected a frame-ancestors denial');
      }
      await parent.close();
    }
  } catch (error) {
    // Playwright call logs can contain request/field values.
    const line = error.stack?.match(/buckyos_browser\.cjs:(\d+)/)?.[1] || '?';
    console.error(error.message.match(/net::ERR_[A-Z0-9_]+|Timeout [0-9]+ms|[A-Za-z]+Error: [A-Za-z ]+/)?.[0] ?? error.code ?? 'browser failure');
    throw new Error(mode + ' ' + step + ' failed (' + error.name + ', line ' + line + ')');
  } finally {
    await browser.close();
  }
};
