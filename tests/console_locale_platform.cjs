// TC-006 and 067 TC-004. Exercise the shipped console and AppFrameClient in cross-origin frames.
// All HTTP requests terminate in Playwright. Account and Zone data are synthetic.
'use strict';
const assert = require('node:assert/strict');
const {createECDH, createHash} = require('node:crypto');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright-core');

const root = path.join(__dirname, '../src/skv-server/console');
const read = file => readFileSync(path.join(root, file), 'utf8');
const app = 'https://ssh.lab.localhost';
const shell = 'https://sys.lab.localhost';
const appid = 'skv-agent.skvtest.bns.did';
const instance = appid + '@alice';
const trust = {
  zone_host: 'lab.localhost',
  proof_public_key: createECDH('prime256v1').generateKeys().toString('base64url'),
  instance_hash: createHash('sha256').update(instance).digest('base64url'),
};
const claims = {
  iss: 'verify-hub', token_use: 'session', principal_kind: 'user', target_kind: 'app',
  appid, sub: 'alice', app_owner_user_id: 'alice', app_instance_id: instance,
  exp: Math.floor(Date.now() / 1000) + 3600,
};
const token = 'fixture.' + Buffer.from(JSON.stringify(claims)).toString('base64url') + '.fixture';
const preference = 'skv-agent.locale';

// Only the retry after the real SDK preference flow and a denied login uses
// this in-memory session. The console still handles sign-in and routing.
const successfulRetry = `
const originalExchange = exchangeBuckyOS;
exchangeBuckyOS = async (...args) => window.fixture?.allowLogin
  ? {access: 'fixture', subject: 'alice', expiresAt: Date.now() + 240000}
  : originalExchange(...args);
`;

// Leave the real SDK preference cache, frame protocol and claims parser in place.
function accountFixture(SDK, {account, anonymous}, token) {
  const state = window.fixture = {reads: 0, logouts: [], messages: [], user: 'alice'};
  addEventListener('message', event => {
    if (event.data?.type === 'frame.init') state.messages.push(event.origin);
  });
  return class extends SDK {
    async initBuckyOS() {
      this.currentRuntime = {clearAuthState() {}};
    }
    getAppId() { return 'skv-agent.skvtest.bns.did'; }
    async getCurrentIdentity() {
      return anonymous ? {kind: 'anonymous'} :
        {kind: 'account', user_id: state.user, zone_host: 'lab.localhost', restricted: false};
    }
    getServiceRpcClient(service) {
      return {async call(method) {
        if (service !== 'control-panel' || method !== 'user.preferences.get') throw Error('Unexpected RPC');
        state.reads++;
        if (account === 'throw' || state.user === 'bob') throw new Error('Preferences unavailable');
        if (account === 'late') return new Promise(resolve => {
          state.release = () => resolve({locale: 'ar'});
        });
        return {locale: account};
      }};
    }
    async getAccountInfo() { return {user_id: state.user, session_token: token}; }
    logout(clearCookies) {
      state.logouts.push(clearCookies);
      super.logout(clearCookies);
    }
  };
}

async function scenario(browser, options) {
  const {expected, desktop, anonymous, forged} = options;
  const parent = forged ? 'https://other.lab.localhost' : shell;
  const page = await browser.newPage({locale: 'en-US', serviceWorkers: 'block'});
  page.setDefaultTimeout(10000);
  const errors = [];
  const attempts = [];
  await page.addInitScript(({app, preference}) => {
    if (location.origin !== app) return;
    localStorage.setItem(preference, 'es');
    window.preferenceReads = 0;
    const get = Storage.prototype.getItem;
    Storage.prototype.getItem = function(key) {
      if (key === preference) window.preferenceReads++;
      return get.call(this, key);
    };
  }, {app, preference});
  page.on('pageerror', e => errors.push(e.name));
  page.on('websocket', () => errors.push('unexpected socket'));
  await page.route('**/*', async route => {
    const request = route.request();
    const {origin, pathname} = new URL(request.url());
    if (origin === parent && pathname === '/') {
      return route.fulfill({contentType: 'text/html', body: '<!doctype html><body></body>'});
    }
    if (pathname === '/favicon.ico') return route.fulfill({status: 204});
    if (origin === app) {
      if (pathname === '/') return route.fulfill({contentType: 'text/html', body: read('index.html')});
      if (pathname === '/account/auth_config') {
        return route.fulfill({json: {mode: 'buckyos', app_id: appid}});
      }
      if (pathname === '/account/buckyos_login' || pathname === '/sso_refresh') {
        attempts.push([request.method(), pathname, request.headers().authorization === 'Bearer ' + token]);
        return route.fulfill({status: 403, json: {}});
      }
      if (options.signIn && pathname === '/api/admin/v1/overview' && request.method() === 'GET' &&
          request.headers().authorization === 'Bearer fixture') {
        return route.fulfill({json: {
          generated_at_ms: Date.now(), runtime: {version: '0.1', listeners: [], process: {pid: 42}},
          credentials: {}, keys: {}, signing: {}, alarms: {}, pending: {unavailable: [], items: []},
        }});
      }
      if (pathname === '/console/wasm/buckyos.js') {
        const body = `import {BuckyOSSDK as SDK} from './bundle.js';
          export {AppFrameClient, parseSessionTokenClaims} from './bundle.js';
          export const BuckyOSSDK = (${accountFixture})(SDK, ${JSON.stringify(options)}, ${JSON.stringify(token)});`;
        return route.fulfill({contentType: 'text/javascript', body});
      }
      if (pathname === '/console/wasm/bundle.js') {
        return route.fulfill({contentType: 'text/javascript', body: read('wasm/buckyos.js')});
      }
      if (/^\/console\/(?:locales\/)?[\w-]+\.(?:css|js)$/.test(pathname)) {
        let body = read(pathname.slice('/console/'.length));
        if (pathname === '/console/ui.js') {
          body = body.replace('const skvTrust = null;', 'const skvTrust = ' + JSON.stringify(trust) + ';');
          if (options.signIn) body += successfulRetry;
        }
        return route.fulfill({contentType: pathname.endsWith('.css') ? 'text/css' : 'text/javascript', body});
      }
    }
    errors.push('unexpected request ' + pathname);
    return route.abort();
  });
  try {
    let client;
    if (options.direct) {
      await page.goto(app + '/?locale=ar');
      client = page.mainFrame();
    } else {
      await page.goto(parent);
      const loaded = page.waitForEvent('framenavigated', f => f.url().startsWith(app + '/'));
      await page.evaluate(({app, desktop}) => {
        const iframe = document.createElement('iframe');
        const nonce = 'fixture-frame-nonce';
        iframe.width = '960';
        iframe.height = '700';
        iframe.name = 'buckyos.app-frame:' + nonce;
        iframe.src = app + '/?locale=ar#bfp=' + nonce;
        window.sendInit = (locale, challenge = nonce) => iframe.contentWindow.postMessage({
          protocol: 'buckyos.app-frame', version: 1, type: 'frame.init',
          payload: {locale, nonce: challenge, theme: {mode: 'light'}, shellCapabilities: [], windowId: 'fixture'},
        }, app);
        window.hello = false;
        addEventListener('message', event => {
          if (event.origin !== app || event.source !== iframe.contentWindow ||
              event.data?.type !== 'frame.hello' || event.data.payload.nonce !== nonce || window.hello) return;
          window.hello = true;
          if (desktop === 'late') return;
          // Even a trusted parent cannot initialize this document with an old nonce.
          sendInit('ar', 'stale-nonce');
          sendInit(desktop);
        });
        document.body.append(iframe);
      }, {app, desktop});
      client = await loaded;
      if (forged) {
        // The SDK targets only the trusted origin. An unrelated parent that knows
        // the exact nonce must still be unable to influence the login language.
        await client.waitForFunction(() => !!window.fixture);
        await page.evaluate(() => sendInit('ar'));
      }
    }
    await client.locator('#login .abtn:enabled').waitFor();
    if (!options.direct) assert.equal(await page.evaluate(() => window.hello), !forged);
    const checkPlatform = async language => {
      assert.equal(await client.locator('html').getAttribute('lang'), language);
      assert.equal(await client.locator('select[data-language]').isVisible(), false);
      assert.equal(await client.getByRole('combobox').count(), 0);
      assert.equal(await client.evaluate(() => window.preferenceReads), 0);
      assert.equal(await client.evaluate(key => localStorage[key], preference), 'es');
      return JSON.parse(read('locales/' + language + '.js').trim().slice('export default '.length, -1));
    };
    const checkLogin = async (language = expected) => {
      const catalog = await checkPlatform(language);
      assert.equal(await client.title(), catalog['skv-agent · 服务端管理台']);
      assert.equal(await client.locator('#login .abtn').textContent(), catalog['使用当前 BuckyOS 账号登录']);
      assert.equal(await client.locator('#login-error').textContent(),
        catalog['当前账号无管理权限，请使用此应用的安装者账号登录。']);
      assert.equal(await client.locator('#auth').isVisible(), true);
      assert.equal(await client.locator('#local-fields').isVisible(), false);
      assert.equal(await client.locator('#exit').isVisible(), false);
    };
    await checkLogin();
    if (options.retry) {
      // A failed preference request for a different account must not reuse
      // the first account's last successful response or its in-flight read.
      await client.evaluate(() => { window.fixture.user = 'bob'; });
      await client.locator('#login .abtn').click();
      await client.locator('#login .abtn:enabled').waitFor();
      await checkLogin('en');
    }
    if (desktop === 'late' || options.account === 'late') {
      // Release the response only after authentication has finished, without
      // relying on how quickly the browser happens to load the test page.
      if (desktop === 'late') {
        await page.evaluate(() => sendInit('ar'));
        await client.waitForFunction(() => window.fixture.messages.length > 0);
      } else {
        await client.evaluate(() => window.fixture.release());
      }
      await client.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      await checkLogin(options.retry ? 'en' : expected);
    }
    if (options.signIn) {
      await client.evaluate(() => { window.fixture.allowLogin = true; });
      await client.locator('#login .abtn').click();
      await client.locator('#view .stats').waitFor();
      const catalog = await checkPlatform(expected);
      assert.equal(await client.title(), catalog['概览'] + ' · skv-agent');
      assert.equal(await client.locator('#who').textContent(), 'alice');
      assert.equal(await client.locator('#exit').isVisible(), true);
      await client.locator('#view').getByText(catalog['可查询的项目中暂无待办'], {exact: true}).waitFor();
      console.log('067 TC-004', options.direct ? 'direct' : 'embedded', 'before and after login passed');
    }
    if (forged) assert.deepEqual(await client.evaluate(() => window.fixture.messages), [parent]);
    assert.equal(await client.evaluate(() => window.fixture.reads), options.reads);
    assert.deepEqual(await client.evaluate(() => window.fixture.logouts), options.retry ? [false, false] : [false]);
    assert.deepEqual(attempts, [['POST', anonymous ? '/sso_refresh' : '/account/buckyos_login', !anonymous]]);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

async function main() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    for (const item of [
      {name: 'direct app follows account', direct: true, account: 'de-AT', expected: 'de', reads: 1, signIn: true},
      {name: 'account switch after cached locale', direct: true, account: 'de', expected: 'de', reads: 2, retry: true},
      {name: 'account switch after stalled read', direct: true, account: 'late', expected: 'en', reads: 2, retry: true},
      {name: 'desktop before account and browser', desktop: 'ja-JP', account: 'ko-KR', expected: 'ja', reads: 0, signIn: true},
      {name: 'unsupported desktop', desktop: 'it', account: 'ko-KR', expected: 'ko', reads: 1},
      {name: 'forged parent', forged: true, account: 'ko-KR', expected: 'ko', reads: 1},
      {name: 'missing preferences', desktop: '', expected: 'en', reads: 1},
      {name: 'preference error', desktop: 'it', account: 'throw', expected: 'en', reads: 1},
      {name: 'late desktop', desktop: 'late', account: 'ko-KR', expected: 'ko', reads: 1},
      {name: 'late account', desktop: 'it', account: 'late', expected: 'en', reads: 1},
      {name: 'anonymous', desktop: 'it', anonymous: true, account: 'ko-KR', expected: 'en', reads: 0},
    ]) {
      console.log('TC-006', item.name);
      await scenario(browser, item);
    }
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
