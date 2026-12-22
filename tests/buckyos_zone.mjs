// Only run against two fresh disposable deployments. Never use production cookies.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {testShim} from './buckyos_shim.mjs';
const {chromium} = createRequire(import.meta.url)('playwright-core');
const env = process.env;
if (!env.SKV_TEST_ZONE_STATE || !env.SKV_TEST_APP_URL || !env.SKV_TEST_LOCAL_URL ||
    env.SKV_TEST_DISPOSABLE !== '1' || !env.SKV_TEST_APP_IMAGE_ID || !env.SKV_TEST_LOCAL_IMAGE_ID ||
    !env.SKV_TEST_EXTERNAL_PORT_URL) {
  throw Error('BLOCKED: need a disposable installed BuckyOS Zone, installer browser state, HTTPS endpoints, image IDs and an external port probe.');
}
assert.match(env.SKV_TEST_APP_IMAGE_ID,/^sha256:[a-f0-9]{64}$/);
assert.equal(env.SKV_TEST_APP_IMAGE_ID,env.SKV_TEST_LOCAL_IMAGE_ID);
const port = new URL(env.SKV_TEST_EXTERNAL_PORT_URL);
assert.equal(port.protocol,'http:');
await assert.rejects(fetch(port,{redirect:'manual',signal:AbortSignal.timeout(5000)}),
  e=>e.name==='TimeoutError'||['ECONNREFUSED','EHOSTUNREACH','ETIMEDOUT'].includes(e.cause?.code));
const dir = mkdtempSync(join(tmpdir(),'skv-live-'));
const browser = await chromium.launch({executablePath:env.SKV_CHROME});
try {
  for (const [mode,baseUrl] of [['local',env.SKV_TEST_LOCAL_URL],['buckyos',env.SKV_TEST_APP_URL]]) {
    assert.equal(new URL(baseUrl).origin,baseUrl);
    assert.equal(new URL(baseUrl).protocol,'https:');
    const config = await (await fetch(baseUrl+'/account/auth_config',{redirect:'error'})).json();
    assert.equal(config.mode,mode);
    for (const path of ['/api/admin/v1/keys','/api/agent/v1/keys']) {
      assert.equal((await fetch(baseUrl+path,{redirect:'error'})).status,401);
    }
    const app = mode==='buckyos';
    const page = await browser.newPage(app?{storageState:env.SKV_TEST_ZONE_STATE}:{});
    const login = page.waitForResponse(baseUrl+'/account/'+(app?'buckyos_login':'login'));
    await page.goto(baseUrl+'/#keys');
    if (!app) {
      await page.locator('#user').fill('alice');
      await page.locator('#password').fill('local-password-062');
      await page.locator('#password').press('Enter');
    }
    const data = await (await login).json();
    const session = (data.result??data).session;
    assert.ok(session);
    await page.locator('#exit').waitFor();
    assert.equal(await page.evaluate(async()=> (await (await import('/console/ui.js')).api('/vault/state')).state),'uninitialized');
    const phrase = randomBytes(24).toString('base64url')+'Ab1!';
    const form = page.locator('form[data-vault-unlock]');
    const socket = page.waitForEvent('websocket');
    for (const name of ['passphrase','confirm']) await form.locator('[name='+name+']').fill(phrase);
    await form.locator('[type=submit]').click();
    assert.equal((await socket).url(),baseUrl.replace('https:', 'wss:')+'/api/admin/v1/secure-channel');
    await page.locator('[data-import]:enabled').waitFor();
    await testShim({baseUrl,session,dir});
    await page.close();
  }
} finally {
  await browser.close();
  rmSync(dir,{recursive:true,force:true});
}
