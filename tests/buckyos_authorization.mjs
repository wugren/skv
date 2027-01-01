// Requires an isolated installation with two authorized accounts, fresh empty vaults,
// and a test operator who can remove and restore the second user's app permission.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {randomBytes} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
const env=process.env;
if (env.SKV_TEST_DISPOSABLE!=='1' || !env.SKV_TEST_APP_URL ||
    !env.SKV_TEST_ZONE_STATE || !env.SKV_TEST_MEMBER_STATE) {
  throw Error('BLOCKED: need an isolated BuckyOS instance, owner and member browser states and a revocation test window');
}
const url=new URL(env.SKV_TEST_APP_URL);
assert.equal(url.protocol,'https:');
assert.equal(url.origin,env.SKV_TEST_APP_URL);
const {chromium}=createRequire(import.meta.url)('playwright-core');
const browser=await chromium.launch({executablePath:env.SKV_CHROME});
async function login(storageState) {
  const context=await browser.newContext({storageState});
  try {
    const page=await context.newPage();
    const issued=page.waitForResponse(url.origin+'/account/buckyos_login');
    await page.goto(url.origin+'/#keys');
    const {subject,session}=await (await issued).json();
    assert.ok(subject && session);
    await page.locator('#exit').waitFor();
    assert.ok(await page.locator('#who').textContent()===subject);
    const state=await page.evaluate(async()=> (await (await import('/console/ui.js')).api('/vault/state')).state);
    assert.equal(state,'uninitialized','Only fresh disposable vaults may be used');
    const phrase=randomBytes(24).toString('base64url')+'Aa1!';
    const form=page.locator('form[data-vault-unlock]');
    for (const name of ['passphrase','confirm']) await form.locator('[name='+name+']').fill(phrase);
    await form.locator('[type=submit]').click();
    await page.locator('[data-import]:enabled').waitFor();
    const token=await page.evaluate(async()=>{
      const {api}=await import('/console/ui.js');
      const key=await api('/keys',{method:'POST',body:{algorithm:'ssh-ed25519',comment:'disposable'}});
      const cred=await api('/client-credentials',{method:'POST',body:{
        label:'test',environment:'development',scopes:['sign','list_keys'],allowed_keys:[key.key_id]}});
      return cred.token;
    });
    assert.ok(token);
    return {subject,token,session};
  } finally {await context.close();}
}
const status=async (user,admin=false)=>(await fetch(url.origin+(admin?'/api/admin/v1/vault/state':'/api/agent/v1/keys'),
  {redirect:'error',headers:{Authorization:'Bearer '+(admin?user.session:user.token)},signal:AbortSignal.timeout(8000)})).status;
try {
  const a=await login(env.SKV_TEST_ZONE_STATE);
  const b=await login(env.SKV_TEST_MEMBER_STATE);
  assert.ok(a.subject!==b.subject);
  assert.equal(await status(a),200);
  assert.equal(await status(b),200);
  console.log('Waiting for the isolated Zone to revoke the member access rule');
  for(let i=0;i<60;i++){
    if(await status(b)===403) break;
    await delay(1000);
  }
  assert.equal(await status(b),403);
  assert.ok([401,403].includes(await status(b,true)));
  assert.equal(await status(a),200);
  console.log('Waiting for the isolated Zone to restore the member access rule');
  for(let i=0;i<60;i++){
    if(await status(b)===401) break;
    await delay(1000);
  }
  assert.equal(await status(b),401);
  assert.equal(await status(b,true),401);
  assert.equal(await status(a),200);
} finally {await browser.close();}
