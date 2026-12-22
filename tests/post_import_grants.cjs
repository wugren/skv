// Chromium exercises the real key list, dialog, client list and POST handling.
// Only the private transfer and HTTP boundary are synthetic.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {chromium} = require('playwright-core');

const keyId = 'f'.repeat(32);
const key = {key_id: keyId, algorithm:'ssh-rsa', comment:'Demo RSA', expired:false};
const client = (n, extra = {}) => ({
  ak_id: n.toString(16).padStart(32, '0'), label: '客户端 ' + n, environment:'development',
  status:'active', scopes:['sign','list_keys'], allowed_keys:[], all_keys:false, ...extra,
});
const fixture = `
const deadline = b64url(encoder.encode(JSON.stringify({exp: Math.floor(Date.now() / 1000) + 300})));
session = {access: 'demo.' + deadline + '.demo'};
window.imports = 0;
transferKey = async (op, body, modal, bytes) => {
  window.imports++;
  if (op !== 'key.import' || !bytes.length || !body.passphrase) throw Error('invalid transfer');
  window.material = bytes;
  if (window.mode === 'reject') throw Error('导入未完成');
  if (window.mode === 'invalid') return {};
  window.imported = true;
  return {key_id:'${keyId}'};
};
`;

async function run() {
  const browser = await chromium.launch({executablePath: process.env.SKV_CHROME});
  try {
    const page = await browser.newPage({locale: 'zh-CN'});
    page.setDefaultTimeout(6000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const writes = [];
    let reads = 0;
    let scenario = 'normal';
    const first = [
      client(1, {label:'<b>开发机器</b>'}), client(2, {all_keys:true, allowed_keys:null}),
      client(3, {allowed_keys:[keyId]}), client(4, {status:'disabled'}),
      client(5, {status:'expired'}), client(6, {status:'revoked'}),
      client(7, {scopes:['list_keys']}), client(8, {scopes:['sign']}),
    ];
    await page.route('**/*', async route => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const respond = (json, status = 200) => route.fulfill({status, json});
      if (path === '/') return route.fulfill({contentType:'text/html; charset=utf-8', body:`
        <!doctype html><html lang="zh"><head><link rel="stylesheet" href="/console.css"></head>
        <body><main></main><div id="notice" popover="manual" hidden></div>
        <script type="module">
          import {keys} from './keys.js';
          keys(document.querySelector('main'), new URLSearchParams());
        </script></body></html>`});
      if (['/i18n.js','/ui.js','/keys.js','/console.css'].includes(path)) {
        const code = fs.readFileSync('src/skv-server/console' + path, 'utf8');
        return route.fulfill({contentType:(path.endsWith('.css') ? 'text/css' : 'application/javascript') + '; charset=utf-8',
          body:code + (path === '/ui.js' ? fixture : '')});
      }
      if (request.method() !== 'GET') {
        writes.push({path, method:request.method(), body:request.postDataJSON()});
        const ak = path.split('/').at(-2);
        const n = parseInt(ak,16);
        if (scenario === 'partial') {
          if (n === 2) return respond({error:'Conflict'},409);
          if (n === 3) return route.abort();
          if (n === 4) return respond({operation_completed:true,ak_id:ak},503);
          if (n === 5) return respond({added:true,key_id:'wrong',ak_id:ak});
          if (n === 6) return respond({error:'Not Found'},404);
        }
        if (scenario === 'locked') return respond({state:'locked'},423);
        return respond({ak_id:ak,key_id:keyId,added:n !== 9});
      }
      if (path === '/api/admin/v1/keys') {
        const keys = await page.evaluate(() => Boolean(window.imported)) ? [key] : [];
        return respond({keys, summary:{total:keys.length,by_algorithm:{'ssh-rsa':keys.length},expired:0,without_expiry:keys.length}});
      }
      if (path === '/api/admin/v1/keys/' + keyId) return respond(key);
      if (path !== '/api/admin/v1/client-credentials') return route.abort();
      reads++;
      if (scenario === 'failed') return respond({},503);
      if (scenario === 'empty') return respond({credentials:[]});
      if (scenario === 'partial' || scenario === 'locked') return respond({credentials:[1,2,3,4,5,6].map(i => client(i))});
      if (url.searchParams.get('cursor') === 'next+page') return respond({credentials:[client(1),client(9)]});
      return respond({credentials:first,next_cursor:'next+page'});
    });
    await page.goto('http://127.0.0.1/');
    const open = page.locator('dialog[open]');
    const grant = page.getByRole('dialog',{name:'发布到客户端'});
    const submit = grant.locator('footer [type=submit]');
    const box = n => grant.locator('[name=client][value="' + client(n).ak_id + '"]');
    async function importKey(mode) {
      await page.evaluate(value => { window.mode = value; }, mode);
      await page.locator('[data-import]').click();
      await open.locator('[name=private_key]').fill('demo only');
      await open.locator('[name=passphrase]').fill('demo passphrase');
      await open.locator('[type=submit]').click();
    }
    async function fromDetails() {
      await page.locator('[data-detail]').click();
      await open.locator('[data-publish]').click();
      await grant.waitFor();
      await grant.locator('[data-progress]').filter({hasNotText:'正在加载'}).waitFor({state:'attached'});
    }
    const expected = n => ({
      method:'POST', path:'/api/admin/v1/client-credentials/' + client(n).ak_id + '/allowed-keys', body:{key_id:keyId},
    });

    // T-001: no second step on rejection or indeterminate import.
    for (const mode of ['reject','invalid']) {
      await importKey(mode);
      await open.getByRole('alert').waitFor();
      assert.equal(await grant.count(), 0);
      assert.equal(reads, 0);
      await page.keyboard.press('Escape');
    }
    await importKey('success');
    await box(1).waitFor();
    assert.match(await grant.innerText(), /密钥已导入/);
    assert.equal(await page.locator('input[type=password],textarea[name=private_key]').count(), 0);
    assert.ok(await page.evaluate(() => window.material.every(value => value === 0)));
    assert.equal(await grant.locator(':checked').count(), 0);
    assert.ok(await submit.isDisabled());
    await box(1).check();
    await grant.locator('[data-more]').click();
    await box(9).check();
    assert.ok(await box(1).isChecked());
    await grant.getByRole('button',{name:'跳过'}).click();
    await page.locator('[data-detail]').waitFor();
    assert.deepEqual(writes, []);
    console.log('T-001 import confirmation, sensitive cleanup and skip passed');

    // T-002: disabled rows and a cross-page selection from the same key's detail.
    await page.setViewportSize({width:375,height:730});
    await fromDetails();
    assert.equal(await grant.locator('b').count(), 0);
    assert.match(await grant.innerText(), /<b>开发机器<\/b>/);
    for (const [i, reason] of [[2,'已授权全部密钥'],[3,'已授权'],[4,'已停用'],[5,'已过期'],[6,'已吊销'],[7,'无签名权限']]) {
      assert.ok(await box(i).isDisabled());
      assert.ok((await box(i).locator('..').innerText()).includes(reason));
    }
    assert.match(await grant.innerText(), /无列钥权限/);
    assert.ok(await grant.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    await box(1).press('Space');
    await grant.locator('[data-more]').click();
    await box(9).check();
    assert.equal(await box(1).count(), 1);
    assert.ok(await box(1).isChecked());
    await submit.click();
    await grant.getByText('发布结果',{exact:true}).waitFor();
    assert.deepEqual(writes, [expected(1),expected(9)]);
    assert.match(await grant.innerText(), /已确认授权 2 \/ 2/);
    await page.keyboard.press('Escape');
    for (scenario of ['empty','failed']) {
      await fromDetails();
      assert.ok(await submit.isDisabled());
      assert.match(await grant.innerText(), /暂无客户端凭据|客户端列表加载失败/);
      await grant.locator('header .close').click();
    }
    assert.equal(writes.length, 2);
    console.log('T-002 eligibility, existing keys, pagination, empty and failed lists passed');

    // T-006: mixed results without automatic retry or another import.
    await page.setViewportSize({width:1100,height:840});
    scenario = 'partial';
    await fromDetails();
    const targets = [1,2,3,4,5,6];
    for (const n of targets) await box(n).check();
    await submit.click();
    await grant.getByText('发布结果',{exact:true}).waitFor();
    const messages = await grant.locator('[data-state]').allTextContents();
    assert.equal(messages[0], '发布成功');
    assert.match(messages[1], /状态冲突/);
    assert.match(messages[2], /结果未知/);
    assert.match(messages[3], /已生效，审计未确认/);
    assert.match(messages[4], /结果未知/);
    assert.match(messages[5], /客户端授权.*编辑.*手动添加密钥/);
    assert.ok(await submit.isHidden());
    assert.match(await grant.innerText(), /核对客户端授权和审计/);
    assert.deepEqual(writes.slice(2), targets.map(expected));
    await grant.locator('footer .close').click();
    scenario = 'locked';
    await fromDetails();
    await box(1).check();
    await box(2).check();
    await submit.click();
    await grant.getByText('发布结果',{exact:true}).waitFor();
    assert.deepEqual(await grant.locator('[data-state]').allTextContents(), ['密钥库已锁定','未提交']);
    assert.deepEqual(writes.slice(2 + targets.length), [expected(1)]);
    assert.equal(await page.evaluate(() => window.imports), 3);
    assert.deepEqual(errors, []);
    console.log('T-006 partial results, unknown outcomes and no replay passed');
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
