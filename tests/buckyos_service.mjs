// Exercise actual SKV processes. The private hub accepts only fixture-issued tokens.
import assert from 'node:assert/strict';
import {spawn, execFileSync} from 'node:child_process';
import {randomBytes, createHash} from 'node:crypto';
import {once} from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {DatabaseSync} from 'node:sqlite';
import {SecureChannel} from '../src/skv-server/console/wasm/secure-channel.js';

const suite = process.argv[2];
if (suite === 'multi') {
  execFileSync('cargo', ['build', '--locked', '--manifest-path', 'src/Cargo.toml', '-p',
    'skv-server', '--features', 'buckyos-web'], {stdio:'inherit'});
}
if (suite === 'service') {
  execFileSync('cargo', ['build', '--locked', '--manifest-path', 'src/Cargo.toml', '-p',
    'skv-server', '-p', 'skv-shim', '--bins', '--features', 'skv-server/buckyos-web'], {stdio:'inherit'});
}
const server = path.resolve('src/target/debug/skv-server' + (process.platform === 'win32' ? '.exe' : ''));
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'skv062-'));
const local = 'http://127.0.0.1:18081';
const app = 'http://127.0.0.1:8080';
const admin = '/api/admin/v1';
const now = () => Math.floor(Date.now()/1000);
const b64 = data => Buffer.from(JSON.stringify(data)).toString('base64url');
const nonce = () => randomBytes(32).toString('base64url');
const sha = data => createHash('sha256').update(data).digest();
const appid = 'skv.skvtest.bns.did';
const instance = appid + '@alice';
const claims = {iss:'verify-hub', sub:'alice', principal_kind:'user', token_use:'session',
  target_kind:'app', zone:'did:bns:alice', appid, app_owner_user_id:'alice',
  app_instance_id:instance, exp: now()+3600, iat:now()-60};
const identity = {kind:'account', user_type:'user', user_id:'alice', zone_host:'lab.localhost',
  restricted:false, did:'did:bns:alice', show_name:'Alice'};
const valid = new Set();
function issue(extra = {}) {
  const token = b64({alg:'EdDSA'})+'.'+b64({...claims,...extra})+'.'+nonce();
  valid.add(token);
  return token;
}
const token = issue();
const assertion = nonce();
const target = {kind:'app',app_instance_id:instance};
let fault;
let bobAllowed = false;
const decode = jwt => JSON.parse(Buffer.from(jwt.split('.')[1],'base64url'));
const home = (url, name) => path.join(url===app ? dir : root, 'users', name);
const hub = http.createServer(async (req,res) => {
  let raw = '';
  for await (const chunk of req) raw += chunk;
  const {sys,params,method} = JSON.parse(raw);
  const panel = method === 'auth.current_identity' || method === 'apps.availability.check';
  assert.equal(req.url, '/kapi/' + (panel?'control-panel':'verify-hub'));
  const reply = {sys:[sys[0]]};
  if (fault === 'down' || (fault === 'panel' && panel)) return res.writeHead(503).end();
  if (panel) {
    assert.ok(valid.has(sys[1]));
    if (method === 'apps.availability.check') {
      assert.equal(decode(sys[1]).principal_kind,'app');
      assert.equal(params.app_instance_id,instance);
      reply.result = {allowed:params.user_id==='alice'||(params.user_id==='bob'&&bobAllowed),
        app_id:appid,app_instance_id:instance,owner_user_id:'alice'};
    } else if (fault === 'inactive') reply.error = "Invalid token: user 'alice' is not active";
    else reply.result = {...identity,did:'did:bns:'+(fault==='reused'?'replacement':decode(sys[1]).sub),user_id:fault==='wrong'?'eve':decode(sys[1]).sub};
  } else if (method === 'login_by_jwt') {
    assert.ok(params.jwt === assertion && params.type === 'jwt');
    assert.deepEqual(params.target,target);
    reply.result = {session_token: issue({principal_kind:'app'}),refresh_token:nonce()};
  } else {
    assert.equal(method,'verify_token');
    assert.deepEqual(params.expected_target,target);
    reply.result = valid.has(params.session_token);
    if (fault === 'mismatch') reply.sys[0]++;
  }
  res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify(reply));
});
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(BUCKYOS_|SKV_CONTAINER|app_instance_config)/i.test(k)));
const config = path.join(root,'config.yaml');
const password = 'local-password-062';
fs.writeFileSync(config,JSON.stringify({port:18081,accounts:[{username:'alice',password},{username:'bob',password:'bob-'+password}],
  login_rate_limit:{window_seconds:60,max_attempts:80},vault:{path:path.join(root,'vault','vault.skv'),kdf:{memory_mib:1}}}));
const dir = fs.mkdtempSync(path.join(root,'app-'));
const vars = {BUCKYOS_APP_DID:'did:bns:skv.skvtest',BUCKYOS_APP_ID:appid,
  BUCKYOS_APP_INSTANCE_ID:instance,BUCKYOS_OWNER_USER_ID:'alice',BUCKYOS_HOST_GATEWAY:'127.0.0.2',
  BUCKYOS_DATA_DIR:dir,BUCKYOS_APP_TOKEN:assertion,BUCKYOS_ZONE_CONFIG:JSON.stringify({
    zone_document:JSON.stringify({id:claims.zone,hostname:'lab.localhost'})})};
let logs = '', child;
const args = ['--config',config];
async function stop() {
  if (child?.exitCode === null && !child.signalCode) {
    const done = once(child,'exit');
    child.kill();
    await done;
  }
}
async function start(url, extra = url===app?vars:{}, argv = url===local?args:[]) {
  await stop();
  let output = '';
  child = spawn(server,argv,{env:{...env,...extra},cwd:root,windowsHide:true});
  for (const stream of [child.stdout,child.stderr]) stream.on('data',c=>{logs+=c; output+=c;});
  for (let i=0;i<200;i++) {
    if (child.exitCode !== null) {
      if (!url && child.exitCode!==0) return;
      throw Error('Unexpected server exit: '+ output.split('\n').filter(l=>l.includes('ERROR')).length+' errors');
    }
    if (output.includes('Listening on')) {
      assert.ok(url,'invalid deployment accepted');
      const mode = await (await fetch(url+'/account/auth_config',{headers:{Connection:'close'}})).json();
      assert.deepEqual(mode,url===local?{mode:'local'}:{mode:'buckyos',app_id:appid});
      return;
    }
    await delay(50);
  }
  throw Error('Startup deadline');
}
async function request(url,key,method='GET',body,headers={}) {
  headers.Connection = 'close';
  if (key) headers.Authorization = 'Bearer '+key;
  if (body) headers['Content-Type']='application/json';
  return fetch(url,{headers,method,body:body?JSON.stringify(body):undefined,redirect:'error'});
}
async function exchange(key=token,status=200,n=nonce()) {
  const response = await request(app+'/account/buckyos_login',key,'POST',null,{'X-SKV-Login-Nonce':n});
  assert.equal(response.status,status,'SSO response '+response.status+' expected '+status+' fault '+fault);
  assert.equal(response.headers.get('cache-control'),'no-store');
  const data = await response.json();
  if (status!==200) assert.deepEqual(Object.keys(data),['error']);
  else {
    assert.equal(data.subject,decode(key).sub);
    assert.ok(data.session && data.signature && data.proof_public_key && !data.refresh_session);
  }
  return data;
}
async function login(url,user="alice", secret=password) {
  if (url===app) return exchange();
  const timestamp = now();
  const digest = sha(Buffer.concat([sha(secret),Buffer.from(String(timestamp))])).toString('hex');
  const reply = await (await request(local+'/account/login',null,'POST',{
    timestamp,password:digest,user_name:user,login_nonce:nonce()})).json();
  assert.equal(reply.err,0);
  return reply.result;
}
async function state(url,key,expected) {
  const result = await request(url+admin+'/vault/state',key);
  if (!expected) return assert.equal(result.status,401);
  assert.equal(result.status,200);
  const data = await result.json();
  assert.equal((data.result??data).state,expected);
}
function audit(directory,actor) {
  const db = new DatabaseSync(path.join(directory,'service.sqlite3'),{readOnly:true});
  try {
    const rows = db.prepare('SELECT actor,action FROM skv_audit_events').all();
    assert.ok(rows.some(r=>r.actor===actor && r.action==='admin_login'));
    assert.ok(!rows.some(r=>r.actor.startsWith('admin:') && r.actor!==actor && !(actor==='admin:alice' && r.actor==='admin:buckyos:lab.localhost:'+instance)));
    assert.ok(rows.some(r=>r.actor===actor && !r.action.startsWith('admin_login')));
    assert.ok(![...valid,assertion,password].some(secret=>(logs+JSON.stringify(rows)).includes(secret)));
  } finally { db.close(); }
}
async function prepare(url) {
  const auth = await login(url);
  await state(url,auth.session,'uninitialized');
  await unlock(url,auth);
  return auth.session;
}
async function unlock(url,auth,operation='initialize') {
  const channel = new SecureChannel({url:url.replace('http','ws')+admin+'/secure-channel',
    token:auth.session,publicKey:Buffer.from(auth.proof_public_key,'base64url'),
    wasm:fs.readFileSync('src/skv-server/console/wasm/tls_bg.wasm')});
  try {
    const result=await channel.request('vault.'+operation,'Synthetic#062');
    if(result.status!==200) console.error(operation,url===app?'app':'local',result.status,
      JSON.stringify(result).includes('MEMORY_PROTECTION_FAILED')?'memory protection':'other');
    assert.equal(result.status,200);
    await state(url,auth.session,'unlocked');
  } finally {channel.close();}
  return auth.session;
}

async function lifecycle(url) {
  const base = url===app?dir:root;
  await start(url);
  if (url===app) {
    for (const route of ['login','refresh_session']) {
      assert.ok([404,405].includes((await request(app+'/account/'+route,token,'POST')).status));
    }
    await exchange('bad',401);
    await exchange(token,400,'bad');
    await exchange(token+'X',401);
    await exchange(issue({sub:'bob'}),403);
    await exchange(issue({app_instance_id:'wrong'}),401);
    await exchange(issue({restricted:true}),403);
    await exchange(issue({principal_kind:'app'}),403);
    fault='wrong';
    await exchange(token,403);
    fault=null;
    await exchange(issue({token_use:'refresh'}),401);
    await exchange(issue({exp:now()-1}),401);
    for (fault of ['inactive','panel','down','mismatch']) await exchange(token,fault==='inactive'?403:503);
    fault = null;
    const end = now()+2;
    const short = await exchange(issue({exp:end}));
    assert.equal(short.expires_at,end);
    await state(app,short.session,'uninitialized');
    await delay(2100);
    await state(app,short.session,null);
    const full = await exchange();
    const payload = JSON.parse(Buffer.from(full.session.split('.')[1],'base64url'));
    assert.equal(payload.exp-payload.iat,300);
    await state(app,token,null);
  } else {
    assert.ok([404,405].includes((await request(local+'/account/buckyos_login',token,'POST')).status));
  }
  const session = await prepare(url);
  assert.equal((await request(url+'/api/agent/v1/keys',session)).status,401);
  const create = await request(url+admin+'/keys',session,'POST',{algorithm:'ssh-ed25519',comment:'test'});
  assert.equal(create.status,200);
  const key = path.join(base,'admin-signing.der');
  const vault = path.join(home(url,'alice'),'vault','vault.skv');
  // The running App holds an exclusive Windows lock on its signing key.
  await stop();
  const original = [key,vault].map(f=>sha(fs.readFileSync(f)));
  const actor = 'admin:alice';
  audit(home(url,'alice'),actor);
  if (url===app) {
    const other = fs.mkdtempSync(path.join(root,'other-'));
    await start(app,{...vars,BUCKYOS_DATA_DIR:other});
    await state(app,(await login(app)).session,'uninitialized');
    await state(app,session,null);
    await stop();
    assert.ok(!original[0].equals(sha(fs.readFileSync(path.join(other,'admin-signing.der')))));
  }
  await start(url);
  if (url===app) await state(url,session,null);
  const current = await login(url);
  await state(url,current.session,'locked');
  if (url===app) {
    for (let i=0;i<29;i++) await exchange('bad',401);
    await exchange(token,429);
  }
  await stop();
  assert.deepEqual([key,vault].map(f=>sha(fs.readFileSync(f))),original);
  audit(home(url,'alice'),actor);
}
async function runBrowser(url) {
  const {default: browser} = await import('./buckyos_browser.cjs');
  await start(url);
  const isApp = url===app;
  bobAllowed=isApp;
  const response = await fetch(url);
  const csp = response.headers.get('content-security-policy');
  assert.ok(csp.includes('frame-ancestors '+(isApp?'https://sys.lab.localhost':"'none'")));
  await browser({origin:isApp?'https://ssh.lab.localhost:18443':local,
    mode:isApp?'buckyos':'local',token:isApp?issue({sub:'bob'}):token,claims,
    identity:isApp?{...identity,user_id:'bob',did:'did:bns:bob'}:identity});
}
async function runShim(url) {
  const {testShim} = await import('./buckyos_shim.mjs');
  await start(url);
  const session = await prepare(url);
  await state(url,null,null);
  for (const key of [null,token,session]) {
    for (const route of ['keys','bindings','sign']) {
      const response = await request(url+'/api/agent/v1/'+route,key,route==='keys'?'GET':'POST');
      assert.equal(response.status,401);
    }
  }
  const revoked = await testShim({baseUrl:url,session,dir:root});
  assert.ok(!logs.includes(revoked));
}
function proxy() {
  const key = path.join(root,'key.pem');
  const cert = path.join(root,'cert.pem');
  const conf = path.join(root,'openssl.cnf');
  fs.writeFileSync(conf,'[req]\ndistinguished_name=dn\n[dn]\n');
  execFileSync('openssl',['req','-config',conf,'-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=ssh.lab.localhost',
    '-keyout',key,'-out',cert],{stdio:'ignore'});
  const listener = https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(req,res)=>{
    const upstream = http.request({
      host:'127.0.0.1',port:8080,method:req.method,path:req.url,
      headers:{...req.headers,connection:'close'},agent:false,
    },reply=>{
      res.writeHead(reply.statusCode,reply.headers);
      reply.pipe(res);
    });
    upstream.on('error',e=>{ console.error('upstream',e.code);res.writeHead(502).end(); });
    req.pipe(upstream);
  });
  listener.on('tlsClientError',e=>console.error('tls',e.code));
  listener.on('upgrade',(req,socket,head)=>{
    const inner = net.connect(8080,'127.0.0.1');
    inner.on('error',()=>socket.destroy());
    socket.on('error',()=>inner.destroy());
    inner.write('GET '+req.url+' HTTP/1.1\r\n');
    for (const [name,value] of Object.entries(req.headers)) inner.write(name+': '+value+'\r\n');
    inner.write('\r\n');
    inner.write(head);
    socket.pipe(inner).pipe(socket);
  });
  return listener;
}
import { generateKeyPairSync, sign } from 'node:crypto';
import {loginData,sshString} from './agent_native_e2e.mjs';

async function multi() {
  const {testShim}=await import('./buckyos_shim.mjs');
  const call = async (url,session,route,body) => {
    const reply=await request(url+admin+route,session,body?'POST':'GET',body);
    assert.equal(reply.status,200,route+' returned '+reply.status);
    const value=await reply.json();
    return value.result??value;
  };
  const makeKey = (url,session,name)=>call(url,session,'/keys',{algorithm:'ssh-ed25519',comment:name});
  const grant = key=>({label:'test-device',environment:'development',scopes:['sign','list_keys'],allowed_keys:[key.key_id]});
  const agent = (issued,route='keys',body)=>request(app+'/api/agent/v1/'+route,issued.token,body?'POST':'GET',body);
  async function binding(issued,key) {
    const session=randomBytes(32);
    const pair=generateKeyPairSync('ed25519');
    const raw=Buffer.from(pair.publicKey.export({format:'jwk'}).x,'base64url');
    const blob=Buffer.concat([sshString('ssh-ed25519'),sshString(raw)]);
    const encoded=bytes=>bytes.toString('base64url');
    const res=await agent(issued,'bindings',{host_key_blob:encoded(blob),ssh_session_id:encoded(session),
      host_signature:encoded(Buffer.concat([sshString('ssh-ed25519'),sshString(sign(null,session,pair.privateKey))])),is_forwarding:false});
    assert.equal(res.status,200);
    const pub=Buffer.from(key.public_key.split(/\s+/)[1],'base64');
    return {binding_id:(await res.json()).result.binding_id,public_key_blob:encoded(pub),
      data:encoded(loginData(session,'same-user',pub)),flags:0};
  }
  await start(local);
  const alice=await login(local);
  const bob=await login(local,'bob','bob-'+password);
  const refresh = jwt=>request(local+'/account/refresh_session',jwt,'POST',null,{'X-SKV-Refresh-Nonce':nonce()});
  for (const [name,auth] of [['alice',alice],['bob',bob]]) {
    assert.equal(decode(auth.session).data.subject,name);
    const fresh=await (await refresh(auth.refresh_session)).json();
    assert.equal(decode(fresh.result.session).data.subject,name);
    await state(local,auth.session+'X',null);
    assert.ok((await (await refresh(auth.refresh_session+'X')).json()).err);
  }
  const wrong=async user=>(await request(local+'/account/login',null,'POST',{user_name:user,timestamp:now(),
    password:'0'.repeat(64),login_nonce:nonce()})).json();
  const denied=await wrong('alice');
  assert.ok(denied.err);
  assert.deepEqual(await wrong('absent'),denied);
  await unlock(local,alice);
  const key=await makeKey(local,alice.session,'old-owner-key');
  const issued=await call(local,alice.session,'/client-credentials',grant(key));
  await state(local,bob.session,'uninitialized');
  await stop();

  // Reconstruct the previous on-disk layout from a stopped disposable instance.
  const source=home(local,'alice');
  for (const suffix of ['','-wal','-shm']) {
    const file=path.join(source,'service.sqlite3'+suffix);
    if (fs.existsSync(file)) fs.renameSync(file,path.join(dir,'config.yaml.sqlite3'+suffix));
  }
  fs.renameSync(path.join(source,'vault'),path.join(dir,'vault'));
  fs.renameSync(path.join(root,'admin-signing.der'),path.join(dir,'admin-signing.der'));
  const digest=()=>sha(fs.readFileSync(path.join(dir,'admin-signing.der')));
  const pin=digest();
  const legacy=path.join(dir,'config.yaml.sqlite3');
  const setActor=instanceId=>{
    const db=new DatabaseSync(legacy);
    try { db.prepare("UPDATE skv_audit_events SET actor=? WHERE actor LIKE 'admin:%'").run('admin:buckyos:lab.localhost:'+instanceId); }
    finally {db.close();}
  };
  setActor(appid+'@other');
  await start(app);
  await exchange(token,503);
  assert.ok(!fs.existsSync(home(app,'alice')));
  await stop();
  setActor(instance);
  bobAllowed=false;
  await start(app);
  await exchange(issue({sub:'bob'}),403);
  await exchange(issue({restricted:true}),403);
  await exchange(issue({app_instance_id:'other'}),401);
  await exchange(issue({principal_kind:'app'}),403);
  fault='wrong';
  await exchange(token,403);
  fault=null;
  bobAllowed=true;
  const other=issue({sub:'bob'});
  const b=await exchange(other);
  await state(app,b.session,'uninitialized');
  assert.ok(!fs.existsSync(home(app,'alice')));
  assert.equal((await agent(issued)).status,401);
  await unlock(app,b);
  const bKey=await makeKey(app,b.session,'bob-key');
  const bCred=await call(app,b.session,'/client-credentials',grant(bKey));
  const [a,a2]=await Promise.all([exchange(),exchange()]);
  await state(app,a2.session,'locked');
  assert.equal((await agent(issued)).status,423);
  await state(app,alice.session,null);
  await unlock(app,a,'unlock');
  await state(app,b.session,'unlocked');
  console.log('Checking cross-account requests');
  for (const [session,foreign,cred] of [[a.session,bKey,bCred],[b.session,key,issued]]) {
    for (const route of ['/keys/'+foreign.key_id,'/client-credentials/'+cred.ak_id]) {
      for(const method of ['GET','DELETE']) {
        const result=await request(app+admin+route,session,method);
        assert.equal(result.status,404,method+' '+route.split('/')[1]+' returned '+result.status);
      }
    }
    assert.equal((await request(app+admin+'/client-credentials',session,'POST',grant(foreign))).status,404);
    assert.ok(!JSON.stringify(await call(app,session,'/keys')).includes(foreign.key_id));
    const overview=await call(app,session,'/overview');
    assert.equal(overview.keys.total,1);
    assert.ok(!JSON.stringify(overview).includes(foreign.key_id));
  }
  console.log('Owner upgrade and isolation verified');
  const bound=await binding(issued,key);
  assert.equal((await agent(bCred,'sign',bound)).status,403);
  const both=await Promise.all([agent(issued,'sign',bound),agent(issued,'sign',bound)]);
  assert.deepEqual(both.map(r=>r.status).sort(),[200,409]);
  const db=new DatabaseSync(path.join(home(app,'alice'),'service.sqlite3'));
  try {
    for(const [table,condition] of [['skv_diagnostic_log_v1','1'],['skv_audit_events',"NEW.action='sign_succeeded'"]]) {
      const body=await binding(issued,key);
      db.exec("CREATE TRIGGER reject_write BEFORE INSERT ON "+table+" WHEN "+condition+" BEGIN SELECT RAISE(ABORT, 'fixture'); END");
      const rejected=await agent(issued,'sign',body);
      assert.equal(rejected.status,503);
      assert.ok(!JSON.stringify(await rejected.json()).includes('signature_blob'));
      db.exec("DROP TRIGGER reject_write");
      assert.equal((await agent(issued,'sign',body)).status,409);
    }
  } finally {db.close();}
  const pending=await binding(bCred,bKey);
  assert.equal((await agent(bCred,'sign',await binding(bCred,bKey))).status,200);
  const range='?from_ms='+(Date.now()-600000)+'&to_ms='+(Date.now()+60000);
  for(const [session,own,foreign] of [[a.session,key,bKey],[b.session,bKey,key]]) {
    const logs=await call(app,session,'/sign-logs'+range);
    assert.ok(JSON.stringify(logs).includes(own.key_id));
    assert.ok(!JSON.stringify(logs).includes(foreign.key_id));
    const filtered=await call(app,session,'/sign-logs'+range+'&key_id='+foreign.key_id);
    assert.deepEqual(filtered.entries,[]);
    const page=await call(app,session,'/sign-logs'+range+'&limit=1');
    if(page.next_cursor) {
      const peer=session===a.session?b.session:a.session;
      const next=await call(app,peer,'/sign-logs'+range+'&cursor='+page.next_cursor);
      assert.ok(!JSON.stringify(next).includes(own.key_id));
    }
  }
  fault='panel';
  assert.equal((await agent(bCred)).status,503);
  fault=null;
  assert.equal((await agent(bCred)).status,200);
  bobAllowed=false;
  assert.equal((await agent(bCred)).status,403);
  assert.ok([401,403].includes((await request(app+admin+'/keys',b.session)).status));
  assert.equal((await agent(issued)).status,200);
  bobAllowed=true;
  await state(app,b.session,null);
  const again=await exchange(other);
  await state(app,again.session,'locked');
  await unlock(app,again,'unlock');
  assert.ok([401,403].includes((await agent(bCred,'sign',pending)).status));
  assert.ok([401,403].includes((await agent(bCred)).status));
  fault='reused';
  await exchange(other,403);
  fault=null;
  await state(app,again.session,null);
  console.log('Simulated revocation verified');
  await testShim({baseUrl:app,session:a.session,dir:root,fixture:{key,issued}});
  await stop();
  assert.deepEqual(digest(),pin);
  for (const name of ['alice','bob']) audit(home(app,name),'admin:'+name);
  fs.writeFileSync(path.join(home(app,'bob'),'revoking'),'pending',{flag:'wx'});
  await start(app);
  await state(app,a.session,null);
  await state(app,(await exchange()).session,'locked');
  assert.ok(!fs.existsSync(path.join(home(app,'bob'),'revoking')));
  assert.ok([401,403].includes((await agent(issued)).status));
  await stop();
}

let gateway;
try {
  await once(hub.listen(3180,'127.0.0.2'),'listening');
  if (suite==='service') {
    await start(null,{},[]);
    await start(null,vars,args);
    await start(null,{BUCKYOS_APP_ID:appid},args);
    fault = 'down';
    await start(null,vars,[]);
    fault = null;
    await start(null,{...vars,BUCKYOS_DATA_DIR:config},[]);
    assert.deepEqual(fs.readdirSync(dir),[]);
    const invalid = fs.mkdtempSync(path.join(root,'invalid-'));
    fs.writeFileSync(path.join(invalid,'vault'),'preserve');
    await start(null,{...vars,BUCKYOS_DATA_DIR:invalid},[]);
    assert.equal(fs.readFileSync(path.join(invalid,'vault'),'utf8'),'preserve');
  }
  if (suite==='browser') {
    gateway = proxy();
    await once(gateway.listen(18443,'127.0.0.1'),'listening');
  }
  if (suite==='multi') await multi();
  else for (const url of [local,app]) {
    console.log(suite,url===app?'App (simulated Zone)':'standalone');
    await ({service:lifecycle,browser:runBrowser,shim:runShim})[suite](url);
  }
} catch (error) {
  console.error('Failure at',error.stack?.match(/buckyos_\w+\.(?:mjs|cjs):\d+/g),error.code??error.name,
    typeof error.actual==='number'?error.actual:'',typeof error.expected==='number'?error.expected:'');
  process.exitCode=1;
} finally {
  await stop();
  gateway?.close();
  hub.closeAllConnections();
  hub.close();
  fs.rmSync(root,{recursive:true,force:true,maxRetries:3});
}
