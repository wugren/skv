import { applyPreferences, desktopLanguage, locale, onLocale, t } from './i18n.js';
// Access and refresh tokens live only in the current document.
let session;
let view = 0;
const active = new Set();
const backgroundRequests = new Set();
const encoder = new TextEncoder();
// Pinned by the trusted script response. Login responses cannot update this key.
const skvTrust = null;
let appId;
let pinnedKey;
let signingIn = false;
let generation = 0;

function requireSubtle() {
  if (!globalThis.crypto?.subtle) {
    throw new Error(t("当前页面不是安全上下文，缺少 WebCrypto（crypto.subtle），已拒绝提交凭据。请通过 HTTPS 或 http://127.0.0.1 访问。"));
  }
  return globalThis.crypto.subtle;
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function b64url(bytes) {
  let text = '';
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64url(value) {
  if (typeof value !== 'string' || !value || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error(t("编码无效"));
  const text = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = text + '='.repeat((4 - text.length % 4) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  if (b64url(bytes) !== value) throw new Error(t("编码无效"));
  return bytes;
}

function hexLower(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

async function sha256(bytes) {
  return new Uint8Array(await requireSubtle().digest('SHA-256', bytes));
}

function frame(parts) {
  const chunks = [];
  let total = 0;
  for (const part of parts) {
    let data;
    if (part.bytes !== undefined) data = part.bytes;
    else if (part.str !== undefined) data = encoder.encode(part.str);
    else data = encoder.encode(String(part.u64));
    const prefix = new Uint8Array(2);
    new DataView(prefix.buffer).setUint16(0, data.length);
    chunks.push(prefix, data);
    total += 2 + data.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function bytesEqual(left, right) {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

function identityFailure() {
  return Object.assign(new Error(t("无法验证服务端身份，请重新登录。")), {relogin: true});
}

async function verifyP256(key, signature, message) {
  if (!key || signature.length !== 64) return false;
  try {
    return await requireSubtle().verify({name: 'ECDSA', hash: 'SHA-256'}, key, signature, message);
  } catch {
    return false;
  }
}

function clearPasswords(root = document) {
  for (const input of root.querySelectorAll('input[type=password]')) input.value = '';
}

export function leaveView() {
  view++;
  const pendingKey = document.querySelector('dialog[data-transfer^="key."][open] [aria-busy=true]');
  for (const controller of active) controller.abort();
  for (const el of document.querySelectorAll('dialog')) {
    if (el.dataset.transfer) el.querySelector('form').reset();
    el.close();
  }
  clearPasswords();
  const notice = document.querySelector('#notice');
  notice.hidePopover?.();
  notice.hidden = true;
  notice.textContent = '';
  if (pendingKey) toast(t("操作可能已提交，请核对密钥列表和审计，切勿重复提交。"));
}

function closeChannel(auth) {
  if (!auth) return;
  auth.channel?.close();
  auth.channel = null;
}

export function logout() {
  generation++;
  signingIn = false;
  for (const controller of backgroundRequests) controller.abort();
  clearTimeout(session?.renewTimer);
  clearTimeout(session?.expiryTimer);
  closeChannel(session);
  session = null;
  leaveView();
}

async function request(url, method, token, body, background = false, extraHeaders = {}) {
  const controller = new AbortController();
  const pending = background ? backgroundRequests : active;
  pending.add(controller);
  const timeout = setTimeout(() => controller.abort(), 45000);
  try {
    const headers = {...extraHeaders};
    if (token) headers.Authorization = 'Bearer ' + token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(url, {
      method, headers, body: JSON.stringify(body), signal: controller.signal,
      cache: 'no-store', mode: 'same-origin', redirect: 'error',
      credentials: url === '/sso_refresh' ? 'include' : 'omit',
    });
    const data = await response.json().catch(() => null);
    if (!data && response.ok && response.status !== 204) throw new Error();
    return { status: response.status, data };
  } catch {
    const write = method !== 'GET' && url.startsWith('/api/');
    throw new Error(write ? t("未收到有效响应，操作结果未知。请刷新核对后再决定是否重试。") : t("请求未完成，请检查连接或稍后重试。"));
  } finally {
    clearTimeout(timeout);
    pending.delete(controller);
  }
}

export async function authConfig() {
  const {status, data} = await request('/account/auth_config', 'GET');
  if (status === 200 && data?.mode === 'local' && !skvTrust) return {mode: 'local'};
  if (status !== 200 || data?.mode !== 'buckyos' || typeof data.app_id !== 'string' || !data.app_id) {
    throw new Error(t("无法确认管理台登录方式，请稍后重试。"));
  }
  const zone = skvTrust?.zone_host;
  if (!zone || location.protocol !== 'https:' || !location.hostname.endsWith('.' + zone)) {
    throw new Error(t("请通过 BuckyOS 提供的 HTTPS 应用地址打开管理台。"));
  }
  requireSubtle();
  try {
    const key = unb64url(skvTrust.proof_public_key);
    if (key.length !== 65 || key[0] !== 4 || unb64url(skvTrust.instance_hash).length !== 32) throw identityFailure();
    pinnedKey = await requireSubtle().importKey('raw', key, {name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify']);
  } catch {
    throw identityFailure();
  }
  appId = data.app_id;
  window.addEventListener('storage', identityChanged);
  document.addEventListener('visibilitychange', checkExpiry);
  // The SDK defaults to including the entire URL (including filters) in the redirect.
  const loginURL = new URL('https://sys.' + zone + '/login');
  loginURL.searchParams.set('redirect_url', location.origin + '/');
  return {mode: 'buckyos', loginURL: loginURL.href};
}

let unavailable, switched, denied, expired, stateNames;
export let newPassphraseRule;
onLocale(() => {
  unavailable = t("BuckyOS 认证服务暂不可用，请稍后重试。");
  switched = t("BuckyOS 账号已切换，请重新登录。");
  denied = t("当前账号没有此应用的访问权限。");
  expired = t("会话已失效，请重新登录。");
  newPassphraseRule = t("口令至少 10 个字符，须包含大写字母 A–Z、小写字母 a–z、数字 0–9 和 ASCII 标点（如 ! 或 @）。空格不算标点。");
  stateNames = {locked: t("已锁定"), uninitialized: t("未初始化"), unlocked: t("已解锁")};
});

function ssoError(status, missing = false) {
  if (status === 401) return new Error(missing ? t("请先登录 BuckyOS，再使用当前账号登录管理台。") : expired);
  if (status === 403) return new Error(denied);
  if (status === 429) return new Error(t("尝试次数过多，请稍后再登录。"));
  return new Error(unavailable);
}

async function restoreAccount(sdk, Client, signal) {
  const desktop = await desktopLanguage(Client, 'https://sys.' + skvTrust.zone_host, appId);
  signal.throwIfAborted();
  // Clear the last account's language even when SDK initialization fails.
  await applyPreferences(desktop, null, signal);
  signal.throwIfAborted();
  await sdk.initBuckyOS(appId, {
    zoneHost: skvTrust.zone_host, appId, runtimeType: 'Browser', defaultProtocol: 'https://', autoRenew: false,
  });
  signal.throwIfAborted();
  const identity = await sdk.getCurrentIdentity();
  signal.throwIfAborted();
  if (!desktop) {
    await applyPreferences(null, identity.kind === 'account' ? sdk : null, signal);
    signal.throwIfAborted();
  }
  if (identity.kind === 'anonymous') return null;
  if (identity.kind !== 'account') return {identity};
  const account = await sdk.getAccountInfo();
  if (!account || account.user_id !== identity.user_id) return null;
  return {identity, session_token: account.session_token};
}

async function initialIdentity(sdk, Client) {
  const controller = new AbortController();
  const {signal} = controller;
  backgroundRequests.add(controller);
  const timeout = setTimeout(() => controller.abort(), 30000);
  try {
    return await Promise.race([
      restoreAccount(sdk, Client, signal),
      new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error(unavailable)))),
    ]);
  } finally {
    clearTimeout(timeout);
    backgroundRequests.delete(controller);
    // This pinned SDK clears only its in-memory token when passed false.
    sdk.logout(false);
  }
}

async function platformIdentity(previous, epoch) {
  let sdk, platform;
  try {
    sdk = await import('./wasm/buckyos.js');
    if (generation !== epoch) throw new Error();
    if (!previous) {
      // logout(false) clears tokens but not the SDK's cached or pending preferences.
      // Never share that state across sign-in attempts in the same document.
      platform = await initialIdentity(new sdk.BuckyOSSDK('browser'), sdk.AppFrameClient);
    }
  } catch {
    throw new Error(unavailable);
  }
  if (generation !== epoch) throw new Error(expired);
  // SDK caches live tokens and folds HTTP errors into "anonymous". Recheck the
  // platform cookie for every renewal and distinguish missing sessions from outages.
  if (!platform) {
    const {status, data} = await request('/sso_refresh', 'POST', null, undefined, true);
    if (status !== 200) throw ssoError(status, !previous);
    platform = data;
  }
  const {identity, session_token: token} = platform;
  const subject = identity?.user_id;
  if (previous && subject !== previous) throw new Error(switched);
  if (identity?.kind !== 'account' || typeof subject !== 'string' || !subject || identity.restricted !== false ||
      identity.zone_host !== skvTrust.zone_host) throw new Error(denied);
  if (typeof token !== 'string' || !token) throw new Error(unavailable);
  const claims = sdk.parseSessionTokenClaims(token);
  const owner = claims?.app_owner_user_id;
  if (typeof owner !== 'string' || !owner) throw new Error(denied);
  const instance = appId + '@' + owner;
  const instanceHash = await sha256(encoder.encode(instance));
  if (claims?.iss !== 'verify-hub' || claims.token_use !== 'session' || claims.principal_kind !== 'user' ||
      claims.external || claims.target_kind !== 'app' || claims.appid !== appId || claims.sub !== subject ||
      claims.app_instance_id !== instance ||
      b64url(instanceHash) !== skvTrust.instance_hash) throw new Error(denied);
  if (!Number.isSafeInteger(claims.exp) || claims.exp * 1000 <= Date.now()) throw new Error(expired);
  return {token, subject, instanceHash, exp: claims.exp};
}

async function exchangeBuckyOS(previous, epoch) {
  const {token, subject, instanceHash, exp} = await platformIdentity(previous, epoch);
  if (generation !== epoch) throw new Error(expired);
  const nonce = randomBytes(32);
  const {status, data} = await request('/account/buckyos_login', 'POST', token, undefined, true, {
    'X-SKV-Login-Nonce': b64url(nonce),
  });
  if (status === 503 && data?.error === 'storage') throw new Error(t("个人数据初始化或升级失败，请检查服务存储。"));
  if (status !== 200) throw ssoError(status);
  const {session: access, expires_at: until} = data;
  if (data.subject !== subject || typeof access !== 'string' || !access ||
      !Number.isSafeInteger(until) || until > exp || until > Math.floor(Date.now() / 1000) + 300 ||
      data.proof_public_key !== skvTrust.proof_public_key) throw new Error(t("无法验证服务端身份，请刷新页面后重试。"));
  const proofKey = unb64url(skvTrust.proof_public_key);
  try {
    const message = frame([
      {str: 'skv-buckyos-v1'}, {str: skvTrust.zone_host}, {bytes: instanceHash}, {str: subject},
      {bytes: nonce}, {bytes: await sha256(encoder.encode(access))}, {u64: until}, {bytes: proofKey},
    ]);
    if (!(await verifyP256(pinnedKey, unb64url(data.signature), message))) throw identityFailure();
  } catch {
    throw new Error(t("无法验证服务端身份，请刷新页面后重试。"));
  }
  if (generation !== epoch || until * 1000 <= Date.now()) throw new Error(expired);
  return {access, subject, proofKey, expiresAt: until * 1000};
}

export async function loginBuckyOS() {
  if (!skvTrust || !appId || session || signingIn) throw identityFailure();
  const epoch = ++generation;
  signingIn = true;
  try {
    const auth = await exchangeBuckyOS(null, epoch);
    if (generation !== epoch) throw new Error(expired);
    session = auth;
    scheduleRenewal(auth);
    return auth.subject;
  } finally {
    if (generation === epoch) signingIn = false;
  }
}

async function account(action, token, body, extraHeaders = {}) {
  const {data, status} = await request('/account/' + action,
    action === 'get_account_info' ? 'GET' : 'POST', token, body, true, extraHeaders);
  // sfo-account 0.2.2 reports business failures in an HTTP 200 envelope.
  if (status === 503 && data?.error === 'storage') throw new Error(t("个人数据初始化或升级失败，请检查服务存储。"));
  if (status === 429 || data?.err === 11) throw new Error(t("尝试次数过多，请稍后再登录。"));
  if (status !== 200 || data?.err !== 0 || !data.result) {
    throw new Error(action === 'login'
      ? t("登录失败，请检查账号、密码及系统时间。")
      : t("无法验证账号，请重新登录。"));
  }
  return data.result;
}

function tokens(pair) {
  if (!pair.session || !pair.refresh_session) throw new Error(t("登录信息不完整，请重新登录。"));
  return { access: pair.session, refresh: pair.refresh_session };
}

async function verifyLoginProof(user, timestamp, nonceBytes, inner, pair) {
  const subtle = requireSubtle();
  if (typeof pair.proof_public_key !== 'string' || typeof pair.server_proof !== 'string'
      || typeof pair.session !== 'string' || typeof pair.refresh_session !== 'string') {
    throw identityFailure();
  }
  let pub;
  let proof;
  try {
    pub = unb64url(pair.proof_public_key);
    proof = unb64url(pair.server_proof);
  } catch {
    throw identityFailure();
  }
  if (pub.length !== 65 || pub[0] !== 4 || proof.length !== 32) throw identityFailure();
  let verifyKey;
  try {
    verifyKey = await subtle.importKey('raw', pub, {name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify']);
  } catch {
    throw identityFailure();
  }
  const hkdfKey = await subtle.importKey('raw', inner, 'HKDF', false, ['deriveBits']);
  const keyBits = new Uint8Array(await subtle.deriveBits({
    name: 'HKDF', hash: 'SHA-256', salt: nonceBytes,
    info: encoder.encode('skv-login-v1/server-proof'),
  }, hkdfKey, 256));
  try {
    const hmacKey = await subtle.importKey('raw', keyBits, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
    const message = frame([
      {str: 'skv-login-v1'}, {str: user}, {u64: timestamp}, {bytes: nonceBytes},
      {bytes: await sha256(encoder.encode(pair.session))},
      {bytes: await sha256(encoder.encode(pair.refresh_session))},
      {bytes: pub},
    ]);
    const expected = new Uint8Array(await subtle.sign('HMAC', hmacKey, message));
    if (!bytesEqual(expected, proof)) throw identityFailure();
  } finally {
    keyBits.fill(0);
  }
  return verifyKey;
}

export async function login(user, password) {
  if (skvTrust) throw identityFailure();
  requireSubtle();
  const start = view;
  const timestamp = Math.floor(Date.now() / 1000);
  const inner = new Uint8Array(await sha256(encoder.encode(password)));
  try {
    const timestampBytes = encoder.encode(String(timestamp));
    const outerInput = new Uint8Array(32 + timestampBytes.length);
    outerInput.set(inner, 0);
    outerInput.set(timestampBytes, 32);
    const digest = hexLower(await sha256(outerInput));
    const nonce = randomBytes(32);
    const pair = await account('login', null, {
      user_name: user, password: digest, timestamp, login_nonce: b64url(nonce),
    });
    const verifyKey = await verifyLoginProof(user, timestamp, nonce, inner, pair);
    const auth = tokens(pair);
    auth.verifyKey = verifyKey;
    auth.proofKey = unb64url(pair.proof_public_key);
    const info = await account('get_account_info', auth.access);
    if (!info.subject || start !== view) throw new Error(t("登录已失效，请重试。"));
    if (auth.access !== pair.session) throw new Error(t("登录已失效，请重试。"));
    closeChannel(session);
    session = auth;
    return info.subject;
  } finally {
    inner.fill(0);
  }
}

function invalidate(message) {
  logout();
  document.dispatchEvent(new CustomEvent('expired', {detail: message}));
}

function identityChanged(event) {
  // SDK storage notifications may invalidate access, never grant it.
  if (event.key !== null && event.key !== 'buckyos.identity') return;
  if (signingIn) return invalidate(t("BuckyOS 登录状态已变化，请重新登录。"));
  if (!session?.expiresAt) return;
  let identity;
  try { identity = JSON.parse(event.newValue); } catch { /* Cleared or malformed identity. */ }
  if (identity?.kind !== 'account' || identity.zone_host !== skvTrust.zone_host ||
      identity.user_id !== session.subject || identity.restricted !== false) invalidate(switched);
}

function checkExpiry() {
  if (session?.expiresAt && Date.now() >= session.expiresAt) invalidate(expired);
}

function scheduleRenewal(auth) {
  clearTimeout(auth.renewTimer);
  clearTimeout(auth.expiryTimer);
  const remaining = auth.expiresAt - Date.now();
  auth.expiryTimer = setTimeout(checkExpiry, remaining);
  // Keep the hard deadline in force during renewal. A suspended tab or a slow
  // exchange cannot resurrect the previous session after that deadline.
  if (remaining > 5000) {
    auth.renewTimer = setTimeout(() => {
      checkExpiry();
      if (session === auth) (auth.refreshing ??= renew(auth)).catch(() => {});
    }, remaining - Math.min(30000, remaining / 4));
  }
}

async function renew(auth) {
  const oldRefresh = auth.refresh;
  let message = t("会话失效，请重新登录。");
  for (const modal of document.querySelectorAll('dialog[data-transfer^="key."][open]')) {
    expireKeyDialog(modal);
  }
  try {
    if (auth.expiresAt) {
      closeChannel(auth);
      const next = await exchangeBuckyOS(auth.subject, generation);
      checkExpiry();
      if (session !== auth) throw new Error(expired);
      closeTransferDialogs();
      Object.assign(auth, next);
      scheduleRenewal(auth);
      return;
    }
    const nonce = randomBytes(32);
    const next = await account('refresh_session', oldRefresh, undefined, {
      'X-SKV-Refresh-Nonce': b64url(nonce),
    });
    if (typeof next.session !== 'string' || typeof next.refresh_session !== 'string'
        || typeof next.refresh_signature !== 'string') {
      throw identityFailure();
    }
    let signature;
    try {
      signature = unb64url(next.refresh_signature);
    } catch {
      throw identityFailure();
    }
    if (signature.length !== 64) throw identityFailure();
    const messageBytes = frame([
      {str: 'skv-refresh-v1'}, {bytes: nonce},
      {bytes: await sha256(encoder.encode(oldRefresh))},
      {bytes: await sha256(encoder.encode(next.session))},
      {bytes: await sha256(encoder.encode(next.refresh_session))},
    ]);
    if (!(await verifyP256(auth.verifyKey, signature, messageBytes))) throw identityFailure();
    if (session !== auth) throw new Error(t("会话已失效，请重新登录。"));
    closeChannel(auth);
    closeTransferDialogs();
    auth.access = next.session;
    auth.refresh = next.refresh_session;
  } catch (error) {
    if (error.relogin || auth.expiresAt) message = error.message;
    if (session === auth) invalidate(message);
    throw new Error(message);
  } finally {
    auth.refreshing = null;
  }
}

function closeTransferDialogs() {
  for (const modal of document.querySelectorAll('dialog[data-transfer][open]')) {
    const pending = modal.querySelector('[aria-busy=true]');
    clearPasswords(modal);
    modal.querySelector('form').reset();
    modal.close();
    toast(pending ? t("会话已刷新，操作结果请核对密钥列表和审计，切勿重复提交。") : t("会话已刷新，请重新确认操作。"));
  }
}

export async function api(path, {method = 'GET', body} = {}) {
  const auth = session;
  const page = view;
  function check() {
    checkExpiry();
    if (!auth || auth !== session || page !== view) throw new Error(t("页面已切换"));
  }
  check();
  const url = '/api/admin/v1' + path;
  if (auth.refreshing) {
    await auth.refreshing;
    if (auth.expiresAt && method !== 'GET') throw new Error(t("会话已刷新，请重新确认操作。"));
  }
  check();
  const token = auth.access;
  let result = await request(url, method, token, body);
  check();
  if (result.status === 401) {
    if (auth.access === token) await (auth.refreshing ??= renew(auth));
    check();
    if (method !== 'GET') {
      throw Object.assign(new Error(t("会话已刷新，本次操作未执行，请再次确认。")), {status: 401});
    }
    result = await request(url, method, auth.access, body);
    check();
  }
  const {status, data} = result;
  if (status === 403 && skvTrust && data?.error === 'Forbidden') invalidate(denied);
  if (status >= 200 && status < 300) return data;
  if (status === 401) {
    logout();
    document.dispatchEvent(new CustomEvent('expired', {detail: t("会话已失效，请重新登录。")}));
  }
  throwOperationError(status, data, method, path);
}

function throwOperationError(status, data, method, path) {
  if (data?.operation_completed) {
    const id = data.ak_id || data.key_id || data.id || data.name;
    const missing = data.ak_id && (path.endsWith('/rotate') || path === '/client-credentials');
    const message = t("操作已生效，但审计记录未确认。") + (id ? t("对象 {0}。", id) : '') +
      (data.restored != null ? t("已恢复 {0} 项。", data.restored) : '') +
      (missing ? t("未收到新凭据，请核对后轮换或吊销。") : t("请勿重复提交。"));
    throw Object.assign(new Error(message), {completed: true, status, data});
  }
  if (status === 423) {
    const state = data?.state;
    const message = state === 'uninitialized'
      ? t("密钥库尚未初始化，请设置口令后继续。")
      : t("密钥库已锁定，请输入解锁口令。");
    throw Object.assign(new Error(message), {status, data, state});
  }
  const keyError = path === 'vault.backup.v2' ? t("备份失败，请检查密钥库解锁口令是否正确，以及新备份口令是否符合要求。") :
    path === 'key.import' ? t("请检查解锁口令、私钥格式和密钥信息。") :
    path === 'key.private_view' ? t("请检查解锁口令和密钥 ID。") : null;
  const message = {
    400: keyError || (path === 'vault.restore' ? t("无法恢复，请检查加密包是否完整、口令是否正确。") : t("参数无效，请检查输入和筛选条件。")),
    401: t("请重新登录。"), 403: t("没有权限执行此操作。"), 404: t("记录不存在或已被删除。"),
    429: keyError ? t("口令尝试次数或并发操作过多，请稍后再试。") : t("当前操作过多，请稍后再试。"),
    409: path === 'key.import' ? t("密钥已存在、已吊销或密钥库已满，请核对后再试。") : t("记录重复或状态冲突，请刷新后核对。"),
    413: t("提交内容过大。"),
    503: method === 'GET' ? t("服务暂不可用，请检查服务配置和存储状态。") : t("服务不可用或提交结果未知，请刷新核对后再操作。"),
  }[status];
  throw Object.assign(new Error(message || t("请求失败（{0}）", status)), {status, data});
}

export const esc = value => String(value ?? '—').replace(/[&<>"']/g, ch =>
  ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'})[ch]);
export const fmt = seconds => seconds == null ? '—' : new Date(seconds * 1000).toLocaleString(locale, {hourCycle:'h23'});
export const pill = (text, tone = '') => `<span class="pill ${esc(tone)}">${esc(text)}</span>`;
export const field = (label, control) => `<label class="field"><span>${esc(label)}</span>${control}</label>`;
export const select = (name, options) => `<select name="${esc(name)}">${options.map(([v, t]) =>
  `<option value="${esc(v)}">${esc(t)}</option>`).join('')}</select>`;
export const details = pairs => `<dl>${pairs.map(([k,v]) =>
  `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`;

export async function loadChannelOptions() {
  const channels = [];
  let cursor;
  do {
    const page = await api('/alarms/channels?limit=200' +
      (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
    for (const channel of page?.channels ?? []) channels.push(channel);
    cursor = page?.next_cursor;
  } while (cursor);
  return channels;
}

export function channelCheckboxes(name, selected, channels) {
  if (!channels.length) return `<p class="muted">${t("暂无可用告警通道，请先在报警端创建通道。")}</p>`;
  const chosen = new Set(selected ?? []);
  return `<div class="actions" role="group" aria-label="${esc(t("通知通道"))}">${channels.map(channel =>
    `<label><input type="checkbox" name="${esc(name)}" value="${esc(channel.name)}" ${chosen.has(channel.name) ? 'checked' : ''}> ${esc(channel.name)}${channel.state === 'paused' ? ` (${t("已暂停")})` : ''}</label>`).join('')}</div>`;
}

export function selectedNotification(form, channels, toggleName) {
  const enabled = Boolean(form.get(toggleName));
  const chosen = new Set(form.getAll('notify_channels'));
  const selected = channels.map(channel => channel.name).filter(name => chosen.has(name));
  if (enabled && !selected.length) throw new Error(t("开启通知时请至少选择一个通道"));
  return {enabled, channels: selected};
}

export function localDateTime(ms) {
  const date = new Date(ms);
  if (ms == null || !Number.isFinite(date.getTime())) return '';
  const pad = n => String(n).padStart(2, '0');
  const day = [date.getFullYear(), pad(date.getMonth() + 1), pad(date.getDate())].join('-');
  return day + ' ' + [date.getHours(), date.getMinutes(), date.getSeconds()].map(pad).join(':');
}

// Native time controls can force AM/PM based on the browser or OS locale.
export function dateTimeField(label, name, { ms, minutes = false, optional = false } = {}) {
  const [day, time = ''] = localDateTime(ms).split(' ');
  const format = minutes ? 'HH:mm' : 'HH:mm:ss';
  const pattern = '(?:[01][0-9]|2[0-3]):[0-5][0-9]' + (minutes ? '' : ':[0-5][0-9]');
  const required = optional ? '' : 'required';
  return `<div class="field local-date-time" role="group" aria-label="${esc(label)}">
    <span>${esc(label)}</span>
    <div class="date-time-inputs">
      <input type="date" name="${esc(name)}" aria-label="${t("{0} 日期", esc(label))}" value="${day}" ${required}>
      <input type="text" name="${esc(name)}_time" aria-label="${t("{0} 时分{1}（{2}）", esc(label), minutes ? '' : t("秒"), format)}"
        placeholder="${format}" title="${t("请输入 {0} 格式的时间", format)}" pattern="${pattern}"
        value="${time.slice(0, format.length)}" ${required}>
    </div>
  </div>`;
}

export function readLocalDateTime(form, name, { minutes = false, optional = false } = {}) {
  const day = form.get(name);
  const time = form.get(name + '_time');
  if (optional && !day && !time) return null;
  const clock = minutes ? time + ':00' : time;
  const ms = Date.parse(`${day}T${clock}`);
  // Reject normalized invalid dates and local times skipped by daylight saving.
  if (!day || !time || localDateTime(ms) !== `${day} ${clock}`) {
    throw new Error(t("请填写完整有效的本地日期和时间"));
  }
  return ms;
}

let timer;
export function toast(text) {
  if (!session) return;
  const box = document.querySelector('#notice');
  box.textContent = text;
  box.hidden = false;
  if (box.showPopover && !box.matches(':popover-open')) box.showPopover();
  clearTimeout(timer);
  timer = setTimeout(() => { box.hidden = true; box.hidePopover?.(); }, 3600);
}

export async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("已复制到剪贴板"));
    return true;
  } catch {
    toast(t("无法访问剪贴板，请手动复制。"));
    return false;
  }
}

export function validateNewPassphrase(text) {
  // Unicode mode counts code points, including when a character uses two UTF-16 units.
  return typeof text === 'string' && /^.{10}/su.test(text) &&
    /[A-Z]/.test(text) && /[a-z]/.test(text) && /[0-9]/.test(text) &&
    /[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(text);
}

function checkVaultPassphrase(text) {
  if (typeof text !== 'string' || !text) throw new Error(t("请输入解锁口令。"));
  const bytes = encoder.encode(text);
  const length = bytes.length;
  bytes.fill(0);
  if (length > 1024) throw new Error(t("解锁口令不能超过 1024 字节。"));
}

function vaultOperation(state) {
  if (state === 'locked') {
    return {
      purpose: 'unlock', label: t("解锁密钥库"),
      status: t("密钥库已锁定，请输入解锁口令。"),
    };
  }
  if (state === 'uninitialized') {
    return {
      purpose: 'initialize', label: t("设置口令"),
      status: t("密钥库尚未初始化。请设置新口令并再次确认；首次真正保存密钥时才创建密钥库文件。"),
    };
  }
  throw new Error(t("无法识别的密钥库状态，请刷新后重试。"));
}

function vaultUnlockBody(state) {
  const op = vaultOperation(state);
  return `<p class="muted">${esc(op.status)}</p>
    ${state === 'uninitialized' ? `<p class="muted">${t("{0}解锁口令不能超过 1024 字节。", esc(newPassphraseRule))}</p>` : ''}
    ${field(t("解锁口令"), '<input name="passphrase" type="password" autocomplete="off" required>')}
    ${state === 'uninitialized' ? field(t("确认口令"), '<input name="confirm" type="password" autocomplete="off" required>') : ''}
    <p class="muted">${t("口令只保存在当前表单和必要的加解密内存中，关闭、退出或切换页面即清空；不会写入 URL、浏览器存储或提示消息。")}</p>`;
}

async function channelRequest(op, payload, transfer) {
  const auth = session;
  const page = view;
  const hash = location.hash;
  if (!auth) throw new Error(t("请重新登录。"));
  const token = auth.access;
  const current = () => session === auth && auth.access === token && page === view;
  const changed = () => new Error(t("页面或会话已变化，请核对当前状态。"));
  const check = () => {
    checkExpiry();
    if (!current() || auth.refreshing || (op.startsWith('key.') && hash !== location.hash) ||
        (transfer && (!transfer.modal.open ||
        !transfer.modal.isConnected || transfer.signal.aborted))) throw changed();
  };
  check();
  let response;
  try {
    const {SecureChannel} = await import('./wasm/secure-channel.js');
    check();
    const url = new URL('/api/admin/v1/secure-channel', location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    if (auth.expiresAt && url.protocol !== 'wss:') throw identityFailure();
    const channel = auth.channel ??= new SecureChannel({url, publicKey: auth.proofKey, token});
    await channel.connect();
    check();
    const pending = transfer
      ? channel.transfer(op, payload, transfer.bytes, {signal: transfer.signal})
      : channel.request(op, payload);
    payload = null;
    response = await pending;
  } catch (error) {
    if (!current()) throw changed();
    if (error.identityFailure) throw identityFailure();
    if (error.unknownResult) {
      if (transfer) throw new Error(t("连接已断开，操作结果未知。请核对密钥列表和审计，切勿重复提交。"));
      let state;
      try { state = (await api('/vault/state')).state; } catch { /* Outcome is still unknown. */ }
      if (!current()) throw changed();
      const detail = stateNames[state] ? t("当前状态为{0}。", stateNames[state]) : '';
      throw new Error(t("连接已断开，操作结果未知。") + detail + t("请核对状态，切勿重复提交。"));
    }
    if (error.status === 401) response = {status: 401};
    else if (error.status) {
      if (transfer) throwOperationError(error.status, null, 'POST', op);
      throw error;
    }
    else throw new Error(t("无法建立安全通道，请检查管理台资源和网关连接。"));
  }
  try {
    check();
  } catch (error) {
    if (response.data instanceof Uint8Array) response.data.fill(0);
    throw error;
  }
  const {status} = response;
  if (status === 401) {
    closeChannel(auth);
    await (auth.refreshing ??= renew(auth));
    throw new Error(t("会话已刷新，请重新确认操作。"));
  }
  return response;
}

async function sendTransfer(op, payload, modal, bytes) {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  if (bytes) controller.signal.addEventListener('abort', () => bytes.fill(0), {once: true});
  modal.addEventListener('close', cancel, {once: true});
  active.add(controller);
  try {
    const pending = channelRequest(op, payload, {modal, bytes, signal: controller.signal});
    payload = null;
    const {status, data} = await pending;
    if (status !== 200) throwOperationError(status, data, 'POST', op);
    return data;
  } catch (error) {
    if (error.relogin) {
      logout();
      document.dispatchEvent(new CustomEvent('expired', {detail: error.message}));
    }
    throw error;
  } finally {
    active.delete(controller);
    modal.removeEventListener('close', cancel);
  }
}

export async function transferVault(purpose, metadata, modal, file) {
  if (purpose === 'backup') {
    checkVaultPassphrase(metadata?.passphrase);
    if (!validateNewPassphrase(metadata.backup_passphrase)) throw new Error(t("新备份{0}", newPassphraseRule));
    return sendTransfer('vault.backup.v2', JSON.stringify(metadata), modal);
  }
  if (purpose !== 'restore' || !file) throw new Error(t("请选择备份文件。"));
  if (!metadata) throw new Error(t("请输入口令。"));
  if (!file.size || file.size > 32 * 1024 * 1024) throw new Error(t("请选择不超过 32 MiB 的非空加密包"));
  const bytes = new Uint8Array(await file.arrayBuffer().catch(() => { throw new Error(t("无法读取备份文件，请重新选择")); }));
  try {
    if (String.fromCharCode(...bytes.subarray(0, 4)) !== 'SKVX') throw new Error(t("文件不是 SKVX 加密备份包"));
    if (!modal.open || modal.querySelector('[name=bundle]').files[0] !== file ||
        !modal.querySelector('[name=confirm]').checked) throw new Error(t("请重新选择文件并确认追加。"));
    return await sendTransfer('vault.restore', metadata, modal, bytes);
  } finally {
    bytes.fill(0);
  }
}

export async function transferKey(op, metadata, modal, bytes) {
  const passphrase = encoder.encode(metadata.passphrase);
  try {
    if (!metadata.passphrase || passphrase.length > 1024) throw new Error(t("口令不能为空且不能超过 1024 字节。"));
    return sendTransfer(op, JSON.stringify(metadata), modal, bytes);
  } finally {
    passphrase.fill(0);
    delete metadata.passphrase;
  }
}

async function submitVaultUnlock(purpose, passphrase) {
  const {status, data} = await channelRequest('vault.' + purpose, passphrase);
  if (status === 503 && data?.operation_completed && data.state === 'unlocked') {
    return {auditWarning: true};
  }
  if (status !== 200) {
    throw Object.assign(new Error(t("操作失败（{0}）。", status)), {status, state: data?.state, code: data?.code});
  }
  if (data?.state !== 'unlocked') throw new Error(t("解锁结果无效，请刷新后核对。"));
  return {auditWarning: false};
}

async function performVaultUnlock(formEl, state, onUnlocked) {
  const op = vaultOperation(state);
  const values = new FormData(formEl);
  const passphrase = values.get('passphrase') ?? '';
  checkVaultPassphrase(passphrase);
  if (state === 'uninitialized') {
    if (!validateNewPassphrase(passphrase)) throw new Error(newPassphraseRule);
    if (passphrase !== values.get('confirm')) throw new Error(t("两次输入的口令不一致。"));
  }
  try {
    requireSubtle();
    let outcome;
    try {
      outcome = await submitVaultUnlock(op.purpose, passphrase);
    } catch (error) {
      if (error.relogin) {
        clearPasswords(formEl);
        logout();
        document.dispatchEvent(new CustomEvent('expired', {detail: error.message}));
        throw error;
      }
      if (error.status === 400) {
        throw Object.assign(new Error(t("解锁口令错误或密钥库损坏，请核对后重试。")), {status: 400});
      }
      if (error.status === 409) {
        clearPasswords(formEl);
        let current = error.state;
        try {
          const latest = await api('/vault/state');
          current = latest?.state ?? current;
        } catch {
          // The state lookup only refines the message; never replay the operation.
        }
        const label = stateNames[current] ?? current ?? t("未知");
        throw Object.assign(new Error(t("密钥库状态已变化（当前：{0}），本次口令未生效。", label)), {status: 409});
      }
      if (error.status === 429) throw Object.assign(new Error(t("尝试次数过多，请稍后再试。")), {status: 429});
      if (error.status === 413) throw Object.assign(new Error(t("提交内容过大。")), {status: 413});
      if (error.status === 503 && error.code === 'MEMORY_PROTECTION_FAILED') {
        throw Object.assign(new Error(t("主密钥内存保护失败，密钥库未打开。请检查服务器的内存锁定额度后重试。")), {status: 503});
      }
      if (error.status === 503) throw Object.assign(new Error(t("服务暂不可用，操作未确认，请核对状态。")), {status: 503});
      throw error;
    }
    clearPasswords(formEl);
    if (outcome.auditWarning) {
      toast(t("密钥库已解锁，但审计记录未确认。"));
    } else {
      toast(state === 'locked' ? t("密钥库已解锁") : t("密钥库口令已设置"));
    }
    await onUnlocked?.();
  } finally {
    clearPasswords(formEl);
  }
}

export function openVaultUnlock(state, onUnlocked) {
  const op = vaultOperation(state);
  const title = state === 'uninitialized' ? t("设置密钥库口令") : t("解锁密钥库");
  const modal = dialog(title, vaultUnlockBody(state), {
    submit: op.label,
    async onSubmit(_values, current) {
      await performVaultUnlock(current.querySelector('form'), state, onUnlocked);
    },
  });
  modal.dataset.vaultUnlock = '1';
  return modal;
}

export function renderVaultUnlock(container, state, onUnlocked) {
  const markup = () => `<form class="card" data-vault-unlock autocomplete="off">
    <h3>${esc(vaultOperation(state).label)}</h3>
    ${vaultUnlockBody(state)}
    <div class="error" role="alert"></div>
    <div class="actions"><button class="btn primary" type="submit">${esc(vaultOperation(state).label)}</button></div>
  </form>`;
  container.innerHTML = markup();
  const formEl = container.querySelector('form');
  const error = formEl.querySelector('[role=alert]');
  const button = formEl.querySelector('button[type=submit]');
  formEl.onsubmit = async event => {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    button.textContent = t("提交中…");
    error.textContent = '';
    try {
      await performVaultUnlock(formEl, state, onUnlocked);
    } catch (e) {
      if (e.relogin) return;
      if (formEl.isConnected) error.textContent = e.message;
    } finally {
      if (formEl.isConnected) {
        button.disabled = false;
        button.textContent = vaultOperation(state).label;
      }
    }
  };
  return () => {
    refreshLabels(container, markup());
    if (button.disabled) button.textContent = t("提交中…");
  };
}

function expireKeyDialog(modal) {
  if (!modal.open) return;
  const pending = modal.querySelector('[aria-busy=true]');
  modal.querySelector('form').reset();
  modal.close();
  toast(pending ? t("会话已过期，请核对密钥列表和审计，切勿重复提交。") : t("会话已过期，请刷新列表后重新确认。"));
}

// JWT expiry only limits local display. The server still authorizes each operation.
function watchKeyDialog(modal) {
  const bytes = unb64url(session.access.split('.')[1]);
  let deadline;
  try {
    deadline = JSON.parse(new TextDecoder().decode(bytes)).exp * 1000;
  } finally {
    bytes.fill(0);
  }
  const expire = () => expireKeyDialog(modal);
  const timer = setTimeout(expire, deadline - Date.now());
  // Timers may be deferred while a tab is in the background.
  const check = () => {
    if (Date.now() >= deadline) expire();
  };
  document.addEventListener('visibilitychange', check);
  modal.addEventListener('close', () => {
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', check);
  }, {once: true});
}

export function dialog(title, bodyHTML, {submit, onSubmit, danger, drawer, transfer} = {}) {
  const el = document.createElement('dialog');
  if (transfer) el.dataset.transfer = transfer;
  if (drawer) el.className = 'drawer';
  el.setAttribute('aria-label', title);
  el.innerHTML = `<form autocomplete="off">
    <header><h2>${esc(title)}</h2><button type="button" class="close" aria-label="${t("关闭")}">×</button></header>
    <section>${bodyHTML}</section>
    <div class="error" role="alert"></div>
    <footer><button type="button" class="btn close">${submit ? t("取消") : t("关闭")}</button>
    ${submit ? `<button class="btn ${danger ? 'danger' : 'primary'}" type="submit">${esc(submit)}</button>` : ''}</footer>
  </form>`;
  const form = el.querySelector('form');
  const error = el.querySelector('[role=alert]');
  const keyTransfer = transfer?.startsWith('key.');
  let busy = false;
  const cancel = () => {
    if (busy && transfer === 'restore') {
      toast(t("恢复可能已提交，请核对密钥列表和审计，切勿重复提交。"));
    }
    if (busy && keyTransfer) toast(t("操作可能已提交，请核对密钥列表和审计，切勿重复提交。"));
    if (keyTransfer) form.reset();
    el.close();
  };
  el.oncancel = event => {
    event.preventDefault();
    if (!busy || transfer) cancel();
  };
  for (const button of el.querySelectorAll('.close')) button.onclick = cancel;
  el.addEventListener('close', () => {
    clearPasswords(form);
    form.reset();
    el.remove();
    el.replaceChildren();
  }, {once:true});
  form.onsubmit = async event => {
    event.preventDefault();
    if (busy || !onSubmit) return;
    busy = true;
    const values = new FormData(form);
    if (keyTransfer || transfer === 'backup') form.reset();
    const controls = transfer ? form.querySelector('section') : form;
    controls.inert = true;
    // Key transfers can be cancelled by navigation. Other busy forms block routing.
    const busyRegion = keyTransfer ? controls : form;
    busyRegion.setAttribute('aria-busy','true');
    error.textContent = '';
    const button = form.querySelector('footer [type=submit]');
    button.disabled = true;
    button.textContent = t("提交中…");
    try {
      if (await onSubmit(values, el) !== false) el.close();
    } catch (e) {
      if (!el.open) return;
      if (e.relogin) return;
      if (e.status === 423 && !el.dataset.vaultUnlock) {
        el.close();
        openVaultUnlock(e.state, () => document.dispatchEvent(new Event('reload-list')));
        return;
      }
      if (e.completed) {
        el.close();
        document.dispatchEvent(new Event('reload-list'));
        dialog(t("操作已生效"), `<p class="error">${esc(e.message)}</p>`);
      } else {
        error.textContent = e.message;
        error.scrollIntoView({block:'nearest'});
      }
    } finally {
      clearPasswords(form);
      if (transfer) form.reset();
      button.disabled = false;
      button.textContent = submit;
      busy = false;
      controls.inert = false;
      busyRegion.removeAttribute('aria-busy');
    }
  };
  if (keyTransfer) watchKeyDialog(el);
  document.body.append(el);
  el.showModal();
  return el;
}

// List templates have the same structure in every language. Copy only their
// text and translated attributes. Live controls, listeners and asynchronously
// populated slots (empty in the template) stay in place.
function refreshLabels(container, html) {
  const template = document.createElement('template');
  template.innerHTML = html;
  function update(target, source) {
    source.childNodes.forEach((node, i) => {
      const current = target.childNodes[i];
      if (current?.nodeName !== node.nodeName) return;
      if (node.nodeType === Node.TEXT_NODE) {
        if (current.data !== node.data) current.data = node.data;
      } else if (node.nodeType === Node.ELEMENT_NODE) {
        for (const attr of ['title', 'aria-label', 'placeholder']) {
          if (node.hasAttribute(attr)) current.setAttribute(attr, node.getAttribute(attr));
        }
        update(current, node);
      }
    });
  }
  update(container, template.content);
}

// Freeze each submitted filter set for its full cursor chain, even if fields are edited.
export function list(root, initial, {
  path, filters, actions, render, bind, query, onLocked,
  cursorName = 'cursor', nextField = 'next_cursor',
}) {
  const layout = () => `
    <div class="actions">${actions()}</div>
    <form class="filters">${filters()}
      <div class="actions"><button class="btn primary">${t("查询")}</button>
      <button class="btn" type="button" data-reset>${t("重置")}</button></div>
    </form>
    <div class="results" aria-live="polite"></div>
    <div class="pager"></div>`;
  root.innerHTML = layout();
  const form = root.querySelector('.filters');
  const results = root.querySelector('.results');
  const pager = root.querySelector('.pager');
  for (const input of form.elements) {
    if (input.name && initial.has(input.name)) input.value = initial.get(input.name);
  }
  let revision = 0;
  let applied;
  let cursors;
  const reload = () => load(0);
  root.addEventListener('reload-list', reload);
  let refreshResults;
  root.addEventListener('locale', () => {
    refreshLabels(root, layout());
    refreshResults?.();
  });
  async function load(index, source) {
    const id = ++revision;
    refreshResults = () => { results.innerHTML = `<div class="empty">${t("正在加载…")}</div>`; };
    refreshResults();
    pager.replaceChildren();
    try {
      if (source || !applied) {
        const fields = new FormData(form);
        const params = query ? query(fields, source) : new URLSearchParams(fields);
        applied = new URLSearchParams();
        // Whitespace can be part of an exact match, e.g. a key's purpose.
        for (const [key, val] of params) if (val !== '') applied.set(key, val);
        applied.set('limit', '50');
      }
      if (!index) cursors = [null];
      const params = new URLSearchParams(applied);
      if (index) params.set(cursorName, cursors[index]);
      const data = await api(path + '?' + params);
      if (revision !== id || !root.isConnected) return;
      results.innerHTML = render(data);
      const next = data[nextField];
      if (next != null) cursors[index + 1] = next;
      const pagination = () => `<button class="btn" ${index ? '' : 'disabled'}>${t("上一页")}</button>
          ${t("第 {0} 页", index + 1)}<button class="btn" ${next == null ? 'disabled' : ''}>${t("下一页")}</button>`;
      if (index || next != null) {
        pager.innerHTML = pagination();
        pager.firstElementChild.onclick = () => load(index - 1);
        pager.lastElementChild.onclick = () => load(index + 1);
      }
      bind?.(root, reload, data);
      refreshResults = () => {
        refreshLabels(results, render(data));
        if (pager.childElementCount) refreshLabels(pager, pagination());
      };
    } catch (e) {
      if (revision !== id || !root.isConnected) return;
      refreshResults = null;
      if (e.status === 423 && onLocked) {
        results.replaceChildren();
        pager.replaceChildren();
        bind?.(root, reload, null);
        refreshResults = onLocked(results, e.state, reload);
        return;
      }
      results.innerHTML = `<div class="error" role="alert">${esc(e.message)}</div>`;
      bind?.(root, reload, null);
    }
  }
  form.onsubmit = event => { event.preventDefault(); load(0, 'submit'); };
  form.querySelector('[data-reset]').onclick = () => {
    form.reset();
    load(0, 'reset');
  };
  return load(0, 'initial');
}
