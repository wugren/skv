import { applyLocalLanguage, languages, onLocale, t } from './i18n.js';
import { api, toast, authConfig, login, loginBuckyOS, logout, leaveView, esc } from './ui.js';
import { overview, logs, audit } from './reports.js';
import { keys } from './keys.js';
import { clients } from './clients.js';
import { alarms } from './alarms.js';

const pages = {overview, keys, clients, logs, alarms, audit};
const byId = id => document.getElementById(id);
const links = [...document.querySelectorAll('nav a')];
const form = byId('login');
const password = byId('password');
const submit = form.querySelector('.abtn');
const view = byId('view');
let signedIn = false;
let currentHash = '';
let mode;
let attempt = 0;
let language;
let runtime;

async function enableLocalLanguage() {
  const key = 'skv.locale';
  let saved;
  try { saved = localStorage.getItem(key); } catch { /* Storage may be blocked. */ }
  let choice = languages.has(saved) && await applyLocalLanguage(saved) ? saved : '';
  language = document.createElement('select');
  language.dataset.language = '';
  const automatic = new Option('', '');
  language.add(automatic);
  for (const [tag, name] of languages) {
    const option = new Option(name, tag);
    option.lang = tag;
    language.add(option);
  }
  language.value = choice;
  onLocale(() => {
    language.setAttribute('aria-label', t("语言"));
    automatic.textContent = t("跟随浏览器");
    byId('auth-hint').textContent = t("使用服务端配置的管理员账号登录。");
    byId('auth-note').textContent = t("会话仅在本页有效。刷新或关闭页面后需重新登录。");
    submit.textContent = submit.disabled ? t("正在登录…") : t("登录");
  });
  let pending;
  language.onchange = async () => {
    // Keyboard navigation can request several catalogs before the first arrives.
    pending?.abort();
    pending = new AbortController();
    const { signal } = pending;
    const next = language.value;
    const applied = await applyLocalLanguage(next, signal);
    if (signal.aborted) return;
    if (!applied) {
      language.value = choice;
      return;
    }
    choice = next;
    try {
      if (choice) localStorage.setItem(key, choice);
      else localStorage.removeItem(key);
    } catch { /* Keep the page selection for this session. */ }
  };
  form.querySelector('.auth-brand').append(language);
}

// Capture the original shell once, before any runtime or user data is inserted.
// Localize text in place so password managers, focus and input values survive.
const shell = [];
const textNodes = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
while (textNodes.nextNode()) {
  const node = textNodes.currentNode;
  if (/\p{Script=Han}/u.test(node.data)) shell.push([node, 'data', node.data.trim()]);
}
for (const attr of ['title', 'aria-label', 'placeholder']) {
  for (const element of document.querySelectorAll('[' + attr + ']')) {
    const node = element.getAttributeNode(attr);
    shell.push([node, 'value', node.value]);
  }
}
onLocale(() => {
  for (const [node, property, source] of shell) node[property] = t(source);
  document.title = t("SKV · 服务端管理台");
  if (mode === 'buckyos') {
    byId('auth-note').textContent = t("使用获授权的 BuckyOS 账号登录。退出管理台不退出 BuckyOS。");
    byId('auth-hint').textContent = t("正在验证当前 BuckyOS 账号…");
    submit.textContent = t("正在登录…");
  }
  if (signedIn) {
    updateTitle(links.find(link => link.classList.contains('on')));
    if (runtime) renderRuntime();
    else byId('version').textContent = t("服务端管理台");
    const loading = view.querySelector('.pad > [role=status]');
    if (loading) loading.textContent = t("正在加载…");
    view.firstElementChild?.dispatchEvent(new Event('locale'));
  }
});

function updateTitle(link) {
  byId('title').textContent = link.textContent;
  document.title = link.textContent + ' · SKV';
}

function ready() {
  submit.disabled = false;
  if (mode === 'buckyos') byId('auth-hint').textContent = t("使用 BuckyOS 账号登录管理台。");
  if (!mode) byId('auth-hint').textContent = t("无法确定登录方式。");
  submit.textContent = mode === 'local' ? t("登录") : mode === 'buckyos' ? t("使用当前 BuckyOS 账号登录") : t("重试");
  (mode === 'local' ? byId('user') : submit).focus();
}

function reveal(show) {
  password.type = show ? 'text' : 'password';
  byId('reveal').setAttribute('aria-pressed', String(show));
}

function signOut(message = '') {
  attempt++;
  signedIn = false;
  runtime = undefined;
  logout();
  document.body.className = 'auth-mode';
  view.replaceChildren();
  for (const id of ['who', 'process', 'env', 'title']) byId(id).textContent = '';
  byId('who').removeAttribute('title');
  byId('env').hidden = true;
  byId('version').textContent = t("服务端管理台");
  document.title = t("SKV · 服务端管理台");
  byId('auth').hidden = false;
  byId('login-error').textContent = message;
  language?.remove();
  form.reset();
  if (language) form.querySelector('.auth-brand').append(language);
  reveal(false);
  if (location.hash) history.replaceState(null, '', '/');
  ready();
}

async function route() {
  if (!signedIn) return;
  // Browser back/forward can still navigate while a modal is submitting.
  if (document.querySelector('dialog[open] form[aria-busy]')) {
    history.replaceState(null, '', '/' + currentHash);
    return;
  }
  currentHash = location.hash;
  const [name, query] = location.hash.slice(1).split('?');
  const page = Object.hasOwn(pages, name) ? name : 'overview';
  leaveView();
  for (const link of links) {
    const current = link.hash === '#' + page;
    link.classList.toggle('on', current);
    if (current) {
      link.setAttribute('aria-current', 'page');
      updateTitle(link);
    } else link.removeAttribute('aria-current');
  }
  const root = document.createElement('div');
  root.className = 'pad';
  view.replaceChildren(root);
  view.scrollTop = 0;
  root.innerHTML = `<div class="empty" role="status">${t("正在加载…")}</div>`;
  try {
    await pages[page](root, new URLSearchParams(query));
  } catch (error) {
    if (root.isConnected) root.innerHTML = `<div class="error" role="alert">${esc(error.message)}</div>`;
  }
}

function renderRuntime() {
  byId('version').textContent = t("服务端管理台 {0}", runtime.version);
  byId('process').textContent = t("服务进程 · PID {0}", runtime.process.pid);
  byId('env').textContent = [runtime.environment, runtime.region].filter(Boolean).join(' · ');
  byId('env').hidden = !byId('env').textContent;
}
view.addEventListener('runtime', ({detail}) => {
  runtime = detail;
  renderRuntime();
});
document.addEventListener('reload-list', () => view.firstElementChild?.dispatchEvent(new Event('reload-list')));
document.addEventListener('expired', event => signOut(event.detail || t("会话已失效，请重新登录。")));
window.addEventListener('pagehide', () => signOut());
window.addEventListener('hashchange', route);
byId('refresh').onclick = () => {
  const filters = view.querySelector('form.filters');
  if (filters) filters.requestSubmit();
  else route();
};
byId('lock-exit').onclick = async () => {
  const id = attempt;
  const button = byId('lock-exit');
  button.disabled = true;
  try {
    const data = await api('/vault/lock', {method: 'POST'});
    if (attempt !== id) return;
    signOut(data.state === 'locking' ? t("已停止接受新请求，正在清理密钥。") : t("已锁定"));
  } catch (error) {
    if (attempt === id) toast(error.message);
  } finally {
    button.disabled = false;
  }
};
byId('exit').onclick = () => signOut(t("已退出当前页面。"));
byId('reveal').onclick = () => reveal(password.type === 'password');
async function signIn() {
  const id = ++attempt;
  submit.disabled = true;
  submit.textContent = mode ? t("正在登录…") : t("正在检查…");
  byId('login-error').textContent = '';
  try {
    if (!mode) {
      const config = await authConfig();
      if (attempt !== id) return;
      mode = config.mode;
      if (mode === 'local') {
        await enableLocalLanguage();
        const fields = byId('local-fields');
        fields.hidden = fields.disabled = false;
        return;
      }
      byId('platform-login').href = config.loginURL;
      byId('platform-login').hidden = false;
      byId('auth-note').textContent = t("使用获授权的 BuckyOS 账号登录。退出管理台不退出 BuckyOS。");
    }
    if (mode === 'buckyos') byId('auth-hint').textContent = t("正在验证当前 BuckyOS 账号…");
    const subject = mode === 'buckyos' ? await loginBuckyOS() : await login(byId('user').value, password.value);
    if (attempt !== id) return;
    byId('who').textContent = subject;
    byId('who').title = subject;
    signedIn = true;
    if (language) byId('refresh').before(language);
    byId('auth').hidden = true;
    document.body.className = '';
    byId('refresh').focus();
    route();
  } catch (error) {
    if (attempt !== id) return;
    byId('login-error').textContent = error.message;
  } finally {
    if (attempt === id) {
      password.value = '';
      reveal(false);
      if (!signedIn) {
        ready();
        if (mode === 'local' && byId('login-error').textContent) password.focus();
      }
    }
  }
}
form.onsubmit = event => {
  event.preventDefault();
  if (!submit.disabled) signIn();
};
signIn();
