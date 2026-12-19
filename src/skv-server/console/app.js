import { login, logout, leaveView, esc } from './ui.js';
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

function reveal(show) {
  password.type = show ? 'text' : 'password';
  byId('reveal').setAttribute('aria-pressed', String(show));
}

function signOut(message = '') {
  signedIn = false;
  logout();
  document.body.className = 'auth-mode';
  view.replaceChildren();
  for (const id of ['who', 'process', 'env', 'title']) byId(id).textContent = '';
  byId('who').removeAttribute('title');
  byId('env').hidden = true;
  byId('version').textContent = '服务端管理台';
  document.title = 'ssh-agent · 服务端管理台';
  byId('auth').hidden = false;
  byId('login-error').textContent = message;
  form.reset();
  reveal(false);
  if (location.hash) history.replaceState(null, '', '/');
  byId('user').focus();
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
      byId('title').textContent = link.textContent;
      document.title = link.textContent + ' · ssh-agent';
    } else link.removeAttribute('aria-current');
  }
  const root = document.createElement('div');
  root.className = 'pad';
  view.replaceChildren(root);
  view.scrollTop = 0;
  root.innerHTML = '<div class="empty" role="status">正在加载…</div>';
  try {
    await pages[page](root, new URLSearchParams(query));
  } catch (error) {
    if (root.isConnected) root.innerHTML = `<div class="error" role="alert">${esc(error.message)}</div>`;
  }
}

view.addEventListener('runtime', ({detail: runtime}) => {
  byId('version').textContent = '服务端管理台 ' + runtime.version;
  byId('process').textContent = '服务进程 · PID ' + runtime.process.pid;
  byId('env').textContent = [runtime.environment, runtime.region].filter(Boolean).join(' · ');
  byId('env').hidden = !byId('env').textContent;
});
document.addEventListener('reload-list', () => view.firstElementChild?.dispatchEvent(new Event('reload-list')));
document.addEventListener('expired', event => signOut(event.detail || '会话已失效，请重新登录。'));
window.addEventListener('pagehide', () => signOut());
window.addEventListener('hashchange', route);
byId('refresh').onclick = () => {
  const filters = view.querySelector('form.filters');
  if (filters) filters.requestSubmit();
  else route();
};
byId('exit').onclick = () => signOut('已退出当前页面。');
byId('reveal').onclick = () => reveal(password.type === 'password');
form.onsubmit = async event => {
  event.preventDefault();
  if (submit.disabled) return;
  submit.disabled = true;
  submit.textContent = '正在登录…';
  byId('login-error').textContent = '';
  try {
    const subject = await login(byId('user').value, password.value);
    byId('who').textContent = subject;
    byId('who').title = subject;
    signedIn = true;
    byId('auth').hidden = true;
    document.body.className = '';
    route();
  } catch (error) {
    byId('login-error').textContent = error.message;
    password.focus();
  } finally {
    password.value = '';
    reveal(false);
    submit.disabled = false;
    submit.textContent = '登录';
  }
};
submit.disabled = false;
