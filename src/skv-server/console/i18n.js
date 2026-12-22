// Only application-owned strings enter this catalog. Values are substituted once,
// so user text containing braces or a source phrase cannot trigger another lookup.
export const languages = new Map([
  ['zh-CN', '简体中文'], ['zh-TW', '繁體中文'], ['en', 'English'], ['ja', '日本語'],
  ['ko', '한국어'], ['fr', 'Français'], ['de', 'Deutsch'], ['es', 'Español'],
  ['ru', 'Русский'], ['ar', 'العربية'],
]);
export function matchLocale(tag) {
  if (typeof tag !== 'string' || !tag.trim()) return null;
  let parsed;
  try {
    parsed = new Intl.Locale(tag.trim().replaceAll('_', '-'));
  } catch {
    return null;
  }
  if (parsed.language === 'zh') {
    const traditional = parsed.script ? parsed.script === 'Hant' : ['TW', 'HK', 'MO'].includes(parsed.region);
    return traditional ? 'zh-TW' : 'zh-CN';
  }
  return languages.has(parsed.language) ? parsed.language : null;
}

export function browserLocale(browser) {
  for (const tag of [...(browser.languages ?? []), browser.language]) {
    const choice = matchLocale(tag);
    if (choice) return choice;
  }
  return 'en';
}

export let locale;
let messages;
const renderers = [];
export function onLocale(render) {
  renderers.push(render);
  render();
}

export function t(source, ...values) {
  const text = Object.hasOwn(messages, source) ? messages[source] : source;
  return values.length ? text.replace(/\{(\d+)\}/g, (_, index) => String(values[index])) : text;
}

async function bounded(read, timeout) {
  let timer;
  try {
    return await Promise.race([
      read(),
      new Promise(resolve => { timer = setTimeout(resolve, timeout); }),
    ]);
  } catch {
    // Preferences must never prevent authentication.
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

async function activate(tag, signal) {
  const choice = matchLocale(tag);
  if (!choice || signal?.aborted) return false;
  if (choice === locale) return true;
  const catalog = choice === 'zh-CN' ? {} :
    await bounded(async () => (await import(`./locales/${choice}.js`)).default, 2500);
  if (!catalog || signal?.aborted) return false;
  locale = choice;
  messages = catalog;
  document.documentElement.lang = choice;
  document.documentElement.dir = choice === 'ar' ? 'rtl' : 'ltr';
  for (const render of renderers) render();
  return true;
}

const browser = browserLocale(navigator);
if (!await activate(browser) && !await activate('en')) await activate('zh-CN');

export function applyLocalLanguage(tag, signal) {
  return activate(tag || browserLocale(navigator), signal);
}

// Read the initial appearance only. The SDK checks the parent, exact origin and
// handshake nonce. Dispose the frame before consulting account preferences.
export async function desktopLanguage(Client, shellOrigin, appId) {
  if (window.parent === window || !Client) return null;
  let frame;
  try {
    return await bounded(() => new Promise(resolve => {
      frame = new Client({shellOrigin, appId, onInit: init => resolve(matchLocale(init.locale))});
    }), 1500);
  } finally {
    frame?.dispose();
  }
}

export async function applyPreferences(desktop, sdk, signal) {
  if (await activate(desktop, signal) || signal.aborted) return;
  const account = await bounded(async () => (await sdk?.getUserPreferences())?.locale, 1200);
  if (!await activate(account, signal)) await activate(browser, signal);
}
