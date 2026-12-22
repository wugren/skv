// Run with Node.js 24 from the repository root. No browser or Zone required.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const base = new URL('../src/skv-server/console/', import.meta.url);
const read = path => readFileSync(new URL(path, base), 'utf8');
globalThis.document = {documentElement: {}};
const language = await import(new URL('i18n.js', base));
const ui = await import(new URL('ui.js', base));
const {matchLocale, browserLocale, t} = language;

for (const [tag, expected] of [
  [' EN_us ', 'en'], ['es-419', 'es'], ['fr-CA', 'fr'], ['ko-KR', 'ko'],
  ['zh', 'zh-CN'], ['zh_SG', 'zh-CN'], ['zh-Hans-TW', 'zh-CN'],
  ['zh-HK', 'zh-TW'], ['zh-MO', 'zh-TW'], ['zh-Hant-CN', 'zh-TW'],
  ['pt-BR', null], ['../fr', null], ['zh-!!', null], ['', null], [5, null], [null, null],
]) assert.equal(matchLocale(tag), expected, String(tag));
assert.equal(browserLocale({languages: ['pt', 'de-AT', 'en'], language: 'ja'}), 'de');
assert.equal(browserLocale({languages: [], language: 'ja-JP'}), 'ja');
assert.equal(browserLocale({languages: ['it', 'invalid_@']}), 'en');
assert.equal(browserLocale({}), 'en');

const messages = new Set();
for (const file of ['app', 'ui', 'clients', 'keys', 'reports', 'alarms']) {
  const script = read(file + '.js');
  for (const [, key] of script.matchAll(/\bt\(("(?:\\.|[^"\\])*")/gu)) messages.add(JSON.parse(key));
  // The pending-item parser matches a count in the server's source language.
  const residual = script.replace(/\bt\("(?:\\.|[^"\\])*"/gu, '').replace('(?:次|把|个)', '');
  assert.deepEqual(residual.split('\n').filter(line => /\p{Script=Han}/u.test(line)), [],
    'Unmarked UI text in ' + file);
}
const html = read('index.html');
for (const pattern of [/>([^<>]+)</g, /(?:title|placeholder|aria-label)="([^"]+)"/g]) {
  for (const [, text] of html.matchAll(pattern)) {
    if (/\p{Script=Han}/u.test(text)) messages.add(text.trim());
  }
}
const variables = text => (text.match(/\{\d+\}/g) ?? []).sort();
const embedded = read('../src/console.rs');
const date = new Date(2031, 4, 15, 18, 33, 42);
const alias = '登录 {1} <team> & $&';
for (const tag of ['zh-CN', 'en', 'zh-TW', 'fr', 'de', 'es', 'ja', 'ko', 'ru', 'ar']) {
  if (tag !== 'zh-CN') {
    const file = 'locales/' + tag + '.js';
    assert.ok(embedded.includes('"/console/' + file + '"'), file);
    const catalog = (await import(new URL(file, base))).default;
    assert.deepEqual(new Set(Object.keys(catalog)), messages, file);
    for (const source of messages) {
      const text = catalog[source];
      const hint = tag + ': ' + source;
      assert.ok(text.trim(), hint);
      assert.deepEqual(variables(text), variables(source), hint);
      assert.doesNotMatch(text, /[<>"]/u, hint);
      if (!['zh-TW', 'ja'].includes(tag)) assert.doesNotMatch(text, /\p{Script=Han}/u, hint);
    }
    assert.equal([...catalog['一二三四五六日']].length, 7);
  }
  await language.applyPreferences(tag, null, new AbortController().signal);
  assert.equal(language.locale, tag);
  assert.equal(document.documentElement.lang, tag);
  assert.equal(document.documentElement.dir, tag === 'ar' ? 'rtl' : 'ltr');
  assert.equal(ui.fmt(date.getTime() / 1000), date.toLocaleString(tag, {hourCycle: 'h23'}));
  const form = new Map([['from', '2031-05-15'], ['from_time', '18:33:42']]);
  assert.equal(ui.readLocalDateTime(form, 'from'), date.getTime());
  assert.equal(ui.localDateTime(date.getTime()), '2031-05-15 18:33:42');
  assert.ok(t("确认{0}「{1}」？", alias, 'item').includes(alias));
  assert.ok(t("skv-agent · 服务端管理台").includes('skv-agent'));
}
console.log('Locale matching, ' + messages.size + ' messages, dates and substitutions passed');
