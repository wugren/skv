import { onLocale, t } from './i18n.js';
import { api, details, dialog, esc, field, fmt, list, localDateTime, pill, readLocalDateTime, select, toast } from './ui.js';

let reasons, outcomes, signingModes, failureCodes, presets, auditActions;
onLocale(() => {
  reasons = {
    vault_unavailable: t("密钥库不可用"),
    credential_store_unavailable: t("凭据存储不可用"),
    alarm_store_unavailable: t("告警存储不可用"),
    audit_unavailable: t("审计日志不可用"),
    diagnostic_log_unavailable: t("诊断日志不可用"),
    signing_events_unavailable: t("尚未接入签名事件"),
    not_observable: t("服务无法观测"),
    not_configured: t("未配置"),
    not_exposed: t("接口未开放"),
    not_implemented: t("尚未实现"),
  };
  outcomes = { success: t("成功"), denied: t("拒绝"), error: t("失败") };
  signingModes = { bound: t("绑定"), unbound: t("未绑定") };
  failureCodes = {
    access_denied: t("访问被拒绝"), vault_locked: t("密钥库已锁定"),
    vault_uninitialized: t("密钥库未初始化"), service_failure: t("服务故障"),
  };
  presets = {
    '1d': t("最近 1 天"), '3d': t("最近 3 天"), '7d': t("最近 7 天"),
    '1m': t("最近 1 个月"), '3m': t("最近 3 个月"), custom: t("自定义"),
  };
  auditActions = {
    admin_login: t("管理员登录"), admin_login_failed: t("管理员登录失败"), admin_logout: t("管理员退出"),
    credential_use: t("使用凭据"), authentication_denied: t("认证被拒绝"), authorization_denied: t("授权被拒绝"),
    sign_succeeded: t("签名成功"), sign_failed: t("签名失败"),
    client_enabled: t("启用客户端"), client_disabled: t("停用客户端"), client_expiry_changed: t("调整客户端有效期"),
    credential_issued: t("签发凭据"), credential_rotated: t("轮换凭据"), credential_revoked: t("吊销凭据"), credential_deleted: t("删除凭据"),
    key_created: t("创建密钥"), key_rotated: t("轮换密钥"), key_revoked: t("吊销密钥"),
    key_imported: t("导入密钥"), key_private_viewed: t("查看私钥"),
    key_destroyed: t("销毁密钥"), key_locked: t("锁定密钥"), key_unlocked: t("解锁密钥"),
    vault_backup: t("备份密钥库"), vault_restore: t("恢复密钥库"), vault_locked: t("锁定密钥库"),
    vault_lock_incomplete: t("密钥库锁定未完成"), vault_lock_failed: t("密钥库锁定失败"), vault_unlocked: t("解锁密钥库"),
    vault_opened_plaintext: t("打开明文密钥库"), vault_downgraded_to_plaintext: t("密钥库降级为明文"),
    device_anomaly: t("设备异常"), device_trust_changed: t("调整设备信任"),
    alarm_rule_changed: t("变更告警规则"), alarm_channel_changed: t("变更告警通道"),
  };
});

function reason(section) {
  return reasons[section.reason] ?? section.reason ?? t("暂不可用");
}

function stat(title, value, note) {
  return `<div class="stat">${esc(title)}<strong>${esc(value)}</strong>
    <span class="muted">${esc(note)}</span></div>`;
}

function signatureStats(signing) {
  if (!signing.available) {
    return `<p class="empty">${t("{0}，暂无签名统计。", esc(reason(signing)))}</p>`;
  }
  const { today, yesterday, last_24h, buckets_5m } = signing;
  const peak = Math.max(1, ...buckets_5m.map(row => row.success));
  const bars = buckets_5m.map((row, i) => {
    const height = 82 * row.success / peak;
    return `<rect x="${i * 20}" y="${84 - height}" width="15" height="${height}" rx="2">
      <title>${t("{0} 起，成功 {1} 次", esc(fmt(row.start_ms / 1000)), esc(row.success))}</title></rect>`;
  }).join('');
  return `<p class="muted">${t("成功签名 · 每 5 分钟 · 最近 {0} 分钟", buckets_5m.length * 5)}</p>
    <svg viewBox="0 0 400 88" width="100%" role="img" aria-label="${t("各时段签名成功次数")}" fill="#416eed">${bars}</svg>
    ${details([
      [t("今日成功 / 昨日成功（UTC）"), `${today.success} / ${yesterday.success}`],
      [t("平均耗时 / P99（ms）"), `${today.mean_duration_ms?.toFixed(2) ?? '—'} / ${today.p99_duration_ms ?? '—'}`],
      [t("近 24 小时拒绝 / 失败"), `${last_24h.denied} / ${last_24h.error}`],
    ])}`;
}

const destinations = new Map([
  ['keys', 'keys'], ['client-credentials', 'clients'], ['alarms/channels', 'alarms'],
  ['sign-logs', 'logs'], ['audit-events', 'audit'],
]);

// The API provides localized prose only in Chinese. Match its known templates
// by kind and preserve unknown messages verbatim, including future formats.
function pendingText({kind, title, detail}) {
  const count = title.match(/ (\d+) (?:次|把|个)/)?.[1];
  if (count) {
    switch (kind) {
      case 'sign_error': return [t("24 小时内有 {0} 次签名失败", count), t("诊断日志中 error 结果的签名请求")];
      case 'sign_denied': return [t("24 小时内有 {0} 次签名被拒绝", count), t("诊断日志中 denied 结果的签名请求")];
      case 'admin_login_failed': return [t("24 小时内有 {0} 次管理登录失败", count), t("审计记录中的失败管理员登录")];
      case 'keys_expiring': return [t("有 {0} 把托管密钥将在 30 天内到期", count), t("建议提前生成新密钥并切换客户端")];
      case 'credentials_expiring': return [t("有 {0} 个客户端凭据将在 30 天内到期", count), t("建议提前轮换或延长有效期")];
      case 'alarm_channels_paused': return [t("有 {0} 个告警通道处于暂停状态", count), t("暂停期间不会发送告警")];
    }
  }
  return [title, detail];
}

function pendingItem(item) {
  const [title, detail] = pendingText(item);
  const route = destinations.get(item.link.page);
  const query = new URLSearchParams(item.link.query).toString();
  const href = `#${route}${query ? '?' + query : ''}`;
  const tone = item.level === 'P1' ? 'bad' : item.level === 'P2' ? 'warn' : '';
  return `<div class="pending-item">${pill(item.level, tone)}
    <div><strong>${esc(title)}</strong><div class="muted">${esc(detail)}</div></div>
    ${route ? `<a class="btn" href="${esc(href)}" aria-label="${esc(t("查看{0}", title))}">${t("查看")}</a>` : ''}</div>`;
}

export async function overview(root) {
  const data = await api('/overview');
  if (!root.isConnected) return;
  root.dispatchEvent(new CustomEvent('runtime', { bubbles: true, detail: data.runtime }));
  renderOverview(root, data);
  root.addEventListener('locale', () => {
    const open = root.querySelector('details')?.open;
    renderOverview(root, data);
    if (open) root.querySelector('details').open = true;
  });
}

function renderOverview(root, { generated_at_ms, runtime, credentials, keys, alarms, signing, pending }) {
  const clients = credentials.summary;
  const listeners = { http_local: t("本地 HTTP"), external_tls: t("外部 TLS"), unix_socket: 'Unix Socket' };
  const areas = {
    alarm_rules: t("告警规则"), alarm_delivery_settings: t("告警下发设置"), alarm_known_issues: t("已知问题"),
    sign_logs: t("签名日志"), audit_log: t("审计日志"), keys: t("托管密钥"), credentials: t("客户端凭据"), alarms: t("告警通道"),
  };
  root.innerHTML = `
    <div class="stats">
      ${stat(t("有效客户端凭据"), clients?.by_status.active, credentials.available
        ? t("共 {0} 个 · {1} 个将在 30 天内到期", clients.total, clients.expiring_within_30_days) : reason(credentials))}
      ${stat(t("托管密钥"), keys.total, keys.available
        ? t("{0} 把已过期 · {1} 把将在 30 天内到期", keys.expired, keys.expiring_within_30_days) : reason(keys))}
      ${stat(t("今日签名请求（UTC）"), signing.today?.requests, signing.available
        ? t("成功 {0} · 拒绝 {1} · 失败 {2}", signing.today.success, signing.today.denied, signing.today.error) : reason(signing))}
      ${stat(t("启用的告警通道"), alarms.enabled, alarms.available
        ? t("共 {0} 个 · 已暂停 {1} 个", alarms.total, alarms.paused) : reason(alarms))}
    </div>
    <div class="grid">
      <section class="card"><h3>${t("待处理 {0}", pill(pending.items.length, pending.items.length ? 'warn' : ''))}</h3>
        ${pending.items.map(pendingItem).join('') || `<p class="empty">${t("可查询的项目中暂无待办")}</p>`}
        ${pending.unavailable.length ? `<details><summary>${t("未纳入待办的项目（{0}）", pending.unavailable.length)}</summary>
          ${details(pending.unavailable.map(row => [areas[row.kind] ?? row.kind, reason(row)]))}</details>` : ''}
      </section>
      <section class="card"><h3>${t("运行信息与监听端点")}</h3>
        ${details([
          [t("版本"), runtime.version], [t("环境"), runtime.environment], [t("区域"), runtime.region],
          [t("进程 ID"), runtime.process.pid], [t("启动时间"), fmt(runtime.process.started_at_ms / 1000)],
          ...runtime.listeners.map(row => [listeners[row.kind] ?? row.kind, row.available ? row.address : reason(row)]),
        ])}
      </section>
      <section class="card"><h3>${t("签名请求")}</h3>${signatureStats(signing)}
        <a class="btn" href="#logs">${t("查看签名日志")}</a>
      </section>
      <section class="card"><h3>${t("密钥与授权")}</h3>
        ${details([
          ['Ed25519', keys.by_algorithm?.['ssh-ed25519']], ['ECDSA P-256', keys.by_algorithm?.['ecdsa-sha2-nistp256']],
          ['RSA', keys.by_algorithm?.['ssh-rsa']],
          [t("无到期日的密钥"), keys.without_expiry], [t("停用的凭据"), clients?.by_status.disabled],
          [t("已过期的凭据"), clients?.by_status.expired], [t("已吊销的凭据"), clients?.by_status.revoked],
        ])}
        <div class="actions"><a class="btn" href="#keys?expired=true">${t("已过期密钥")}</a>
          <a class="btn" href="#clients?status=expired">${t("已过期凭据")}</a></div>
      </section>
    </div>
    <p class="muted">${t("统计时间 · {0}", esc(fmt(generated_at_ms / 1000)))}</p>`;
}

function table(headings, entries, render) {
  if (!entries.length) return `<p class="empty">${t("没有符合条件的记录")}</p>`;
  return `<div class="table-wrap"><table><thead><tr>
    ${headings.map(label => `<th scope="col">${esc(label)}</th>`).join('')}
    </tr></thead><tbody>${entries.map(render).join('')}</tbody></table></div>`;
}

function recentRange(preset) {
  // The upper bound is exclusive. Include the current second.
  const end = (Math.floor(Date.now() / 1000) + 1) * 1000;
  const count = parseInt(preset, 10);
  if (preset.endsWith('d')) return {from_ms: end - count * 86400000, to_ms: end};
  const start = new Date(end);
  const month = start.getMonth() - count;
  const lastDay = new Date(start.getFullYear(), month + 1, 0).getDate();
  start.setMonth(month, Math.min(start.getDate(), lastDay));
  return {from_ms: start.getTime(), to_ms: end};
}

function validateRange({from_ms, to_ms}) {
  if (!(from_ms >= 0 && to_ms > from_ms && localDateTime(to_ms))) {
    throw new Error(t("请选择有效时间范围，结束时间须晚于开始时间。"));
  }
}

function rangeControls() {
  return `<div class="log-range" role="group" aria-label="${t("时间范围")}">
    <span>${t("时间范围")}</span><div class="range-presets">
      ${Object.entries(presets).map(([id, label]) =>
        `<button type="button" class="btn" data-range="${id}"${id === 'custom' ? ' aria-haspopup="dialog"' : ''}>${label}</button>`
      ).join('')}
    </div><span class="range-summary" hidden></span>
  </div>`;
}

function rangeDialog(range, apply) {
  const draft = new FormData();
  const defaults = recentRange('1d');
  const bounds = {from_ms: t("开始时间"), to_ms: t("结束时间")};
  for (const name of Object.keys(bounds)) {
    const [day, time] = (localDateTime(range[name]) || localDateTime(defaults[name])).split(' ');
    draft.set(name, day);
    draft.set(name + '_time', time);
  }
  const options = (count, label) => Array.from({length: count}, (_, i) => label(i)).join('');
  const modal = dialog(t("自定义时间范围"), `
    <div class="range-bounds">${Object.entries(bounds).map(([name, label]) =>
      `<button type="button" data-bound="${name}"><span>${label}</span><strong></strong></button>`
    ).join('')}</div>
    <div class="range-picker">
      <div class="range-calendar">
        <div class="range-nav">
          <button type="button" aria-label="${t("上个月")}" data-step="-1">‹</button>
          <select aria-label="${t("年")}"></select>
          <select aria-label="${t("月")}">${options(12, i => `<option value="${i + 1}">${t("{0} 月", i + 1)}</option>`)}</select>
          <button type="button" aria-label="${t("下个月")}" data-step="1">›</button>
        </div>
        <div class="range-days" role="group" aria-label="${t("日期")}"></div>
      </div>
      <div class="range-time">${[t("时"), t("分"), t("秒")].map((unit, i) => `
        <label><span>${unit}</span><select size="7" aria-label="${unit}">
          ${options(i ? 60 : 24, n => `<option>${String(n).padStart(2, '0')}</option>`)}
        </select></label>`).join('')}</div>
    </div>
    <p class="muted">${t("本地时间，含开始时刻，不含结束时刻。")}</p>`, {
    submit: t("确认"),
    onSubmit() {
      const next = {};
      for (const name of Object.keys(bounds)) {
        const text = draft.get(name) + ' ' + draft.get(name + '_time');
        // Keep the same occurrence of a repeated local hour for an unchanged endpoint.
        next[name] = text === localDateTime(range[name])
          ? Math.floor(range[name] / 1000) * 1000 : readLocalDateTime(draft, name);
      }
      validateRange(next);
      apply('custom', next);
    },
  });
  modal.className = 'range-dialog';
  const tabs = modal.querySelectorAll('[data-bound]');
  const clock = [...modal.querySelectorAll('.range-time select')];
  const [year, month] = modal.querySelectorAll('.range-nav select');
  const days = modal.querySelector('.range-days');
  const today = localDateTime(Date.now()).split(' ')[0];
  let active;

  function showBounds() {
    for (const tab of tabs) {
      const name = tab.dataset.bound;
      tab.setAttribute('aria-pressed', name === active);
      tab.querySelector('strong').textContent = draft.get(name) + ' ' + draft.get(name + '_time');
    }
  }

  // UTC arithmetic here counts calendar days only, independent of local daylight saving.
  function showMonth(y, m, focusDay) {
    const first = new Date(Date.UTC(y, m, 1));
    y = first.getUTCFullYear();
    m = first.getUTCMonth();
    if (y < 1969 || y > 9999) return;
    year.value = y;
    if (!year.value) {
      const base = Math.max(1969, Math.min(y - 60, 9900));
      year.innerHTML = options(100, i => `<option value="${base + i}">${t("{0} 年", base + i)}</option>`);
      year.value = y;
    }
    month.value = m + 1;
    const offset = (first.getUTCDay() + 6) % 7;
    const count = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
    const prefix = first.toISOString().slice(0, 8);
    const from = draft.get('from_ms');
    const to = draft.get('to_ms');
    const selected = draft.get(active);
    const tabDay = focusDay ?? (selected.startsWith(prefix) ? Number(selected.slice(-2)) : 1);
    days.innerHTML = [...t("一二三四五六日")].map(day => `<span>${day}</span>`).join('') +
      options(42, i => {
        const n = i - offset + 1;
        if (n < 1 || n > count) return '<span></span>';
        const day = prefix + String(n).padStart(2, '0');
        const style = day === from || day === to ? 'endpoint' : day > from && day < to ? 'in-range' : '';
        return `<button type="button" class="${style}" data-date="${day}" aria-label="${day}"
          tabindex="${n === tabDay ? 0 : -1}" aria-pressed="${day === selected}"${day === today ? ' aria-current="date"' : ''}>${n}</button>`;
      });
    if (focusDay) days.querySelector('[tabindex="0"]').focus();
  }

  for (const tab of tabs) {
    tab.onclick = () => {
      active = tab.dataset.bound;
      showBounds();
      const [y, m] = draft.get(active).split('-').map(Number);
      showMonth(y, m - 1);
      const parts = draft.get(active + '_time').split(':');
      clock.forEach((select, i) => {
        select.value = parts[i];
        const row = select.scrollHeight / select.options.length;
        select.scrollTop = (select.selectedIndex + 0.5) * row - select.clientHeight / 2;
      });
    };
  }
  for (const control of clock) {
    control.onchange = () => {
      draft.set(active + '_time', clock.map(select => select.value).join(':'));
      showBounds();
    };
  }
  year.onchange = month.onchange = () => showMonth(Number(year.value), month.value - 1);
  for (const arrow of modal.querySelectorAll('[data-step]')) {
    arrow.onclick = () => showMonth(Number(year.value), month.value - 1 + Number(arrow.dataset.step));
  }
  days.onclick = event => {
    const day = event.target.dataset.date;
    if (!day) return;
    draft.set(active, day);
    showBounds();
    showMonth(Number(year.value), month.value - 1, Number(day.slice(-2)));
  };
  days.onkeydown = event => {
    const forward = document.documentElement.dir === 'rtl' ? -1 : 1;
    const step = {ArrowLeft: -forward, ArrowRight: forward, ArrowUp: -7, ArrowDown: 7}[event.key];
    if (!step) return;
    event.preventDefault();
    const date = new Date(event.target.dataset.date);
    date.setUTCDate(date.getUTCDate() + step);
    showMonth(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
  };
  tabs[0].click();
  tabs[0].focus();
}

async function loadClientNames(clients, table) {
  const missing = new Set(clients.keys());
  let cursor;
  while (missing.size) {
    let page;
    try {
      page = await api('/client-credentials?limit=200' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
    } catch {
      // Logs remain readable by ID if the credential store is unavailable.
      return;
    }
    if (!table.isConnected || !Array.isArray(page?.credentials)) return;
    for (const {client_id, label} of page.credentials) {
      if (!missing.delete(client_id) || !label) continue;
      const client = clients.get(client_id);
      client.label = label;
      for (const cell of client.cells) {
        cell.textContent = label;
        cell.nextElementSibling.classList.add('muted');
      }
      client.refresh?.();
    }
    if (!page.next_cursor || page.next_cursor === cursor) return;
    cursor = page.next_cursor;
  }
}

async function showLog(button, clients) {
  button.disabled = true;
  button.textContent = t("加载中…");
  try {
    const row = await api(`/sign-logs/${encodeURIComponent(button.dataset.log)}`);
    if (!button.isConnected || document.querySelector('dialog[open]')) return;
    const client = clients.get(row.client_id);
    const render = () => details([
      [t("日志 ID"), row.log_id], [t("时间"), localDateTime(row.occurred_at_ms)],
      [t("事件"), row.event_kind], [t("结果"), outcomes[row.outcome] ?? row.outcome],
      [t("原因"), failureCodes[row.reason_code] ?? row.reason_code], [t("原因代码"), row.reason_code],
      [t("客户端名称"), client?.label], [t("客户端 ID"), row.client_id],
      [t("密钥 ID"), row.key_id],
      [t("来源 IP"), row.source_ip], [t("耗时（ms）"), row.duration_ms],
      [t("签名模式"), row.signing_mode ? (signingModes[row.signing_mode] ?? row.signing_mode) : ''],
    ]);
    const modal = dialog(t("签名日志详情"), render(), { drawer: true });
    if (client && !client.label) {
      const refresh = () => {
        if (modal.open) modal.querySelector('section').innerHTML = render();
      };
      client.refresh = refresh;
      modal.addEventListener('close', () => {
        if (client.refresh === refresh) delete client.refresh;
      }, {once: true});
    }
  } catch (error) {
    if (button.isConnected) toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = t("详情");
  }
}

export function logs(root, params) {
  const filters = new URLSearchParams(params);
  let preset = '1d';
  let range = recentRange(preset);
  for (const name of Object.keys(range)) {
    const value = filters.get(name);
    if (value == null) continue;
    preset = 'custom';
    range[name] = /^\d+$/.test(value) ? Number(value) : NaN;
  }
  const id = name => `<input name="${name}" pattern="[0-9a-fA-F]{32}" placeholder="${t("32 位十六进制")}" title="${t("请输入 32 位十六进制 ID")}">`;
  const loaded = list(root, filters, {
    path: '/sign-logs',
    actions: () => `<span class="muted">${t("按本地时间查询，包含开始时刻，不含结束时刻。客户端显示当前名称，查不到名称时仅显示 ID。")}</span>`,
    filters: () => rangeControls()
      + field(t("结果"), select('outcome', [['', t("全部结果")], ...Object.entries(outcomes)]))
      + field(t("原因"), select('reason_code', [['', t("全部原因")], ...Object.entries(failureCodes)]))
      + field(t("客户端 ID"), id('client_id')) + field(t("密钥 ID"), id('key_id'))
      + field(t("来源 IP"), `<input name="source_ip" placeholder="${t("IPv4 或 IPv6")}">`),
    query(fields, source) {
      if (source === 'reset') preset = '1d';
      if (preset !== 'custom' && source !== 'initial') range = recentRange(preset);
      for (const button of root.querySelectorAll('[data-range]')) {
        button.setAttribute('aria-pressed', button.dataset.range === preset);
      }
      updateSummary();
      validateRange(range);
      // Keep exact link bounds until an explicit range change. list() freezes the cursor chain.
      fields.set('from_ms', range.from_ms);
      fields.set('to_ms', range.to_ms);
      return fields;
    },
    render: data => table([t("时间"), t("客户端名称 / ID"), t("密钥 ID"), t("结果"), t("模式"), t("耗时（ms）"), t("来源 IP"), t("操作")], data.entries, row => `
      <tr><td>${esc(localDateTime(row.occurred_at_ms))}</td>
        <td>${row.client_id ? `<strong data-client-name="${esc(row.client_id)}"></strong>` : ''}
          <div class="mono">${esc(row.client_id)}</div></td><td class="mono">${esc(row.key_id)}</td>
        <td>${pill(outcomes[row.outcome] ?? row.outcome, row.outcome === 'success' ? 'ok' : row.outcome === 'denied' ? 'warn' : 'bad')}${row.outcome !== 'success' && row.reason_code ? `<div class="muted">${esc(failureCodes[row.reason_code] ?? row.reason_code)}</div>` : ''}</td>
        <td>${esc(signingModes[row.signing_mode] ?? row.signing_mode ?? '')}</td>
        <td>${esc(row.duration_ms)}</td><td class="mono">${esc(row.source_ip)}</td>
        <td><button type="button" class="btn" data-log="${esc(row.log_id)}">${t("详情")}</button></td></tr>`),
    bind(view) {
      const clients = new Map();
      for (const cell of view.querySelectorAll('[data-client-name]')) {
        const id = cell.dataset.clientName;
        if (!clients.has(id)) clients.set(id, {cells: []});
        clients.get(id).cells.push(cell);
      }
      loadClientNames(clients, view.querySelector('table'));
      for (const button of view.querySelectorAll('[data-log]')) {
        button.onclick = () => showLog(button, clients);
      }
    },
  });
  const form = root.querySelector('.filters');
  function updateSummary() {
    const summary = root.querySelector('.range-summary');
    summary.hidden = preset !== 'custom';
    summary.textContent = [range.from_ms, range.to_ms].map(localDateTime).join(' ' + t("至") + ' ');
  }
  root.addEventListener('locale', updateSummary);
  function apply(id, next) {
    preset = id;
    if (next) range = next;
    form.requestSubmit();
  }
  for (const button of form.querySelectorAll('[data-range]')) {
    button.onclick = () => {
      if (!form.reportValidity()) return;
      if (button.dataset.range === 'custom') rangeDialog(range, apply);
      else apply(button.dataset.range);
    };
  }
  return loaded;
}

export function audit(root, params) {
  return list(root, params, {
    path: '/audit-events', cursorName: 'before_seq', nextField: 'next_before_seq',
    actions: () => `<span class="muted">${t("查询全部时间的记录。操作者须完整匹配，可填写 admin:账号、client:标识、uid:编号、system 或 unknown。")}</span>`,
    filters: () => field(t("操作者"), `<input name="actor" placeholder="${t("admin:账号")}">`)
      + field(t("动作"), select('action', [['', t("全部动作")], ...Object.entries(auditActions)])),
    render: data => table([t("记录时间"), t("操作者"), t("动作"), t("对象"), t("来源网段")], data.entries, row => {
      const tone = /failed|denied|anomaly/.test(row.action) ? 'bad' : row.action === 'admin_login' ? 'blue' : '';
      return `<tr><td>${esc(fmt(row.recorded_at_ms / 1000))}</td><td class="mono">${esc(row.actor)}</td>
        <td>${pill(auditActions[row.action] ?? row.action, tone)}<div class="muted">${esc(row.action)}</div></td>
        <td class="mono">${esc(row.object)}</td><td class="mono">${esc(row.source)}</td></tr>`;
    }),
  });
}
