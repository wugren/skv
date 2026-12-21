import { api, details, dialog, esc, field, fmt, list, localDateTime, pill, readLocalDateTime, select, toast } from './ui.js';

const reasons = {
  vault_unavailable: '密钥库不可用',
  credential_store_unavailable: '凭据存储不可用',
  alarm_store_unavailable: '告警存储不可用',
  audit_unavailable: '审计日志不可用',
  diagnostic_log_unavailable: '诊断日志不可用',
  signing_events_unavailable: '尚未接入签名事件',
  not_observable: '服务无法观测',
  not_configured: '未配置',
  not_exposed: '接口未开放',
  not_implemented: '尚未实现',
};

function reason(section) {
  return reasons[section.reason] ?? section.reason ?? '暂不可用';
}

function stat(title, value, note) {
  return `<div class="stat">${esc(title)}<strong>${esc(value)}</strong>
    <span class="muted">${esc(note)}</span></div>`;
}

function signatureStats(signing) {
  if (!signing.available) {
    return `<p class="empty">${esc(reason(signing))}，暂无签名统计。</p>`;
  }
  const { today, yesterday, last_24h, buckets_5m } = signing;
  const peak = Math.max(1, ...buckets_5m.map(row => row.success));
  const bars = buckets_5m.map((row, i) => {
    const height = 82 * row.success / peak;
    return `<rect x="${i * 20}" y="${84 - height}" width="15" height="${height}" rx="2">
      <title>${esc(fmt(row.start_ms / 1000))} 起，成功 ${esc(row.success)} 次</title></rect>`;
  }).join('');
  return `<p class="muted">成功签名 · 每 5 分钟 · 最近 ${buckets_5m.length * 5} 分钟</p>
    <svg viewBox="0 0 400 88" width="100%" role="img" aria-label="各时段签名成功次数" fill="#416eed">${bars}</svg>
    ${details([
      ['今日成功 / 昨日成功（UTC）', `${today.success} / ${yesterday.success}`],
      ['平均耗时 / P99（ms）', `${today.mean_duration_ms?.toFixed(2) ?? '—'} / ${today.p99_duration_ms ?? '—'}`],
      ['近 24 小时拒绝 / 失败', `${last_24h.denied} / ${last_24h.error}`],
    ])}`;
}

const destinations = new Map([
  ['keys', 'keys'], ['client-credentials', 'clients'], ['alarms/channels', 'alarms'],
  ['sign-logs', 'logs'], ['audit-events', 'audit'],
]);

function pendingItem(item) {
  const route = destinations.get(item.link.page);
  const query = new URLSearchParams(item.link.query).toString();
  const href = `#${route}${query ? '?' + query : ''}`;
  const tone = item.level === 'P1' ? 'bad' : item.level === 'P2' ? 'warn' : '';
  return `<div class="pending-item">${pill(item.level, tone)}
    <div><strong>${esc(item.title)}</strong><div class="muted">${esc(item.detail)}</div></div>
    ${route ? `<a class="btn" href="${esc(href)}" aria-label="查看${esc(item.title)}">查看</a>` : ''}</div>`;
}

export async function overview(root) {
  const { generated_at_ms, runtime, credentials, keys, alarms, signing, pending } = await api('/overview');
  if (!root.isConnected) return;
  root.dispatchEvent(new CustomEvent('runtime', { bubbles: true, detail: runtime }));
  const clients = credentials.summary;
  const listeners = { http_local: '本地 HTTP', external_tls: '外部 TLS', unix_socket: 'Unix Socket' };
  const areas = {
    alarm_rules: '告警规则', alarm_delivery_settings: '告警下发设置', alarm_known_issues: '已知问题',
    sign_logs: '签名日志', audit_log: '审计日志', keys: '托管密钥', credentials: '客户端凭据', alarms: '告警通道',
  };
  root.innerHTML = `
    <div class="stats">
      ${stat('有效客户端凭据', clients?.by_status.active, credentials.available
        ? `共 ${clients.total} 个 · ${clients.expiring_within_30_days} 个将在 30 天内到期` : reason(credentials))}
      ${stat('托管密钥', keys.total, keys.available
        ? `${keys.expired} 把已过期 · ${keys.expiring_within_30_days} 把将在 30 天内到期` : reason(keys))}
      ${stat('今日签名请求（UTC）', signing.today?.requests, signing.available
        ? `成功 ${signing.today.success} · 拒绝 ${signing.today.denied} · 失败 ${signing.today.error}` : reason(signing))}
      ${stat('启用的告警通道', alarms.enabled, alarms.available
        ? `共 ${alarms.total} 个 · 已暂停 ${alarms.paused} 个` : reason(alarms))}
    </div>
    <div class="grid">
      <section class="card"><h3>待处理 ${pill(pending.items.length, pending.items.length ? 'warn' : '')}</h3>
        ${pending.items.map(pendingItem).join('') || '<p class="empty">可查询的项目中暂无待办</p>'}
        ${pending.unavailable.length ? `<details><summary>未纳入待办的项目（${pending.unavailable.length}）</summary>
          ${details(pending.unavailable.map(row => [areas[row.kind] ?? row.kind, reason(row)]))}</details>` : ''}
      </section>
      <section class="card"><h3>运行信息与监听端点</h3>
        ${details([
          ['版本', runtime.version], ['环境', runtime.environment], ['区域', runtime.region],
          ['进程 ID', runtime.process.pid], ['启动时间', fmt(runtime.process.started_at_ms / 1000)],
          ...runtime.listeners.map(row => [listeners[row.kind] ?? row.kind, row.available ? row.address : reason(row)]),
        ])}
      </section>
      <section class="card"><h3>签名请求</h3>${signatureStats(signing)}
        <a class="btn" href="#logs">查看签名日志</a>
      </section>
      <section class="card"><h3>密钥与授权</h3>
        ${details([
          ['Ed25519', keys.by_algorithm?.['ssh-ed25519']], ['ECDSA P-256', keys.by_algorithm?.['ecdsa-sha2-nistp256']],
          ['RSA', keys.by_algorithm?.['ssh-rsa']],
          ['无到期日的密钥', keys.without_expiry], ['停用的凭据', clients?.by_status.disabled],
          ['已过期的凭据', clients?.by_status.expired], ['已吊销的凭据', clients?.by_status.revoked],
        ])}
        <div class="actions"><a class="btn" href="#keys?expired=true">已过期密钥</a>
          <a class="btn" href="#clients?status=expired">已过期凭据</a></div>
      </section>
    </div>
    <p class="muted">统计时间 · ${esc(fmt(generated_at_ms / 1000))}</p>`;
}

function table(headings, entries, render) {
  if (!entries.length) return '<p class="empty">没有符合条件的记录</p>';
  return `<div class="table-wrap"><table><thead><tr>
    ${headings.map(label => `<th scope="col">${esc(label)}</th>`).join('')}
    </tr></thead><tbody>${entries.map(render).join('')}</tbody></table></div>`;
}

const outcomes = { success: '成功', denied: '拒绝', error: '失败' };
const signingModes = { bound: '绑定', unbound: '未绑定' };
const failureCodes = { access_denied: '访问被拒绝', key_unavailable: '密钥不可用', service_failure: '服务故障' };

const presets = {
  '1d': '最近 1 天', '3d': '最近 3 天', '7d': '最近 7 天',
  '1m': '最近 1 个月', '3m': '最近 3 个月', custom: '自定义',
};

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
    throw new Error('请选择有效时间范围，结束时间须晚于开始时间。');
  }
}

function rangeControls() {
  return `<div class="log-range" role="group" aria-label="时间范围">
    <span>时间范围</span><div class="range-presets">
      ${Object.entries(presets).map(([id, label]) =>
        `<button type="button" class="btn" data-range="${id}"${id === 'custom' ? ' aria-haspopup="dialog"' : ''}>${label}</button>`
      ).join('')}
    </div><span class="range-summary" hidden></span>
  </div>`;
}

function rangeDialog(range, apply) {
  const draft = new FormData();
  const defaults = recentRange('1d');
  const bounds = {from_ms: '开始时间', to_ms: '结束时间'};
  for (const name of Object.keys(bounds)) {
    const [day, time] = (localDateTime(range[name]) || localDateTime(defaults[name])).split(' ');
    draft.set(name, day);
    draft.set(name + '_time', time);
  }
  const options = (count, label) => Array.from({length: count}, (_, i) => label(i)).join('');
  const modal = dialog('自定义时间范围', `
    <div class="range-bounds">${Object.entries(bounds).map(([name, label]) =>
      `<button type="button" data-bound="${name}"><span>${label}</span><strong></strong></button>`
    ).join('')}</div>
    <div class="range-picker">
      <div class="range-calendar">
        <div class="range-nav">
          <button type="button" aria-label="上个月" data-step="-1">‹</button>
          <select aria-label="年"></select>
          <select aria-label="月">${options(12, i => `<option value="${i + 1}">${i + 1} 月</option>`)}</select>
          <button type="button" aria-label="下个月" data-step="1">›</button>
        </div>
        <div class="range-days" role="group" aria-label="日期"></div>
      </div>
      <div class="range-time">${['时', '分', '秒'].map((unit, i) => `
        <label><span>${unit}</span><select size="7" aria-label="${unit}">
          ${options(i ? 60 : 24, n => `<option>${String(n).padStart(2, '0')}</option>`)}
        </select></label>`).join('')}</div>
    </div>
    <p class="muted">本地时间，含开始时刻，不含结束时刻。</p>`, {
    submit: '确认',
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
      year.innerHTML = options(100, i => `<option value="${base + i}">${base + i} 年</option>`);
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
    days.innerHTML = [...'一二三四五六日'].map(day => `<span>${day}</span>`).join('') +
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
    const step = {ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7}[event.key];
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
  button.textContent = '加载中…';
  try {
    const row = await api(`/sign-logs/${encodeURIComponent(button.dataset.log)}`);
    if (!button.isConnected || document.querySelector('dialog[open]')) return;
    const client = clients.get(row.client_id);
    const render = () => details([
      ['日志 ID', row.log_id], ['时间', localDateTime(row.occurred_at_ms)],
      ['事件', row.event_kind], ['结果', outcomes[row.outcome] ?? row.outcome],
      ['原因', failureCodes[row.reason_code]], ['原因代码', row.reason_code],
      ['客户端名称', client?.label], ['客户端 ID', row.client_id],
      ['密钥 ID', row.key_id],
      ['来源 IP', row.source_ip], ['耗时（ms）', row.duration_ms],
      ['签名模式', row.signing_mode ? (signingModes[row.signing_mode] ?? row.signing_mode) : ''],
    ]);
    const modal = dialog('签名日志详情', render(), { drawer: true });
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
    button.textContent = '详情';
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
  const id = name => `<input name="${name}" pattern="[0-9a-fA-F]{32}" placeholder="32 位十六进制" title="请输入 32 位十六进制 ID">`;
  const loaded = list(root, filters, {
    path: '/sign-logs',
    actions: '<span class="muted">按本地时间查询，包含开始时刻，不含结束时刻。客户端显示当前名称，查不到名称时仅显示 ID。</span>',
    filters: rangeControls()
      + field('结果', select('outcome', [['', '全部结果'], ...Object.entries(outcomes)]))
      + field('原因', select('reason_code', [['', '全部原因'], ...Object.entries(failureCodes)]))
      + field('客户端 ID', id('client_id')) + field('密钥 ID', id('key_id'))
      + field('来源 IP', '<input name="source_ip" placeholder="IPv4 或 IPv6">'),
    query(fields, source) {
      if (source === 'reset') preset = '1d';
      if (preset !== 'custom' && source !== 'initial') range = recentRange(preset);
      for (const button of root.querySelectorAll('[data-range]')) {
        button.setAttribute('aria-pressed', button.dataset.range === preset);
      }
      const summary = root.querySelector('.range-summary');
      summary.hidden = preset !== 'custom';
      summary.textContent = [range.from_ms, range.to_ms].map(localDateTime).join(' 至 ');
      validateRange(range);
      // Keep exact link bounds until an explicit range change. list() freezes the cursor chain.
      fields.set('from_ms', range.from_ms);
      fields.set('to_ms', range.to_ms);
      return fields;
    },
    render: data => table(['时间', '客户端名称 / ID', '密钥 ID', '结果', '模式', '耗时（ms）', '来源 IP', '操作'], data.entries, row => `
      <tr><td>${esc(localDateTime(row.occurred_at_ms))}</td>
        <td>${row.client_id ? `<strong data-client-name="${esc(row.client_id)}"></strong>` : ''}
          <div class="mono">${esc(row.client_id)}</div></td><td class="mono">${esc(row.key_id)}</td>
        <td>${pill(outcomes[row.outcome] ?? row.outcome, row.outcome === 'success' ? 'ok' : row.outcome === 'denied' ? 'warn' : 'bad')}</td>
        <td>${esc(signingModes[row.signing_mode] ?? row.signing_mode ?? '')}</td>
        <td>${esc(row.duration_ms)}</td><td class="mono">${esc(row.source_ip)}</td>
        <td><button type="button" class="btn" data-log="${esc(row.log_id)}">详情</button></td></tr>`),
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

const auditActions = {
  admin_login: '管理员登录', admin_login_failed: '管理员登录失败', admin_logout: '管理员退出',
  credential_use: '使用凭据', authentication_denied: '认证被拒绝', authorization_denied: '授权被拒绝',
  sign_succeeded: '签名成功', sign_failed: '签名失败',
  client_enabled: '启用客户端', client_disabled: '停用客户端', client_expiry_changed: '调整客户端有效期',
  credential_issued: '签发凭据', credential_rotated: '轮换凭据', credential_revoked: '吊销凭据', credential_deleted: '删除凭据',
  key_created: '创建密钥', key_rotated: '轮换密钥', key_revoked: '吊销密钥',
  key_imported: '导入密钥', key_private_viewed: '查看私钥',
  key_destroyed: '销毁密钥', key_locked: '锁定密钥', key_unlocked: '解锁密钥',
  vault_backup: '备份密钥库', vault_restore: '恢复密钥库', vault_locked: '锁定密钥库',
  vault_lock_incomplete: '密钥库锁定未完成', vault_lock_failed: '密钥库锁定失败', vault_unlocked: '解锁密钥库',
  vault_opened_plaintext: '打开明文密钥库', vault_downgraded_to_plaintext: '密钥库降级为明文',
  device_anomaly: '设备异常', device_trust_changed: '调整设备信任',
  alarm_rule_changed: '变更告警规则', alarm_channel_changed: '变更告警通道',
};

export function audit(root, params) {
  return list(root, params, {
    path: '/audit-events', cursorName: 'before_seq', nextField: 'next_before_seq',
    actions: '<span class="muted">查询全部时间的记录。操作者须完整匹配，可填写 admin:账号、client:标识、uid:编号、system 或 unknown。</span>',
    filters: field('操作者', '<input name="actor" placeholder="admin:账号">')
      + field('动作', select('action', [['', '全部动作'], ...Object.entries(auditActions)])),
    render: data => table(['记录时间', '操作者', '动作', '对象', '来源网段'], data.entries, row => {
      const tone = /failed|denied|anomaly/.test(row.action) ? 'bad' : row.action === 'admin_login' ? 'blue' : '';
      return `<tr><td>${esc(fmt(row.recorded_at_ms / 1000))}</td><td class="mono">${esc(row.actor)}</td>
        <td>${pill(auditActions[row.action] ?? row.action, tone)}<div class="muted">${esc(row.action)}</div></td>
        <td class="mono">${esc(row.object)}</td><td class="mono">${esc(row.source)}</td></tr>`;
    }),
  });
}
