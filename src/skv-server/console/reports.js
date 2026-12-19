import { api, details, dialog, esc, field, fmt, list, pill, select, toast } from './ui.js';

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

function localTime(ms) {
  const date = new Date(ms);
  if (!Number.isFinite(date.getTime())) return '';
  return new Date(ms - date.getTimezoneOffset() * 60000).toISOString().slice(0, 23);
}

function signQuery(formData) {
  const query = new URLSearchParams(formData);
  const from = Date.parse(query.get('from_ms'));
  const to = Date.parse(query.get('to_ms'));
  if (!(from >= 0 && to > from)) throw new Error('请选择有效时间范围，结束时间须晚于开始时间。');
  query.set('from_ms', from);
  query.set('to_ms', to);
  return query;
}

async function showLog(button) {
  button.disabled = true;
  button.textContent = '加载中…';
  try {
    const row = await api(`/sign-logs/${encodeURIComponent(button.dataset.log)}`);
    if (!button.isConnected || document.querySelector('dialog[open]')) return;
    dialog('签名日志详情', details([
      ['日志 ID', row.log_id], ['时间', localTime(row.occurred_at_ms).replace('T', ' ')],
      ['事件', row.event_kind], ['结果', outcomes[row.outcome] ?? row.outcome],
      ['原因', failureCodes[row.reason_code]], ['原因代码', row.reason_code],
      ['客户端 ID', row.client_id], ['密钥 ID', row.key_id],
      ['来源 IP', row.source_ip], ['耗时（ms）', row.duration_ms],
      ['签名模式', row.signing_mode ? (signingModes[row.signing_mode] ?? row.signing_mode) : ''],
    ]), { drawer: true });
  } catch (error) {
    if (button.isConnected) toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = '详情';
  }
}

export function logs(root, params) {
  const now = Date.now();
  const filters = new URLSearchParams(params);
  for (const name of ['from_ms', 'to_ms']) {
    if (filters.has(name)) filters.set(name, localTime(Number(filters.get(name))));
  }
  const time = (name, ms) => `<input type="datetime-local" name="${name}" required step="0.001" value="${localTime(ms)}">`;
  const id = name => `<input name="${name}" pattern="[0-9a-fA-F]{32}" placeholder="32 位十六进制" title="请输入 32 位十六进制 ID">`;
  return list(root, filters, {
    path: '/sign-logs',
    actions: '<span class="muted">当前服务尚未接入签名事件，仅显示诊断库已有记录。使用本地时间查询，不含结束时刻。</span>',
    filters: field('开始时间', time('from_ms', now - 3600000)) + field('结束时间', time('to_ms', now))
      + field('结果', select('outcome', [['', '全部结果'], ...Object.entries(outcomes)]))
      + field('原因', select('reason_code', [['', '全部原因'], ...Object.entries(failureCodes)]))
      + field('客户端 ID', id('client_id')) + field('密钥 ID', id('key_id'))
      + field('来源 IP', '<input name="source_ip" placeholder="IPv4 或 IPv6">'),
    query: signQuery,
    render: data => table(['时间', '客户端 ID', '密钥 ID', '结果', '模式', '耗时（ms）', '来源 IP', '操作'], data.entries, row => `
      <tr><td>${esc(fmt(row.occurred_at_ms / 1000))}</td>
        <td class="mono">${esc(row.client_id)}</td><td class="mono">${esc(row.key_id)}</td>
        <td>${pill(outcomes[row.outcome] ?? row.outcome, row.outcome === 'success' ? 'ok' : row.outcome === 'denied' ? 'warn' : 'bad')}</td>
        <td>${esc(signingModes[row.signing_mode] ?? row.signing_mode ?? '')}</td>
        <td>${esc(row.duration_ms)}</td><td class="mono">${esc(row.source_ip)}</td>
        <td><button type="button" class="btn" data-log="${esc(row.log_id)}">详情</button></td></tr>`),
    bind(view) {
      for (const button of view.querySelectorAll('[data-log]')) {
        button.onclick = () => showLog(button);
      }
    },
  });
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
