import { locale, onLocale, t } from './i18n.js';
import { api, channelCheckboxes, copy, dateTimeField, details, dialog, esc, field, fmt, list, loadChannelOptions, openVaultUnlock, pill, readLocalDateTime, select, selectedNotification, toast } from './ui.js';

const path = '/client-credentials';
let environments, statuses, scopes;
onLocale(() => {
  environments = { production: t("生产"), staging: t("预发"), development: t("开发") };
  statuses = { active: t("已启用"), disabled: t("已停用"), expired: t("已过期"), revoked: t("已吊销") };
  scopes = { sign: t("签名"), list_keys: t("列出密钥"), read_pubkey: t("读取公钥"), sign_unbound: t("未绑定签名") };
});

const tones = { active: 'ok', disabled: 'warn', expired: 'warn', revoked: 'bad' };
const formatList = items => new Intl.ListFormat(locale, {style: 'short'}).format(items);

function expiry(c) {
  return c.expires_at == null ? t("不过期") : fmt(c.expires_at);
}

function lastUse(c) {
  if (c.signatures == null) return t("统计不可用");
  return c.last_used_at_ms == null ? t("暂无记录") : fmt(c.last_used_at_ms / 1000);
}

function toggle(c) {
  if (c.status === 'active') return `<button type="button" class="btn" data-action="disable">${t("停用")}</button>`;
  if (c.status === 'disabled') return `<button type="button" class="btn" data-action="enable">${t("启用")}</button>`;
  return '';
}

function render({ summary, credentials, stats_available }) {
  const { by_status: counts, by_environment: env } = summary;
  const stats = `<div class="stats">
    <div class="stat">${t("全部授权")}<strong>${esc(summary.total)}</strong>${t("生产 {0} · 预发 {1} · 开发 {2}", esc(env.production), esc(env.staging), esc(env.development))}</div>
    <div class="stat">${t("已启用")}<strong>${esc(counts.active)}</strong>${t("停用 {0} · 过期 {1} · 吊销 {2}", esc(counts.disabled), esc(counts.expired), esc(counts.revoked))}</div>
    <div class="stat">${t("30 天内到期")}<strong>${esc(summary.expiring_within_30_days)}</strong>${t("含停用凭据")}</div>
    <div class="stat">${t("不过期")}<strong>${esc(summary.without_expiry)}</strong>${t("不含已吊销凭据")}</div>
  </div>`;
  if (!credentials.length) return stats + `<div class="card">${t("没有匹配的客户端授权")}</div>`;
  return stats + `
    ${stats_available ? '' : `<p class="muted">${t("使用统计暂不可用")}</p>`}
    <div class="table-wrap"><table>
      <thead><tr><th>${t("客户端 / AK ID")}</th><th>${t("环境")}</th><th>${t("来源限制")}</th><th>${t("签名 / 拒绝")}</th>
        <th>${t("有效期至")}</th><th>${t("状态")}</th><th>${t("最近使用")}</th><th>${t("操作")}</th></tr></thead>
      <tbody>${credentials.map((c, index) => `<tr data-client="${index}">
        <td><strong>${esc(c.label)}</strong><div class="mono muted">${esc(c.ak_id)}</div></td>
        <td>${esc(environments[c.environment])}</td>
        <td class="mono">${esc(c.allowed_cidrs[0] ?? t("不限"))}${c.allowed_cidrs.length > 1 ? ' +' + (c.allowed_cidrs.length - 1) : ''}</td>
        <td>${esc(c.signatures)} / ${esc(c.denied)}</td>
        <td>${esc(expiry(c))}</td><td>${pill(statuses[c.status], tones[c.status])}</td>
        <td>${esc(lastUse(c))}</td>
        <td><div class="actions">${toggle(c)}${c.status === 'revoked' ? '' : `<button type="button" class="btn" data-action="edit">${t("编辑")}</button>`}<button type="button" class="btn" data-action="detail">${t("详情")}</button><button type="button" class="btn danger" data-action="delete">${t("删除")}</button></div></td>
      </tr>`).join('')}</tbody>
    </table></div>`;
}

function detail(c, reload) {
  const actions = `${c.status === 'revoked' ? '' : `
    ${toggle(c)}
    <button type="button" class="btn" data-action="edit">${t("编辑参数")}</button>
    ${c.expired ? '' : `<button type="button" class="btn" data-action="rotate">${t("轮换凭据")}</button>`}
    <button type="button" class="btn danger" data-action="revoke">${t("吊销")}</button>`}
    <button type="button" class="btn danger" data-action="delete">${t("删除")}</button>`;
  const panel = dialog(t("客户端授权详情"), `
    ${pill(statuses[c.status], tones[c.status])}
    ${details([
      [t("客户端"), c.label], [t("环境"), environments[c.environment]], ['AK ID', c.ak_id], [t("客户端 ID"), c.client_id],
      [t("签发人"), c.issued_by], [t("签发时间"), fmt(c.issued_at)], [t("有效期至"), expiry(c)],
      [t("最近轮换"), c.rotated_at == null ? t("未轮换") : fmt(c.rotated_at)],
      [t("吊销时间"), c.revoked_at == null ? t("未吊销") : fmt(c.revoked_at)],
      [t("权限"), formatList(c.scopes.map(s => scopes[s] ?? s)) || t("无")],
      [t("密钥白名单"), c.all_keys ? t("全部密钥") : formatList(c.allowed_keys) || t("未授权任何密钥")],
      [t("来源限制"), formatList(c.allowed_cidrs) || t("不限")], [t("设备 ID"), c.device_id], [t("速率限制"), c.rate_limit],
      [t("签名时发送通知"), c.notify_on_sign ? t("已开启") : t("已关闭")],
      [t("通知通道"), formatList(c.notify_channels ?? []) || t("未选择")],
      [t("最近使用"), lastUse(c)], [t("累计签名"), c.signatures], [t("累计拒绝"), c.denied],
    ])}
    <div class="actions"><button type="button" class="btn" data-copy>${t("复制 AK ID")}</button>${actions}</div>
  `);
  panel.querySelector('[data-copy]').onclick = () => copy(c.ak_id);
  for (const button of panel.querySelectorAll('[data-action]')) {
    button.onclick = () => {
      const action = button.dataset.action;
      panel.close();
      act(action, c, reload);
    };
  }
}

function act(action, c, reload) {
  if (action === 'edit') edit(c, reload);
  else if (action === 'delete') remove(c, reload);
  else change(action, c, reload);
}

function remove(c, reload) {
  dialog(t("删除客户端授权"), `
    ${details([[t("客户端"), c.label], ['AK ID', c.ak_id], [t("环境"), environments[c.environment]], [t("状态"), statuses[c.status]]])}
    <p>${t("删除后该凭据记录将被永久移除且无法恢复，使用该凭据的客户端将立即失效。历史审计与日志记录保留。")}</p>`, {
    submit: t("确认删除"),
    danger: true,
    async onSubmit() {
      await api(`${path}/${encodeURIComponent(c.ak_id)}`, { method: 'DELETE' });
      toast(t("删除成功"));
      reload();
    },
  });
}

async function loadDetail(c, reload, button, open) {
  button.disabled = true;
  button.textContent = t("加载中…");
  try {
    const result = await api(`${path}/${encodeURIComponent(c.ak_id)}`);
    if (button.isConnected && !document.querySelector('dialog[open]')) open(result, reload);
  } catch (error) {
    if (button.isConnected) toast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = button.dataset.action === 'edit' ? t("编辑") : t("详情");
  }
}

function showToken({ label, ak_id, expires_at, token }) {
  const panel = dialog(t("请立即保存客户端凭据"), `
    ${details([[t("客户端"), label], ['AK ID', ak_id], [t("有效期至"), expiry({ expires_at })]])}
    <p>${t("完整凭据仅显示这一次。关闭后无法再次查看，请安全保存并交付给对应客户端。")}</p>
    ${field(t("完整凭据"), '<textarea readonly class="mono" rows="4" autocomplete="off" spellcheck="false"></textarea>')}
    <button type="button" class="btn primary" data-copy>${t("复制完整凭据")}</button>`);
  const output = panel.querySelector('textarea');
  output.value = token;
  panel.querySelector('[data-copy]').onclick = () => copy(output.value);
  panel.addEventListener('close', () => { output.value = ''; }, { once: true });
}

function expiryFields(issuing, expiresAt) {
  const modes = [['at', t("指定时间")], ['never', t("不过期")]];
  if (issuing) modes.unshift(['default', t("默认 90 天")]);
  return `<div class="grid expiry-fields">
    ${field(t("有效期"), select('expiry', modes))}
    ${dateTimeField(t("到期时间（本地）"), 'deadline', { ms: expiresAt == null ? null : expiresAt * 1000 })}
  </div>`;
}

function bindExpiry(panel) {
  const mode = panel.querySelector('[name="expiry"]');
  const inputs = panel.querySelectorAll('.expiry-fields input');
  mode.onchange = () => {
    for (const input of inputs) input.disabled = mode.value !== 'at';
  };
  mode.onchange();
}

function expiryBody(form) {
  if (form.get('expiry') === 'default') return {};
  if (form.get('expiry') === 'never') return { expires_at: null };
  const deadline = readLocalDateTime(form, 'deadline');
  if (!(deadline > Date.now())) throw new Error(t("请选择未来的到期时间"));
  return { expires_at: Math.floor(deadline / 1000) };
}

async function edit(c, reload) {
  let channels;
  try {
    channels = await loadChannelOptions();
  } catch (error) {
    toast(error.message);
    return;
  }
  const panel = dialog(t("编辑客户端参数"), `
    <div class="grid">
      ${field(t("客户端名称"), '<input name="label" required maxlength="200">')}
      ${field(t("环境"), select('environment', Object.entries(environments)))}
    </div>
    ${expiryFields(false, c.expires_at)}
    <div class="actions">${t("权限 {0}", Object.entries(scopes).map(([value, label]) => `<label><input type="checkbox" name="scopes" value="${value}" ${c.scopes.includes(value) ? 'checked' : ''}> ${label}</label>`).join(''))}
    </div>
    ${field(t("密钥白名单（留空不授权任何密钥）"), `<textarea name="allowed_keys" rows="2" class="mono" placeholder="${t("每行一个密钥 ID，或从下方添加")}"></textarea>`)}
    <select hidden data-keys aria-label="${t("添加密钥")}"><option value="">${t("选择要添加的密钥")}</option></select>
    <button type="button" class="btn" data-load>${t("从托管密钥添加")}</button>
    ${field(t("来源白名单（留空不限来源）"), `<textarea name="allowed_cidrs" rows="2" placeholder="${t("每行一个 IP 或 CIDR 网段")}"></textarea>`)}
    <div class="grid">
      ${field(t("设备 ID（可选）"), '<input name="device_id">')}
      ${field(t("速率限制（可选）"), '<input name="rate_limit" type="number" min="1" max="4294967295">')}
    </div>
    <label><input type="checkbox" name="notify_on_sign" ${c.notify_on_sign ? 'checked' : ''}> ${t("签名时发送通知")}</label>
    <div class="field"><span>${t("通知通道")}</span>${channelCheckboxes('notify_channels', c.notify_channels ?? [], channels)}</div>
    <p class="muted">${t("仅向所选且当前启用的通道发送；暂停的通道会被跳过。")}</p>
    <p class="muted">${t("保存后立即生效，编辑前建立的会话绑定将失效；凭据 token 保持不变，不会重新显示。审计未确认时请先刷新核对，请勿重复提交。")}</p>`, {
    submit: t("保存修改"),
    async onSubmit(form, current) {
      const label = form.get('label').trim();
      if (!label || new TextEncoder().encode(label).length > 200) throw new Error(t("请输入名称，最多 200 字节"));
      const allowed_keys = entries(form.get('allowed_keys'));
      if (allowed_keys.some(id => !/^[\da-f]{32}$/i.test(id))) throw new Error(t("密钥 ID 应为 32 位十六进制字符"));
      const rateText = form.get('rate_limit').trim();
      let rate_limit = null;
      if (rateText) {
        const rate = Number(rateText);
        if (!Number.isInteger(rate) || rate < 1 || rate > 4294967295) throw new Error(t("速率限制应为 1 到 4294967295 的整数"));
        rate_limit = rate;
      }
      const notify = selectedNotification(form, channels, 'notify_on_sign');
      await api(`${path}/${encodeURIComponent(c.ak_id)}`, { method: 'PATCH', body: {
        label, environment: form.get('environment'), ...expiryBody(form),
        scopes: form.getAll('scopes'), allowed_keys, allowed_cidrs: entries(form.get('allowed_cidrs')),
        device_id: form.get('device_id').trim() || null, rate_limit,
        notify_on_sign: notify.enabled, notify_channels: notify.channels,
      } });
      toast(t("编辑成功"));
      reload();
    },
  });
  panel.querySelector('[name="label"]').value = c.label;
  panel.querySelector('[name="environment"]').value = c.environment;
  panel.querySelector('[name="allowed_keys"]').value = c.all_keys ? '' : c.allowed_keys.join('\n');
  panel.querySelector('[name="allowed_cidrs"]').value = c.allowed_cidrs.join('\n');
  panel.querySelector('[name="device_id"]').value = c.device_id ?? '';
  panel.querySelector('[name="rate_limit"]').value = c.rate_limit ?? '';
  const mode = panel.querySelector('[name="expiry"]');
  mode.value = c.expires_at == null ? 'never' : 'at';
  bindExpiry(panel);
  bindKeyPicker(panel);
}

function change(action, c, reload) {
  const [title, warning] = {
    enable: [t("启用"), t("客户端将恢复使用此凭据的权限。")],
    disable: [t("停用"), t("客户端将无法使用此凭据，之后可以重新启用。")],
    rotate: [t("轮换凭据"), t("旧凭据将立即失效，客户端必须更新凭据。原 AK ID、有效期和策略保持不变。新凭据仅显示一次。")],
    revoke: [t("吊销"), t("此凭据将永久失效，无法重新启用。")],
  }[action];
  dialog(title, `
    ${details([[t("客户端"), c.label], ['AK ID', c.ak_id], [t("环境"), environments[c.environment]], [t("当前有效期至"), expiry(c)]])}
    <p>${warning}</p>`, {
    submit: t("确认{0}", title),
    danger: action === 'revoke' || action === 'rotate',
    async onSubmit(form, current) {
      const result = await api(`${path}/${encodeURIComponent(c.ak_id)}/${action}`, { method: 'POST' });
      if (action === 'rotate') {
        current.close();
        showToken(result);
      } else toast(t("{0}成功", title));
      reload();
    },
  });
}

function entries(value) {
  return value.split(/[\s,，]+/).filter(Boolean);
}

function bindKeyPicker(panel) {
  const load = panel.querySelector('[data-load]');
  const area = panel.querySelector('[name="allowed_keys"]');
  const choices = panel.querySelector('[data-keys]');
  let cursor;
  choices.onchange = () => {
    const ids = entries(area.value);
    if (choices.value && !ids.includes(choices.value)) area.value = [...ids, choices.value].join('\n');
    choices.value = '';
  };
  async function loadKeys() {
    load.disabled = true;
    try {
      const page = await api('/keys?limit=50' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
      if (!panel.open) return;
      for (const key of page.keys) {
        const label = key.comment?.trim() || key.alias || key.algorithm;
        choices.add(new Option(`${label} · ${key.key_id}${key.expired ? t("（已过期）") : ''}`, key.key_id));
      }
      cursor = page.next_cursor;
      load.hidden = !cursor;
      load.textContent = t("加载更多密钥");
      choices.hidden = false;
      if (choices.length === 1) choices.options[0].textContent = t("暂无托管密钥");
    } catch (error) {
      if (error.status === 423) {
        openVaultUnlock(error.state, async () => {
          if (panel.open) await loadKeys();
        });
      } else if (panel.open) {
        toast(error.message);
      }
    } finally {
      load.disabled = false;
    }
  }
  load.onclick = loadKeys;
}

async function issue(reload) {
  let channels;
  try {
    channels = await loadChannelOptions();
  } catch (error) {
    toast(error.message);
    return;
  }
  const panel = dialog(t("签发客户端凭据"), `
    <div class="grid">
      ${field(t("客户端名称"), '<input name="label" required maxlength="200">')}
      ${field(t("环境"), select('environment', [['', t("请选择")], ...Object.entries(environments)]))}
    </div>
    ${expiryFields(true)}
    <div class="actions">${t("权限 {0}", Object.entries(scopes).map(([value, label]) => `<label><input type="checkbox" name="scopes" value="${value}" ${value === 'sign' ? 'checked' : ''}> ${label}</label>`).join(''))}
    </div>
    ${field(t("密钥白名单（留空不授权任何密钥）"), `<textarea name="allowed_keys" rows="2" class="mono" placeholder="${t("每行一个密钥 ID，或从下方添加")}"></textarea>`)}
    <select hidden data-keys aria-label="${t("添加密钥")}"><option value="">${t("选择要添加的密钥")}</option></select>
    <button type="button" class="btn" data-load>${t("从托管密钥添加")}</button>
    ${field(t("来源白名单（留空不限来源）"), `<textarea name="allowed_cidrs" rows="2" placeholder="${t("每行一个 IP 或 CIDR 网段")}"></textarea>`)}
    <div class="grid">
      ${field(t("设备 ID（可选）"), '<input name="device_id">')}
      ${field(t("速率限制（可选）"), '<input name="rate_limit" type="number" min="1" max="4294967295">')}
    </div>
    <label><input type="checkbox" name="notify_on_sign"> ${t("签名时发送通知")}</label>
    <div class="field"><span>${t("通知通道")}</span>${channelCheckboxes('notify_channels', [], channels)}</div>
    <p class="muted">${t("仅向所选且当前启用的通道发送；暂停的通道会被跳过。")}</p>
    <p class="muted">${t("签发后仅显示一次完整凭据。请核对权限和白名单，签发后可在凭据详情中编辑参数和启停状态。")}</p>`, {
    submit: t("签发凭据"),
    async onSubmit(form, current) {
      const label = form.get('label').trim();
      if (!label || new TextEncoder().encode(label).length > 200) throw new Error(t("请输入名称，最多 200 字节"));
      const allowed_keys = entries(form.get('allowed_keys'));
      if (allowed_keys.some(id => !/^[\da-f]{32}$/i.test(id))) throw new Error(t("密钥 ID 应为 32 位十六进制字符"));
      const notify = selectedNotification(form, channels, 'notify_on_sign');
      const result = await api(path, { method: 'POST', body: {
        label, environment: form.get('environment'), ...expiryBody(form),
        scopes: form.getAll('scopes'), allowed_keys, allowed_cidrs: entries(form.get('allowed_cidrs')),
        device_id: form.get('device_id').trim() || null, rate_limit: Number(form.get('rate_limit')) || null,
        notify_on_sign: notify.enabled, notify_channels: notify.channels,
      } });
      current.close();
      showToken(result);
      reload();
    },
  });
  panel.querySelector('[name="environment"]').required = true;
  bindExpiry(panel);
  bindKeyPicker(panel);
}

export function clients(root, params) {
  return list(root, params, {
    path,
    filters: () => field(t("客户端"), `<input name="label" placeholder="${t("名称关键词")}">`) +
      field('AK ID', `<input name="ak_id" pattern="[0-9a-fA-F]{32}" placeholder="${t("32 位十六进制 ID")}">`) +
      field(t("来源"), `<input name="source" placeholder="${t("精确匹配 IP 或网段")}">`) +
      field(t("环境"), select('environment', [['', t("全部环境")], ...Object.entries(environments)])) +
      field(t("状态"), select('status', [['', t("全部状态")], ...Object.entries(statuses)])),
    actions: () => `<button type="button" class="btn primary" data-issue>${t("＋ 签发凭据")}</button>`,
    render,
    bind(root, reload, data) {
      root.querySelector('[data-issue]').onclick = () => issue(reload);
      for (const button of root.querySelectorAll('[data-client] [data-action]')) {
        button.onclick = () => {
          const c = data.credentials[button.closest('[data-client]').dataset.client];
          const action = button.dataset.action;
          if (action === 'edit' || action === 'detail') {
            loadDetail(c, reload, button, action === 'edit' ? edit : detail);
          } else {
            act(action, c, reload);
          }
        };
      }
    },
  });
}
