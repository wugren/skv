import { onLocale, t } from './i18n.js';
import {api, dialog, esc, field, list, pill, select, toast} from './ui.js';

const path = '/alarms/channels';
let kinds, labels, failures;
onLocale(() => {
  kinds = [['wecom', t("企业微信")], ['feishu_lark', t("飞书 / Lark")], ['email', t("电子邮件")]];
  labels = Object.fromEntries(kinds);
  failures = {
    missing_credential:t("凭据缺失"), invalid_configuration:t("配置无效"), timeout:t("发送超时"),
    rejected:t("对端拒绝"), transport:t("传输失败"), transient:t("暂时不可用"),
  };
});

function create(reload) {
  const box = dialog(t("添加告警通道"), `
    ${field(t("通道名称"), `<input name="name" required maxlength="128" placeholder="${t("例如，值班通知")}">`)}
    <div class="grid">
      ${field(t("通道 ID"), `<input name="id" required maxlength="96" pattern="[A-Za-z0-9_.\\-]+" placeholder="${t("例如，on-call")}">`)}
      ${field(t("类型"), select('type', kinds))}
    </div>
    <div data-mail hidden>
      <div class="grid">
        ${field(t("SMTP 服务器"), '<input name="host" required placeholder="smtp.example.com">')}
        ${field(t("端口"), '<input name="port" required type="number" min="1" max="65535" value="465">')}
      </div>
      ${field(t("发件地址"), '<input type="email" name="from" required>')}
      ${field(t("收件地址（多个以逗号分隔）"), '<input type="email" name="recipients" multiple required>')}
    </div>
    ${field(t("服务端环境变量名"), '<input name="ref" maxlength="96" required pattern="SKV_ALARM_[A-Z0-9_]+" placeholder="SKV_ALARM_ON_CALL">')}
    <p class="muted" data-hint></p>
    <p>${t("创建后立即启用，当前无法编辑或删除。请核对以上配置。")}</p>`, {
    submit: t("创建并启用"),
    async onSubmit(form) {
      const {id, name, type, ref, host, port, from, recipients} = Object.fromEntries(form);
      if (id === '.' || id === '..') throw new Error(t("请使用可作为路径的通道 ID。"));
      const config = type === 'email'
        ? { host: host.trim(), port: Number(port), from, recipients: recipients.split(',').map(s => s.trim()), credentials: ref }
        : { webhook: ref };
      await api(path, {method:'POST', body:{id, name:name.trim(), type, config}});
      toast(t("通道已创建并启用"));
      reload();
    },
  });
  const type = box.querySelector('[name=type]');
  const mail = box.querySelector('[data-mail]');
  type.onchange = () => {
    mail.hidden = type.value !== 'email';
    for (const input of mail.querySelectorAll('input')) input.disabled = mail.hidden;
    box.querySelector('[data-hint]').textContent = mail.hidden
      ? t("只填写保存机器人 Webhook 地址的环境变量名，请勿粘贴网址。")
      : t("环境变量保存 SMTP 用户名和密码。端口 465 使用隐式 TLS，其余端口要求 STARTTLS。");
  };
  type.onchange();
}

function endpoint(channel) {
  if (channel.id === '.' || channel.id === '..') throw new Error(t("浏览器无法访问此通道 ID。"));
  return path + '/' + encodeURIComponent(channel.id);
}

function toggle(channel, reload) {
  const enabled = channel.state === 'paused';
  const action = enabled ? t("启用") : t("暂停");
  dialog(enabled ? t("启用通道") : t("暂停通道"), `<p>${t("确认{0}「{1}」？", action, esc(channel.name))}</p>
    <p class="muted">${esc(channel.id)} · ${enabled ? t("将参与全部通道试发。") : t("暂停期间不会发出通知。")}</p>`, {
    submit: t("确认{0}", action),
    async onSubmit() {
      await api(endpoint(channel), {method:'PATCH', body:{enabled}});
      toast(enabled ? t("通道已启用") : t("通道已暂停"));
      reload();
    },
  });
}

function send(channel) {
  const target = channel ? '“' + esc(channel.name) + '”' : t("所有已启用通道");
  dialog(t("发送测试告警"), `<p>${t("将向{0}实际发送测试消息，确认发送？", target)}</p>`, {
    submit:t("确认发送"),
    async onSubmit() {
      const result = await api(channel ? endpoint(channel) + '/test' : '/alarms/test', {method:'POST'});
      const rows = channel ? [result] : result.channels;
      const summary = result.summary;
      const counts = summary ? `<p>${t("成功 {0} · 失败 {1} · 跳过 {2}", esc(summary.sent), esc(summary.failed), esc(summary.skipped_paused))}</p>` : '';
      dialog(t("试发结果"), counts + (rows.length ? rows.map(row => {
        const status = row.outcome === 'sent' ? pill(t("已发送"),'ok') :
          row.outcome === 'skipped_paused' ? pill(t("暂停，已跳过"),'warn') :
          pill(failures[row.reason] || t("发送失败"),'bad');
        return `<p class="pending-item"><span class="mono">${esc(row.id)}</span>${status}</p>`;
      }).join('') : `<p>${t("没有已启用的通道。")}</p>`));
    },
  });
}

export function alarms(root, params) {
  return list(root, params, {
    path,
    actions: () => `<button class="btn primary" data-add>${t("＋ 添加通道")}</button>
      <button class="btn" data-all>${t("试发全部已启用通道")}</button>`,
    filters: () => field(t("通道类型"), select('kind', [['',t("全部类型")], ...kinds])) +
      field(t("状态"), select('state', [['',t("全部状态")], ['enabled',t("已启用")], ['paused',t("已暂停")]])),
    render({channels, summary}) {
      return `<div class="stats">
        <div class="stat">${t("全部通道")}<strong>${esc(summary.total)}</strong></div>
        <div class="stat">${t("已启用")}<strong>${esc(summary.enabled)}</strong></div>
        <div class="stat">${t("已暂停")}<strong>${esc(summary.paused)}</strong></div>
      </div><div class="grid">${channels.map((c,i) => {
        const on = c.state === 'enabled';
        return `<article class="card" data-channel="${i}">
          <div class="actions">${pill(labels[c.kind] || c.kind, 'blue')}${pill(on ? t("已启用") : t("已暂停"), on ? 'ok':'')}</div>
          <h3>${esc(c.name)}</h3><p class="mono muted">${esc(c.id)}</p>
          <div class="actions"><button class="btn" data-toggle>${on ? t("暂停") : t("启用")}</button>
          <button class="btn" data-send ${on ? '' : 'disabled'}>${t("发送测试告警")}</button></div>
        </article>`;
      }).join('')}</div>${channels.length ? '' : `<div class="empty">${t("没有符合条件的通道")}</div>`}`;
    },
    bind(root, reload, data) {
      root.querySelector('[data-add]').onclick = () => create(reload);
      const all = root.querySelector('[data-all]');
      all.disabled = !data?.summary.enabled;
      all.onclick = () => send();
      for (const card of root.querySelectorAll('[data-channel]')) {
        const channel = data.channels[card.dataset.channel];
        card.querySelector('[data-toggle]').onclick = () => toggle(channel, reload);
        card.querySelector('[data-send]').onclick = () => send(channel);
      }
    },
  });
}
