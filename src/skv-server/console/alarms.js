import { onLocale, t } from './i18n.js';
import {api, channelCheckboxes, dialog, esc, field, list, loadChannelOptions, pill, select, selectedNotification, toast} from './ui.js';

const path = '/alarms/channels';
let kinds, labels, failures;
onLocale(() => {
  kinds = [['wecom', t("企业微信")], ['feishu_lark', t("飞书 / Lark")], ['email', t("电子邮件")]];
  labels = Object.fromEntries(kinds);
  failures = {
    invalid_configuration:t("配置无效"), timeout:t("发送超时"),
    rejected:t("对端拒绝"), transport:t("传输失败"), transient:t("暂时不可用"),
  };
});

function renderLoginNotification(container, setting, channels) {
  container.innerHTML = `<form data-login-notify-form>
    <label><input type="checkbox" name="notify_on_login" ${setting?.notify_on_login ? 'checked' : ''}> ${t("管理员登录成功或失败时发送通知")}</label>
    <div class="field"><span>${t("通知通道")}</span>${channelCheckboxes('notify_channels', setting?.notify_channels ?? [], channels)}</div>
    <p class="muted">${t("仅向所选且当前启用的通道发送；暂停的通道会被跳过。")}</p>
    <div class="error" role="alert"></div>
    <div class="actions"><button class="btn primary" type="submit">${t("保存通知设置")}</button></div>
  </form>`;
  const form = container.querySelector('form');
  const error = form.querySelector('[role=alert]');
  form.onsubmit = async event => {
    event.preventDefault();
    error.textContent = '';
    const button = form.querySelector('[type=submit]');
    button.disabled = true;
    try {
      const notify = selectedNotification(new FormData(form), channels, 'notify_on_login');
      const result = await api('/alarms/admin-login-notification', {
        method: 'PATCH',
        body: {notify_on_login: notify.enabled, notify_channels: notify.channels},
      });
      toast(t("通知设置已保存"));
      if (container.isConnected) renderLoginNotification(container, result, channels);
    } catch (e) {
      if (form.isConnected) error.textContent = e.message;
    } finally {
      if (form.isConnected) button.disabled = false;
    }
  };
}

async function loadLoginNotification(container) {
  container.innerHTML = `<p class="muted">${t("正在加载…")}</p>`;
  try {
    const [setting, channels] = await Promise.all([
      api('/alarms/admin-login-notification'),
      loadChannelOptions(),
    ]);
    if (container.isConnected) renderLoginNotification(container, setting, channels);
  } catch (error) {
    if (container.isConnected) {
      container.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  }
}

function create(reload) {
  const box = dialog(t("添加告警通道"), `
    ${field(t("通道名称"), `<input name="name" required maxlength="128" placeholder="${t("例如，值班通知")}">`)}
    ${field(t("类型"), select('type', kinds))}
    <div data-webhook>
      ${field(t("Webhook 地址"), '<input type="url" name="webhook" required placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...">')}
      <div data-feishu-secret hidden>
        ${field(t("签名密钥（可选）"), '<input type="password" name="secret" maxlength="256" autocomplete="new-password">')}
        <p class="muted">${t("仅在飞书/Lark 机器人开启签名校验时填写，留空不启用签名。")}</p>
      </div>
    </div>
    <div data-mail hidden>
      <div class="grid">
        ${field(t("SMTP 服务器"), '<input name="host" required placeholder="smtp.example.com">')}
        ${field(t("端口"), '<input name="port" required type="number" min="1" max="65535" value="465">')}
      </div>
      ${field(t("发件地址"), '<input type="email" name="from" required>')}
      ${field(t("收件地址（多个以逗号分隔）"), '<input type="email" name="recipients" multiple required>')}
      <div class="grid">
        ${field(t("SMTP 用户名"), '<input name="username" required maxlength="256" autocomplete="off">')}
        ${field(t("SMTP 密码"), '<input type="password" name="password" required maxlength="4096" autocomplete="new-password">')}
      </div>
    </div>
    <p class="muted" data-hint></p>
    <p>${t("创建后立即启用，当前无法编辑或删除。请核对以上配置。")}</p>`, {
    submit: t("创建并启用"),
    async onSubmit(form) {
      const {name, type, webhook, secret, host, port, from, recipients, username, password} = Object.fromEntries(form);
      const channelName = name.trim();
      if (!channelName || channelName.length > 128 || channelName === '.' || channelName === '..' ||
          channelName.includes('/') || channelName.includes('\\')) {
        throw new Error(t("请填写有效的通道名称：非空、不超过 128 字节，不能包含斜杠或反斜杠，也不能是 . 或 ..。"));
      }
      const webhookUrl = (webhook || '').trim();
      const secretValue = (secret || '').trim();
      const config = type === 'email'
        ? { host: host.trim(), port: Number(port), from, recipients: recipients.split(',').map(s => s.trim()), username, password }
        : type === 'feishu_lark' && secretValue
          ? { webhook: webhookUrl, secret: secretValue }
          : { webhook: webhookUrl };
      await api(path, {method:'POST', body:{name: channelName, type, config}});
      toast(t("通道已创建并启用"));
      reload();
    },
  });
  const type = box.querySelector('[name=type]');
  const mail = box.querySelector('[data-mail]');
  const hook = box.querySelector('[data-webhook]');
  const feishuSecret = box.querySelector('[data-feishu-secret]');
  const webhook = hook.querySelector('[name=webhook]');
  const toggle = (group, hidden) => {
    group.hidden = hidden;
    for (const input of group.querySelectorAll('input')) input.disabled = hidden;
  };
  type.onchange = () => {
    const isMail = type.value === 'email';
    const isFeishu = type.value === 'feishu_lark';
    toggle(mail, !isMail);
    toggle(hook, isMail);
    toggle(feishuSecret, !isFeishu);
    webhook.placeholder = type.value === 'wecom'
      ? 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...'
      : 'https://open.feishu.cn/open-apis/bot/v2/hook/...';
    box.querySelector('[data-hint]').textContent = isMail
      ? t("直接输入 SMTP 用户名和密码。端口 465 使用隐式 TLS，其余端口要求 STARTTLS。")
      : t("直接填写机器人官方的完整 HTTPS Webhook 地址，不使用环境变量。");
  };
  type.onchange();
}

function endpoint(channel) {
  return path + '/' + encodeURIComponent(channel.name);
}

function toggle(channel, reload) {
  const enabled = channel.state === 'paused';
  const action = enabled ? t("启用") : t("暂停");
  dialog(enabled ? t("启用通道") : t("暂停通道"), `<p>${t("确认{0}「{1}」？", action, esc(channel.name))}</p>
    <p class="muted">${esc(channel.name)} · ${enabled ? t("将参与全部通道试发。") : t("暂停期间不会发出通知。")}</p>`, {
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
        return `<p class="pending-item"><span class="mono">${esc(row.name)}</span>${status}</p>`;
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
      return `<section class="card" data-login-notify>
        <h3>${t("管理员登录通知")}</h3>
        <p class="muted">${t("本地与 BuckyOS 管理员登录成功或失败时，按设置向所选通道发送通知。")}</p>
        <div data-login-notify-body><p class="muted">${t("正在加载…")}</p></div>
      </section><div class="stats">
        <div class="stat">${t("全部通道")}<strong>${esc(summary.total)}</strong></div>
        <div class="stat">${t("已启用")}<strong>${esc(summary.enabled)}</strong></div>
        <div class="stat">${t("已暂停")}<strong>${esc(summary.paused)}</strong></div>
      </div><div class="grid">${channels.map((c,i) => {
        const on = c.state === 'enabled';
        return `<article class="card" data-channel="${i}">
          <div class="actions">${pill(labels[c.kind] || c.kind, 'blue')}${pill(on ? t("已启用") : t("已暂停"), on ? 'ok':'')}</div>
          <h3>${esc(c.name)}</h3>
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
      const loginNotify = root.querySelector('[data-login-notify-body]');
      if (loginNotify) loadLoginNotification(loginNotify);
    },
  });
}
