import {api, dialog, esc, field, list, pill, select, toast} from './ui.js';

const path = '/alarms/channels';
const kinds = [['wecom', '企业微信'], ['feishu_lark', '飞书 / Lark'], ['email', '电子邮件']];
const labels = Object.fromEntries(kinds);

function create(reload) {
  const box = dialog('添加告警通道', `
    ${field('通道名称', '<input name="name" required maxlength="128" placeholder="例如，值班通知">')}
    <div class="grid">
      ${field('通道 ID', '<input name="id" required maxlength="96" pattern="[A-Za-z0-9_.\\-]+" placeholder="例如，on-call">')}
      ${field('类型', select('type', kinds))}
    </div>
    <div data-mail hidden>
      <div class="grid">
        ${field('SMTP 服务器', '<input name="host" required placeholder="smtp.example.com">')}
        ${field('端口', '<input name="port" required type="number" min="1" max="65535" value="465">')}
      </div>
      ${field('发件地址', '<input type="email" name="from" required>')}
      ${field('收件地址（多个以逗号分隔）', '<input type="email" name="recipients" multiple required>')}
    </div>
    ${field('服务端环境变量名', '<input name="ref" maxlength="96" required pattern="SKV_ALARM_[A-Z0-9_]+" placeholder="SKV_ALARM_ON_CALL">')}
    <p class="muted" data-hint></p>
    <p>创建后立即启用，当前无法编辑或删除。请核对以上配置。</p>`, {
    submit: '创建并启用',
    async onSubmit(form) {
      const {id, name, type, ref, host, port, from, recipients} = Object.fromEntries(form);
      if (id === '.' || id === '..') throw new Error('请使用可作为路径的通道 ID。');
      const config = type === 'email'
        ? { host: host.trim(), port: Number(port), from, recipients: recipients.split(',').map(s => s.trim()), credentials: ref }
        : { webhook: ref };
      await api(path, {method:'POST', body:{id, name:name.trim(), type, config}});
      toast('通道已创建并启用');
      reload();
    },
  });
  const type = box.querySelector('[name=type]');
  const mail = box.querySelector('[data-mail]');
  type.onchange = () => {
    mail.hidden = type.value !== 'email';
    for (const input of mail.querySelectorAll('input')) input.disabled = mail.hidden;
    box.querySelector('[data-hint]').textContent = mail.hidden
      ? '只填写保存机器人 Webhook 地址的环境变量名，请勿粘贴网址。'
      : '环境变量保存 SMTP 用户名和密码。端口 465 使用隐式 TLS，其余端口要求 STARTTLS。';
  };
  type.onchange();
}

function endpoint(channel) {
  if (channel.id === '.' || channel.id === '..') throw new Error('浏览器无法访问此通道 ID。');
  return path + '/' + encodeURIComponent(channel.id);
}

function toggle(channel, reload) {
  const enabled = channel.state === 'paused';
  const action = enabled ? '启用' : '暂停';
  dialog(action + '通道', `<p>确认${action}「${esc(channel.name)}」？</p>
    <p class="muted">${esc(channel.id)} · ${enabled ? '将参与全部通道试发。' : '暂停期间不会发出通知。'}</p>`, {
    submit: '确认' + action,
    async onSubmit() {
      await api(endpoint(channel), {method:'PATCH', body:{enabled}});
      toast('已' + action + '通道');
      reload();
    },
  });
}

const failures = {
  missing_credential:'凭据缺失', invalid_configuration:'配置无效', timeout:'发送超时',
  rejected:'对端拒绝', transport:'传输失败', transient:'暂时不可用',
};

function send(channel) {
  const target = channel ? '「' + esc(channel.name) + '」' : '所有已启用通道';
  dialog('发送测试告警', `<p>将向${target}实际发送测试消息，确认发送？</p>`, {
    submit:'确认发送',
    async onSubmit() {
      const result = await api(channel ? endpoint(channel) + '/test' : '/alarms/test', {method:'POST'});
      const rows = channel ? [result] : result.channels;
      const summary = result.summary;
      const counts = summary ? `<p>成功 ${esc(summary.sent)} · 失败 ${esc(summary.failed)} · 跳过 ${esc(summary.skipped_paused)}</p>` : '';
      dialog('试发结果', counts + (rows.length ? rows.map(row => {
        const status = row.outcome === 'sent' ? pill('已发送','ok') :
          row.outcome === 'skipped_paused' ? pill('暂停，已跳过','warn') :
          pill(failures[row.reason] || '发送失败','bad');
        return `<p class="pending-item"><span class="mono">${esc(row.id)}</span>${status}</p>`;
      }).join('') : '<p>没有已启用的通道。</p>'));
    },
  });
}

export function alarms(root, params) {
  return list(root, params, {
    path,
    actions: `<button class="btn primary" data-add>＋ 添加通道</button>
      <button class="btn" data-all>试发全部已启用通道</button>`,
    filters: field('通道类型', select('kind', [['','全部类型'], ...kinds])) +
      field('状态', select('state', [['','全部状态'], ['enabled','已启用'], ['paused','已暂停']])),
    render({channels, summary}) {
      return `<div class="stats">
        <div class="stat">全部通道<strong>${esc(summary.total)}</strong></div>
        <div class="stat">已启用<strong>${esc(summary.enabled)}</strong></div>
        <div class="stat">已暂停<strong>${esc(summary.paused)}</strong></div>
      </div><div class="grid">${channels.map((c,i) => {
        const on = c.state === 'enabled';
        return `<article class="card" data-channel="${i}">
          <div class="actions">${pill(labels[c.kind] || c.kind, 'blue')}${pill(on ? '已启用' : '已暂停', on ? 'ok':'')}</div>
          <h3>${esc(c.name)}</h3><p class="mono muted">${esc(c.id)}</p>
          <div class="actions"><button class="btn" data-toggle>${on ? '暂停' : '启用'}</button>
          <button class="btn" data-send ${on ? '' : 'disabled'}>发送测试告警</button></div>
        </article>`;
      }).join('')}</div>${channels.length ? '' : '<div class="empty">没有符合条件的通道</div>'}`;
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
