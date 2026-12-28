import { t } from './i18n.js';
import { api, channelCheckboxes, copy, dateTimeField, details, dialog, esc, field, fmt, list, loadChannelOptions, newPassphraseRule, openVaultUnlock, pill, readLocalDateTime, renderVaultUnlock, select, selectedNotification, toast, transferKey, transferVault } from './ui.js';

const algorithms = [['ssh-ed25519', 'Ed25519'], ['ecdsa-sha2-nistp256', 'ECDSA P-256'], ['ssh-rsa', 'RSA']];
const keyPath = key => `/keys/${encodeURIComponent(key.key_id)}`;
const expiry = key => key.expires_at == null ? t("永不过期") : fmt(key.expires_at);

function keyLabel(key) {
  const label = key.comment?.trim() || key.alias;
  const chars = Array.from(label);
  return chars.length > 48 ? chars.slice(0, 48).join('') + '…' : label;
}

function render({ keys, summary, stats_available }) {
  const rows = keys.map((key, index) => `<tr>
    <td><strong>${esc(keyLabel(key))}</strong>
      <div class="muted">${esc(key.algorithm)} · ${esc(key.key_id.slice(0, 8))}</div></td>
    <td>${esc(key.purpose)}</td>
    <td class="mono">${stats_available ? esc(key.today_signatures) : '—'}</td>
    <td>${esc(fmt(key.created_at))}</td>
    <td>${key.expired ? pill(t("已过期"), 'warn') : pill(t("未过期"), 'ok')}
      <div class="muted">${esc(expiry(key))}</div></td>
    <td><div class="actions">
      <button type="button" class="btn" data-detail="${index}">${t("详情")}</button>
      <button type="button" class="btn" data-notify="${index}">${t("设置通知")}</button>
      <button type="button" class="btn" data-copy="${index}">${t("复制公钥")}</button>
      <button type="button" class="btn danger" data-delete="${index}">${t("删除")}</button>
    </div></td>
  </tr>`).join('');
  return `<div class="stats">
    <div class="stat">${t("全库密钥")}<strong>${esc(summary.total)}</strong></div>
    ${algorithms.map(([id, label]) => `<div class="stat">${label}<strong>${esc(summary.by_algorithm[id])}</strong></div>`).join('')}
    <div class="stat">${t("已过期")}<strong>${esc(summary.expired)}</strong>${t("永不过期 {0}", esc(summary.without_expiry))}</div>
  </div>
  ${rows ? `<div class="table-wrap"><table>
    <thead><tr><th>${t("密钥")}</th><th>${t("用途")}</th><th>${t("今日签名（UTC）")}</th><th>${t("创建时间")}</th><th>${t("有效期")}</th><th>${t("操作")}</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>` : `<p class="card">${summary.total ? t("本页没有匹配的密钥") : t("密钥库为空，可生成密钥、导入单把私钥或从加密包恢复。")}</p>`}
  <p class="muted">${t("{0}导入和查看私钥需再次确认解锁口令，整库备份使用加密包。", stats_available ? t("签名次数仅统计已记录的事件。") : t("签名统计暂不可用。"))}</p>`;
}

async function showKey(button, key, reload) {
  button.disabled = true;
  button.textContent = t("加载中…");
  try {
    const item = await api(keyPath(key));
    if (!button.isConnected || document.querySelector('dialog[open]')) return;
    const modal = dialog(t("密钥详情"), `
      ${details([
        [t("密钥 ID"), item.key_id], [t("别名"), item.alias], [t("注释"), item.comment],
        [t("用途"), item.purpose], [t("算法"), item.algorithm], [t("指纹"), item.fingerprint],
        [t("创建时间"), fmt(item.created_at)], [t("到期时间"), expiry(item)],
        [t("状态"), item.expired ? t("已过期") : t("未过期")],
        [t("今日签名（UTC）"), item.today_signatures ?? t("统计不可用")],
        [t("签名时发送通知"), item.notify_on_sign ? t("已开启") : t("已关闭")],
        [t("通知通道"), (item.notify_channels ?? []).join(', ') || t("未选择")],
      ])}
      ${field(t("公钥"), `<textarea class="mono" readonly rows="4">${esc(item.public_key)}</textarea>`)}
      <div class="actions">
        <button type="button" class="btn" data-public-key>${t("复制公钥")}</button>
        <button type="button" class="btn primary" data-publish ${item.expired ? 'disabled' : ''}>${t("发布到客户端")}</button>
        <button type="button" class="btn" data-edit-notify>${t("编辑通知")}</button>
        <button type="button" class="btn" data-view-private>${t("查看私钥")}</button>
      </div>
      ${item.expired ? `<p class="muted">${t("密钥已过期，无法发布。")}</p>` : ''}`);
    modal.querySelector('[data-public-key]').onclick = () => copy(item.public_key);
    modal.querySelector('[data-publish]').onclick = () => {
      modal.close();
      publishKey(item.key_id, false);
    };
    modal.querySelector('[data-edit-notify]').onclick = () => {
      modal.close();
      editNotification(item, reload);
    };
    modal.querySelector('[data-view-private]').onclick = () => viewPrivateKey(item);
  } catch (error) {
    if (error.status === 423) {
      openVaultUnlock(error.state, reload);
    } else if (button.isConnected) {
      toast(error.message);
    }
  } finally {
    button.disabled = false;
    button.textContent = t("详情");
  }
}

async function editNotification(key, reload) {
  let channels;
  try {
    channels = await loadChannelOptions();
  } catch (error) {
    toast(error.message);
    return;
  }
  const modal = dialog(t("编辑签名通知"), `
    <p class="muted">${t("仅当此密钥被签名时发送通知；也可在客户端授权中为客户端设置通知。")}</p>
    <label><input type="checkbox" name="notify_on_sign" ${key.notify_on_sign ? 'checked' : ''}> ${t("签名时发送通知")}</label>
    <div class="field"><span>${t("通知通道")}</span>${channelCheckboxes('notify_channels', key.notify_channels ?? [], channels)}</div>
    <p class="muted">${t("仅向所选且当前启用的通道发送；暂停的通道会被跳过。")}</p>`, {
    submit: t("保存通知设置"),
    async onSubmit(form) {
      const setting = selectedNotification(form, channels, 'notify_on_sign');
      await api(keyPath(key), { method: 'PATCH', body: {
        notify_on_sign: setting.enabled, notify_channels: setting.channels,
      } });
      toast(t("通知设置已保存"));
      reload();
    },
  });
  const toggle = modal.querySelector('[name=notify_on_sign]');
  const selected = new Set(key.notify_channels ?? []);
  for (const box of modal.querySelectorAll('[name=notify_channels]')) box.checked = selected.has(box.value);
  return toggle;
}

const keyExpiryOptions = { minutes: true, optional: true };
const metadataFields = () => `
    ${field(t("注释"), `<input name="comment" maxlength="4096" placeholder="${t("可选，最多 4096 字节")}">`)}
    ${field(t("用途"), `<input name="purpose" maxlength="128" placeholder="${t("可选，最多 128 字节")}">`)}
    ${dateTimeField(t("到期时间（本地时间，留空永不过期）"), 'expires_at', keyExpiryOptions)}`;

function metadata(form) {
  const body = {};
  for (const [name, label, max] of [['comment', t("注释"), 4096], ['purpose', t("用途"), 128]]) {
    const value = form.get(name);
    if (new TextEncoder().encode(value).length > max) throw new Error(t("{0}不能超过 {1} 字节", label, max));
    if (value) body[name] = value;
  }
  const deadline = readLocalDateTime(form, 'expires_at', keyExpiryOptions);
  if (deadline != null) {
    body.expires_at = Math.floor(deadline / 1000);
    if (!(body.expires_at > Date.now() / 1000)) throw new Error(t("请选择未来的到期时间"));
  }
  return body;
}

function createKey(reload) {
  dialog(t("生成密钥"), `
    <p class="muted">${t("密钥由服务端生成，RSA 固定为 3072 位。创建后可复制公钥，客户端授权需单独配置。")}</p>
    ${field(t("算法"), select('algorithm', algorithms))}
    ${metadataFields()}`, {
    submit: t("生成密钥"),
    async onSubmit(form) {
      const body = { algorithm: form.get('algorithm'), ...metadata(form) };
      const key = await api('/keys', { method: 'POST', body });
      toast(t("已生成密钥 {0}", key.key_id));
      reload();
    },
  });
}

const confirmPassphrase = () => field(t("密钥库解锁口令"),
  '<input type="password" name="passphrase" autocomplete="off" spellcheck="false" required>');
const privateAttrs = 'class="mono" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off"';
const maxPrivateBytes = 16 * 1024;

async function readPrivateKey(text, file) {
  if (!!text === !!file?.name) throw new Error(t("请粘贴私钥或选择私钥文件，二选一。"));
  if (text.length > maxPrivateBytes || file?.size > maxPrivateBytes) throw new Error(t("私钥不能超过 16 KiB。"));
  if (text) return new TextEncoder().encode(text);
  if (!file.size) throw new Error(t("私钥文件不能为空。"));
  try {
    return new Uint8Array(await file.arrayBuffer());
  } catch {
    throw new Error(t("无法读取私钥文件，请重新选择。"));
  }
}

// Only inspect the OpenSSH cipher field here. Wasm validates the full encrypted record.
function encryptedPrivateKey(bytes) {
  const prefix = new TextDecoder().decode(bytes.subarray(0, 128));
  const match = /^-----BEGIN OPENSSH PRIVATE KEY-----\r?\n([A-Za-z0-9+/\r\n]+)/.exec(prefix);
  if (!match) return false;
  const encoded = match[1].replace(/\s/g, '').slice(0, 32);
  if (encoded.length !== 32) return false;
  const header = atob(encoded);
  return header.startsWith('openssh-key-v1\0') && !header.startsWith('\0\0\0\x04none', 15);
}

function watchImportSource(modal) {
  const form = modal.querySelector('form');
  const {private_key: text, file, key_password: password} = form.elements;
  const submit = form.querySelector('[type=submit]');
  const error = form.querySelector('[role=alert]');
  let pending;
  function prompt(show) {
    password.value = '';
    password.disabled = !show;
    password.required = show;
    password.closest('label').hidden = !show;
  }
  async function inspect() {
    pending?.abort();
    pending = new AbortController();
    const {signal} = pending;
    prompt(false);
    error.textContent = '';
    submit.disabled = true;
    let bytes;
    try {
      const source = file.files[0];
      if (!!text.value === !!source) return;
      bytes = await readPrivateKey(text.value, source);
      if (signal.aborted || !modal.open || !encryptedPrivateKey(bytes)) return;
      await decryptPrivateKey(bytes, null, modal, signal);
      if (!signal.aborted && modal.open) prompt(true);
    } catch (e) {
      if (!signal.aborted && modal.open) error.textContent = e.message;
    } finally {
      bytes?.fill(0);
      if (!signal.aborted) submit.disabled = !!error.textContent;
    }
  }
  text.oninput = file.onchange = inspect;
  form.onreset = () => {
    pending?.abort();
    prompt(false);
  };
  prompt(false);
}

// A null password asks the same worker to validate the envelope without deriving a key.
async function decryptPrivateKey(bytes, password, modal, signal) {
  const worker = new Worker(new URL('./key-decrypt.js', import.meta.url), {type: 'module'});
  const secret = password === null ? null : new TextEncoder().encode(password);
  let cancel;
  try {
    const result = await new Promise(resolve => {
      cancel = () => resolve(null);
      signal?.addEventListener('abort', cancel, {once: true});
      modal.addEventListener('close', cancel, {once: true});
      worker.onmessage = event => resolve(event.data);
      worker.onerror = worker.onmessageerror = () => resolve('unavailable');
      worker.postMessage({bytes, password: secret});
    });
    if (result === 'unavailable') throw new Error(t("无法加载解密组件，请刷新页面后重试。"));
    if (result === 'unsupported') throw new Error(t("仅支持 AES-256-CTR 加密且 bcrypt 不超过 256 轮的 OpenSSH 私钥。"));
    if (password === null && result === true) return;
    if (!(result instanceof Uint8Array)) throw new Error(t("私钥解密失败，请重新选择或粘贴私钥并检查解密密码。"));
    return result;
  } finally {
    secret?.fill(0);
    signal?.removeEventListener('abort', cancel);
    modal.removeEventListener('close', cancel);
    worker.terminate();
  }
}

function importKey(reload) {
  const modal = dialog(t("导入密钥"), `
    <p>${t("请选择一把 OpenSSH 私钥（最多 16 KiB）。支持 Ed25519、ECDSA P-256 和 RSA（2048、3072 或 4096 位）。已存在或已吊销的密钥无法导入。")}</p>
    ${field(t("粘贴私钥"), `<textarea ${privateAttrs} name="private_key" rows="4"></textarea>`)}
    ${field(t("或选择私钥文件"), '<input type="file" name="file">')}
    ${field(t("私钥解密密码"), '<input type="password" name="key_password" autocomplete="off" spellcheck="false">')}
    ${metadataFields()}
    ${confirmPassphrase()}
    <p class="muted">${t("注释和用途将公开显示，留空则不设置。提交会清空表单，浏览器内存中的文本无法保证彻底擦除。")}</p>`, {
    transfer: 'key.import', submit: t("确认导入"),
    async onSubmit(form, modal) {
      const body = metadata(form);
      const reading = readPrivateKey(form.get('private_key'), form.get('file'));
      form.delete('private_key');
      form.delete('file');
      const bytes = await reading;
      let plain;
      let keyId;
      try {
        if (!modal.open || !modal.isConnected) return;
        if (!bytes.length || bytes.length > maxPrivateBytes) throw new Error(t("私钥须为 1 至 16384 字节。"));
        const password = form.get('key_password');
        form.delete('key_password');
        if (encryptedPrivateKey(bytes)) {
          if (!password) throw new Error(t("请输入私钥解密密码。"));
          plain = await decryptPrivateKey(bytes, password, modal);
          if (!modal.open || !modal.isConnected) return;
        }
        body.passphrase = form.get('passphrase');
        form.delete('passphrase');
        const result = await transferKey('key.import', body, modal, plain ?? bytes);
        if (!modal.open || !modal.isConnected) return;
        if (!/^[0-9a-f]{32}$/.test(result?.key_id)) throw new Error(t("导入结果未知，请核对密钥列表和审计，切勿重复提交。"));
        keyId = result.key_id;
      } finally {
        bytes.fill(0);
        plain?.fill(0);
        delete body.passphrase;
      }
      modal.close();
      reload();
      publishKey(keyId, true);
    },
  });
  watchImportSource(modal);
}

function grantRestriction(client, keyId) {
  if (client.status === 'revoked') return t("已吊销");
  if (client.status === 'disabled') return t("已停用");
  if (client.expired || client.status === 'expired') return t("已过期");
  if (client.status !== 'active') return t("状态不可用");
  if (!client.scopes?.includes('sign')) return t("无签名权限");
  if (client.all_keys) return t("已授权全部密钥");
  if (client.allowed_keys?.includes(keyId)) return t("已授权");
  return '';
}

async function grantKey(akId, keyId) {
  try {
    const data = await api(`/client-credentials/${encodeURIComponent(akId)}/allowed-keys`, {
      method: 'POST', body: {key_id: keyId},
    });
    if (data?.ak_id === akId && data.key_id === keyId && typeof data.added === 'boolean') {
      return {message: data.added ? t("发布成功") : t("已授权"), tone: 'ok'};
    }
  } catch (error) {
    if (error.completed) return {message: t("已生效，审计未确认"), tone: 'warn'};
    if (error.relogin || error.status === 401) return {message: t("会话已变化，请重新确认"), tone: 'bad', stop: true};
    if (error.status === 423) return {message: t("密钥库已锁定"), tone: 'bad', stop: true};
    if (error.status === 404 || error.status === 405) {
      return {message: t("凭据或密钥不存在，或服务版本不支持。旧版请在“客户端授权 → 编辑”中手动添加密钥。"), tone: 'bad'};
    }
    if (error.status >= 400 && error.status < 500 && error.status !== 408) {
      return {message: error.message, tone: 'bad'};
    }
  }
  return {message: t("结果未知，请刷新核对"), tone: 'warn'};
}

function publishKey(keyId, imported) {
  const modal = dialog(t("发布到客户端"), `
    <div class="grant-key">
      ${imported ? pill(t("密钥已导入"), 'ok') : ''}
      <span class="mono">${t("密钥 ID {0}", esc(keyId))}</span>
    </div>
    <p data-instructions>${t("选择可使用这把密钥签名的客户端。{0}", imported ? t("也可以跳过，稍后从密钥详情发布。") : '')}</p>
    <p class="muted">${t("私钥保留在密钥库中。新增授权会使对应凭据的旧会话绑定失效。")}</p>
    <div class="grant-list" role="group" aria-label="${t("客户端凭据")}"></div>
    <button class="btn" type="button" data-more hidden>${t("加载更多客户端")}</button>
    <p role="status" class="muted" data-progress></p>`, {
    submit: t("确认发布"),
    async onSubmit(values) {
      const selected = new Set(values.getAll('client'));
      if (submitted || loading || !selected.size) return false;
      submitted = true;
      more.hidden = true;
      close.textContent = t("关闭");
      submit.hidden = true;
      modal.querySelector('[data-instructions]').textContent = t("正在按顺序发布，请等待结果。");
      const targets = [];
      for (const [akId, row] of rows) {
        if (!selected.has(akId)) {
          row.remove();
          continue;
        }
        row.querySelector('input').remove();
        row.querySelector('[data-state]').textContent = t("等待发布");
        targets.push([akId, row]);
      }
      let confirmed = 0;
      let stopped = false;
      let processed = 0;
      list.scrollTop = 0;
      for (const [akId, row] of targets) {
        if (!modal.open) return false;
        const state = row.querySelector('[data-state]');
        state.textContent = t("发布中…");
        const outcome = stopped ? {message: t("未提交"), tone: 'warn'} : await grantKey(akId, keyId);
        if (!modal.open) return false;
        state.textContent = outcome.message;
        state.className = 'pill ' + outcome.tone;
        if (outcome.tone === 'ok') confirmed++;
        if (outcome.stop) stopped = true;
        progress.textContent = t("已处理 {0} / {1}", ++processed, targets.length);
      }
      modal.querySelector('[data-instructions]').textContent = t("发布结果");
      progress.textContent = t("已确认授权 {0} / {1}。", confirmed, targets.length) +
        (confirmed < targets.length ? t("请先核对客户端授权和审计，无需重新导入密钥。") : '');
      requestAnimationFrame(() => { if (modal.open) close.focus(); });
      return false;
    },
  });
  const list = modal.querySelector('.grant-list');
  const progress = modal.querySelector('[data-progress]');
  const close = modal.querySelector('footer .close');
  const submit = modal.querySelector('footer [type=submit]');
  const more = modal.querySelector('[data-more]');
  const rows = new Map();
  let cursor;
  let loading = false;
  let submitted = false;
  close.textContent = imported ? t("跳过") : t("取消");

  function updateSelection() {
    const count = list.querySelectorAll('input:checked').length;
    submit.disabled = loading || !count;
    submit.textContent = count ? t("确认发布（{0}）", count) : t("确认发布");
  }

  async function loadClients() {
    if (loading || submitted) return;
    loading = true;
    more.hidden = true;
    updateSelection();
    progress.textContent = t("正在加载客户端…");
    try {
      const page = await api('/client-credentials?limit=50' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''));
      if (!modal.open) return;
      for (const client of page.credentials) {
        if (rows.has(client.ak_id)) continue;
        const reason = grantRestriction(client, keyId);
        const env = {production: t("生产"), staging: t("预发"), development: t("开发")}[client.environment];
        const row = document.createElement('label');
        row.className = 'grant-client';
        row.innerHTML = `
          <input type="checkbox" name="client" value="${esc(client.ak_id)}" ${reason ? 'disabled' : ''}>
          <span class="grant-info">
            <strong>${esc(client.label)}</strong> · ${esc(env || client.environment)}
            <span class="mono muted">AK ID ${esc(client.ak_id)}</span>
            ${!reason && !client.scopes.includes('list_keys') ? `<span class="muted">${t("无列钥权限，SSH 无法自动列出此密钥")}</span>` : ''}
          </span>
          <span data-state class="muted">${esc(reason || t("可授权"))}</span>`;
        rows.set(client.ak_id, row);
        list.append(row);
      }
      cursor = page.next_cursor;
      more.hidden = !cursor;
      more.textContent = t("加载更多客户端");
      progress.textContent = !rows.size ? t("暂无客户端凭据。可稍后从密钥详情发布。") :
        !list.querySelector('input:enabled') ? t("当前列表没有可授权的客户端。") : '';
    } catch {
      if (!modal.open) return;
      progress.textContent = t("客户端列表加载失败。可稍后在客户端授权中手动添加密钥。");
      more.textContent = t("重新加载");
      more.hidden = false;
    } finally {
      loading = false;
      if (modal.open) updateSelection();
    }
  }

  list.onchange = updateSelection;
  more.onclick = loadClients;
  loadClients();
}

function viewPrivateKey(key) {
  dialog(t("查看私钥"), `
    ${details([[t("密钥 ID"), key.key_id], [t("指纹"), key.fingerprint]])}
    <p>${t("确认后将显示未加密的 OpenSSH 私钥，并记录本次查看。请确认当前设备和环境可信。")}</p>
    ${confirmPassphrase()}`, {
    transfer: 'key.private_view', submit: t("确认查看"),
    async onSubmit(form, modal) {
      const body = {key_id: key.key_id, passphrase: form.get('passphrase')};
      form.delete('passphrase');
      const bytes = await transferKey('key.private_view', body, modal);
      if (!(bytes instanceof Uint8Array)) throw new Error(t("未收到有效私钥，请核对审计。"));
      try {
        if (!modal.open || !modal.isConnected) return;
        if (bytes.length > maxPrivateBytes) throw new Error(t("私钥响应过大。"));
        const text = new TextDecoder().decode(bytes);
        if (!text.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----') ||
            !text.trimEnd().endsWith('-----END OPENSSH PRIVATE KEY-----')) {
          throw new Error(t("未收到有效私钥，请核对审计。"));
        }
        modal.close();
        displayPrivateKey(text);
      } finally {
        bytes.fill(0);
      }
    },
  });
}

function displayPrivateKey(text) {
  const modal = dialog(t("查看私钥"), `
    <p>${t("关闭后将清空显示。浏览器内存中的文本无法保证彻底擦除，复制后请自行清理系统剪贴板。")}</p>
    ${field(t("OpenSSH 私钥"), `<textarea ${privateAttrs} data-private-key rows="10" readonly></textarea>`)}
    <button type="button" class="btn" data-copy-private>${t("复制私钥")}</button>`, {transfer: 'key.private_view'});
  const output = modal.querySelector('[data-private-key]');
  output.value = text;
  modal.querySelector('[data-copy-private]').onclick = () => copy(output.value);
}

function deleteKey(key, reload) {
  dialog(t("永久删除密钥"), `
    ${details([[t("密钥 ID"), key.key_id], [t("注释"), key.comment], [t("指纹"), key.fingerprint]])}
    <p class="error">${t("删除后，所有客户端都将无法再使用此密钥签名。此操作无法撤销。")}</p>`, {
    submit: t("确认永久删除"), danger: true,
    async onSubmit() {
      await api(keyPath(key), { method: 'DELETE' });
      toast(t("密钥已删除"));
      reload();
    },
  });
}

function backup() {
  dialog(t("备份密钥库"), `
    <p>${t("备份包含库中全部密钥，不受列表筛选影响。请先验证当前解锁口令，再用新备份口令加密。请分开保管加密包和备份口令。")}</p>
    ${confirmPassphrase()}
    <p class="muted">${t("新备份{0}", esc(newPassphraseRule))}</p>
    ${field(t("新备份口令"), '<input name="backup_passphrase" type="password" autocomplete="new-password" required>')}
    ${field(t("确认备份口令"), '<input name="confirm" type="password" autocomplete="new-password" required>')}`, {
    transfer: 'backup', submit: t("下载加密备份"),
    async onSubmit(form, modal) {
      if (form.get('backup_passphrase') !== form.get('confirm')) throw new Error(t("两次输入的备份口令不一致。"));
      const pending = transferVault('backup', {
        passphrase: form.get('passphrase'),
        backup_passphrase: form.get('backup_passphrase'),
      }, modal);
      form.delete('passphrase');
      form.delete('backup_passphrase');
      form.delete('confirm');
      const bytes = await pending;
      let blob;
      try {
        if (!modal.open || !modal.isConnected) return;
        if (!(bytes instanceof Uint8Array) || String.fromCharCode(...bytes.subarray(0, 4)) !== 'SKVX') {
          throw new Error(t("未收到有效的加密包，请核对审计。"));
        }
        blob = new Blob([bytes], {type: 'application/octet-stream'});
      } finally {
        if (bytes instanceof Uint8Array) bytes.fill(0);
      }
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'vault-backup.skvx';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      toast(t("已请求下载加密包，请检查浏览器下载记录"));
    },
  });
}

function restore(reload) {
  const modal = dialog(t("从加密包恢复密钥"), `
    ${field(t("整库加密包（最大 32 MiB）"), '<input name="bundle" type="file" accept=".skvx" required>')}
    ${field(t("解密口令"), '<input name="passphrase" type="password" autocomplete="off" required>')}
    <p>${t("公钥相同的密钥会自动跳过，保留当前配置。若密钥 ID 或别名与其他密钥冲突，或密钥已吊销，整次恢复将失败。")}</p>
    <label><input type="checkbox" name="confirm" required> ${t("我确认只恢复当前库中缺少的密钥")}</label>`, {
    transfer: 'restore', submit: t("确认追加恢复"),
    async onSubmit(form, dialog) {
      if (!form.has('confirm')) throw new Error(t("请确认追加恢复。"));
      const result = await transferVault('restore', form.get('passphrase'), dialog, form.get('bundle'));
      if (!dialog.open || !dialog.isConnected) return;
      if (!Array.isArray(result?.key_ids) || result.restored !== result.key_ids.length) {
        throw new Error(t("恢复结果未知，请核对密钥列表和审计，切勿重复提交。"));
      }
      toast(result.restored === 0 ? t("备份中的密钥均已存在，无需恢复") : t("已追加恢复 {0} 把密钥", result.restored));
      reload();
    },
  });
  modal.querySelector('[name=bundle]').onchange = () => {
    modal.querySelector('[name=confirm]').checked = false;
  };
}

export function keys(root, params) {
  return list(root, params, {
    path: '/keys',
    filters: () => `
      ${field(t("注释"), `<input name="comment" placeholder="${t("包含关键词")}" maxlength="4096">`)}
      ${field(t("用途"), `<input name="purpose" placeholder="${t("精确匹配")}" maxlength="128">`)}
      ${field(t("算法"), select('algorithm', [['', t("全部算法")], ...algorithms]))}
      ${field(t("有效期"), select('expired', [['', t("全部")], ['false', t("未过期")], ['true', t("已过期")]]))}`,
    actions: () => `
      <button type="button" class="btn primary" data-generate>${t("生成密钥")}</button>
      <button type="button" class="btn" data-import disabled>${t("导入密钥")}</button>
      <button type="button" class="btn" data-backup>${t("备份密钥库")}</button>
      <button type="button" class="btn" data-restore>${t("恢复密钥库")}</button>`,
    render,
    onLocked(container, state, reload) {
      const button = root.querySelector('[data-import]');
      button.disabled = false;
      button.onclick = () => openVaultUnlock(state, reload);
      return renderVaultUnlock(container, state, reload);
    },
    bind(root, reload, data) {
      root.querySelector('[data-generate]').onclick = () => createKey(reload);
      const importButton = root.querySelector('[data-import]');
      importButton.disabled = !data;
      importButton.onclick = () => importKey(reload);
      const backupButton = root.querySelector('[data-backup]');
      backupButton.disabled = data?.summary.total === 0;
      backupButton.onclick = backup;
      root.querySelector('[data-restore]').onclick = () => restore(reload);
      if (!data) return;
      root.querySelectorAll('[data-detail]').forEach(button => {
        button.onclick = () => showKey(button, data.keys[button.dataset.detail], reload);
      });
      root.querySelectorAll('[data-notify]').forEach(button => {
        button.onclick = () => editNotification(data.keys[button.dataset.notify], reload);
      });
      root.querySelectorAll('[data-copy]').forEach(button => {
        button.onclick = () => copy(data.keys[button.dataset.copy].public_key);
      });
      root.querySelectorAll('[data-delete]').forEach(button => {
        button.onclick = () => deleteKey(data.keys[button.dataset.delete], reload);
      });
    },
  });
}
