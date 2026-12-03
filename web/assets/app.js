// Hufu shared control plane. All data comes from C9; no demo data or secret retrieval.
import { api, idPath } from './api.js';
import { initLayout, prefs, setTheme, setAccessibility } from './layout.js';
const $ = id => document.getElementById(id);
const state = { bootstrapUser: null, session: null, devices: [], pending: [], providers: [], policies: [], audit: [], credentials: [], kill: null, source: null, view: 'overview' };
const views = ['overview', 'devices', 'providers', 'audit', 'settings'];
const list = (data, key) => Array.isArray(data) ? data : Array.isArray(data?.[key]) ? data[key] : Array.isArray(data?.items) ? data.items : [];
const text = (id, value) => { if ($(id)) $(id).textContent = String(value ?? '—'); };
// Redact only values that actually look like credentials. A bare `Basic ` prefix
// also appears in ordinary UI copy (「Basic 认证用户名…」), and rewriting that to
// "[已脱敏]" hides the field's meaning from the operator.
const clean = value => String(value ?? '—').replace(
  /(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}|(?:token|password|secret|pat)=[A-Za-z0-9._~+/=-]{6,}/gi,
  '[已脱敏]');
function node(tag, className, content) { const el = document.createElement(tag); if (className) el.className = className; if (content !== undefined) el.textContent = clean(content); return el; }
function button(label, action, className = 'button subtle') { const el = node('button', className, label); el.type = 'button'; el.addEventListener('click', () => safely(action)); return el; }
function toast(message) { text('toast', message); $('toast').hidden = false; clearTimeout(toast.timer); toast.timer = setTimeout(() => $('toast').hidden = true, 5000); }
function errorMessage(error) { return error?.status || error?.message?.startsWith('服务端响应') || error?.message?.startsWith('缺少 CSRF') ? error.message : '操作未完成，请检查连接或输入后重试'; }
async function safely(fn) { try { return await fn(); } catch (error) { if (error.status === 401) showLogin(); toast(errorMessage(error)); } }
function empty(id, message) { $(id).replaceChildren(node('p', 'empty-state', message)); }
function badge(status) { const color = ['active', 'online', 'ALLOW', 'configured'].includes(status) ? 'ok' : ['revoked', 'DENY', 'ERROR'].includes(status) ? 'bad' : 'amber'; return node('span', 'pill ' + color, status); }
// C9 devices/credentials/providers use Unix seconds; AuditEvent.time and session.expiresAt use RFC3339.
// Numeric strings also arise when countdown timestamps round-trip through data-* attributes.
function timeMillis(value) {
  if (typeof value === 'number' || (typeof value === 'string' && /^\d+(?:\.\d+)?$/.test(value))) {
    const seconds = Number(value); return seconds > 0 && Number.isFinite(seconds) ? seconds * 1000 : NaN;
  }
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value) ? Date.parse(value) : NaN;
}
function date(value) { const d = new Date(timeMillis(value)); return Number.isNaN(d.valueOf()) ? '—' : d.toLocaleString('zh-CN'); }
function ttl(value) { const ms = timeMillis(value) - Date.now(); return Number.isFinite(ms) ? ms > 0 ? `${Math.ceil(ms / 1000)} 秒` : '已到期' : '—'; }
function expired(value) { const ms = timeMillis(value); return !Number.isFinite(ms) || ms <= Date.now(); }
function countdown(value) { const el = node('span', 'countdown', ttl(value)); el.dataset.expires = value ?? ''; return el; }
function updateCountdowns() { document.querySelectorAll('[data-expires]').forEach(el => { el.textContent = ttl(el.dataset.expires); const approve = el.parentElement.querySelector('.button.primary'); if (approve) approve.disabled = expired(el.dataset.expires); }); }
function row(title, detail, actions = [], mark = '◇') {
  const el = node('div', 'row'); const main = node('div', 'row-main'); main.append(node('div', 'row-title', title), node('div', 'row-sub', detail));
  const controls = node('div', 'row-actions'); controls.append(...actions); el.append(node('span', 'device-avatar', mark), main, controls); return el;
}
function field(name, label, { type = 'text', value = '', required = true, options, min, max } = {}) {
  const wrapper = node('label', 'modal-field', label); const input = node(options ? 'select' : 'input'); input.name = name;
  if (options) for (const [v, title] of options) { const option = node('option', '', title); option.value = v; input.append(option); }
  else { input.type = type; input.autocomplete = type === 'password' ? 'new-password' : 'off'; }
  input.value = value; input.required = required; if (min !== undefined) input.min = min; if (max !== undefined) input.max = max;
  wrapper.append(input); return wrapper;
}
function checkbox(name, label, checked = false) { const wrapper = node('label', 'check-option'); const input = node('input'); input.type = 'checkbox'; input.name = name; input.checked = checked; wrapper.append(input, document.createTextNode(label)); return wrapper; }
let priorFocus, modalSubmit, modalBusy = false;
function closeModal(force = false) { if (modalBusy && !force) return; $('modalForm').reset(); $('modalBody').replaceChildren(); $('modal').hidden = true; $('appMain').inert = false; modalSubmit = null; priorFocus?.focus(); }
function modal(title, fields, submit, label = '确认', danger = false) {
  priorFocus = document.activeElement; text('modalTitle', title); $('modalBody').replaceChildren(...fields); text('modalSubmit', label);
  $('modalSubmit').className = 'button ' + (danger ? 'danger' : 'primary'); $('modal').hidden = false; $('appMain').inert = true; modalSubmit = submit;
  $('modalBody').querySelector('input,select,button')?.focus();
}
function help(message) { return node('p', 'modal-help', message); }
async function recheck(form) {
  const input = form.elements.namedItem('admin_password');
  if (!input?.value) throw new Error('密码复核必填');
  const password = input.value; input.value = '';
  await api.request('/auth/step-up', { method: 'POST', body: { password } });
}
const passwordField = () => field('admin_password', '重新验证管理员密码', { type: 'password' });
function confirmAction(title, description, path, method = 'POST', body = {}, stepUp = false, after = refreshCurrent) {
  modal(title, [help(description), ...(stepUp ? [passwordField()] : [])], async form => {
    if (stepUp) await recheck(form);
    await api.request(path, { method, body }); await after(); toast('操作已完成');
  }, '确认操作', true);
}
async function optionalLoad(path, target, callback) {
  try { const data = await api.request(path); callback(data); }
  catch (error) { if (error.status === 401) { showLogin(); throw error; } empty(target, errorMessage(error)); }
}
function gateway(data) {
  const g = data?.gateway ?? data ?? {}; const tunnel = g.tunnel_address ?? g.tunnel_addr ?? g.tunnel ?? '—';
  const origin = g.admin_origin ?? g.admin_url ?? location.origin;
  // Confirmed runtime C9 projection: spki_fingerprint is tunnel mTLS; admin_spki_fingerprint is browser HTTPS.
  const pin = g.spki_fingerprint ?? ''; const adminPin = g.admin_spki_fingerprint ?? '';
  const ok = ['online', 'active', 'running', 'ready'].includes(g.status) || g.tunnel_online === true;
  text('gatewayStatus', ok ? '隧道运行中' : g.status ?? '状态未提供'); text('gatewayPort', tunnel); text('adminOrigin', origin);
  text('adminSpkiFingerprint', adminPin || '未提供'); text('spkiFingerprint', pin || '未提供'); text('aboutFingerprint', pin || '未提供'); text('sideGatewayState', ok ? '运行中' : '待确认');
  $('gatewayLed').className = 'led ' + (ok ? 'ok' : 'warn'); $('sideGateway').querySelector('.led').className = 'led ' + (ok ? 'ok' : 'warn');
  // Only accept a public SHA-256 pin and a host:port, so copied text cannot inject a shell command.
  const safePin = /^sha256:[a-f0-9]{64}$/i.test(pin);
  $('copyAdminSpki').disabled = !/^sha256:[a-f0-9]{64}$/i.test(adminPin);
  const safeHost = /^(?:[a-z0-9.-]+|\[[a-f0-9:]+\]):\d{1,5}$/i.test(tunnel);
  text('trustCommand', safePin && safeHost ? `hufu trust add --server ${tunnel} --pin ${pin}` : '');
  $('trustSnippet').hidden = !(safePin && safeHost); $('copyTrust').disabled = !(safePin && safeHost);
  // The access code is the one-command replacement for the trust+bind pair. It is
  // validated before display so a malformed value cannot be copied and pasted.
  const code = typeof g.access_code === 'string' ? g.access_code : '';
  const safeCode = /^HU1-[0-9A-Z-]{8,}$/.test(code);
  text('accessCode', safeCode ? code : '未提供');
  text('accessCommand', safeCode ? `hufu connect ${code}` : '');
  $('accessSnippet').hidden = !safeCode; $('copyAccessCode').disabled = !safeCode;
  // The QR encodes the same one-command value; it is fetched from the server so
  // the page never builds the image itself from a pinned string.
  const qr = $('accessQr');
  if (qr) {
    if (safeCode && !qr.dataset.loaded) {
      qr.dataset.loaded = '1'; qr.src = '/api/v1/access-code/qr';
      qr.addEventListener('error', () => { qr.dataset.loaded = ''; qr.hidden = true; }, { once: true });
    }
    qr.hidden = !safeCode;
    const row = $('accessQrRow'); if (row) row.hidden = !safeCode;
  }
  if ($('openAccessQr')) $('openAccessQr').disabled = !safeCode;
  text('networkOrigin', origin); text('networkTunnel', tunnel);
  const m = data?.metrics ?? data ?? {};
  for (const [id, keys] of Object.entries({ metricDevices: ['active_devices'], metricPending: ['pending_requests', 'pending_devices'], metricCredentials: ['active_credentials'], metricAllow: ['today_allow'], metricDeny: ['today_deny'] })) text(id, keys.map(k => m[k]).find(v => v !== undefined) ?? '—');
  text('overviewUpdated', '更新于 ' + new Date().toLocaleTimeString('zh-CN'));
}
function renderKill(data) {
  state.kill = typeof data?.enabled === 'boolean' ? data.enabled : typeof data?.kill_switch === 'boolean' ? data.kill_switch : null;
  $('killToggle').disabled = state.kill === null;
  text('killState', state.kill === null ? '状态未知' : state.kill ? '已开启 · 阻断中' : '已关闭');
  $('killState').className = 'pill ' + (state.kill ? 'bad' : 'ok');
  text('killToggle', state.kill ? '验证并解除熔断' : '开启紧急熔断');
  $('killBanner').hidden = !state.kill; document.body.classList.toggle('kill-active', state.kill === true);
}
function auditRows(id, events) {
  if (!events.length) return empty(id, '暂无符合条件的审计记录');
  $(id).replaceChildren(...events.map(event => {
    const item = node('details', 'call-item'); const summary = node('summary', 'call'); const main = node('span', 'call-main');
    main.append(node('span', 'call-title', event.kind ?? event.action ?? '审计事件'), node('span', 'call-meta', `${event.device_id ?? '—'} / ${event.provider_id ?? '—'}`));
    summary.append(node('i', 'call-kind ' + String(event.outcome ?? event.decision).toLowerCase()), main, badge(event.outcome ?? event.decision ?? '—'), node('span', 'call-time', date(event.time ?? event.created_at)));
    const detail = node('div', 'call-details');
    for (const [key, label] of [['id', '事件 ID'], ['correlation_id', '关联 ID'], ['resource', '资源'], ['reason', '原因'], ['latency_ms', '耗时 ms'], ['bytes_in', '接收字节'], ['bytes_out', '发送字节']]) if (event[key] !== undefined) detail.append(node('span', '', `${label}：${event[key]}`));
    item.append(summary, detail); return item;
  }));
}
async function loadOverview() {
  await Promise.all([
    optionalLoad('/overview', 'overviewActivity', data => { gateway(data); if (data?.recent_events) auditRows('overviewActivity', data.recent_events); }),
    optionalLoad('/kill-switch', 'killState', renderKill),
    optionalLoad('/audit?limit=6', 'overviewActivity', data => auditRows('overviewActivity', list(data, 'events'))),
  ]);
}
function renderDevices() {
  text('pendingCount', `${state.pending.length} 项`); text('sidePending', state.pending.length); $('sidePending').hidden = !state.pending.length;
  if (!state.pending.length) empty('pendingList', '暂无待审批绑定请求');
  else $('pendingList').replaceChildren(...state.pending.map(d => {
    const countdownEl = countdown(d.expires_at);
    const approve = button('审批', () => modal('审批设备绑定', [help(`主机：${d.hostname} · 指纹：${d.fingerprint}`), help('请通过带外渠道核对短码与指纹。审批不会创建任何资源授权。'), field('code', '8 位一次性短码', { value: state.approvalCode ?? '' })], async form => {
      const codeInput = form.elements.namedItem('code'); const code = codeInput.value.trim(); codeInput.value = '';
      if (!/^[a-z0-9]{8}$/i.test(code)) throw new Error('短码格式无效');
      await api.request(`/devices/${idPath(d.id)}/approve`, { method: 'POST', body: { code } });
      // The code is single-use; keeping it around would make the next approval
      // fail with a stale value the operator never typed.
      state.approvalCode = ''; $('enrollApproval').hidden = true;
      await loadDevices(); toast('设备已激活，当前默认无资源权限，请前往授权');
    }, '核对并批准'), 'button primary');
    approve.disabled = expired(d.expires_at);
    const item = row(d.hostname ?? d.id, `${d.os ?? '—'} / ${d.arch ?? '—'} · ${d.fingerprint ?? '—'} · 来源 IP ${d.source_ip ?? d.ip ?? '—'}`, [countdownEl, approve], '▤'); item.classList.add('device-row'); return item;
  }));
  const q = $('deviceSearch').value.toLowerCase(); const devices = state.devices.filter(d => `${d.hostname} ${d.name} ${d.fingerprint}`.toLowerCase().includes(q));
  if (!devices.length) return empty('deviceList', '暂无符合条件的设备');
  $('deviceList').replaceChildren(...devices.map(d => {
    const actions = [badge(d.status)];
    if (['active', 'paused', 'suspended'].includes(d.status)) {
      const action = d.status === 'active' ? 'pause' : 'resume';
      actions.push(button(action === 'pause' ? '暂停' : '恢复', () => confirmAction('确认设备状态变更', action === 'pause' ? '暂停会中断该设备的活跃连接。' : '恢复身份状态；资源访问仍由显式 ACL 控制。', `/devices/${idPath(d.id)}/${action}`, 'POST', {}, false, loadDevices)));
      actions.push(button('永久撤销', () => confirmAction('永久撤销设备', '撤销是终态，无法恢复；将中断连接并触发凭据回收。', `/devices/${idPath(d.id)}/revoke`, 'POST', {}, true, loadDevices)));
    }
    actions.push(button('配置 ACL', () => { navigate('providers'); innerTab('policies'); $('policyDeviceFilter').value = d.id; renderPolicies(); }));
    return row(d.name ?? d.hostname ?? d.id, `${d.hostname ?? '—'} · ${d.os ?? '—'}/${d.arch ?? '—'} · ${d.fingerprint ?? '—'} · 最近 ${date(d.last_seen_at)} · IP ${d.last_ip ?? d.ip ?? '—'}`, actions, '▤');
  }));
}
async function loadDevices() {
  await optionalLoad('/devices', 'deviceList', data => {
    // C9 v1.1 uses pending_bind_requests; retain older console payloads only as fallbacks.
    const all = list(data, 'devices'); state.pending = data?.pending_bind_requests ?? data?.pending ?? data?.pending_requests ?? all.filter(d => d.status === 'pending'); state.devices = all.filter(d => d.status !== 'pending'); renderDevices(); fillFilters();
  });
}
function fillSelect(id, values, label, all = true) {
  const select = $(id), previous = select.value; select.replaceChildren(); if (all) { const option = node('option', '', label); option.value = ''; select.append(option); }
  for (const value of values) { const option = node('option', '', value.name ?? value.hostname ?? value.id); option.value = value.id; select.append(option); } select.value = previous;
}
function fillFilters() { fillSelect('policyDeviceFilter', state.devices, '全部设备'); fillSelect('policyProviderFilter', state.providers, '全部上游'); }
function providerForm(provider) {
  const updating = !!provider;
  const fields = [help('凭据仅用于本次写入；保存后立即清空，服务端只返回配置状态。')];
  if (!updating) fields.push(field('name', '名称'), field('kind', '平台类型', { options: [['githubapp', 'GitHub App'], ['genericgit', 'Generic Git'], ['npm', 'npm Registry']] }), field('base_url', '固定 Base URL', { type: 'url' }));
  fields.push(...providerKindFields(provider), field('credential', updating ? '新 PAT / App 私钥（只写，可留空表示不变）' : 'PAT / App 私钥（只写）', { type: 'password', required: !updating }), passwordField());
  modal(updating ? '编辑上游' : '添加上游', fields, async form => {
    await recheck(form);
    const input = form.elements.namedItem('credential');
    const kind = updating ? provider.kind : form.elements.namedItem('kind').value;
    const config = providerConfigInput(kind, form);
    let credential = input.value; input.value = '';
    let base = provider?.base_url;
    if (!updating) {
      const origin = new URL(form.elements.namedItem('base_url').value);
      if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search || origin.hash || origin.pathname.replace(/\/+$/, '') !== '') throw new Error('上游 URL 必须是安全固定地址（仅协议+主机+端口）');
      base = origin.origin;
    }
    try {
      if (updating) {
        // Config and credential are independent decisions: a read-only operator
        // may fix the app profile without re-typing the private key, and a
        // credential swap must not silently rewrite repository bindings.
        await api.request(`/providers/${idPath(provider.id)}/config`, { method: 'PUT', body: { config } });
        if (credential) await api.request(`/providers/${idPath(provider.id)}/credentials`, { method: 'PUT', body: { credential } });
      } else {
        const body = { name: form.elements.namedItem('name').value, kind, base_url: base, config };
        if (credential) body.credential = credential;
        await api.request('/providers', { method: 'POST', body });
      }
    } finally { credential = ''; }
    await loadProviders(); toast(updating ? '已保存上游配置；凭据保持掩码状态' : '已添加上游；下一步请创建显式授权规则');
  }, '安全保存');
  const kindSelect = $('modalBody').querySelector('select[name="kind"]');
  kindSelect?.addEventListener('change', syncProviderKindFields);
  syncProviderKindFields();
}
function renderProviders() {
  if (!state.providers.length) return empty('providerList', '暂无上游，请先添加受管平台');
  $('providerList').replaceChildren(...state.providers.map(p => {
    const configured = p.credential_configured ?? p.configured;
    const providerStatus = p.status ?? (typeof p.enabled === 'boolean' ? p.enabled ? 'active' : 'disabled' : null);
    const status = node('span', 'pv-status'); status.append(node('i', 'led ' + (providerStatus === 'active' ? 'ok' : 'warn')), document.createTextNode(providerStatus === 'active' ? '启用' : providerStatus ?? '状态未提供'));
    const actions = [status, badge(configured ? 'configured' : '未配置'), button('替换凭据', () => providerForm(p)), button('轮换加密', () => confirmAction('轮换上游凭据加密', '服务端会用新的数据密钥与随机数重封当前已保存的凭据，凭据本身不变，也不会回显。用于密钥版本更替后的信封刷新。', `/providers/${idPath(p.id)}/rotate`, 'POST', {}, true, loadProviders)), button('删除', () => confirmAction('删除上游配置', '仍被策略或凭据引用的上游可能无法删除。审计记录会保留。', `/providers/${idPath(p.id)}`, 'DELETE', {}, true, loadProviders))];
    return row(p.name ?? p.id, `${p.kind ?? '—'} · ${p.base_url ?? '—'} · 凭据 ${configured ? '•••••• · 已配置' : '未配置'} · Token 到期 ${date(p.token_expires_at ?? p.expires_at)}`, actions);
  }));
}

// Provider profile fields depend on the platform kind. The server only accepts
// the documented non-secret keys, so the form never posts extra ones.
function providerKindFields(provider) {
  const kind = provider?.kind;
  const config = provider?.config ?? {};
  const wrap = node('div', 'provider-config');
  const github = node('fieldset', 'check-group');
  github.append(node('legend', '', 'GitHub App 配置'));
  github.append(field('app_id', 'App ID（数字）', { value: String(config.app_id ?? '') , required: false }),
    field('installation_id', 'Installation ID（数字）', { value: String(config.installation_id ?? config.installationId ?? ''), type: 'number', min: 1, required: false }),
    help('每行一个仓库映射：owner/repo=数字仓库 ID。数字 ID 是权威键，建好后不能改绑。'),
    repositoriesField(config.repositories ?? {}),
    field('api_base_url', 'API 地址（GitHub Enterprise 专用，可留空）', { value: config.api_base_url ?? '', required: false }));
  const git = node('fieldset', 'check-group');
  git.append(node('legend', '', 'Git 自建服务'));
  git.append(field('username', 'Basic 认证用户名（可留空，默认 x-access-token）', { value: config.username ?? '', required: false }));
  wrap.append(github, git);
  return [wrap];
}
// Toggle the visible config group after the modal exists in the DOM.
function syncProviderKindFields() {
  const body = $('modalBody');
  const kind = body.querySelector('select[name="kind"]')?.value ?? '';
  body.querySelectorAll('.provider-config > .check-group').forEach(group => {
    const legend = group.querySelector('legend')?.textContent ?? '';
    const wants = legend.includes('GitHub');
    group.hidden = (kind !== 'githubapp' && wants) || (kind === 'githubapp' && !wants);
  });
}
function repositoriesField(repositories) {
  const lines = Object.entries(repositories).map(([name, id]) => `${name}=${id}`).join('\n');
  const wrapper = node('label', 'modal-field', '仓库映射');
  const area = node('textarea'); area.name = 'repositories'; area.rows = 4; area.value = lines;
  area.placeholder = 'owner/repo=123456';
  wrapper.append(area); return wrapper;
}
function providerConfigInput(kind, form) {
  if (kind === 'genericgit') {
    const username = form.elements.namedItem('username')?.value.trim() ?? '';
    return username ? { username } : {};
  }
  if (kind !== 'githubapp') return {};
  const appId = form.elements.namedItem('app_id')?.value.trim() ?? '';
  const installation = Number(form.elements.namedItem('installation_id')?.value ?? 0);
  const raw = form.elements.namedItem('repositories')?.value ?? '';
  const repositories = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim(); if (!trimmed) continue;
    const match = trimmed.match(/^([^=\s]+)=([1-9]\d*)$/);
    if (!match) throw new Error('仓库映射格式无效：请使用 owner/repo=数字ID');
    if (repositories[match[1]] !== undefined) throw new Error('仓库映射重复：' + match[1]);
    repositories[match[1]] = Number(match[2]);
  }
  if (!appId || !/^[1-9]\d*$/.test(appId)) throw new Error('App ID 必须是正整数');
  if (!Number.isInteger(installation) || installation <= 0) throw new Error('Installation ID 必须是正整数');
  if (!Object.keys(repositories).length) throw new Error('至少登记一个仓库映射，否则短票直连无法签发');
  const config = { app_id: appId, installation_id: installation, repositories };
  const apiBase = form.elements.namedItem('api_base_url')?.value.trim();
  if (apiBase) config.api_base_url = apiBase;
  return config;
}
async function loadSessions() {
  try {
    const sessions = await api.request('/sessions');
    if (!Array.isArray(sessions) || !sessions.length) return empty('sessionList', '当前没有其它活跃会话');
    const items = sessions.map(s => {
      const label = `到期 ${date(s.expires_at)} · ${s.host_issued ? '桌面自动会话' : '密码登录会话'}`;
      const path = `/sessions/${idPath(s.id)}`;
      const action = () => confirmAction('强制登出该会话', '该会话及其 Cookie 立即失效；如非本人操作，请同时轮换管理员密码。', path, 'DELETE', {}, true, loadSessions);
      return row(s.username ?? '管理员会话', label, [button('强制登出', action)]);
    });
    $('sessionList').replaceChildren(...items);
  } catch (error) { empty('sessionList', errorMessage(error)); }
}

async function loadProviders() { await optionalLoad('/providers', 'providerList', data => { state.providers = list(data, 'providers'); renderProviders(); fillFilters(); }); }
function actionsOf(policy) { if (Array.isArray(policy.actions)) return policy.actions; try { return JSON.parse(policy.actions_json ?? '[]'); } catch { return []; } }
function policyForm(policy) {
  if (!state.devices.length || !state.providers.length) return toast('请先加载设备并配置上游');
  const actions = actionsOf(policy ?? {}); const columns = node('div', 'permission-columns');
  for (const [title, options] of [['读取 / 拉取', ['git:pull', 'npm:install']], ['写入 / 推送 / 发布', ['git:push', 'npm:publish']]]) {
    const group = node('fieldset', 'check-group'); group.append(node('legend', '', title)); const grid = node('div', 'permission-checks');
    for (const action of options) grid.append(checkbox(action, action, actions.includes(action))); group.append(grid); columns.append(group);
  }
  const fields = [field('device_id', '设备', { value: policy?.device_id ?? '', options: state.devices.map(d => [d.id, d.name ?? d.hostname ?? d.id]) }), field('provider_id', 'Provider', { value: policy?.provider_id ?? '', options: state.providers.map(p => [p.id, p.name ?? p.id]) }), field('resource_pattern', '规范化资源（owner/repo 或 @scope/*）', { value: policy?.resource_pattern ?? '' }), help('读取与写入严格独立，不自动勾选写权限。'), columns, field('route_mode', '路由模式', { value: policy?.route_mode ?? 'proxy', options: [['proxy', '受控代理 proxy'], ['short_token', '短票直连 short_token']] }), field('max_ttl_sec', '最大 TTL（秒）', { type: 'number', value: policy?.max_ttl_sec ?? 900, min: 1, max: 3600 }), checkbox('enabled', '启用此规则', policy ? !!policy.enabled : true)];
  modal(policy ? '编辑 ACL 规则' : '添加 ACL 规则', fields, async form => {
    const chosen = ['git:pull', 'npm:install', 'git:push', 'npm:publish'].filter(a => form.elements.namedItem(a).checked);
    if (!chosen.length) throw new Error('至少显式授权一个动作');
    const body = { device_id: form.elements.namedItem('device_id').value, provider_id: form.elements.namedItem('provider_id').value, resource_pattern: form.elements.namedItem('resource_pattern').value.trim(), actions: chosen, route_mode: form.elements.namedItem('route_mode').value, max_ttl_sec: Number(form.elements.namedItem('max_ttl_sec').value), enabled: form.elements.namedItem('enabled').checked };
    await api.request(policy ? `/policies/${idPath(policy.id)}` : '/policies', { method: policy ? 'PUT' : 'POST', body }); await loadPolicies(); toast('显式 ACL 已保存');
  }, '保存规则');
}
function renderPolicies() {
  const device = $('policyDeviceFilter').value, provider = $('policyProviderFilter').value;
  const policies = state.policies.filter(p => (!device || p.device_id === device) && (!provider || p.provider_id === provider));
  if (!policies.length) return empty('policyList', '暂无显式允许规则，默认拒绝所有资源访问');
  $('policyList').replaceChildren(...policies.map(p => {
    const chips = node('div', 'action-chips'); for (const a of actionsOf(p)) chips.append(node('span', 'action-chip ' + (/push|publish|write/.test(a) ? 'write' : ''), a));
    const item = row(p.resource_pattern, `${p.device_id} → ${p.provider_id} · ${p.route_mode} · max_ttl_sec=${p.max_ttl_sec}`, [badge(p.enabled ? 'active' : '停用'), button('编辑', () => policyForm(p)), button('删除', () => confirmAction('删除 ACL 规则', '删除后匹配该规则的资源访问将默认拒绝。', `/policies/${idPath(p.id)}`, 'DELETE', {}, false, loadPolicies))]); item.querySelector('.row-main').append(chips); return item;
  }));
}
async function loadPolicies() { await optionalLoad('/policies', 'policyList', data => { state.policies = list(data, 'policies'); renderPolicies(); }); }
function auditQuery() {
  const query = new URLSearchParams();
  for (const [id, key] of [['auditDecision', 'decision'], ['auditDevice', 'device_id'], ['auditProvider', 'provider_id'], ['auditFrom', 'from'], ['auditTo', 'to']]) {
    const value = $(id).value; if (value) query.set(key, ['from', 'to'].includes(key) ? new Date(value).toISOString() : value);
  }
  query.set('limit', '200'); return query.toString();
}
async function loadAudit() { await optionalLoad('/audit?' + auditQuery(), 'auditList', data => { state.audit = list(data, 'events'); auditRows('auditList', state.audit); }); }
async function loadCredentials() {
  await optionalLoad('/credentials', 'credentialList', data => {
    state.credentials = list(data, 'credentials');
    if (!state.credentials.length) return empty('credentialList', '暂无活跃短期凭据');
    $('credentialList').replaceChildren(...state.credentials.map(c => row(c.kind ?? c.type ?? 'short_token', `${c.device_id ?? '—'} → ${c.provider_id ?? '—'} · 重试 ${c.retry_count ?? 0} 次`, [badge(c.status), countdown(c.expires_at), ...(['revoke_pending', 'active'].includes(c.status) && c.revoke_supported !== false ? [button('重试撤销', () => confirmAction('手动重试撤销', '向服务端撤销队列发起重试，不返回任何短票或撤销句柄。', `/credentials/${idPath(c.id)}/retry-revoke`, 'POST', {}, true, loadCredentials))] : [])])));
  });
}
function openEvents() {
  if (state.source) return;
  // Retain this same EventSource on error: the browser reconnects and sends Last-Event-ID.
  const source = new EventSource('/api/v1/events'); state.source = source;
  source.onopen = () => { text('sseStatus', '● 实时连接'); $('sseStatus').classList.add('ok'); };
  source.onerror = () => { text('sseStatus', '○ 连接中断，自动重连…'); $('sseStatus').classList.remove('ok'); };
  source.addEventListener('audit', event => {
    try {
      const value = JSON.parse(event.data);
      if (!['id', 'time', 'kind', 'outcome'].every(key => typeof value[key] === 'string') || Object.keys(value).some(key => !['id', 'time', 'kind', 'outcome', 'correlation_id'].includes(key))) return;
      if (value.correlation_id !== undefined && typeof value.correlation_id !== 'string') return;
      if (event.lastEventId && event.lastEventId !== value.id) return;
      const filterActive = ['auditDecision', 'auditDevice', 'auditProvider', 'auditFrom', 'auditTo'].some(id => $(id).value);
      if (filterActive) { clearTimeout(openEvents.reload); openEvents.reload = setTimeout(() => safely(loadAudit), 250); return; }
      state.audit = [value, ...state.audit.filter(e => e.id !== value.id)].slice(0, 200); auditRows('auditList', state.audit);
      if (state.view === 'overview') auditRows('overviewActivity', state.audit.slice(0, 6));
    } catch { /* malformed events are discarded without logging payloads */ }
  });
}
function exportAudit(format) {
  // Fixed safe projection. Never export arbitrary server fields or credential records.
  const keys = ['id', 'time', 'kind', 'outcome', 'decision', 'device_id', 'provider_id', 'resource', 'reason'];
  const records = state.audit.map(e => Object.fromEntries(keys.map(k => [k, clean(e[k] ?? '')])));
  const csvCell = value => '"' + (/^[=+@\-\t\r]/.test(value) ? "'" : '') + value.replaceAll('"', '""') + '"';
  const value = format === 'json' ? JSON.stringify(records, null, 2) : [keys.join(','), ...records.map(r => keys.map(k => csvCell(r[k])).join(','))].join('\r\n');
  const url = URL.createObjectURL(new Blob([value], { type: format === 'json' ? 'application/json' : 'text/csv;charset=utf-8' }));
  const anchor = node('a'); anchor.href = url; anchor.download = `hufu-audit.${format}`; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function loadSettings() {
  await optionalLoad('/settings', 'sessionList', data => {
    const s = data ?? {}; const security = s.security ?? s;
    text('passkeyStatus', s.passkey?.enabled ? '已启用' : '未启用'); text('passkeyReason', s.passkey?.reason ?? '该能力尚未启用');
    text('totpStatus', security.totp_enabled ? '已绑定' : '未提供状态'); text('kekSource', security.kek_source ?? '服务端未提供来源状态');
    loadSessions();
    const passwordLogin = s.password_login ?? {};
    $('passwordLoginToggle').checked = passwordLogin.enabled === true;
    text('passwordLoginReason', passwordLogin.revealable === false
      ? '当前账号没有可查看的自动生成凭据；开关仍可配置，但关闭后将无法再读取密码'
      : (passwordLogin.desktop_hosted ? '桌面版默认无需密码即可进入；开启后下次启动需要密码与 TOTP' : 'Web 模式始终需要密码与 TOTP 登录；此处只影响桌面版'));
    text('aboutVersion', s.version ?? '未提供版本'); text('sideVersion', s.version ?? 'v0.1'); text('aboutLicense', s.license ?? '未提供许可信息');
    if (s.gateway) gateway({ gateway: s.gateway });
  });
  text('aboutMode', document.body.classList.contains('window') ? 'Windows 桌面模式' : 'Web 管理入口');
  $('highContrast').checked = prefs.get('contrast') === 'true'; $('reducedMotion').checked = prefs.get('motion') === 'true';
}
function showLogin() {
  state.session = null; state.source?.close(); state.source = null;
  state.devices = []; state.pending = []; state.providers = []; state.policies = []; state.audit = []; state.credentials = [];
  $('loginScreen').hidden = false; $('setupScreen').hidden = true; $('appMain').inert = true; $('logoutButton').hidden = true;
  text('apiStatus', '需要登录');
}
async function connect() {
  state.session = await api.request('/session'); $('loginScreen').hidden = true; $('appMain').inert = false; $('logoutButton').hidden = false;
  text('apiStatus', '● 已连接'); await refreshCurrent(); openEvents();
}
// Desktop-only passwordless entry. The server refuses this on the --web listener,
// so a refused call falls back to the normal login ceremony without any client
// side trust decision.
async function bootstrap() {
  await api.csrf();
  // A brand-new deployment has no administrator yet. The server answers this
  // only to a genuine loopback visitor, so a remote visitor cannot enter setup.
  try {
    const state = await api.request('/auth/bootstrap');
    if (state?.required === true) return showSetup(state.username ?? 'admin');
  } catch { /* older servers: fall through to the normal gate */ }
  // Always ask the server for the desktop bootstrap. The native host marker arrives
  // asynchronously (it is injected on the navigation-complete event, which may fire
  // after this module runs), so a client-side window check would race with it. The
  // server is the only judge: the --web listener refuses this call, and a refusal
  // simply falls through to the password login ceremony below.
  try { await api.request('/auth/desktop-session', { method: 'POST' }); } catch { /* not a desktop host, or password login is on */ }
  await connect();
}

// Setup is a one-shot, local-only ceremony. The TOTP seed is generated here with
// the browser's CSPRNG so the server never has to transmit a fresh secret to a
// display channel it is meant to protect.
function randomBase32(bytes = 20) {
  const raw = new Uint8Array(bytes); crypto.getRandomValues(raw);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const byte of raw) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}
function showSetup(username) {
  state.bootstrapUser = username;
  $('loginScreen').hidden = true; $('setupScreen').hidden = false; $('appMain').inert = true;
  const seed = $('setupSeed'); if (!seed.value) seed.value = randomBase32();
  text('apiStatus', '需要初始化'); $('setupToken').focus();
}
function setupBody() {
  const token = $('setupToken').value.trim();
  const password = $('setupPassword').value;
  const confirmation = $('setupPasswordConfirm').value;
  const seed = $('setupSeed').value.trim().toUpperCase().replace(/ /g, '');
  if (!token) throw new Error('请填写服务端打印的一次性引导码');
  if (password.length < 8) throw new Error('管理员密码至少 8 位');
  if (password !== password.trim()) throw new Error('密码首尾不能是空白字符');
  if (password !== confirmation) throw new Error('两次输入的密码不一致');
  if (!/^[A-Z2-7]{16,64}$/.test(seed)) throw new Error('TOTP 密钥格式无效');
  return { token, password, seed };
}

async function logout() { await api.request('/auth/logout', { method: 'POST', body: {} }); showLogin(); }
async function refreshCurrent() {
  if (!state.session) return;
  const loader = { overview: loadOverview, devices: loadDevices, providers: async () => { await Promise.all([loadProviders(), loadDevices()]); await loadPolicies(); }, audit: () => Promise.all([loadAudit(), loadCredentials()]), settings: loadSettings }[state.view];
  await loader();
}
function positionThumb() { const active = $('topNav').querySelector('button.on'); const thumb = $('topNav').querySelector('.thumb'); if (active) { thumb.style.left = active.offsetLeft + 'px'; thumb.style.width = active.offsetWidth + 'px'; } }
function navigate(view) {
  if (!views.includes(view)) view = 'overview'; state.view = view;
  for (const v of views) $('view-' + v).hidden = v !== view;
  document.querySelectorAll('[data-view]').forEach(b => { const active = b.dataset.view === view; b.classList.toggle('on', active); if (active) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
  if (location.hash !== '#' + view) history.replaceState(null, '', '#' + view);
  positionThumb(); safely(refreshCurrent);
}
function innerTab(tab) { for (const v of ['providers', 'policies']) { $(v + 'Panel').hidden = v !== tab; $(v + 'Tab').setAttribute('aria-selected', String(v === tab)); } }
initLayout();
document.querySelectorAll('[data-view],[data-navigate]').forEach(b => b.addEventListener('click', () => navigate(b.dataset.view ?? b.dataset.navigate)));
window.addEventListener('hashchange', () => navigate(location.hash.slice(1))); window.addEventListener('resize', positionThumb);
document.querySelectorAll('[data-inner]').forEach(b => b.addEventListener('click', () => innerTab(b.dataset.inner)));
document.querySelectorAll('[data-setting]').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('[data-setting]').forEach(t => t.setAttribute('aria-selected', String(t === b)));
  document.querySelectorAll('.settings-panel').forEach(panel => panel.hidden = panel.id !== 'settings-' + b.dataset.setting);
}));
document.querySelectorAll('[data-theme-choice]').forEach(b => b.addEventListener('click', () => setTheme(b.dataset.themeChoice)));
$('themeQuick').addEventListener('click', () => { const choices = ['system', 'light', 'dark']; setTheme(choices[(choices.indexOf(prefs.get('theme', 'system')) + 1) % 3]); });
$('highContrast').addEventListener('change', e => setAccessibility('contrast', e.target.checked));
$('reducedMotion').addEventListener('change', e => setAccessibility('motion', e.target.checked));
$('sideGateway').addEventListener('click', () => navigate('overview'));
$('copyTrust').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('trustCommand').textContent); toast('已复制公钥信任命令'); }));
$('copyAccessCode').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('accessCommand').textContent); toast('已复制接入命令'); }));
// One-click local enrollment. Only the native desktop host implements this, so
// the button stays disabled in a browser where no host can run the CLI.
if (typeof window.chrome?.webview?.postMessage === 'function') { $('enrollLocal').disabled = false; $('chooseCli').disabled = false; }
// The operator can point the desktop at a CLI installed elsewhere; the host opens
// the file dialog and validates the selection, so the page never supplies a path.
$('chooseCli').addEventListener('click', () => {
  window.chrome.webview.postMessage('hufu:cli:choose');
  const state = $('cliPathState'); state.hidden = false; text('cliPathState', '正在打开文件对话框…');
});
window.addEventListener('hufu:cli-path', event => {
  const detail = event?.detail;
  if (!detail || typeof detail !== 'object') return;
  const state = $('cliPathState'); state.hidden = false;
  if (typeof detail.path === 'string' && detail.path) {
    text('cliPathState', '当前 CLI：' + detail.path);
    toast(typeof detail.message === 'string' && detail.message ? detail.message : '已保存 CLI 路径');
  } else {
    text('cliPathState', typeof detail.message === 'string' ? detail.message : '未选择');
  }
});
$('enrollLocal').addEventListener('click', () => {
  const code = $('accessCode').textContent;
  if (!/^HU1-[0-9A-Z-]{8,}$/.test(code)) return;
  window.chrome.webview.postMessage('hufu:enroll:' + code);
  const status = $('enrollStatus'); status.hidden = false; text('enrollStatus', '正在本机接入…');
});
// The desktop host dispatches this after the CLI finishes, so the window shows
// the real outcome instead of an optimistic message.
window.addEventListener('hufu:enroll-result', event => {
  const result = event?.detail;
  if (!result || typeof result !== 'object') return;
  const status = $('enrollStatus'); status.hidden = false;
  const code = typeof result.approvalCode === 'string' && /^[0-9]{8}$/.test(result.approvalCode) ? result.approvalCode : '';
  // The approval code exists only in the CLI's output (the server keeps a hash),
  // so without showing it here the operator would have to hunt for a terminal.
  text('enrollStatus', (typeof result.message === 'string' ? result.message : '接入完成') + (code ? `（短码 ${code}）` : ''));
  if (code) {
    $('enrollApproval').hidden = false; text('enrollApprovalCode', code);
    // Refresh the queue and hand the operator straight to the approval form.
    state.approvalCode = code;
    if (state.view !== 'devices') navigate('devices'); else safely(loadDevices);
    toast('已在本机发起接入；短码已填入，请核对主机名后批准');
  } else if (result.ok) {
    toast('已在本机发起接入，请在设备页批准该请求');
  }
});
$('copyAdminSpki').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('adminSpkiFingerprint').textContent); toast('已复制管理入口证书指纹'); }));
$('killToggle').addEventListener('click', () => confirmAction(state.kill ? '确认解除全局熔断' : '确认开启全局熔断', state.kill ? '解除后新授权和代理请求将恢复，仍需满足设备状态和显式 ACL。' : '将立即阻断所有新授权并中断活跃代理流。管理入口保持可用。', '/kill-switch', 'PUT', { enabled: !state.kill }, true, loadOverview));
$('refreshDevices').addEventListener('click', () => safely(loadDevices)); $('deviceSearch').addEventListener('input', renderDevices);
$('addProvider').addEventListener('click', () => providerForm()); $('addPolicy').addEventListener('click', () => policyForm());
for (const id of ['policyDeviceFilter', 'policyProviderFilter']) $(id).addEventListener('change', renderPolicies);
$('applyAuditFilters').addEventListener('click', () => safely(loadAudit)); $('refreshCredentials').addEventListener('click', () => safely(loadCredentials));
$('exportAuditJSON').addEventListener('click', () => exportAudit('json')); $('exportAuditCSV').addEventListener('click', () => exportAudit('csv'));
$('logoutButton').addEventListener('click', () => safely(logout));
$('setupForm').addEventListener('submit', async event => {
  event.preventDefault();
  const submit = $('setupSubmit'); submit.disabled = true;
  let body;
  try { body = setupBody(); } catch (error) { toast(error.message); submit.disabled = false; return; }
  try {
    const created = await api.request('/auth/bootstrap', { method: 'POST', body });
    // The seed stays in the field so the operator can copy it; the password does not.
    $('setupPassword').value = ''; $('setupPasswordConfirm').value = ''; $('setupToken').value = '';
    await navigator.clipboard?.writeText(body.seed).catch(() => {});
    text('setupMessage', `管理员 ${created?.username ?? 'admin'} 已创建。请先用认证器核对新密钥，再用密码 + TOTP 登录。`);
    toast('初始化完成；请立即把 TOTP 密钥加入认证器');
    $('setupScreen').hidden = true; $('loginScreen').hidden = false;
    $('loginUsername').value = created?.username ?? 'admin'; $('loginPassword').focus();
  } catch (error) { text('setupMessage', errorMessage(error)); }
  finally { body && (body.password = ''); submit.disabled = false; }
});
$('loginForm').addEventListener('submit', async event => {
  event.preventDefault(); const form = event.currentTarget; const submit = form.querySelector('button'); submit.disabled = true;
  const body = { username: $('loginUsername').value, password: $('loginPassword').value, totp: $('loginTotp').value };
  $('loginPassword').value = ''; $('loginTotp').value = '';
  try { await api.request('/auth/login', { method: 'POST', body }); await connect(); text('loginMessage', ''); }
  catch (error) { text('loginMessage', errorMessage(error)); }
  finally { body.password = ''; body.totp = ''; submit.disabled = false; }
});
$('passkeyLogin').addEventListener('click', () => safely(async () => {
  if (!window.PublicKeyCredential) return toast('当前环境不支持 Passkey');
  const begin = await api.request('/auth/passkey/begin', { method: 'POST', body: { username: $('loginUsername').value } });
  const decode = v => Uint8Array.from(atob(v.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
  const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  const options = begin.publicKey ?? begin.public_key ?? begin;
  options.challenge = decode(options.challenge); for (const c of options.allowCredentials ?? []) c.id = decode(c.id);
  const credential = await navigator.credentials.get({ publicKey: options }); if (!credential) return;
  await api.request('/auth/passkey/finish', { method: 'POST', body: { id: credential.id, rawId: encode(credential.rawId), type: credential.type, response: { authenticatorData: encode(credential.response.authenticatorData), clientDataJSON: encode(credential.response.clientDataJSON), signature: encode(credential.response.signature), userHandle: credential.response.userHandle ? encode(credential.response.userHandle) : null }, clientExtensionResults: credential.getClientExtensionResults() } });
  await connect();
}));
$('passwordLoginToggle').addEventListener('change', event => {
  const wanted = event.target.checked;
  // The switch is a credential decision: it needs a fresh step-up in both
  // directions, so it goes through the shared confirmation modal.
  confirmAction(wanted ? '开启「需要密码登录」' : '关闭「需要密码登录」',
    wanted ? '下次桌面版启动将要求输入管理员密码与 TOTP；当前会话不受影响。' : '桌面版将不再要求密码即可进入控制台；Web 模式仍然需要登录。',
    '/auth/password-login', 'PUT', { enabled: wanted }, true, loadSettings).catch(() => { event.target.checked = !wanted; });
});
$('revealCredentials').addEventListener('click', () => safely(async () => {
  // The server decides which proof it accepts: an explicit password here, or the
  // desktop bootstrap session while password login is still off. No client-side
  // trust decision is involved.
  const result = await api.request('/auth/password/reveal', { method: 'POST', body: {} });
  text('credentialPassword', result.password ?? '—'); text('credentialTotp', result.totp_seed ?? '—');
  $('credentialPanel').hidden = false; toast('已显示自动生成的登录凭据；请立即保存到可信位置');
}));
$('copyCredentialPassword').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('credentialPassword').textContent); toast('已复制密码'); }));
$('copyCredentialTotp').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('credentialTotp').textContent); toast('已复制 TOTP 种子'); }));
$('adminAuthForm').addEventListener('submit', event => {
  event.preventDefault();
  const form = event.currentTarget;
  const input = $('newAdminPassword');
  const password = input.value; input.value = '';
  if (!password) return toast('请填写新密码');
  // Rotating the password invalidates every session issued against the old one,
  // including this one, so the operator is told to sign in again afterwards.
  // `safely` already routes failures to the toast and re-shows login on 401, so
  // the flow below must not swallow a second error by re-running the success path.
  safely(async () => {
    await recheck(form);
    await api.request('/settings/auth', { method: 'PUT', body: { password } });
    toast('管理员密码已更新；原有会话已失效，请使用新密码重新登录');
    setTimeout(showLogin, 400);
  });
});
function totpRotateForm() {
  modal('轮换 TOTP 绑定', [help('请先在认证器中新建条目并输入它显示的密钥；保存后请立即验证一次新动态码。服务端只保存加密后的种子，不会回显。'), field('totp_seed', '新的 TOTP 密钥（Base32）'), passwordField()], async form => {
    await recheck(form);
    await api.request('/settings/auth', { method: 'PUT', body: { totp_seed: form.elements.namedItem('totp_seed').value.trim() } });
    toast('TOTP 已轮换；原有会话已失效，请用新动态码重新登录');
    setTimeout(showLogin, 400);
  }, '保存并轮换', true);
}
for (const id of ['manageTotp', 'managePasskey']) $(id).addEventListener('click', () => {
  if (id === 'manageTotp') return totpRotateForm();
  toast('该能力尚未启用；请使用已配置的安全认证方式');
});
$('modalClose').addEventListener('click', () => closeModal()); document.querySelectorAll('[data-modal-close]').forEach(b => b.addEventListener('click', () => closeModal()));
$('modalForm').addEventListener('submit', async event => {
  event.preventDefault(); if (modalBusy || !modalSubmit) return; modalBusy = true; $('modalSubmit').disabled = true;
  try { await modalSubmit(event.currentTarget); closeModal(true); }
  catch (error) { toast(errorMessage(error)); }
  finally { $('modalBody').querySelectorAll('input[type=password]').forEach(input => input.value = ''); modalBusy = false; $('modalSubmit').disabled = false; }
});
document.addEventListener('keydown', event => {
  if ($('modal').hidden) return;
  if (event.key === 'Escape') closeModal();
  if (event.key === 'Tab') { const focusable = [...$('modal').querySelectorAll('button:not(:disabled),input,select,textarea')]; const first = focusable[0], last = focusable.at(-1); if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); } else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); } }
});
setInterval(updateCountdowns, 1000);
window.addEventListener('pagehide', () => state.source?.close());
navigate(location.hash.slice(1));
safely(bootstrap);
