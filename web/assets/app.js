// Hufu shared control plane. All data comes from C9; no demo data or secret retrieval.
import { api, idPath } from './api.js';
import { initLayout, prefs, setTheme, setAccessibility } from './layout.js';
const $ = id => document.getElementById(id);
const state = { session: null, devices: [], pending: [], providers: [], policies: [], audit: [], credentials: [], kill: null, source: null, view: 'overview' };
const views = ['overview', 'devices', 'providers', 'audit', 'settings'];
const list = (data, key) => Array.isArray(data) ? data : Array.isArray(data?.[key]) ? data[key] : Array.isArray(data?.items) ? data.items : [];
const text = (id, value) => { if ($(id)) $(id).textContent = String(value ?? '—'); };
const clean = value => String(value ?? '—').replace(/\b(Bearer|Basic)\s+\S+|(?:token|password|secret)=\S+/gi, '[已脱敏]');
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
    const approve = button('审批', () => modal('审批设备绑定', [help(`主机：${d.hostname} · 指纹：${d.fingerprint}`), help('请通过带外渠道核对短码与指纹。审批不会创建任何资源授权。'), field('code', '8 位一次性短码')], async form => {
      const codeInput = form.elements.namedItem('code'); const code = codeInput.value.trim(); codeInput.value = '';
      if (!/^[a-z0-9]{8}$/i.test(code)) throw new Error('短码格式无效');
      await api.request(`/devices/${idPath(d.id)}/approve`, { method: 'POST', body: { code } }); await loadDevices(); toast('设备已激活，当前默认无资源权限，请前往授权');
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
  fields.push(field('credential', 'PAT / App 私钥（只写）', { type: 'password' }), passwordField());
  modal(updating ? '替换上游凭据' : '添加上游', fields, async form => {
    await recheck(form);
    const input = form.elements.namedItem('credential');
    const body = { credential: input.value }; input.value = '';
    if (!updating) {
      body.name = form.elements.namedItem('name').value; body.kind = form.elements.namedItem('kind').value;
      const origin = new URL(form.elements.namedItem('base_url').value);
      if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search || origin.hash) throw new Error('上游 URL 必须是安全固定地址');
      body.base_url = origin.href;
    }
    try { await api.request(updating ? `/providers/${idPath(provider.id)}/credentials` : '/providers', { method: updating ? 'PUT' : 'POST', body }); }
    finally { body.credential = ''; }
    await loadProviders(); toast('已保存，凭据仅显示掩码状态');
  }, '安全保存');
}
function renderProviders() {
  if (!state.providers.length) return empty('providerList', '暂无上游，请先添加受管平台');
  $('providerList').replaceChildren(...state.providers.map(p => {
    const configured = p.credential_configured ?? p.configured;
    const providerStatus = p.status ?? (typeof p.enabled === 'boolean' ? p.enabled ? 'active' : 'disabled' : null);
    const status = node('span', 'pv-status'); status.append(node('i', 'led ' + (providerStatus === 'active' ? 'ok' : 'warn')), document.createTextNode(providerStatus === 'active' ? '启用' : providerStatus ?? '状态未提供'));
    const actions = [status, badge(configured ? 'configured' : '未配置'), button('替换凭据', () => providerForm(p)), button('轮换', () => toast('凭据轮换在当前版本尚未启用；请使用「替换凭据」更新上游凭据')), button('删除', () => confirmAction('删除上游配置', '仍被策略或凭据引用的上游可能无法删除。审计记录会保留。', `/providers/${idPath(p.id)}`, 'DELETE', {}, true, loadProviders))];
    return row(p.name ?? p.id, `${p.kind ?? '—'} · ${p.base_url ?? '—'} · 凭据 ${configured ? '•••••• · 已配置' : '未配置'} · Token 到期 ${date(p.token_expires_at ?? p.expires_at)}`, actions);
  }));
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
    const sessions = Array.isArray(security.sessions) ? security.sessions : state.session ? [state.session] : [];
    if (!sessions.length) empty('sessionList', '未提供会话列表');
    else $('sessionList').replaceChildren(...sessions.map(s => row(s.username ?? '管理员会话', `到期 ${date(s.expires_at ?? s.expiresAt)} · ${s.ip ?? '当前安全会话'}`, [button(s.current === false ? '强制登出未启用' : '退出当前会话', s.current === false ? () => toast('该能力尚未启用') : logout)])));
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
  $('loginScreen').hidden = false; $('appMain').inert = true; $('logoutButton').hidden = true;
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
  // Always ask the server for the desktop bootstrap. The native host marker arrives
  // asynchronously (it is injected on the navigation-complete event, which may fire
  // after this module runs), so a client-side window check would race with it. The
  // server is the only judge: the --web listener refuses this call, and a refusal
  // simply falls through to the password login ceremony below.
  try { await api.request('/auth/desktop-session', { method: 'POST' }); } catch { /* not a desktop host, or password login is on */ }
  await connect();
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
  text('enrollStatus', typeof result.message === 'string' ? result.message : '接入完成');
  if (result.ok) toast('已在本机发起接入，请在设备页批准该请求');
});
$('copyAdminSpki').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('adminSpkiFingerprint').textContent); toast('已复制管理入口证书指纹'); }));
$('killToggle').addEventListener('click', () => confirmAction(state.kill ? '确认解除全局熔断' : '确认开启全局熔断', state.kill ? '解除后新授权和代理请求将恢复，仍需满足设备状态和显式 ACL。' : '将立即阻断所有新授权并中断活跃代理流。管理入口保持可用。', '/kill-switch', 'PUT', { enabled: !state.kill }, true, loadOverview));
$('refreshDevices').addEventListener('click', () => safely(loadDevices)); $('deviceSearch').addEventListener('input', renderDevices);
$('addProvider').addEventListener('click', () => providerForm()); $('addPolicy').addEventListener('click', () => policyForm());
for (const id of ['policyDeviceFilter', 'policyProviderFilter']) $(id).addEventListener('change', renderPolicies);
$('applyAuditFilters').addEventListener('click', () => safely(loadAudit)); $('refreshCredentials').addEventListener('click', () => safely(loadCredentials));
$('exportAuditJSON').addEventListener('click', () => exportAudit('json')); $('exportAuditCSV').addEventListener('click', () => exportAudit('csv'));
$('logoutButton').addEventListener('click', () => safely(logout));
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
  event.preventDefault(); $('newAdminPassword').value = '';
  toast('在线修改管理员密码在当前版本尚未启用，本次未做任何修改');
});
for (const id of ['manageTotp', 'managePasskey']) $(id).addEventListener('click', () => toast('该能力尚未启用；请使用已配置的安全认证方式'));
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
