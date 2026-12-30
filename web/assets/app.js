// Hufu shared control plane. All data comes from C9; no demo data or secret retrieval.
import { api, idPath } from './api.js';
import { createResourcePicker } from './resource-picker.js';
import { createNotices } from './notices.js';
import { policyOptions, policySelection } from './policy-options.js';
import { providerFields, providerConfig, ociUsername, modelProviderOrigin, basicRegistryCredentials, githubRepositories } from './provider-options.js';
import { wizardGuide } from './provider-wizard-data.js';
import { bindTabKeys, syncTabStops } from './accessible-tabs.js';
import { initLayout, prefs, setTheme, setAccessibility } from './layout.js';
import './select-motion.js';
const $ = id => document.getElementById(id);
const state = { bootstrapUser: null, session: null, initialCredentialsSaved: false, devices: [], pending: [], providers: [], policies: [], audit: [], credentials: [], kill: null, homePending: null, homeGateway: null, homeDevices: null, source: null, view: 'overview' };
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
const notices = createNotices({ document });
function toast(message) { notices.show(clean(message)); }
class FormInputError extends Error {}
function errorMessage(error) { return error instanceof FormInputError || error?.status || error?.message?.startsWith('服务端响应') || error?.message?.startsWith('缺少 CSRF') ? error.message : '操作未完成，请检查连接或输入后重试'; }
async function safely(fn) {
  try { return await fn(); }
  catch (error) {
    const expiredSession = error?.status === 401 && Boolean(state.session);
    if (error?.status === 401) showLogin();
    if (error?.status !== 401 || expiredSession) toast(errorMessage(error));
  }
}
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
function updateCountdowns() { document.querySelectorAll('[data-expires]').forEach(el => { el.textContent = ttl(el.dataset.expires); const approve = el.closest('.device-pending')?.querySelector('.button.primary') ?? el.parentElement.querySelector('.button.primary'); if (approve) approve.disabled = expired(el.dataset.expires); }); }
function row(title, detail, actions = [], mark = '◇') {
  const el = node('div', 'row'); const main = node('div', 'row-main'); main.append(node('div', 'row-title', title), node('div', 'row-sub', detail));
  const controls = node('div', 'row-actions'); controls.append(...actions); el.append(node('span', 'device-avatar', mark), main, controls); return el;
}
function field(name, label, { type = 'text', value = '', required = true, options, min, max } = {}) {
  const wrapper = node('label', 'modal-field', label); const input = node(options ? 'select' : type === 'textarea' ? 'textarea' : 'input'); input.name = name;
  if (options) for (const [v, title] of options) { const option = node('option', '', title); option.value = v; input.append(option); }
  else { if (type !== 'textarea') input.type = type; input.autocomplete = type === 'password' ? 'new-password' : 'off'; }
  input.value = value; input.required = required; if (min !== undefined) input.min = min; if (max !== undefined) input.max = max;
  wrapper.append(input); return wrapper;
}
function checkbox(name, label, checked = false) { const wrapper = node('label', 'check-option'); const input = node('input'); input.type = 'checkbox'; input.name = name; input.checked = checked; wrapper.append(input, document.createTextNode(label)); return wrapper; }
let priorFocus, modalSubmit, modalBusy = false;
function closeModal(force = false) {
  const layer = $('modal');
  if (layer.hidden || (modalBusy && !force)) return;
  // Only the empty frame and its backdrop may remain for the exit fade.
  const frame = layer.querySelector('.dialog');
  frame.style.blockSize = frame.offsetHeight + 'px';
  layer.inert = true;
  $('modalForm').reset(); $('modalBody').replaceChildren();
  $('modalError').hidden = true; text('modalError', '');
  layer.hidden = true; $('appMain').inert = false; modalSubmit = null;
  priorFocus?.focus(); priorFocus = null;
}
function modal(title, fields, submit, label = '确认', danger = false, eyebrow = 'CONFIRM ACTION') {
  const layer = $('modal');
  $('providerWizardBack').hidden = true; $('providerWizardBack').onclick = null;
  $('providerWizardContinue').hidden = true; $('providerWizardContinue').onclick = null;
  $('modalSubmit').hidden = false;
  if (layer.hidden) priorFocus = document.activeElement;
  layer.querySelector('.dialog').style.removeProperty('block-size');
  $('modalError').hidden = true; text('modalError',''); text('modalTitle', title); text('modalEyebrow', eyebrow); $('modalBody').replaceChildren(...fields); text('modalSubmit', label);
  $('modalSubmit').className = 'button ' + (danger ? 'danger' : 'primary');
  layer.hidden = false; layer.inert = false; $('appMain').inert = true; modalSubmit = submit;
  ($('modalBody').querySelector('input,select,textarea,button') ?? $('modalClose')).focus();
}
function help(message) { return node('p', 'modal-help', message); }
class StepUpPrompt extends Error {}
function promptStepUp(input) {
  const wrapper = input.closest('label');
  if (wrapper) wrapper.hidden = false;
  input.disabled = false;
  input.required = true;
  input.focus();
  input.scrollIntoView({block:'nearest'});
}
async function recheck(form) {
  const input = form.elements.namedItem('admin_password');
  if (!input) throw new Error('密码复核表单缺失');
  if (input.dataset.freshStepUp !== 'true' && !input.value) {
    // The server alone owns the window. Ask at final submit, not when the
    // dialog opens, so another tab/logout/expiry cannot leave a stale bypass.
    const session = await api.request('/session');
    if (Number.isInteger(session.stepUpRemainingMs) && session.stepUpRemainingMs > 500) return;
    promptStepUp(input);
    throw new StepUpPrompt();
  }
  if (!input.value) { promptStepUp(input); throw new StepUpPrompt(); }
  const password = input.value; input.value = '';
  await api.request('/auth/step-up', { method: 'POST', body: { password } });
}
function passwordField({fresh = false} = {}) {
  const wrapper = field('admin_password', fresh
    ? '虎符管理员登录密钥（本次单独确认）'
    : '请输入虎符管理员登录密钥，确认后 5 分钟内不用再输入', { type: 'password', required:fresh });
  const input = wrapper.querySelector('input');
  input.dataset.freshStepUp = String(fresh);
  wrapper.hidden = !fresh;
  input.disabled = !fresh;
  return wrapper;
}
function confirmAction(title, description, path, method = 'POST', body = {}, stepUp = false, after = refreshCurrent, fresh = false) {
  modal(title, [help(description), ...(stepUp ? [passwordField({fresh})] : [])], async form => {
    if (stepUp) await recheck(form);
    let pending = false;
    try { await api.request(path, { method, body }); }
    catch (error) { if (!error?.stateCommittedEffectPending) throw error; pending = true; }
    try { if (await after() === false) throw new FormInputError('状态回读未完成'); }
    catch (error) {
      if (error?.status === 401) { showLogin(); return; }
      toast(pending ? '状态已提交，回收待处理；状态回读失败，请刷新核对。' : '操作已受理；状态回读失败，请刷新核对。');
      return;
    }
    toast(pending ? '状态已提交，回收待处理；请在列表中查看最新状态。' : '操作已完成');
  }, '确认操作', true);
}
async function optionalLoad(path, target, callback, onFailure) {
  try { const data = await api.request(path); callback(data); }
  catch (error) { if (error.status === 401) throw error; if (onFailure) onFailure(error); else empty(target, errorMessage(error)); }
}
// Load complete management collections through bounded server pages. Selectors and
// local searches must see the same full collection, not just its first page.
async function loadCollection(path, key) {
  let offset = 0, first, rows = [];
  const ids = new Set();
  for (;;) {
    const page = await api.request(path, {query:{limit:100, offset}});
    if (first === undefined) first = page;
    const values = list(page,key);
    if (!Array.isArray(page) && Object.hasOwn(page ?? {}, 'next_offset')) {
      for (const value of values) {
        if (!value?.id || ids.has(value.id)) throw new FormInputError('列表在读取时发生变化，请刷新后重试。');
        ids.add(value.id); rows.push(value);
      }
      if (page.next_offset === null) return {...first,[key]:rows};
      if (!Number.isSafeInteger(page.next_offset) || page.next_offset <= offset || !values.length) throw new FormInputError('服务端分页响应异常，请重试。');
      offset = page.next_offset;
    } else if (offset === 0) return page;
    else throw new FormInputError('服务端分页响应不完整，请重试。');
  }
}
async function optionalCollection(path,key,target,callback,onFailure) {
  try { callback(await loadCollection(path,key)); return true; }
  catch(error) { if (error?.status===401) throw error; if(onFailure) onFailure(error); else empty(target,errorMessage(error)); return false; }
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
  const mark = $('gatewayMark');
  if (mark) mark.classList.toggle('on', ok);
  // Only accept a public SHA-256 pin and a host:port, so copied text cannot inject a shell command.
  const safePin = /^sha256:[a-f0-9]{64}$/i.test(pin);
  $('copyAdminSpki').disabled = !/^sha256:[a-f0-9]{64}$/i.test(adminPin);
  const safeHost = /^(?:[a-z0-9.-]+|\[[a-f0-9:]+\]):\d{1,5}$/i.test(tunnel);
  text('trustCommand', safePin && safeHost ? `hufu trust add --server ${tunnel} --pin ${pin}` : '');
  // The trust command lives in the address grid now; #accessSnippet holds it.
  // Guard every lookup: a missing node must not abort the whole render.
  const trustBox = $('accessSnippet');
  if (trustBox) trustBox.hidden = !(safePin && safeHost);
  $('copyTrust').disabled = !(safePin && safeHost);
  // The access code is the one-command replacement for the trust+bind pair. It is
  // validated before display so a malformed value cannot be copied and pasted.
  const code = typeof g.access_code === 'string' ? g.access_code : '';
  const safeCode = /^HU1-[0-9A-Z-]{8,}$/.test(code);
  text('accessCode', safeCode ? code : '未提供');
  text('accessCommand', safeCode ? `hufu connect ${code}` : '');
  // The snippet block is optional: the desktop overview renders the access code
  // inline, and a hard reference here used to throw and abort the whole
  // gateway render, which silently hid the QR as well.
  // Show the snippet row when either the trust command or the connect command
  // has a value to offer.
  const snippet = $('accessSnippet');
  if (snippet && safeCode) snippet.hidden = false;
  $('copyAccessCode').disabled = !safeCode;
  $('copyAccessCommand').disabled = !safeCode;
  updateAccessQr(safeCode);
  text('networkOrigin', origin); text('networkTunnel', tunnel);
  const m = data?.metrics ?? data ?? {};
  for (const [id, keys] of Object.entries({ metricDevices: ['active_devices'], metricPending: ['pending_requests', 'pending_devices'], metricCredentials: ['active_credentials'], metricAllow: ['today_allow'], metricDeny: ['today_deny'] })) text(id, keys.map(k => m[k]).find(v => v !== undefined) ?? '—');
  const pending = m.pending_requests ?? m.pending_devices;
  state.homeGateway = ok ? true : typeof g.status === 'string' || g.tunnel_online === false ? false : null;
  syncLocalEnrollment(safeCode);
  state.homeDevices = Number.isSafeInteger(m.active_devices) && m.active_devices >= 0 ? m.active_devices : null;
  state.homePending = Number.isSafeInteger(pending) && pending >= 0 ? pending : null;
  renderHome();
  text('overviewUpdated', '更新于 ' + new Date().toLocaleTimeString('zh-CN'));
}
function updateAccessQr(available = !$('copyAccessCode').disabled) {
  const button = $('qrToggle');
  const row = $('accessQrRow');
  const image = $('accessQr');
  if (!row || !image || !button) return;
  const shown = Boolean(available && state.showQr && $('homeDetails').open && $('connectionDetails').open && $('connectionAdvanced').open);
  if (shown && !image.dataset.loaded) {
    image.dataset.loaded = '1';
    image.src = '/api/v1/access-code/qr';
  }
  if (!shown) {
    image.hidden = true;
    image.removeAttribute('src');
    image.dataset.loaded = '';
  } else {
    image.hidden = false;
  }
  row.hidden = !shown;
  button.disabled = !available;
  button.setAttribute('aria-expanded', String(shown));
  button.textContent = shown ? '收起二维码' : '显示二维码';
}

function clearPairingHint() {
  $('enrollApproval').hidden = true;
  text('enrollApprovalCode', '—');
}

function renderHome() {
  const action = $('homePrimary');
  const [status, heading, hint, button, target] = state.kill === true
    ? ['访问已暂停', '所有设备都不能访问', '如果问题已经处理完，可以验证身份后恢复。', '恢复设备访问', 'recover']
    : state.homePending > 0
      ? ['有事需要你确认', `有 ${state.homePending} 个设备连接申请`, '只允许你认识的设备连接。连接后仍需单独授权。', '查看设备申请', 'devices']
      : state.session?.initialCredentialsAvailable && !state.initialCredentialsSaved
        ? ['第一次使用', '先保存管理员登录密钥', '到「登录与安全」把虎符生成的密钥存入密码管理器。它只用于登录管理台。', '去保存登录密钥', 'security']
        : state.kill === false && state.homePending === 0 && state.homeGateway === false
          ? ['设备连接服务不可用', '先检查连接状态', '你可以重新检查。这个操作不会改变设备权限。', '重新检查', 'refresh']
          : state.kill === false && state.homePending === 0 && state.homeGateway === true && state.homeDevices !== null
            ? state.homeDevices > 0
              ? ['没有待处理的请求', '暂时不用操作', '需要添加设备时，可以随时查看连接方法。', '查看连接方法', 'connection']
              : ['设备连接服务已就绪', '连接第一台设备', '在另一台设备上使用虎符 CLI 申请接入，然后回到「设备」审批。', '查看连接方法', 'connection']
            : ['状态还未确认', '暂时无法确认访问状态', '你可以重新检查，不会改变设备权限。', '重新检查', 'refresh'];
  text('homeStatus', status); text('quickStartTitle', heading); text('quickStartHint', hint);
  text('homePrimary', button); action.dataset.homeAction = target; action.hidden = false;
}
function renderKill(data) {
  state.kill = typeof data?.enabled === 'boolean' ? data.enabled : typeof data?.kill_switch === 'boolean' ? data.kill_switch : null;
  $('killToggle').disabled = state.kill === null;
  text('killState', state.kill === null ? '暂时查不到状态，请刷新' : state.kill ? '访问已暂停' : '访问未暂停');
  $('killState').className = 'pill' + (state.kill === null ? '' : state.kill ? ' bad' : ' ok');
  text('killToggle', state.kill ? '验证并恢复访问' : '暂停所有访问');
  text('emergencyQuick', state.kill ? '恢复访问' : '紧急暂停');
  $('killBanner').hidden = state.kill !== true; document.body.classList.toggle('kill-active', state.kill === true);
  renderHome();
}
const auditOutcomes = { ALLOW: '已允许', DENY: '已拒绝', ERROR: '出错', INFO: '说明' };
const auditTitles = { 'admin.provisioned': '管理员首次设置完成', 'provider.created':'添加平台', 'provider.resources_registered':'登记可选资源', 'provider.resource_unregistered':'移除可选资源', 'provider.paused':'暂停平台', 'provider.resumed':'恢复平台', 'device.rename':'修改设备名称', 'device.bind_reject':'拒绝设备申请', 'git:pull': '读取代码仓库', 'git:push': '上传到代码仓库', 'npm:install': '读取软件包', 'npm:publish': '发布软件包',
  'pypi:fetch': '读取 Python 软件包', 'pypi:publish': '发布 Python 软件包',
  'cargo:fetch': '读取 Rust 软件包', 'cargo:publish': '发布 Rust 软件包',
  'oci:pull': '拉取容器镜像', 'oci:push': '推送容器镜像',
  'vault:lease_issue': '签发临时凭据', 'vault:lease_revoke': '撤销临时凭据' };
const auditReasons = { NO_MATCHING_POLICY: '这台设备还没有这项访问权限' };
function auditRows(id, events) {
  if (!events.length) return empty(id, '暂无符合条件的访问记录');
  $(id).replaceChildren(...events.map(event => {
    const kind = event.kind ?? event.action ?? '—', outcome = event.outcome ?? event.decision ?? '—';
    const item = node('details', 'call-item fade-disclosure'); const summary = node('summary', 'call'); const main = node('span', 'call-main');
    const subject = state.devices.find(d => d.id === event.device_id);
    const provider = state.providers.find(p => p.id === event.provider_id);
    const deviceLabel = subject?.name ?? subject?.hostname ?? event.device_id;
    const providerLabel = provider?.name ?? event.provider_id;
    const where = [deviceLabel && `设备：${deviceLabel}`, providerLabel && `平台：${providerLabel}`, event.resource && `目标：${event.resource}`].filter(Boolean).join(' · ');
    main.append(node('span', 'call-title', auditTitles[kind] ?? '访问或管理操作'), node('span', 'call-meta', where || (event.actor_type === 'admin' ? '管理员操作' : event.actor_type === 'device' ? '设备操作（未提供归属）' : event.actor_type === 'system' ? '系统操作' : '来源未提供')));
    if (id === 'auditList' && event.reason && ['DENY', 'ERROR'].includes(outcome)) main.append(node('span', 'call-meta audit-reason', `原因：${auditReasons[event.reason] ?? event.reason}`));
    const displayOutcome = badge(outcome); displayOutcome.textContent = auditOutcomes[outcome] ?? '未提供结果';
    const marker = node('i', 'call-kind ' + String(outcome).toLowerCase()); marker.setAttribute('aria-hidden', 'true');
    summary.append(marker, main, displayOutcome, node('span', 'call-time', date(event.time ?? event.created_at)));
    const detail = node('div', 'call-details');
    if (event.reason) detail.append(node('span', '', `原因：${auditReasons[event.reason] ?? event.reason}`));
    detail.append(node('span', '', `详情代码：${kind} / ${outcome}`));
    const auditScope = [deviceLabel && `设备：${deviceLabel}`, providerLabel && `平台：${providerLabel}`].filter(Boolean).join(' · ');
    if (id === 'auditList' && auditScope) detail.append(node('span', 'audit-scope-detail', auditScope));
    for (const [key, label] of [['id', '事件编号'], ['correlation_id', '关联编号'], ['resource', '访问目标'], ['latency_ms', '耗时（毫秒）'], ['bytes_in', '接收字节'], ['bytes_out', '发送字节']]) if (event[key] !== undefined) detail.append(node('span', '', `${label}：${event[key]}`));
    item.append(summary, detail); return item;
  }));
}
async function loadOverview() {
  await Promise.all([
    optionalLoad('/overview', 'overviewActivity', data => gateway(data), () => { state.homePending = null; state.homeGateway = null; state.homeDevices = null; syncLocalEnrollment(false); renderHome(); }),
    optionalLoad('/kill-switch', 'killState', renderKill, () => renderKill(null)),
    optionalLoad('/audit?limit=6', 'overviewActivity', data => auditRows('overviewActivity', list(data, 'events'))),
  ]);
}
function devicePlatform(value) {
  return ({windows:'Windows', darwin:'Mac', linux:'Linux', android:'Android', ios:'iPhone / iPad'})[String(value).toLowerCase()] ?? '其他设备';
}
function setDeviceSurfaceVisible(id, visible) {
  const surface = $(id);
  if (!visible && surface.contains(document.activeElement)) $('devicesTitle').focus();
  surface.inert = !visible;
  surface.hidden = !visible;
}

function renderDevices() {
  setDeviceSurfaceVisible('pendingSection', Boolean(state.pending.length));
  setDeviceSurfaceVisible('deviceStartGuide', !(state.pending.length || state.devices.length));
  setDeviceSurfaceVisible('deviceSearchBar', state.devices.length >= 6 || Boolean($('deviceSearch').value));
  text('pendingCount', `${state.pending.length} 台设备等你确认`);
  text('pendingNote', `${state.pending.length} 台`);
  text('sidePending', state.pending.length); $('sidePending').hidden = !state.pending.length;
  if (!state.pending.length) empty('pendingList', '暂无待审批绑定请求');
  else $('pendingList').replaceChildren(...state.pending.map(d => {
    const countdownEl = countdown(d.expires_at);
    const remaining = node('span', 'pending-expiry');
    remaining.append(node('span', '', '有效时间'), countdownEl);
    const reject = button('拒绝申请', () => confirmAction('拒绝这台设备的申请？', '这次申请会被移除。设备不会因此获得访问权限；需要时可以让设备重新申请。', `/devices/${idPath(d.id)}/reject`, 'POST', {}, false, loadDevices));
    const approve = button('核对设备', () => {
      const identity = node('dl', 'pairing-identity');
      identity.append(node('dt', '', '设备名称'), node('dd', '', d.hostname || '未提供'),
        node('dt', '', '机器指纹'), node('dd', 'pairing-fingerprint', d.fingerprint || '未提供'));
      const codeField = field('code', '8 位设备审批码', { value: state.approvalCode ?? '' });
      codeField.querySelector('input').inputMode = 'numeric';
      modal('确认是你的设备？', [help('请先核对设备名称，再填那台设备运行连接命令后显示的 8 位设备审批码。不认识这台设备就不要批准。'), identity, codeField], async form => {
      const codeInput = form.elements.namedItem('code'); const code = codeInput.value.trim(); codeInput.value = '';
      if (!/^\d{8}$/.test(code)) throw new FormInputError('请输入那台设备终端显示的 8 位设备审批码');
      await api.request(`/devices/${idPath(d.id)}/approve`, { method: 'POST', body: { code } });
      // The code is single-use; keeping it around would make the next approval
      // fail with a stale value the operator never typed.
      state.approvalCode = ''; clearPairingHint();
      await loadDevices(); toast('设备已通过确认。它还不能访问资源，请单独设置权限。');
    }, '核对并批准');
    }, 'button primary');
    approve.disabled = expired(d.expires_at);
    const item = row(d.hostname || d.id, devicePlatform(d.os), [approve, reject], '▤');
    item.classList.add('device-row'); item.classList.add('device-pending');
    item.querySelector('.row-main').append(remaining);
    return item;
  }));
  const q = $('deviceSearch').value.toLowerCase(); const devices = state.devices.filter(d => `${d.hostname} ${d.name} ${d.fingerprint}`.toLowerCase().includes(q));
  text('deviceCount', devices.length ? `${devices.length} 台` : '');
  if (!devices.length) return empty('deviceList', state.devices.length ? '没找到这个名称的设备' : '设备确认后会显示在这里。');
  $('deviceList').replaceChildren(...devices.map(d => {
    const status = badge(d.status);
    status.textContent = ({active:'已允许连接', paused:'已暂停', suspended:'已暂停', revoked:'已撤销'})[d.status] ?? '状态未知';
    const settings = [button('修改名称', () => modal('给设备起个容易认出的名字', [field('name','设备名称',{value:d.name ?? d.hostname ?? ''})], async form => {
      const name = form.elements.namedItem('name').value.trim();
      if (!name || Array.from(name).length > 80) throw new FormInputError('请填写 1 到 80 个字符的设备名称');
      await api.request(`/devices/${idPath(d.id)}`, {method:'PATCH',body:{name}});
      await loadDevices(); toast('设备名称已更新');
    },'保存名称'))];
    if (['active', 'paused', 'suspended'].includes(d.status)) {
      const action = d.status === 'active' ? 'pause' : 'resume';
      settings.push(button(action === 'pause' ? '暂停连接' : '恢复连接', () => confirmAction('确认设备状态变更', action === 'pause' ? '暂停会中断该设备的活跃连接。' : '恢复后这台设备可以重新连接，但只能访问你明确允许的内容。', `/devices/${idPath(d.id)}/${action}`, 'POST', {}, false, loadDevices)));
      settings.push(button('永久移除', () => confirmAction('永久撤销设备', '撤销是终态，无法恢复；将中断连接并触发凭据回收。', `/devices/${idPath(d.id)}/revoke`, 'POST', {}, true, loadDevices)));
    }
    const actions = [status];
    if (d.status === 'active' || ['paused', 'suspended'].includes(d.status)) {
      actions.push(button('设置访问权限', () => { navigate('providers'); innerTab('policies'); $('policyDeviceFilter').value = d.id; renderPolicies(); }));
    }
    const details = node('details', 'device-details fade-disclosure');
    details.append(node('summary', 'text', '更多操作'));
    const detailActions = node('div', 'device-secondary disclosure-actions');
    detailActions.append(...settings);
    details.append(detailActions);
    const info = node('details', 'device-technical fade-disclosure');
    const values = node('dl', 'device-facts');
    for (const [label, value] of [['主机名', d.hostname], ['指纹', d.fingerprint]]) {
      values.append(node('dt', '', label), node('dd', '', value || '—'));
    }
    info.append(node('summary', 'text', '设备识别信息'), values);
    details.append(info);
    const lastSeen = date(d.last_seen_at || null);
    const item = row(d.name || d.hostname || '未命名设备', `${devicePlatform(d.os)} · ${lastSeen === '—' ? '暂无连接记录' : '上次连接 ' + lastSeen}`, actions, '▤');
    item.classList.add('device-row');
    item.append(details);
    return item;
  }));
}
async function loadDevices() {
  return optionalCollection('/devices','devices', 'deviceList', data => {
    // C9 v1.1 uses pending_bind_requests; retain older console payloads only as fallbacks.
    const all = list(data, 'devices'); state.pending = data?.pending_bind_requests ?? data?.pending ?? data?.pending_requests ?? all.filter(d => d.status === 'pending'); state.devices = all.filter(d => d.status !== 'pending'); renderDevices(); fillFilters();
  }, error => {
    state.devices = []; state.pending = [];
    setDeviceSurfaceVisible('pendingSection',false); setDeviceSurfaceVisible('deviceStartGuide',false);
    empty('pendingList',''); $('sidePending').hidden=true; text('deviceCount','');
    empty('deviceList',errorMessage(error)); fillFilters();
  });
}
function fillSelect(id, values, label, all = true) {
  const select = $(id), previous = select.value; select.replaceChildren(); if (all) { const option = node('option', '', label); option.value = ''; select.append(option); }
  for (const value of values) { const option = node('option', '', value.name ?? value.hostname ?? value.id); option.value = value.id; select.append(option); } select.value = previous;
}
function fillFilters() { fillSelect('policyDeviceFilter', state.devices, '全部设备'); fillSelect('policyProviderFilter', state.providers, '全部平台'); }
// Registry ecosystems and the two non-Git platforms each need a fixed origin.
// Prefilling it keeps the "固定 Base URL" field valid for every kind the console
// can create; an operator can still override it before saving.
const REGISTRY_DRIVERS = [
  ['npm', 'npm 软件包', 'https://registry.npmjs.org', 'npm'],
  ['pypi', 'Python 软件包（PyPI）', 'https://pypi.org', 'registry:pypi'],
  ['cargo', 'Rust 软件包（crates.io）', 'https://index.crates.io', 'registry:cargo'],
  ['oci', 'Docker 镜像仓库', '', 'registry:oci'],
  ['maven', 'Java 构件（Maven）', 'https://repo1.maven.org', 'registry:maven'],
  ['nuget', '\.NET 软件包（NuGet）', 'https://api.nuget.org', 'registry:nuget'],
  ['gems', 'Ruby 软件包（RubyGems）', 'https://rubygems.org', 'registry:gems'],
  ['composer', 'PHP 软件包（Composer）', 'https://repo.packagist.org', 'registry:composer'],
  ['hex', 'Elixir 软件包（Hex）', 'https://repo.hex.pm', 'registry:hex'],
  ['huggingface', 'Hugging Face', '', 'registry:huggingface'],
  ['modelscope', 'ModelScope 魔搭', '', 'registry:modelscope'],
];

// A platform is presented by what it packages, not by its protocol. Each entry
// says which provider kind and driver it maps to, where it lives, and what the
// user is expected to paste. A "plane" value marks the entries that are not a
// package registry, so the wizard can keep its wording honest.
const PROVIDER_PLATFORMS = [
  {id: 'githubapp', label: 'GitHub 仓库', hint: 'GitHub.com 上的代码仓库', kind: 'githubapp', base: 'https://github.com'},
  {id: 'genericgit', label: '其他 Git 服务', hint: 'GitLab、Gitee、Gitea、自建 Git 等', kind: 'genericgit', base: ''},
  {id:'gitlab',label:'GitLab',hint:'可用 GitLab.com，或改成你自己的 GitLab 地址',kind:'genericgit',base:'https://gitlab.com'},
  {id:'gitea',label:'Gitea',hint:'填你自己的 Gitea 网址。需要的话，填写 Git 用户名',kind:'genericgit',base:''},
  {id:'gitee',label:'Gitee 码云',hint:'使用 Gitee 的访问令牌，不要填写账号密码',kind:'genericgit',base:'https://gitee.com'},
  {id:'forgejo',label:'Forgejo（访问令牌）',hint:'填写你使用的 Forgejo 网址和 Git 访问令牌',kind:'genericgit',base:''},
  {id:'bitbucket',label:'Bitbucket（访问令牌）',hint:'使用 Bitbucket Cloud API 令牌，不要填账号密码',kind:'genericgit',base:'https://bitbucket.org',username:'x-bitbucket-api-token-auth'},
  {id:'gitcode',label:'GitCode（访问令牌）',hint:'使用支持 HTTPS Git 的账号名和访问令牌',kind:'genericgit',base:'https://gitcode.com'},
  {id:'cnb',label:'CNB（访问令牌）',hint:'填 Git 访问令牌；权限里填完整仓库路径',kind:'genericgit',base:'https://cnb.cool',username:'cnb'},
  {id:'codeup',label:'Codeup（访问令牌）',hint:'按仓库的 HTTPS 克隆地址填写所属组织前缀，再使用支持 Git 访问的凭据',kind:'genericgit',base:''},
  {id:'codeberg',label:'Codeberg（访问令牌）',hint:'使用账号名和支持 HTTPS Git 的访问令牌',kind:'genericgit',base:'https://codeberg.org'},
  {id:'oauth-gitlab',label:'GitLab（网页授权）',kind:'oauth2git',base:'https://gitlab.com',oauthPath:['/oauth/authorize','/oauth/token'],oauthScheme:'Basic',hint:'使用 GitLab OAuth 应用授权；自建 GitLab 可更改地址'},
  {id:'oauth-gitee',label:'Gitee（网页授权）',kind:'oauth2git',base:'https://gitee.com',oauthPath:['/oauth/authorize','/oauth/token'],hint:'填写你注册的 OAuth 应用和授权范围'},
  {id:'oauth-gitea',label:'Gitea（网页授权）',kind:'oauth2git',base:'',oauthPath:['/login/oauth/authorize','/login/oauth/access_token'],oauthScheme:'Basic',hint:'填写 Gitea 网址和你注册的 OAuth 应用'},
  {id:'oauth-forgejo',label:'Forgejo（网页授权）',kind:'oauth2git',base:'',oauthPath:['/login/oauth/authorize','/login/oauth/access_token'],oauthScheme:'Basic',hint:'填写 Forgejo 网址和你注册的 OAuth 应用'},
  {id:'oauth-bitbucket',label:'Bitbucket Cloud（网页授权）',kind:'oauth2git',base:'https://bitbucket.org',username:'x-token-auth',oauthPath:['/site/oauth2/authorize','/site/oauth2/access_token'],oauthScheme:'Basic',hint:'需要 OAuth Consumer 和客户端密钥'},
  {id:'oauth-gitcode',label:'GitCode（网页授权）',kind:'oauth2git',base:'https://gitcode.com',oauthPath:['/oauth/authorize','/oauth/token'],hint:'填写你注册的 OAuth 应用和授权范围；账号 Git 权限仍需验证'},
  {id: 'oauth2git', label: 'OAuth2 登录的 Git 服务', hint: '用 OAuth 应用授权，凭据会自动续期', kind: 'oauth2git', base: ''},
  {id: 'vaultdyn', label: '临时数据库 / 云 / SSH 账号', hint: '由 Vault 或 OpenBao 按需签发短期账号', kind: 'vaultdyn', base: ''},
];
for (const [, label, base, value] of REGISTRY_DRIVERS) {
  const driver = value.startsWith('registry:') ? value.split(':')[1] : 'npm';
  if (driver === 'oci') continue;
  const kind = value.startsWith('registry:') ? 'registry' : 'npm';
  const modelOrigin = modelProviderOrigin({kind, driver});
  PROVIDER_PLATFORMS.push({id: value, label, kind, driver, base: modelOrigin ?? base,
    hint: modelOrigin ? '当前通过虎符逐文件下载。公开模型可以不填令牌；私有模型需要有读权限的令牌'
      : driver === 'npm' ? '请先准备 npm 访问令牌。不要填写 npm 账号密码'
      : ['composer','hex'].includes(driver) ? '可读取已授权的软件包，暂不支持发布'
      : '使用有相应包权限的访问令牌。保存只记录配置，不会验证安装或发布'});

}
PROVIDER_PLATFORMS.push(
  {id:'docker-hub',label:'Docker Hub',kind:'registry',driver:'oci',base:'https://registry-1.docker.io',dockerHub:true,hint:'请准备 Docker Hub 用户名和访问令牌'},
  {id:'ghcr',label:'GitHub 容器仓库（GHCR）',kind:'registry',driver:'oci',base:'https://ghcr.io',fixedRegistry:true,hint:'请准备 GitHub 用户名和有相应镜像权限的访问令牌'},
  {id:'docker-custom',label:'其他镜像仓库',kind:'registry',driver:'oci',base:'',hint:'适用于自建或其他镜像仓库。请准备仓库地址、用户名和访问令牌'},
);
const oauthWizardChoiceKey = 'hufu.oauthWizardChoice';
function platformById(id) { return PROVIDER_PLATFORMS.find(p => p.id === id); }

function credentialField(kind, required = true, model = false, oci = false) {
  if (kind === 'githubapp') {
    const wrapper = field('credential_file', 'GitHub App 私钥文件（.pem，只保存、不显示）', {type:'file',required});
    wrapper.querySelector('input').accept = '.pem,.key';
    return wrapper;
  }
  if (kind === 'oauth2git') {
    const group=node('div','provider-extra');
    group.append(field('credential','OAuth 刷新令牌（Refresh Token）',{type:'password',required}),field('client_secret','OAuth 应用客户端密钥（机密客户端必填，公共客户端留空）',{type:'password',required:false}));
    return group;
  }
  return field('credential',
    kind === 'vaultdyn' ? 'Vault / OpenBao 访问令牌（保存后不再显示）'
      : oci && !required ? '镜像仓库访问令牌（公共只读可留空）'
      : model ? (required ? '新的模型平台访问令牌' : '模型平台访问令牌（选填，保存后不显示）')
      : '平台访问令牌（保存后不再显示）', {type:'password',required});
}
async function readProviderSecret(form, kind) {
  if (kind !== 'githubapp') {
    const input = form.elements.namedItem('credential');
    const value = input.value;
    input.value = '';
    if (kind === 'oauth2git') {
      const secret=form.elements.namedItem('client_secret'); const client_secret=secret.value; secret.value='';
      return value ? JSON.stringify({refresh_token:value,client_secret}) : '';
    }
    return value;
  }
  const input = form.elements.namedItem('credential_file');
  const file = input.files?.[0];
  input.value = '';
  if (!file) return '';
  if (file.size > 48 * 1024) throw new FormInputError('请选择不超过 48 KB 的私钥文件。');
  return await file.text();
}
function providerForm(provider, initialId = '') {
  if (provider) return providerUpdateForm(provider);
  const initial = platformById(initialId);
  const platformField = field('platform', '要连接哪个平台？', { options:[['','请选择平台'],...PROVIDER_PLATFORMS.map(p=>[p.id,p.label])] });
  const platform = platformField.querySelector('select');
  platform.value = initial?.id ?? '';
  platformField.hidden = Boolean(initial);
  const name = field('name','在虎符里显示的名称');
  const endpoint = field('base_url','平台网址（HTTPS）',{type:'url'});
  const extra = node('div','provider-extra'); const credential = node('div','provider-extra');
  let previouslySubmittedToken = false;
  const prepare = node('section','provider-wizard-step fade-surface');
  prepare.id = 'providerWizardPrepare';
  const configureStep = node('fieldset','provider-wizard-step fade-surface');
  configureStep.id = 'providerWizardConfigure';
  const intro = node('div','provider-wizard-intro');
  const prepareHeading = node('h3','','先准备这些东西');
  prepareHeading.tabIndex = -1;
  const configureHeading = node('h3','','填写连接信息');
  configureHeading.tabIndex = -1;
  prepare.append(prepareHeading, platformField, intro);
  const description = help('先选平台，再填写连接信息。');
  description.classList.add('provider-form-intro');
  function configure() {
    const choice = platformById(platform.value);
    previouslySubmittedToken = false;
    name.querySelector('input').value = choice?.label ?? '';
    const url = endpoint.querySelector('input');
    url.value = choice?.base ?? '';
    const model = Boolean(modelProviderOrigin(choice));
    url.readOnly = Boolean(choice?.dockerHub || choice?.fixedRegistry || model);
    url.oninput = null;
    url.placeholder = choice?.id === 'docker-custom' ? 'https://registry.example.com' : choice?.id === 'gitea' ? 'https://gitea.example.com' : '';
    const fields = choice ? providerFields(choice).map(spec => field(spec.name,spec.label,spec)) : [];
    if (choice?.username) {
      const username = fields.flatMap(wrapper => [...wrapper.querySelectorAll('input')]).find(input => input.name === 'username');
      if (username) username.value = choice.username;
    }
    if (choice?.dockerHub) {
      const consent = checkbox('approve_docker_auth','允许虎符仅向 auth.docker.io 换取短期访问凭据', false);
      consent.classList.add('provider-docker-consent');
      fields.push(consent);
    }
    extra.replaceChildren(...fields);
    credential.replaceChildren(...(choice ? [credentialField(choice.kind, !model && choice.kind !== 'oauth2git' && choice.driver !== 'oci', model, choice.driver === 'oci')] : []));
    if (choice?.kind === 'oauth2git') {
      credential.append(field('authorization_url','OAuth 授权地址（浏览器授权时必填）',{type:'url',required:false}),
        field('oauth_scopes','OAuth 授权范围（浏览器授权时必填，空格分隔）',{required:false}),
        help('留空刷新令牌，使用浏览器授权。在 OAuth 应用登记回调地址：' + location.origin + '/oauth/git/callback'));
      if (choice.oauthPath) {
        const token = extra.querySelector('[name="token_url"]');
        const auth = credential.querySelector('[name="authorization_url"]');
        if (choice.oauthScheme) extra.querySelector('[name="auth_scheme"]').value = choice.oauthScheme;
        const update = () => {
          const base = url.value.trim().replace(/\/+$/, '');
          for (const [field, path] of [[auth, choice.oauthPath[0]],[token, choice.oauthPath[1]]]) {
            if (field && (!field.value || field.dataset.suggested===field.value)) {
              field.value = base ? base + path : '';
              field.dataset.suggested = field.value;
            }
          }
        };
        url.oninput = update;
        update();
      } else {
        url.oninput = null;
      }
    }
    description.textContent = choice
      ? (choice.kind === 'githubapp' ? '填一次 GitHub App 的安装信息和私钥，这个平台的多个仓库可共用。仓库可稍后登记；设备权限单独设置。' : choice.hint + '。保存后不会显示访问凭据。')
      : '先选平台，再填写连接信息。';
  }
  const details = node('details','platform-notes fade-disclosure');
  const address = node('div','provider-extra');
  details.append(node('summary','hint','显示名称和平台网址'));
  details.addEventListener('invalid', () => { details.open = true; }, true);
  const fieldGuide = node('div','provider-wizard-intro');
  const password = passwordField();
  function updateSubmitLabel() {
    const choice = platformById(platform.value);
    text('modalSubmit', choice?.kind === 'oauth2git' && !previouslySubmittedToken && !credential.querySelector('input[type=password]')?.value
      ? '前往平台授权' : '保存平台');
  }
  credential.addEventListener('input', updateSubmitLabel);
  prepare.addEventListener('hufu:modal-submit-finished', updateSubmitLabel);
  configureStep.setAttribute('aria-labelledby', 'providerWizardConfigureHeading');
  configureHeading.id='providerWizardConfigureHeading';
  prepare.setAttribute('aria-labelledby', 'providerWizardPrepareHeading');
  prepareHeading.id='providerWizardPrepareHeading';
  configureStep.append(configureHeading, description, fieldGuide, details, address, extra, credential, password);
  function updateGuide() {
    const choice = platformById(platform.value);
    intro.replaceChildren(); fieldGuide.replaceChildren();
    if (!choice) {
      intro.append(help('先选一个平台，就能看到它需要哪些信息。'));
      $('providerWizardContinue').disabled = true;
      return;
    }
    const guide = wizardGuide(choice);
    const notes = node('ol','provider-wizard-list');
    notes.append(...guide.prepare.map(line => node('li','',line)));
    intro.append(help(guide.summary), notes);
    if (guide.docs?.length) {
      const docs = node('div','provider-wizard-links');
      for (const [label, url] of guide.docs) {
        if (!url.startsWith('https://')) continue; // trusted, bundled documentation only
        const link = node('a','action',label + '（新标签页）');
        link.href = url; link.target = '_blank'; link.rel = 'noopener noreferrer';
        docs.append(link);
      }
      intro.append(docs);
    }
    const tips = node('ul','provider-wizard-list');
    tips.append(...guide.configure.map(line => node('li','',line)));
    fieldGuide.append(tips);
    $('providerWizardContinue').disabled = false;
  }
  function updateAddress() {
    const choice = platformById(platform.value);
    const useDetails = Boolean(modelProviderOrigin(choice) || (choice?.base && ['githubapp','npm','docker-hub','gitlab','gitee','registry:pypi'].includes(choice.id)));
    details.open = false; details.hidden = !useDetails; address.hidden = useDetails;
    (useDetails ? details : address).append(name,endpoint);
  }
  function setStep(step, focus = true) {
    const configuring = step === 2;
    prepare.hidden = configuring; prepare.inert = configuring;
    configureStep.hidden = !configuring; configureStep.inert = !configuring; configureStep.disabled = !configuring;
    $('providerWizardContinue').hidden = configuring; $('modalSubmit').hidden = !configuring;
    $('providerWizardBack').hidden = !configuring;
    updateSubmitLabel();
    text('modalEyebrow', '首次接入 · ' + step + ' / 3');
    $('modalError').hidden = true; text('modalError','');
    $('modalBody').scrollTop = 0;
    if (focus) (configuring ? configureHeading : prepareHeading).focus();
  }
  platform.addEventListener('change', () => {
    configure(); updateAddress(); updateGuide();
    text('modalTitle','连接 ' + (platformById(platform.value)?.label ?? '新平台'));
  });
  configure();
  updateAddress();
  modal(initial ? '连接 ' + initial.label : '连接新平台', [prepare,configureStep], async form => {
    const choice = platformById(platform.value);
    if (!choice || configureStep.hidden) throw new FormInputError('请先选择一个平台，再继续填写。');
    const tokenFilled = Boolean(form.elements.namedItem('credential')?.value);
    if (choice.kind === 'oauth2git' && !tokenFilled && previouslySubmittedToken)
      throw new FormInputError('请重新填写刷新令牌；如想改用网页授权，请关闭向导后重新打开。');
    if ((modelProviderOrigin(choice) || choice.driver === 'oci') && !tokenFilled && previouslySubmittedToken)
      throw new FormInputError('请重新填写访问令牌；如只想接入公开资源，请关闭向导后重新打开。');
    previouslySubmittedToken = tokenFilled;
    const values = Object.fromEntries(providerFields(choice).map(spec=>[spec.name,form.elements.namedItem(spec.name)?.value]));
    values.approve_docker_auth = form.elements.namedItem('approve_docker_auth')?.checked === true;
    if (choice.driver === 'oci' && !tokenFilled && values.oci_username?.trim())
      throw new FormInputError('已填写镜像仓库用户名，请同时填写访问令牌。只拉取公开镜像时，两项都留空。');
    let config, username;
    try {
      config = providerConfig(choice, values);

    } catch(error) { throw new FormInputError(error.message); }
    const label = form.elements.namedItem('name').value.trim();
    const fixedOrigin = modelProviderOrigin(choice);
    const base = fixedOrigin ?? (choice.dockerHub ? choice.base : form.elements.namedItem('base_url').value.trim());
    if (!label || !base) { details.open = true; throw new FormInputError('请填写平台名称和 HTTPS 网址。'); }
    if (choice.kind === 'oauth2git' && !form.elements.namedItem('credential').value) {
      const auth = form.elements.namedItem('authorization_url').value;
      if (!auth) throw new FormInputError('请填写 OAuth 授权地址，或提供已签发的刷新令牌。');
      const scopes = form.elements.namedItem('oauth_scopes').value.trim().split(/\s+/).filter(Boolean);
      if (!scopes.length) throw new FormInputError('请填写平台要求的最小 OAuth 授权范围。');
      config.scopes=scopes;
      await recheck(form);
      const input = form.elements.namedItem('client_secret');
      const body = {provider:{name:label,kind:'oauth2git',base_url:base,config},authorization_url:auth,client_secret:input.value};
      input.value = '';
      try {
        const grant = await api.request('/providers/oauth/git/begin',{method:'POST',body});
        const destination = new URL(grant.authorization_url);
        if (destination.protocol !== 'https:' || destination.origin !== new URL(base).origin || destination.username || destination.password) throw new FormInputError('OAuth 授权地址与平台不符。');
        try { sessionStorage.setItem(oauthWizardChoiceKey,choice.id); } catch {}
        location.assign(destination.href);
        return;
      } finally { body.client_secret=''; }
    }
    const registryUsername = values.registry_username?.trim();
    if (tokenFilled && (choice.driver === 'oci' || (basicRegistryCredentials(choice) && registryUsername))) {
      try { username = ociUsername(choice.driver === 'oci' ? values.oci_username : registryUsername); }
      catch(error) { throw new FormInputError(error.message); }
    }
    await recheck(form);
    let credentialValue = await readProviderSecret(form,choice.kind);
    if (!credentialValue && !fixedOrigin && choice.driver !== 'oci') throw new FormInputError('请提供这个平台的访问凭据。');
    const body = {name:label,kind:choice.kind,base_url:base,config,credential:username ? JSON.stringify({username,token:credentialValue}) : credentialValue};
    credentialValue = '';
    let created;
    try {
      try { created = await api.request('/providers',{method:'POST',body}); }
      catch (error) {
        if (!error?.status || error.status >= 500) throw new FormInputError('没能确认平台是否保存。请先关闭向导，在「已添加的平台」里检查，再决定是否重试。');
        throw error;
      }
    } finally { body.credential=''; }
    if (typeof created?.id !== 'string' || !created.id) {
      toast('平台已保存。可从平台列表设置设备权限。');
      safely(loadProviders);
      return;
    }
    // The completed save should close this form before slower list refreshes.
    safely(() => showSavedProviderWizard(created.id,label,choice));
  }, '保存平台', false, '首次接入 · 1 / 3');
  updateGuide();
  $('providerWizardContinue').onclick = () => { if (platformById(platform.value)) setStep(2); };
  $('providerWizardBack').onclick = () => {
    if (modalBusy) return;
    configureStep.querySelectorAll('input[type=password],input[type=file]').forEach(input => { input.value = ''; });
    const adminInput = password.querySelector('input');
    password.hidden = true;
    adminInput.disabled = true;
    adminInput.required = false;
    setStep(1);
  };
  setStep(1, Boolean(initial));
}
function setProviderNextVisible(visible) {
  const panel = $('providerNextStep');
  panel.inert = !visible;
  panel.hidden = !visible;
}
async function showSavedProviderWizard(id, label, choice, oauth = false) {
  // Saving and subsequent read-only lookups are independent. Never report a failed
  // save, or invite a duplicate submission, after receiving a created provider ID.
  if (state.view !== 'providers') return;
  showProviderNext(id, label, null, choice, oauth);
  const [hasDevice] = await Promise.all([
    loadCollection('/devices','devices').then(d => {
      state.devices = list(d,'devices').filter(device => device.status !== 'pending');
      return state.devices.some(device => device.status === 'active');
    }, () => null),
    safely(loadProviders),
  ]);
  if (state.view === 'providers' && $('providerNextStep').dataset.providerId === id) {
    setProviderNextDevice(id, hasDevice);
    if (oauth) {
      const saved = state.providers.find(p => p.id === id);
      if (saved?.name) text('providerNextTitle','网页授权完成，已保存 ' + saved.name + ' 的配置');
    }
  }
}
async function checkProviderNetwork(id, control, status, isCurrent = () => true) {
  control.disabled = true;
  status.textContent = '正在从虎符服务器检查连接…';
  try {
    const result = await api.request(`/providers/${idPath(id)}/connectivity`, {method:'POST'});
    if (!isCurrent()) return;
    const outcomes = {
      dns:'虎符服务器解析不到域名。请检查这台机器的 DNS 和平台网址。',
      private_address:'这是内部网络地址，安全检查不会主动连接；可在获准的设备上做实际读取验证。',
      certificate:'没通过 HTTPS 证书验证。请检查平台网址及服务器信任的证书。',
      timeout:'虎符服务器连接超时。请检查出站网络和平台端口。',
      unreachable:'虎符服务器未能连接。请检查平台网址、端口和出站网络。',
      invalid:'平台网址不是有效的 HTTPS 地址。',
    };
    status.textContent = result.outcome === 'reached'
      ? `网络已通（HTTP ${result.http_status}）。未发送平台令牌，实际访问仍未验证。`
      : outcomes[result.outcome] ?? '未能确认网络连接。';
  } catch (error) {
    if (isCurrent()) status.textContent = '网络检查没完成，请稍后重试。已保存的配置不会丢失。';
    if (error?.status === 401) throw error;
  } finally { if (isCurrent()) control.disabled = false; }
}
function setProviderNextDevice(id, hasDevice) {
  const provider = state.providers.find(p => p.id === id);
  if (provider?.kind === 'githubapp' && !Object.keys(provider.config?.repositories ?? {}).length) {
    text('providerNextHint','已保存平台凭据。先登记目标仓库（可以登记多条），之后再给设备单独设置读取或写入权限。');
    text('providerNextAction','登记仓库');
    $('providerNextAction').onclick = () => safely(() => githubRepositoryForm(provider));
    return;
  }
  text('providerNextHint', hasDevice === true
    ? '只保存了配置。设备还不能访问，请单独设置权限。'
    : hasDevice === false ? '只保存了配置。先确认一台设备，再设置它能访问什么。'
    : '只保存了配置。请先查看是否有已确认的设备。');
  text('providerNextAction', hasDevice === true ? '选择允许访问的设备' : '前往设备');
  $('providerNextAction').onclick = () => safely(() => hasDevice === true ? policyForm(undefined,id,true) : navigate('devices',true));
}
function showProviderNext(id, label, hasDevice, choice, oauth) {
  text('providerNextTitle', (oauth ? '网页授权完成，已保存 ' : '已保存 ') + label + ' 的配置');
  $('providerNextStep').dataset.providerId = id;
  setProviderNextDevice(id, hasDevice);
  text('providerNextResult','尚未检查网络，也未验证实际访问。');
  const steps = $('providerNextInstructions');
  const verify = wizardGuide(choice).verify;
  steps.replaceChildren(...verify.map(line => node('li','',line)));
  if (steps.parentElement) steps.parentElement.open = false;
  const check = $('providerNextCheck');
  check.disabled = false;
  const run = () => safely(() => checkProviderNetwork(id,check,$('providerNextResult'),() => check.onclick === run));
  check.onclick = run;
  innerTab('providers');
  setProviderNextVisible(true);
  requestAnimationFrame(() => {
    if ($('modal').hidden && state.view === 'providers' && !$('providerNextStep').hidden
      && $('providerNextStep').dataset.providerId === id) $('providerNextTitle').focus();
  });
}
function providerUpdateForm(provider) {
  const nextSecret = credentialField(provider.kind, true, Boolean(modelProviderOrigin(provider)));
  const ociUser = provider.config?.driver === 'oci' ? field('oci_username','镜像仓库的用户名') : null;
  const registryUser = basicRegistryCredentials({kind:provider.kind,driver:provider.config?.driver})
    ? field('registry_username','仓库用户名（选填）',{required:false}) : null;
  const helpText = help('更换访问凭据不会改平台网址和已有的设备权限。旧凭据不会显示。');
  modal('替换 ' + (provider.name ?? '平台') + ' 的访问凭据', [helpText,...[ociUser,registryUser].filter(Boolean),nextSecret,passwordField()], async form => {
    let username;
    try {
      if (ociUser) username = ociUsername(form.elements.namedItem('oci_username').value);
      const supplied = form.elements.namedItem('registry_username')?.value.trim();
      if (registryUser && supplied) username = ociUsername(supplied);
    }
    catch (error) { throw new FormInputError(error.message); }
    await recheck(form);
    let secret = await readProviderSecret(form,provider.kind);
    const body = {credential:secret && username ? JSON.stringify({username,token:secret}) : secret};
    secret = '';
    if (!body.credential) throw new FormInputError('请提供新的平台凭据。');
    try { await api.request(`/providers/${idPath(provider.id)}/credentials`,{method:'PUT',body}); }
    finally { body.credential=''; }
    await loadProviders(); toast('新的平台凭据已保存');
  }, '替换凭据');
}
function permissionDetails(label, ...content) {
  const details = node('details', 'fade-disclosure');
  details.append(node('summary', 'hint', label), ...content);
  return details;
}
function githubRepositoryForm(provider) {
  const config = provider.config ?? {};
  const current = config.repositories ?? {};
  const registered = Object.keys(current).sort();
  const account = help('这里可以登记这个 GitHub App 安装可访问的多个仓库，不用重复添加平台或上传私钥。登记仓库不等于给设备授权。');
  const meter = help(registered.length ? '已登记：' + registered.join('、') : '还没有已登记的仓库。');
  const incoming = field('repositories', '新增仓库与编号（每行一个，例如 team/project=123）', {type:'textarea'});
  modal('登记仓库', [account, meter, incoming, passwordField()], async form => {
    const raw = form.elements.namedItem('repositories').value.trim();
    if (!raw) throw new FormInputError('请填写至少一个仓库名与编号。');
    let repositories;
    try { repositories = githubRepositories(raw,current); }
    catch (error) { throw new FormInputError(error.message); }
    const body = {config:{app_id:config.app_id, installation_id:config.installation_id, repositories,
      ...(config.api_base_url ? {api_base_url:config.api_base_url} : {})}};
    await recheck(form);
    try { await api.request(`/providers/${idPath(provider.id)}/config`,{method:'PUT',body}); }
    catch (error) {
      if (error?.status === 409) {
        await safely(loadProviders);
        throw new FormInputError('仓库登记已变更；请关闭后重新打开，查看最新列表再提交。');
      }
      throw error;
    }
    await loadProviders();
    if ($('providerNextStep').dataset.providerId === provider.id)
      setProviderNextDevice(provider.id,state.devices.some(d => d.status === 'active'));
    toast('仓库已登记。设备权限没有变动。');
  }, '保存仓库');
}
// Some registries do not provide an account-wide catalog. Declare exact
// names here once, independently of device grants and without changing tokens.
async function registeredResourceForm(provider) {
  const path = `/providers/${idPath(provider.id)}/registered-resources`;
  const names = await api.request(path);
  const examples = {npm:'@team/toolkit',pypi:'my-package',cargo:'my-crate',oci:'team/image',maven:'com.example:library',nuget:'example.library',gems:'example-gem',composer:'team/package',hex:'example_package',huggingface:'team/model',modelscope:'team/model'};
  const example = provider.kind === 'registry' ? examples[provider.config?.driver || 'npm'] : 'team/project';
  const list = help(names.length ? '已登记：' + names.join('、') : '还没有已登记的资源。');
  const incoming = field('catalog_names', '添加资源名称（每行一个）', {type:'textarea', required:false});
  const entry = incoming.querySelector('textarea'); entry.placeholder = example ?? '资源的完整名称';
  const remove = field('catalog_remove','从可选列表移除（选填）',{required:false,options:[['','不移除'],...names.map(name=>[name,name])]});
  modal('登记可选资源', [
    help('仅在平台无法自动列出资源，或需要发布一个尚未创建的软件包时使用。在这里登记一次，之后设置设备权限直接点选。登记不代表已验证上游，也不会自动授权。'),
    list,incoming,remove,help('移除登记不会撤销现有权限；请在设备权限页面另行删除或停用规则。'),passwordField()
  ], async form => {
    const added = [...new Set(form.elements.namedItem('catalog_names').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean))];
    const removed = form.elements.namedItem('catalog_remove').value;
    if (added.length && removed) throw new FormInputError('请分开提交添加和移除。');
    if (!added.length && !removed) throw new FormInputError('请选择要移除的资源，或者添加资源名称。');
    if (added.length > 200 || added.some(x=>x.length>512 || /[*?\[\]]/.test(x))) throw new FormInputError('请填写准确名称，不要使用通配符，每次最多 200 项。');
    await recheck(form);
    try {
      if (added.length) await api.request(path,{method:'POST',body:{names:added}});
      else await api.request(path,{method:'DELETE',body:{name:removed}});
    } catch (error) {
      if (error?.status===400) throw new FormInputError('资源名称格式不符合这个平台，请核对完整名称。');
      if (error?.status===409) throw new FormInputError('可选资源登记最多 200 项。');
      throw error;
    }
    await loadProviders();
    toast('可选资源已更新，设备权限没有变动。');
  }, '保存资源登记');
}
function renderProviders() {
  const query = ($('providerSearch')?.value ?? '').trim().toLowerCase();
  const platformLabel = p => REGISTRY_DRIVERS.find(item => item[0] === p.config?.driver)?.[1] ?? PROVIDER_PLATFORMS.find(item => item.kind === p.kind)?.label ?? '平台';
  const shown = query ? state.providers.filter(p => `${p.name} ${p.kind} ${platformLabel(p)} ${p.base_url}`.toLowerCase().includes(query)) : state.providers;
  text('providerCount', shown.length ? `${shown.length} 项` : '');
  if (!shown.length) return empty('providerList', state.providers.length ? '没有找到匹配的平台。' : '还没有平台。添加后，你就可以指定哪些设备能访问。');
  $('providerList').replaceChildren(...shown.map(p => {
    const configured = p.credential_configured ?? p.configured;
    const isModel = Boolean(modelProviderOrigin(p));
    const canBeAnonymous = isModel || p.config?.driver === 'oci';
    const providerStatus = p.status ?? (typeof p.enabled === 'boolean' ? p.enabled ? 'active' : 'disabled' : null);
    const status = node('span', 'pv-status'); status.append(node('i', 'led ' + (providerStatus === 'active' ? 'ok' : 'warn')), document.createTextNode(providerStatus === 'active' ? '已启用' : providerStatus === 'disabled' ? '已暂停' : '状态未提供'));
    const actions = [button(canBeAnonymous && !configured ? '添加访问令牌' : '替换凭据', () => providerForm(p)), ...((!canBeAnonymous || configured) ? [button('轮换加密', () => confirmAction('轮换上游凭据加密', '服务端会用新的数据密钥与随机数重封当前已保存的凭据，凭据本身不变，也不会回显。用于密钥版本更替后的信封刷新。', `/providers/${idPath(p.id)}/rotate`, 'POST', {}, true, loadProviders))] : []), button('删除', () => confirmAction('删除上游配置', '仍被策略或凭据引用的上游可能无法删除。审计记录会保留。', `/providers/${idPath(p.id)}`, 'DELETE', {}, true, loadProviders))];
    if (p.kind === 'githubapp') actions.unshift(button('登记仓库', () => githubRepositoryForm(p)));
    else if (p.kind !== 'vaultdyn') actions.unshift(button('登记可选资源', () => registeredResourceForm(p)));
    // A registry provider is one kind with several ecosystems, so the driver is
    // what tells an operator which one this row actually talks to.
    if (providerStatus === 'active' || providerStatus === 'disabled') {
      const enabling = providerStatus === 'disabled';
      actions.unshift(button(enabling ? '恢复平台' : '暂停平台', () => confirmAction(
        enabling ? '恢复这个平台的新访问？' : '暂停这个平台的新访问？',
        enabling ? '设备仍然只能访问你已明确允许的内容。' : '新的访问会被拦住。正在进行的连接和已签发的凭据不会立即失效，已有配置和权限会保留。',
        `/providers/${idPath(p.id)}/status`, 'PATCH', {enabled:enabling}, true, loadProviders)));
    }
    const driver = p.config?.driver;
    const kindLabel = platformLabel(p);
    const primary = providerStatus === 'active' && (configured || canBeAnonymous)
      ? button('设置设备权限', () => policyForm(undefined, p.id))
      : !configured && !canBeAnonymous ? button('填写平台凭据', () => providerForm(p))
      : null;
    const info = node('p', 'hint', `${p.base_url || '未填写地址'} · 凭据到期：${date(p.token_expires_at ?? p.expires_at)}`);
    const id = node('p', 'hint', `平台编号：${p.id}`);
    const connection = node('p', 'hint', '尚未检查网络；保存配置不代表连接成功。');
    connection.setAttribute('aria-live', 'polite');
    if (providerStatus === 'active' && p.base_url) {
      const check = button('检查平台网络', () => checkProviderNetwork(p.id,check,connection));
      actions.unshift(check);
    }
    actions.unshift(button('复制平台编号', async () => {
      await navigator.clipboard.writeText(p.id);
      toast('已复制平台编号。它不是访问令牌，可以用于验收命令。');
    }));
    if (isModel && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(p.id)) {
      actions.unshift(button('复制下载命令示例', async () => {
        const example = `hufu model download --provider ${p.id} --driver ${driver} --repo owner/model --file config.json --out config.json`;
        await navigator.clipboard.writeText(example);
        toast('已复制命令示例。请把 owner/model 换成获准的模型仓库。');
      }));
    }
    const manageActions = node('div', 'provider-manage-actions disclosure-actions');
    manageActions.append(...actions);
    const management = permissionDetails('平台管理', info, id, connection, manageActions);
    management.classList.add('provider-management');
    const item = row(p.name ?? p.id, `${kindLabel} · ${configured ? '凭据已配置' : isModel ? '未保存令牌（仅公开访问）' : '凭据未配置'}`, [status, ...(primary ? [primary] : [])]);
    item.classList.add('provider-row');
    item.append(management);
    return item;
  }));
}

// Provider profile fields depend on the platform kind. The server only accepts
// the documented non-secret keys, so the form never posts extra ones.
// Toggle the visible config group after the modal exists in the DOM.
// Each config group declares which provider kinds use it, so adding a kind
// without a config block cannot silently leave a previous kind's fields on
// screen. The npm registry has no per-kind config at all, so both groups hide.
const PROVIDER_CONFIG_GROUPS = [
  {match: 'GitHub', kinds: ['githubapp']},
  {match: 'Git 自建', kinds: ['genericgit']},
  {match: 'OAuth2', kinds: ['oauth2git']},
  {match: 'Vault', kinds: ['vaultdyn']},
];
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

async function loadProviders() { return optionalCollection('/providers','providers','providerList', data => { state.providers = list(data, 'providers'); renderProviders(); fillFilters(); },error=>{state.providers=[];empty('providerList',errorMessage(error));fillFilters();}); }
function actionsOf(policy) { if (Array.isArray(policy.actions)) return policy.actions; try { return JSON.parse(policy.actions_json ?? '[]'); } catch { return []; } }
function policyForm(policy, preferredProvider, fromNewProvider = false) {
  const devices = state.devices.filter(d => fromNewProvider ? d.status === 'active' : d.status !== 'revoked');
  if (!devices.length) return toast('还没有可用设备。请先到「设备」确认一台设备。');
  if (!state.providers.length) return toast('请先到「连接平台」添加要访问的平台。');
  const requestedDevice = fromNewProvider ? '' : policy?.device_id ?? $('policyDeviceFilter').value ?? '';
  const deviceField = field('device_id', '哪台设备可以访问？', { value: requestedDevice, options: [['','请选择设备'], ...devices.map(d => [d.id, d.name ?? d.hostname ?? d.id])] });
  const providerField = field('provider_id', '允许访问哪个平台？', { value: policy?.provider_id ?? preferredProvider ?? $('policyProviderFilter').value ?? '', options: [['','请选择平台'], ...state.providers.map(p => [p.id, p.name ?? p.id])] });
  const platform = providerField.querySelector('select');
  const columns = node('div', 'permission-columns');
  const routeHint = help('');
  const resource = createResourcePicker({
    load: (id,q,signal) => api.request(`/providers/${idPath(id)}/resources`,{query:q ? {q} : {},signal}),
    onExpired: showLogin,
  });
  let current = policyOptions(null);
  let unsupported = false;
  function renderActions(saved = [], initial = false) {
    const provider = state.providers.find(p => p.id === platform.value);
    resource.setProvider(provider, initial && policy?.provider_id === platform.value ? policy.resource_pattern : '');
    current = policyOptions(provider);
    const selection = policySelection(provider, saved);
    unsupported = selection.unsupported.length > 0;
    columns.replaceChildren();
    for (const [kind, title] of [['read','允许读取'],['write','允许写入或发布'],['lease','允许管理临时凭据']]) {
      const options = current.actions.filter(a => a.group === kind);
      if (!options.length) continue;
      const group = node('fieldset', 'check-group'); group.append(node('legend','',title));
      const grid = node('div','permission-checks');
      for (const action of options) grid.append(checkbox(action.value,action.label,selection.selected.includes(action.value)));
      group.append(grid); columns.append(group);
    }
    routeHint.textContent = unsupported ? '原规则含当前界面不支持的操作，为防止误改，不能在这里直接保存。'
      : (current.routeMode ? current.routeLabel : '选好平台后，这里会显示可以允许的操作。');
  }
  platform.addEventListener('change', () => renderActions());
  modal(policy ? '修改设备权限' : '添加设备权限', [
    deviceField, providerField, resource.element,
    help('只勾选这台设备需要的操作。没有勾选的操作不会授权。'), columns, routeHint,
    permissionDetails(policy ? '更多设置' : '更多设置（默认最长 15 分钟）',
      field('max_ttl_sec', '单次访问或临时凭据最长有效时间（秒）', { type:'number',value:policy?.max_ttl_sec ?? 900,min:1,max:3600 }),
      checkbox('enabled','启用这条权限',policy ? !!policy.enabled : true)),

  ], async form => {
    if (!current.routeMode || unsupported) throw new FormInputError(routeHint.textContent);
    const choice = current.actions.filter(a => form.elements.namedItem(a.value)?.checked).map(a => a.value);
    if (!choice.length) throw new FormInputError('请至少勾选一种明确允许的操作。');
    const picked = resource.selection();
    if (!picked) throw new FormInputError('请从资源列表中点选一项。搜索文字不会保存为权限。');
    const deviceID = form.elements.namedItem('device_id').value;
    const enabled = form.elements.namedItem('enabled').checked;
    const maxTTL = Number(form.elements.namedItem('max_ttl_sec').value);
    if (picked.existing && (!policy || picked.name !== policy.resource_pattern || deviceID !== policy.device_id || platform.value !== policy?.provider_id ||
      choice.some(action => !actionsOf(policy).includes(action)) || (enabled && !policy.enabled) || maxTTL > (policy?.max_ttl_sec ?? 0))) {
      throw new FormInputError('这项旧权限未核对资源清单，只能保留或收紧原规则。要新增授权，请先从上游列表选择，或在平台管理登记准确资源。');
    }
    const resourcePattern = picked.name;
    const body = {
      device_id: deviceID, provider_id: platform.value, resource_pattern: resourcePattern,
      actions: choice, route_mode:current.routeMode, max_ttl_sec:maxTTL, enabled,
    };
    await api.request(policy ? `/policies/${idPath(policy.id)}` : '/policies', { method:policy?'PUT':'POST',body });
    await loadPolicies(); toast('设备权限已保存');
  }, '保存权限');
  renderActions(actionsOf(policy ?? {}), true);
}
function renderPolicies() {
  const device = $('policyDeviceFilter').value, provider = $('policyProviderFilter').value;
  const policies = state.policies.filter(p => (!device || p.device_id === device) && (!provider || p.provider_id === provider));
  text('policyCount', policies.length ? `${policies.length} 条` : '');
  if (!policies.length) return empty('policyList', state.policies.length ? '当前筛选条件下没有权限。' : '还没有为设备设置权限。未设置的访问默认不允许。');
  $('policyList').replaceChildren(...policies.map(p => {
    const target = state.providers.find(x => x.id === p.provider_id);
    const subject = state.devices.find(x => x.id === p.device_id);
    const options = policyOptions(target);
    const chips = node('div', 'action-chips');
    for (const value of actionsOf(p)) {
      const op = options.actions.find(a => a.value === value);
      chips.append(node('span','action-chip '+(op?.group === 'write' ? 'write' : ''),op?.label ?? value));
    }
    const status = badge(p.enabled ? 'active' : '停用'); status.textContent = p.enabled ? '已启用' : '已停用';
    const ttl = Number(p.max_ttl_sec);
    const duration = Number.isFinite(ttl) && ttl > 0 ? (ttl >= 60 && ttl % 60 === 0 ? `${ttl/60} 分钟` : `${ttl} 秒`) : '未提供';
    const item = row(p.resource_pattern,`${subject?.name ?? subject?.hostname ?? p.device_id} → ${target?.name ?? p.provider_id} · 最长 ${duration}`, [
      status, button('修改权限', () => policyForm(p)),
      permissionDetails('管理权限', button('删除', () => confirmAction('删除这条权限？', '这条规则不再允许新的访问。其他规则不变，已经下发的临时凭据不会立即失效。', `/policies/${idPath(p.id)}`, 'DELETE', {}, false, loadPolicies))),
    ]);
    item.classList.add('assignment-row');
    item.querySelector('.row-main').append(chips); return item;
  }));
}
async function loadPolicies() { return optionalCollection('/policies','policies','policyList', data => { state.policies = list(data, 'policies'); renderPolicies(); },error=>{state.policies=[];text('policyCount','');empty('policyList',errorMessage(error));}); }
function auditQuery() {
  const query = new URLSearchParams();
  for (const [id, key] of [['auditDecision', 'decision'], ['auditDevice', 'device_id'], ['auditProvider', 'provider_id'], ['auditFrom', 'from'], ['auditTo', 'to']]) {
    const value = $(id).value; if (value) query.set(key, ['from', 'to'].includes(key) ? new Date(value).toISOString() : value);
  }
  query.set('limit', '200'); return query.toString();
}
let auditEpoch = 0, auditSnapshotQuery = null;
function invalidateAudit() {
  auditEpoch++; auditSnapshotQuery = null; state.audit = [];
  $('exportAuditJSON').disabled = $('exportAuditCSV').disabled = true;
}
async function loadAudit() {
  invalidateAudit();
  const run = auditEpoch, query = auditQuery();
  empty('auditList','正在读取访问记录…');
  try {
    const data = await api.request('/audit', {query:new URLSearchParams(query)});
    if (run !== auditEpoch || query !== auditQuery()) return;
    state.audit = list(data,'events'); auditSnapshotQuery = query;
    auditRows('auditList', state.audit);
    $('exportAuditJSON').disabled = $('exportAuditCSV').disabled = !state.audit.length;
  } catch(error) {
    if (run !== auditEpoch) return;
    empty('auditList',errorMessage(error));
    if(error?.status===401) throw error;
  }
}
async function loadCredentials() {
  return optionalCollection('/credentials','credentials','credentialList', data => {
    state.credentials = list(data, 'credentials');
    text('credentialCount', state.credentials.length ? `${state.credentials.length} 条` : '');
    if (!state.credentials.length) return empty('credentialList', '暂无活跃短期凭据');
    $('credentialList').replaceChildren(...state.credentials.map(c => row(c.kind ?? c.type ?? 'short_token', `${c.device_id ?? '—'} → ${c.provider_id ?? '—'} · 重试 ${c.retry_count ?? 0} 次`, [badge(c.status), countdown(c.expires_at), ...(['revoke_pending', 'active'].includes(c.status) && c.revoke_supported !== false ? [button('重试撤销', () => confirmAction('手动重试撤销', '向服务端撤销队列发起重试，不返回任何短票或撤销句柄。', `/credentials/${idPath(c.id)}/retry-revoke`, 'POST', {}, true, loadCredentials))] : [])])));
  }, error => { state.credentials = []; text('credentialCount',''); empty('credentialList',errorMessage(error)); });
}
function closeEvents() {
  clearTimeout(openEvents.reload); clearTimeout(openEvents.retry);
  state.source?.close(); state.source = null;
}
function openEvents() {
  if (state.source) return;
  const source = new EventSource('/api/v1/events'); state.source = source;
  const current = () => state.source === source;
  // The tiny stream projection is only a refresh trigger. Never mix incomplete
  // event payloads/stream cursors into the authoritative REST audit snapshot.
  const reload = () => {
    if (!current()) return;
    clearTimeout(openEvents.reload);
    openEvents.reload = setTimeout(() => {
      if (!current()) return;
      if (state.view === 'audit') safely(loadAudit);
      else if (state.view === 'overview') safely(loadOverview);
    }, 250);
  };
  const recover = () => {
    if (!current()) return;
    closeEvents();
    text('sseStatus','○ 记录连接断档，正在恢复…'); $('sseStatus').classList.remove('ok');
    // Delay repeated failures (e.g. session expiry); new instances have no old cursor.
    openEvents.retry = setTimeout(async () => {
      if (!state.session || state.source) return;
      if (state.view === 'audit') await safely(loadAudit);
      else if (state.view === 'overview') await safely(loadOverview);
      if (state.session && !state.source) openEvents();
    },1000);
  };
  source.onopen = () => { if (!current()) return; text('sseStatus', '● 自动更新'); $('sseStatus').classList.add('ok'); reload(); };
  source.onerror = () => {
    if (!current()) return;
    if (source.readyState === EventSource.CLOSED) return recover();
    text('sseStatus', '○ 刷新中断，正在重新连接…'); $('sseStatus').classList.remove('ok');
  };
  source.addEventListener('gap', recover);
  source.addEventListener('audit', event => {
    try {
      const value = JSON.parse(event.data);
      if (!['id', 'time', 'kind', 'outcome'].every(key => typeof value[key] === 'string') || Object.keys(value).some(key => !['id', 'time', 'kind', 'outcome', 'correlation_id'].includes(key))) return;
      if (value.correlation_id !== undefined && typeof value.correlation_id !== 'string') return;
      if (event.lastEventId && event.lastEventId !== value.id) return;
      reload();
    } catch { /* malformed events are discarded without logging payloads */ }
  });
}
function exportAudit(format) {  // Fixed safe projection. Never export arbitrary server fields or credential records.
  if (auditSnapshotQuery !== auditQuery() || !state.audit.length) return;
  const keys = ['id', 'time', 'kind', 'outcome', 'decision', 'actor_type', 'device_id', 'provider_id', 'resource', 'reason'];
  const records = state.audit.map(e => Object.fromEntries(keys.map(k => [k, clean(e[k] ?? '')])));
  const csvCell = value => '"' + (/^[=+@\-\t\r]/.test(value) ? "'" : '') + value.replaceAll('"', '""') + '"';
  const value = format === 'json' ? JSON.stringify(records, null, 2) : [keys.join(','), ...records.map(r => keys.map(k => csvCell(r[k])).join(','))].join('\r\n');
  const url = URL.createObjectURL(new Blob([value], { type: format === 'json' ? 'application/json' : 'text/csv;charset=utf-8' }));
  const anchor = node('a'); anchor.href = url; anchor.download = `hufu-audit.${format}`; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
// Database maintenance. Backup downloads a full snapshot after a password
// re-verification, because that file contains every stored credential envelope
// and the audit history. Restore uploads a snapshot and writes it to a NEW file;
// it never replaces the database the running service holds.
async function backupDatabase() {
  modal('下载数据库备份', [
    help('这份文件包含加密后的凭据信封与审计记录，等同于部署的完整副本。请存放到受控位置。'),
    passwordField({fresh:true}),
  ], async f => {
    await recheck(f);
    // The route requires the fresh step-up, so the download must be a plain
    // fetch with credentials rather than a bare anchor, which cannot carry the
    // step-up cookie state through a browser-initiated GET.
    const blob = await api.download('/settings/database/backup');
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = `hufu-backup-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.db`;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast('备份已下载；请确认文件已保存到受控位置');
  }, '下载');
}

async function restoreDatabase() {
  const input = $('restoreFile');
  const file = input.files?.[0];
  if (!file) return;
  input.value = '';
  const currentSession = state.session;
  modal('确认恢复数据库备份', [
    help('这会把所选备份写入新的文件，不会覆盖正在使用的数据库。'),
    passwordField({fresh:true}),
  ], async form => {
    await recheck(form);
    const bytes = await file.arrayBuffer();
    const response = await api.upload('/settings/database/restore', bytes);
    const note = response?.note ?? '';
    setTimeout(() => {
      if (state.session !== currentSession || !$('modal').hidden) return;
      modal('恢复结果', [
        help(`已写入新文件：${response?.path ?? '未知路径'}`),
        help(note || '该快照尚未启用；停止服务后把数据库指向这个文件即可。'),
      ], async () => { toast('恢复文件已生成'); }, '知道了');
    }, 0);
  }, '确认生成恢复文件');
}

// Update is a user-initiated, server-authoritative workflow. No browser download,
// optimistic "updated" state, or startup network request is permitted.
const updateChannels = { stable: '正式版', alpha: 'Alpha 测试版', beta: 'Beta 测试版', rc: '候选版 (RC)' };
let updatePhase = 'idle', updateInfo = null, updateError = '', updateEpoch = 0, updateWaitTimer;
const updateBusy = () => ['checking', 'preparing', 'applying'].includes(updatePhase);
const installableUpdate = () => Boolean(window.hufuDesktop && updateInfo?.canInstall === true && updateInfo?.updateAvailable === true);
const validUpdateVersion = value => typeof value === 'string' && value.length <= 160 &&
  /^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?$/.test(value);
function officialReleaseLink(raw) {
  if (typeof raw !== 'string' || raw.length > 512) return '';
  try {
    const url = new URL(raw);
    if (url.origin !== 'https://github.com' || url.username || url.password || url.search || url.hash) return '';
    return /^\/bloodarea\/hufu\/releases(?:\/tag\/[^/]+)?\/?$/i.test(url.pathname) ? url.href : '';
  } catch { return ''; }
}
function renderUpdate() {
  const info = updateInfo;
  const installable = installableUpdate();
  $('checkUpdate').disabled = updateBusy();
  text('checkUpdate', updatePhase === 'checking' ? '正在检查…' : updatePhase === 'check-error' || updatePhase === 'apply-unknown' ? '重新检查' : '检查更新');
  $('updateDetails').hidden = !info;
  text('updateLatestVersion', info?.latestVersion || '—');
  text('updateChannel', Object.hasOwn(updateChannels, info?.channel) ? updateChannels[info.channel] : '未提供');
  text('updatePublishedAt', date(info?.publishedAt));
  text('updateReleaseName', info?.releaseName ? clean(info.releaseName).slice(0, 200) : '');
  $('updateReleaseName').hidden = !info?.releaseName;
  const link = officialReleaseLink(info?.releaseUrl);
  $('updateReleaseLink').hidden = !link;
  if (link) $('updateReleaseLink').href = link;
  else $('updateReleaseLink').removeAttribute('href');
  const statuses = {
    idle: '点击检查更新时才访问发布渠道。',
    checking: '正在检查更新…',
    'check-error': '检查更新失败，未能确认是否为最新版本。',
    checked: !info?.latestVersion ? '未找到适用的更新版本。' : info.updateAvailable ? '检测到新版本。' : '已是当前发布渠道的最新版本。',
    preparing: '正在下载并校验更新包，请稍候…',
    'prepare-error': '更新准备失败，尚未进入安装阶段。',
    prepared: '更新包已下载并校验，等待确认重启。',
    'apply-error': '更新请求未被受理，可重新确认。',
    applying: '更新请求已受理，虎符将退出并尝试重启。更新结果以重启后读回的版本为准。',
    'apply-unknown': '未收到安装受理确认；若应用未重启，请先重新检查版本。',
  };
  text('updateStatus', statuses[updatePhase] ?? '');
  text('updateError', updateError);
  $('updateError').hidden = !updateError;
  $('prepareUpdate').hidden = !(installable && ['checked', 'preparing', 'prepare-error'].includes(updatePhase));
  $('prepareUpdate').disabled = updatePhase === 'preparing';
  text('prepareUpdate', updatePhase === 'preparing' ? '正在准备…' : updatePhase === 'prepare-error' ? '重试下载' : '准备更新');
  $('applyUpdate').hidden = !(installable && ['prepared', 'apply-error'].includes(updatePhase));
  $('applyUpdate').disabled = updateBusy();
  $('updateManualNote').hidden = !(info?.updateAvailable === true && !installable);
  text('updateManualNote', window.hufuDesktop
    ? '当前安装不支持自动更新，请从官方发布页取得对应版本，按部署说明手动升级。'
    : 'Web 管理入口只检查版本；请在服务端按部署说明手动更新。');
}
function setUpdatePhase(phase, error = '') {
  if (phase !== 'applying') clearTimeout(updateWaitTimer);
  updatePhase = phase;
  updateError = error ? clean(error).slice(0, 240) : '';
  renderUpdate();
}
function resetUpdate() {
  updateEpoch++;
  updateInfo = null;
  setUpdatePhase('idle');
}
async function checkUpdate() {
  if (updateBusy()) return;
  const run = ++updateEpoch;
  updateInfo = null;
  setUpdatePhase('checking');
  try {
    const info = await api.request('/update/check');
    if (run !== updateEpoch) return;
    if (!info || !validUpdateVersion(info.currentVersion) ||
      typeof info.updateAvailable !== 'boolean' || typeof info.canInstall !== 'boolean' ||
      (info.latestVersion && !validUpdateVersion(info.latestVersion)) ||
      (info.updateAvailable && !validUpdateVersion(info.latestVersion))) {
      throw new FormInputError('服务端返回的更新信息无效，请重试。');
    }
    updateInfo = info;
    text('aboutVersion', info.currentVersion);
    text('sideVersion', info.currentVersion);
    setUpdatePhase('checked');
  } catch (error) {
    if (run !== updateEpoch) return;
    updateInfo = null;
    setUpdatePhase('check-error', errorMessage(error));
    if (error?.status === 401) throw error;
  }
}
async function prepareUpdate() {
  if (!installableUpdate() || !['checked', 'prepare-error'].includes(updatePhase)) return;
  const version = updateInfo.latestVersion;
  const run = ++updateEpoch;
  setUpdatePhase('preparing');
  try {
    const result = await api.request('/update/prepare', { method: 'POST', body: { version } });
    if (run !== updateEpoch) return;
    if (result?.status !== 'ready' || result.version !== version) {
      throw new FormInputError('服务端未确认指定版本的更新包已就绪。');
    }
    setUpdatePhase('prepared');
  } catch (error) {
    if (run !== updateEpoch) return;
    setUpdatePhase('prepare-error', errorMessage(error));
    if (error?.status === 401) throw error;
  }
}
function confirmUpdate() {
  if (!installableUpdate() || !['prepared', 'apply-error'].includes(updatePhase) || !$('modal').hidden) return;
  const version = updateInfo.latestVersion;
  const run = updateEpoch;
  modal('确认重启并更新', [
    help(`准备安装版本 ${version}。虎符将退出并尝试重启，正在进行的连接和操作会受到影响。请先完成手头任务。`),
    passwordField({fresh: true}),
  ], async form => {
    const stillReady = () => run === updateEpoch && installableUpdate() &&
      updateInfo.latestVersion === version && ['prepared', 'apply-error'].includes(updatePhase);
    if (!stillReady()) throw new FormInputError('更新状态已变化，请重新检查并准备。');
    await recheck(form);
    if (!stillReady()) throw new FormInputError('更新状态已变化，请重新检查并准备。');
    setUpdatePhase('applying');
    try {
      const result = await api.request('/update/apply', { method: 'POST', body: { version } });
      if (run !== updateEpoch) return;
      if (result?.status !== 'applying' || (result.version !== undefined && result.version !== version)) {
        setUpdatePhase('apply-unknown', '服务端未返回预期的安装受理状态。');
        return;
      }
      updateWaitTimer = setTimeout(() => {
        if (run === updateEpoch && updatePhase === 'applying') {
          setUpdatePhase('apply-unknown', '尚未确认重启完成，请在服务恢复后重新检查版本。');
        }
      }, 90_000);
      // Do not claim that install succeeded from a 202 response. The native
      // process can exit now; the next launch must show its own reported version.
    } catch (error) {
      if (run !== updateEpoch) return;
      if (error?.status) {
        setUpdatePhase('apply-error', errorMessage(error));
        throw error; // the shared modal handles password rechecks and retry
      }
      setUpdatePhase('apply-unknown', errorMessage(error));
    }
  }, '重启并更新', true, '软件更新');
}

const kekSourceNames = new Map([
  ['local-file', '本机受限文件'], ['external-file', '外部配置文件'],
  ['environment', '环境变量'], ['configured-provider', '自定义密钥提供方'],
]);
let canRotateKek = false, kekRotating = false, kekRotationTimer;
function syncKekRotation() {
  $('kekRotationRow').hidden = !(canRotateKek && window.hufuDesktop);
  $('rotateKek').disabled = kekRotating || !canRotateKek;
}

async function loadSettings() {
  state.totpEnabled = undefined; $('manageTotp').disabled = true;
  await optionalLoad('/settings', 'sessionList', data => {
    const s = data ?? {}; const security = s.security ?? s;
    text('passkeyStatus', s.passkey?.enabled ? '已启用' : '未启用'); text('passkeyReason', s.passkey?.enabled ? '可以使用已登记的通行密钥登录。' : '当前部署未提供通行密钥登录，请用管理员登录密钥登录。');
    state.totpEnabled = security.totp_enabled;
    text('totpStatus', state.totpEnabled === true ? '已开启：输入登录密钥后，还要填手机验证器上的 6 位数字。'
      : state.totpEnabled === false ? '未开启：只需登录密钥。多人或远程使用时，建议开启。' : '暂时无法读取状态');
    text('manageTotp', state.totpEnabled === true ? '关闭二步验证' : '开启二步验证');
    $('manageTotp').disabled = typeof state.totpEnabled !== 'boolean';
    text('kekSource', kekSourceNames.get(security.kek_source) ?? (security.kek_source || '服务端未提供来源状态'));
    text('kekVersion', `当前版本 ${security.kek_version || '—'}`);
    canRotateKek = security.kek_rotation_available === true;
    syncKekRotation();
    loadSessions();
    const passwordLogin = s.password_login ?? {};
    state.passwordLogin = passwordLogin;
    const initial = state.session?.initialCredentialsAvailable === true;
    text('credentialHeading', initial ? '保存初始管理员登录密钥' : '管理员登录密钥');
    text('revealCredentials', initial ? '查看初始密钥' : '验证后查看');
    text('credentialReason', initial
      ? '请在首次打开后的 15 分钟内保存。这个密钥用于管理台登录，不是设备接入码。'
      : '查看登录信息通常需要先验证当前管理员密钥；不要把这些信息发给接入的设备。');
    $('passwordLoginToggle').checked = passwordLogin.enabled === true;
    $('passwordLoginToggle').disabled = !passwordLogin.desktop_hosted || state.totpEnabled === true;
    text('passwordLoginReason', !passwordLogin.desktop_hosted ? '浏览器管理台始终需要登录密钥；此处只影响桌面版'
      : state.totpEnabled === true ? '二步验证已开启；如需让桌面版直接进入，请先关闭二步验证。'
      : passwordLogin.revealable === false
      ? '当前账号没有可查看的自动生成凭据；开关仍可配置，但关闭后将无法再读取密码'
      : (passwordLogin.desktop_hosted ? '桌面版默认可直接进入；开启后下次启动需输入登录密钥' : '浏览器管理台始终需要登录密钥；此处只影响桌面版'));
    text('aboutVersion', s.version ?? updateInfo?.currentVersion ?? '未提供版本'); text('sideVersion', s.version ?? updateInfo?.currentVersion ?? '—'); text('aboutLicense', s.license ?? '未提供许可信息');
    if (s.gateway) gateway({ gateway: s.gateway });
  });
  text('aboutMode', document.body.classList.contains('window') ? 'Windows 桌面模式' : 'Web 管理入口');
  $('highContrast').checked = prefs.get('contrast') === 'true'; $('reducedMotion').checked = prefs.get('motion') === 'true';
}
function consoleState(mode) {
  document.body.dataset.consoleState = mode;
  if (mode !== 'ready') {
    state.showQr = false;
    updateAccessQr();
    clearPairingHint();
  }
  $('appMain').inert = mode !== 'ready';
  const screenStates = {
    startupScreen: mode === 'checking' || mode === 'error',
    loginScreen: mode === 'login',
    setupScreen: mode === 'setup',
  };
  for (const [id, visible] of Object.entries(screenStates)) {
    const screen = $(id);
    if (!visible) {
      for (const input of screen.querySelectorAll('input[type=password]')) input.value = '';
    }
    screen.inert = !visible;
    screen.hidden = !visible;
  }
  $('logoutButton').hidden = mode !== 'ready';
}
let credentialRevealEpoch = 0;
function hideCredentialPanel() {
  credentialRevealEpoch++;
  text('credentialPassword', '—');
  $('credentialPanel').inert = true;
  $('credentialPanel').hidden = true;
  $('revealCredentials').setAttribute('aria-expanded', 'false');
  $('savedCredentials').hidden = true;
}
function showLogin() {
  resetUpdate();
  text('aboutVersion', '—'); text('sideVersion', '—');
  hideCredentialPanel();
  state.session = null; state.initialCredentialsSaved = false; closeEvents(); invalidateAudit();
  state.devices = []; state.pending = []; state.providers = []; state.policies = []; state.audit = []; state.credentials = [];
  closeModal(true);
  consoleState('login');
  setLoginTotp(false); $('loginPassword').value = ''; text('loginMessage', '');
  notices.clear();
  text('apiStatus', '需要登录');
  $('loginUsername').focus();
}
async function connect() {
  state.session = await api.request('/session');
  resetUpdate();
  state.kill = null; state.homePending = null; state.homeGateway = null; state.homeDevices = null;
  consoleState('ready');
  positionThumb();
  text('apiStatus', '● 已连接'); await refreshCurrent(); openEvents();
}
async function bootstrap() {
  await api.csrf();
  let setup;
  try { setup = await api.request('/auth/bootstrap'); }
  catch (error) { if (![404, 501].includes(error?.status)) throw error; }
  $('passkeyLogin').hidden = setup?.passkey_enabled !== true;
  if (setup?.required === true) {
    try { await api.request('/auth/first-run', { method: 'POST', body: {} }); }
    catch (error) {
      if ([401, 403, 404, 409, 501].includes(error?.status)) return showSetup(setup.username ?? 'admin');
      throw error;
    }
    // First-run already issues the authorised session. Do not overwrite it
    // with a desktop-only request on the headless Web listener.
    return connect();
  }
  // Only the native closure possesses the one-time desktop authentication proof.
  if (new URLSearchParams(location.search).get('host') === 'desktop') {
    if (!window.__hufuDesktopReady && !window.hufuDesktop?.authenticate) await new Promise(resolve => {
      const timer = setTimeout(resolve, 4000);
      window.addEventListener('hufu:desktop-ready', () => { clearTimeout(timer); resolve(); }, {once:true});
    });
    try { await window.hufuDesktop?.authenticate?.(); }
    catch (error) { if (![401,403,404,501].includes(error?.status)) throw error; }
  }
  return connect();
}
async function startConsole() {
  consoleState('checking');
  text('startupTitle', '正在连接管理台');
  text('startupMessage', '正在检查本机服务和登录状态…');
  $('retryStartup').hidden = true;
  try { await bootstrap(); }
  catch (error) {
    if (error?.status === 401) { showLogin(); if (window.hufuDesktop && new URLSearchParams(location.search).get('host') === 'desktop') text('loginMessage','请使用管理员登录密钥登录；如需本机自动登录，请重新打开虎符。'); return; }
    consoleState('error');
    text('apiStatus', '连接失败');
    text('startupTitle', '暂时无法连接管理台');
    text('startupMessage', '请确认虎符服务正在运行，然后重新连接。');
    $('retryStartup').hidden = false;
    $('retryStartup').focus();
  }
}
function showSetup(username) {
  state.bootstrapUser = username;
  consoleState('setup');
  text('apiStatus', '需要初始化'); $('setupPassword').focus();
}
function setupBody() {
  const password = $('setupPassword').value;
  const confirmation = $('setupPasswordConfirm').value;
  if (password.length < 8) throw new Error('管理员登录密钥至少 8 个字符');
  if (password !== password.trim()) throw new Error('登录密钥开头和末尾不能有空格');
  if (password !== confirmation) throw new Error('两次输入的登录密钥不一样');
  return { password };
}

async function logout() { await api.request('/auth/logout', { method: 'POST', body: {} }); showLogin(); }
async function refreshCurrent() {
  if (!state.session) return;
  const loader = { overview: loadOverview, devices: loadDevices, providers: async () => { await Promise.all([loadProviders(), loadDevices()]); await loadPolicies(); }, audit: () => Promise.all([loadAudit(), loadCredentials()]), settings: loadSettings }[state.view];
  await loader();
}
function positionThumb() { const active = $('topNav').querySelector('button.on'); const thumb = $('topNav').querySelector('.thumb'); if (active) { thumb.style.left = active.offsetLeft + 'px'; thumb.style.width = active.offsetWidth + 'px'; } }
function directPageMotion(order, previous, next, selector) {
  if (previous === next) return;
  const direction = order.indexOf(next) < order.indexOf(previous) ? 'back' : 'forward';
  for (const key of [previous, next]) if (order.includes(key)) $(selector(key)).dataset.motionDirection = direction;
}
const permissionPages = ['providers', 'policies'];
const settingsPages = ['security', 'network', 'appearance', 'about'];
let permissionPage = permissionPages[0], settingsPage = settingsPages[0];
function setFadePanel(panel, active) {
  const hadFocus = !active && panel.contains(document.activeElement);
  panel.inert = !active;
  panel.hidden = !active;
  return hadFocus;
}
function navigate(view, moveFocus = false) {
  if (!views.includes(view)) view = 'overview';
  if (view !== 'settings') {
    hideCredentialPanel();
    $('newAdminPassword').value = '';
  }
  if (view !== 'providers') setProviderNextVisible(false);
  if (state.view === 'overview' && view !== 'overview') {
    $('homeDetails').open = false;
    $('connectionDetails').open = false;
    state.showQr = false;
    updateAccessQr();
    clearPairingHint();
  }
  directPageMotion(views, state.view, view, v => 'view-' + v);
  state.view = view;
  for (const v of views) { if (setFadePanel($('view-' + v), v === view)) moveFocus = true; }
  document.querySelectorAll('[data-view]').forEach(b => { const active = b.dataset.view === view; b.classList.toggle('on', active); if (active) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
  if (location.hash !== '#' + view) history.replaceState(null, '', '#' + view);
  positionThumb();
  if (moveFocus) { const heading = $('view-' + view).querySelector('h1'); if (heading) { heading.tabIndex=-1; heading.focus({preventScroll:true}); } }
  safely(refreshCurrent);
}
function innerTab(tab) {
  let moveFocus = false;
  directPageMotion(permissionPages, permissionPage, tab, v => v + 'Panel');
  permissionPage = tab;
  for (const v of permissionPages) {
    if (setFadePanel($(v + 'Panel'), v === tab)) moveFocus = true;
    $(v + 'Tab').setAttribute('aria-selected', String(v === tab));
  }
  syncTabStops($('permissionTabs'));
  if (moveFocus) $(tab + 'Tab').focus({preventScroll:true});
}
initLayout();
document.querySelectorAll('[data-view],[data-navigate]').forEach(b => b.addEventListener('click', () => navigate(b.dataset.view ?? b.dataset.navigate, true)));
window.addEventListener('hashchange', () => navigate(location.hash.slice(1))); window.addEventListener('resize', positionThumb);
document.querySelectorAll('[data-inner]').forEach(b => b.addEventListener('click', () => innerTab(b.dataset.inner)));
function settingTab(tab) {
  if (tab !== 'security') {
    hideCredentialPanel();
    $('newAdminPassword').value = '';
  }
  directPageMotion(settingsPages, settingsPage, tab, v => 'settings-' + v);
  settingsPage = tab;
  document.querySelectorAll('[data-setting]').forEach(t => t.setAttribute('aria-selected', String(t.dataset.setting === tab)));
  let moveFocus = false;
  document.querySelectorAll('.settings-panel').forEach(panel => { if (setFadePanel(panel, panel.id === 'settings-' + tab)) moveFocus = true; });
  syncTabStops($('settingsTabs'));
  if (moveFocus) $('settings-tab-' + tab).focus({preventScroll:true});
}
document.querySelectorAll('[data-setting]').forEach(b => b.addEventListener('click', () => settingTab(b.dataset.setting)));
for (const nav of ['permissionTabs','settingsTabs']) bindTabKeys($(nav));
$('homePrimary').addEventListener('click', () => {
  switch ($('homePrimary').dataset.homeAction) {
    case 'recover': if (state.kill === true) $('killToggle').click(); break;
    case 'devices': navigate('devices'); $('devicesTitle').focus(); break;
    case 'security': navigate('settings'); settingTab('security'); $('revealCredentials').focus(); break;
    case 'connection':
      $('homeDetails').open = true; $('connectionDetails').open = true;
      $('connectionSummary').focus(); break;
    case 'refresh': safely(loadOverview); break;
  }
});
document.querySelectorAll('[data-theme-choice]').forEach(b => b.addEventListener('click', () => setTheme(b.dataset.themeChoice)));
$('themeQuick').addEventListener('click', () => { const choices = ['system', 'light', 'dark']; setTheme(choices[(choices.indexOf(prefs.get('theme', 'system')) + 1) % 3]); });
$('highContrast').addEventListener('change', e => setAccessibility('contrast', e.target.checked));
$('reducedMotion').addEventListener('change', e => setAccessibility('motion', e.target.checked));
$('sideGateway').addEventListener('click', () => {
  navigate('overview'); $('homeDetails').open = true;
  $('homeDetails').querySelector('summary')?.focus();
});
const qrToggleButton = $('qrToggle');
if (qrToggleButton) qrToggleButton.addEventListener('click', () => {
  state.showQr = !state.showQr;
  updateAccessQr();
});
for (const id of ['homeDetails','connectionDetails','connectionAdvanced']) $(id).addEventListener('toggle', () => {
  if (!$(id).open) {
    state.showQr = false;
    updateAccessQr();
    if (id !== 'connectionAdvanced') clearPairingHint();
  }
});
$('accessQr').addEventListener('error', () => {
  state.showQr = false;
  updateAccessQr();
});
$('copyTrust').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('trustCommand').textContent); toast('已复制公钥信任命令'); }));
$('copyAccessCode').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('accessCode').textContent); toast('已复制设备接入码'); }));
$('copyAccessCommand').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('accessCommand').textContent); toast('已复制首次连接命令'); }));
// One-click local enrollment. Only the native desktop host implements this, so
// the button stays disabled in a browser where no host can run the CLI.
function syncLocalEnrollment(safeCode = !$('copyAccessCode').disabled) {
  const hosted = typeof window.chrome?.webview?.postMessage === 'function';
  $('enrollLocal').disabled = !hosted || !safeCode || state.homeGateway !== true || state.enrolling === true;
  $('chooseCli').disabled = !hosted;
}
syncLocalEnrollment(false);
window.addEventListener('hufu:desktop-ready', () => syncLocalEnrollment());
// The operator can point the desktop at a CLI installed elsewhere; the host opens
// the file dialog and validates the selection, so the page never supplies a path.
$('chooseCli').addEventListener('click', () => {
  const state = $('cliPathState'); state.hidden = false; text('cliPathState', '正在打开文件对话框…');
  try { window.chrome.webview.postMessage('hufu:cli:choose'); }
  catch { text('cliPathState','无法打开文件对话框，请重试。'); }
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
  if (!/^HU1-[0-9A-Z-]{8,}$/.test(code) || $('enrollLocal').disabled) return toast('接入码或连接服务暂不可用，请刷新后重试。');
  try { window.chrome.webview.postMessage('hufu:enroll:' + code); }
  catch { return toast('本机接入未发起，请检查桌面服务。'); }
  state.enrolling = true; syncLocalEnrollment();
  const status = $('enrollStatus'); status.hidden = false;
  const result = $('enrollResult'); if (result) result.hidden = false;
  clearPairingHint();
  text('enrollStatus', '正在本机接入…');
});
// The desktop host dispatches this after the CLI finishes, so the window shows
// the real outcome instead of an optimistic message.
window.addEventListener('hufu:enroll-result', event => {
  const result = event?.detail;
  if (!result || typeof result !== 'object') return;
  state.enrolling = false; syncLocalEnrollment();
  const status = $('enrollStatus'); status.hidden = false;
  const box = $('enrollResult'); if (box) box.hidden = false;
  const code = typeof result.approvalCode === 'string' && /^[0-9]{8}$/.test(result.approvalCode) ? result.approvalCode : '';
  // The approval code exists only in the CLI's output (the server keeps a hash),
  // so without showing it here the operator would have to hunt for a terminal.
  clearPairingHint();
  const message = typeof result.message === 'string' ? result.message.replace(/\b\d{8}\b/g, '••••••••') : '接入完成';
  text('enrollStatus', message);
  if (code) {
    $('enrollApproval').hidden = false; text('enrollApprovalCode', code);
    // Refresh the queue and hand the operator straight to the approval form.
    state.approvalCode = code;
    if (state.view !== 'devices') navigate('devices'); else safely(loadDevices);
    toast('已在本机发起接入；设备审批码已填入，请核对设备名称后批准');
  } else if (result.ok) {
    toast('已在本机发起接入，请在设备页批准该请求');
  }
});
$('copyAdminSpki').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('adminSpkiFingerprint').textContent); toast('已复制管理入口证书指纹'); }));
$('emergencyQuick').addEventListener('click', () => {
  navigate('overview');
  $('killState').scrollIntoView({block:'center'});
  if (!$('killToggle').disabled) $('killToggle').focus();
});
$('killToggle').addEventListener('click', () => {
  if (state.kill === null) return;
  return confirmAction(state.kill ? '恢复设备访问？' : '紧急暂停所有设备访问？',
    state.kill ? '恢复后，设备仍然只能访问你已经允许的内容。' : '已连接的设备会断开，新的访问也会被拦住。你仍可进入管理台处理问题。',
    '/kill-switch', 'PUT', { enabled: !state.kill }, true, loadOverview, true);
});
$('refreshDevices').addEventListener('click', () => safely(loadDevices)); $('deviceSearch').addEventListener('input', renderDevices);
$('reviewPending').addEventListener('click', () => $('pendingList').focus());
$('deviceStartLink').addEventListener('click', () => {
  navigate('overview');
  if ($('homeDetails')) $('homeDetails').open = true;
  $('connectionDetails').open = true;
  $('connectionDetails').querySelector('summary').focus();
});
$('homeConnectPlatform').addEventListener('click', () => {
  innerTab('providers');
  navigate('providers');
  $('platformPickerTitle').focus();
});
$('viewAddedProviders').addEventListener('click', () => {
  const title = $('providerInventoryTitle');
  title.focus({preventScroll: true});
  title.scrollIntoView({block: 'start'});
});
document.querySelectorAll('[data-platform-choice]').forEach(button => button.addEventListener('click', () => providerForm(undefined,button.dataset.platformChoice)));
$('providerNextDismiss').addEventListener('click', () => { setProviderNextVisible(false); $('platformPickerTitle').focus(); });
$('addProvider').addEventListener('click', () => providerForm()); $('addPolicy').addEventListener('click', () => policyForm());
$('providerSearch').addEventListener('input', renderProviders);
for (const id of ['policyDeviceFilter', 'policyProviderFilter']) $(id).addEventListener('change', renderPolicies);
$('auditDecision').addEventListener('change', () => safely(loadAudit));
for (const id of ['auditDevice','auditProvider','auditFrom','auditTo']) $(id).addEventListener('input', () => { invalidateAudit(); empty('auditList','筛选条件已变化，请应用筛选。'); });
$('auditFiltersForm').addEventListener('submit', event => { event.preventDefault(); safely(loadAudit); }); $('refreshCredentials').addEventListener('click', () => safely(loadCredentials));
$('exportAuditJSON').addEventListener('click', () => exportAudit('json')); $('exportAuditCSV').addEventListener('click', () => exportAudit('csv'));
window.addEventListener('hufu:desktop-ready', syncKekRotation);
window.addEventListener('hufu:desktop-ready', renderUpdate);
$('checkUpdate').addEventListener('click', () => safely(checkUpdate));
$('prepareUpdate').addEventListener('click', () => safely(prepareUpdate));
$('applyUpdate').addEventListener('click', confirmUpdate);
renderUpdate();
$('rotateKek').addEventListener('click', () => {
  if (!canRotateKek || kekRotating) return;
  modal('轮换数据库加密密钥', [
    help('服务会暂停接收请求和设备连接，先在数据目录保存轮换前的数据库备份，再生成新的本机密钥。原密钥文件会保留，以便恢复这份备份。'),
    passwordField({fresh:true}),
  ], async form => {
    await recheck(form);
    kekRotating = true;
    syncKekRotation();
    text('kekRotationStatus', '正在备份、轮换并恢复服务…');
    clearTimeout(kekRotationTimer);
    kekRotationTimer = setTimeout(() => {
      text('kekRotationStatus', '尚未收到轮换结果，请检查服务是否已恢复。');
    }, 150_000);
    try {
      await api.request('/settings/kek/rotate', { method: 'POST', body: {} });
    } catch (error) {
      if (!kekRotating) return; // The native result arrived before the HTTP response.
      if (error.status === 409) {
        text('kekRotationStatus', '已有轮换正在进行，等待服务返回结果…');
        return;
      }
      if (error.status) {
        clearTimeout(kekRotationTimer);
        kekRotating = false;
        syncKekRotation();
        text('kekRotationStatus', '轮换请求被拒绝。');
        throw error;
      }
      text('kekRotationStatus', '连接已中断，等待桌面服务返回轮换结果…');
    }
  }, '备份并轮换', true);
});
window.addEventListener('hufu:kek-rotation', event => {
  const result = event.detail;
  if (!window.hufuDesktop || typeof result?.code !== 'string') return;
  clearTimeout(kekRotationTimer);
  kekRotating = false;
  const messages = {
    drain_failed: '未能完成服务排空，轮换已取消。',
    lock_busy: '另一个进程正使用数据库，本次未轮换。',
    authority_changed: '数据库中的 KEK 版本已变化，本次未轮换。',
    pending_bindings: '仍有未过期的待审批设备，请先处理再轮换。',
    backup_failed: '轮换前备份失败，本次未轮换。',
    key_storage_failed: '无法安全保存新密钥，本次未轮换。',
    nothing_to_rotate: '没有需要重新加密的记录。',
    rotation_failed: '轮换未返回成功，当前生效版本以服务读回为准。',
  };
  let message = result.code === 'rotated'
    ? `密钥已轮换到版本 ${result.version}，轮换前备份已保存。`
    : messages[result.code] ?? '轮换未完成。';
  if (result.restart_failed) {
    message += ' 服务未能恢复，请重新打开 Hufu。';
    canRotateKek = false;
    $('rotateKek').disabled = true;
    text('apiStatus', '服务未恢复');
  } else {
    syncKekRotation();
    closeEvents();
    hideCredentialPanel();
    startConsole();
  }
  text('kekRotationStatus', message);
  toast(message);
});
$('backupDatabase').addEventListener('click', backupDatabase);
$('restoreDatabase').addEventListener('click', () => $('restoreFile').click());
$('restoreFile').addEventListener('change', restoreDatabase);
$('logoutButton').addEventListener('click', () => safely(logout));
$('retryStartup').addEventListener('click', startConsole);
$('setupForm').addEventListener('submit', async event => {
  event.preventDefault();
  const submit = $('setupSubmit'); submit.disabled = true;
  let body;
  try { body = setupBody(); } catch (error) { text('setupMessage', error.message); submit.disabled = false; return; }
  try {
    const created = await api.request('/auth/first-run', { method: 'POST', body: { password: body.password } });
    // The credential is generated server side and revealed from settings behind a
    // step-up check, so the console goes straight into the session it just earned.
    $('setupPassword').value = ''; $('setupPasswordConfirm').value = '';
    text('setupMessage', `管理员 ${created?.username ?? 'admin'} 已创建。`);
    toast('设置完成；登录凭据可在「系统设置」查看');
    await connect();
  } catch (error) { text('setupMessage', errorMessage(error)); }
  finally { body && (body.password = ''); submit.disabled = false; }
});
function setLoginTotp(visible) {
  $('loginTotpRow').hidden = !visible;
  $('loginTotp').disabled = !visible;
  $('loginTotp').required = visible;
  $('loginTotp').value = '';
}
for (const id of ['loginUsername', 'loginPassword']) $(id).addEventListener('input', () => {
  if (!$('loginTotpRow').hidden) setLoginTotp(false);
});
$('loginForm').addEventListener('submit', async event => {
  event.preventDefault(); const form = event.currentTarget; const submit = form.querySelector('button'); submit.disabled = true;
  const password = $('loginPassword'), username = $('loginUsername');
  const showingCode = !$('loginTotpRow').hidden;
  const body = { username: username.value, password: password.value, totp: $('loginTotp').value.trim() };
  password.readOnly = username.readOnly = true;
  try {
    await api.request('/auth/login', { method: 'POST', body });
    password.value = ''; setLoginTotp(false); text('loginMessage', '');
    await connect();
  } catch (error) {
    if (error?.totpRequired) {
      setLoginTotp(true); text('loginMessage', '已开启二步验证，请打开手机验证器。'); $('loginTotp').focus();
    } else if (showingCode && error?.status === 401) {
      setLoginTotp(true); text('loginMessage', '登录没成功，请核对最新动态码或重新输入登录密钥。'); $('loginTotp').focus();
    } else {
      password.value = ''; setLoginTotp(false);
      text('loginMessage', error?.status === 401 ? '登录没成功，请核对账号和登录密钥。'
        : error?.status === 429 ? '尝试次数过多，请稍后再试。' : errorMessage(error));
    }
  } finally { password.readOnly = username.readOnly = false; body.password = ''; body.totp = ''; submit.disabled = false; }
});
$('passkeyLogin').addEventListener('click', () => safely(async () => {
  if (!window.PublicKeyCredential) return toast('当前浏览器不支持通行密钥');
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
  event.target.checked = !wanted;
  // The switch is a credential decision: it needs a fresh step-up in both
  // directions, so it goes through the shared confirmation modal.
  confirmAction(wanted ? '开启「需要密码登录」' : '关闭「需要密码登录」',
    wanted ? '下次启动桌面版需要登录密钥；如果开启了二步验证，还需填写动态码。当前会话不受影响。' : '桌面版将不再要求密码即可进入控制台；Web 模式仍然需要登录。',
    '/auth/password-login', 'PUT', { enabled: wanted }, true, loadSettings, true);
});
async function displayInitialCredentials(password) {
  const body = password ? { password } : {};
  const session = state.session;
  const epoch = ++credentialRevealEpoch;
  const stillVisible = () => credentialRevealEpoch === epoch && state.session === session &&
    state.view === 'settings' && !$('settings-security').hidden;
  try {
    const result = await api.request('/auth/password/reveal', { method: 'POST', body });
    if (!stillVisible()) return;
    text('credentialPassword', result.password ?? '—');
    $('credentialPanel').inert = false;
    $('credentialPanel').hidden = false;
    $('revealCredentials').setAttribute('aria-expanded', 'true');
    $('savedCredentials').hidden = !state.session?.initialCredentialsAvailable || state.initialCredentialsSaved;
    $('credentialPanel').querySelector('button')?.focus();
    toast('请把登录密钥保存到可信位置');
  } catch (error) {
    if (stillVisible()) throw error;
  } finally { body.password = ''; }
}
function openRevealVerification() {
  modal('验证后查看登录密钥', [help('请先输入当前管理员登录密钥。验证成功后才会显示保存的登录信息。'), passwordField({fresh:true})], async form => {
    const field = form.elements.namedItem('admin_password');
    const current = field.value; field.value = '';
    await displayInitialCredentials(current);
  }, '验证并查看');
}
$('revealCredentials').addEventListener('click', () => {
  if (state.session?.initialCredentialsAvailable ||
      (state.passwordLogin?.desktop_hosted && state.passwordLogin?.enabled === false)) {
    const session = state.session;
    displayInitialCredentials().catch(error => {
      if (state.session !== session || state.view !== 'settings' || $('settings-security').hidden) return;
      if (error?.status !== 401) return toast(errorMessage(error));
      if (state.session) state.session.initialCredentialsAvailable = false;
      openRevealVerification();
    });
    return;
  }
  openRevealVerification();
});
$('savedCredentials').addEventListener('click', () => {
  if ($('credentialPanel').hidden || $('savedCredentials').hidden) return;
  // This records a choice in this open console only. It neither persists the
  // credentials nor changes which sessions the server may reveal them to.
  state.initialCredentialsSaved = true;
  hideCredentialPanel();
  renderHome();
  navigate('overview', true);
});
$('hideCredentials').addEventListener('click', () => { hideCredentialPanel(); $('revealCredentials').focus(); });
$('copyCredentialPassword').addEventListener('click', () => safely(async () => { await navigator.clipboard.writeText($('credentialPassword').textContent); toast('已复制登录密钥'); }));
$('adminAuthForm').addEventListener('submit', event => {
  event.preventDefault();
  const input = $('newAdminPassword');
  const password = input.value; input.value = '';
  if (password.length < 8 || password.trim() !== password) return toast('新密钥至少 8 位，开头和结尾不能有空格');
  modal('确认更换管理员登录密钥', [help('先验证当前密钥。更换后，旧密钥和已登录的会话会失效，请用新密钥重新登录。'), passwordField({fresh:true})], async form => {
    await recheck(form);
    await api.request('/settings/auth', { method: 'PUT', body: { password } });
    hideCredentialPanel();
    toast('登录密钥已更换，请用新密钥重新登录');
    setTimeout(showLogin, 400);
  }, '验证并更换');
});
function changeTotpForm(enabled) {
  const proof = passwordField();
  const password = proof.querySelector('input');
  const codeLabel = field('totp_code', '验证器此刻显示的 6 位动态码', {type:'password'});
  const code = codeLabel.querySelector('input'); code.inputMode = 'numeric';
  code.pattern = '[0-9]{6}'; code.maxLength = 6; code.autocomplete = 'one-time-code';
  const seedLabel = node('div', 'credential-value');
  const seed = node('code', 'copyable');
  seedLabel.append(seed, button('复制设置密钥', async () => {
    await navigator.clipboard.writeText(seed.textContent); toast('已复制设置密钥');
  }));
  const setup = button('显示设置密钥', async () => {
    if (setup.disabled) return;
    setup.disabled = true;
    const form = $('modalForm');
    const errorBox = $('modalError'); errorBox.hidden = true;
    try {
      await recheck(form);
      const result = await api.request('/settings/totp/setup');
      if (!setup.isConnected) return;
      if (!result?.totp_seed) throw new FormInputError('没有读到设置密钥，请重试。');
      seed.textContent = result.totp_seed;
      result.totp_seed = '';
      proof.hidden = true; password.disabled = true; password.required = false;
      setup.hidden = true; seedLabel.hidden = false;
      codeLabel.hidden = false; code.disabled = false; $('modalSubmit').hidden = false;
      code.focus();
    } catch (error) {
      if (setup.isConnected) {
        text('modalError', error instanceof StepUpPrompt || error?.stepUpRequired
          ? '确认管理员登录密钥后才能查看。'
          : error?.status === 401 ? '无法验证登录密钥，请核对后重试。' : errorMessage(error));
        errorBox.hidden = false;
      }
    } finally { setup.disabled = false; }
  });
  seedLabel.hidden = true;
  if (enabled) { codeLabel.hidden = true; code.disabled = true; }
  const description = enabled
    ? '手机验证器会生成每半分钟更换的 6 位数字。先显示设置密钥，在验证器里手动新增「虎符」账号并粘贴密钥，再把当前数字填回来。'
    : '关闭后，浏览器登录只需要管理员登录密钥。请先输入旧验证器上的 6 位数字，确认是你本人操作。';
  modal(enabled ? '开启二步验证' : '关闭二步验证',
    enabled ? [help(description), proof, setup, seedLabel, codeLabel] : [help(description), codeLabel, proof],
    async form => {
      if (enabled && seedLabel.hidden) return;
      await recheck(form);
      await api.request('/settings/totp', {method:'PUT', body:{enabled, code:code.value}});
      showLogin();
      text('loginMessage', enabled ? '二步验证已开启，请重新登录。' : '二步验证已关闭，请用管理员登录密钥重新登录。');
    }, enabled ? '验证并开启' : '确认关闭', !enabled, '登录与安全');
  if (enabled) $('modalSubmit').hidden = true;
}
$('manageTotp').addEventListener('click', () => {
  if (typeof state.totpEnabled === 'boolean') changeTotpForm(!state.totpEnabled);
});
$('modalClose').addEventListener('click', () => closeModal()); document.querySelectorAll('[data-modal-close]').forEach(b => b.addEventListener('click', () => closeModal()));
$('modalForm').addEventListener('submit', async event => {
  event.preventDefault(); if (modalBusy || !modalSubmit || $('modalSubmit').hidden) return; modalBusy = true; $('modalSubmit').disabled = true; $('modalError').hidden = true;
  const form = event.currentTarget;
  let clearSecrets = true;
  try { await modalSubmit(form); closeModal(true); }
  catch (error) {
    if (error instanceof StepUpPrompt) {
      // No request using the entered fields has been sent. Leave the masked
      // fields in this open form for the final confirmation; do not copy them.
      clearSecrets = false;
    } else {
      const adminInput = form.elements.namedItem('admin_password');
      if (error?.stepUpRequired && adminInput) promptStepUp(adminInput);
      text('modalError', error?.stepUpRequired ? '本次确认已到期，请重新核对信息，再确认提交。' : errorMessage(error));
      $('modalError').hidden = false;
    }
  }
  finally { if (clearSecrets) $('modalBody').querySelectorAll('input[type=password]').forEach(input => input.value = ''); modalBusy = false; $('modalSubmit').disabled = false; if (!$('modal').hidden) $('modalBody').firstElementChild?.dispatchEvent(new Event('hufu:modal-submit-finished')); }
});
document.addEventListener('keydown', event => {
  if ($('modal').hidden) return;
  if (event.key === 'Escape') {
    // The browser owns Escape while a native picker is open; keep the form.
    if (CSS.supports('selector(select:open)') && $('modal').querySelector('select:open')) return;
    closeModal();
  }
  if (event.key === 'Tab') { const focusable = [...$('modal').querySelectorAll('button:not(:disabled),input,select,textarea,summary,a[href]')].filter(el => !el.disabled && !el.closest('[inert]') && el.getClientRects().length); const first = focusable[0], last = focusable.at(-1); if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); } else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); } }
});
setInterval(updateCountdowns, 1000);
window.addEventListener('pagehide', closeEvents);
navigate(location.hash.slice(1));
async function completeOAuthCallback() {
  const url = new URL(location.href);
  const query = url.searchParams;
  history.replaceState(null,'','/');
  let chosen;
  try {
    chosen = platformById(sessionStorage.getItem(oauthWizardChoiceKey));
    sessionStorage.removeItem(oauthWizardChoiceKey);
  } catch {}
  const one = name => query.getAll(name).length === 1;
  let result, failed=true;
  if (one('state') && ((one('code') && !query.has('error')) || (one('error') && !query.has('code')))) {
    try {
      result=await api.request('/providers/oauth/git/finish',{method:'POST',body:{state:query.get('state'),code:query.get('code') ?? '',denied:query.has('error')}});
      failed=false;
    } catch {}
  }
  await startConsole();
  if (failed) {toast('OAuth 授权未完成，请从平台页面重新发起。');return;}
  navigate('providers',true);
  if (result?.id) {
    const choice = chosen?.kind === 'oauth2git' ? chosen : platformById('oauth2git');
    await showSavedProviderWizard(result.id,choice.label,choice,true);
  }
}
if (location.pathname==='/oauth/git/callback') completeOAuthCallback();
else startConsole();
