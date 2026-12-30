// Offline C9 presentation regressions run the shipped app with a small DOM/clock adapter.
// No network, real credential, browser package, or application source rewrite is required.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createNotices } from '../assets/notices.js';
import vm from 'node:vm';
import { policyOptions, policySelection, validModelRepository } from '../assets/policy-options.js';
import { providerFields, providerConfig, modelProviderOrigin, ociUsername, basicRegistryCredentials, githubRepositories } from '../assets/provider-options.js';
import { wizardGuide } from '../assets/provider-wizard-data.js';
import { bindTabKeys, syncTabStops } from '../assets/accessible-tabs.js';

const source = await readFile(new URL('../assets/app.js', import.meta.url), 'utf8');
const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
const initialNow = Date.UTC(2026, 11, 1, 2);

function consoleApp() {
  class Element {
    constructor(tag) { this.tagName = tag; this.children = []; this.dataset = {}; this.listeners = {}; this.value = ''; this.hidden = false; this.disabled = false; this.className = ''; this._text = ''; this.style = { removeProperty() {} }; }
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
    set textContent(value) { this._text = String(value); this.children = []; }
    append(...children) { for (const child of children) { if (child.parentElement) child.parentElement.children = child.parentElement.children.filter(el => el !== child); child.parentElement = this; this.children.push(child); } }
    replaceChildren(...children) { for (const child of this.children) child.parentElement = null; this.children = []; this._text = ''; this.append(...children); }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
    focus() {}
    click() {this.listeners.click?.();}
    contains(other) { for (let el = other; el; el = el.parentElement) if (el === this) return true; return false; }
    getClientRects() { for (let el = this; el; el = el.parentElement) if (el.hidden) return []; return [{}]; }
    reset() {}
    matches(selector) {
      if (selector.startsWith('.')) return selector.slice(1).split('.').every(c => this.className.split(' ').includes(c));
      if (selector === '[data-expires]') return 'expires' in this.dataset;
      const input = selector.match(/^input\[type=(\w+)\]$/);
      return input ? this.tagName === 'input' && this.type === input[1] : this.tagName === selector;
    }
    querySelectorAll(selector) { return this.children.flatMap(child => [...(selector.split(',').some(s => child.matches(s)) ? [child] : []), ...child.querySelectorAll(selector)]); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
    closest(selector) { return this.matches(selector) ? this : this.parentElement?.closest(selector) ?? null; }
    get classList() {
      const element = this;
      return { add(c) { if (!element.className.split(' ').includes(c)) element.className += ' ' + c; }, remove(c) { element.className = element.className.split(' ').filter(v => v !== c).join(' '); }, contains(c) { return element.className.split(' ').includes(c); }, toggle(c, force) { const on = force ?? !this.contains(c); if (on) this.add(c); else this.remove(c); } };
    }
  }
  const ids = new Map([...html.matchAll(/id="([^"]+)"/g)].map(([, id]) => [id, new Element('div')]));
  const $ = id => { assert.ok(ids.has(id), `app references an existing DOM id: ${id}`); return ids.get(id); };
  const modalFrame = new Element('section'); modalFrame.className = 'dialog'; modalFrame.offsetHeight = 240; $('modal').append(modalFrame); $('modal').hidden = true;
  $('sideGateway').append(Object.assign(new Element('i'), { className: 'led' }));
  const document = { getElementById: $, createElement: tag => new Element(tag), createTextNode: value => Object.assign(new Element('#text'), { textContent: value }), body: new Element('body'), activeElement: null, addEventListener() {}, querySelectorAll: selector => [...new Set([...ids.values()].flatMap(el => el.querySelectorAll(selector)))] };
  let clock = initialNow, interval, clipboard = '', request = async () => ({}), csrf = () => new Promise(() => {});
  class Clock extends Date { static now() { return clock; } }
  class Events {
    static instances = [];
    static CLOSED = 2;
    readyState = 0;
    constructor(url) { this.url = url; this.listeners = {}; this.closed = false; Events.instances.push(this); }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    close() { this.closed = true; }
  }
  let timerSeq=0; const timers=new Map(); let downloadBlob;
  const fakeToastify = options => ({
    showToast() { $(options.selector).append(options.node); },
  });
  const context = vm.createContext({ createNotices: options => createNotices({ ...options, toastify: fakeToastify, schedule: () => 1, cancel() {} }), bindTabKeys, syncTabStops, policyOptions, policySelection, validModelRepository, providerFields, providerConfig, modelProviderOrigin, ociUsername, basicRegistryCredentials, githubRepositories, wizardGuide, document, Date: Clock, URL:class extends URL {static createObjectURL(blob){downloadBlob=blob;return 'blob:test';} static revokeObjectURL(){}}, Blob, URLSearchParams, EventSource: Events, location: { origin: 'https://127.0.0.1:8443', hash: '', search:'' }, history: { replaceState() {} }, navigator: { clipboard: { async writeText(value) { clipboard = value; } } }, window: { addEventListener() {} }, api: { csrf: () => csrf(), request: (...args) => request(...args) }, idPath: id => id, initLayout() {}, prefs: { get: () => '' }, setTheme() {}, setAccessibility() {}, setTimeout: fn => {const id=++timerSeq;timers.set(id,fn);return id;}, clearTimeout(id) {timers.delete(id);}, setInterval: fn => { interval = fn; } });
  vm.runInContext(source.replace(/^import .*;\r?$/gm, '') + '\nglobalThis.app = { state, date, ttl, timeMillis, expired, gateway, loadDevices, loadCollection, loadAudit, exportAudit, confirmAction, syncLocalEnrollment, loadSettings, renderProviders, loadCredentials, actionsOf, auditRows, openEvents, providerForm, startConsole, safely, resetUpdate, renderUpdate, submit: form => modalSubmit(form) };', context);
  return { app: context.app, $, Events, document, setCSRF(fn) { csrf = fn; }, setRequest(fn) { request = fn; }, setDesktop() { context.window.hufuDesktop = {}; context.app.renderUpdate(); }, setHost(authenticate) {context.location.search='?host=desktop';context.window.hufuDesktop={authenticate};}, setWebView(postMessage) {context.window.chrome={webview:{postMessage}};}, async flushTimers(){const pending=[...timers.values()];timers.clear();for(const f of pending)await f();await new Promise(resolve=>setImmediate(resolve));}, get downloadBlob(){return downloadBlob;}, advance(ms) { clock += ms; interval(); }, get clipboard() { return clipboard; }, form() { const fields = $('modalBody').querySelectorAll('input,select'); return { elements: { namedItem: name => fields.find(f => f.name === name) } }; } };
}

const pin = digit => 'sha256:' + digit.repeat(64);

test('pending_bind_requests takes priority, preserves empty canonical queues and legacy fallbacks', async () => {
  const c = consoleApp(), expires_at = initialNow / 1000 + 300;
  const pending = { id: 'bind-1', hostname: 'pending host', expires_at };
  let payload = { devices: [{ id: 'device-1', status: 'active' }], pending_bind_requests: [pending], pending: [{ id: 'wrong' }] };
  c.setRequest(async () => payload);
  await c.app.loadDevices();
  assert.equal(c.app.state.pending[0].id, 'bind-1');
  assert.equal(c.app.state.devices.length, 1);
  const approve = c.$('pendingList').querySelector('.button.primary');
  assert.equal(approve.disabled, false);
  assert.match(c.$('pendingList').textContent, /300 秒/);
  c.advance(1000); assert.match(c.$('pendingList').textContent, /299 秒/); assert.equal(approve.disabled, false);
  c.advance(299000); assert.equal(approve.disabled, true); assert.match(c.$('pendingList').textContent, /已到期/);
  payload = { pending_bind_requests: [], pending: [pending] }; await c.app.loadDevices(); assert.equal(c.app.state.pending.length, 0);
  for (const key of ['pending', 'pending_requests']) { payload = { [key]: [pending] }; await c.app.loadDevices(); assert.equal(c.app.state.pending[0].id, 'bind-1'); }
  payload = { devices: [{ ...pending, status: 'pending' }] }; await c.app.loadDevices(); assert.equal(c.app.state.pending[0].id, 'bind-1'); assert.equal(c.app.state.devices.length, 0);
});

test('normal anonymous Web startup falls back to login without a session-expired toast', async () => {
  const c = consoleApp(), paths = [];
  c.$('toast').hidden = true;
  c.setCSRF(async () => {});
  c.setRequest(async path => {
    paths.push(path);
    if (path === '/auth/bootstrap') return { required: false };
    throw Object.assign(new Error('unauthenticated'), { status: 401 });
  });
  await c.app.startConsole();
  assert.deepEqual(paths, ['/auth/bootstrap', '/session']);
  assert.equal(c.document.body.dataset.consoleState, 'login');
  assert.equal(c.$('startupScreen').hidden, true);
  assert.equal(c.$('loginScreen').hidden, false);
  assert.equal(c.$('appMain').inert, true);
  assert.equal(c.$('toast').hidden, true);
});

test('service errors have a retry state distinct from an expired authenticated session', async () => {
  const c = consoleApp();
  const unauthorized = () => { throw Object.assign(new Error('会话已过期，请重新登录'), { status: 401 }); };
  c.setCSRF(async () => { throw Object.assign(new Error('unavailable'), { status: 503 }); });
  await c.app.startConsole();
  assert.equal(c.document.body.dataset.consoleState, 'error');
  assert.equal(c.$('retryStartup').hidden, false);
  assert.equal(c.$('appMain').inert, true);
  c.app.state.session = { username: 'test-admin' };
  await c.app.safely(unauthorized);
  assert.equal(c.document.body.dataset.consoleState, 'login');
  assert.match(c.$('toast').textContent, /会话已过期/);
});

test('Unix seconds, numeric data attributes and RFC3339 render in the correct time scale', () => {
  const { app } = consoleApp(), seconds = initialNow / 1000;
  assert.equal(app.timeMillis(seconds), initialNow);
  assert.equal(app.timeMillis(String(seconds)), initialNow);
  assert.equal(app.date(seconds), new Date(initialNow).toLocaleString('zh-CN'));
  assert.equal(app.date(new Date(initialNow).toISOString()), app.date(seconds));
  assert.equal(app.ttl(seconds + 300), '300 秒');
  for (const missing of [0, '0', null, undefined, '', 'invalid', -1, Infinity]) { assert.equal(app.date(missing), '—'); assert.equal(app.ttl(missing), '—'); assert.equal(app.expired(missing), true); }
});

test('overview renders both confirmed SPKI fields and copies only the tunnel pin into trust command', async () => {
  const c = consoleApp();
  c.app.gateway({ gateway: { status: 'ready', tunnel_address: 'gateway.example.test:443', spki_fingerprint: pin('a'), admin_spki_fingerprint: pin('b') }, metrics: { active_devices: 1, pending_requests: 2, pending_devices: 99, active_credentials: 3, today_allow: 4, today_deny: 0 } });
  assert.equal(c.$('adminSpkiFingerprint').textContent, pin('b')); assert.equal(c.$('spkiFingerprint').textContent, pin('a'));
  assert.equal(c.$('copyTrust').disabled, false); assert.equal(c.$('copyAdminSpki').disabled, false);
  await c.$('copyTrust').listeners.click(); assert.equal(c.clipboard, `hufu trust add --server gateway.example.test:443 --pin ${pin('a')}`);
  await c.$('copyAdminSpki').listeners.click(); assert.equal(c.clipboard, pin('b'));
  assert.equal(c.$('metricPending').textContent, '2'); assert.equal(c.$('metricDeny').textContent, '0');
  assert.match(html, /管理入口证书指纹（浏览器）/); assert.match(html, /客户端信任指纹（hufu trust add 用）/);
  c.app.gateway({ gateway: { tunnel_address: '[::1]:443', spki_fingerprint: pin('a') } }); assert.equal(c.$('copyTrust').disabled, false);
  for (const gateway of [{ tunnel_address: 'gateway.example.test:443', admin_spki_fingerprint: pin('b') }, { tunnel_address: 'gateway.example.test:443;echo unsafe', spki_fingerprint: pin('a') }]) { c.app.gateway({ gateway }); assert.equal(c.$('copyTrust').disabled, true); assert.equal(c.$('trustCommand').textContent, ''); }
});

test('provider status is authoritative and does not imply credential presence', () => {
  const c = consoleApp();
  c.app.state.providers = [{ id: 'p1', name: 'upstream', status: 'active', kind: 'genericgit', base_url: 'https://example.test', token_expires_at: initialNow / 1000 + 3600 }];
  c.app.renderProviders(); assert.match(c.$('providerList').textContent, /启用/); assert.match(c.$('providerList').textContent, /未配置/); assert.match(c.$('providerList').textContent, /2026/);
  c.app.state.providers[0] = { ...c.app.state.providers[0], status: 'disabled', enabled: true, credential_configured: true };
  c.app.renderProviders(); assert.match(c.$('providerList').textContent, /已暂停/); assert.match(c.$('providerList').textContent, /已配置/);
});

test('policies read explicit actions and legacy actions_json without granting write', () => {
  const { app } = consoleApp();
  for (const policy of [{ actions: ['git:pull'] }, { actions_json: '["git:pull"]' }]) { const actions = app.actionsOf(policy); assert.equal(actions.length, 1); assert.equal(actions[0], 'git:pull'); assert.equal(actions.includes('git:push'), false); }
});

test('credential ledger reads status/retry_count and seconds until expiry', async () => {
  const c = consoleApp();
  c.setRequest(async () => [{ id: 'cred-1', status: 'revoke_pending', retry_count: 3, expires_at: initialNow / 1000 + 90, revoke_supported: true }]);
  await c.app.loadCredentials(); assert.match(c.$('credentialList').textContent, /revoke_pending/); assert.match(c.$('credentialList').textContent, /重试 3 次/); assert.match(c.$('credentialList').textContent, /90 秒/);
});

test('C9 SSE keeps transient reconnects, refreshes durable rows and restarts on gap or closed', async () => {
  const c = consoleApp(); c.app.state.session={}; c.app.state.view='audit';
  let reads=0;
  c.setRequest(async path => {assert.equal(path,'/audit');reads++;return [{id:'disk-1', actor_type:'device', device_id:'d1', time:new Date(initialNow).toISOString(), kind:'git:pull', outcome:'ALLOW'}]});
  c.app.openEvents(); const stream=c.Events.instances[0];
  stream.onopen(); await c.flushTimers(); assert.equal(reads,1);
  stream.onerror(); c.app.openEvents(); assert.equal(c.Events.instances.length,1); assert.equal(stream.closed,false);
  const event={id:'stream-1',time:new Date(initialNow).toISOString(),kind:'git:pull',outcome:'ALLOW'};
  stream.listeners.audit({data:JSON.stringify(event),lastEventId:event.id}); await c.flushTimers();
  assert.equal(reads,2); assert.equal(c.app.state.audit.length,1); assert.equal(c.app.state.audit[0].id,'disk-1'); assert.match(c.$('auditList').textContent,/设备：d1/);
  for(const data of [{id:'bad', ts:initialNow, action:'git:push',decision:'DENY'}, {...event,secret:'rejected'}]) stream.listeners.audit({data:JSON.stringify(data),lastEventId:data.id});
  stream.listeners.audit({data:JSON.stringify(event),lastEventId:'wrong'});await c.flushTimers();assert.equal(reads,2);
  stream.listeners.gap();assert.equal(stream.closed,true);await c.flushTimers();assert.equal(c.Events.instances.length,2);assert.equal(reads,3);
  const next=c.Events.instances[1];next.onopen();await c.flushTimers();assert.equal(reads,4);
  next.readyState=c.Events.CLOSED;next.onerror();await c.flushTimers();assert.equal(c.Events.instances.length,3);assert.equal(reads,5);
});
test('management paging traverses 201 and 501 rows, retaining pending scope and refusing bad cursors', async () => {
  const c=consoleApp();
  for(const [key,count] of [['devices',201],['policies',501],['providers',201],['credentials',201]]) {
    const ids=Array.from({length:count},(_,i)=>({id:key+'-'+i}));
    const calls=[];
    c.setRequest(async(path,{query:{limit,offset}})=>{calls.push(offset);assert.equal(path,'/'+key);return {[key]:ids.slice(offset,offset+limit),pending_bind_requests:[{id:'pending'}],next_offset:offset+limit<count?offset+limit:null};});
    const result=await c.app.loadCollection('/'+key,key);
    assert.equal(result[key].length,count);assert.equal(result[key].at(-1).id,key+'-'+(count-1));assert.equal(result.pending_bind_requests[0].id,'pending');assert.equal(calls.length,Math.ceil(count/100));
  }
  c.setRequest(async()=>({devices:[{id:'one'}],next_offset:0}));
  await assert.rejects(c.app.loadCollection('/devices','devices'),/分页响应异常/);
});
test('audit export requires successful current-query REST snapshot; failed refresh never exports old records', async () => {
  const c=consoleApp(); let fail=false;
  c.setRequest(async()=>{if(fail)throw Object.assign(new Error('fixture failure'),{status:503});return [{id:'disk-1',actor_type:'device',device_id:'d1',provider_id:'p1',outcome:'ALLOW'}]});
  await c.app.loadAudit(); c.app.exportAudit('json'); const blob=c.downloadBlob;
  assert.equal(JSON.parse(await blob.text())[0].device_id,'d1');
  assert.equal(c.$('exportAuditJSON').disabled,false);
  c.$('auditDevice').value='d2'; c.app.exportAudit('json'); assert.equal(c.downloadBlob,blob);
  fail=true;await c.app.loadAudit();assert.equal(c.app.state.audit.length,0);assert.equal(c.$('exportAuditJSON').disabled,true);
  c.app.exportAudit('json');assert.equal(c.downloadBlob,blob);
  c.app.auditRows('auditList',[{id:'unattributed',kind:'git:pull',outcome:'ALLOW'}]);assert.match(c.$('auditList').textContent,/来源未提供/);assert.doesNotMatch(c.$('auditList').textContent,/本机/);
});
test('committed pending-effect response reads authority and is not shown as unsubmitted', async()=>{
  const c=consoleApp();let after=0;
  c.setRequest(async()=>{throw Object.assign(new Error('fixture failure'),{status:503,stateCommittedEffectPending:true});});
  c.app.confirmAction('暂停','确认','/devices/d1/pause','POST',{},false,async()=>{after++});
  await c.app.submit(c.form()); assert.equal(after,1); assert.match(c.$('toast').textContent,/状态已提交，回收待处理/);
});
test('local enrollment requires bridge, connected gateway and valid access code; IP not a fake field', async()=>{
  const c=consoleApp(); const outgoing=[]; c.setWebView(x=>outgoing.push(x));
  c.app.gateway({gateway:{status:'running'}});assert.equal(c.$('enrollLocal').disabled,true);
  c.app.gateway({gateway:{status:'running',access_code:'HU1-ABCD1234'}});assert.equal(c.$('enrollLocal').disabled,false);
  c.$('enrollLocal').listeners.click();assert.equal(outgoing.length,1);assert.equal(c.$('enrollLocal').disabled,true);
  assert.match(html,/id="cliPathState"[^>]*role="status"/);assert.doesNotMatch(html,/id="managePasskey"/);assert.match(html,/id="passkeyLogin" hidden/);
  c.setRequest(async()=>({devices:[{id:'d1',status:'active',last_ip:'192.0.2.1'}]}));await c.app.loadDevices();assert.doesNotMatch(c.$('deviceList').textContent,/192.0.2.1|IP 地址/);
});
test('desktop bootstrap uses native authenticator, web does not post desktop admission', async()=>{
  const c=consoleApp();const paths=[];let invoked=0;
  c.setHost(async()=>{invoked++});c.setCSRF(async()=>{});
  c.setRequest(async path=>{paths.push(path);if(path==='/auth/bootstrap')return {required:false,passkey_enabled:false};throw Object.assign(new Error('fixture'),{status:401})});
  await c.app.startConsole();assert.equal(invoked,1);assert.deepEqual(paths,['/auth/bootstrap','/session']);assert.equal(c.$('passkeyLogin').hidden,true);
});

test('provider credential inputs stay password-only and clear before writes without response echo', async () => {
  const c = consoleApp(); c.app.providerForm({ id: 'provider-1' }); const form = c.form();
  const credential = form.elements.namedItem('credential'), password = form.elements.namedItem('admin_password');
  assert.equal(credential.type, 'password'); assert.equal(password.type, 'password'); assert.equal(credential.value, '');
  credential.value = 'ephemeral-fixture-input'; password.value = 'ephemeral-recheck-input';
  let writes = 0;
  c.setRequest(async (path, options) => { assert.equal(password.value, ''); if (path.endsWith('/credentials')) { assert.equal(credential.value, ''); assert.equal(options.body.credential, 'ephemeral-fixture-input'); writes++; } return []; });
  await c.app.submit(form); assert.equal(writes, 1); assert.equal(credential.value, ''); assert.equal(c.$('providerList').textContent.includes('ephemeral-fixture-input'), false);
});

test('model provider creates with an empty token and immutable official origin', async () => {
  for (const [driver, origin] of [['huggingface','https://huggingface.co'],['modelscope','https://www.modelscope.cn']]) {
    const c = consoleApp();
    c.app.providerForm(undefined, 'registry:' + driver);
    c.$('providerWizardContinue').onclick();
    const form = c.form();
    const credential = form.elements.namedItem('credential');
    const endpoint = form.elements.namedItem('base_url');
    assert.equal(credential.type, 'password');
    assert.equal(Boolean(credential.required), false);
    assert.equal(endpoint.readOnly, true);
    assert.equal(endpoint.value, origin);
    endpoint.value = 'https://wrong.example';
    form.elements.namedItem('admin_password').value = 'synthetic-recheck';
    let posted = false;
    c.setRequest(async (path, opts) => {
      if (path === '/providers' && opts?.method === 'POST') {
        posted = true;
        assert.equal(opts.body.kind, 'registry');
        assert.equal(opts.body.config.driver, driver);
        assert.equal(opts.body.base_url, origin);
        assert.equal(opts.body.credential, '');
      }
      return {};
    });
    await c.app.submit(form);
    assert.equal(posted, true);
  }
});

test('OAuth replacement submits the refresh token and optional client secret only in the write-only credential', async () => {
  for (const client_secret of ['', 'synthetic-client-fixture']) {
    const c=consoleApp();
    c.app.providerForm({id:'oauth-fixture',kind:'oauth2git'});
    const form=c.form(), input=name=>form.elements.namedItem(name);
    assert.equal(input('client_secret').type,'password');
    assert.equal(input('credential').type,'password');
    input('credential').value='synthetic-refresh-fixture';
    input('client_secret').value=client_secret;
    input('admin_password').value='synthetic-recheck';
    let writes=0;
    c.setRequest(async (path,opts)=>{
      if (path.endsWith('/credentials')) {
        assert.deepEqual(Object.keys(opts.body),['credential']);
        assert.deepEqual(JSON.parse(opts.body.credential),{refresh_token:'synthetic-refresh-fixture',client_secret});
        assert.equal(input('client_secret').value,'');
        assert.equal(input('credential').value,'');
        writes++;
      }
      return [];
    });
    await c.app.submit(form);
    assert.equal(writes,1);
  }
});

test('home QR is loaded only while disclosed and removed immediately on ancestor close', () => {
  const c=consoleApp();
  c.$('homeDetails').open=true;
  c.$('connectionDetails').open=true;
  c.app.gateway({gateway:{access_code:'HU1-SYNTHETIC-EXAMPLE'}});
  const image=c.$('accessQr'), row=c.$('accessQrRow'), button=c.$('qrToggle');
  assert.equal(image.src,undefined);
  button.listeners.click(); // hidden advanced controls must not load the QR
  assert.equal(image.src,undefined);
  c.$('connectionAdvanced').open=true;
  button.listeners.click();
  assert.equal(image.src,undefined);
  button.listeners.click();
  assert.equal(image.src,'/api/v1/access-code/qr');
  assert.equal(button['aria-expanded'],'true');
  assert.equal(row.hidden,false);
  c.$('connectionAdvanced').open=false;
  c.$('connectionAdvanced').listeners.toggle();
  assert.equal(row.hidden,true);
  assert.equal(image.hidden,true);
  assert.equal(image.src,undefined);
  assert.equal(button['aria-expanded'],'false');
});

test('first-connection wizard starts with preparation and cannot submit hidden credential fields', async () => {
  const c = consoleApp();
  c.app.providerForm(undefined, 'npm');
  const config = c.$('modalBody').children[1];
  const form = c.form();
  assert.equal(config.hidden, true);
  assert.equal(config.inert, true);
  assert.equal(config.disabled, true);
  assert.equal(c.$('modalSubmit').hidden, true);
  await assert.rejects(() => c.app.submit(form), /继续填写/);
  c.$('providerWizardContinue').onclick();
  assert.equal(config.hidden, false);
  assert.equal(config.disabled, false);
  assert.equal(c.$('modalSubmit').hidden, false);
  form.elements.namedItem('credential').value = 'synthetic-fixture-never-copy';
  form.elements.namedItem('admin_password').value = 'synthetic-admin-never-copy';
  c.$('providerWizardBack').onclick();
  assert.equal(config.hidden, true);
  assert.equal(form.elements.namedItem('credential').value, '');
  assert.equal(form.elements.namedItem('admin_password').value, '');
});

test('a failed private model setup cannot silently retry as public', async () => {
  const c = consoleApp();
  c.app.providerForm(undefined, 'registry:huggingface');
  c.$('providerWizardContinue').onclick();
  const form = c.form();
  form.elements.namedItem('credential').value = 'synthetic-private-fixture';
  form.elements.namedItem('admin_password').value = 'synthetic-admin';
  let sends = 0;
  c.setRequest(async (path, opts) => {
    if (path === '/providers' && opts?.method === 'POST') {
      sends++;
      assert.equal(opts.body.credential, 'synthetic-private-fixture');
      throw Object.assign(new Error('拒绝写入'), {status:400});
    }
    return {};
  });
  await assert.rejects(() => c.app.submit(form), /拒绝写入/);
  assert.equal(form.elements.namedItem('credential').value, '');
  form.elements.namedItem('admin_password').value = 'synthetic-admin';
  await assert.rejects(() => c.app.submit(form), /请重新填写访问令牌/);
  assert.equal(sends, 1);
});

test('Basic-compatible package registry sends its named account as structured write-only credentials', async () => {
  const c = consoleApp();
  c.app.providerForm(undefined, 'registry:maven');
  c.$('providerWizardContinue').onclick();
  const form = c.form();
  form.elements.namedItem('base_url').value = 'https://packages.example';
  form.elements.namedItem('registry_username').value = 'team-ci';
  form.elements.namedItem('credential').value = 'synthetic-token';
  form.elements.namedItem('admin_password').value = 'synthetic-admin';
  let sends = 0;
  c.setRequest(async (path, opts) => {
    if (path === '/providers' && opts?.method === 'POST') {
      sends++;
      assert.equal(opts.body.config.driver, 'maven');
      assert.deepEqual(JSON.parse(opts.body.credential), {username:'team-ci',token:'synthetic-token'});
      assert.equal(form.elements.namedItem('credential').value, '');
    }
    return {};
  });
  await c.app.submit(form);
  assert.equal(sends, 1);
});

test('update check is user-initiated and unsupported Web entry only shows manual instructions', async () => {
  const c = consoleApp();
  const requests = [];
  c.setRequest(async (path, opts) => {
    requests.push([path, opts]);
    return { currentVersion: '0.1.0', latestVersion: '0.2.0-rc.1', updateAvailable: true, canInstall: true,
      releaseName: 'Release candidate', publishedAt: '2026-12-29T00:00:00Z', channel: 'rc',
      releaseUrl: 'https://github.com/bloodarea/hufu/releases/tag/v0.2.0-rc.1' };
  });
  assert.equal(requests.length, 0);
  assert.equal(c.$('updateDetails').hidden, true);
  assert.equal(c.$('prepareUpdate').hidden, true);
  await c.$('checkUpdate').listeners.click();
  assert.deepEqual(requests.map(r => r[0]), ['/update/check']);
  assert.equal(c.$('aboutVersion').textContent, '0.1.0');
  assert.equal(c.$('sideVersion').textContent, '0.1.0');
  assert.match(c.$('updateStatus').textContent, /新版本/);
  assert.equal(c.$('updateLatestVersion').textContent, '0.2.0-rc.1');
  assert.match(c.$('updateChannel').textContent, /RC/);
  assert.match(c.$('updatePublishedAt').textContent, /2026/);
  assert.equal(c.$('updateReleaseLink').hidden, false);
  assert.equal(c.$('prepareUpdate').hidden, true);
  assert.equal(c.$('applyUpdate').hidden, true);
  assert.equal(c.$('updateManualNote').hidden, false);
  await c.$('prepareUpdate').listeners.click();
  assert.deepEqual(requests.map(r => r[0]), ['/update/check']);
});

test('update check distinguishes current, unavailable and errors without stale install state', async () => {
  const c = consoleApp();
  c.setDesktop();
  let result = {currentVersion: '0.1.0', latestVersion: '0.1.0', updateAvailable: false, canInstall: true,
    releaseUrl: 'https://untrusted.example/releases/tag/v0.1.0'};
  c.setRequest(async () => { if (result instanceof Error) throw result; return result; });
  await c.$('checkUpdate').listeners.click();
  assert.match(c.$('updateStatus').textContent, /最新版本/);
  assert.equal(c.$('updateReleaseLink').hidden, true);
  assert.equal(c.$('prepareUpdate').hidden, true);
  result = {currentVersion: '0.1.0', latestVersion: '', updateAvailable: false, canInstall: true};
  await c.$('checkUpdate').listeners.click();
  assert.match(c.$('updateStatus').textContent, /未找到适用/);
  result = {currentVersion: '0.1.0', latestVersion: '0.2.0', updateAvailable: true, canInstall: false};
  await c.$('checkUpdate').listeners.click();
  assert.equal(c.$('prepareUpdate').hidden, true);
  assert.equal(c.$('updateManualNote').hidden, false);
  result = Object.assign(new Error('请求失败'), {status: 502});
  await c.$('checkUpdate').listeners.click();
  assert.match(c.$('updateStatus').textContent, /检查更新失败/);
  assert.equal(c.$('updateError').hidden, false);
  assert.equal(c.$('updateDetails').hidden, true);
  assert.equal(c.$('prepareUpdate').hidden, true);
  result = {currentVersion: '0.1.0', latestVersion: '???', updateAvailable: true, canInstall: true};
  await c.$('checkUpdate').listeners.click();
  assert.match(c.$('updateStatus').textContent, /检查更新失败/);
  assert.equal(c.$('prepareUpdate').hidden, true);
});

test('desktop update prepares the selected version once, then confirms via fresh password step-up', async () => {
  const c = consoleApp(); c.setDesktop();
  const requests = [];
  let finishPrepare;
  c.setRequest(async (path, opts) => {
    requests.push([path, opts]);
    if (path === '/update/check') return { currentVersion:'0.1.0', latestVersion:'0.2.0', updateAvailable:true, canInstall:true, channel:'stable' };
    if (path === '/update/prepare') return new Promise(resolve => { finishPrepare = resolve; });
    if (path === '/auth/step-up') {
      assert.equal(opts.method, 'POST'); assert.equal(opts.body.password, 'synthetic-step-up');
      assert.equal(c.form().elements.namedItem('admin_password').value, '');
      return {};
    }
    if (path === '/update/apply') return {status:'applying'};
    throw new Error('unexpected request: ' + path);
  });
  await c.$('checkUpdate').listeners.click();
  assert.equal(c.$('prepareUpdate').hidden, false);
  const preparing = c.$('prepareUpdate').listeners.click();
  assert.equal(c.$('checkUpdate').disabled, true);
  assert.equal(c.$('prepareUpdate').disabled, true);
  assert.match(c.$('updateStatus').textContent, /下载并校验/);
  await c.$('prepareUpdate').listeners.click();
  await c.$('checkUpdate').listeners.click();
  assert.equal(requests.filter(r => r[0] === '/update/prepare').length, 1);
  assert.equal(requests[1][1].method, 'POST');
  assert.equal(requests[1][1].body.version, '0.2.0');
  finishPrepare({version:'0.2.0',status:'ready'}); await preparing;
  assert.equal(c.$('applyUpdate').hidden, false);
  assert.match(c.$('updateStatus').textContent, /等待确认重启/);
  c.$('applyUpdate').listeners.click();
  assert.match(c.$('modalTitle').textContent, /确认重启/);
  assert.deepEqual(requests.map(r => r[0]), ['/update/check','/update/prepare']);
  const form = c.form();
  const password = form.elements.namedItem('admin_password');
  assert.equal(password.type, 'password');
  assert.equal(password.dataset.freshStepUp, 'true');
  password.value = 'synthetic-step-up';
  await c.app.submit(form);
  assert.deepEqual(requests.map(r => r[0]), ['/update/check','/update/prepare','/auth/step-up','/update/apply']);
  assert.equal(requests.at(-1)[1].body.version, '0.2.0');
  assert.match(c.$('updateStatus').textContent, /更新请求已受理/);
  assert.equal(c.$('aboutVersion').textContent, '0.1.0');
  assert.equal(c.$('applyUpdate').hidden, true);
  assert.equal(c.$('checkUpdate').disabled, true);
});

test('desktop rejects mismatched prepare response and uncertain apply cannot claim completion', async () => {
  const c = consoleApp(); c.setDesktop();
  let sameVersion = false;
  c.setRequest(async path => {
    if (path === '/update/check') return {currentVersion:'0.1.0', latestVersion:'0.2.0', updateAvailable:true, canInstall:true};
    if (path === '/update/prepare') return {version:sameVersion ? '0.2.0' : '0.3.0', status:'ready'};
    if (path === '/auth/step-up') return {};
    if (path === '/update/apply') throw new Error('connection interrupted');
    throw new Error('unexpected request');
  });
  await c.$('checkUpdate').listeners.click();
  await c.$('prepareUpdate').listeners.click();
  assert.match(c.$('updateStatus').textContent, /准备失败/);
  assert.equal(c.$('applyUpdate').hidden, true);
  sameVersion = true;
  await c.$('prepareUpdate').listeners.click();
  c.$('applyUpdate').listeners.click();
  const form = c.form(); form.elements.namedItem('admin_password').value = 'synthetic-step-up';
  await c.app.submit(form);
  assert.match(c.$('updateStatus').textContent, /未收到安装受理确认/);
  assert.equal(c.$('aboutVersion').textContent, '0.1.0');
  assert.equal(c.$('applyUpdate').hidden, true);
  assert.equal(c.$('checkUpdate').disabled, false);
});

test('a session reset invalidates any in-flight update check result', async () => {
  const c = consoleApp(); c.setDesktop();
  let finish;
  c.setRequest(async () => new Promise(resolve => { finish = resolve; }));
  const checking = c.$('checkUpdate').listeners.click();
  c.app.resetUpdate();
  finish({currentVersion:'0.1.0', latestVersion:'0.2.0', updateAvailable:true, canInstall:true});
  await checking;
  assert.equal(c.$('updateDetails').hidden, true);
  assert.equal(c.$('prepareUpdate').hidden, true);
  assert.match(c.$('updateStatus').textContent, /点击检查更新/);
});
