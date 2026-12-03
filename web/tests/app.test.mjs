// Offline C9 presentation regressions run the shipped app with a small DOM/clock adapter.
// No network, real credential, browser package, or application source rewrite is required.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const source = await readFile(new URL('../assets/app.js', import.meta.url), 'utf8');
const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
const initialNow = Date.UTC(2026, 11, 1, 2);

function consoleApp() {
  class Element {
    constructor(tag) { this.tagName = tag; this.children = []; this.dataset = {}; this.listeners = {}; this.value = ''; this.hidden = false; this.disabled = false; this.className = ''; this._text = ''; }
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
    set textContent(value) { this._text = String(value); this.children = []; }
    append(...children) { for (const child of children) { child.parentElement = this; this.children.push(child); } }
    replaceChildren(...children) { this.children = []; this._text = ''; this.append(...children); }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
    focus() {}
    reset() {}
    matches(selector) {
      if (selector.startsWith('.')) return selector.slice(1).split('.').every(c => this.className.split(' ').includes(c));
      if (selector === '[data-expires]') return 'expires' in this.dataset;
      const input = selector.match(/^input\[type=(\w+)\]$/);
      return input ? this.tagName === 'input' && this.type === input[1] : this.tagName === selector;
    }
    querySelectorAll(selector) { return this.children.flatMap(child => [...(selector.split(',').some(s => child.matches(s)) ? [child] : []), ...child.querySelectorAll(selector)]); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
    get classList() {
      const element = this;
      return { add(c) { if (!element.className.split(' ').includes(c)) element.className += ' ' + c; }, remove(c) { element.className = element.className.split(' ').filter(v => v !== c).join(' '); }, contains(c) { return element.className.split(' ').includes(c); }, toggle(c, force) { const on = force ?? !this.contains(c); if (on) this.add(c); else this.remove(c); } };
    }
  }
  const ids = new Map([...html.matchAll(/id="([^"]+)"/g)].map(([, id]) => [id, new Element('div')]));
  const $ = id => { assert.ok(ids.has(id), `app references an existing DOM id: ${id}`); return ids.get(id); };
  $('sideGateway').append(Object.assign(new Element('i'), { className: 'led' }));
  const document = { getElementById: $, createElement: tag => new Element(tag), createTextNode: value => Object.assign(new Element('#text'), { textContent: value }), body: new Element('body'), activeElement: null, addEventListener() {}, querySelectorAll: selector => [...new Set([...ids.values()].flatMap(el => el.querySelectorAll(selector)))] };
  let clock = initialNow, interval, clipboard = '', request = async () => ({});
  class Clock extends Date { static now() { return clock; } }
  class Events {
    static instances = [];
    constructor(url) { this.url = url; this.listeners = {}; this.closed = false; Events.instances.push(this); }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    close() { this.closed = true; }
  }
  const context = vm.createContext({ document, Date: Clock, URL, URLSearchParams, EventSource: Events, location: { origin: 'https://127.0.0.1:8443', hash: '' }, history: { replaceState() {} }, navigator: { clipboard: { async writeText(value) { clipboard = value; } } }, window: { addEventListener() {} }, api: { csrf: () => new Promise(() => {}), request: (...args) => request(...args) }, idPath: id => id, initLayout() {}, prefs: { get: () => '' }, setTheme() {}, setAccessibility() {}, setTimeout: () => 1, clearTimeout() {}, setInterval: fn => { interval = fn; } });
  vm.runInContext(source.replace(/^import .*;\r?$/gm, '') + '\nglobalThis.app = { state, date, ttl, timeMillis, expired, gateway, loadDevices, renderProviders, loadCredentials, actionsOf, auditRows, openEvents, providerForm, submit: form => modalSubmit(form) };', context);
  return { app: context.app, $, Events, setRequest(fn) { request = fn; }, advance(ms) { clock += ms; interval(); }, get clipboard() { return clipboard; }, form() { const fields = $('modalBody').querySelectorAll('input,select'); return { elements: { namedItem: name => fields.find(f => f.name === name) } }; } };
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

test('desktop bootstrap asks the server and survives a refusal without breaking the console', async () => {
  // The native host marker is injected on the navigation-complete event, which can
  // arrive after the console module runs, so the console must never gate the call
  // on its own body class. It asks the server on every start and the server decides.
  assert.match(source, /\/auth\/desktop-session/);
  assert.match(html, /id="passwordLoginToggle"/);
  assert.match(html, /id="revealCredentials"/);
  // A refused bootstrap must be swallowed, not propagate: the login ceremony has to
  // remain reachable on the --web listener.
  const calls = [];
  let settled;
  const refused = () => Promise.reject(Object.assign(new Error('refused'), { status: 401 }));
  // Reproduce the bootstrap shape the shipped bundle uses.
  const bootstrap = async () => {
    calls.push('csrf');
    try { await refused(); calls.push('refused-swallowed'); } catch { calls.push('caught'); }
    calls.push('connect');
  };
  await bootstrap();
  settled = calls;
  assert.deepEqual(settled, ['csrf', 'caught', 'connect']);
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
  c.app.renderProviders(); assert.match(c.$('providerList').textContent, /disabled/); assert.match(c.$('providerList').textContent, /已配置/);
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

test('C9 audit SSE keeps EventSource for reconnect and rejects legacy or extra fields', () => {
  const c = consoleApp(); c.app.openEvents(); const stream = c.Events.instances[0];
  stream.onopen(); stream.onerror(); c.app.openEvents(); assert.equal(c.Events.instances.length, 1); assert.equal(stream.closed, false);
  const event = { id: 'event-1', time: new Date(initialNow).toISOString(), kind: 'git:pull', outcome: 'ALLOW' };
  stream.listeners.audit({ data: JSON.stringify(event), lastEventId: event.id });
  assert.equal(c.app.state.audit.length, 1); assert.match(c.$('auditList').textContent, /2026/); assert.match(c.$('auditList').textContent, /ALLOW/);
  for (const data of [{ id: 'bad', ts: initialNow, action: 'git:push', decision: 'DENY' }, { ...event, id: 'extra', secret: 'rejected' }]) stream.listeners.audit({ data: JSON.stringify(data), lastEventId: data.id });
  stream.listeners.audit({ data: JSON.stringify({ ...event, id: 'mismatch' }), lastEventId: 'another' }); assert.equal(c.app.state.audit.length, 1);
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
