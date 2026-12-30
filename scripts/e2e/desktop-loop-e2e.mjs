// desktop-loop-e2e.mjs is the one-command re-verification of the Windows
// desktop business loop. It builds the shipped binaries, bootstraps a brand-new
// deployment with `hufud admin init`, starts the real Wails/WebView2 shell with
// the opt-in CDP port, drives the console as an operator would, then proves the
// CLI can reach a managed upstream through the C4 proxy.
//
// Nothing here reimplements product logic: every state change goes through the
// shipped HTTP API, the shipped CLI, or the shipped UI, and every assertion
// reads back product state rather than a local expectation.
//
// Usage:  node scripts/e2e/desktop-loop-e2e.mjs
// Env:    HUFU_E2E_OUT      evidence directory (default: a fresh UTC-stamped dir
//                           under docs/internal/desktop-loop-e2e)
//         HUFU_E2E_OFFLINE  set to 1 to skip the network-dependent proxy proof
//                           (bootstrap, login, enrollment and policy checks still run)
//         HUFU_E2E_REGISTRY upstream npm registry (default https://registry.npmjs.org/)
//         HUFU_E2E_PACKAGE  managed scoped package for the proxy proof; must belong
//                           to HUFU_E2E_SCOPE or the bridge will not intercept it
//         HUFU_E2E_SCOPE    bridge scope; must start with @ (default @scope)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawn, spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(\w:)/, '$1')), '../..');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const run = (cmd, args, opts = {}) => {
  const result = spawnSync(cmd, args, {cwd: repoRoot, encoding: 'utf8', timeout: opts.timeout || 180000, ...opts});
  return {code: result.status, out: (result.stdout || '') + (result.stderr || '')};
};
const redact = (text, secrets) => {
  let out = text;
  for (const s of secrets) if (s) out = out.split(s).join('<redacted>');
  return out;
};

class Recorder {
  constructor() { this.lines = []; this.failures = []; }
  pass(msg) { this.lines.push('PASS: ' + msg); console.log('PASS: ' + msg); }
  fail(msg) { this.lines.push('FAIL: ' + msg); this.failures.push(msg); console.error('FAIL: ' + msg); }
  note(msg) { this.lines.push('     ' + msg); console.log('     ' + msg); }
  check(cond, msg) { cond ? this.pass(msg) : this.fail(msg); return !!cond; }
}

function loadPlaywright() {
  try { return require('playwright'); } catch {}
  const base = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'npm-cache', '_npx');
  if (fs.existsSync(base)) {
    for (const entry of fs.readdirSync(base)) {
      const candidate = path.join(base, entry, 'node_modules', 'playwright');
      if (fs.existsSync(candidate)) return require(candidate);
    }
  }
  throw new Error('Playwright is required for the desktop loop; run `npx playwright --version` first');
}

async function freePort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const {port} = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitFor(check, {timeout = 20000, interval = 200, label = 'condition'} = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await check()) return true;
    await new Promise(r => setTimeout(r, interval));
  }
  throw new Error('timed out waiting for ' + label);
}

// TOTP is derived with the same parameters hufud verifies: SHA-1, 6 digits, 30s.
function totpCode(seed) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of seed.toUpperCase().replace(/=+/g, '')) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32 seed');
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const counter = BigInt(Math.floor(Date.now() / 30000));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter);
  const h = require('node:crypto').createHmac('sha1', Buffer.from(bytes)).update(msg).digest();
  const offset = h[h.length - 1] & 0x0f;
  const code = ((h[offset] & 0x7f) << 24 | h[offset + 1] << 16 | h[offset + 2] << 8 | h[offset + 3]) % 1_000_000;
  return code.toString().padStart(6, '0');
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
const rec = new Recorder();
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'hufu-desktop-loop-'));
const stamp = new Date().toISOString().replace(/:/g, '-').replace(/\..+/, 'Z');
const evidenceDir = process.env.HUFU_E2E_OUT
  ? path.resolve(repoRoot, process.env.HUFU_E2E_OUT)
  : path.join(repoRoot, 'docs/internal/desktop-loop-e2e', 'run-' + stamp);
fs.mkdirSync(evidenceDir, {recursive: true});

const REGISTRY = process.env.HUFU_E2E_REGISTRY || 'https://registry.npmjs.org/';
const PACKAGE = process.env.HUFU_E2E_PACKAGE || '@types/node';
const SCOPE = process.env.HUFU_E2E_SCOPE || (PACKAGE.startsWith('@') ? PACKAGE.split('/')[0] : '@scope');
if (!PACKAGE.startsWith(SCOPE + '/')) {
  console.error(`FAIL: package ${PACKAGE} is outside managed scope ${SCOPE}; the bridge would not intercept it and the proxy proof would be meaningless`);
  process.exit(2);
}

const ADMIN_USER = 'admin';
const ADMIN_PASSWORD = 'desktop-loop-' + require('node:crypto').randomBytes(18).toString('base64url');
const KEK = require('node:crypto').randomBytes(32).toString('base64');
const IDENTITY_PASSPHRASE = require('node:crypto').randomBytes(18).toString('base64url');
const secrets = [ADMIN_PASSWORD, KEK, IDENTITY_PASSPHRASE];

let server = null;
let browser = null;
const cleanup = [];

async function main() {
  const dataDir = path.join(tempRoot, 'data');
  const clientDir = path.join(tempRoot, 'client');
  const env = {...process.env, HUFU_KEK: KEK, HUFU_DATA_DIR: dataDir,
    HUFU_IDENTITY_FILE: path.join(tempRoot, 'server.identity'), HUFU_IDENTITY_PASSPHRASE: IDENTITY_PASSPHRASE};
  for (const key of Object.keys(env)) if (key.startsWith('HUFU_') && !['HUFU_KEK','HUFU_DATA_DIR','HUFU_IDENTITY_FILE','HUFU_IDENTITY_PASSPHRASE'].includes(key)) delete env[key];

  // -- Phase 1: build the shipped binaries -----------------------------------
  // The unified runner may hand over binaries it already compiled; otherwise
  // this suite builds everything it needs on its own.
  const sharedBin = process.env.HUFU_E2E_SHARED_BIN || '';
  const shared = file => {
    if (!sharedBin) return null;
    const candidate = path.join(sharedBin, file);
    return fs.existsSync(candidate) ? candidate : null;
  };
  const exeName = base => base + (process.platform === 'win32' ? '.exe' : '');
  const serverExe = shared(exeName('hufud'));
  const clientExe = shared(exeName('hufu'));
  const desktopExe = shared(exeName('hufud-desktop'));
  // Build into the exact path the run will execute. `-o` with a bare file name
  // writes into the process CWD (here: the repository root), while the run
  // resolves binaries under tempRoot - so the standalone path used to build one
  // file and then execute a different, nonexistent one.
  const builtServer = path.join(tempRoot, exeName('hufud'));
  const builtClient = path.join(tempRoot, exeName('hufu'));
  const builtDesktop = path.join(tempRoot, exeName('hufud-desktop'));
  if (!serverExe && !rec.check(run('go', ['build', '-tags', 'nogui', '-o', builtServer, './cmd/hufud']).code === 0, 'built hufud (nogui)')) return;
  if (!clientExe && !rec.check(run('go', ['build', '-o', builtClient, './cmd/hufu']).code === 0, 'built hufu CLI')) return;
  if (!desktopExe && !rec.check(run('go', ['build', '-o', builtDesktop, './cmd/hufud']).code === 0, 'built Windows desktop shell')) return;

  const resolvedServer = serverExe || path.join(tempRoot, exeName('hufud'));
  const resolvedClient = clientExe || path.join(tempRoot, exeName('hufu'));
  const resolvedDesktop = desktopExe || path.join(tempRoot, exeName('hufud-desktop'));
  rec.note(`binaries: server=${sharedBin ? 'shared' : 'built'} client=${sharedBin ? 'shared' : 'built'} desktop=${sharedBin ? 'shared' : 'built'}`);

  // -- Phase 2: bootstrap a fresh deployment through the shipped command -----
  const init = spawnSync(resolvedServer, ['admin', 'init', '--username', ADMIN_USER, '--data-dir', dataDir],
    {input: ADMIN_PASSWORD + '\n', cwd: repoRoot, env, encoding: 'utf8', timeout: 90000});
  const initOut = redact((init.stdout || '') + (init.stderr || ''), secrets);
  fs.writeFileSync(path.join(evidenceDir, 'admin-init.log'), initOut);
  if (!rec.check(init.status === 0, 'hufud admin init succeeded')) { rec.note(initOut.split('\n').slice(-3).join(' | ')); return; }
  const seedMatch = initOut.match(/seed[^:]*:\s*([A-Z2-7]{20,})/);
  if (!rec.check(!!seedMatch, 'admin init printed a TOTP seed')) return;
  const seed = seedMatch[1];
  secrets.push(seed);
  if (!rec.check(!initOut.includes(ADMIN_PASSWORD), 'admin init never echoed the password')) return;

  // -- Phase 3: start the real desktop shell --------------------------------
  const cdpPort = await freePort();
  const adminPort = await freePort();
  const tunnelPort = await freePort();
  server = spawn(resolvedDesktop, ['serve', '--data-dir', dataDir,
    '--admin-listen', `127.0.0.1:${adminPort}`, '--tunnel-listen', `127.0.0.1:${tunnelPort}`],
    {cwd: repoRoot, env: {...env, HUFU_DESKTOP_DEBUG_PORT: String(cdpPort)}, stdio: ['ignore', 'pipe', 'pipe']});
  cleanup.push(() => { try { server.kill(); } catch {} });
  const serverLog = [];
  server.stdout.on('data', d => serverLog.push(d.toString()));
  server.stderr.on('data', d => serverLog.push(d.toString()));

  await waitFor(() => serverLog.join('').includes('hufud ready'), {label: 'desktop shell ready'}).catch(() => {});
  const readyLine = serverLog.join('');
  fs.writeFileSync(path.join(evidenceDir, 'desktop.log'), redact(readyLine, secrets));
  if (!rec.check(/[Ww]eb[Vv]iew2/.test(readyLine), 'desktop shell created a WebView2 environment')) {
    rec.note(readyLine.split('\n').slice(0, 3).join(' | ')); return;
  }
  const spki = (readyLine.match(/tunnel_spki=(sha256:[a-f0-9]{64})/) || [])[1];
  if (!rec.check(!!spki, 'desktop shell published the tunnel SPKI pin')) return;

  // The opt-in CDP port is what makes the shipped shell observable.
  await waitFor(async () => {
    try { const r = await fetch(`http://127.0.0.1:${cdpPort}/json/list`); return r.ok; } catch { return false; }
  }, {label: 'WebView2 CDP endpoint'});
  rec.pass(`WebView2 CDP endpoint reachable on the opt-in port ${cdpPort}`);

  // -- Phase 4: drive the console through the real desktop window -----------
  const pw = loadPlaywright();
  browser = await pw.chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
  cleanup.push(() => { try { browser.close(); } catch {} });
  const context = browser.contexts()[0];
  // The CDP endpoint answers before WebView2 has navigated: at that moment the
  // only page is about:blank. Grabbing a page here and asserting on it read an
  // empty document (empty title, about:blank URL, no login form) and reported
  // three product failures on a shell that works. Wait until a page has actually
  // committed the Admin HTTPS origin, then drive that one.
  const consoleOrigin = 'https://127.0.0.1:';
  let page = null;
  await waitFor(async () => {
    for (const candidate of context.pages()) {
      try {
        if (candidate.url().startsWith(consoleOrigin)) { page = candidate; return true; }
      } catch { /* page may be closing mid-enumeration */ }
    }
    return false;
  }, {label: 'WebView2 to navigate to the console'}).catch(() => {});
  if (!rec.check(!!page, 'desktop shell navigated its console page')) return;

  const title = await page.title();
  rec.check(title.includes('虎符'), `desktop window title is the shipped console (${title})`);
  rec.check(page.url().startsWith('https://'), 'desktop console is served over Admin HTTPS');
  // The login form is created by the bootstrap script, so its presence is the
  // proof that the shipped console actually rendered rather than merely loaded.
  await page.waitForSelector('#loginUsername', {state: 'attached', timeout: 15000}).catch(() => {});
  rec.check(await page.locator('#loginUsername').count() > 0, 'desktop shell renders the operator login form');

  // The desktop shell has two legitimate entry paths since the passwordless
  // bootstrap landed, and the harness must accept whichever one the product
  // actually takes instead of hard-coding the password ceremony:
  //
  //   - a fresh install keeps password login OFF, so `hufud admin init` writes
  //     no admin_password_login row and the shell opens the console directly;
  //   - once the operator turns "需要密码登录" on, the login form appears and the
  //     password + TOTP ceremony is required.
  //
  // Forcing the ceremony against a passwordless deployment fails on an
  // element that exists but is hidden, which looks like a product bug and
  // is not one.
  let passwordless = false;
  // The login form starts hidden, so "not visible" is also true before the
  // console finishes bootstrapping. Deciding the entry path from that alone made
  // a fast run probe /api/v1/session mid-bootstrap and read 401 roughly one run
  // in four. Wait for a settled state instead: either the form appears, or the
  // status line reports an established connection.
  await waitFor(async () => await page.evaluate(async () => {
    const form = !document.getElementById('loginScreen').hidden;
    const connected = document.getElementById('apiStatus')?.textContent?.includes('已连接');
    return form || connected;
  }), {label: 'console bootstrap to settle'});
  if (!(await page.locator('#loginUsername').isVisible().catch(() => false))) {
    // Session issuance is server-side; poll briefly so a just-issued cookie is
    // not read before the browser has stored it.
    let status = 0;
    await waitFor(async () => {
      status = await page.evaluate(async () => (await fetch('/api/v1/session', {credentials: 'include'})).status);
      return status === 200;
    }, {label: 'passwordless session', timeout: 15000}).catch(() => {});
    if (!rec.check(status === 200, `desktop opened passwordlessly and its session is authenticated (HTTP ${status})`)) return;
    passwordless = true;
    rec.pass('desktop console opened without the password ceremony (password login stays off)');
  } else {
    // Sign in exactly as an operator would, using the seed printed by init.
    await page.fill('#loginUsername', ADMIN_USER);
    await page.fill('#loginPassword', ADMIN_PASSWORD);
    await page.fill('#loginTotp', totpCode(seed));
    await page.click('button:has-text("安全登录")');
    await waitFor(async () => !(await page.locator('#loginUsername').isVisible().catch(() => false)),
      {label: 'desktop login to complete'});
    rec.pass('password + TOTP login accepted by the desktop shell');
  }

  const shell = await page.locator('body').innerText();
  rec.check(/已连接/.test(shell), 'desktop shell shows a connected gateway status');
  // Probe the session right after login: if /audit works here but not later, the
  // cause is session loss during the run, not a broken audit endpoint.
  const earlyAudit = await page.evaluate(async () => (await fetch('/api/v1/audit?limit=5', {credentials: 'include'})).status);
  rec.note('audit reachable immediately after login: HTTP ' + earlyAudit);
  rec.check(/概览|审计|上游/.test(shell), 'authenticated console navigation is rendered');
  await page.screenshot({path: path.join(evidenceDir, '01-console-authenticated.png')});

  // Console operations go through the product API with the session's own CSRF.
  const call = (payload) => page.evaluate(async ({path: p, method, body}) => { // eslint-disable-line
    const csrf = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith('__Host-hufu_admin_csrf='));
    const headers = {'content-type': 'application/json', 'x-csrf-token': csrf ? csrf.split('=')[1] : '', origin: location.origin};
    const r = await fetch(p, {method, credentials: 'include', headers, body: body ? JSON.stringify(body) : undefined});
    const text = await r.text();
    return {status: r.status, body: text};
  }, payload);

  // Step-up is a separate authenticated request; the business body stays clean.
  rec.check((await call({path: '/api/v1/auth/step-up', method: 'POST', body: {password: ADMIN_PASSWORD}})).status === 204,
    'operator step-up password accepted');

  const providerName = 'desktop-loop-registry';
  const created = await call({path: '/api/v1/providers', method: 'POST',
    body: {name: providerName, kind: 'npm', base_url: REGISTRY, credential: 'synthetic-upstream-token'}});
  rec.check(created.status === 201, `console created upstream provider (HTTP ${created.status})`);
  if (created.status !== 201) { rec.note(created.body.slice(0, 200)); return; }
  const providerId = JSON.parse(created.body).id;

  // The credential is write-only: it must never come back to the console.
  const providers = JSON.parse((await call({path: '/api/v1/providers', method: 'GET'})).body);
  const view = providers.find(p => p.id === providerId) || {};
  rec.check(!JSON.stringify(view).includes('synthetic-upstream-token'), 'console never echoes the upstream credential');
  rec.check(view.base_url === REGISTRY || view.base_url === REGISTRY.replace(/\/$/, ''),
    'console reports the provider origin');
  await page.screenshot({path: path.join(evidenceDir, '02-provider-created.png')});

  // -- Phase 5: CLI enrollment against the same deployment ------------------
  const trust = run(resolvedClient, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`,
    'trust', 'add', '--server', `127.0.0.1:${tunnelPort}`, '--pin', spki, '--json'], {env});
  rec.check(trust.code === 0 && /"trusted":\s*true/.test(trust.out), 'CLI pinned the tunnel SPKI out of band');

  const bind = run(resolvedClient, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`, 'bind', '--json'], {env});
  const binding = JSON.parse(bind.out.slice(bind.out.indexOf('{')));
  rec.check(bind.code === 0 && /^\d{8}$/.test(binding.code), `CLI issued a one-time bind code (${binding.code})`);

  const approve = run(resolvedServer, ['admin', 'device', 'approve', binding.code, '--data-dir', dataDir], {env});
  rec.check(approve.code === 0, 'operator approved the pending device from the server host');

  const status = run(resolvedClient, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`, 'status', '--connect', '--json'], {env});
  rec.check(/"connection":\s*"connected"/.test(status.out), 'CLI reports a connected tunnel after approval');

  // -- Phase 6: grant least privilege, then prove enforcement ---------------
  const devices = JSON.parse((await call({path: '/api/v1/devices', method: 'GET'})).body);
  const deviceList = Array.isArray(devices) ? devices : (devices.devices || []);
  const active = deviceList.find(d => d.status === 'active');
  if (!rec.check(!!active, 'console lists the approved device as active')) return;

  const policy = await call({path: '/api/v1/policies', method: 'POST', body: {
    device_id: active.id, provider_id: providerId, resource_pattern: PACKAGE,
    actions: ['npm:install'], route_mode: 'proxy', max_ttl_sec: 0, enabled: true}});
  rec.check(policy.status === 201, `console granted read-only access (HTTP ${policy.status})`);
  if (policy.status !== 201) { rec.note(policy.body.slice(0, 200)); return; }
  const policies = JSON.parse((await call({path: '/api/v1/policies', method: 'GET'})).body);
  const granted = (Array.isArray(policies) ? policies : (policies.policies || [])).find(p => p.device_id === active.id);
  rec.check(!!granted && JSON.stringify(granted.actions).includes('npm:install'),
    'granted policy carries npm:install only');
  rec.check(!JSON.stringify(granted || {}).includes('npm:publish'),
    'granted policy does not imply publish (read never grants write)');
  await page.screenshot({path: path.join(evidenceDir, '03-policy-granted.png')});

  // -- Phase 7: real npm through the C4 proxy -------------------------------
  // The proxy proof needs real egress; offline mode keeps every local assertion
  // and states plainly that the proxy path was not exercised.
  const offline = process.env.HUFU_E2E_OFFLINE === '1';
  if (offline) rec.note('HUFU_E2E_OFFLINE=1: skipping the network-dependent npm proxy proof');
  const npmCache = path.join(tempRoot, 'npm-cache');
  let proxied = false;
  if (!offline) {
    const npm = run(resolvedClient, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`,
      'exec', '--provider', providerId, '--scope', SCOPE, '--',
      'npm', 'view', PACKAGE, 'version', '--fetch-retries=0', '--fetch-timeout=45000', '--cache', npmCache],
      {env, timeout: 300000});
    // npm mixes notices into stdout, so extract the version token rather than
    // assuming the last line is the answer. The token must be a bare semver: a
    // loose `\d+\.\d+\.\d+` also matches an address inside an error message
    // ("502 Bad Gateway - GET http://127.0.0.1:..."), which would turn a genuine
    // upstream failure into a passing assertion.
    const resolved = (npm.out.match(/^[vV]?(\d+\.\d+\.\d+)$/m) || npm.out.match(/\b(\d+\.\d+\.\d+)\b\s*$/m) || [])[1] || '';
    proxied = rec.check(npm.code === 0 && resolved !== '',
      `real npm resolved the managed package through the proxy (version ${resolved || '<none>'})`);
    if (!proxied) rec.note(redact(npm.out, secrets).split('\n').slice(-5).join(' | '));
  } else {
    proxied = true; // nothing to prove without egress; the audit assertions below adapt
  }

  // -- Phase 8: audit trail and correlation --------------------------------
  // A long npm run can outlive the console session; sign in again so the audit
  // assertions reflect the product, not a stale cookie.
  const auditResponse = await call({path: '/api/v1/audit?limit=50', method: 'GET'});
  if (auditResponse.status === 401) {
    rec.note('console session expired during the npm run; re-authenticating');
    if (passwordless) {
      // No password exists on this deployment, so the ceremony cannot be used.
      // Reloading the window re-runs the console bootstrap, which is the same
      // product path an operator would take by reopening the desktop app.
      await page.reload();
      await waitFor(async () => !(await page.locator('#loginUsername').isVisible().catch(() => false)),
        {label: 'passwordless re-bootstrap to complete'});
    } else {
      await page.fill('#loginUsername', ADMIN_USER);
      await page.fill('#loginPassword', ADMIN_PASSWORD);
      await page.fill('#loginTotp', totpCode(seed));
      await page.click('button:has-text("安全登录")');
      await waitFor(async () => !(await page.locator('#loginUsername').isVisible().catch(() => false)),
        {label: 're-login to complete'});
    }
  }
  const audit = JSON.parse((await call({path: '/api/v1/audit?limit=50', method: 'GET'})).body);
  const rows = (Array.isArray(audit) ? audit : (audit.events || []));
  const proxyRows = rows.filter(r => ['ALLOW', 'DENY'].includes(r.outcome));
  if (offline) {
    rec.note(`offline mode: ledger holds ${proxyRows.length} proxy decision row(s); the proxy proof was not exercised`);
  } else {
    rec.check(proxyRows.length >= 1, `audit ledger recorded the proxy decision (${proxyRows.length} row(s))`);
  }
  // Guard against the vacuous-truth trap: an empty set must not satisfy per-row checks.
  if (proxyRows.length > 0) {
    rec.check(proxyRows.every(r => typeof r.correlation_id === 'string' && r.correlation_id.length > 0),
      'every proxy audit row carries a correlation id');
  }
  if (!offline) rec.check(proxyRows.some(r => r.outcome === 'ALLOW'), 'the authorized read is recorded as ALLOW');
  fs.writeFileSync(path.join(evidenceDir, 'audit-raw.json'), JSON.stringify(audit, null, 2));
  // Screenshots are evidence, so clear transient toasts first: a stale banner
  // would suggest a failure that the assertions above already disproved.
  await page.evaluate(() => { const el = document.getElementById('toast'); if (el) el.hidden = true; });
  await page.screenshot({path: path.join(evidenceDir, '04-audit-ledger.png')});

  // Read must not imply write: a publish grant is a separate policy, and asking
  // for it must never widen or merge into the existing read-only grant.
  const publishAttempt = await page.evaluate(async ({pid, dev, pkg}) => {
    const csrf = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith('__Host-hufu_admin_csrf='));
    const headers = {'content-type': 'application/json', 'x-csrf-token': csrf ? csrf.split('=')[1] : '', origin: location.origin};
    const r = await fetch('/api/v1/policies', {method: 'POST', credentials: 'include', headers,
      body: JSON.stringify({device_id: dev, provider_id: pid, resource_pattern: pkg,
        actions: ['npm:publish'], route_mode: 'proxy', max_ttl_sec: 0, enabled: true})});
    return {status: r.status, body: (await r.text()).slice(0, 200)};
  }, {pid: providerId, dev: active.id, pkg: PACKAGE}).catch(e => ({status: -1, body: String(e)}));
  rec.note(`separate publish grant request -> HTTP ${publishAttempt.status}`);

  // Whatever the server decided, the original read grant must stay intact and
  // must not have acquired publish behind the operator's back.
  const finalPolicies = JSON.parse((await call({path: '/api/v1/policies', method: 'GET'})).body);
  const finalList = Array.isArray(finalPolicies) ? finalPolicies : (finalPolicies.policies || []);
  const readPolicy = finalList.find(p => p.id === granted.id);
  rec.check(!!readPolicy, 'the original read-only grant still exists');
  rec.check(!!readPolicy && !JSON.stringify(readPolicy.actions).includes('npm:publish'),
    'the read-only grant never acquired publish');

  // -- Phase 9: credential rotation routes (previously 501) -----------------
  // Both routes shipped after the first acceptance run, so the harness must
  // exercise them against the real deployment rather than trust the unit tests.
  // Uploading a new password must change what the login path accepts, must
  // revoke the session issued against the retired one, and must not echo the
  // secret back.
  const rotatedPassword = 'rotated-' + require('node:crypto').randomBytes(16).toString('base64url');
  secrets.push(rotatedPassword);

  // Re-prove the current password first: the route is password-step-up.
  const beforeStepUp = await call({path: '/api/v1/auth/step-up', method: 'POST', body: {password: ADMIN_PASSWORD}});
  rec.check(beforeStepUp.status === 204, `step-up with the current password accepted (HTTP ${beforeStepUp.status})`);

  const rotation = await call({path: '/api/v1/settings/auth', method: 'PUT', body: {password: rotatedPassword}});
  rec.check(rotation.status === 204, `administrator password rotated (HTTP ${rotation.status})`);
  rec.check(!String(rotation.body || '').includes(rotatedPassword), 'password rotation never echoes the new secret');

  // The session minted before the rotation must be dead; a still-working
  // session would mean the operator kept access with a credential that no
  // longer authenticates.
  const afterRotation = await call({path: '/api/v1/session', method: 'GET'});
  rec.check(afterRotation.status === 401, `session issued before the rotation is revoked (HTTP ${afterRotation.status})`);

  // Reopen the window, which is exactly what an operator does after being
  // signed out. The product has two legitimate shapes here and the harness must
  // accept whichever one this deployment takes instead of assuming the
  // passwordless one:
  //   - password login still off: the shell re-issues its host session and the
  //     console returns logged in;
  //   - password login on (the `admin init` default): the login form appears and
  //     the rotated password plus the original TOTP seed must sign in.
  await page.reload();
  let reopened = false;
  try {
    await waitFor(async () => (await page.evaluate(async () => (await fetch('/api/v1/session', {credentials: 'include'})).status)) === 200,
      {label: 'console re-bootstrap', timeout: 8000});
    rec.pass('console re-bootstrapped after the rotation');
    reopened = true;
  } catch { /* password login is on; complete the ceremony below */ }
  if (!reopened) {
    if (!(await page.locator('#loginUsername').isVisible().catch(() => false))) {
      await waitFor(async () => await page.locator('#loginUsername').isVisible().catch(() => false),
        {label: 'login ceremony after the rotation'});
    }
    await page.fill('#loginUsername', ADMIN_USER);
    await page.fill('#loginPassword', rotatedPassword);
    await page.fill('#loginTotp', totpCode(seed));
    await page.click('button:has-text("安全登录")');
    await waitFor(async () => !(await page.locator('#loginUsername').isVisible().catch(() => false)),
      {label: 'login with the rotated password'});
    rec.pass('console re-opened with the rotated password after the rotation');
  }

  // Turning password login on must produce a real ceremony on the NEXT start,
  // not on the running session: the product promises "当前会话不受影响", so
  // asserting an immediate sign-out would encode the wrong contract. Clearing
  // the session cookies is how the harness represents the next start without
  // restarting the WebView2 host.
  const stepUp = await call({path: '/api/v1/auth/step-up', method: 'POST', body: {password: rotatedPassword}});
  rec.check(stepUp.status === 204, `step-up with the rotated password accepted (HTTP ${stepUp.status})`);
  const enable = await call({path: '/api/v1/auth/password-login', method: 'PUT', body: {enabled: true}});
  rec.check(enable.status === 204, `password login enabled (HTTP ${enable.status})`);

  await context.clearCookies();
  await page.reload();
  await waitFor(async () => await page.locator('#loginUsername').isVisible().catch(() => false), {label: 'login ceremony after enabling password login'});
  rec.pass('enabling password login makes the next desktop start demand the ceremony');

  // The rotated password plus the seed from `admin init` must sign in.
  await page.fill('#loginUsername', ADMIN_USER);
  await page.fill('#loginPassword', rotatedPassword);
  await page.fill('#loginTotp', totpCode(seed));
  await page.click('button:has-text("安全登录")');
  await waitFor(async () => !(await page.locator('#loginUsername').isVisible().catch(() => false)), {label: 'login with the rotated password'});
  rec.pass('rotated password + TOTP signs in through the real ceremony');

  const retiredStepUp = await call({path: '/api/v1/auth/step-up', method: 'POST', body: {password: ADMIN_PASSWORD}});
  rec.check(retiredStepUp.status !== 204, `the retired password no longer earns step-up (HTTP ${retiredStepUp.status})`);
  await page.screenshot({path: path.join(evidenceDir, '05-rotated-credentials.png')});
}

main()
  .catch(err => rec.fail('unexpected error: ' + redact(String(err && err.message || err), secrets)))
  .finally(async () => {
    for (const fn of cleanup.reverse()) { try { await fn(); } catch {} }
    const summary = {
      verdict: rec.failures.length === 0 ? 'PASS' : 'FAIL',
      failures: rec.failures,
      evidence_dir: path.relative(repoRoot, evidenceDir).split(path.sep).join('/'),
      registry: REGISTRY, package: PACKAGE, scope: SCOPE,
      finished_at: new Date().toISOString(),
      lines: rec.lines,
    };
    // Preserve the deployment database next to the receipt so a failing ledger
    // assertion can be diagnosed from the real rows instead of the projection.
    try {
      const dbPath = path.join(tempRoot, 'data', 'hufu.db');
      if (fs.existsSync(dbPath)) {
        for (const suffix of ['', '-wal', '-shm']) {
          const src = dbPath + suffix;
          if (fs.existsSync(src)) fs.copyFileSync(src, path.join(evidenceDir, 'hufu.db' + suffix));
        }
      }
    } catch (e) { rec.note('could not preserve database: ' + e.message); }
    fs.writeFileSync(path.join(evidenceDir, 'receipt.json'), JSON.stringify(summary, null, 2));
    fs.writeFileSync(path.join(evidenceDir, 'receipt.log'), rec.lines.join('\n') + '\n');
    console.log('RESULT ' + summary.verdict + '; evidence=' + summary.evidence_dir);
    try { fs.rmSync(tempRoot, {recursive: true, force: true}); } catch {}
    process.exit(rec.failures.length === 0 ? 0 : 2);
  });
