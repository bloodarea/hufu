// windows-desktop-loop.mjs is the Windows "operator experience" acceptance suite.
//
// It differs from desktop-loop-e2e.mjs in intent: that suite proves the business
// loop works, this one proves the loop is *usable by an operator* on Windows with
// only the shipped desktop executable and the shipped CLI. It therefore drives
// the console as a person would — clicking the buttons the product ships, never
// calling the HTTP API to skip a UI step — and asserts on what the window shows.
//
// Covered first-run experience:
//   * a brand-new deployment opens straight into the console (no ceremony, no
//     manual key material, no CLI bootstrap step),
//   * the generated administrator password and TOTP seed are readable in the
//     window, because every sensitive action needs them,
//   * one-click local enrollment runs the bundled CLI and the window shows the
//     one-time approval code that only the CLI's JSON output carries,
//   * the approval form is prefilled with that code and approving works in the
//     window,
//   * an upstream and an explicit read-only policy are created through the forms,
//   * the CLI the window enrolled then performs a real managed npm read,
//   * a write beyond the grant is refused *as a refusal* — the operator must be
//     able to tell "you lack permission" from "the registry is down",
//   * the refusal is visible in the audit view.
//
// Usage:  node scripts/e2e/windows-desktop-loop.mjs
// Env:    HUFU_E2E_OUT       evidence directory (default: fresh UTC-stamped dir
//                           under docs/internal/windows-desktop-loop)
//         HUFU_E2E_PACKAGE  managed package for the read proof (default @types/node)
//         HUFU_E2E_SCOPE    bridge scope; must start with @ (default @types)
//         HUFU_E2E_OFFLINE  set to 1 to skip the network-dependent npm proofs
//
// Windows only: the desktop shell, its WebView2 console and the CDP port are
// Windows-specific, so the suite skips rather than pretending on other hosts.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawn, spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(\w:)/, '$1')), '../..');
const SCOPE = process.env.HUFU_E2E_SCOPE || '@types';
const PACKAGE = process.env.HUFU_E2E_PACKAGE || '@types/node';
const OFFLINE = process.env.HUFU_E2E_OFFLINE === '1';

function loadPlaywright() {
  try { return require('playwright'); } catch {}
  const base = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'npm-cache', '_npx');
  if (fs.existsSync(base)) {
    for (const entry of fs.readdirSync(base)) {
      const candidate = path.join(base, entry, 'node_modules', 'playwright');
      if (fs.existsSync(candidate)) return require(candidate);
    }
  }
  throw new Error('Playwright is required; run `npx playwright --version` first');
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

class Receipt {
  constructor() { this.lines = []; this.failures = []; }
  pass(msg) { this.lines.push('PASS: ' + msg); console.log('PASS: ' + msg); }
  fail(msg) { this.lines.push('FAIL: ' + msg); this.failures.push(msg); console.error('FAIL: ' + msg); }
  note(msg) { this.lines.push('     ' + msg); console.log('     ' + msg); }
  check(cond, msg) { cond ? this.pass(msg) : this.fail(msg); return !!cond; }
}

async function freePort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { const {port} = srv.address(); srv.close(() => resolve(port)); });
  });
}

const stamp = new Date().toISOString().replace(/:/g, '-').replace(/\.\w+$/, 'Z');
const evidenceDir = process.env.HUFU_E2E_OUT
  ? path.resolve(process.env.HUFU_E2E_OUT)
  : path.join(repoRoot, 'docs/internal/windows-desktop-loop', 'run-' + stamp);

// The console exposes every view switch twice (top nav and mobile tabs), so a
// bare `page.click('[data-view="x"]')` resolves to three elements and picks the
// first — which may be the hidden mobile tab. Click the visible one.
async function gotoView(page, view) {
  await page.evaluate(v => {
    document.querySelectorAll(`[data-view="${v}"]`).forEach(button => {
      if (button.offsetParent) button.click();
    });
  }, view);
}

async function waitFor(check, {timeout = 20000, interval = 200, label = 'condition'} = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    try { if (await check()) return true; } catch { /* transient while the page boots */ }
    await sleep(interval);
  }
  throw new Error('timed out waiting for ' + label);
}

const rec = new Receipt();
// Evidence screenshots are captured, never asserted on: a WebView2 window can
// be slow to paint fonts and a timeout there must not fail the acceptance run.
async function shot(page, name, dir) {
  try { await page.screenshot({path: path.join(dir, name), timeout: 8000}); }
  catch (err) { rec.note('screenshot ' + name + ' skipped: ' + String(err && err.message || err).split('\n')[0]); }
}
let server = null;
let serverLog = '';
const cleanup = [];

async function main() {
  if (process.platform !== 'win32') {
    console.log('SKIP: the Windows desktop shell and WebView2 console are Windows-only');
    console.log('RESULT SKIP');
    process.exit(0);
  }
  fs.mkdirSync(evidenceDir, {recursive: true});

  // --- build or reuse the shipped binaries -------------------------------
  const sharedBin = process.env.HUFU_E2E_SHARED_BIN || '';
  const exe = name => name + '.exe';
  const shared = name => sharedBin && fs.existsSync(path.join(sharedBin, exe(name))) ? path.join(sharedBin, exe(name)) : '';
  const builtDesktop = path.join(evidenceDir, exe('hufud-desktop'));
  const builtCLI = path.join(evidenceDir, exe('hufu'));
  const desktopExe = shared('hufud-desktop') || (spawnSync('go', ['build', '-o', builtDesktop, './cmd/hufud'], {cwd: repoRoot, encoding: 'utf8'}).status === 0 ? builtDesktop : '');
  const cliExe = shared('hufu') || (spawnSync('go', ['build', '-o', builtCLI, './cmd/hufu'], {cwd: repoRoot, encoding: 'utf8'}).status === 0 ? builtCLI : '');
  if (!rec.check(!!desktopExe, 'built or reused the desktop shell')) return;
  if (!rec.check(!!cliExe, 'built or reused the CLI')) return;
  rec.note(`binaries: desktop=${sharedBin ? 'shared' : 'built'} cli=${sharedBin ? 'shared' : 'built'}`);

  // --- a brand-new deployment -------------------------------------------
  const appDataDir = path.join(evidenceDir, 'appdata');
  const dataDir = path.join(appDataDir, 'hufu');
  const adminPort = await freePort();
  const tunnelPort = await freePort();
  const cdpPort = await freePort();
  // Explorer launches the desktop with zero arguments. Isolate its default
  // data directory and use private ports without changing that launch path.
  const desktopEnv = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(?:HUFU_|APPDATA$)/i.test(name)));
  Object.assign(desktopEnv, {
    APPDATA: appDataDir,
    HUFU_ADMIN_ADDR: `127.0.0.1:${adminPort}`,
    HUFU_TUNNEL_ADDR: `127.0.0.1:${tunnelPort}`,
    HUFU_DESKTOP_DEBUG_PORT: String(cdpPort),
  });
  server = spawn(desktopExe, [], {cwd: repoRoot, env: desktopEnv, stdio: ['ignore', 'pipe', 'pipe']});
  cleanup.push(() => { try { server.kill(); } catch {} });
  server.stdout.on('data', d => { serverLog += d.toString(); });
  server.stderr.on('data', d => { serverLog += d.toString(); });
  await waitFor(() => serverLog.includes('hufud ready'), {label: 'desktop shell ready', timeout: 60000});
  // "hufud ready" only means the Go service is up; WebView2 binds the debug port
  // slightly later, so connecting immediately can race and look like a product
  // failure. Wait for the endpoint itself instead of a log line.
  const cdpReady = async () => {
    try {
      const response = await fetch(`http://127.0.0.1:${cdpPort}/json/version`, {signal: AbortSignal.timeout(1500)});
      return response.ok;
    } catch { return false; }
  };
  await waitFor(cdpReady, {label: 'WebView2 debug endpoint', timeout: 30000});
  fs.writeFileSync(path.join(evidenceDir, 'desktop.log'), serverLog);
  rec.check(/KEK source=local-file/.test(serverLog), 'first run generated its own KEK (no manual key setup)');
  rec.check(fs.existsSync(path.join(dataDir, 'kek-v1.bin')), 'the KEK file exists in the data directory');

  const pw = loadPlaywright();
  const browser = await pw.chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
  const page = browser.contexts()[0].pages()[0];
  cleanup.push(async () => { try { await browser.close(); } catch {} });
  const clearModal = () => page.evaluate(() => { const m = document.getElementById('modal'); if (m && !m.hidden) document.getElementById('modalClose').click(); });
  await page.waitForFunction(() => document.getElementById('apiStatus')?.textContent?.includes('已连接'), null, {timeout: 30000});
  await clearModal();

  // --- 1. first-run entry -----------------------------------------------
  if (!rec.check(await page.locator('#loginScreen').isVisible().then(v => !v), 'first run opens straight into the console')) return;
  rec.check(await page.locator('#setupScreen').isVisible().then(v => !v), 'the browser bootstrap page is not shown in desktop mode');
  await shot(page, '01-first-run.png', evidenceDir);
  await gotoView(page, 'overview'); await sleep(500);
  const overview = await page.evaluate(() => ({
    gateway: document.getElementById('gatewayStatus').textContent,
    code: document.getElementById('accessCode').textContent.trim(),
    qrShown: !document.getElementById('accessQrRow').hidden,
  }));
  rec.check(overview.gateway.includes('隧道运行中'), 'the gateway reports the tunnel running');
  rec.check(/^HU1-[0-9A-Z-]{8,}$/.test(overview.code), 'the access code is shown');
  for (const id of ['homeDetails', 'connectionDetails', 'connectionAdvanced']) {
    await page.locator('#' + id).evaluate(el => { el.open = true; });
  }
  // The QR is a disclosure now: open it, then check the image really decoded.
  await page.click('#qrToggle');
  await waitFor(() => page.evaluate(() => {
    const row = document.getElementById('accessQrRow');
    const img = document.getElementById('accessQr');
    return row && !row.hidden && img.complete && img.naturalWidth > 0;
  }), {label: 'access-code QR'}).catch(() => {});
  rec.check(await page.evaluate(() => {
    const row = document.getElementById('accessQrRow');
    const img = document.getElementById('accessQr');
    return !!row && !row.hidden && img.complete && img.naturalWidth > 0;
  }), 'the access-code QR opens and decodes');
  await page.click('#qrToggle');

  await page.locator('#connectionAdvanced').evaluate(el => { el.open = false; });
  // Layout assertions: "the element exists" is not "an operator can read it".
  // A long access code once collapsed into one character per line, and the
  // gateway card grew past the viewport so the kill switch fell off screen.
  const layout = await page.evaluate(() => {
    const code = document.getElementById('accessCommand');
    const rect = code.getBoundingClientRect();
    const lineHeight = parseFloat(getComputedStyle(code).lineHeight) || 16;
    const card = document.querySelector('.gwcard').getBoundingClientRect();
    const strip = document.querySelector('.led-strip').getBoundingClientRect();
    const kill = document.querySelector('.security-card').getBoundingClientRect();
    return {
      codeLines: Math.round(rect.height / lineHeight),
      codeWidth: Math.round(rect.width),
      cardHeight: Math.round(card.height),
      stripInViewport: strip.top < innerHeight,
      killInViewport: kill.top < innerHeight,
    };
  });
  rec.check(layout.codeLines <= 6 && layout.codeWidth >= 150,
    'the access code wraps as text, not one character per line (' + layout.codeLines + ' lines, ' + layout.codeWidth + 'px)');
  rec.check(layout.cardHeight <= 380, 'the gateway card stays compact with the QR collapsed (' + layout.cardHeight + 'px)');
  rec.check(layout.stripInViewport, 'the metrics strip is visible without scrolling');
  rec.check(layout.killInViewport, 'the emergency kill switch is visible without scrolling');

  // --- 2. the credentials a person needs for step-up --------------------
  await gotoView(page, 'settings'); await sleep(600);
  await page.click('#revealCredentials');
  await waitFor(() => page.evaluate(() => !document.getElementById('credentialPanel').hidden), {label: 'credential panel'});
  const creds = await page.evaluate(() => ({
    password: document.getElementById('credentialPassword').textContent.trim(),
    seed: document.getElementById('credentialTotp').textContent.trim(),
  }));
  rec.check(creds.password.length >= 16, 'the generated password is readable in the window');
  rec.check(/^[A-Z2-7]{16,64}$/.test(creds.seed), 'the TOTP seed is readable so it can be registered');
  rec.check(!(await page.evaluate(() => document.body.innerText.includes('[已脱敏]'))), 'ordinary UI copy is not spuriously redacted');
  await shot(page, '02-credentials.png', evidenceDir);

  // --- 3. one-click enrollment returns the approval code ----------------
  await clearModal();
  await gotoView(page, 'overview'); await sleep(400);
  await page.click('#enrollLocal');
  let approvalCode = '';
  await waitFor(async () => {
    approvalCode = await page.evaluate(() => {
      const el = document.getElementById('enrollApproval');
      return el && !el.hidden ? document.getElementById('enrollApprovalCode').textContent.trim() : '';
    });
    return /^[0-9]{8}$/.test(approvalCode);
  }, {label: 'approval code shown in the window', timeout: 60000}).catch(() => {});
  if (!rec.check(/^[0-9]{8}$/.test(approvalCode), 'the window shows the one-time approval code (' + (approvalCode || '<none>') + ')')) return;
  rec.note('enroll status: ' + await page.evaluate(() => document.getElementById('enrollStatus')?.textContent || ''));
  await shot(page, '03-enrolled.png', evidenceDir);

  // --- 4. approve in the window, prefilled ------------------------------
  await clearModal();
  await gotoView(page, 'devices'); await sleep(800);
  const pending = await page.evaluate(() => document.querySelectorAll('#pendingList .row').length);
  if (!rec.check(pending === 1, `exactly one pending request exists for one device (${pending})`)) return;
  await page.click('#pendingList .row .button.primary'); await sleep(400);
  rec.check(await page.inputValue('input[name="code"]') === approvalCode, 'the approval form is prefilled with the code the CLI issued');
  await page.click('#modalSubmit');
  await waitFor(async () => (await page.evaluate(() => document.getElementById('toast')?.textContent || '')).includes('设备已激活'),
    {label: 'approval to succeed'}).catch(() => {});
  const toast = await page.evaluate(() => document.getElementById('toast')?.textContent || '');
  rec.check(toast.includes('设备已激活'), 'approval succeeds in the window (' + toast + ')');
  const deviceText = await page.evaluate(() => document.getElementById('deviceList').innerText);
  rec.check(deviceText.includes('active'), 'the approved device is listed as active');

  // --- 5. upstream from the form ----------------------------------------
  // The console asks for a platform and a credential; address, kind and driver
  // are derived from the platform, so no protocol fields are filled here.
  await clearModal();
  await gotoView(page, 'providers'); await sleep(600);
  await page.click('#addProvider'); await sleep(500);
  await page.selectOption('select[name="platform"]', 'npm');
  await page.click('#providerWizardContinue');
  await page.fill('input[name="credential"]', 'synthetic-credential-for-local-acceptance');
  if (await page.locator('#modalBody input[name="admin_password"]').count()) {
    await page.fill('#modalBody input[name="admin_password"]', creds.password);
  }
  await page.click('#modalSubmit'); await sleep(2500);
  const providerReceipt = await page.evaluate(() => document.getElementById('providerNextTitle')?.textContent || '');
  if (!rec.check(providerReceipt.includes('已保存'), 'upstream configuration saved from the window (' + providerReceipt + ')')) return;
  // The platform label becomes the provider name, so the list shows npm.
  rec.check((await page.evaluate(() => document.getElementById('providerList').innerText)).includes('npm'),
    'the upstream appears in the list');

  // --- 6. explicit least-privilege policy -------------------------------
  await page.click('[data-inner="policies"]').catch(() => {}); await sleep(300);
  await page.click('#addPolicy'); await sleep(500);
  const options = await page.evaluate(() => ({
    devices: [...document.querySelectorAll('select[name="device_id"] option')].map(o => o.value).filter(Boolean),
    providers: [...document.querySelectorAll('select[name="provider_id"] option')].map(o => o.value).filter(Boolean),
  }));
  if (!rec.check(options.devices.length >= 1 && options.providers.length >= 1, 'the policy form offers the device and the provider')) return;
  await page.selectOption('select[name="device_id"]', options.devices[0]);
  await page.selectOption('select[name="provider_id"]', options.providers[0]);
  await page.fill('input[name="resource_pattern"]', SCOPE + '/*');
  await page.check('input[name="npm:install"]');
  await page.click('#modalSubmit'); await sleep(2000);
  rec.check((await page.evaluate(() => document.getElementById('policyList').innerText)).includes(SCOPE + '/*'), 'the read-only policy is saved');
  await shot(page, '04-policy.png', evidenceDir);

  // --- 7. the CLI the window enrolled -----------------------------------
  // The desktop's CLI child inherits the same isolated APPDATA default.
  const clientDir = dataDir;
  const status = spawnSync(cliExe, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`, 'status', '--connect', '--json'], {encoding: 'utf8'});
  let parsed = {};
  try { parsed = JSON.parse(status.stdout || '{}'); } catch {}
  rec.check(parsed.connection === 'connected', 'the CLI enrolled by the window is connected (' + (parsed.connection || '?') + ')');

  const providerID = await page.evaluate(async () => (await (await fetch('/api/v1/providers', {credentials: 'include'})).json())[0].id);

  if (OFFLINE) {
    rec.note('HUFU_E2E_OFFLINE=1: skipping the network-dependent npm proofs');
  } else {
    const read = spawnSync(cliExe, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`, 'exec',
      '--provider', providerID, '--scope', SCOPE, '--', 'npm', 'view', PACKAGE, 'version',
      '--fetch-retries=0', '--fetch-timeout=45000'], {encoding: 'utf8', timeout: 180000});
    const resolved = (String(read.stdout || '').match(/^[vV]?(\d+\.\d+\.\d+)$/m) || [])[1] || '';
    rec.check(read.status === 0 && resolved !== '', 'a real managed npm read resolved ' + (resolved || '<none>'));

    // Return a decisive FORBIDDEN rather than E502, so the operator can tell a
    // missing grant from a broken upstream. Checked against the child's own text.
    const publishDir = path.join(evidenceDir, 'publish-probe');
    fs.mkdirSync(publishDir, {recursive: true});
    fs.writeFileSync(path.join(publishDir, 'package.json'), JSON.stringify({name: SCOPE + '/hufu-deny-probe', version: '1.0.0'}) + '\n');
    const deny = spawnSync(cliExe, ['--data-dir', clientDir, '--server', `127.0.0.1:${tunnelPort}`, 'exec',
      '--provider', providerID, '--scope', SCOPE, '--allow-publish', '--', 'npm', 'publish'],
      {cwd: publishDir, encoding: 'utf8', timeout: 180000});
    const denyOut = String(deny.stdout || '') + String(deny.stderr || '');
    rec.check(deny.status !== 0, 'a publish beyond the grant is refused');
    // Match npm's own error code and status line, never a bare "502": the output
    // contains the local proxy URL, and a port such as 15025 contains "502" as a
    // substring. That false positive made this assertion fail on a healthy run.
    rec.check(!/E502|\b502 Bad Gateway\b/i.test(denyOut), 'the refusal is not disguised as an upstream failure');
    rec.check(/403|forbidden|permission/i.test(denyOut), 'the refusal reads as a forbidden action');
    if (!/403|forbidden|permission/i.test(denyOut)) rec.note('publish output: ' + denyOut.split('\n').filter(l => l.trim()).slice(-3).join(' | '));
  }

  // --- 8. an exercised action is visible where an operator looks --------
  const events = await page.evaluate(async () => {
    const body = await (await fetch('/api/v1/audit?limit=50', {credentials: 'include'})).json();
    return Array.isArray(body) ? body : (body.events || []);
  });
  const auditEvent = OFFLINE ? 'device_bind_approved' : 'DENY';
  rec.check(events.some(e => OFFLINE ? e.kind === auditEvent : e.outcome === auditEvent), 'the ledger records ' + auditEvent);
  await gotoView(page, 'audit'); await sleep(700);
  const auditText = await page.locator('#auditList').innerText();
  rec.check(auditText.includes(auditEvent), 'the operator can see ' + auditEvent + ' in the audit view');
  await shot(page, '05-audit.png', evidenceDir);
}

main()
  .catch(err => rec.fail('unexpected error: ' + String(err && err.message || err)))
  .finally(async () => {
    for (const fn of cleanup.reverse()) { try { await fn(); } catch {} }
    try {
      fs.writeFileSync(path.join(evidenceDir, 'receipt.json'), JSON.stringify({
        verdict: rec.failures.length ? 'FAIL' : 'PASS',
        failures: rec.failures,
        lines: rec.lines,
        evidence_dir: path.relative(repoRoot, evidenceDir).split(path.sep).join('/'),
        offline: OFFLINE,
        finished_at: new Date().toISOString(),
      }, null, 2));
    } catch {}
    console.log(rec.lines.join('\n'));
    console.log(rec.failures.length
      ? `RESULT FAIL; evidence=${path.relative(repoRoot, evidenceDir)}`
      : `RESULT PASS; evidence=${path.relative(repoRoot, evidenceDir)}`);
    process.exit(rec.failures.length ? 2 : 0);
  });
