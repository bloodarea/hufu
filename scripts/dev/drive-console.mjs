// drive-console.mjs runs a scripted control flow against a live Hufu window.
//
// It is the acting half of the debugging pair: stream-console.mjs observes
// frames, this drives them. A step list is expressed as JSON so the same script
// can be replayed against a fresh instance and produce a comparable receipt —
// which is what makes a UI bug reproducible instead of described.
//
// Every step is bounded and reported. A step that fails stops the run and is
// reported with its own selector, error and elapsed time; nothing is swallowed,
// because a swallowed step failure is exactly how "it looked fine" bugs are born.
//
// Usage:
//   node scripts/dev/drive-console.mjs --spawn --steps .tmp/steps.json
//   node scripts/dev/drive-console.mjs --cdp 19290 --steps .tmp/steps.json
//
// Step kinds (each object has exactly one key):
//   {"click": "#addProvider"}                  CSS selector or full selector
//   {"dblclick": "#x"} {"hover": "#x"}
//   {"fill": {"selector": "#x", "text": "v"}}  replace the field's value
//   {"type": {"selector": "#x", "text": "v"}}  append without replacing
//   {"select": {"selector": "#x", "value": "v"}}
//   {"check": {"selector": "#x", "checked": true}}
//   {"press": "Escape"} {"key": "ctrl+s"}
//   {"scroll": {"dy": 600}} | {"scroll": {"to": "bottom"}}
//   {"wait": 800}
//   {"waitFor": {"selector": "#x", "visible": true, "timeout": 8000}}
//   {"assert": {"selector": "#x", "visible": true}}         UI state
//   {"assertText": {"selector": "#x", "contains": "..."}}
//   {"assertCount": {"selector": ".row", "atLeast": 1}}
//   {"eval": "someExpression"}                  returns the value into the receipt
//   {"save": {"as": "name", "expr": "..."}}     remember a value for later steps
//                                               ("${name}" is substituted into any
//                                               string spec, so a password read
//                                               from the page can fill a step-up form)
//   {"shot": "name"}                            JPEG frame (screencast, not page.screenshot)
//
// Exit codes: 0 every step passed; 2 a step or assertion failed; 3 harness error.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawn} from 'node:child_process';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(\w:)/, '$1')), '../..');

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

const arg = (name, fallback) => {
  const index = process.argv.indexOf('--' + name);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  return value === undefined || value.startsWith('--') ? true : value;
};
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function freePort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { const {port} = srv.address(); srv.close(() => resolve(port)); });
  });
}

async function waitForEndpoint(port, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/json/version`, {signal: AbortSignal.timeout(1500)});
      if (response.ok) return true;
    } catch { /* not bound yet */ }
    await sleep(250);
  }
  return false;
}

// A frame captured through the screencast machinery rather than
// page.screenshot, which can wait forever for fonts on this host.
async function captureJpeg(page, session, file, quality = 80, maxWidth = 1280) {
  let pending = null;
  const handler = ({data, sessionId}) => {
    pending = data;
    session.send('Page.screencastFrameAck', {sessionId}).catch(() => {});
  };
  await session.send('Page.startScreencast', {format: 'jpeg', quality, maxWidth, maxHeight: maxWidth, everyNthFrame: 1});
  session.on('Page.screencastFrame', handler);
  const deadline = Date.now() + 8000;
  while (!pending && Date.now() < deadline) {
    // Idle pages produce no frames; a pointer nudge forces a repaint.
    try { await page.mouse.move(20 + Math.floor(Math.random() * 40), 20 + Math.floor(Math.random() * 40)); } catch { /* page may be gone */ }
    await sleep(120);
  }
  session.off('Page.screencastFrame', handler);
  try { await session.send('Page.stopScreencast'); } catch { /* already stopped */ }
  if (!pending) throw new Error('no frame arrived for the screenshot');
  fs.writeFileSync(file, Buffer.from(pending, 'base64'));
  return fs.statSync(file).size;
}

// A string spec may reference a value saved by an earlier step. Substitution is
// literal and applies only to strings, so a selector or a text value can both
// carry ${name} without any evaluation of the surrounding expression.
function substitute(value, vars) {
  if (typeof value === 'string') {
    return value.replace(/\${([A-Za-z0-9_]+)}/g, (whole, name) =>
      Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : whole);
  }
  if (Array.isArray(value)) return value.map(item => substitute(item, vars));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, item] of Object.entries(value)) out[key] = substitute(item, vars);
    return out;
  }
  return value;
}

// Runs inside the page. `display: contents` gives an element no box of its own
// (its children are laid out instead), so a box-size test reports it invisible
// while everything inside it is plainly on screen — which is how the gateway
// card's address rows are built.
const VISIBLE_HELPER = `window.__hufuVisible = (node, box, style) => {
  // Custom controls hide the real input and paint a sibling: the switch input is
  // opacity 0 with no size, while the visible switch is the span beside it.
  // Judging the input alone would call every such control invisible.
  const proxy = () => {
    const label = node.closest('label');
    if (!label) return null;
    for (const child of label.children) {
      if (child === node) continue;
      if (child.classList.contains('sr-only')) continue;
      const r = child.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) return r;
    }
    return null;
  };
  const paint = (r) => r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
  if (style.display === 'none' || style.visibility === 'hidden') return false;
  if (paint(box)) return true;
  const viaProxy = proxy();
  if (viaProxy) return paint(viaProxy);
  if (style.display === 'contents') {
    return [...node.querySelectorAll('*')].some(el => paint(el.getBoundingClientRect()));
  }
  return false;
};`;


// The console keeps the login form in the DOM at all times (hidden when a
// session exists), and its fields are named like the ones inside dialogs
// (`username`). A selector therefore matches several nodes and "the first one"
// is frequently an invisible leftover. Resolve to the first *visible* match and
// report the total, so an ambiguous target is visible in the receipt.
async function resolve(page, selector) {
  const info = await page.evaluate(sel => {
    const all = [...document.querySelectorAll(sel)];
    const visible = all.findIndex(node => {
      const r = node.getBoundingClientRect();
      const st = getComputedStyle(node);
      return (r.width > 0 && r.height > 0) && st.visibility !== 'hidden' && st.display !== 'none';
    });
    return {total: all.length, visibleIndex: visible};
  }, selector);
  if (info.total === 0) throw new Error(`no element matches ${selector}`);
  return {selector, index: info.visibleIndex >= 0 ? info.visibleIndex : 0, total: info.total};
}

async function runStep(page, session, step, index, outDir, vars) {
  const kind = Object.keys(step)[0];
  const spec = substitute(step[kind], vars);
  const started = Date.now();
  const result = {index, action: kind};
  const settle = async ms => { await sleep(ms); return null; };

  switch (kind) {
    case 'click': {
      const target = await resolve(page, spec);
      // Check BEFORE the click: native constraint validation runs before the
      // submit event, so invalid fields here mean the request will never be sent.
      // Checking after the click would mis-attribute a failed submit, whose
      // finally block clears the password fields, as blocked validation.
      if (spec === '#modalSubmit') {
        const invalid = await page.evaluate(() => {
          const form = document.getElementById('modalForm');
          const field = form?.querySelector(':invalid');
          return field ? {name: field.name || field.id || '?', message: field.validationMessage || ''} : null;
        });
        if (invalid) throw new Error(`click: #modalSubmit would be blocked by form validation at "${invalid.name}" (${invalid.message})`);
      }
      await page.locator(spec).nth(target.index).click({timeout: 8000});
      return {...result, ok: true, ms: Date.now() - started, matched: target.total, used: target.index};
    }
    case 'dblclick':
      await page.locator(spec).first().dblclick({timeout: 8000});
      return {...result, ok: true, ms: Date.now() - started};
    case 'hover':
      await page.locator(spec).first().hover({timeout: 8000});
      return {...result, ok: true, ms: Date.now() - started};
    case 'fill': {
      const target = await resolve(page, spec.selector);
      const text = String(spec.text ?? '');
      const locator = page.locator(spec.selector).nth(target.index);
      await locator.fill(text, {timeout: 8000});
      // Read the value back: a fill that lands on the wrong node, or on a node the
      // page re-renders away, otherwise reports success and the real failure only
      // shows up much later as a mysterious "nothing happened".
      const kept = await locator.inputValue({timeout: 8000}).catch(() => null);
      if (kept === null) throw new Error(`fill: ${spec.selector} has no readable value after fill`);
      if (kept !== text) throw new Error(`fill: ${spec.selector} kept ${kept.length} chars, wanted ${text.length}`);
      return {...result, ok: true, ms: Date.now() - started, matched: target.total, used: target.index};
    }
    case 'type':
      await page.locator(spec.selector).first().pressSequentially(String(spec.text ?? ''), {delay: 20});
      return {...result, ok: true, ms: Date.now() - started};
    case 'select':
      const target = await resolve(page, spec.selector);
      await page.locator(spec.selector).nth(target.index).selectOption(String(spec.value ?? ''), {timeout: 8000});
      return {...result, ok: true, ms: Date.now() - started};
    case 'check':
      await page.locator(spec.selector).first().setChecked(spec.checked !== false, {timeout: 8000});
      return {...result, ok: true, ms: Date.now() - started};
    case 'press':
      await page.keyboard.press(String(spec));
      return {...result, ok: true, ms: Date.now() - started};
    case 'key':
      // "ctrl+s" -> modifier list + key
      await page.keyboard.press(String(spec));
      return {...result, ok: true, ms: Date.now() - started};
    case 'scroll':
      if (spec && spec.to) {
        await page.evaluate(to => {
          for (const node of document.querySelectorAll('*')) {
            if (!node.scrollTop) continue;
            node.scrollTop = to === 'bottom' ? node.scrollHeight : 0;
          }
          window.scrollTo(0, to === 'bottom' ? document.body.scrollHeight : 0);
        }, spec.to);
      } else {
        await page.evaluate(dy => window.scrollBy(0, dy), Number(spec?.dy ?? 0));
      }
      return {...result, ok: true, ms: Date.now() - started, ...(await settle(250) ? {} : {})};
    case 'wait':
      await sleep(Number(spec) || 0);
      return {...result, ok: true, ms: Date.now() - started};
    case 'waitFor': {
      const deadline = Date.now() + Number(spec.timeout ?? 15000);
      let observed = null;
      while (Date.now() < deadline) {
        observed = await page.evaluate(s => {
          const node = document.querySelector(s.selector);
          if (!node) return {found: false};
          const box = node.getBoundingClientRect();
          const style = getComputedStyle(node);
          return {
            found: true,
            visible: __hufuVisible(node, box, style),
            text: node.textContent ?? '',
          };
        }, spec);
        const needsVisible = spec.visible !== undefined ? spec.visible : true;
        if (observed.found && (!needsVisible || observed.visible)) {
          return {...result, ok: true, ms: Date.now() - started};
        }
        await sleep(200);
      }
      throw new Error(`timed out waiting for ${spec.selector} (last: ${JSON.stringify(observed)})`);
    }
    case 'assert': {
      const target = await resolve(page, spec.selector);
      const observed = await page.evaluate((s) => {
        const node = document.querySelectorAll(s.selector)[s.index];
        if (!node) return {found: false};
        const box = node.getBoundingClientRect();
        const style = getComputedStyle(node);
        return {
          found: true,
          visible: __hufuVisible(node, box, style),
          width: box.width, height: box.height,
        };
      }, {...spec, index: target.index});
      const wantVisible = spec.visible !== undefined ? spec.visible : true;
      if (!observed.found) throw new Error(`assert: ${spec.selector} not found`);
      if (!!observed.visible !== wantVisible) {
        throw new Error(`assert: ${spec.selector} visible=${observed.visible}, wanted ${wantVisible}`);
      }
      return {...result, ok: true, ms: Date.now() - started, observed};
    }
    case 'assertText': {
      // Poll: page rendering is asynchronous, so a single read can catch the state
      // just before the row is drawn. An empty result is a real failure only after
      // the budget expires; until then keep re-reading like waitFor does.
      const target = await resolve(page, spec.selector);
      const want = String(spec.contains ?? '');
      const deadline = Date.now() + Number(spec.timeout ?? 4000);
      let last = null;
      while (true) {
        last = await page.locator(spec.selector).nth(target.index).textContent({timeout: 8000}).catch(() => null);
        if (last !== null && last.includes(want)) {
          return {...result, ok: true, ms: Date.now() - started, text: last.slice(0, 200)};
        }
        if (Date.now() >= deadline) break;
        await sleep(150);
      }
      if (last === null) throw new Error(`assertText: ${spec.selector} not found`);
      throw new Error(`assertText: ${spec.selector} text does not contain ${JSON.stringify(want)} (got ${JSON.stringify(last.slice(0, 120))})`);
    }
    case 'assertCount': {
      const count = await page.locator(spec.selector).count();
      if (spec.exactly !== undefined && count !== spec.exactly) throw new Error(`assertCount: ${count} matches, wanted exactly ${spec.exactly}`);
      if (spec.atLeast !== undefined && count < spec.atLeast) throw new Error(`assertCount: ${count} matches, wanted at least ${spec.atLeast}`);
      return {...result, ok: true, ms: Date.now() - started, count};
    }
    case 'eval': {
      const value = await page.evaluate(String(spec));
      return {...result, ok: true, ms: Date.now() - started, value};
    }
    case 'save': {
      // Store the result of an expression for later steps. Without this a
      // multi-step flow (reveal the generated password, then use it for a
      // step-up form) cannot be scripted at all, because the value exists only
      // inside the page.
      const value = await page.evaluate(String(spec.expr ?? spec));
      vars[String(spec.as ?? 'value')] = value;
      return {...result, ok: true, ms: Date.now() - started, saved: String(spec.as ?? 'value'), value};
    }
    case 'shot': {
      const file = path.join(outDir, String(spec || `step-${index}`) + '.jpg');
      const bytes = await captureJpeg(page, session, file);
      return {...result, ok: true, ms: Date.now() - started, file: path.relative(repoRoot, file).split(path.sep).join('/'), bytes};
    }
    default:
      throw new Error(`unknown step kind ${JSON.stringify(kind)}`);
  }
}

async function main() {
  const stepsPath = arg('steps', '');
  if (!stepsPath) {
    console.error('--steps FILE is required (a JSON array of step objects)');
    process.exit(3);
  }
  const steps = JSON.parse(fs.readFileSync(String(stepsPath), 'utf8'));
  if (!Array.isArray(steps) || steps.length === 0) {
    console.error('steps file must contain a non-empty JSON array');
    process.exit(3);
  }
  const defaultOut = path.dirname(path.resolve(String(stepsPath)));
  const outDir = path.resolve(String(arg('out', defaultOut)));
  fs.mkdirSync(outDir, {recursive: true});

  const cleanup = [];
  let cdpPort = Number(arg('cdp', 0)) || 0;
  if (process.argv.includes('--spawn')) {
    const goos = {win32: 'windows', darwin: 'darwin', linux: 'linux'}[process.platform] || process.platform;
    const goarch = {x64: 'amd64', arm64: 'arm64', ia32: '386'}[process.arch] || process.arch;
    const exeName = goos === 'windows' ? 'hufud-desktop.exe' : 'hufud-desktop';
    const exe = path.join(repoRoot, 'dist', 'windows', exeName);
    if (!fs.existsSync(exe)) {
      console.error(`no desktop build at ${exe}; run: sh scripts/build.sh`);
      process.exit(3);
    }
    cdpPort = await freePort();
    const adminPort = await freePort();
    const tunnelPort = await freePort();
    const dataDir = path.join(outDir, 'data');
    fs.rmSync(dataDir, {recursive: true, force: true});
    const child = spawn(exe, ['serve', '--data-dir', dataDir,
      '--admin-listen', `127.0.0.1:${adminPort}`, '--tunnel-listen', `127.0.0.1:${tunnelPort}`],
      {cwd: repoRoot, env: {...process.env, HUFU_DESKTOP_DEBUG_PORT: String(cdpPort),
        // Debugging must not steal focus or add a taskbar entry: the window is
        // created hidden and the console is driven through CDP only.
        ...(process.argv.includes('--visible') ? {} : {HUFU_DESKTOP_BACKGROUND: '1'})}, stdio: ['ignore', 'pipe', 'pipe']});
    let log = '';
    child.stdout.on('data', d => { log += d.toString(); });
    child.stderr.on('data', d => { log += d.toString(); });
    cleanup.push(() => { try { child.kill(); } catch {} });
    const deadline = Date.now() + 60000;
    while (Date.now() < deadline && !log.includes('hufud ready')) await sleep(300);
    fs.writeFileSync(path.join(outDir, 'desktop.log'), log);
    if (!log.includes('hufud ready')) {
      console.error('desktop shell did not report ready; see desktop.log');
      process.exit(3);
    }
  }
  if (!cdpPort) { console.error('either --cdp PORT or --spawn is required'); process.exit(3); }
  if (!(await waitForEndpoint(cdpPort))) { console.error(`no DevTools endpoint on 127.0.0.1:${cdpPort}`); process.exit(3); }

  const pw = loadPlaywright();
  const browser = await pw.chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
  cleanup.push(async () => { try { await browser.close(); } catch {} });
  const page = browser.contexts()[0].pages()[0];
  // Install on every future document too: a reload (which the operator does
  // routinely, and the rotation flow does twice) would otherwise drop the
  // helper and leave visibility assertions throwing.
  await page.addInitScript(VISIBLE_HELPER).catch(() => {});
  await page.evaluate(VISIBLE_HELPER).catch(() => {});
  const session = await page.context().newCDPSession(page);
  await session.send('Page.enable');

  // Wait for the console to reach a settled state before the first step: the
  // login form starts hidden, so "not visible" is also true mid-bootstrap and
  // cannot be used to decide which entry path the window took.
  // Wait for the console to actually exist before running any step. The earlier
  // condition read a missing #loginScreen as "visible" and returned at once, so
  // the very first assert ran against an empty document.
  await page.waitForFunction(() => {
    const status = document.getElementById('apiStatus');
    const login = document.getElementById('loginScreen');
    if (!status || !login) return false;
    return status.textContent?.includes('已连接') || !login.hidden;
  }, null, {timeout: 30000}).catch(() => {});

  const results = [];
  const failures = [];
  const vars = {};
  const started = Date.now();
  for (const [index, step] of steps.entries()) {
    try {
      const result = await runStep(page, session, step, index, outDir, vars);
      results.push(result);
      console.log(`PASS ${index} ${result.action} (${result.ms} ms)`);
    } catch (err) {
      const failure = {index, step, error: String(err && err.message || err)};
      failures.push(failure);
      results.push({...failure, ok: false});
      console.error(`FAIL ${index} ${JSON.stringify(step).slice(0, 120)} -> ${failure.error}`);
      // A failure without a picture is a failure you have to reproduce to
      // understand. Capture the window as it was, best effort.
      try {
        const file = path.join(outDir, `FAIL-${String(index).padStart(4, '0')}.jpg`);
        failure.screenshot = path.relative(repoRoot, file).split(path.sep).join('/');
        failure.screenshot_bytes = await captureJpeg(page, session, file);
      } catch (shotErr) {
        failure.screenshot_error = String(shotErr && shotErr.message || shotErr);
      }
      break; // stop at the first failure: later steps would report noise
    }
  }

  const manifest = {
    out: path.relative(repoRoot, outDir).split(path.sep).join('/'),
    cdp_port: cdpPort,
    spawned: process.argv.includes('--spawn'),
    duration_ms: Date.now() - started,
    steps_total: steps.length,
    steps_run: results.length,
    verdict: failures.length ? 'FAIL' : 'PASS',
    failures,
    results,
  };
  fs.writeFileSync(path.join(outDir, 'drive.json'), JSON.stringify(manifest, null, 2));
  for (const fn of cleanup.reverse()) { try { await fn(); } catch {} }
  console.log(`${manifest.verdict}: ${results.filter(r => r.ok).length}/${steps.length} step(s); out=${manifest.out}`);
  process.exit(failures.length ? 2 : 0);
}

main().catch(err => {
  console.error('drive-console: ' + String(err && err.stack || err));
  process.exit(3);
});
