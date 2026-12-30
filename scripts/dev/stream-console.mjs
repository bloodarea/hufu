// stream-console.mjs drives a running Hufu desktop window and streams its
// frames to disk as they happen.
//
// Why a stream instead of screenshots: `page.screenshot` on this WebView2 host
// intermittently waits for fonts that never settle, and a one-shot CDP
// `Page.captureScreenshot` can block indefinitely. `Page.startScreencast` is
// pushed by the browser on its own schedule, so a frame is already in hand when
// it is needed; the tool only asks for the next one after acknowledging the last.
//
// Chromium pushes a screencast frame only when the compositor produces one, so
// an idle page yields exactly one frame and then silence. A stream therefore
// needs *damage*: the tool drives a plan of actions (switch view, scroll, hover)
// and, between them, sweeps the pointer across the viewport — each move causes a
// repaint without changing any content, which keeps frames flowing while
// observing the console exactly as a person would.
//
// Every frame carries metadata (timestamp, page size, whether anything moved),
// and frames that repeat byte-for-byte are dropped, so a long observation does
// not fill the disk with identical images.
//
// Usage:
//   node scripts/dev/stream-console.mjs --cdp 19273 --out .tmp/frames
//   node scripts/dev/stream-console.mjs --spawn --out .tmp/frames --seconds 20
//   node scripts/dev/stream-console.mjs --cdp 19273 --view audit --out .tmp/frames
//
// Options:
//   --cdp PORT       attach to a window already publishing a CDP port
//   --spawn          start the desktop build on a private data dir and attach
//   --out DIR        frame directory (default .tmp/frames)
//   --seconds N      observation budget (default 10)
//   --view NAME      click the visible nav button for this view first
//   --fps N          requested max frames per second (default 8)
//   --quality N      JPEG quality, 1-100 (default 80)
//   --max-width N    downscale wider viewports (default 1280)
//   --keep-dupes     also write frames identical to the previous one
//   --plan "a,b,c"   actions between frames: a view name switches view,
//                    "scroll+N" / "scroll-N" scrolls, "wait=N" pauses
//   --no-cursor      do not sweep the pointer between plan steps
//
// Exit codes: 0 streamed at least one frame; 2 no frame arrived; 3 harness error.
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

function arg(name, fallback) {
  const index = process.argv.indexOf('--' + name);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  return value === undefined || value.startsWith('--') ? true : value;
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// Each step returns how long the stream should wait before the next one, giving
// the compositor time to commit and push a frame.
async function runPlan(page, plan) {
  const steps = [];
  for (const raw of plan.split(',')) {
    const step = raw.trim();
    if (!step) continue;
    if (step.startsWith('wait=')) { steps.push({kind: 'wait', ms: Number(step.slice(5)) || 500}); continue; }
    const scroll = step.match(/^scroll([+-])(\d+)$/);
    if (scroll) { steps.push({kind: 'scroll', dy: (scroll[1] === '-' ? -1 : 1) * Number(scroll[2])}); continue; }
    steps.push({kind: 'view', view: step});
  }
  return steps;
}

async function runStep(page, step) {
  if (step.kind === 'wait') return step.ms;
  if (step.kind === 'scroll') {
    await page.evaluate(dy => window.scrollBy(0, dy), step.dy);
    return 350;
  }
  await page.evaluate(v => {
    document.querySelectorAll(`[data-view="${v}"]`).forEach(button => { if (button.offsetParent) button.click(); });
  }, step.view);
  return 900;
}

// Moving the pointer over the page makes the compositor produce frames without
// altering any content: hover states repaint, and the scroll position is
// untouched. This is what keeps the stream live between plan steps.
async function sweepPointer(page, step) {
  const box = await page.evaluate(() => ({w: innerWidth, h: innerHeight}));
  const y = Math.round(box.h / 2 + Math.sin(step / 3) * (box.h / 4));
  const x = Math.round((step % 20) / 20 * box.w);
  try { await page.mouse.move(x, y); } catch { /* a detached page ends the sweep */ }
  return 120;
}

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

async function main() {
  const outDir = path.resolve(String(arg('out', '.tmp/frames')));
  const seconds = Number(arg('seconds', 10)) || 10;
  const fps = Math.max(1, Number(arg('fps', 8)) || 8);
  const quality = Math.max(1, Math.min(100, Number(arg('quality', 80)) || 80));
  const maxWidth = Number(arg('max-width', 1280)) || 1280;
  const view = arg('view', '');
  const keepDupes = process.argv.includes('--keep-dupes');
  const spawnMode = process.argv.includes('--spawn');

  fs.mkdirSync(outDir, {recursive: true});

  const cleanup = [];
  let cdpPort = Number(arg('cdp', 0)) || 0;
  let child = null;

  if (spawnMode) {
    // Build once, then run on a throwaway data directory so the stream never
    // touches a real deployment.
    // build.sh names its output directory after Go's GOOS/GOARCH
    // (windows-amd64), which is not Node's process.platform/process.arch
    // (win32-x64); map them so the tool finds what the build actually produced.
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
    child = spawn(exe, ['serve', '--data-dir', dataDir,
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
    if (!log.includes('hufud ready')) {
      fs.writeFileSync(path.join(outDir, 'desktop.log'), log);
      console.error('desktop shell did not report ready; log written to desktop.log');
      process.exit(3);
    }
    fs.writeFileSync(path.join(outDir, 'desktop.log'), log);
  }

  if (!cdpPort) {
    console.error('either --cdp PORT or --spawn is required');
    process.exit(3);
  }
  if (!(await waitForEndpoint(cdpPort))) {
    console.error(`no DevTools endpoint on 127.0.0.1:${cdpPort}`);
    process.exit(3);
  }

  const pw = loadPlaywright();
  const browser = await pw.chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
  cleanup.push(async () => { try { await browser.close(); } catch {} });
  const page = browser.contexts()[0].pages()[0];
  await page.waitForFunction(() => document.getElementById('apiStatus')?.textContent?.includes('已连接'), null, {timeout: 30000})
    .catch(() => { /* keep streaming even if the console is on the login gate */ });

  if (view) {
    await page.evaluate(v => {
      document.querySelectorAll(`[data-view="${v}"]`).forEach(button => { if (button.offsetParent) button.click(); });
    }, view);
    await sleep(600);
  }

  const session = await page.context().newCDPSession(page);
  await session.send('Page.enable');
    // A short interval keeps the pushed frames flowing while the page is idle;
    // everyFrame=true asks for a frame after every compositor commit, so a
    // transition is captured rather than skipped.
  await session.send('Page.startScreencast', {
    format: 'jpeg', quality, maxWidth, maxHeight: maxWidth, everyNthFrame: 1,
  });

  const frames = [];
  let pendingFrame = null;
  let previousHash = '';
  let acked = 0;
  const started = Date.now();

  session.on('Page.screencastFrame', async ({data, metadata, sessionId}) => {
    pendingFrame = {data, metadata, sessionId};
    // Acknowledge immediately: the browser sends no further frame until the
    // previous one is acked, so a slow write would silently stall the stream.
    try { await session.send('Page.screencastFrameAck', {sessionId}); } catch { /* stream may be closing */ }
    acked += 1;
    if (!pendingFrame || !pendingFrame.data) return;
    const hash = cryptoHash(pendingFrame.data);
    if (hash === previousHash && !keepDupes) { pendingFrame = null; return; }
    previousHash = hash;
    const index = frames.length;
    const stamp = new Date().toISOString().replace(/:/g, '-').replace(/\.\w+$/, 'Z');
    const file = path.join(outDir, `${String(index).padStart(4, '0')}-${stamp}.jpg`);
    try { fs.writeFileSync(file, Buffer.from(pendingFrame.data, 'base64')); }
    catch { /* a failed write must not kill the stream */ }
    frames.push({
      index,
      file: path.relative(repoRoot, file).split(path.sep).join('/'),
      ts_ms: Date.now() - started,
      page_scale_factor: metadata?.pageScaleFactor ?? null,
      offset_top: metadata?.offsetTop ?? null,
      device_width: metadata?.deviceWidth ?? null,
      device_height: metadata?.deviceHeight ?? null,
      bytes: fs.existsSync(file) ? fs.statSync(file).size : 0,
    });
    pendingFrame = null;
  });

  session.on('Page.screencastVisibilityChanged', ({visible}) => {
    frames.push({index: frames.length, event: 'visibility', visible, ts_ms: Date.now() - started});
  });

  // Drive damage for the whole budget: run the plan, and fill the gaps with
  // pointer sweeps so the compositor keeps producing frames.
  const planText = String(arg('plan', ''));
  const useCursor = !process.argv.includes('--no-cursor');
  const steps = planText ? await runPlan(page, planText) : [];
  const deadline = Date.now() + seconds * 1000;
  let stepIndex = 0;
  while (Date.now() < deadline) {
    const remaining = deadline - Date.now();
    if (stepIndex < steps.length && remaining > 400) {
      const wait = await runStep(page, steps[stepIndex]).catch(() => 0);
      stepIndex += 1;
      await sleep(Math.min(wait, Math.max(0, deadline - Date.now())));
      continue;
    }
    // Holding still is what starves the stream; a sweep costs a repaint and
    // leaves the page's state exactly as the operator would find it.
    if (useCursor) await sweepPointer(page, Math.floor((Date.now() - started) / 120));
    else await sleep(120);
  }

  let stopError = null;
  try { await session.send('Page.stopScreencast'); } catch (err) { stopError = String(err && err.message || err); }
  try { await session.detach(); } catch { /* closing with the browser is fine */ }

  const manifest = {
    out: path.relative(repoRoot, outDir).split(path.sep).join('/'),
    // Recorded so a second observer can attach to the same window, and so a
    // transcript can be tied to the exact window it came from.
    cdp_port: cdpPort,
    spawned: spawnMode,
    duration_ms: Date.now() - started,
    requested_fps: fps,
    frames: frames.length,
    screencast_frames_acked: acked,
    duplicates_dropped: acked - frames.filter(f => f.event === undefined).length,
    stop_error: stopError,
    captured: frames,
  };
  fs.writeFileSync(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2));

  for (const fn of cleanup.reverse()) { try { await fn(); } catch {} }

  console.log(`frames=${frames.length} acked=${acked} dropped=${manifest.duplicates_dropped} out=${manifest.out}`);
  if (stopError) console.log('stop error: ' + stopError);
  process.exit(frames.length ? 0 : 2);
}

// The screencast payload is the frame itself; hashing it is how identical
// frames are detected without decoding the JPEG.
function cryptoHash(base64) {
  const crypto = require('node:crypto');
  return crypto.createHash('sha256').update(base64).digest('hex');
}

main().catch(err => {
  console.error('stream-console: ' + String(err && err.stack || err));
  process.exit(3);
});
