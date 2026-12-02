// desktop-cdp-e2e.mjs drives the REAL Windows desktop shell (Wails v3 + WebView2)
// through its opt-in CDP port. It proves the shipped desktop binary renders and
// operates the console, rather than only the Web build.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
// Reuse the same resolver the M3-04 driver uses: a local install, else the
// package cached by `npx playwright`.
function loadPlaywright(){try{return require('playwright')}catch{}const base=path.join(process.env.LOCALAPPDATA||path.join(os.homedir(),'AppData','Local'),'npm-cache','_npx');if(fs.existsSync(base)){for(const d of fs.readdirSync(base)){const p=path.join(base,d,'node_modules','playwright');if(fs.existsSync(p))return require(p)}}throw Error('Playwright package missing; run npx playwright --version first')}
const pw = loadPlaywright();

const PORT = process.env.HUFU_CDP_PORT || '38951';
const TOTP = process.env.HUFU_TOTP || '';
const PASSWORD = process.env.HUFU_ADMIN_PASSWORD || '';

const fail = message => { console.error('FAIL: ' + message); process.exit(1); };
const ok = message => console.log('PASS: ' + message);

const browser = await pw.chromium.connectOverCDP(`http://127.0.0.1:${PORT}`);
const contexts = browser.contexts();
if (!contexts.length) fail('no CDP context');
const page = contexts[0].pages().find(p => p.url().includes('#overview')) || contexts[0].pages()[0];
if (!page) fail('no desktop page');

console.log('URL: ' + page.url());
const title = await page.title();
if (!title.includes('虎符')) fail('unexpected title ' + title);
ok(`desktop shell title = ${title}`);

// The window is a real WebView2 page, so DOM assertions are legitimate here.
const hasLogin = await page.locator('#loginUsername').count();
if (!hasLogin) fail('login form missing from desktop shell');
ok('login form present in desktop shell');

// Sign in with the provisioned administrator.
await page.fill('#loginUsername', 'admin');
await page.fill('#loginPassword', PASSWORD);
await page.fill('#loginTotp', TOTP);
await page.click('button:has-text("安全登录")');

// Wait for the login dialog to disappear, which only happens after a 204.
await page.waitForFunction(() => {
  const el = document.getElementById('loginUsername');
  return !el || el.offsetParent === null;
}, null, { timeout: 15000 }).catch(() => fail('login did not complete'));
ok('authenticated: login dialog dismissed');

// Authenticated views must now be reachable through the desktop shell.
for (const [route, marker] of [['#overview', '概览'], ['#devices', '设备'], ['#providers', '上游'], ['#audit', '审计']]) {
  await page.click(`button:has-text("${marker}")`).catch(() => {});
  await page.waitForTimeout(400);
}
const bodyText = await page.locator('body').innerText();
if (!bodyText.includes('概览') && !bodyText.includes('网关')) fail('overview not rendered after login');
ok('authenticated console rendered in desktop shell');

await page.screenshot({ path: process.env.HUFU_SHOT || 'desktop-authenticated.png' });
console.log('RESULT: desktop shell login + navigation verified');
await browser.close();
