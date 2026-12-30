// run-all.mjs is the unified entry point for the end-to-end suites.
//
// Before this existed, each suite rebuilt the same Go binaries from its own copy
// of the build command, so a full verification paid for compilation three times
// and a reader had to know which script to run. This runner builds every target
// once, hands the artefacts to each suite through HUFU_E2E_SHARED_BIN, runs the
// suites in sequence, and aggregates their receipts into one verdict.
//
// Usage:  node scripts/e2e/run-all.mjs [--only=desktop|web] [--offline]
//
// Exit codes: 0 all selected suites passed; 2 at least one suite failed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {Builder, TARGETS} from './lib/build.mjs';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/(\w:)/, '$1')), '../..');

// Which suite covers which contract slice. Names match the receipt "suite" field.
const SUITES = {
  web: {
    label: 'Web 版控制台与 C4 实时审计（M3-04 a-e）',
    script: 'scripts/e2e/m3-04.mjs',
    binaries: ['server', 'driver'],
  },
  desktop: {
    label: 'Windows 桌面版业务闭环（初始化→登录→接入→代理→审计）',
    script: 'scripts/e2e/desktop-loop-e2e.mjs',
    binaries: ['server', 'desktop', 'cli'],
  },
  windows: {
    // Product acceptance for the Windows operator experience: every step is a
    // shipped button in the desktop window plus the bundled CLI.
    label: 'Windows 操作者体验闭环（首启动→凭据→一键接入→审批→授权→拒绝可辨识）',
    script: 'scripts/e2e/windows-desktop-loop.mjs',
    binaries: ['desktop', 'cli'],
  },
  cli: {
    label: 'CLI/Git/npm 真实链路与短票 opt-in Go E2E',
    goTests: true,
    binaries: [],
  },
};

const args = process.argv.slice(2);
const only = (args.find(a => a.startsWith('--only=')) || '').split('=')[1] || '';
const offline = args.includes('--offline');
if (only && !SUITES[only]) {
  console.error(`unknown suite ${only}; available: ${Object.keys(SUITES).join(', ')}`);
  process.exit(2);
}
const selected = only ? [only] : Object.keys(SUITES);

const stamp = new Date().toISOString().replace(/:/g, '-').replace(/\..+/, 'Z');
const evidenceDir = path.join(repoRoot, 'docs/internal/e2e-all', 'run-' + stamp);
fs.mkdirSync(evidenceDir, {recursive: true});
// Build artefacts go under the repository by default: the system temp directory
// lives on the C: drive here, which can be full (it has reached 0 bytes free and
// failed a build with ENOSPC). HUFU_E2E_TMP redirects it anywhere else.
const tmpRoot = process.env.HUFU_E2E_TMP || path.join(repoRoot, '.tmp');
fs.mkdirSync(tmpRoot, {recursive: true});
const binDir = fs.mkdtempSync(path.join(tmpRoot, 'hufu-e2e-bin-'));

const log = [];
const say = line => { log.push(line); console.log(line); };

/**
 * Run one suite to completion and collect its result. The suite owns its own
 * deployment state and evidence directory; this runner only supplies binaries
 * and aggregation.
 */
async function runSuite(name) {
  const spec = SUITES[name];
  const started = Date.now();
  say(`SUITE ${name}: START (${spec.label})`);
  // The Go E2E suite drives real binaries through its own opt-in tests, so it is
  // invoked as `go test` instead of a node script.
  const argv = spec.goTests
    ? ['test', '-count=1', '-timeout=840s', '-v', './internal/runtime/', '-run', 'TestRealCLI']
    : [path.join(repoRoot, spec.script)];
  const command = spec.goTests ? 'go' : process.execPath;
  const child = spawn(command, argv, {
    cwd: repoRoot,
    env: {...process.env, HUFU_E2E_SHARED_BIN: binDir,
      // The Go suite gates itself behind this opt-in flag; set it only there.
      ...(spec.goTests ? {HUFU_RUN_CLI_E2E: '1'} : {}),
      ...(offline ? {HUFU_E2E_OFFLINE: '1'} : {})},
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', d => { output += d.toString(); });
  child.stderr.on('data', d => { output += d.toString(); });
  const code = await new Promise(resolve => child.on('close', resolve));
  const elapsed = Date.now() - started;

  // The suite writes its own receipt; locate it from the reported evidence path
  // so the aggregate points at real artefacts rather than a copy.
  // go test has no receipt file; its verbose output is the evidence.
  if (spec.goTests) {
    const verdictLine = /--- FAIL:/.test(output) ? 'FAIL' : (/- PASS:/.test(output) ? 'PASS' : 'FAIL');
    const passedTests = (output.match(/--- PASS:/g) || []).length;
    say(`SUITE ${name}: ${code === 0 && verdictLine === 'PASS' ? 'PASS' : 'FAIL'} (exit ${code}, ${elapsed} ms, ${passedTests} Go test(s))`);
    fs.writeFileSync(path.join(evidenceDir, `suite-${name}.log`), output);
    return {
      suite: name,
      label: spec.label,
      script: 'go test ./internal/runtime/ -run TestRealCLI',
      verdict: code === 0 && verdictLine === 'PASS' ? 'PASS' : 'FAIL',
      exit_code: code,
      elapsed_ms: elapsed,
      evidence: '',
      assertions: {passed: passedTests, failed: (output.match(/--- FAIL:/g) || []).length},
    };
  }
  const evidenceMatch = output.match(/evidence=([^\s;]+)/);
  const suiteEvidence = evidenceMatch ? evidenceMatch[1] : '';
  let receipt = null;
  if (suiteEvidence) {
    const receiptPath = path.join(repoRoot, suiteEvidence, 'receipt.json');
    if (fs.existsSync(receiptPath)) {
      try { receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8')); } catch {}
    }
  }
  const verdict = receipt
    ? (receipt.verdict || receipt.status || 'UNKNOWN')
    : (code === 0 ? 'PASS' : 'FAIL');
  const passed = code === 0 && verdict === 'PASS';
  say(`SUITE ${name}: ${passed ? 'PASS' : 'FAIL'} (exit ${code}, ${elapsed} ms, evidence ${suiteEvidence || '<none>'})`);
  fs.writeFileSync(path.join(evidenceDir, `suite-${name}.log`), output);
  return {
    suite: name,
    label: spec.label,
    script: spec.script,
    verdict: passed ? 'PASS' : 'FAIL',
    exit_code: code,
    elapsed_ms: elapsed,
    evidence: suiteEvidence,
    assertions: receipt ? countAssertions(receipt) : null,
  };
}

// Both suites report differently shaped receipts, so count what each actually
// records rather than inventing a common number.
function countAssertions(receipt) {
  if (Array.isArray(receipt.lines)) {
    return {
      passed: receipt.lines.filter(l => l.startsWith('PASS')).length,
      failed: receipt.lines.filter(l => l.startsWith('FAIL')).length,
    };
  }
  if (receipt.assertions) {
    const verdicts = Object.values(receipt.assertions).map(a => a && a.verdict);
    return {
      passed: verdicts.filter(v => v === 'PASS').length,
      failed: verdicts.filter(v => v === 'FAIL').length,
    };
  }
  return null;
}

async function main() {
  // Build every target any selected suite needs, once, up front.
  const needed = new Set();
  for (const name of selected) for (const t of SUITES[name].binaries) needed.add(t);
  const builder = new Builder(repoRoot, binDir);
  say(`BUILD: targets ${[...needed].join(', ')}`);
  for (const target of needed) {
    const record = builder.build(target);
    say(`BUILD: ${TARGETS[target].file} sha256=${record.sha256.slice(0, 16)}… ${record.elapsed_ms} ms`);
  }

  const results = [];
  for (const name of selected) results.push(await runSuite(name));

  const failed = results.filter(r => r.verdict !== 'PASS');
  const summary = {
    verdict: failed.length === 0 ? 'PASS' : 'FAIL',
    suites: results,
    builds: builder.summary(),
    offline,
    finished_at: new Date().toISOString(),
    evidence_dir: path.relative(repoRoot, evidenceDir).split(path.sep).join('/'),
  };
  fs.writeFileSync(path.join(evidenceDir, 'receipt.json'), JSON.stringify(summary, null, 2));
  fs.writeFileSync(path.join(evidenceDir, 'receipt.log'), log.join('\n') + '\n');
  say(`RESULT ${summary.verdict}; suites=${results.map(r => r.suite + ':' + r.verdict).join(', ')}; evidence=${summary.evidence_dir}`);
  try { fs.rmSync(binDir, {recursive: true, force: true}); } catch {}
  process.exit(failed.length === 0 ? 0 : 2);
}

main().catch(err => {
  say('RUN ERROR ' + (err && err.stack || err));
  fs.writeFileSync(path.join(evidenceDir, 'receipt.json'), JSON.stringify({verdict: 'FAIL', error: String(err && err.message || err)}, null, 2));
  process.exit(2);
});
