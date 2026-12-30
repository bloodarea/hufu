// build.mjs is the shared build layer for the e2e suites. Each suite used to
// rebuild the same Go binaries with its own copy of the command invocation, so
// running two suites paid for compilation twice. This module builds each target
// at most once per process and reuses the cached artefact.
//
// Nothing here changes what gets built: the exact same go build invocations are
// issued, just deduplicated and reported uniformly.
import {spawnSync} from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// Targets mirror the two shipped entry points plus the test-only C4 driver.
export const TARGETS = {
  server: {package: './cmd/hufud', tags: ['nogui'], file: 'hufud'},
  desktop: {package: './cmd/hufud', tags: [], file: 'hufud-desktop'},
  cli: {package: './cmd/hufu', tags: [], file: 'hufu'},
  driver: {package: './scripts/e2e/m3-04-driver.go', tags: [], file: 'm3-driver'},
};

export class Builder {
  /**
   * @param {string} repoRoot repository root used as the build working directory
   * @param {string} binDir   directory that receives the built binaries
   */
  constructor(repoRoot, binDir) {
    this.repoRoot = repoRoot;
    this.binDir = binDir;
    this.built = new Map();
    this.log = [];
  }

  pathFor(target) {
    const spec = TARGETS[target];
    if (!spec) throw new Error('unknown build target: ' + target);
    const suffix = process.platform === 'win32' ? '.exe' : '';
    return path.join(this.binDir, spec.file + suffix);
  }

  /**
   * Build a target once. Returns {path, sha256}; throws on a failed build so a
   * caller cannot silently proceed with a stale or missing binary.
   */
  build(target, {env} = {}) {
    if (this.built.has(target)) return this.built.get(target);
    const spec = TARGETS[target];
    if (!spec) throw new Error('unknown build target: ' + target);
    const out = this.pathFor(target);
    const args = ['build', ...(spec.tags.length ? ['-tags', ...spec.tags] : []), '-o', out, spec.package];
    const started = Date.now();
    const result = spawnSync('go', args, {cwd: this.repoRoot, env: {...process.env, ...(env || {})}, encoding: 'utf8', timeout: 300000});
    const elapsed = Date.now() - started;
    if (result.status !== 0) {
      const detail = (result.stderr || result.stdout || result.error || '').toString().trim();
      throw new Error(`build ${target} failed (exit ${result.status}): ${detail.split('\n').slice(-4).join(' | ')}`);
    }
    if (!fs.existsSync(out)) throw new Error(`build ${target} produced no binary at ${out}`);
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(out)).digest('hex');
    const record = {path: out, sha256, elapsed_ms: elapsed, command: 'go ' + args.join(' ')};
    this.built.set(target, record);
    this.log.push(record);
    return record;
  }

  /** Build several targets in order and return a map keyed by target name. */
  buildAll(targets, opts) {
    const out = {};
    for (const t of targets) out[t] = this.build(t, opts);
    return out;
  }

  /** Report what was actually compiled, for a receipt. */
  summary() {
    return this.log.map(r => ({target: path.basename(r.path), sha256: r.sha256, elapsed_ms: r.elapsed_ms}));
  }
}
