import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {wizardGuide} from '../assets/provider-wizard-data.js';

test('every advertised provider has concrete first-use guidance', () => {
  const app = readFileSync(new URL('../assets/app.js', import.meta.url), 'utf8');
  const found = app.match(/const PROVIDER_PLATFORMS = \[([\s\S]*?)function platformById/);
  const registries = app.match(/const REGISTRY_DRIVERS = \[([\s\S]*?)\n\];/);
  assert.ok(found && registries, 'platform catalog must remain discoverable');
  const explicit = [...found[1].matchAll(/\{id:\s*'([^']+)'/g)].map(m=>m[1]);
  const registry = [...registries[1].matchAll(/,\s*'(npm|registry:[^']+)'\]/g)].map(m=>m[1]).filter(id=>id !== 'registry:oci');
  const ids = [...new Set([...explicit,...registry])];
  assert.ok(ids.length >= 30, 'check all real choices, not only common cards');
  for (const id of ids) {
    const guide = wizardGuide({id});
    assert.ok(guide?.summary, id);
    assert.ok(guide.prepare.length && guide.configure.length && guide.verify.length, id);
    for (const part of [guide.prepare,guide.configure,guide.verify])
      assert.ok(part.every(s=>typeof s === 'string' && s.length>=10), id);
    for (const [label, address] of guide.docs ?? []) {
      const url = new URL(address);
      assert.ok(label && url.protocol === 'https:' && !url.username && !url.password, id);
    }
  }
  assert.equal(wizardGuide(null),null);
  assert.equal(wizardGuide({id:'constructor'}),null);
  assert.equal(wizardGuide({id:'unknown'}),null);
});

test('guidance does not confuse placeholders with upstream authorization', () => {
  const steps = id => Object.values(wizardGuide({id})).flat().join(' ');
  assert.match(steps('githubapp'), /App ID/);
  assert.match(steps('githubapp'), /Installation ID/);
  assert.match(steps('oauth-gitea'), /留空/);
  assert.match(steps('docker-hub'), /auth\.docker\.io/);
  for (const id of ['docker-hub','ghcr','docker-custom'])
    assert.match(steps(id), /匿名拉取成功不代表私有令牌有效/);
  for (const id of ['registry:huggingface','registry:modelscope'])
    assert.match(steps(id), /不承诺私有直连/);
  assert.match(steps('vaultdyn'), /不能把租约撤销记录当作 AWS 立即失效/);
});
