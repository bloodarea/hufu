import test from 'node:test';
import assert from 'node:assert/strict';
import {policyOptions, policySelection, validModelRepository} from '../assets/policy-options.js';
const registry = driver => ({kind:'registry',config:{driver}});
test('registry actions follow the service, with no implicit write permission', () => {
  const verbs = {npm:'install publish',pypi:'fetch publish',cargo:'fetch publish',oci:'pull push',maven:'fetch deploy',nuget:'fetch push',gems:'fetch push',composer:'fetch',hex:'fetch'};
  for (const [driver, v] of Object.entries(verbs)) {
    const {actions,routeMode} = policyOptions(registry(driver));
    assert.equal(routeMode, 'proxy');
    assert.deepEqual(actions.map(x => x.value), v.split(' ').map(x => driver+':'+x));
    assert.deepEqual(actions.map(x => x.group), actions.length===1 ? ['read'] : ['read','write']);
    assert.deepEqual(policySelection(registry(driver), []), {selected:[],unsupported:[]});
  }
  assert.deepEqual(policyOptions(registry('')),policyOptions(registry('npm')));
});
test('registry labels name the ecosystem operation rather than generic uploads and downloads', () => {
  for (const [driver,labels] of Object.entries({
    npm:['安装 npm 包','发布 npm 包'], pypi:['下载 Python 包','发布 Python 包'],
    cargo:['下载 Rust 包','发布 Rust 包'], oci:['拉取容器镜像','推送容器镜像'],
    maven:['下载 Maven 依赖','部署 Maven 构件'], nuget:['下载 NuGet 包','发布 NuGet 包'],
    gems:['下载 RubyGem','发布 RubyGem'], composer:['下载 PHP 依赖'], hex:['下载 Hex 依赖'],
  })) {
    assert.deepEqual(policyOptions(registry(driver)).actions.map(action => action.label),labels,driver);
  }
});
test('routing and actions match git and temporary credential providers', () => {
  for(const [kind,mode] of [['genericgit','proxy'],['oauth2git','proxy'],['githubapp','short_token'],['vaultdyn','vault_lease']]) {
    const {actions,routeMode}=policyOptions({kind}); assert.equal(routeMode, mode);
    assert.deepEqual(actions.map(o=>o.value),kind==='vaultdyn'?['vault:lease_issue','vault:lease_revoke']:['git:pull','git:push']);
    assert.deepEqual(actions.map(o=>o.label),kind==='vaultdyn'?['申请临时凭据','撤销临时凭据']:['拉取代码','推送代码']);
  }
});
test('unknown capabilities fail closed; incompatible or legacy actions are reported', () => {
  for(const p of [null,{},registry('future'),registry('constructor')]) assert.deepEqual(policyOptions(p).actions,[]);
  assert.deepEqual(policySelection({kind:'genericgit'}, ['read','*','npm:install','git:pull','git:pull']),{selected:['git:pull'],unsupported:['read','*','npm:install']});
});

test('model platforms may only authorize model download from an exact repository', () => {
  for (const driver of ['huggingface','modelscope']) {
    const provider = {kind:'registry',config:{driver}};
    assert.equal(policyOptions(provider).routeMode, 'proxy');
    assert.deepEqual(policyOptions(provider).actions, [{value:'model:download',label:'下载模型文件',group:'read'}]);
    assert.deepEqual(policySelection(provider,['model:download','model:publish','npm:install']),
      {selected:['model:download'],unsupported:['model:publish','npm:install']});
  }
  assert.ok(validModelRepository('team/example-model'));
  assert.ok(validModelRepository('Team/model_v2.5'));
  for (const repo of ['team/*','*','name','team/name/sub','https://huggingface.co/team/name','../repo','team/.','-team/repo','team/.repo']) {
    assert.equal(validModelRepository(repo), false);
  }
});
