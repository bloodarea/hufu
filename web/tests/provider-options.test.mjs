import test from 'node:test';
import assert from 'node:assert/strict';
import {providerConfig, providerFields, ociUsername, modelProviderOrigin, basicRegistryCredentials, githubRepositories} from '../assets/provider-options.js';

test('only Basic package registries ask for a credential username, never storing it in public config', () => {
  for (const driver of ['npm','pypi','cargo','oci','maven','nuget','gems','composer','hex','huggingface','modelscope']) {
    const kind = 'registry', basic = ['maven','nuget','gems'].includes(driver);
    assert.equal(basicRegistryCredentials({kind, driver}), basic);
    assert.equal(basicRegistryCredentials({kind, config: {driver}}), basic);
    assert.equal(providerFields({kind,driver}).some(field=>field.name==='registry_username'&&!field.required), basic);
    assert.deepEqual(providerConfig({kind,driver},{registry_username:'acct@example.test'}), {driver});
  }
  assert.equal(basicRegistryCredentials({kind:'genericgit',driver:'nuget'}), false);
});

test('non-secret config is allowlisted and registry choices map to their drivers', () => {
  assert.deepEqual(providerConfig({kind:'npm'}), {driver:'npm'});
  assert.deepEqual(providerConfig({kind:'registry',driver:'oci'}), {driver:'oci'});
  assert.throws(()=>providerConfig({kind:'registry',driver:'unknown'}));
  assert.deepEqual(providerConfig({kind:'genericgit'}, {username:'demo',secret:'ignored'}), {username:'demo'});
  assert.deepEqual(providerConfig({kind:'genericgit'}), {});
  assert.throws(()=>providerConfig({kind:'genericgit'}, {username:'demo@host'}));
  assert.deepEqual(providerFields({kind:'genericgit'}).map(x=>x.name), ['username']);
});
test('GitHub identifiers and distinct repository mappings are typed and validated', () => {
  const choice = {kind:'githubapp'}, values = {app_id:'123',installation_id:'456',repositories:'team/first=10\nteam/second=20'};
  assert.deepEqual(providerConfig(choice, values), {app_id:'123',installation_id:456,repositories:{'team/first':10,'team/second':20}});
  assert.deepEqual(providerConfig(choice, {...values,repositories:''}), {app_id:'123',installation_id:456,repositories:{}});
  assert.deepEqual(githubRepositories('team/third=30',{'team/first':10,'team/second':20}), {'team/first':10,'team/second':20,'team/third':30});
  assert.throws(()=>githubRepositories('team/First=30',{'team/first':10}));
  assert.throws(()=>githubRepositories('team/third=10',{'team/first':10}));
  for (const repositories of ['team/first=10\nteam/first=20','team/first=10\nteam/second=10','team/*=10','team/first=9007199254740993'])
    assert.throws(()=>providerConfig(choice,{...values,repositories}));
});
test('OAuth token URLs and Vault engine metadata reject ambiguous or unsupported values', () => {
  const oauth2 = {kind:'oauth2git'}, client_id = 'demo';
  assert.deepEqual(providerConfig(oauth2,{token_url:'https://example.test/token',client_id}),{token_url:'https://example.test/token',client_id});
  const basic={token_url:'https://example.test/token',client_id,auth_scheme:'Basic',username:'oauth2'};
  assert.deepEqual(providerConfig(oauth2,basic),basic);
  assert.throws(()=>providerConfig(oauth2,{...basic,auth_scheme:'Bearer'}));
  for (const token_url of ['http://example.test/token','https://example.test/token?invalid','https://id@example.test/token'])
    assert.throws(()=>providerConfig(oauth2,{token_url,client_id}));
  const vault = {kind:'vaultdyn'}, values = {mount:'database',role:'reporting',engine:'database'};
  assert.deepEqual(providerConfig(vault, values), values);
  assert.throws(()=>providerConfig(vault,{...values,engine:'wrong'}));
  assert.throws(()=>providerConfig(vault,{...values,mount:'../database'}));
});

test('Vault SSH OTP requires a fixed literal IP and only the SSH engine accepts one', () => {
  const vault = {kind:'vaultdyn'}, ssh = {mount:'ssh',role:'support',engine:'ssh'};
  for (const ssh_target_ip of ['192.0.2.7','2001:db8::7']) {
    assert.deepEqual(providerConfig(vault,{...ssh,ssh_target_ip}),{...ssh,ssh_target_ip});
  }
  for (const ssh_target_ip of ['', 'ssh.example.test','192.0.2.7:22','192.0.256.1','fe80::1%eth0']) {
    assert.throws(()=>providerConfig(vault,{...ssh,ssh_target_ip}));
  }
  assert.throws(()=>providerConfig(vault,{...ssh,engine:'database',ssh_target_ip:'192.0.2.7'}));
});

test('Docker Hub requires explicit approval for only the fixed token host', () => {
  const dockerHub = {kind:'registry',driver:'oci',dockerHub:true};
  assert.throws(()=>providerConfig(dockerHub));
  assert.throws(()=>providerConfig(dockerHub,{approve_docker_auth:'true'}));
  assert.deepEqual(providerConfig(dockerHub, {approve_docker_auth:true,oci_token_host:'other.test'}),{driver:'oci',token_hosts:['auth.docker.io']});
  assert.ok(!providerFields(dockerHub).some(field => field.name === 'oci_token_host'));
});
test('custom Docker registry uses no secondary login host by default', () => {
  const custom = {kind:'registry',driver:'oci'};
  assert.deepEqual(providerConfig(custom),{driver:'oci'});
  assert.deepEqual(providerConfig(custom,{oci_token_host:'Auth.Example.test:8443',oci_username:'demo',credential:'not config'}),{driver:'oci',token_hosts:['auth.example.test:8443']});
  for (const host of ['*.example.test','https://auth.example.test','user@auth.example.test','a.test/path','a.test:99999','a..test'])
    assert.throws(()=>providerConfig(custom,{oci_token_host:host}));
  assert.equal(ociUsername(' demo-user '),'demo-user');
  for (const user of ['','bad:user','bad user','é','-'.repeat(256)]) assert.throws(()=>ociUsername(user));
});

test('model providers use the official origin and never put the optional token in config', () => {
  const origins = {huggingface:'https://huggingface.co', modelscope:'https://www.modelscope.cn'};
  for (const [driver, origin] of Object.entries(origins)) {
    const choice = {kind:'registry', driver, base:'https://ignored.test'};
    assert.equal(modelProviderOrigin(choice), origin);
    assert.equal(modelProviderOrigin({kind:'registry', config:{driver}}), origin);
    assert.deepEqual(providerConfig(choice), {driver});
    assert.deepEqual(providerConfig(choice, {credential:'synthetic-fixture'}), {driver});
    assert.deepEqual(providerFields(choice), []);
    assert.equal(modelProviderOrigin({kind:'genericgit',driver}), null);
  }
  assert.equal(modelProviderOrigin({kind:'registry',driver:'npm'}), null);
});

test('GHCR uses the fixed registry login origin, not a user-entered token host', () => {
  const ghcr = {kind:'registry', driver:'oci', fixedRegistry:true};
  assert.deepEqual(providerConfig(ghcr,{oci_token_host:'unrelated.example'}),{driver:'oci'});
  assert.deepEqual(providerFields(ghcr).map(field => field.name), ['oci_username']);
});
