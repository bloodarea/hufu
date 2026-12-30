// Offline transport contract tests. Inputs are generated at runtime and never logged.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createAPI, assertSafeResponse, idPath } from '../assets/api.js';
const json = data => new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });

test('bootstrap precedes writes; every C9 write uses double-submit CSRF and same-origin credentials', async () => {
  let current = randomBytes(32).toString('hex');
  const calls = [];
  const client = createAPI(async (path, options) => { calls.push([path, options]); return new Response(null, { status: 204 }); }, () => '__Host-hufu_admin_csrf=' + current);
  await client.request('/auth/login', { method: 'POST', body: { username: 'test', password: randomBytes(16).toString('hex'), totp: randomBytes(3).toString('hex') } });
  assert.equal(calls[0][0], '/api/v1/auth/csrf');
  const routes = [['POST', '/devices/test/approve'], ['POST', '/devices/test/revoke'], ['POST', '/devices/test/pause'], ['POST', '/devices/test/resume'], ['POST', '/providers'], ['PUT', '/providers/test/credentials'], ['POST', '/providers/test/rotate'], ['DELETE', '/providers/test'], ['POST', '/policies'], ['PUT', '/policies/test'], ['DELETE', '/policies/test'], ['PUT', '/kill-switch'], ['POST', '/credentials/test/retry-revoke'], ['POST', '/auth/step-up'], ['POST', '/auth/logout']];
  for (const [method, path] of routes) { current = randomBytes(32).toString('hex'); await client.request(path, { method, body: {} }); const call = calls.at(-1); assert.equal(call[1].headers['X-CSRF-Token'], current); assert.equal(call[1].credentials, 'same-origin'); assert.equal(call[1].method, method); assert.equal(call[0], '/api/v1' + path); }
});
test('missing CSRF fails closed without dispatching write', async () => {
  let count = 0; const client = createAPI(async () => { count++; return new Response(null, { status: 204 }); }, () => '');
  await assert.rejects(() => client.request('/providers', { method: 'POST' }), /CSRF/); assert.equal(count, 1);
});
test('a logout-cleared CSRF cookie is refreshed before another login', async () => {
  let cookie = '';
  const calls = [];
  const client = createAPI(async (path, opts) => {
    calls.push(path);
    if (path.endsWith('/csrf')) cookie = '__Host-hufu_admin_csrf=' + randomBytes(32).toString('hex');
    else assert.equal(opts.headers['X-CSRF-Token'], cookie.split('=')[1]);
    if (path.endsWith('/logout')) cookie = '';
    return new Response(null, { status: 204 });
  }, () => cookie);
  await client.request('/auth/logout', { method: 'POST' });
  await client.request('/auth/login', { method: 'POST', body: {} });
  assert.deepEqual(calls, ['/api/v1/auth/csrf', '/api/v1/auth/logout', '/api/v1/auth/csrf', '/api/v1/auth/login']);
});
test('404 and 501 are friendly capability errors; server error text is never reflected', async () => {
  for (const status of [404, 501]) { const client = createAPI(async () => new Response(randomBytes(16).toString('hex'), { status })); await assert.rejects(() => client.request('/credentials'), { message: '该能力尚未启用', status }); }
});
test('successful JSON responses reject sensitive keys recursively before state or DOM', async () => {
  for (const key of ['token', 'access_token', 'refresh_token', 'client_secret', 'password', 'pat', 'private_key', 'authorization', 'handle_ciphertext']) {
    const client = createAPI(async () => json({ providers: [{ [key]: randomBytes(32).toString('hex') }] }));
    await assert.rejects(() => client.request('/providers'), /凭据保护契约/);
    assert.throws(() => assertSafeResponse({ nested: { [key]: 'non-secret-test-value' } }));
  }
  assert.doesNotThrow(() => assertSafeResponse({ providers: [{ credential_configured: true, token_expires_at: '2026-01-01' }] }));
});
test('request paths and identifiers cannot escape the management origin', async () => {
  const client = createAPI(async () => { throw Error('must not dispatch'); });
  for (const path of ['https://example.test/', '//example.test/', '/../secret', '/providers/../settings']) await assert.rejects(() => client.request(path), /无效/);
  for (const id of ['a/b', '../id', 'a?b']) assert.throws(() => idPath(id));
  assert.equal(idPath('device-1'), 'device-1');
});
test('only the explicit same-origin forbidden gate signals password expiry', async () => {
  for (const [status,value,expected] of [[403,'required',true],[403,'',false],[401,'required',false]]) {
    const client=createAPI(async () => new Response(null,{status,headers:{'X-Hufu-Password-Recheck':value}}));
    await assert.rejects(() => client.request('/session'), {status,stepUpRequired:expected});
  }
});

test('second factor prompt is recognized only on the password login response', async () => {
  const client = createAPI(async (path) => path.endsWith('/csrf') ? new Response(null,{status:204})
    : new Response(JSON.stringify({code:'totp_required'}),{status:401,headers:{'content-type':'application/json'}}),
    () => '__Host-hufu_admin_csrf=' + randomBytes(32).toString('hex'));
  await assert.rejects(() => client.request('/auth/login',{method:'POST',body:{}}),{status:401,totpRequired:true});
  await assert.rejects(() => client.request('/settings'), err => err.status === 401 && !('totpRequired' in err));
});
test('only credential reveal or gated setup can carry an authenticator seed', async () => {
  const client=createAPI(async () => json({totp_seed:'synthetic'}));
  assert.equal((await client.request('/settings/totp/setup')).totp_seed,'synthetic');
  await assert.rejects(() => client.request('/settings'), /凭据保护契约/);
  const wrongShape = createAPI(async () => json({totp_seed:'synthetic',password:'not allowed'}));
  await assert.rejects(() => wrongShape.request('/settings/totp/setup'), /凭据保护契约/);
});

test('committed-effect-pending accepts only fixed code and mutation routes, never reflected response fields', async () => {
  const routes=['/devices/d1/pause','/devices/d1/resume','/devices/d1/revoke','/credentials/c1/retry-revoke','/providers'];
  for (const path of routes) {
    for (const code of ['state_committed_effect_pending','irrelevant']) {
      const client=createAPI(async url=>url.endsWith('/csrf')?new Response(null,{status:204}):new Response(JSON.stringify({code,message:'opaque upstream text'}),{status:503,headers:{'content-type':'application/json'}}),()=> '__Host-hufu_admin_csrf=test');
      await assert.rejects(client.request(path,{method:'POST'}),err=>{
        assert.equal(err.status,503);
        assert.equal(err.stateCommittedEffectPending===true,code==='state_committed_effect_pending'&&path!=='/providers');
        assert.doesNotMatch(err.message,/opaque upstream text/);
        return true;
      });
    }
  }
});
