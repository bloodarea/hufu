// C9 v1.1 transport: same-origin only; secrets are write-only and never cached.
const sensitiveKey = /^(token|access_token|refresh_token|client_secret|secret|password|pat|private_key|totp_seed|authorization|handle_ciphertext|credential|credentials_plaintext)$/i;
// The admin console may read back the service-generated administrator password
// and its TOTP seed, but only from this one endpoint and only after the server
// authorized the reveal. Every other response keeps the blanket rule above.
const revealPath = /^\/auth\/password\/reveal$/;
const totpSetupPath = "/settings/totp/setup";
const totpSeedOnly = /^totp_seed$/;
const revealKeys = /^(password|totp_seed)$/;
export class APIError extends Error {
  constructor(status, stepUpRequired = false) {
    super(status === 404 || status === 501 ? '该能力尚未启用' : status === 401 ? '会话已过期，请重新登录' : status === 403 ? '请求被拒绝，请重新验证身份或检查权限' : '请求失败，请稍后重试');
    this.status = status;
    this.stepUpRequired = status === 403 && stepUpRequired;
  }
}
export function assertSafeResponse(value, allowed = null) {
  if (!value || typeof value !== 'object') return value;
  for (const [key, item] of Object.entries(value)) {
    if (sensitiveKey.test(key) && !(allowed && allowed.test(key))) throw new Error('服务端响应违反凭据保护契约，已拒绝显示');
    assertSafeResponse(item, allowed);
  }
  return value;
}
export function cookieValue(name, source = document.cookie) {
  const item = source.split(';').map(s => s.trim()).find(s => s.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
export function createAPI(fetcher = (...args) => fetch(...args), cookies = () => document.cookie) {
  let bootstrapped = false;
  const csrf = async () => {
    const r = await fetcher('/api/v1/auth/csrf', { credentials: 'same-origin', cache: 'no-store' });
    if (!r.ok) throw new APIError(r.status);
    bootstrapped = true;
  };
  const csrfToken = async () => {
    const read = () => cookieValue('__Host-hufu_admin_csrf', cookies());
    // Signing out clears the cookie, not this module's memory. Refresh before
    // a new login (or any write) rather than dispatching a request without it.
    if (!bootstrapped || !read()) await csrf();
    const value = read();
    if (!value) throw new Error('缺少 CSRF 保护，请通过安全管理入口重试');
    return value;
  };
  return {
    csrf,
    async request(path, { method = 'GET', body, query, signal } = {}) {
      if (!/^\/[a-z0-9][a-z0-9/?&=_.%:-]*$/i.test(path) || path.includes('..') || path.includes('//')) throw new Error('无效的管理路径');
      const headers = { Accept: 'application/json' };
      if (method !== 'GET') {
        headers['X-CSRF-Token'] = await csrfToken();
        headers['Content-Type'] = 'application/json';
      }
      const queryString = query === undefined ? '' : new URLSearchParams(query).toString();
      if (queryString && path.includes('?')) throw new Error('无效的管理查询');
      const response = await fetcher('/api/v1' + path + (queryString ? '?' + queryString : ''), { method, headers, signal, credentials: 'same-origin', cache: 'no-store', ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      if (!response.ok) {
        const error = new APIError(response.status, response.headers.get('X-Hufu-Password-Recheck') === 'required');
        if (path === '/auth/login' && response.status === 401 && response.headers.get('content-type')?.includes('application/json')) {
          const detail = await response.json().catch(() => null);
          if (detail?.code === 'totp_required') error.totpRequired = true;
        }
        if (method === 'POST' && /^\/(devices\/[a-z0-9_-]+\/(pause|resume|revoke)|credentials\/[a-z0-9_-]+\/retry-revoke)$/i.test(path) && response.status === 503 && response.headers.get('content-type')?.includes('application/json')) {
          const detail = await response.json().catch(() => null);
          if (detail?.code === 'state_committed_effect_pending') error.stateCommittedEffectPending = true;
        }
        if (path === '/settings/totp' && [400, 422].includes(response.status)) error.message = '动态码不正确或已过期，请输入验证器当前显示的 6 位数字。';
        if (path === '/settings/totp' && response.status === 429) error.message = '尝试次数过多，请稍后再试。';
        throw error;
      }
      if (response.status === 204) return null;
      if (!response.headers.get('content-type')?.includes('application/json')) throw new Error('管理接口响应格式无效');
      // Validate before data can enter state, DOM, exports or console output.
      // The credential reveal is the single endpoint allowed to return the
      // administrator's own password and TOTP seed; nothing else may.
      return assertSafeResponse(await response.json(), revealPath.test(path) ? revealKeys : path === totpSetupPath && method === "GET" ? totpSeedOnly : null);
    },
    // download streams a binary endpoint and returns a Blob. It exists for the
    // database snapshot, which cannot pass through request() because that path
    // insists on JSON and would reject a SQLite body. The response is
    // deliberately not parsed: nothing from a snapshot is ever rendered.
    async download(path) {
      if (!/^\/[a-z0-9][a-z0-9/?&=_.%:-]*$/i.test(path) || path.includes('..') || path.includes('//')) throw new Error('无效的管理路径');
      const response = await fetcher('/api/v1' + path, {
        method: 'GET',
        headers: {Accept: 'application/vnd.sqlite3'},
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!response.ok) throw new APIError(response.status, response.headers.get('X-Hufu-Password-Recheck') === 'required');
      return response.blob();
    },
    // upload sends raw bytes to a binary endpoint with the same CSRF and
    // same-origin requirements as a JSON write. The body is never echoed back.
    async upload(path, bytes) {
      if (!/^\/[a-z0-9][a-z0-9/?&=_.%:-]*$/i.test(path) || path.includes('..') || path.includes('//')) throw new Error('无效的管理路径');
      const value = await csrfToken();
      const response = await fetcher('/api/v1' + path, {
        method: 'POST',
        headers: {'X-CSRF-Token': value, 'Content-Type': 'application/octet-stream', Accept: 'application/json'},
        credentials: 'same-origin',
        cache: 'no-store',
        body: bytes,
      });
      if (!response.ok) throw new APIError(response.status, response.headers.get('X-Hufu-Password-Recheck') === 'required');
      if (!response.headers.get('content-type')?.includes('application/json')) throw new Error('管理接口响应格式无效');
      return assertSafeResponse(await response.json());
    },
  };
}
export const api = createAPI();
export const idPath = value => {
  const id = String(value);
  if (!/^[a-zA-Z0-9_-]+$/.test(id)) throw new Error('无效的记录标识');
  return id;
};
