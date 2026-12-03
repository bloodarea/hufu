// C9 v1.1 transport: same-origin only; secrets are write-only and never cached.
const sensitiveKey = /^(token|access_token|refresh_token|secret|password|pat|private_key|authorization|handle_ciphertext|credential|credentials_plaintext)$/i;
// The admin console may read back the service-generated administrator password
// and its TOTP seed, but only from this one endpoint and only after the server
// authorized the reveal. Every other response keeps the blanket rule above.
const revealPath = /^\/auth\/password\/reveal$/;
const revealKeys = /^(password|totp_seed)$/;
export class APIError extends Error {
  constructor(status) {
    super(status === 404 || status === 501 ? '该能力尚未启用' : status === 401 ? '会话已过期，请重新登录' : status === 403 ? '请求被拒绝，请重新验证身份或检查权限' : '请求失败，请稍后重试');
    this.status = status;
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
  return {
    csrf,
    async request(path, { method = 'GET', body } = {}) {
      if (!/^\/[a-z0-9][a-z0-9/?&=_.%:-]*$/i.test(path) || path.includes('..') || path.includes('//')) throw new Error('无效的管理路径');
      const headers = { Accept: 'application/json' };
      if (method !== 'GET') {
        if (!bootstrapped) await csrf();
        const value = cookieValue('__Host-hufu_admin_csrf', cookies());
        if (!value) throw new Error('缺少 CSRF 保护，请通过安全管理入口重试');
        headers['X-CSRF-Token'] = value;
        headers['Content-Type'] = 'application/json';
      }
      const response = await fetcher('/api/v1' + path, { method, headers, credentials: 'same-origin', cache: 'no-store', ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      if (!response.ok) throw new APIError(response.status);
      if (response.status === 204) return null;
      if (!response.headers.get('content-type')?.includes('application/json')) throw new Error('管理接口响应格式无效');
      // Validate before data can enter state, DOM, exports or console output.
      // The credential reveal is the single endpoint allowed to return the
      // administrator's own password and TOTP seed; nothing else may.
      return assertSafeResponse(await response.json(), revealPath.test(path) ? revealKeys : null);
    },
  };
}
export const api = createAPI();
export const idPath = value => {
  const id = String(value);
  if (!/^[a-zA-Z0-9_-]+$/.test(id)) throw new Error('无效的记录标识');
  return id;
};
