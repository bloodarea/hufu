// Explicit capabilities mirror validActionFor in internal/runtime/admin_policies.go.
// Missing or unfamiliar provider metadata must never imply a grant.
import { modelProviderOrigin } from './provider-options.js';
export function validModelRepository(value) {
  return typeof value === 'string' &&
    /^[A-Za-z0-9_][A-Za-z0-9_.-]*\/[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(value);
}
const option = (value, label, group) => ({ value, label, group });
// Labels describe the exact operation, not the position of a checkbox.
// Read-only integrations have no write entry.
const registryActions = new Map([
  ['npm', [
    option('npm:install', '安装 npm 包', 'read'),
    option('npm:publish', '发布 npm 包', 'write'),
  ]],
  ['pypi', [
    option('pypi:fetch', '下载 Python 包', 'read'),
    option('pypi:publish', '发布 Python 包', 'write'),
  ]],
  ['cargo', [
    option('cargo:fetch', '下载 Rust 包', 'read'),
    option('cargo:publish', '发布 Rust 包', 'write'),
  ]],
  ['oci', [
    option('oci:pull', '拉取容器镜像', 'read'),
    option('oci:push', '推送容器镜像', 'write'),
  ]],
  ['maven', [
    option('maven:fetch', '下载 Maven 依赖', 'read'),
    option('maven:deploy', '部署 Maven 构件', 'write'),
  ]],
  ['nuget', [
    option('nuget:fetch', '下载 NuGet 包', 'read'),
    option('nuget:push', '发布 NuGet 包', 'write'),
  ]],
  ['gems', [
    option('gems:fetch', '下载 RubyGem', 'read'),
    option('gems:push', '发布 RubyGem', 'write'),
  ]],
  ['composer', [option('composer:fetch', '下载 PHP 依赖', 'read')]],
  ['hex', [option('hex:fetch', '下载 Hex 依赖', 'read')]],
]);
export function policyOptions(provider) {
  const kind = provider?.kind;
  if (['genericgit', 'githubapp', 'oauth2git'].includes(kind)) {
    const direct = kind === 'githubapp';
    return { routeMode: direct ? 'short_token' : 'proxy', routeLabel: direct ? '使用短期凭据连接' : '通过受管服务连接',
      actions: [option('git:pull', '拉取代码', 'read'), option('git:push', '推送代码', 'write')] };
  }
  if (kind === 'vaultdyn') return { routeMode: 'vault_lease', routeLabel: '签发临时凭据',
    actions: [option('vault:lease_issue', '申请临时凭据', 'lease'), option('vault:lease_revoke', '撤销临时凭据', 'lease')] };
  if (modelProviderOrigin(provider)) return { routeMode: 'proxy', routeLabel: '通过虎符访问模型仓库',
    actions: [option('model:download', '下载模型文件', 'read')] };
  if (kind === 'registry') {
    const driver = provider.config?.driver ?? '';
    const ecosystem = driver === '' ? 'npm' : driver;
    const actions = registryActions.get(ecosystem);
    if (actions) return { routeMode: 'proxy', routeLabel: '通过受管服务连接', actions };
  }
  return { routeMode: null, routeLabel: '暂不支持此平台', actions: [] };
}
// Return unsupported entries separately; callers must not silently discard them
// when editing an existing rule. Never translate wildcard or legacy grants.
export function policySelection(provider, savedActions) {
  const allowed = new Set(policyOptions(provider).actions.map(o => o.value));
  const items = Array.isArray(savedActions) ? savedActions : savedActions == null ? [] : [savedActions];
  const selected = [], unsupported = [];
  for (const item of new Set(items)) (allowed.has(item) ? selected : unsupported).push(item);
  return { selected, unsupported };
}
