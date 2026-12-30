const engines = [['database','数据库'],['aws','AWS'],['ssh','SSH'],['generic','其他']];
const modelOrigins = new Map([
  ['huggingface', 'https://huggingface.co'],
  ['modelscope', 'https://www.modelscope.cn'],
]);
export function modelProviderOrigin(provider) {
  return provider?.kind === 'registry' ? modelOrigins.get(provider.driver ?? provider.config?.driver) ?? null : null;
}
const drivers = new Set(['npm','pypi','cargo','oci','maven','nuget','gems','composer','hex', ...modelOrigins.keys()]);
const basicRegistryDrivers = new Set(['maven', 'nuget', 'gems']);
export function basicRegistryCredentials(choice) {
  return choice?.kind === 'registry' && basicRegistryDrivers.has(choice.driver ?? choice.config?.driver);
}
export function providerFields(choice) {
  if (choice?.driver === 'oci') return [
    {name:'oci_username',label:'镜像仓库的用户名（使用令牌时必填）',required:false},
    ...(!choice.dockerHub && !choice.fixedRegistry ? [{name:'oci_token_host',label:'另外的登录服务主机（选填，例如 auth.example.com）',required:false}] : []),
  ];
  if (basicRegistryCredentials(choice)) return [
    {name:'registry_username',label:'软件包仓库的用户名（选填）',required:false},
  ];
  switch (choice?.kind) {
    case 'genericgit': return [{name:'username',label:'Git 用户名（选填）',required:false}];
    case 'githubapp': return [
      {name:'app_id',label:'GitHub 应用编号（App ID）',required:true},
      {name:'installation_id',label:'应用安装编号（Installation ID）',required:true},
      {name:'repositories',label:'仓库名与编号（选填；每行一个，例如 team/project=123）',required:false,type:'textarea'},
    ];
    case 'oauth2git': return [
      {name:'token_url',label:'OAuth 应用的令牌地址（HTTPS）',required:true,type:'url'},
      {name:'client_id',label:'OAuth 应用的客户端编号（Client ID）',required:true},
      {name:'auth_scheme',label:'Git 服务接收访问令牌的方式',options:[['Basic','HTTP Basic（Git HTTPS）'],['Bearer','Bearer']]},
      {name:'username',label:'HTTP Basic 用户名（默认 oauth2）',required:false},
    ];
    case 'vaultdyn': return [
      {name:'mount',label:'Vault 凭据引擎路径，例如 database',required:true},
      {name:'role',label:'Vault 角色名',required:true},
      {name:'engine',label:'临时凭据类型',required:true,options:engines.map(o=>[...o])},
      {name:'ssh_target_ip',label:'固定目标 IP（仅 SSH 一次性密码必填）',required:false},
    ];
    default: return [];
  }
}
const byteLength = s => new TextEncoder().encode(s).length;
const positive = s => /^[1-9][0-9]*$/.test(s);
const numberID = s => positive(s) && Number.isSafeInteger(Number(s));
const segment = s => s.length <= 256 && /^[\w.-]+(?:\/[\w.-]+)*$/.test(s) &&
  !s.split('/').some(x=>x==='.' || x==='..');
export function githubRepositories(raw, existing = {}) {
  const entries = new Map(Object.entries(existing));
  const names = new Set([...entries.keys()].map(x => x.toLowerCase()));
  const ids = new Set(entries.values());
  for (const line of raw.split(/\r?\n/).filter(x=>x.trim())) {
    const [repository, id, extra] = line.split('=').map(x=>x.trim());
    if (extra!==undefined || !/^[\w.-]+\/[\w.-]+$/.test(repository) || repository.length>1024 ||
        repository.split('/').some(x=>x==='.' || x==='..') || !numberID(id) ||
        names.has(repository.toLowerCase()) || ids.has(Number(id)))
      throw new Error('每行填写一个未登记的仓库名与编号，例如 team/project=123；名称和编号都不能重复。');
    entries.set(repository, Number(id));
    names.add(repository.toLowerCase());
    ids.add(Number(id));
  }
  return Object.fromEntries(entries);
}
export function providerConfig(choice, values = {}) {
  const get = key => typeof values[key] === 'string' ? values[key].trim() : '';
  switch (choice?.kind) {
    case 'npm':
    case 'registry': {
      const driver = choice.kind==='npm' ? 'npm' : (choice.driver ?? 'npm');
      if (!drivers.has(driver)) throw new Error('请选择受支持的软件包平台');
      if (driver !== 'oci') return {driver};
      if (choice.dockerHub) {
        if (values.approve_docker_auth !== true) throw new Error('请确认是否允许虎符向 auth.docker.io 换取短期访问凭据');
        return {driver,token_hosts:['auth.docker.io']};
      }
      if (choice.fixedRegistry) return {driver};
      const host = get('oci_token_host').toLowerCase();
      if (!host) return {driver};
      const parts = host.split(':');
      const [name, port] = parts;
      if (parts.length > 2 || name.length > 253 || !name.split('.').every(part =>
        /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)) ||
        (port !== undefined && (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535)))
        throw new Error('请填写准确的登录服务主机名或主机名:端口，不要填网址、路径或通配符');
      return {driver,token_hosts:[host]};
    }
    case 'genericgit': {
      const username = get('username');
      if (byteLength(username)>255 || /[\x00-\x20\x7f:/@]/.test(username)) throw new Error('请填写不包含空格、冒号、斜杠或 @ 的 Git 用户名');
      return username ? {username} : {};
    }
    case 'githubapp': {
      const app_id = get('app_id'), installation = get('installation_id');
      if (!positive(app_id) || app_id.length>19 || BigInt(app_id)>9223372036854775807n || !numberID(installation))
        throw new Error('应用编号和安装编号必须是有效的正整数');
      return {app_id,installation_id:Number(installation),repositories:githubRepositories(get('repositories'))};
    }
    case 'oauth2git': {
      const token_url = get('token_url'), client_id = get('client_id');
      let url;
      try { url = new URL(token_url); } catch {}
      if (!url || !/^https:\/\//.test(token_url) || /[?#\\\s]/.test(token_url) || url.username || url.password)
        throw new Error('请填写不含账号、密码、查询参数或片段的 HTTPS 令牌地址');
      if (!client_id || byteLength(client_id)>512) throw new Error('请填写 OAuth 客户端编号（不超过 512 字节）');
      const auth_scheme=get('auth_scheme'), username=get('username');
      if (auth_scheme && !['Basic','Bearer'].includes(auth_scheme)) throw new Error('请选择 Git 服务支持的认证方式');
      if (username && (auth_scheme!=='Basic' || /[:\s]/.test(username) || byteLength(username)>512)) throw new Error('仅 Basic 方式可填写不含空格和冒号的用户名');
      return {token_url,client_id,...(auth_scheme ? {auth_scheme}:{}),...(username ? {username}:{})};
    }
    case 'vaultdyn': {
      const mount = get('mount'), role = get('role'), engine = get('engine');
      if (!segment(mount) || !segment(role)) throw new Error('请检查 Vault 引擎路径和角色名');
      if (!engines.some(([value])=>value===engine)) throw new Error('请选择临时凭据类型');
      const target = get('ssh_target_ip');
      if (engine === 'ssh') {
        const ipv4 = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(target) && target.split('.').every(part => Number(part) <= 255);
        let ipv6 = false;
        if (target.includes(':') && /^[0-9a-f:.]+$/i.test(target)) {
          try { ipv6 = new URL('http://[' + target + ']').hostname.startsWith('['); } catch {}
        }
        if (!ipv4 && !ipv6) throw new Error('SSH 一次性密码需要固定的 IPv4 或 IPv6 地址，不能使用主机名或端口');
        return {mount,role,engine,ssh_target_ip:target};
      }
      if (target) throw new Error('只有 SSH 一次性密码需要填写固定目标 IP');
      return {mount,role,engine};
    }
    default: throw new Error('请选择受支持的平台');
  }
}

// OCI's username travels together with the token in the encrypted record.
export function ociUsername(raw) {
  const name = typeof raw === 'string' ? raw.trim() : '';
  if (!name || byteLength(name)>255 || !/^[a-zA-Z0-9_.@+-]+$/.test(name))
    throw new Error('请填写仓库用户名，不要填密码、空格或冒号');
  return name;
}
