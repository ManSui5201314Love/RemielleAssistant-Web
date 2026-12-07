import { resolve, isAbsolute, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdirSync, readFileSync, writeFileSync, existsSync, realpathSync } from 'node:fs';
import { dirname, basename } from 'node:path';
import { randomBytes } from 'node:crypto';

export const projectRoot = fileURLToPath(new URL('../../', import.meta.url));
export const allowedRegions = Object.freeze(['CN', 'TW', 'HK', 'MO', 'SG']);
export const defaultPolicy = Object.freeze({ requestLimitPerMinute: 240, loginFailureLimit: 8, banMinutes: 30, retentionDays: 180, blockHosting: false, blockProxy: true });
const inside = (parent, child) => { const r = relative(parent, child); return r === '' || (!r.startsWith(`..${sep}`) && r !== '..' && !isAbsolute(r)); };
function resolvedTarget(path) {
  let current = resolve(path); const missing = [];
  while (!existsSync(current)) { const parent = dirname(current); if (parent === current) break; missing.unshift(basename(current)); current = parent; }
  return resolve(realpathSync(current), ...missing);
}

export function buildConfig(env = process.env, overrides = {}) {
  const config = {
    mode: env.OPS_MODE || 'local',
    host: env.OPS_HOST || '127.0.0.1',
    port: Number(env.OPS_PORT || 8080),
    origin: env.OPS_ORIGIN || 'http://127.0.0.1:8080',
    dataDir: resolve(env.OPS_DATA_DIR || resolve(projectRoot, '../../work/runtime/ops')),
    distDir: resolve(projectRoot, 'dist'),
    webDir: resolve(projectRoot, 'ops/web'),
    requireMfa: env.OPS_REQUIRE_MFA !== 'false',
    trustedProxies: (env.OPS_TRUSTED_PROXIES || '').split(',').map(s => s.trim()).filter(Boolean),
    geoProvider: env.OPS_GEO_PROVIDER || 'none',
    ipinfoToken: env.IPINFO_TOKEN || '',
    cityDb: env.MAXMIND_CITY_DB || '',
    asnDb: env.MAXMIND_ASN_DB || '',
    connectionDb: env.MAXMIND_CONNECTION_DB || '',
    anonymousDb: env.MAXMIND_ANONYMOUS_DB || '',
    policy: { ...defaultPolicy },
    keyFile: env.OPS_MASTER_KEY_FILE || '',
    masterKey: env.OPS_MASTER_KEY ? Buffer.from(env.OPS_MASTER_KEY, 'base64') : undefined,
    ...overrides,
  };
  if (!['local', 'production'].includes(config.mode)) throw new Error('OPS_MODE 必须是 local 或 production');
  const origin = new URL(config.origin);
  if (!['http:', 'https:'].includes(origin.protocol)) throw new Error('只支持 HTTP / HTTPS 来源');
  if (origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) throw new Error('OPS_ORIGIN 必须是无路径的站点来源');
  config.origin = origin.origin;
  config.hostname = origin.host;
  config.secureCookies = config.mode === 'production';
  if (config.mode === 'production' && (origin.protocol !== 'https:' || !config.requireMfa)) throw new Error('生产模式必须启用 HTTPS 与管理员 MFA');
  if (config.mode === 'local' && !['127.0.0.1', 'localhost', '[::1]'].includes(origin.hostname)) throw new Error('local 模式只允许回环来源');
  if (!['127.0.0.1', '::1'].includes(config.host)) throw new Error('服务只绑定回环地址，请通过 IIS 反向代理公开');
  if (!Number.isInteger(config.port) || config.port < 1024 || config.port > 65535) throw new Error('OPS_PORT 不合法');
  if (!['none', 'ipinfo', 'maxmind'].includes(config.geoProvider)) throw new Error('不支持的地区数据源');
  const forbiddenRoots = [projectRoot, config.distDir, config.webDir].map(resolvedTarget);
  if (forbiddenRoots.some(root => inside(root, resolvedTarget(config.dataDir)))) throw new Error('OPS_DATA_DIR 必须位于网站工程及静态发布目录之外');
  if (config.keyFile && forbiddenRoots.some(root => inside(root, resolvedTarget(config.keyFile)))) throw new Error('主密钥文件必须位于网站工程及发布目录之外');
  if (config.mode === 'production' && !env.OPS_DATA_DIR && !overrides.dataDir) throw new Error('生产模式必须显式指定独立 OPS_DATA_DIR');
  if (config.masterKey && config.masterKey.length !== 32) throw new Error('OPS_MASTER_KEY 必须是 base64 编码的 32 字节密钥');
  return config;
}

export function loadMasterKey(config) {
  mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (config.masterKey) return config.masterKey;
  const filename = config.keyFile ? resolve(config.keyFile) : resolve(config.dataDir, 'master.key');
  if (existsSync(filename)) {
    const key = Buffer.from(readFileSync(filename, 'utf8').trim(), 'base64');
    if (key.length !== 32) throw new Error('主密钥文件格式不正确');
    return key;
  }
  if (config.mode === 'production') throw new Error('生产模式缺少主密钥；先用 ops:manage init-key 创建并保管');
  const key = randomBytes(32);
  writeFileSync(filename, key.toString('base64'), { mode: 0o600, flag: 'wx' });
  return key;
}
