import os from 'node:os';
import { statfsSync, createReadStream, existsSync } from 'node:fs';
import { join } from 'node:path';
import { token, sha256, hashPassword } from './crypto.mjs';
import { success, fault, strictBody, text, username } from './auth.mjs';
import { iso, uuid } from './store.mjs';
import { inCidr, parseCidr, maskIp } from './network.mjs';

const owner = { roles: ['owner'] }, operators = { roles: ['owner', 'admin'] };
const ownerStep = { ...owner, stepUp: true }, operatorStep = { ...operators, stepUp: true };
const keyScopes = ['metrics:read', 'alerts:read', 'events:write'];

export function createMetrics(store) {
  let previous = os.cpus(), cpuPercent = null;
  const timer = setInterval(() => {
    const current = os.cpus(); let idle = 0, total = 0;
    current.forEach((cpu, i) => { const old = previous[i]; if (!old) return; idle += cpu.times.idle - old.times.idle; for (const name of Object.keys(cpu.times)) total += cpu.times[name] - old.times[name]; });
    cpuPercent = total > 0 ? Math.round((1 - idle / total) * 1000) / 10 : null; previous = current;
  }, 2000); timer.unref();
  return {
    stop: () => clearInterval(timer),
    system() {
      let storage = null;
      try { const s = statfsSync(store.config.dataDir); storage = { total: s.blocks * s.bsize, free: s.bavail * s.bsize }; } catch { /* unavailable on unsupported storage */ }
      return { hostname: os.hostname(), platform: `${os.type()} ${os.release()}`, cpus: os.availableParallelism(), totalMemoryBytes: os.totalmem(), freeMemoryBytes: os.freemem(), cpuPercent, processMemoryBytes: process.memoryUsage().rss, processUptimeSeconds: Math.floor(process.uptime()), hostUptimeSeconds: os.uptime(), nodeVersion: process.version, storage, dbBytes: store.dbBytes() };
    },
    site() {
      const since = iso(Date.now() - 86400000);
      const row = store.db.prepare(`SELECT COUNT(*) AS requests,COALESCE(SUM(CASE WHEN status IN (403,429) THEN 1 ELSE 0 END),0) AS blocked,COUNT(DISTINCT visitor_id) AS visitors,COALESCE(SUM(CASE WHEN action='download.click' THEN 1 ELSE 0 END),0) AS clicks,COALESCE(SUM(CASE WHEN status>=500 THEN 1 ELSE 0 END),0) AS errors,AVG(duration_ms) AS latency FROM logs WHERE at>=? AND scope IN ('public','security')`).get(since);
      return { requests: row.requests, blockedRequests: row.blocked, uniqueVisitors: row.visitors, downloadClicks: row.clicks, errorRate: row.requests ? row.errors / row.requests : 0, averageLatencyMs: row.latency === null ? null : Math.round(row.latency * 100) / 100 };
    },
  };
}

export function registerRoutes(app, context) {
  const { store, config, auth, geo, metrics, allowedRegions } = context;
  const requireAuth = (request, options = {}) => auth.requireSession(request, options);
  const actor = request => request.ops.session?.user_id;
  const audited = (type, actorId, detail) => {
    if (!store.checkIntegrity().ok || !store.audit(type, actorId, detail)) throw fault(503, 'AUDIT_READ_ONLY', '审计校验失败，此操作已暂停');
  };
  const checks = () => [
    { id: 'authentication', label: '管理鉴权', status: 'ok', detail: '会话、角色权限、CSRF 与二次认证已启用' },
    { id: 'mfa', label: '管理员二步验证', status: config.requireMfa ? 'ok' : 'warning', detail: config.requireMfa ? '强制 TOTP；未绑定账户仅可设置 MFA' : '当前配置未强制 MFA' },
    { id: 'geo', label: '地区访问控制', status: geo.status().configured ? 'ok' : config.mode === 'production' ? 'blocked' : 'warning', detail: geo.status().configured ? '仅允许 CN / TW / HK / MO / SG；未知地区拒绝' : '数据源未配置；本机可联调，公网地区未知会拒绝' },
    { id: 'tls', label: '传输加密', status: config.mode === 'production' ? 'ok' : 'warning', detail: config.mode === 'production' ? '要求可信代理传入 HTTPS；安全 Cookie 已启用' : '本机 HTTP 预览，生产必须 HTTPS' },
    { id: 'captcha', label: '本地验证码', status: 'ok', detail: '单次、五分钟有效，配合登录限流' },
    { id: 'integrity', label: '审计完整性', status: store.integrity.ok ? 'ok' : 'blocked', detail: store.integrity.ok ? 'HMAC 链及外置校验锚点正常' : `校验失败；敏感写操作已暂停。隔离日志 ${store.db.prepare('SELECT COUNT(*) AS n FROM quarantine_logs').get().n} 条，可按 quarantine 范围查询` },
    { id: 'edge', label: '主机与边缘防火墙', status: 'warning', detail: '应用防护已启用；云安全组、IIS、Windows 防火墙由部署人员配置' },
    { id: 'acl', label: '数据目录权限', status: 'warning', detail: '数据已置于网站工程之外；Windows 生产环境需应用部署脚本的 ACL' },
  ];
  const security = () => ({ mode: config.mode, allowedRegions: [...allowedRegions], geo: geo.status(), captcha: { provider: 'local', configured: true }, policy: store.getPolicy(), checks: checks(), mfaRequired: config.requireMfa, httpsRequired: config.mode === 'production', trustedProxyCount: config.trustedProxies.length, firewall: { application: true, edge: 'external-not-managed' } });
  context.security = security;

  app.get('/api/ops/overview', async request => {
    requireAuth(request);
    const alertCounts = { P0: 0, P1: 0, P2: 0 };
    for (const row of store.db.prepare("SELECT severity,COUNT(*) AS n FROM alerts WHERE status!='resolved' GROUP BY severity").all()) alertCounts[row.severity] = row.n;
    const start = new Date(); start.setUTCMinutes(0, 0, 0); start.setUTCHours(start.getUTCHours() - 23);
    const rows = store.db.prepare(`SELECT substr(at,1,13) AS hour,COUNT(*) AS requests,SUM(CASE WHEN status IN (403,429) THEN 1 ELSE 0 END) AS blocked,SUM(CASE WHEN status>=500 THEN 1 ELSE 0 END) AS errors FROM logs WHERE at>=? AND scope IN ('public','security') GROUP BY substr(at,1,13)`).all(start.toISOString());
    const traffic = Array.from({ length: 24 }, (_, index) => { const hour = iso(start.getTime() + index * 3600000), row = rows.find(item => item.hour === hour.slice(0, 13)); return { hour, requests: row?.requests || 0, blocked: row?.blocked || 0, errors: row?.errors || 0 }; });
    return success({ windowHours: 24, site: metrics.site(), alerts: alertCounts, traffic, recentAlerts: store.listAlerts({ limit: 5, status: 'open' }).items, recentEvents: store.listLogs({ limit: 7 }).items, system: metrics.system(), integrity: store.integrity, readiness: checks() });
  });
  app.get('/api/ops/logs', async request => { requireAuth(request); return success(store.listLogs(request.query)); });
  app.get('/api/ops/logs/export', async (request, reply) => {
    requireAuth(request, { ...ownerStep, requireIntegrity: false });
    const rows = store.db.prepare('SELECT * FROM logs ORDER BY id DESC LIMIT 10000').all();
    audited('logs.exported', actor(request), { count: rows.length });
    return reply.header('Content-Type', 'application/x-ndjson; charset=utf-8').header('Content-Disposition', 'attachment; filename="ops-logs.jsonl"').send(rows.map(row => JSON.stringify(store.mapLog(row))).join('\n'));
  });
  app.get('/api/ops/logs/:id', async request => {
    requireAuth(request); const row = store.getLog(request.params.id);
    if (!row) throw fault(404, 'NOT_FOUND', '日志不存在');
    return success({ ...row.model, detail: { userAgent: request.ops.session.role === 'auditor' ? '受限' : row.userAgent } });
  });
  app.post('/api/ops/logs/:id/reveal', async request => {
    requireAuth(request, { ...operatorStep, requireIntegrity: false }); strictBody(request.body, ['reason']); const reason = text(request.body.reason, 3, 240);
    const row = store.getLog(request.params.id);
    if (!row) throw fault(404, 'NOT_FOUND', '日志不存在');
    audited('log.ip_revealed', actor(request), { logId: request.params.id, reason });
    return success({ ip: row.ip });
  });
  app.get('/api/ops/visitors', async request => {
    requireAuth(request); const page = Math.max(1, Math.min(1000000, Number.parseInt(request.query.page) || 1)), limit = Math.max(1, Math.min(100, Number.parseInt(request.query.limit) || 20));
    const items = store.db.prepare(`SELECT visitor_id AS id,MIN(at) AS firstSeen,MAX(at) AS lastSeen,COUNT(*) AS requests,SUM(CASE WHEN status IN (403,429) THEN 1 ELSE 0 END) AS blocked,MAX(id) AS lastId FROM logs WHERE visitor_id IS NOT NULL GROUP BY visitor_id ORDER BY lastSeen DESC LIMIT ? OFFSET ?`).all(limit, (page - 1) * limit).map(row => {
      const last = store.db.prepare('SELECT ip_mask,country,region,city,network_type FROM logs WHERE id=?').get(row.lastId);
      const { lastId, ...fields } = row; return { ...fields, ip: last.ip_mask, countryCode: last.country, region: last.region, city: last.city, networkType: last.network_type };
    });
    return success({ items, total: store.db.prepare('SELECT COUNT(DISTINCT visitor_id) AS n FROM logs').get().n, page, limit });
  });
  app.get('/api/ops/alerts', async request => { requireAuth(request); return success(store.listAlerts(request.query)); });
  for (const [suffix, status] of [['ack', 'acknowledged'], ['resolve', 'resolved']]) app.post(`/api/ops/alerts/:id/${suffix}`, async request => {
    requireAuth(request, operators); strictBody(request.body, ['note']); const note = request.body.note ? text(request.body.note, suffix === 'resolve' ? 3 : 1, 500) : '';
    if (suffix === 'resolve' && !note) throw fault(400, 'NOTE_REQUIRED', '请填写处理说明');
    const alert = store.db.prepare('SELECT * FROM alerts WHERE id=?').get(request.params.id);
    if (!alert) throw fault(404, 'NOT_FOUND', '告警不存在');
    if (alert.rule === 'audit_integrity' && !store.integrity.ok && status === 'resolved') throw fault(409, 'INTEGRITY_UNRESOLVED', '审计完整性恢复后才能解决此告警');
    store.db.prepare('UPDATE alerts SET status=?,note=? WHERE id=?').run(status, note, alert.id); store.audit(`alert.${status}`, actor(request), { id: alert.id, note }); return success({ id: alert.id, status });
  });
  app.get('/api/ops/ip-bans', async request => {
    requireAuth(request); const all = store.activeBans(), page = Math.max(1, Math.min(1000000, Number.parseInt(request.query.page) || 1)), limit = Math.max(1, Math.min(100, Number.parseInt(request.query.limit) || 20));
    return success({ items: all.slice((page - 1) * limit, page * limit).map(item => ({ ...item, cidr: `${maskIp(item.cidr.split('/')[0])}/${item.cidr.split('/')[1]}`, masked: true })), total: all.length, page, limit });
  });
  app.post('/api/ops/ip-bans/:id/reveal', async request => {
    requireAuth(request, { ...operatorStep, requireIntegrity: false }); strictBody(request.body, ['reason']); const reason = text(request.body.reason, 3, 240), ban = store.activeBans().find(item => item.id === request.params.id);
    if (!ban) throw fault(404, 'NOT_FOUND', '封禁不存在'); audited('ban.cidr_revealed', actor(request), { id: ban.id, reason }); return success({ cidr: ban.cidr });
  });
  app.post('/api/ops/ip-bans', async request => {
    const session = requireAuth(request, operatorStep); strictBody(request.body, ['cidr', 'sourceLogId', 'durationMinutes', 'reason']);
    if (Boolean(request.body.cidr) === Boolean(request.body.sourceLogId)) throw fault(400, 'INVALID_INPUT', '请选择 IP 范围或来源日志');
    let source = request.body.cidr;
    if (request.body.sourceLogId) { const row = store.getLog(request.body.sourceLogId); if (!row) throw fault(404, 'NOT_FOUND', '来源日志不存在'); source = row.ip; }
    let cidr; try { cidr = parseCidr(source); } catch { throw fault(400, 'INVALID_IP', 'IP 或 CIDR 格式不正确'); }
    const minutes = Number(request.body.durationMinutes);
    if (!Number.isInteger(minutes) || minutes < 0 || minutes > 525600 || minutes === 0 && session.role !== 'owner') throw fault(400, 'INVALID_DURATION', '封禁时长不正确');
    if (inCidr(request.ops.network.ip, cidr) || inCidr('127.0.0.1', cidr) || inCidr('::1', cidr) || config.trustedProxies.some(proxy => inCidr(proxy.split('/')[0], cidr))) throw fault(400, 'SELF_BAN', '不能封禁当前管理地址、回环地址或可信代理');
    if (store.activeBans().length >= 5000) throw fault(409, 'BAN_LIMIT', '封禁数量已达上限，请清理过期策略');
    return success(store.ban(cidr, text(request.body.reason, 3, 240), minutes, 'manual', session.user_id));
  });
  app.delete('/api/ops/ip-bans/:id', async request => {
    requireAuth(request, operatorStep); strictBody(request.body, ['reason']); const reason = text(request.body.reason, 3, 240);
    if (!store.db.prepare('DELETE FROM bans WHERE id=?').run(request.params.id).changes) throw fault(404, 'NOT_FOUND', '封禁不存在');
    store.banCache = null; store.audit('ip.unbanned', actor(request), { id: request.params.id, reason }); return success({ removed: true });
  });
  app.get('/api/ops/sessions', async request => {
    const session = requireAuth(request);
    const rows = session.role === 'owner' ? store.db.prepare('SELECT s.*,u.username FROM sessions s JOIN users u ON s.user_id=u.id ORDER BY last_seen DESC LIMIT 500').all() : store.db.prepare('SELECT s.*,u.username FROM sessions s JOIN users u ON s.user_id=u.id WHERE s.user_id=? ORDER BY last_seen DESC').all(session.user_id);
    return success({ items: rows.filter(row => row.expires_at > iso() && row.last_seen > iso(Date.now() - 15 * 60000)).map(row => ({ id: row.id, userId: row.user_id, username: row.username, ip: maskIp(store.dec(row.ip_cipher, 'session-ip')), createdAt: row.created_at, lastSeen: row.last_seen, expiresAt: row.expires_at, userAgent: store.dec(row.ua_cipher, 'session-ua'), isCurrent: row.id === session.id })) });
  });
  app.post('/api/ops/sessions/revoke-others', async request => { const session = requireAuth(request); const result = store.db.prepare('DELETE FROM sessions WHERE user_id=? AND id!=?').run(session.user_id, session.id); store.audit('sessions.revoked', actor(request), { count: result.changes }); return success({ revoked: result.changes }); });
  app.delete('/api/ops/sessions/:id', async request => {
    const session = requireAuth(request), row = store.db.prepare('SELECT user_id FROM sessions WHERE id=?').get(request.params.id);
    if (!row) throw fault(404, 'NOT_FOUND', '会话已失效');
    if (session.role !== 'owner' && row.user_id !== session.user_id) throw fault(403, 'FORBIDDEN', '没有操作权限');
    if (row.user_id !== session.user_id) requireAuth(request, ownerStep);
    store.db.prepare('DELETE FROM sessions WHERE id=?').run(request.params.id); store.audit('session.revoked', actor(request), { id: request.params.id }); return success({ revoked: true });
  });
  const mapUser = row => ({ id: row.id, username: row.username, role: row.role, enabled: Boolean(row.enabled), mfaEnabled: Boolean(row.mfa_secret), createdAt: row.created_at, lastLoginAt: row.last_login_at });
  app.get('/api/ops/accounts', async request => { requireAuth(request, owner); return success({ items: store.db.prepare('SELECT * FROM users ORDER BY created_at LIMIT 500').all().map(mapUser) }); });
  app.post('/api/ops/accounts', async request => {
    requireAuth(request, ownerStep); strictBody(request.body, ['username', 'password', 'role']); const name = username(request.body.username), role = request.body.role;
    if (!['owner', 'admin', 'auditor', 'user'].includes(role)) throw fault(400, 'INVALID_ROLE', '角色不正确');
    if (store.db.prepare('SELECT COUNT(*) AS n FROM users').get().n >= 500) throw fault(409, 'ACCOUNT_LIMIT', '账户数量已达上限');
    if (store.db.prepare('SELECT id FROM users WHERE username_norm=?').get(name.toLowerCase())) throw fault(409, 'USERNAME_EXISTS', '用户名已存在');
    const hash = await hashPassword(request.body.password), id = uuid();
    requireAuth(request, ownerStep);
    store.db.prepare('INSERT INTO users(id,username,username_norm,password_hash,role,created_at) VALUES(?,?,?,?,?,?)').run(id, name, name.toLowerCase(), hash, role, iso());
    store.audit('account.created', actor(request), { id, username: name, role });
    return success(mapUser(store.db.prepare('SELECT * FROM users WHERE id=?').get(id)));
  });
  app.patch('/api/ops/accounts/:id', async request => {
    const session = requireAuth(request, ownerStep); strictBody(request.body, ['role', 'enabled']);
    const row = store.db.prepare('SELECT * FROM users WHERE id=?').get(request.params.id);
    if (!row) throw fault(404, 'NOT_FOUND', '账户不存在');
    const role = request.body.role ?? row.role, enabled = request.body.enabled ?? Boolean(row.enabled);
    if (!['owner', 'admin', 'auditor', 'user'].includes(role) || typeof enabled !== 'boolean') throw fault(400, 'INVALID_INPUT', '账户属性不正确');
    if (row.id === session.user_id && (!enabled || role !== 'owner')) throw fault(400, 'SELF_DISABLE', '不能降级或停用当前所有者');
    if (row.role === 'owner' && (role !== 'owner' || !enabled) && store.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='owner' AND enabled=1").get().n <= 1) throw fault(409, 'LAST_OWNER', '必须保留至少一个启用的所有者');
    store.db.exec('BEGIN IMMEDIATE');
    try {
      store.db.prepare('UPDATE users SET role=?,enabled=? WHERE id=?').run(role, Number(enabled), row.id); store.db.prepare('DELETE FROM sessions WHERE user_id=?').run(row.id);
      if (!enabled || role !== 'owner') store.db.prepare('DELETE FROM api_keys WHERE created_by=?').run(row.id);
      store.db.exec('COMMIT');
    } catch (error) { store.db.exec('ROLLBACK'); throw error; }
    store.audit('account.updated', actor(request), { id: row.id, role, enabled }); return success({ id: row.id, role, enabled });
  });
  const mapKey = row => ({ id: row.id, name: row.name, prefix: row.prefix, scopes: JSON.parse(row.scopes), createdAt: row.created_at, expiresAt: row.expires_at, lastUsedAt: row.last_used_at, cidrs: JSON.parse(store.dec(row.cidrs_cipher, 'key-cidrs')) });
  app.get('/api/ops/keys', async request => { requireAuth(request, owner); return success({ items: store.db.prepare('SELECT * FROM api_keys ORDER BY created_at DESC LIMIT 100').all().map(mapKey) }); });
  app.post('/api/ops/keys', async request => {
    requireAuth(request, ownerStep); strictBody(request.body, ['name', 'scopes', 'expiresDays', 'cidrs']);
    if (!Array.isArray(request.body.scopes) || !request.body.scopes.length || request.body.scopes.length > 3 || request.body.scopes.some(scope => !keyScopes.includes(scope))) throw fault(400, 'INVALID_SCOPES', '密钥权限不正确');
    const days = Number(request.body.expiresDays);
    if (!Number.isInteger(days) || days < 1 || days > 90) throw fault(400, 'INVALID_EXPIRY', '有效期应为 1–90 天');
    if (!Array.isArray(request.body.cidrs ?? []) || (request.body.cidrs || []).length > 20) throw fault(400, 'INVALID_IP', 'IP 白名单不正确');
    let cidrs; try { cidrs = (request.body.cidrs || []).map(parseCidr); } catch { throw fault(400, 'INVALID_IP', 'IP 白名单不正确'); }
    if (store.db.prepare('SELECT COUNT(*) AS n FROM api_keys').get().n >= 100) throw fault(409, 'KEY_LIMIT', '请先撤销不再使用的密钥');
    const value = `ra_ops_${token()}`, id = uuid();
    store.db.prepare('INSERT INTO api_keys(id,name,prefix,token_hash,scopes,cidrs_cipher,created_at,expires_at,created_by) VALUES(?,?,?,?,?,?,?,?,?)').run(id, text(request.body.name, 2, 60), value.slice(0, 15), sha256(value), JSON.stringify([...new Set(request.body.scopes)]), store.enc(cidrs, 'key-cidrs'), iso(), iso(Date.now() + days * 86400000), actor(request));
    store.audit('key.created', actor(request), { id, scopes: request.body.scopes, days }); return success({ key: mapKey(store.db.prepare('SELECT * FROM api_keys WHERE id=?').get(id)), token: value });
  });
  app.delete('/api/ops/keys/:id', async request => { requireAuth(request, ownerStep); const result = store.db.prepare('DELETE FROM api_keys WHERE id=?').run(request.params.id); store.audit('key.revoked', actor(request), { id: request.params.id }); return success({ revoked: Boolean(result.changes) }); });
  app.get('/api/ops/security', async request => { requireAuth(request); return success(security()); });
  app.patch('/api/ops/security', async request => {
    requireAuth(request, ownerStep);
    const body = strictBody(request.body, ['requestLimitPerMinute', 'loginFailureLimit', 'banMinutes', 'retentionDays', 'blockHosting', 'blockProxy']);
    const policy = { ...store.getPolicy() };
    const bounds = { requestLimitPerMinute: [30, 1200], loginFailureLimit: [3, 12], banMinutes: [5, 10080], retentionDays: [30, 365] };
    for (const [key, value] of Object.entries(body)) {
      if (bounds[key]) { if (!Number.isInteger(value) || value < bounds[key][0] || value > bounds[key][1]) throw fault(400, 'INVALID_POLICY', '安全策略超出允许范围'); }
      else if (typeof value !== 'boolean') throw fault(400, 'INVALID_POLICY', '安全策略字段不正确');
      policy[key] = value;
    }
    if (policy.blockHosting && request.ops.geo?.networkType === 'hosting' || policy.blockProxy && request.ops.geo?.isProxy) throw fault(409, 'POLICY_LOCKOUT', '此策略会阻止当前管理连接');
    store.setPolicy(policy, actor(request)); return success(security());
  });
  app.post('/api/ops/integrity/check', async request => { requireAuth(request, { ...ownerStep, requireIntegrity: false }); return success(store.checkIntegrity()); });
  app.get('/api/ops/backups', async request => { requireAuth(request, owner); return success({ items: store.db.prepare('SELECT id,created_at AS createdAt,bytes,sha256,status FROM backups ORDER BY created_at DESC LIMIT 100').all() }); });
  app.post('/api/ops/backups', async request => {
    requireAuth(request, ownerStep);
    if (context.backupBusy) throw fault(409, 'BACKUP_BUSY', '备份正在进行');
    if (context.windows.hit('backups', 3600000).count > 6) throw fault(429, 'BACKUP_LIMIT', '备份过于频繁，请稍后重试');
    const stats = metrics.system(); if (stats.storage && stats.storage.free < store.dbBytes() * 5 + 128 * 1024 * 1024) throw fault(507, 'DISK_SPACE', '可用磁盘空间不足');
    context.backupBusy = true; try { return success(await store.createBackup(actor(request))); } finally { context.backupBusy = false; }
  });
  app.get('/api/ops/backups/:id/download', async (request, reply) => {
    requireAuth(request, { ...ownerStep, requireIntegrity: false });
    if (!/^[a-f0-9-]{36}$/.test(request.params.id)) throw fault(404, 'NOT_FOUND', '备份不存在');
    const row = store.db.prepare('SELECT * FROM backups WHERE id=?').get(request.params.id), path = join(config.dataDir, 'backups', `${request.params.id}.ra-backup`);
    if (!row || !existsSync(path)) throw fault(404, 'NOT_FOUND', '备份不存在');
    audited('backup.downloaded', actor(request), { id: row.id });
    reply.header('Content-Type', 'application/octet-stream').header('Content-Length', row.bytes).header('Content-Disposition', `attachment; filename="${row.id}.ra-backup"`); return reply.send(createReadStream(path));
  });
  function serviceKey(request, scope) {
    const value = String(request.headers.authorization || '').replace(/^Bearer /, '');
    if (!/^ra_ops_[\w-]{43}$/.test(value)) throw fault(401, 'KEY_REQUIRED', '需要有效的服务密钥');
    const row = store.db.prepare('SELECT k.*,u.enabled,u.role AS creator_role FROM api_keys k JOIN users u ON k.created_by=u.id WHERE token_hash=?').get(sha256(value));
    if (!row?.enabled || row.creator_role !== 'owner' || row.expires_at <= iso()) throw fault(401, 'KEY_INVALID', '服务密钥已失效');
    if (!JSON.parse(row.scopes).includes(scope)) throw fault(403, 'KEY_SCOPE', '密钥没有此权限');
    const cidrs = JSON.parse(store.dec(row.cidrs_cipher, 'key-cidrs'));
    if (cidrs.length && !cidrs.some(cidr => inCidr(request.ops.network.ip, cidr))) throw fault(403, 'KEY_IP', '密钥不允许此来源地址');
    if (context.windows.hit(`key:${row.id}`, 60000).count > 120) throw fault(429, 'KEY_RATE', '服务请求过于频繁');
    store.db.prepare('UPDATE api_keys SET last_used_at=? WHERE id=?').run(iso(), row.id); request.ops.keyId = row.id; return row;
  }
  app.get('/api/ops/integrations/metrics', async request => { serviceKey(request, 'metrics:read'); return success({ site: metrics.site(), system: metrics.system() }); });
  app.get('/api/ops/integrations/alerts', async request => { serviceKey(request, 'alerts:read'); return success(store.listAlerts({ status: 'open' })); });
  app.post('/api/ops/integrations/events', async request => {
    const key = serviceKey(request, 'events:write'); strictBody(request.body, ['type', 'message']);
    if (!['client.error', 'client.warning', 'client.heartbeat'].includes(request.body.type)) throw fault(400, 'INVALID_EVENT', '不支持的事件类型');
    text(request.body.message, 1, 300);
    // Messages may contain client secrets; never persist arbitrary client payloads.
    store.audit('integration.event', key.created_by, { keyId: key.id, type: request.body.type });
    if (request.body.type !== 'client.heartbeat') store.alert(request.body.type === 'client.error' ? 'P1' : 'P2', request.body.type === 'client.error' ? '客户端报告运行错误' : '客户端报告运行警告', request.body.type, request.ops.network.ip);
    request.ops.action = request.body.type; return success({ accepted: true });
  });
}
