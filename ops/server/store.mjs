import { DatabaseSync, backup as sqliteBackup } from 'node:sqlite';
import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync, statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { canonical, decrypt, derive, encrypt, mac, sha256, equal } from './crypto.mjs';
import { maskIp } from './network.mjs';
import { encryptSnapshot } from './backup.mjs';

export const iso = (time = Date.now()) => new Date(time).toISOString();
export const uuid = () => randomUUID();

export class Store {
  constructor(config, masterKey) {
    this.config = config;
    this.encKey = derive(masterKey, 'records'); this.auditKey = derive(masterKey, 'audit'); this.indexKey = derive(masterKey, 'index'); this.backupKey = derive(masterKey, 'backup');
    this.filename = join(config.dataDir, 'ops.sqlite'); this.anchorFile = join(config.dataDir, 'audit-anchor.json');
    mkdirSync(join(config.dataDir, 'backups'), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(this.filename, { enableForeignKeyConstraints: true, allowExtension: false });
    this.db.enableDefensive(true);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF;
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT NOT NULL, username_norm TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','admin','auditor','user')), enabled INTEGER NOT NULL DEFAULT 1, mfa_secret TEXT, mfa_pending TEXT, mfa_pending_at TEXT, mfa_last_counter INTEGER NOT NULL DEFAULT -1, recovery TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, last_login_at TEXT) STRICT;
      CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, user_id TEXT NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, ip_hash TEXT NOT NULL, ip_cipher TEXT NOT NULL, ua_hash TEXT NOT NULL, ua_cipher TEXT NOT NULL, created_at TEXT NOT NULL, last_seen TEXT NOT NULL, expires_at TEXT NOT NULL, step_up_until TEXT, restricted INTEGER NOT NULL) STRICT;
      CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
      CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, answer_hash TEXT NOT NULL, binding_hash TEXT NOT NULL, ip_hash TEXT NOT NULL, expires_at TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS bans (id TEXT PRIMARY KEY, cidr_hash TEXT NOT NULL UNIQUE, cidr_cipher TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT, source TEXT NOT NULL, created_by TEXT) STRICT;
      CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, at TEXT NOT NULL, request_id TEXT NOT NULL, actor_id TEXT, actor_label TEXT, visitor_id TEXT, method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, duration_ms REAL NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, ip_hash TEXT NOT NULL, ip_mask TEXT NOT NULL, detail_cipher TEXT NOT NULL, country TEXT, region TEXT, city TEXT, network_type TEXT NOT NULL, asn TEXT, network_name TEXT, action TEXT, scope TEXT NOT NULL, rule TEXT, severity TEXT) STRICT;
      CREATE INDEX IF NOT EXISTS logs_time ON logs(at);
      CREATE INDEX IF NOT EXISTS logs_visitor ON logs(visitor_id,at);
      CREATE INDEX IF NOT EXISTS logs_actor ON logs(actor_id,at);
      CREATE INDEX IF NOT EXISTS logs_ip ON logs(ip_hash,at);
      CREATE TABLE IF NOT EXISTS quarantine_logs (id INTEGER PRIMARY KEY, at TEXT NOT NULL, detail_cipher TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at TEXT NOT NULL, type TEXT NOT NULL, actor_id TEXT, detail_cipher TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, severity TEXT NOT NULL CHECK(severity IN ('P0','P1','P2')), title TEXT NOT NULL, rule TEXT NOT NULL, at TEXT NOT NULL, last_at TEXT NOT NULL, occurrences INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', source_hash TEXT NOT NULL, source_mask TEXT NOT NULL, log_id INTEGER, note TEXT NOT NULL DEFAULT '') STRICT;
      CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule,source_hash,last_at);
      CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL, cidrs_cipher TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_used_at TEXT, created_by TEXT NOT NULL REFERENCES users(id)) STRICT;
      CREATE TABLE IF NOT EXISTS backups (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, status TEXT NOT NULL) STRICT;
    `);
    this.db.exec('PRAGMA user_version=1');
    this.integrity = { ok: true, lastCheckedAt: null, verifiedRecords: 0 };
    this.banCache = null;
    this.checkIntegrity();
  }
  hash(value) { return mac(this.indexKey, String(value)); }
  enc(value, context = 'record') { return encrypt(this.encKey, value, context); }
  dec(value, context = 'record') { return decrypt(this.encKey, value, context); }
  getPolicy() { const row = this.db.prepare("SELECT value FROM meta WHERE key='policy'").get(); return { ...this.config.policy, ...(row ? JSON.parse(row.value) : {}) }; }
  setPolicy(policy, actor) {
    this.db.prepare("INSERT INTO meta(key,value) VALUES('policy',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(JSON.stringify(policy));
    this.audit('policy.changed', actor, policy);
  }
  saveAnchor(id, hash) {
    const anchor = { id, hash }; anchor.mac = mac(this.auditKey, canonical(anchor));
    const temp = `${this.anchorFile}.tmp`;
    writeFileSync(temp, JSON.stringify(anchor), { mode: 0o600 }); renameSync(temp, this.anchorFile);
  }
  audit(type, actorId, detail = {}, options = {}) {
    if (!this.integrity.ok) return false;
    const previous = this.db.prepare('SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1').get() || this.checkpoint();
    const record = { id: previous.id + 1, at: iso(), type, actor_id: actorId || null, detail_cipher: this.enc(detail, 'audit'), prev_hash: previous.hash };
    const hash = mac(this.auditKey, canonical(record));
    this.db.prepare('INSERT INTO audit(id,at,type,actor_id,detail_cipher,prev_hash,hash) VALUES(?,?,?,?,?,?,?)').run(record.id, record.at, type, record.actor_id, record.detail_cipher, record.prev_hash, hash);
    if (!options.deferAnchor) this.saveAnchor(record.id, hash);
    return { id: record.id, hash };
  }
  checkpoint() {
    const row = this.db.prepare("SELECT value FROM meta WHERE key='audit_checkpoint'").get();
    if (!row) return { id: 0, hash: '0'.repeat(64) };
    const checkpoint = JSON.parse(row.value), expected = checkpoint.mac; delete checkpoint.mac;
    if (!equal(expected, mac(this.auditKey, canonical(checkpoint)))) throw new Error('审计检查点校验失败');
    return checkpoint;
  }
  checkIntegrity() {
    let ok = true, count = 0;
    try {
      let previous = this.checkpoint(); const proofs = new Set();
      for (const record of this.db.prepare('SELECT * FROM audit ORDER BY id').iterate()) {
        const { hash, ...content } = record;
        if (record.id !== previous.id + 1 || record.prev_hash !== previous.hash || !equal(hash, mac(this.auditKey, canonical(content)))) { ok = false; break; }
        if (record.type === 'http.request') {
          const proof = JSON.parse(this.dec(record.detail_cipher, 'audit'));
          const log = this.db.prepare('SELECT * FROM logs WHERE id=?').get(proof.logId);
          if (!log || proofs.has(proof.logId) || !proof.logHash || proof.logHash !== sha256(canonical(log))) { ok = false; break; }
          proofs.add(proof.logId);
        }
        previous = { id: record.id, hash }; count++;
      }
      if (existsSync(this.anchorFile)) {
        const anchor = JSON.parse(readFileSync(this.anchorFile, 'utf8')), expected = anchor.mac; delete anchor.mac;
        if (!equal(expected, mac(this.auditKey, canonical(anchor))) || anchor.id !== previous.id || anchor.hash !== previous.hash) ok = false;
      } else if (previous.id !== 0) ok = false;
      if (this.db.prepare('SELECT COUNT(*) AS n FROM logs').get().n !== proofs.size) ok = false;
    } catch { ok = false; }
    this.integrity = { ok, lastCheckedAt: iso(), verifiedRecords: count };
    if (!ok) this.alert('P0', '审计日志完整性校验失败', 'audit_integrity', 'system');
    return this.integrity;
  }
  alert(severity, title, rule, ip = 'system', logId = null) {
    const source = this.hash(ip), now = iso();
    const existing = this.db.prepare("SELECT id FROM alerts WHERE rule=? AND source_hash=? AND status!='resolved' AND last_at>? ORDER BY last_at DESC LIMIT 1").get(rule, source, iso(Date.now() - 3600000));
    if (existing) { this.db.prepare('UPDATE alerts SET occurrences=occurrences+1,last_at=?,log_id=COALESCE(?,log_id) WHERE id=?').run(now, logId, existing.id); return existing.id; }
    const id = uuid();
    this.db.prepare('INSERT INTO alerts(id,severity,title,rule,at,last_at,occurrences,source_hash,source_mask,log_id) VALUES(?,?,?,?,?,?,1,?,?,?)').run(id, severity, title, rule, now, now, source, maskIp(ip), logId);
    return id;
  }
  log(data) {
    if (!this.integrity.ok) return this.quarantine(data);
    this.db.exec('BEGIN IMMEDIATE');
    try {
    const result = this.db.prepare(`INSERT INTO logs(at,request_id,actor_id,actor_label,visitor_id,method,path,status,duration_ms,bytes_in,bytes_out,ip_hash,ip_mask,detail_cipher,country,region,city,network_type,asn,network_name,action,scope,rule,severity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      iso(), data.requestId, data.actorId || null, data.actorLabel || null, data.visitorId || null, data.method, data.path, data.status, Math.round(data.durationMs * 100) / 100, data.bytesIn || 0, data.bytesOut || 0,
      this.hash(data.ip), maskIp(data.ip), this.enc({ ip: data.ip, userAgent: data.ua || '' }, 'log'), data.geo?.countryCode || null, data.geo?.region || null, data.geo?.city || null, data.geo?.networkType || 'unknown', data.geo?.asn || null, data.geo?.networkName || null, data.action || null, data.scope, data.rule || null, data.severity || null,
    );
    const id = Number(result.lastInsertRowid);
    const anchor = this.audit('http.request', data.actorId, { logId: id, logHash: sha256(canonical(this.db.prepare('SELECT * FROM logs WHERE id=?').get(id))), status: data.status, scope: data.scope, rule: data.rule || null }, { deferAnchor: true });
    this.db.exec('COMMIT');
    this.saveAnchor(anchor.id, anchor.hash);
    if (data.rule) this.alert(data.severity || 'P2', data.alertTitle || data.rule, data.rule, data.ip, id);
    return id;
    } catch (error) { try { this.db.exec('ROLLBACK'); } catch { /* committed but seal write failed */ } this.integrity = { ...this.integrity, ok: false }; throw error; }
  }
  quarantine(data) {
    if (this.db.prepare('SELECT COUNT(*) AS n FROM quarantine_logs').get().n >= 10000) { this.alert('P1', '隔离日志达到存储上限', 'quarantine_limit'); return null; }
    const id = (this.db.prepare('SELECT MAX(id) AS n FROM quarantine_logs').get().n || 0) + 1, at = iso(), detail_cipher = this.enc(data, 'quarantine');
    const hash = mac(this.auditKey, canonical({ id, at, detail_cipher }));
    this.db.prepare('INSERT INTO quarantine_logs(id,at,detail_cipher,hash) VALUES(?,?,?,?)').run(id, at, detail_cipher, hash);
    return `q-${id}`;
  }
  readQuarantine(row) {
    if (!equal(row.hash, mac(this.auditKey, canonical({ id: row.id, at: row.at, detail_cipher: row.detail_cipher })))) throw new Error('隔离记录校验失败');
    const data = JSON.parse(this.dec(row.detail_cipher, 'quarantine'));
    return { model: { id: `q-${row.id}`, at: row.at, requestId: data.requestId, actorId: data.actorId || null, actorLabel: data.actorLabel || null, visitorId: data.visitorId || null, method: data.method, path: data.path, status: data.status, durationMs: data.durationMs, bytesIn: data.bytesIn || 0, bytesOut: data.bytesOut || 0, ip: maskIp(data.ip), countryCode: data.geo?.countryCode || null, region: data.geo?.region || null, city: data.geo?.city || null, networkType: data.geo?.networkType || 'unknown', asn: data.geo?.asn || null, networkName: data.geo?.networkName || null, action: data.action || null, scope: 'quarantine', rule: data.rule || null, severity: data.severity || null }, ip: data.ip, userAgent: data.ua || '' };
  }
  getLog(id) {
    if (/^q-\d{1,12}$/.test(String(id))) { const row = this.db.prepare('SELECT * FROM quarantine_logs WHERE id=?').get(Number(String(id).slice(2))); return row ? this.readQuarantine(row) : null; }
    if (!/^\d{1,16}$/.test(String(id))) return null;
    const row = this.db.prepare('SELECT * FROM logs WHERE id=?').get(Number(id));
    if (!row) return null;
    const detail = JSON.parse(this.dec(row.detail_cipher, 'log')); return { model: this.mapLog(row), ip: detail.ip, userAgent: detail.userAgent };
  }
  mapLog(row) {
    return { id: row.id, at: row.at, requestId: row.request_id, actorId: row.actor_id, actorLabel: row.actor_label, visitorId: row.visitor_id, method: row.method, path: row.path, status: row.status, durationMs: row.duration_ms, bytesIn: row.bytes_in, bytesOut: row.bytes_out, ip: row.ip_mask, countryCode: row.country, region: row.region, city: row.city, networkType: row.network_type, asn: row.asn, networkName: row.network_name, action: row.action, scope: row.scope, rule: row.rule, severity: row.severity };
  }
  listLogs(query = {}) {
    const page = Math.max(1, Math.min(1000000, Number.parseInt(query.page) || 1)), limit = Math.max(1, Math.min(100, Number.parseInt(query.limit) || 20));
    if (query.scope === 'quarantine') {
      const search = String(query.search || '').slice(0, 120).toLowerCase();
      const items = this.db.prepare('SELECT * FROM quarantine_logs ORDER BY id DESC').all().map(row => this.readQuarantine(row).model).filter(row =>
        (!search || [row.path, row.actorLabel, row.ip, row.requestId, row.action].some(value => String(value || '').toLowerCase().includes(search))) &&
        (!/^\d{3}$/.test(String(query.status)) || row.status === Number(query.status)) &&
        (!/^[A-Z]{2}$/.test(String(query.country)) || row.countryCode === query.country) &&
        (!query.actorId || row.actorId === query.actorId) && (!query.visitorId || row.visitorId === query.visitorId) &&
        (!Number.isFinite(Date.parse(query.from)) || row.at >= iso(Date.parse(query.from))) && (!Number.isFinite(Date.parse(query.to)) || row.at <= iso(Date.parse(query.to)))
      );
      return { items: items.slice((page - 1) * limit, page * limit), total: items.length, page, limit };
    }
    const clauses = [], args = [];
    if (query.search) { clauses.push('(path LIKE ? ESCAPE \'\\\' OR actor_label LIKE ? ESCAPE \'\\\' OR ip_mask LIKE ? ESCAPE \'\\\' OR request_id LIKE ? ESCAPE \'\\\' OR action LIKE ? ESCAPE \'\\\')'); const pattern = `%${String(query.search).slice(0, 120).replace(/[\\%_]/g, '\\$&')}%`; args.push(pattern, pattern, pattern, pattern, pattern); }
    if (query.status && /^\d{3}$/.test(query.status)) { clauses.push('status=?'); args.push(Number(query.status)); }
    if (query.country && /^[A-Z]{2}$/.test(query.country)) { clauses.push('country=?'); args.push(query.country); }
    if (query.scope && ['public', 'auth', 'admin', 'integration', 'security'].includes(query.scope)) { clauses.push('scope=?'); args.push(query.scope); }
    if (query.visitorId && /^[\w-]{1,80}$/.test(query.visitorId)) { clauses.push('visitor_id=?'); args.push(query.visitorId); }
    if (query.actorId && /^[\w-]{1,80}$/.test(query.actorId)) { clauses.push('actor_id=?'); args.push(query.actorId); }
    for (const [key, op] of [['from', '>='], ['to', '<=']]) if (query[key] && Number.isFinite(Date.parse(query[key]))) { clauses.push(`at ${op} ?`); args.push(iso(Date.parse(query[key]))); }
    const where = clauses.length ? ` WHERE ${clauses.join(' AND ')}` : '';
    const total = this.db.prepare(`SELECT COUNT(*) AS n FROM logs${where}`).get(...args).n;
    return { items: this.db.prepare(`SELECT * FROM logs${where} ORDER BY id DESC LIMIT ? OFFSET ?`).all(...args, limit, (page - 1) * limit).map(row => this.mapLog(row)), total, page, limit };
  }
  listAlerts(query = {}) {
    const page = Math.max(1, Math.min(1000000, Number.parseInt(query.page) || 1)), limit = Math.max(1, Math.min(100, Number.parseInt(query.limit) || 20)), clauses = [], args = [];
    if (['P0', 'P1', 'P2'].includes(query.severity)) { clauses.push('severity=?'); args.push(query.severity); }
    if (['open', 'acknowledged', 'resolved'].includes(query.status)) { clauses.push('status=?'); args.push(query.status); }
    const where = clauses.length ? ` WHERE ${clauses.join(' AND ')}` : '';
    return { items: this.db.prepare(`SELECT * FROM alerts${where} ORDER BY last_at DESC LIMIT ? OFFSET ?`).all(...args, limit, (page - 1) * limit).map(row => ({ id: row.id, severity: row.severity, title: row.title, rule: row.rule, at: row.at, lastAt: row.last_at, occurrences: row.occurrences, status: row.status, sourceIpMasked: row.source_mask, logId: row.log_id, note: row.note })), total: this.db.prepare(`SELECT COUNT(*) AS n FROM alerts${where}`).get(...args).n, page, limit };
  }
  activeBans() {
    if (this.banCache && this.banCache.until > Date.now()) return this.banCache.items;
    const items = this.db.prepare('SELECT * FROM bans WHERE expires_at IS NULL OR expires_at>? ORDER BY created_at DESC,id DESC').all(iso()).map(row => ({ id: row.id, cidr: this.dec(row.cidr_cipher, 'ban'), reason: row.reason, createdAt: row.created_at, expiresAt: row.expires_at, source: row.source, createdBy: row.created_by }));
    this.banCache = { items, until: Date.now() + 5000 }; return items;
  }
  ban(cidr, reason, minutes, source, actor) {
    if (source === 'automatic') {
      const existing = this.activeBans().find(ban => ban.cidr === cidr); if (existing) return existing;
      if (this.activeBans().length >= 5000) return null;
    }
    const id = uuid(), expiresAt = minutes ? iso(Date.now() + minutes * 60000) : null;
    this.db.prepare('INSERT INTO bans(id,cidr_hash,cidr_cipher,reason,created_at,expires_at,source,created_by) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(cidr_hash) DO UPDATE SET reason=excluded.reason,expires_at=excluded.expires_at,source=excluded.source').run(id, this.hash(cidr), this.enc(cidr, 'ban'), reason, iso(), expiresAt, source, actor || null);
    this.banCache = null; this.audit('ip.banned', actor, { cidr, reason, expiresAt, source });
    return this.activeBans().find(item => item.cidr === cidr);
  }
  async createBackup(actor) {
    const id = uuid(), snapshot = join(this.config.dataDir, `${id}.sqlite.tmp`);
    this.audit('backup.created', actor, { id });
    try {
      await sqliteBackup(this.db, snapshot);
      const file = await encryptSnapshot(snapshot, join(this.config.dataDir, 'backups', `${id}.ra-backup`), this.backupKey, this.auditKey);
      const metadata = { id, createdAt: iso(), ...file, status: 'ready' };
      this.db.prepare('INSERT INTO backups(id,created_at,bytes,sha256,status) VALUES(?,?,?,?,?)').run(id, metadata.createdAt, metadata.bytes, metadata.sha256, metadata.status);
      return metadata;
    } finally { if (existsSync(snapshot)) unlinkSync(snapshot); }
  }
  cleanup() {
    this.db.prepare('DELETE FROM challenges WHERE expires_at<?').run(iso());
    this.db.prepare('DELETE FROM sessions WHERE expires_at<? OR last_seen<?').run(iso(), iso(Date.now() - 15 * 60000));
    const cutoff = iso(Date.now() - this.getPolicy().retentionDays * 86400000);
    this.db.exec('BEGIN IMMEDIATE');
    try {
    let quarantineValid = true;
    for (const row of this.db.prepare('SELECT * FROM quarantine_logs').iterate()) {
      if (!equal(row.hash, mac(this.auditKey, canonical({ id: row.id, at: row.at, detail_cipher: row.detail_cipher })))) { quarantineValid = false; break; }
    }
    if (quarantineValid) this.db.prepare('DELETE FROM quarantine_logs WHERE at<?').run(cutoff);
    else this.alert('P0', '隔离日志校验失败，保留证据', 'quarantine_integrity');
    // Re-verify under the writer lock before consuming any evidence into a checkpoint.
    if (this.checkIntegrity().ok) {
      const checkpoint = this.db.prepare('SELECT id,hash FROM audit WHERE at<? ORDER BY id DESC LIMIT 1').get(cutoff);
      if (checkpoint) {
        const value = { ...checkpoint, mac: mac(this.auditKey, canonical(checkpoint)) };
        {
          // Delete access rows with their own pruned proof; timestamps can differ by a few ms.
          for (const row of this.db.prepare("SELECT detail_cipher FROM audit WHERE id<=? AND type='http.request'").iterate(checkpoint.id)) {
            const proof = JSON.parse(this.dec(row.detail_cipher, 'audit'));
            this.db.prepare('DELETE FROM logs WHERE id=?').run(proof.logId);
          }
          this.db.prepare("INSERT INTO meta(key,value) VALUES('audit_checkpoint',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(JSON.stringify(value)); this.db.prepare('DELETE FROM audit WHERE id<=?').run(checkpoint.id);
        }
      }
    }
    this.db.exec('COMMIT');
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
    this.db.prepare("DELETE FROM alerts WHERE status='resolved' AND last_at<?").run(cutoff);
    this.db.prepare('DELETE FROM bans WHERE expires_at<?').run(iso()); this.banCache = null;
    for (const row of this.db.prepare('SELECT id FROM backups WHERE created_at<?').all(iso(Date.now() - 30 * 86400000))) {
      if (/^[a-f0-9-]{36}$/.test(row.id)) { const path = join(this.config.dataDir, 'backups', `${row.id}.ra-backup`); if (existsSync(path)) unlinkSync(path); }
      this.db.prepare('DELETE FROM backups WHERE id=?').run(row.id);
    }
  }
  dbBytes() { return ['', '-wal', '-shm'].reduce((n, suffix) => n + (existsSync(this.filename + suffix) ? statSync(this.filename + suffix).size : 0), 0); }
  close() { this.db.close(); }
}
