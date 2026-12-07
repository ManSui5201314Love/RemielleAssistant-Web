import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { buildConfig } from '../ops/server/config.mjs';
import { clientNetwork, parseCidr, inCidr, normalizeIp, inspectRequest, maskIp } from '../ops/server/network.mjs';
import { mapIpinfo, createGeo } from '../ops/server/geo.mjs';
import { totp, verifyTotp, mac, canonical } from '../ops/server/crypto.mjs';
import { Store } from '../ops/server/store.mjs';
import { decryptSnapshot } from '../ops/server/backup.mjs';
import { acquireWriterLock, clearStaleLock } from '../ops/server/lock.mjs';
import { createApp } from '../ops/server/app.mjs';

test('trusted proxy chain resists spoofed headers and normalizes IPv4 mapped addresses', () => {
  const request = (peer, headers = {}) => ({ raw: { socket: { remoteAddress: peer } }, headers });
  assert.equal(clientNetwork(request('::ffff:8.8.4.4', { 'x-forwarded-for': '8.8.8.8', 'x-forwarded-proto': 'https' }), ['127.0.0.1/32']).ip, '8.8.4.4');
  const result = clientNetwork(request('127.0.0.1', { 'x-forwarded-for': '8.8.8.8, 8.8.4.4', 'x-forwarded-proto': 'https' }), ['127.0.0.1/32']);
  assert.equal(result.ip, '8.8.4.4'); assert.equal(result.secure, true);
  assert.equal(clientNetwork(request('127.0.0.1', { 'x-forwarded-for': 'garbage' }), ['127.0.0.1/32']).invalidForwarded, true);
  assert.equal(normalizeIp('definitely-not-an-address'), null);
  assert.equal(parseCidr('2001:4860:abcd::1/32'), '2001:4860::/32');
  assert.equal(inCidr('2001:4860::8888', '2001:4860::/32'), true);
  assert.equal(maskIp('2001:4860::8888').includes('8888'), false);
  assert.equal(inspectRequest('/%252e%252e/windows/win.ini'), 'path_traversal');
  assert.equal(inspectRequest('/docs/'), null);
});

test('TOTP matches RFC6238 vector and rejects reused or expired counters', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(totp(secret, 59000), '287082');
  assert.equal(verifyTotp(secret, '287082', -1, 59000), 1);
  assert.equal(verifyTotp(secret, '287082', 1, 59000), null);
  assert.equal(verifyTotp(secret, '287082', -1, 200000), null);
});

test('IPinfo uses visitor geography and official AS fields; ISP is not asserted as household', () => {
  const mapped = mapIpinfo({ geo: { country_code: 'CN', region: '广东', city: '深圳' }, as: { asn: 'AS4134', name: 'CHINANET', type: 'isp', country_code: 'US' }, is_hosting: false, is_anonymous: false });
  assert.equal(mapped.countryCode, 'CN'); assert.equal(mapped.region, '广东'); assert.equal(mapped.networkType, 'isp'); assert.equal(mapped.asn, 'AS4134');
  assert.equal(mapIpinfo({ geo: { country_code: 'SG' }, is_hosting: true }).networkType, 'hosting');
  assert.equal(mapIpinfo({}).networkType, 'unknown');
});

test('geography lookup caches failures, limits requests, and never sends private addresses out', async () => {
  let requests = 0;
  const geo = await createGeo({ geoProvider: 'ipinfo' }, async () => { requests++; throw new Error('offline'); });
  assert.equal((await geo.lookup('127.0.0.1')).nonPublic, true); assert.equal(requests, 0);
  assert.equal((await geo.lookup('8.8.8.8')).unavailable, true);
  assert.equal((await geo.lookup('8.8.8.8')).unavailable, true); assert.equal(requests, 1);
  assert.ok(geo.status().lastErrorAt);
});

test('production cannot disable HTTPS/MFA or put data in public source', () => {
  assert.throws(() => buildConfig({ OPS_MODE: 'production', OPS_ORIGIN: 'http://example.com' }));
  assert.throws(() => buildConfig({ OPS_MODE: 'production', OPS_ORIGIN: 'https://example.com', OPS_REQUIRE_MFA: 'false' }));
  assert.throws(() => buildConfig({ OPS_DATA_DIR: fileURLToPath(new URL('../dist/', import.meta.url)) }));
  assert.throws(() => buildConfig({ OPS_HOST: '0.0.0.0' }));
  assert.throws(() => buildConfig({ OPS_MASTER_KEY_FILE: fileURLToPath(new URL('../dist/exposed.txt', import.meta.url)) }));
});

test('streamed encrypted backup restores consistent audit state while live database changes', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'remielle-backup-'));
  const config = buildConfig({ OPS_DATA_DIR: join(directory, 'source') }), key = Buffer.alloc(32, 19);
  await mkdir(config.dataDir, { recursive: true });
  const store = new Store(config, key);
  let restored;
  t.after(async () => { restored?.close(); store.close(); await rm(directory, { recursive: true, force: true }); });
  store.log({ requestId: 'a-real-request', method: 'GET', path: '/', status: 200, durationMs: 4, ip: '8.8.8.8', ua: 'A user agent', scope: 'public' });
  const pending = store.createBackup('owner');
  store.audit('test.concurrent_write', null);
  const backup = await pending, source = join(config.dataDir, 'backups', `${backup.id}.ra-backup`);
  const targetDir = join(directory, 'restored'); await mkdir(targetDir);
  const target = join(targetDir, 'ops.sqlite');
  const metadata = await decryptSnapshot(source, target, store.backupKey, store.auditKey);
  await writeFile(join(targetDir, 'audit-anchor.json'), JSON.stringify(metadata.anchor));
  restored = new Store(buildConfig({ OPS_DATA_DIR: targetDir }), key);
  assert.equal(restored.integrity.ok, true);
  assert.equal(restored.db.prepare('SELECT COUNT(*) AS n FROM logs').get().n, 1);
  const encrypted = await readFile(source); assert.ok(!encrypted.includes(Buffer.from('8.8.8.8'))); assert.ok(!encrypted.includes(Buffer.from('SQLite format')));
  encrypted[encrypted.length - 20] ^= 1;
  const tampered = join(directory, 'tampered.ra-backup'); await writeFile(tampered, encrypted);
  await assert.rejects(decryptSnapshot(tampered, join(directory, 'bad.sqlite'), store.backupKey, store.auditKey));
  assert.equal(existsSync(join(directory, 'bad.sqlite')), false);
  assert.equal(existsSync(join(directory, 'bad.sqlite.restore.tmp')), false);
  store.db.prepare("UPDATE logs SET status=201 WHERE id=1").run();
  assert.equal(store.checkIntegrity().ok, false);
});

test('unsigned log insertion is detected, and degraded requests enter separate quarantine', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'remielle-integrity-'));
  const config = buildConfig({ OPS_DATA_DIR: directory }), store = new Store(config, Buffer.alloc(32, 21));
  t.after(async () => { store.close(); await rm(directory, { recursive: true, force: true }); });
  const event = { requestId: 'original', method: 'GET', path: '/', status: 200, durationMs: 1, ip: '8.8.8.8', scope: 'public' };
  store.log(event);
  const row = store.db.prepare('SELECT * FROM logs LIMIT 1').get();
  const keys = Object.keys(row).filter(key => key !== 'id');
  store.db.prepare(`INSERT INTO logs(${keys.join(',')}) VALUES(${keys.map(() => '?').join(',')})`).run(...keys.map(key => row[key]));
  assert.equal(store.checkIntegrity().ok, false);
  const originalCount = store.db.prepare('SELECT COUNT(*) AS n FROM logs').get().n;
  store.log({ ...event, requestId: 'degraded' });
  assert.equal(store.db.prepare('SELECT COUNT(*) AS n FROM logs').get().n, originalCount);
  assert.equal(store.listLogs({ scope: 'quarantine' }).total, 1);
});

test('writer lock is exclusive and unfinished restore cannot start', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'remielle-lock-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const config = buildConfig({ OPS_DATA_DIR: directory });
  const release = acquireWriterLock(config);
  assert.throws(() => acquireWriterLock(config));
  assert.throws(() => clearStaleLock(config));
  release(); const second = acquireWriterLock(config); second();
  await writeFile(join(directory, 'writer-recovery.lock'), JSON.stringify({ pid: process.pid, nonce: 'another-recovery-owner' }));
  assert.throws(() => clearStaleLock(config));
  assert.throws(() => acquireWriterLock(config));
  assert.equal(JSON.parse(await readFile(join(directory, 'writer-recovery.lock'), 'utf8')).nonce, 'another-recovery-owner');
  await rm(join(directory, 'writer-recovery.lock'));
  await writeFile(join(directory, '.restore-in-progress'), 'incomplete');
  await assert.rejects(createApp({ config }), /恢复未完成/);
});

test('quarantine honors retention and preserves corrupted expired evidence', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'remielle-quarantine-')), store = new Store(buildConfig({ OPS_DATA_DIR: directory }), Buffer.alloc(32, 25));
  t.after(async () => { store.close(); await rm(directory, { recursive: true, force: true }); });
  const event = { requestId: 'incident', method: 'GET', path: '/', status: 403, durationMs: 1, ip: '8.8.8.8', scope: 'security' };
  store.quarantine(event);
  const row = store.db.prepare('SELECT * FROM quarantine_logs').get(), at = new Date(Date.now() - 366 * 86400000).toISOString();
  store.db.prepare('UPDATE quarantine_logs SET at=?,hash=? WHERE id=?').run(at, mac(store.auditKey, canonical({ id: row.id, at, detail_cipher: row.detail_cipher })), row.id);
  store.cleanup(); assert.equal(store.listLogs({ scope: 'quarantine' }).total, 0);
  store.quarantine(event);
  store.db.prepare("UPDATE quarantine_logs SET at=?,hash='corrupt'").run(at);
  store.cleanup();
  assert.equal(store.db.prepare('SELECT COUNT(*) AS n FROM quarantine_logs').get().n, 1);
  assert.equal(store.listAlerts({ severity: 'P0' }).total, 1);
});

test('retention verifies evidence under lock before pruning altered old records', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'remielle-retention-')), store = new Store(buildConfig({ OPS_DATA_DIR: directory }), Buffer.alloc(32, 22));
  t.after(async () => { store.close(); await rm(directory, { recursive: true, force: true }); });
  store.log({ requestId: 'one', method: 'GET', path: '/', status: 200, durationMs: 1, ip: '8.8.8.8', scope: 'public' });
  const expired = new Date(Date.now() - 366 * 86400000).toISOString();
  store.db.prepare('UPDATE audit SET at=?').run(expired);
  store.cleanup();
  assert.equal(store.integrity.ok, false);
  assert.equal(store.db.prepare('SELECT COUNT(*) AS n FROM audit').get().n, 1);
  assert.equal(store.db.prepare('SELECT COUNT(*) AS n FROM logs').get().n, 1);
});
