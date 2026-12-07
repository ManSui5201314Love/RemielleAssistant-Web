import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../ops/server/app.mjs';
import { buildConfig } from '../ops/server/config.mjs';
import { totp, hashPassword } from '../ops/server/crypto.mjs';

const origin = 'http://127.0.0.1:8080';
const mutation = { origin, 'x-requested-with': 'RemielleOps' };
const password = 'A secure local phrase 827!';
async function fixture(t, options = {}) {
  const dataDir = await mkdtemp(join(tmpdir(), 'remielle-ops-'));
  const config = buildConfig({ OPS_MODE: 'local', OPS_ORIGIN: origin, OPS_DATA_DIR: dataDir }, { requireMfa: false, ...options.config });
  const app = await createApp({ ...options, config, captchaFactory: () => ({ text: '7Ab9Qx', data: '<svg xmlns="http://www.w3.org/2000/svg"><text>test</text></svg>' }) });
  const inject = app.inject.bind(app);
  app.inject = input => { const opts = typeof input === 'string' ? { url: input } : input; return inject({ ...opts, headers: { host: new URL(config.origin).host, ...opts.headers } }); };
  t.after(async () => { await app.close(); await rm(dataDir, { recursive: true, force: true }); });
  return app;
}
function cookies(response) { return response.cookies.map(c => `${c.name}=${c.value}`).join('; '); }
async function auth(app, setup = true, values = {}) {
  const c = await app.inject({ url: '/api/ops/auth/challenge' });
  const response = await app.inject({ method: 'POST', url: `/api/ops/auth/${setup ? 'setup' : 'login'}`, headers: { ...mutation, cookie: cookies(c) }, payload: { username: 'owner', password, captcha: { id: c.json().data.id, answer: '7Ab9Qx' }, ...values } });
  return { response, cookie: cookies(response), session: response.json().data };
}
function headers(a) { return { ...mutation, cookie: a.cookie, 'x-csrf-token': a.session.csrfToken }; }

test('anonymous cannot access admin HTML, assets, API, SQLite or file traversal', async t => {
  const app = await fixture(t);
  for (const url of ['/ops/', '/ops/assets/admin.mjs']) assert.equal((await app.inject(url)).statusCode, 302, url);
  assert.equal((await app.inject('/api/ops/overview')).statusCode, 401);
  for (const url of ['/ops/data/ops.sqlite', '/.env', '/.git/config', '/%2e%2e/%2e%2e/windows/win.ini']) assert.ok([403, 404].includes((await app.inject(url)).statusCode), url);
});

test('local setup, one-time CAPTCHA, generic auth errors and SQL injection resistance', async t => {
  const app = await fixture(t);
  const a = await auth(app);
  assert.equal(a.response.statusCode, 200, a.response.body);
  assert.equal(a.session.user.role, 'owner');
  const repeatedSetup = await auth(app);
  assert.equal(repeatedSetup.response.statusCode, 403);
  const c = await app.inject('/api/ops/auth/challenge');
  const body = { username: "' OR 1=1 --", password, captcha: { id: c.json().data.id, answer: '7Ab9Qx' } };
  const failed = await app.inject({ method: 'POST', url: '/api/ops/auth/login', headers: { ...mutation, cookie: cookies(c) }, payload: body });
  assert.equal(failed.statusCode, 401);
  const replay = await app.inject({ method: 'POST', url: '/api/ops/auth/login', headers: { ...mutation, cookie: cookies(c) }, payload: { ...body, username: 'owner' } });
  assert.equal(replay.statusCode, 400);
  assert.equal((await app.inject({ url: '/api/ops/logs?search=%27%20OR%201%3D1--', headers: { cookie: a.cookie } })).statusCode, 403);
  assert.equal(app.ops.store.listLogs({ search: "' OR 1=1--" }).total, 0);
  assert.equal(app.ops.store.db.prepare('SELECT COUNT(*) AS n FROM users').get().n, 1);
});

test('mutation requires same-origin, custom header and session CSRF; sessions revoke immediately', async t => {
  const app = await fixture(t);
  const a = await auth(app);
  assert.equal((await app.inject({ method: 'POST', url: '/api/ops/auth/logout', headers: { cookie: a.cookie }, payload: {} })).statusCode, 403);
  assert.equal((await app.inject({ method: 'POST', url: '/api/ops/auth/logout', headers: { ...headers(a), origin: 'https://evil.invalid' }, payload: {} })).statusCode, 403);
  assert.equal((await app.inject({ method: 'POST', url: '/api/ops/auth/logout', headers: headers(a), payload: {} })).statusCode, 200);
  assert.equal((await app.inject({ url: '/api/ops/overview', headers: { cookie: a.cookie } })).statusCode, 401);
});

test('normal users cannot log into management and owners can manage scoped service keys', async t => {
  const app = await fixture(t);
  const a = await auth(app);
  const h = headers(a);
  assert.equal((await app.inject({ method: 'POST', url: '/api/ops/step-up', headers: h, payload: { password } })).statusCode, 200);
  assert.equal((await app.inject({ method: 'POST', url: '/api/ops/accounts', headers: h, payload: { username: 'ordinary', password, role: 'user' } })).statusCode, 200);
  assert.equal((await auth(app, false, { username: 'ordinary' })).response.statusCode, 403);
  const k = await app.inject({ method: 'POST', url: '/api/ops/keys', headers: h, payload: { name: 'monitor', scopes: ['metrics:read'], expiresDays: 7, cidrs: [] } });
  assert.equal(k.statusCode, 200, k.body);
  const keyHeaders = { authorization: `Bearer ${k.json().data.token}` };
  assert.equal((await app.inject({ url: '/api/ops/integrations/metrics', headers: keyHeaders })).statusCode, 200);
  assert.equal((await app.inject({ url: '/api/ops/integrations/alerts', headers: keyHeaders })).statusCode, 403);
  assert.equal((await app.inject({ url: '/api/ops/accounts', headers: keyHeaders })).statusCode, 401);
  const body = (await app.inject({ url: '/api/ops/keys', headers: h })).body;
  assert.ok(!body.includes(k.json().data.token));
  await app.inject({ method: 'DELETE', url: `/api/ops/keys/${k.json().data.key.id}`, headers: h, payload: {} });
  assert.equal((await app.inject({ url: '/api/ops/integrations/metrics', headers: keyHeaders })).statusCode, 401);
});

test('role demotion revokes previously issued owner keys permanently', async t => {
  const app = await fixture(t), a = await auth(app), h = headers(a);
  await app.inject({ method: 'POST', url: '/api/ops/step-up', headers: h, payload: { password } });
  const k = await app.inject({ method: 'POST', url: '/api/ops/keys', headers: h, payload: { name: 'old owner key', scopes: ['metrics:read'], expiresDays: 7 } });
  app.ops.store.db.prepare("UPDATE users SET role='user' WHERE id=?").run(a.session.user.id);
  assert.equal((await app.inject({ url: '/api/ops/integrations/metrics', headers: { authorization: `Bearer ${k.json().data.token}` } })).statusCode, 401);
});

test('password revocation during asynchronous verification prevents an old-password login', async t => {
  const app = await fixture(t), a = await auth(app);
  const newHash = await hashPassword('Another independent long password 92!');
  const challenge = await app.inject('/api/ops/auth/challenge'), id = challenge.json().data.id;
  const attempt = app.inject({ method: 'POST', url: '/api/ops/auth/login', headers: { ...mutation, cookie: cookies(challenge) }, payload: { username: 'owner', password, captcha: { id, answer: '7Ab9Qx' } } });
  const deadline = Date.now() + 5000;
  while (app.ops.store.db.prepare('SELECT id FROM challenges WHERE id=?').get(id)) { assert.ok(Date.now() < deadline, 'login never reached verification'); await new Promise(resolve => setImmediate(resolve)); }
  app.ops.store.db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(newHash, a.session.user.id);
  app.ops.store.db.prepare('DELETE FROM sessions WHERE user_id=?').run(a.session.user.id);
  assert.equal((await attempt).statusCode, 401);
});

test('invalid CAPTCHA cannot lock a named account; excessive scanner requests stop writing bans', async t => {
  const app = await fixture(t), a = await auth(app);
  for (let index = 0; index < 5; index++) await app.inject({ method: 'POST', url: '/api/ops/auth/login', headers: mutation, payload: { username: 'owner', password: 'wrong', captcha: { id: 'wrong', answer: 'wrong' } } });
  assert.equal(app.ops.windows.get(`account:${app.ops.store.hash('owner')}`), 0);
  for (let index = 0; index < 15; index++) await app.inject({ url: '/.env', remoteAddress: '8.8.8.8' });
  const count = app.ops.store.db.prepare("SELECT COUNT(*) AS n FROM audit WHERE type='ip.banned'").get().n;
  assert.equal(count, 1);
  assert.equal((await app.inject({ url: '/api/ops/overview', headers: { cookie: a.cookie } })).statusCode, 200);
});

test('TOTP enrollment enforces MFA, disallows replay, and only reveals recovery codes once', async t => {
  const app = await fixture(t, { config: { requireMfa: true } });
  const a = await auth(app);
  assert.equal(a.session.mfaEnrollmentRequired, true);
  assert.equal((await app.inject({ url: '/api/ops/overview', headers: { cookie: a.cookie } })).statusCode, 428);
  const enroll = await app.inject({ method: 'POST', url: '/api/ops/mfa/enroll', headers: headers(a), payload: {} });
  const secret = enroll.json().data.secret;
  const code = totp(secret);
  const confirmed = await app.inject({ method: 'POST', url: '/api/ops/mfa/confirm', headers: headers(a), payload: { code } });
  assert.equal(confirmed.statusCode, 200, confirmed.body);
  assert.equal(confirmed.json().data.recoveryCodes.length, 10);
  assert.equal((await app.inject({ url: '/api/ops/overview', headers: { cookie: a.cookie } })).statusCode, 401);
  assert.equal((await app.inject({ url: '/api/ops/overview', headers: { cookie: cookies(confirmed) } })).statusCode, 200);
  assert.equal((await auth(app, false, { otp: code })).response.statusCode, 401);
  const recovery = confirmed.json().data.recoveryCodes[0];
  assert.equal((await auth(app, false, { otp: recovery })).response.statusCode, 200);
  assert.equal((await auth(app, false, { otp: recovery })).response.statusCode, 401);
});

test('production region gate permits only configured five regions and distrusts spoofed XFF', async t => {
  const regionMap = { '8.8.8.8': 'CN', '1.1.1.1': 'TW', '9.9.9.9': 'HK', '4.2.2.2': 'MO', '208.67.222.222': 'SG', '8.8.4.4': 'US' };
  const app = await fixture(t, { config: { mode: 'production', origin: 'https://remielleassistant.site', requireMfa: true, masterKey: Buffer.alloc(32, 7), geoProvider: 'ipinfo', trustedProxies: ['127.0.0.1/32'] }, geoLookup: async ip => ({ countryCode: regionMap[ip] || null, networkType: 'unknown' }) });
  for (const [remoteAddress, country] of Object.entries(regionMap)) {
    const r = await app.inject({ url: '/api/ops/auth/status', remoteAddress: '127.0.0.1', headers: { 'x-forwarded-proto': 'https', 'x-forwarded-for': remoteAddress } });
    assert.equal(r.statusCode, country === 'US' ? 403 : 200, `${country}: ${r.body}`);
  }
  const denied = await app.inject({ url: '/api/ops/auth/status', remoteAddress: '8.8.4.4', headers: { host: 'remielleassistant.site', 'x-forwarded-for': '8.8.8.8' } });
  assert.notEqual(denied.statusCode, 200);
  const unknown = await app.inject({ url: '/api/ops/auth/status', headers: { 'x-forwarded-proto': 'https', 'x-forwarded-for': '1.0.0.1' } });
  assert.equal(unknown.statusCode, 403);
});

test('CIDR bans, secret-free logs, audit integrity and encrypted backups', async t => {
  const app = await fixture(t);
  const a = await auth(app);
  const h = headers(a);
  await app.inject({ method: 'POST', url: '/api/ops/step-up', headers: h, payload: { password } });
  const ban = await app.inject({ method: 'POST', url: '/api/ops/ip-bans', headers: h, payload: { cidr: '203.0.113.0/24', durationMinutes: 30, reason: 'Repeated automated attacks' } });
  assert.equal(ban.statusCode, 200, ban.body);
  assert.equal((await app.inject({ url: '/api/ops/auth/status', remoteAddress: '203.0.113.20' })).statusCode, 403);
  const self = await app.inject({ method: 'POST', url: '/api/ops/ip-bans', headers: h, payload: { cidr: '127.0.0.0/8', durationMinutes: 30, reason: 'invalid self block' } });
  assert.equal(self.statusCode, 400);
  const logs = await app.inject({ url: '/api/ops/logs', headers: h });
  assert.equal(logs.statusCode, 200);
  assert.ok(!logs.body.includes(password));
  assert.ok(!logs.body.includes('203.0.113.20'));
  const backup = await app.inject({ method: 'POST', url: '/api/ops/backups', headers: h, payload: {} });
  assert.equal(backup.statusCode, 200, backup.body);
  const file = await app.inject({ url: `/api/ops/backups/${backup.json().data.id}/download`, headers: h });
  assert.equal(file.statusCode, 200);
  assert.ok(!file.rawPayload.includes(Buffer.from('SQLite format')));
  assert.equal((await app.inject({ method: 'POST', url: '/api/ops/integrity/check', headers: h, payload: {} })).json().data.ok, true);
  app.ops.store.db.prepare("UPDATE audit SET hash = 'broken' WHERE id = (SELECT MIN(id) FROM audit)").run();
  assert.equal(app.ops.store.checkIntegrity().ok, false);
  const verdict = await app.inject({ method: 'POST', url: '/api/ops/integrity/check', headers: h, payload: {} });
  assert.equal(verdict.statusCode, 200);
  assert.equal(verdict.json().data.ok, false);
  const blocked = await app.inject({ method: 'POST', url: '/api/ops/keys', headers: h, payload: { name: 'unsafe', scopes: ['metrics:read'], expiresDays: 1 } });
  assert.equal(blocked.statusCode, 503);
  assert.equal((await app.inject({ url: '/api/ops/logs/export', headers: h })).statusCode, 503);
  assert.equal((await app.inject({ url: `/api/ops/backups/${backup.json().data.id}/download`, headers: h })).statusCode, 503);
  const raw = await readFile(join(app.ops.config.dataDir, 'ops.sqlite'));
  assert.ok(!raw.includes(Buffer.from(password)));
});
