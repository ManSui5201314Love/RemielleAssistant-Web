import svgCaptcha from 'svg-captcha';
import QRCode from 'qrcode';
import { sha256, token, hashPassword, verifyPassword, newTotpSecret, verifyTotp, equal } from './crypto.mjs';
import { iso, uuid } from './store.mjs';
import { isLoopback } from './network.mjs';

export function fault(statusCode, code, message) { return Object.assign(new Error(message), { statusCode, code }); }
export const success = data => ({ ok: true, data });
export function text(value, min = 1, max = 120) { if (typeof value !== 'string' || value.trim().length < min || value.length > max || /[\u0000-\u001f\u007f]/.test(value)) throw fault(400, 'INVALID_INPUT', '输入格式或长度不正确'); return value.trim(); }
export function username(value) { const result = text(value, 3, 48); if (!/^[\p{L}\p{N}_.-]+$/u.test(result)) throw fault(400, 'INVALID_USERNAME', '用户名仅支持文字、数字、下划线、点和连字符'); return result; }
export function strictBody(body, keys) { if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(key => !keys.includes(key))) throw fault(400, 'INVALID_INPUT', '请求字段不正确'); return body; }

export function createAuth(context) {
  const { store, config, windows } = context;
  const sessionCookie = config.secureCookies ? '__Host-ra_ops' : 'ra_ops_local';
  const bindCookie = config.secureCookies ? '__Host-ra_challenge' : 'ra_challenge_local';
  const cookieOptions = { path: '/', httpOnly: true, secure: config.secureCookies, sameSite: 'strict' };
  let setupInProgress = false;

  function canSetup(request) { return config.mode === 'local' && isLoopback(request.ops.network.peer) && isLoopback(request.ops.network.ip) && !request.ops.network.forwarded && !request.ops.network.viaProxy && store.db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0; }
  function loadSession(request) {
    const value = request.cookies[sessionCookie];
    if (!value || !/^[\w-]{43}$/.test(value)) return null;
    const session = store.db.prepare(`SELECT s.*,u.username,u.role,u.enabled,u.mfa_secret,u.password_hash,u.mfa_last_counter,u.recovery FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`).get(sha256(value));
    if (!session) return null;
    if (!session.enabled || session.expires_at <= iso() || session.last_seen <= iso(Date.now() - 15 * 60000) || session.ip_hash !== store.hash(request.ops.network.ip) || session.ua_hash !== store.hash(request.headers['user-agent'] || '')) {
      store.db.prepare('DELETE FROM sessions WHERE id=?').run(session.id);
      request.ops.rule = 'session_invalidated'; request.ops.severity = 'P2'; return null;
    }
    if (Date.parse(session.last_seen) < Date.now() - 30000) store.db.prepare('UPDATE sessions SET last_seen=? WHERE id=?').run(iso(), session.id);
    return session;
  }
  function sessionData(session) { return { user: { id: session.user_id, username: session.username, role: session.role, mfaEnabled: Boolean(session.mfa_secret) }, csrfToken: session.csrf, mfaEnrollmentRequired: Boolean(session.restricted), stepUpUntil: session.step_up_until, environment: config.mode }; }
  function requireSession(request, { roles, stepUp = false, allowRestricted = false, requireIntegrity = stepUp } = {}) {
    const session = loadSession(request); request.ops.session = session;
    if (!session) throw fault(401, 'AUTH_REQUIRED', '请先登录');
    if (!['owner', 'admin', 'auditor'].includes(session.role)) throw fault(403, 'FORBIDDEN', '没有后台访问权限');
    if (!allowRestricted && session.restricted) throw fault(428, 'MFA_REQUIRED', '请先完成二步验证设置');
    if (roles && !roles.includes(session.role)) { request.ops.rule = 'privilege_denied'; request.ops.severity = 'P1'; throw fault(403, 'FORBIDDEN', '当前账户没有操作权限'); }
    if (stepUp && (!session.step_up_until || session.step_up_until <= iso())) throw fault(428, 'STEP_UP_REQUIRED', '此操作需要再次验证身份');
    if (requireIntegrity && !store.checkIntegrity().ok) throw fault(503, 'AUDIT_READ_ONLY', '审计校验失败，此操作已暂停');
    return session;
  }
  function csrf(request) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(request.method)) return;
    if (request.ops.session && !equal(request.headers['x-csrf-token'] || '', request.ops.session.csrf)) throw fault(403, 'CSRF_FAILED', '安全校验失败，请刷新页面');
  }
  function verifyOtp(user, code) {
    if (!user.mfa_secret) return true;
    const current = store.db.prepare('SELECT mfa_secret,mfa_last_counter,recovery FROM users WHERE id=?').get(user.id || user.user_id);
    if (!current?.mfa_secret) return false;
    const counter = verifyTotp(store.dec(current.mfa_secret, 'mfa'), String(code || ''), current.mfa_last_counter);
    if (counter !== null) { store.db.prepare('UPDATE users SET mfa_last_counter=? WHERE id=? AND mfa_last_counter<?').run(counter, user.id || user.user_id, counter); return true; }
    const codes = JSON.parse(current.recovery), index = codes.indexOf(store.hash(String(code || '').toUpperCase()));
    if (index < 0) return false;
    codes.splice(index, 1); store.db.prepare('UPDATE users SET recovery=? WHERE id=?').run(JSON.stringify(codes), user.id || user.user_id);
    store.audit('mfa.recovery_used', user.id || user.user_id, { remaining: codes.length });
    store.alert('P1', '管理员使用了恢复码', 'mfa_recovery', 'system'); return true;
  }
  function newSession(request, reply, user) {
    const value = token(), id = uuid(), now = iso(), expiresAt = iso(Date.now() + 8 * 3600000), csrfToken = token();
    const restricted = config.requireMfa && !user.mfa_secret;
    store.db.prepare('INSERT INTO sessions(id,token_hash,user_id,csrf,ip_hash,ip_cipher,ua_hash,ua_cipher,created_at,last_seen,expires_at,restricted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(id, sha256(value), user.id, csrfToken, store.hash(request.ops.network.ip), store.enc(request.ops.network.ip, 'session-ip'), store.hash(request.headers['user-agent'] || ''), store.enc(String(request.headers['user-agent'] || '').slice(0, 512), 'session-ua'), now, now, expiresAt, Number(restricted));
    // Keep at most ten live sessions per account.
    store.db.prepare('DELETE FROM sessions WHERE user_id=? AND id NOT IN (SELECT id FROM sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 10)').run(user.id, user.id);
    reply.setCookie(sessionCookie, value, { ...cookieOptions, maxAge: 8 * 3600 });
    request.ops.session = { id, user_id: user.id, username: user.username, role: user.role, csrf: csrfToken, mfa_secret: user.mfa_secret, restricted: Number(restricted), step_up_until: null };
    return sessionData(request.ops.session);
  }
  function rejectAuth(request, userNorm, chargeAccount = true) {
    const ip = request.ops.network.ip, policy = store.getPolicy();
    const count = windows.hit(`failure:${store.hash(ip)}`, 15 * 60000).count;
    if (chargeAccount) windows.hit(`account:${store.hash(userNorm)}`, 15 * 60000);
    request.ops.rule = count >= policy.loginFailureLimit ? 'login_attack' : 'login_failed'; request.ops.severity = count >= policy.loginFailureLimit ? 'P1' : 'P2';
    if (count >= policy.loginFailureLimit && !isLoopback(ip)) { store.ban(`${ip}/${ip.includes(':') ? 128 : 32}`, '连续认证失败自动封禁', policy.banMinutes, 'automatic', null); }
  }
  function checkAuthRate(request, userNorm = '') {
    const policy = store.getPolicy();
    if (windows.get(`failure:${store.hash(request.ops.network.ip)}`) >= policy.loginFailureLimit || userNorm && windows.get(`account:${store.hash(userNorm)}`) >= policy.loginFailureLimit) throw fault(429, 'LOGIN_LOCKED', '登录尝试过多，请稍后再试');
    if (windows.hit(`auth:${store.hash(request.ops.network.ip)}`, 60000).count > 20) throw fault(429, 'RATE_LIMITED', '认证请求过于频繁');
  }
  function consumeChallenge(request, input) {
    if (!input || typeof input !== 'object' || typeof input.id !== 'string' || typeof input.answer !== 'string') throw fault(400, 'CAPTCHA_FAILED', '请填写验证码');
    const challenge = store.db.prepare('DELETE FROM challenges WHERE id=? RETURNING *').get(input.id.slice(0, 80));
    const binding = request.cookies[bindCookie] || '';
    if (!challenge || challenge.expires_at <= iso() || challenge.binding_hash !== store.hash(binding) || challenge.ip_hash !== store.hash(request.ops.network.ip) || !equal(challenge.answer_hash, store.hash(input.answer.trim().toLowerCase()))) throw fault(400, 'CAPTCHA_FAILED', '验证码已失效或不正确，请刷新');
  }
  const register = app => {
    app.get('/api/ops/auth/status', async request => success({ setupRequired: canSetup(request), environment: config.mode, captcha: { provider: 'local' }, mfaRequired: config.requireMfa, geoConfigured: context.geo.status().configured, allowedRegions: [...context.allowedRegions] }));
    app.get('/api/ops/auth/challenge', async (request, reply) => {
      if (windows.hit(`captcha:${store.hash(request.ops.network.ip)}`, 60000).count > 20) throw fault(429, 'RATE_LIMITED', '验证码请求过于频繁');
      store.db.prepare('DELETE FROM challenges WHERE expires_at<?').run(iso());
      if (store.db.prepare('SELECT COUNT(*) AS n FROM challenges').get().n >= 5000) throw fault(503, 'CAPTCHA_BUSY', '验证服务繁忙');
      const { text: answer, data } = context.captchaFactory ? context.captchaFactory() : svgCaptcha.create({ size: 6, noise: 4, color: true, background: '#e8eef6', ignoreChars: '0oO1ilI', width: 220, height: 70, fontSize: 48 });
      const binding = token(), id = uuid();
      store.db.prepare('INSERT INTO challenges(id,answer_hash,binding_hash,ip_hash,expires_at) VALUES(?,?,?,?,?)').run(id, store.hash(answer.toLowerCase()), store.hash(binding), store.hash(request.ops.network.ip), iso(Date.now() + 5 * 60000));
      reply.setCookie(bindCookie, binding, { ...cookieOptions, maxAge: 300 });
      return success({ id, image: `data:image/svg+xml;base64,${Buffer.from(data).toString('base64')}` });
    });
    app.post('/api/ops/auth/setup', async (request, reply) => {
      if (!canSetup(request) || setupInProgress) throw fault(403, 'SETUP_DISABLED', '初始化入口不可用');
      strictBody(request.body, ['username', 'password', 'captcha']); checkAuthRate(request); consumeChallenge(request, request.body.captcha);
      const name = username(request.body.username); setupInProgress = true;
      try {
        const passwordHash = await hashPassword(request.body.password);
        if (!canSetup(request)) throw fault(403, 'SETUP_DISABLED', '初始化入口不可用');
        const user = { id: uuid(), username: name, role: 'owner', mfa_secret: null };
        store.db.prepare('INSERT INTO users(id,username,username_norm,password_hash,role,created_at) VALUES(?,?,?,?,?,?)').run(user.id, name, name.toLowerCase(), passwordHash, 'owner', iso());
        store.audit('account.initialized', user.id, { username: name });
        return success(newSession(request, reply, user));
      } finally { setupInProgress = false; }
    });
    app.post('/api/ops/auth/login', async (request, reply) => {
      strictBody(request.body, ['username', 'password', 'otp', 'captcha']);
      const name = typeof request.body.username === 'string' ? request.body.username.slice(0, 80).toLowerCase() : '';
      checkAuthRate(request, name);
      try { consumeChallenge(request, request.body.captcha); } catch (error) { rejectAuth(request, name, false); throw error; }
      const snapshot = store.db.prepare('SELECT * FROM users WHERE username_norm=?').get(name);
      const passwordValid = await verifyPassword(request.body.password, snapshot?.password_hash);
      const user = store.db.prepare('SELECT * FROM users WHERE username_norm=?').get(name);
      if (!user?.enabled || !passwordValid || user.password_hash !== snapshot?.password_hash || user.mfa_secret !== snapshot?.mfa_secret || !verifyOtp(user, request.body.otp)) { rejectAuth(request, name); throw fault(401, 'LOGIN_FAILED', '账号、密码或二步验证码不正确'); }
      if (user.role === 'user') { rejectAuth(request, name); throw fault(403, 'FORBIDDEN', '此账户没有后台访问权限'); }
      windows.clear(`account:${store.hash(name)}`); windows.clear(`failure:${store.hash(request.ops.network.ip)}`);
      store.db.prepare('UPDATE users SET last_login_at=? WHERE id=?').run(iso(), user.id);
      store.audit('auth.login', user.id);
      return success(newSession(request, reply, user));
    });
    app.get('/api/ops/session', async request => success(sessionData(requireSession(request, { allowRestricted: true }))));
    app.post('/api/ops/auth/logout', async (request, reply) => {
      const session = requireSession(request, { allowRestricted: true });
      store.db.prepare('DELETE FROM sessions WHERE id=?').run(session.id); store.audit('auth.logout', session.user_id);
      reply.clearCookie(sessionCookie, cookieOptions); return success({ loggedOut: true });
    });
    app.post('/api/ops/step-up', async request => {
      const session = requireSession(request); strictBody(request.body, ['password', 'otp']); checkAuthRate(request, session.username.toLowerCase());
      const user = store.db.prepare('SELECT * FROM users WHERE id=?').get(session.user_id);
      const valid = await verifyPassword(request.body.password, user.password_hash);
      requireSession(request);
      const fresh = store.db.prepare('SELECT * FROM users WHERE id=?').get(user.id);
      if (!valid || fresh.password_hash !== user.password_hash || fresh.mfa_secret !== user.mfa_secret || !verifyOtp(fresh, request.body.otp)) { rejectAuth(request, session.username.toLowerCase()); throw fault(401, 'STEP_UP_FAILED', '身份验证失败'); }
      const until = iso(Date.now() + 5 * 60000); store.db.prepare('UPDATE sessions SET step_up_until=? WHERE id=?').run(until, session.id);
      store.audit('auth.step_up', session.user_id); return success({ stepUpUntil: until });
    });
    app.post('/api/ops/password', async (request, reply) => {
      const session = requireSession(request); strictBody(request.body, ['currentPassword', 'newPassword', 'otp']); checkAuthRate(request, session.username.toLowerCase());
      const user = store.db.prepare('SELECT * FROM users WHERE id=?').get(session.user_id);
      const valid = await verifyPassword(request.body.currentPassword, user.password_hash);
      requireSession(request);
      const fresh = store.db.prepare('SELECT * FROM users WHERE id=?').get(user.id);
      if (!valid || fresh.password_hash !== user.password_hash || fresh.mfa_secret !== user.mfa_secret || !verifyOtp(fresh, request.body.otp)) { rejectAuth(request, session.username.toLowerCase()); throw fault(401, 'AUTH_FAILED', '身份验证失败'); }
      const hash = await hashPassword(request.body.newPassword);
      requireSession(request);
      const current = store.db.prepare('SELECT * FROM users WHERE id=?').get(user.id);
      if (current.password_hash !== user.password_hash || current.mfa_secret !== user.mfa_secret) throw fault(409, 'CREDENTIALS_CHANGED', '账户凭证已更改，请重新登录');
      store.db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash, user.id);
      store.db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id); store.audit('account.password_changed', user.id);
      reply.clearCookie(sessionCookie, cookieOptions); return success({ reauthenticate: true });
    });
    app.post('/api/ops/mfa/enroll', async request => {
      const session = requireSession(request, { allowRestricted: true });
      const user = store.db.prepare('SELECT mfa_secret FROM users WHERE id=?').get(session.user_id);
      if (user.mfa_secret) throw fault(409, 'MFA_ENABLED', '此账户已启用二步验证');
      if (windows.hit(`enroll:${session.user_id}`, 60000).count > 5) throw fault(429, 'RATE_LIMITED', '操作过于频繁');
      const secret = newTotpSecret(); store.db.prepare('UPDATE users SET mfa_pending=?,mfa_pending_at=? WHERE id=?').run(store.enc(secret, 'mfa'), iso(), session.user_id);
      const otpauthUri = `otpauth://totp/${encodeURIComponent(`RemielleOps:${session.username}`)}?secret=${secret}&issuer=RemielleOps&algorithm=SHA1&digits=6&period=30`;
      const svg = await QRCode.toString(otpauthUri, { type: 'svg', margin: 2, width: 220 });
      store.audit('mfa.enrollment_started', session.user_id);
      return success({ secret, otpauthUri, qrImage: `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}` });
    });
    app.post('/api/ops/mfa/confirm', async (request, reply) => {
      const session = requireSession(request, { allowRestricted: true }); strictBody(request.body, ['code']);
      if (windows.hit(`mfa:${session.user_id}`, 60000).count > 8) throw fault(429, 'RATE_LIMITED', '验证尝试过多');
      const user = store.db.prepare('SELECT * FROM users WHERE id=?').get(session.user_id);
      if (user.mfa_secret || !user.mfa_pending || user.mfa_pending_at < iso(Date.now() - 10 * 60000)) throw fault(400, 'MFA_EXPIRED', '请重新开始设置二步验证');
      const counter = verifyTotp(store.dec(user.mfa_pending, 'mfa'), request.body.code);
      if (counter === null) throw fault(400, 'MFA_INVALID', '二步验证码不正确');
      const recoveryCodes = Array.from({ length: 10 }, () => token(9).toUpperCase());
      store.db.prepare('UPDATE users SET mfa_secret=mfa_pending,mfa_pending=NULL,mfa_pending_at=NULL,mfa_last_counter=?,recovery=? WHERE id=?').run(counter, JSON.stringify(recoveryCodes.map(code => store.hash(code))), session.user_id);
      store.db.prepare('DELETE FROM sessions WHERE user_id=?').run(session.user_id);
      newSession(request, reply, store.db.prepare('SELECT * FROM users WHERE id=?').get(session.user_id));
      store.audit('mfa.enabled', session.user_id);
      return success({ recoveryCodes });
    });
  };
  return { register, loadSession, requireSession, csrf, sessionData, canSetup, verifyOtp };
}
