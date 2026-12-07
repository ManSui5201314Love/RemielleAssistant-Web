import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import { readFileSync, realpathSync, statSync, existsSync } from 'node:fs';
import { resolve, relative, isAbsolute, extname, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { buildConfig, loadMasterKey, allowedRegions } from './config.mjs';
import { Store, uuid } from './store.mjs';
import { clientNetwork, isLoopback, inCidr, Windows, inspectRequest, parseCidr } from './network.mjs';
import { createGeo } from './geo.mjs';
import { createAuth, fault, success, strictBody } from './auth.mjs';
import { createMetrics, registerRoutes } from './routes.mjs';
import { equal, mac, derive, token } from './crypto.mjs';

const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.avif': 'image/avif', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.woff': 'font/woff', '.ttf': 'font/ttf', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml; charset=utf-8', '.json': 'application/json; charset=utf-8', '.webmanifest': 'application/manifest+json' };
const publicAuth = new Set(['/api/ops/auth/status', '/api/ops/auth/challenge', '/api/ops/auth/login', '/api/ops/auth/setup']);
const restrictedAllowed = new Set(['/api/ops/session', '/api/ops/auth/logout', '/api/ops/mfa/enroll', '/api/ops/mfa/confirm']);
const anonymousAssets = new Set(['auth.css', 'auth.mjs']);
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

export async function createApp(options = {}) {
  const config = options.config || buildConfig();
  if (existsSync(resolve(config.dataDir, '.restore-in-progress'))) throw new Error('数据恢复未完成，拒绝启动；请检查恢复状态或改用新的空数据目录');
  config.trustedProxies = config.trustedProxies.map(parseCidr);
  const masterKey = loadMasterKey(config), store = new Store(config, masterKey);
  const geo = await createGeo(config, options.geoLookup), windows = new Windows();
  const metrics = createMetrics(store), visitorKey = derive(masterKey, 'visitors');
  const app = Fastify({ logger: false, bodyLimit: 32768, requestTimeout: 10000, connectionTimeout: 10000, keepAliveTimeout: 5000, maxRequestsPerSocket: 200, trustProxy: false, genReqId: uuid, routerOptions: { maxParamLength: 128 }, onProtoPoisoning: 'error', onConstructorPoisoning: 'error' });
  await app.register(cookie);
  await app.register(helmet, { contentSecurityPolicy: false, hsts: config.mode === 'production' ? { maxAge: 31536000, includeSubDomains: false } : false, crossOriginEmbedderPolicy: false, referrerPolicy: { policy: 'no-referrer' } });
  const context = { store, config, geo, metrics, windows, allowedRegions, captchaFactory: options.captchaFactory };
  const auth = createAuth(context); context.auth = auth;
  app.decorate('ops', context); app.decorateRequest('ops', null);
  app.addHook('onRequest', async (request, reply) => {
    const network = clientNetwork(request, config.trustedProxies), path = request.url.split('?')[0];
    request.ops = { network, path, geo: null, session: null, start: performance.now(), rule: null, severity: null, visitorId: null, bytesOut: 0 };
    reply.header('X-Request-Id', request.id).header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (path.startsWith('/ops') || path.startsWith('/api/')) reply.header('Cache-Control', 'no-store').header('Content-Security-Policy', csp).header('X-Robots-Tag', 'noindex, nofollow, noarchive');
    const stop = (status, code, message, severity = 'P2') => { request.ops.rule = code.toLowerCase(); request.ops.severity = severity; throw fault(status, code, message); };
    if (request.headers.host !== config.hostname) stop(400, 'INVALID_HOST', '请求来源不正确');
    if (network.invalidForwarded) stop(400, 'INVALID_PROXY', '代理信息不正确');
    if (config.mode === 'production' && !network.secure) stop(403, 'HTTPS_REQUIRED', '请通过 HTTPS 访问');
    if (store.activeBans().some(ban => inCidr(network.ip, ban.cidr))) stop(403, 'IP_BANNED', '此来源暂时无法访问');
    const rate = windows.hit(`request:${store.hash(network.ip)}`, 60000);
    if (rate.count > store.getPolicy().requestLimitPerMinute || windows.hit('global_requests', 60000).count > 6000) {
      reply.header('Retry-After', '60'); stop(429, 'RATE_LIMITED', '请求过于频繁，请稍后重试');
    }
    const scan = inspectRequest(request.url);
    if (scan) {
      const count = windows.hit(`scanner:${store.hash(network.ip)}`, 10 * 60000).count;
      if (count >= 5 && !isLoopback(network.ip) && !config.trustedProxies.some(cidr => inCidr(network.ip, cidr))) store.ban(`${network.ip}/${network.ip.includes(':') ? 128 : 32}`, '自动化攻击探测', store.getPolicy().banMinutes, 'automatic', null);
      stop(403, scan.toUpperCase(), '请求已被安全策略拦截', 'P1');
    }
    if (config.mode === 'local' && isLoopback(network.ip)) {
      if (network.forwarded || network.viaProxy) stop(403, 'LOCAL_ONLY', 'local 模式只允许本机直接访问');
    } else {
      request.ops.geo = await geo.lookup(network.ip);
      if (request.ops.geo.unavailable) stop(503, 'GEO_UNAVAILABLE', '地区校验暂不可用', 'P1');
      if (!allowedRegions.includes(request.ops.geo.countryCode)) stop(403, 'REGION_BLOCKED', '此地区暂不提供访问');
      const policy = store.getPolicy();
      if (policy.blockHosting && request.ops.geo.networkType === 'hosting') stop(403, 'HOSTING_BLOCKED', '此网络类型暂不允许访问');
      if (policy.blockProxy && request.ops.geo.isProxy === true) stop(403, 'PROXY_BLOCKED', '此来源暂不允许访问');
    }
    if (path.startsWith('/api/ops') || path.startsWith('/ops')) request.ops.session = auth.loadSession(request);
    if (path.startsWith('/api/ops/') && !publicAuth.has(path) && !path.startsWith('/api/ops/integrations/')) auth.requireSession(request, { allowRestricted: restrictedAllowed.has(path) });
    if (path.startsWith('/api/')) {
      if (request.headers['sec-fetch-site'] === 'cross-site' || request.headers.origin && request.headers.origin !== config.origin) stop(403, 'ORIGIN_REJECTED', '请求来源不正确');
      if (!['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
        const service = path.startsWith('/api/ops/integrations/');
        if (!service && (request.headers.origin !== config.origin || request.headers['x-requested-with'] !== 'RemielleOps')) stop(403, 'CSRF_FAILED', '安全校验失败，请刷新页面');
        if (!String(request.headers['content-type'] || '').toLowerCase().startsWith('application/json')) throw fault(415, 'JSON_REQUIRED', '只接受 JSON 请求');
        if (!service) auth.csrf(request);
        if (!store.integrity.ok && path !== '/api/ops/auth/logout' && path !== '/api/ops/integrity/check' && path !== '/api/ops/step-up' && path !== '/api/ops/auth/login') throw fault(503, 'AUDIT_READ_ONLY', '审计校验失败，敏感写操作已暂停');
      }
    }
    const value = request.cookies[config.secureCookies ? '__Host-ra_visitor' : 'ra_visitor_local'];
    if (value) { const [id, signature] = value.split('.'); if (/^[\w-]{24}$/.test(id) && equal(signature || '', mac(visitorKey, id))) request.ops.visitorId = id; }
  });
  app.addHook('onSend', async (request, _reply, payload) => { if (request.ops) request.ops.bytesOut = typeof payload === 'string' ? Buffer.byteLength(payload) : Buffer.isBuffer(payload) ? payload.length : 0; return payload; });
  app.addHook('onResponse', async (request, reply) => {
    if (!request.ops) return;
    const state = request.ops;
    // Aggregate extreme floods in alerts instead of letting one IP exhaust disk through logs.
    if (windows.hit(`log:${store.hash(state.network.ip)}`, 60000).count > 600) return;
    const scope = state.path.startsWith('/api/ops/integrations/') ? 'integration' : state.path.startsWith('/api/ops/auth/') || state.path === '/ops/login' ? 'auth' : state.path.startsWith('/api/ops/') || state.path.startsWith('/ops') ? 'admin' : state.rule ? 'security' : 'public';
    try {
      store.log({ requestId: request.id, actorId: state.session?.user_id, actorLabel: state.session?.username, visitorId: state.visitorId, method: request.method, path: state.path.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 512), status: reply.statusCode, durationMs: performance.now() - state.start, bytesIn: Math.min(32768, Number(request.headers['content-length']) || 0), bytesOut: state.bytesOut, ip: state.network.ip, ua: String(request.headers['user-agent'] || '').slice(0, 512), geo: state.geo, action: state.action, scope, rule: state.rule, severity: state.severity });
    } catch { store.integrity = { ...store.integrity, ok: false }; /* no payloads or secrets go to stdout */ }
  });
  app.setErrorHandler((error, request, reply) => {
    const status = error.statusCode >= 400 && error.statusCode < 600 ? error.statusCode : 500;
    if (request.ops && !request.ops.rule && [401, 403, 429, 500].includes(status)) { request.ops.rule = status === 401 ? 'unauthorized_access' : status === 403 ? 'access_denied' : status === 429 ? 'rate_limited' : 'server_error'; request.ops.severity = status === 500 ? 'P1' : 'P2'; }
    if (status === 429) reply.header('Retry-After', '60');
    reply.header('Cache-Control', 'no-store').code(status).send({ ok: false, error: { code: status === 500 ? 'INTERNAL_ERROR' : error.code || 'REQUEST_REJECTED', message: status === 500 ? '服务暂时不可用' : error.code?.startsWith('FST_') ? '请求格式不正确' : error.message, requestId: request.id } });
  });
  auth.register(app); registerRoutes(app, context);
  app.post('/api/public/events', async request => {
    strictBody(request.body, ['type']);
    if (request.body.type !== 'download.click') throw fault(400, 'INVALID_EVENT', '不支持的事件');
    if (windows.hit(`event:${store.hash(request.ops.network.ip)}`, 60000).count > 20) throw fault(429, 'RATE_LIMITED', '事件过于频繁');
    request.ops.action = 'download.click'; return success({ accepted: true });
  });
  app.get('/healthz', async request => { const network = request.ops.network; if (!isLoopback(network.peer) || !isLoopback(network.ip) || network.viaProxy || network.forwarded) throw fault(404, 'NOT_FOUND', '页面不存在'); return { status: store.integrity.ok ? 'ok' : 'degraded' }; });
  app.get('/ops', async (_, reply) => reply.redirect('/ops/'));
  app.get('/ops/login', async (_request, reply) => serveFile(reply, config.webDir, 'login.html', true));
  app.get('/ops/', async (request, reply) => {
    if (!request.ops.session || request.ops.session.restricted) return reply.redirect('/ops/login');
    auth.requireSession(request); return serveFile(reply, config.webDir, 'index.html', true);
  });
  app.get('/ops/assets/:file', async (request, reply) => {
    const file = request.params.file;
    if (!anonymousAssets.has(file)) { if (!request.ops.session || request.ops.session.restricted) return reply.redirect('/ops/login'); auth.requireSession(request); }
    if (!/^[a-z][a-z0-9-]*\.(?:css|mjs)$/.test(file)) throw fault(404, 'NOT_FOUND', '资源不存在');
    return serveFile(reply, config.webDir, file, true);
  });
  app.get('/ops/portal-events.mjs', async (_, reply) => reply.type('text/javascript; charset=utf-8').header('Cache-Control', 'public, max-age=3600').send(`document.addEventListener('click',event=>{const a=event.target.closest?.('a[href]');if(!a)return;try{const u=new URL(a.href);if(u.hostname==='github.com'&&u.pathname.includes('/releases/download/'))fetch('/api/public/events',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-Requested-With':'RemielleOps'},body:JSON.stringify({type:'download.click'}),keepalive:true}).catch(()=>{});}catch{}});`));
  app.get('/*', async (request, reply) => {
    if (request.ops.path.startsWith('/api/') || request.ops.path.startsWith('/ops/')) throw fault(404, 'NOT_FOUND', '页面不存在');
    let path; try { path = decodeURIComponent(request.ops.path); } catch { throw fault(404, 'NOT_FOUND', '页面不存在'); }
    if (path.split('/').some(part => part.startsWith('.')) || path.includes('\\')) throw fault(404, 'NOT_FOUND', '页面不存在');
    const relativePath = path.endsWith('/') ? `${path.slice(1)}index.html` : path.slice(1);
    return serveFile(reply, config.distDir, relativePath || 'index.html', false, request);
  });
  function serveFile(reply, root, relativePath, admin = false, request) {
    const filename = resolve(root, relativePath), rel = relative(root, filename);
    const contentType = types[extname(filename)] || (relativePath.replaceAll('\\', '/').startsWith('pagefind/') && /\.(?:pf_meta|pf_index|pf_fragment|pagefind|wasm)$/.test(filename) ? extname(filename) === '.wasm' ? 'application/wasm' : 'application/octet-stream' : null);
    if (rel.startsWith(`..${sep}`) || rel === '..' || isAbsolute(rel) || !contentType || !existsSync(filename) || !statSync(filename).isFile()) throw fault(404, 'NOT_FOUND', '页面不存在');
    const actual = realpathSync(filename), realRoot = realpathSync(root), actualRel = relative(realRoot, actual);
    if (actualRel.startsWith(`..${sep}`) || actualRel === '..' || isAbsolute(actualRel)) throw fault(404, 'NOT_FOUND', '资源不存在');
    let bytes = readFileSync(actual);
    reply.type(contentType);
    if (admin) reply.header('Content-Security-Policy', csp).header('Cache-Control', 'no-store');
    else if (extname(filename) === '.html') {
      let html = bytes.toString('utf8');
      html = html.replace('</body>', '<script type="module" src="/ops/portal-events.mjs"></script></body>');
      const hashes = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter(match => !/\bsrc\s*=/.test(match[1]) && !/type=["']application\/ld\+json["']/.test(match[1])).map(match => `'sha256-${createHash('sha256').update(match[2]).digest('base64')}'`);
      reply.header('Content-Security-Policy', `default-src 'self'; script-src 'self' 'wasm-unsafe-eval' ${hashes.join(' ')}; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`).header('Cache-Control', 'no-store');
      if (request && !request.ops.visitorId) { const id = token(18); request.ops.visitorId = id; reply.setCookie(config.secureCookies ? '__Host-ra_visitor' : 'ra_visitor_local', `${id}.${mac(visitorKey, id)}`, { httpOnly: true, secure: config.secureCookies, sameSite: 'lax', path: '/', maxAge: 30 * 86400 }); }
      bytes = Buffer.from(html);
    } else reply.header('Cache-Control', 'public, max-age=3600');
    return reply.send(bytes);
  }
  const cleanupTimer = setInterval(() => { try { store.cleanup(); store.checkIntegrity(); } catch { store.alert('P1', '定期维护失败', 'maintenance_failed', 'system'); } }, 10 * 60000); cleanupTimer.unref();
  app.addHook('onClose', async () => { clearInterval(cleanupTimer); metrics.stop(); store.close(); });
  await app.ready(); return app;
}
