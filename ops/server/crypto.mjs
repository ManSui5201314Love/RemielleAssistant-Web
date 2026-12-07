import { randomBytes, createHash, createHmac, scrypt, timingSafeEqual, createCipheriv, createDecipheriv, hkdfSync } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);
export const token = (bytes = 32) => randomBytes(bytes).toString('base64url');
export const sha256 = value => createHash('sha256').update(value).digest('hex');
export const mac = (key, value) => createHmac('sha256', key).update(value).digest('hex');
export const derive = (key, purpose) => Buffer.from(hkdfSync('sha256', key, 'remielle-ops-v1', purpose, 32));
export function equal(a, b) { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); }
export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value ?? null);
}
export function encrypt(key, value, context = 'record') {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context));
  const ciphertext = Buffer.concat([cipher.update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8'), cipher.final()]);
  return [1, iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), ciphertext.toString('base64url')].join('.');
}
export function decrypt(key, value, context = 'record') {
  const [version, iv, tag, ciphertext] = value.split('.');
  if (version !== '1') throw new Error('加密格式不支持');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
  decipher.setAAD(Buffer.from(context));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64url')), decipher.final()]).toString('utf8');
}

let activeKdfs = 0;
const kdfQueue = [];
async function kdf(password, salt) {
  if (activeKdfs >= 2) {
    if (kdfQueue.length >= 8) throw Object.assign(new Error('认证请求繁忙，请稍后重试'), { statusCode: 429, code: 'AUTH_BUSY' });
    await new Promise(resolve => kdfQueue.push(resolve));
  }
  activeKdfs++;
  try { return await scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 }); }
  finally { activeKdfs--; kdfQueue.shift()?.(); }
}
export function validatePassword(password) {
  if (typeof password !== 'string' || password.length < 14 || password.length > 256 || /^(.)(\1)+$/u.test(password)) throw Object.assign(new Error('密码需 14–256 个字符，请使用独立的长密码'), { statusCode: 400, code: 'PASSWORD_POLICY' });
}
export async function hashPassword(password) {
  validatePassword(password);
  const salt = randomBytes(24).toString('base64url');
  return `scrypt$32768$8$3$${salt}$${(await kdf(password, salt)).toString('base64url')}`;
}
export async function verifyPassword(password, encoded) {
  const parts = String(encoded || '').split('$');
  const salt = parts.length === 6 ? parts[4] : 'missing-user-timing-salt';
  const result = await kdf(typeof password === 'string' && password.length <= 256 ? password : '', salt);
  return parts.length === 6 && equal(result.toString('base64url'), parts[5]);
}

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function newTotpSecret() {
  const bytes = randomBytes(20); let bits = 0, value = 0, out = '';
  for (const b of bytes) { value = (value << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; out += alphabet[(value >>> bits) & 31]; } }
  return out;
}
function decodeBase32(secret) {
  let bits = 0, value = 0; const out = [];
  for (const c of secret.toUpperCase().replace(/=+$/, '')) { const n = alphabet.indexOf(c); if (n < 0) throw new Error('无效 TOTP 密钥'); value = (value << 5) | n; bits += 5; if (bits >= 8) { bits -= 8; out.push((value >>> bits) & 255); } }
  return Buffer.from(out);
}
export function totp(secret, now = Date.now(), counterOverride) {
  const counter = BigInt(counterOverride ?? Math.floor(now / 30000));
  const buffer = Buffer.alloc(8); buffer.writeBigUInt64BE(counter);
  const digest = createHmac('sha1', decodeBase32(secret)).update(buffer).digest();
  const offset = digest.at(-1) & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
}
export function verifyTotp(secret, code, lastCounter = -1, now = Date.now()) {
  if (!/^\d{6}$/.test(String(code))) return null;
  const current = Math.floor(now / 30000);
  for (const counter of [current, current - 1, current + 1]) if (counter > lastCounter && equal(totp(secret, now, counter), code)) return counter;
  return null;
}
