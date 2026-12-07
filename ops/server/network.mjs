import ipaddr from 'ipaddr.js';

export function normalizeIp(input) {
  try { const address = ipaddr.parse(String(input)); return address.kind() === 'ipv6' && address.isIPv4MappedAddress() ? address.toIPv4Address().toString() : address.toString(); }
  catch { return null; }
}
export function isLoopback(ip) { try { return ipaddr.parse(ip).range() === 'loopback'; } catch { return false; } }
export function isPublic(ip) { try { return ipaddr.parse(ip).range() === 'unicast'; } catch { return false; } }
export function parseCidr(value) {
  if (typeof value !== 'string' || value.length > 64) throw new Error('无效 IP / CIDR');
  const normalized = value.includes('/') ? value : `${value}/${value.includes(':') ? 128 : 32}`;
  const parsed = ipaddr.parseCIDR(normalized);
  if (parsed[0].kind() === 'ipv6' && parsed[0].isIPv4MappedAddress()) throw new Error('请使用标准 IPv4 CIDR');
  const [address, bits] = parsed;
  const bytes = address.toByteArray().map((b, i) => { const remaining = bits - i * 8; return remaining >= 8 ? b : remaining <= 0 ? 0 : b & (255 << (8 - remaining)); });
  return `${ipaddr.fromByteArray(bytes).toString()}/${bits}`;
}
export function inCidr(ip, cidr) {
  try { const address = ipaddr.parse(ip); const parsed = ipaddr.parseCIDR(cidr); return address.kind() === parsed[0].kind() && address.match(parsed); } catch { return false; }
}
export function maskIp(ip) {
  const normalized = normalizeIp(ip);
  if (!normalized) return '未知';
  if (normalized.includes('.')) return `${normalized.split('.').slice(0, 3).join('.')}.*`;
  return `${ipaddr.parse(normalized).toNormalizedString().split(':').slice(0, 3).join(':')}:…`;
}
export function clientNetwork(request, trustedProxies) {
  const peer = normalizeIp(request.raw.socket.remoteAddress) || '0.0.0.0';
  const trusted = ip => trustedProxies.some(cidr => inCidr(ip, cidr));
  if (!trusted(peer)) return { ip: peer, peer, viaProxy: false, secure: Boolean(request.raw.socket.encrypted), forwarded: Boolean(request.headers['x-forwarded-for'] || request.headers['x-forwarded-proto']) };
  const rawChain = String(request.headers['x-forwarded-for'] || '').split(',').map(s => normalizeIp(s.trim()));
  if (rawChain.length > 16 || rawChain.some(ip => !ip)) return { ip: peer, peer, viaProxy: true, invalidForwarded: true, secure: false };
  let ip = peer;
  for (let i = rawChain.length - 1; i >= 0 && trusted(ip); i--) ip = rawChain[i];
  return { ip, peer, viaProxy: true, secure: request.headers['x-forwarded-proto'] === 'https' || Boolean(request.raw.socket.encrypted) };
}

export class Windows {
  constructor(maxEntries = 20000) { this.entries = new Map(); this.maxEntries = maxEntries; }
  hit(key, durationMs, now = Date.now()) {
    let entry = this.entries.get(key);
    if (!entry || entry.until <= now) { entry = { count: 0, until: now + durationMs }; this.entries.delete(key); this.entries.set(key, entry); }
    entry.count++;
    if (this.entries.size > this.maxEntries) { for (const [id, value] of this.entries) if (value.until <= now) this.entries.delete(id); if (this.entries.size > this.maxEntries) this.entries.delete(this.entries.keys().next().value); }
    return entry;
  }
  get(key, now = Date.now()) { const entry = this.entries.get(key); return entry && entry.until > now ? entry.count : 0; }
  clear(key) { this.entries.delete(key); }
}

export function inspectRequest(url) {
  let decoded = String(url).slice(0, 8192);
  try { for (let i = 0; i < 3; i++) { const next = decodeURIComponent(decoded); if (next === decoded) break; decoded = next; } } catch { return 'malformed_url'; }
  if (/[\u0000-\u001f\u007f\\]/.test(decoded) || /(?:^|\/)\.\.(?:\/|$)/.test(decoded.split('?')[0])) return 'path_traversal';
  if (/(?:^|\/)(?:\.env(?:\.|\/|$)|\.git(?:\/|$)|wp-admin(?:\/|$)|phpmyadmin(?:\/|$)|vendor\/phpunit)/i.test(decoded)) return 'scanner_path';
  if (/(?:\bunion\s+(?:all\s+)?select\b|\b(?:sleep|benchmark)\s*\(|\bor\s+['"\d]+\s*=\s*['"\d]+\s*(?:--|#))/i.test(decoded)) return 'sql_injection_probe';
  return null;
}
