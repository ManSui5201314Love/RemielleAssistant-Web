import { open } from 'maxmind';
import { isPublic } from './network.mjs';

const empty = () => ({ countryCode: null, region: null, city: null, networkType: 'unknown', asn: null, networkName: null, isProxy: null });
const short = (s, max = 120) => typeof s === 'string' ? s.slice(0, max) : null;
export function mapIpinfo(data) {
  const as = data.as || data.asn;
  const kind = as?.type;
  return {
    countryCode: short(data.geo?.country_code || data.country, 2)?.toUpperCase() || null,
    region: short(data.geo?.region || data.region), city: short(data.geo?.city || data.city),
    networkType: data.is_hosting === true || data.privacy?.hosting === true || kind === 'hosting' ? 'hosting' : data.is_mobile === true ? 'mobile' : kind === 'isp' ? 'isp' : kind === 'business' ? 'business' : 'unknown',
    asn: short(as?.asn, 30), networkName: short(as?.name || data.org),
    isProxy: typeof data.is_anonymous === 'boolean' ? data.is_anonymous : data.privacy ? Boolean(data.privacy.vpn || data.privacy.proxy || data.privacy.tor || data.privacy.relay) : null,
  };
}
export async function createGeo(config, customLookup) {
  const cache = new Map(), pending = new Map();
  let lastSuccessAt = null, lastErrorAt = null;
  const databases = {};
  if (!customLookup && config.geoProvider === 'maxmind') {
    for (const [name, filename] of Object.entries({ city: config.cityDb, asn: config.asnDb, connection: config.connectionDb, anonymous: config.anonymousDb })) if (filename) databases[name] = await open(filename, { cache: { max: 2000 } });
  }
  const configured = Boolean(customLookup || config.geoProvider === 'ipinfo' && config.ipinfoToken || config.geoProvider === 'maxmind' && databases.city);
  async function query(ip) {
    if (customLookup) return customLookup(ip);
    if (config.geoProvider === 'ipinfo' && config.ipinfoToken) {
      const response = await fetch(`https://api.ipinfo.io/lookup/${encodeURIComponent(ip)}`, { headers: { Authorization: `Bearer ${config.ipinfoToken}`, Accept: 'application/json' }, signal: AbortSignal.timeout(3000), redirect: 'error' });
      if (!response.ok) throw new Error('IP 数据源暂不可用');
      const text = await response.text(); if (text.length > 32768) throw new Error('IP 数据响应过大');
      return mapIpinfo(JSON.parse(text));
    }
    if (databases.city) {
      const city = databases.city.get(ip) || {}, asn = databases.asn?.get(ip) || {}, connection = databases.connection?.get(ip) || {}, anonymous = databases.anonymous?.get(ip) || {};
      const type = connection.connection_type;
      return { ...empty(), countryCode: city.country?.iso_code || null, region: city.subdivisions?.[0]?.names?.['zh-CN'] || city.subdivisions?.[0]?.names?.en || null, city: city.city?.names?.['zh-CN'] || city.city?.names?.en || null, asn: asn.autonomous_system_number ? `AS${asn.autonomous_system_number}` : null, networkName: asn.autonomous_system_organization || null, networkType: anonymous.is_hosting_provider ? 'hosting' : type === 'Cellular' ? 'mobile' : type === 'Cable/DSL' ? 'residential' : type === 'Corporate' ? 'business' : 'unknown', isProxy: databases.anonymous ? Boolean(anonymous.is_anonymous || anonymous.is_anonymous_vpn || anonymous.is_public_proxy || anonymous.is_tor_exit_node || anonymous.is_residential_proxy) : null };
    }
    return empty();
  }
  return {
    async lookup(ip) {
      if (!isPublic(ip)) return { ...empty(), nonPublic: true };
      if (!configured) return { ...empty(), unavailable: true };
      const saved = cache.get(ip); if (saved && saved.until > Date.now()) return saved.data;
      if (pending.has(ip)) return pending.get(ip);
      // Bound concurrent external lookups and memory under distributed traffic.
      if (pending.size >= 32) return { ...empty(), unavailable: true };
      const task = (async () => {
        let data;
        try { data = { ...empty(), ...await query(ip) }; lastSuccessAt = new Date().toISOString(); }
        catch { data = { ...empty(), unavailable: true }; lastErrorAt = new Date().toISOString(); }
        cache.delete(ip); cache.set(ip, { data, until: Date.now() + (data.unavailable ? 30000 : 3600000) });
        if (cache.size > 10000) cache.delete(cache.keys().next().value);
        return data;
      })();
      pending.set(ip, task);
      try { return await task; } finally { pending.delete(ip); }
    },
    status: () => ({ provider: config.geoProvider, configured, networkClassification: config.geoProvider === 'ipinfo' ? '依数据套餐提供；ISP 不代表已确认家宽' : databases.connection ? 'connection-type' : '未提供连接类型库', cacheEntries: cache.size, lastSuccessAt, lastErrorAt }),
  };
}
