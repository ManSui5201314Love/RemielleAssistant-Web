const repo = 'https://github.com/ManSui5201314Love/RemielleAssistant';
export function normalizeRelease(raw) {
  if (!raw || raw.draft || raw.prerelease || !/^v?\d+\.\d+\.\d+$/.test(raw.tag_name ?? '')) throw new Error('Expected a stable release');
  const version = raw.tag_name.replace(/^v/,'');
  if (raw.html_url !== repo + '/releases/tag/' + raw.tag_name || !Number.isFinite(Date.parse(raw.published_at))) throw new Error('Invalid release metadata');
  const names = new Map([
    ['RemielleAssistant-Setup-' + version + '.exe','installer'],
    ['RemielleAssistant-' + version + '-Windows-x64.zip','portable'],
    ['SHA256SUMS.txt','checksums'],['verify_release.ps1','verification']
  ]);
  const assets = [];
  for (const a of raw.assets ?? []) {
    if ((a.name?.endsWith('.exe') || a.name?.endsWith('-Windows-x64.zip')) && !names.has(a.name)) throw new Error('Mismatched package version');
    if (!names.has(a.name)) continue;
    const expected = repo + '/releases/download/' + raw.tag_name + '/' + a.name;
    if (a.browser_download_url !== expected || !Number.isSafeInteger(a.size) || a.size <= 0 || !/^sha256:[a-f0-9]{64}$/.test(a.digest ?? '')) throw new Error('Invalid download asset');
    assets.push({name:a.name,kind:names.get(a.name),url:expected,size:a.size,sha256:a.digest.slice(7)});
  }
  for (const kind of ['installer','portable','checksums','verification']) if (assets.filter(a=>a.kind===kind).length!==1) throw new Error('Incomplete release assets');
  return {version,tag:raw.tag_name,publishedAt:raw.published_at,url:raw.html_url,notes:raw.body ?? '',syncedAt:new Date().toISOString(),assets};
}
export async function refreshRelease(fetcher, previous) {
  try {
    const response=await fetcher();
    if (!response.ok) throw new Error('GitHub HTTP error');
    return {updated:true,release:normalizeRelease(await response.json())};
  } catch(error) {
    if (!previous) throw error;
    return {updated:false,release:previous};
  }
}

