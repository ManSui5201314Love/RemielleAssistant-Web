import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { normalizeRelease, refreshRelease } from '../scripts/release-data.mjs';
const fixture = JSON.parse(await readFile(new URL('./fixtures/release.json', import.meta.url)));
test('publishes the actual installer, portable package and their integrity digests', () => {
  const r = normalizeRelease(fixture);
  assert.equal(r.version, '0.32.0');
  assert.equal(r.assets.find(a => a.kind === 'installer').size, 400798400);
  assert.equal(r.assets.find(a => a.kind === 'portable').sha256, '5a4fc2cd3fd7335972530cd6c03f5db476b8dc9520db9dd16ea31843e89fa46a');
});
test('drafts and prereleases cannot be advertised as stable', () => {
  for (const key of ['draft', 'prerelease']) assert.throws(() => normalizeRelease({...fixture, [key]:true}));
});
test('untrusted download URLs and mismatched package versions cannot enter the snapshot', () => {
  for (const patch of [{browser_download_url:'https://example.com/installer.exe'}, {name:'RemielleAssistant-Setup-0.99.0.exe'}]) {
    const raw=structuredClone(fixture);
    Object.assign(raw.assets.find(a=>a.name.endsWith('.exe')),patch);
    assert.throws(()=>normalizeRelease(raw));
  }
});
test('missing integrity data and incomplete packages are rejected', () => {
  const raw=structuredClone(fixture);
  raw.assets.find(a=>a.name.endsWith('.exe')).digest=null;
  assert.throws(()=>normalizeRelease(raw));
  assert.throws(()=>normalizeRelease({...fixture,assets:[]}));
});
test('an offline or malformed response preserves the previously verified snapshot', async () => {
  const previous=normalizeRelease(fixture);
  assert.deepEqual((await refreshRelease(async()=>{throw new Error('offline');},previous)).release,previous);
  assert.deepEqual((await refreshRelease(async()=>({ok:true,json:async()=>({})}),previous)).release,previous);
});
test('successful refresh replaces metadata with a validated snapshot', async () => {
  const result=await refreshRelease(async()=>({ok:true,json:async()=>fixture}),null);
  assert.equal(result.updated,true);
  assert.equal(result.release.version,'0.32.0');
});

