import { readFile, writeFile, rename } from 'node:fs/promises';
import { refreshRelease } from './release-data.mjs';
const path=new URL('../src/data/release.json',import.meta.url);
let previous=null;
try {previous=JSON.parse(await readFile(path,'utf8'));} catch {}
const {release,updated}=await refreshRelease(()=>fetch('https://api.github.com/repos/ManSui5201314Love/RemielleAssistant/releases/latest',{headers:{Accept:'application/vnd.github+json','User-Agent':'RemielleAssistant-Web'},signal:AbortSignal.timeout(15000)}),previous);
if(updated){const temporary=new URL('../src/data/release.json.tmp',import.meta.url);await writeFile(temporary,JSON.stringify(release,null,2)+'\n');await rename(temporary,path);}
console.log(updated?'Release snapshot synchronized: '+release.tag:'GitHub unavailable; retained verified snapshot '+release.tag);

