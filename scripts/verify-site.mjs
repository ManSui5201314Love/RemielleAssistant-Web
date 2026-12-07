import { readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
const root=path.resolve(import.meta.dirname,'../dist');
async function files(dir){const all=await readdir(dir,{withFileTypes:true});return (await Promise.all(all.map(item=>item.isDirectory()?files(path.join(dir,item.name)):path.join(dir,item.name)))).flat();}
const all=await files(root);const htmlFiles=all.filter(f=>f.endsWith('.html'));const missing=[];
for(const file of htmlFiles){
 const html=await readFile(file,'utf8');
 for(const m of html.matchAll(/\b(?:href|src)="([^"]+)"/g)){
  const raw=m[1];if(!raw.startsWith('/')||raw.startsWith('//'))continue;
  const pathname=decodeURIComponent(raw.split(/[?#]/)[0]);
  let target=path.resolve(root,'.'+pathname);
  if(target!==root&&!target.startsWith(root+path.sep)){missing.push({file:path.relative(root,file),url:raw});continue;}
  try {if((await stat(target)).isDirectory())target=path.join(target,'index.html');await stat(target);}
  catch{missing.push({file:path.relative(root,file),url:raw});}
 }
}
if(missing.length){console.error(JSON.stringify(missing,null,2));process.exitCode=1;}
else console.log('Verified '+htmlFiles.length+' static pages; all local href/src resources exist.');

