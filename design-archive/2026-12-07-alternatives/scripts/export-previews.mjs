import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
const project=path.resolve(import.meta.dirname,'..');
const output=path.resolve(process.argv[2]);
const previews=[['index.html','01-portal.html'],['v2/index.html','02-editorial.html'],['v3/index.html','03-workspace.html'],['designs/index.html','index.html']];
const aliases=new Map([['01-portal.html','01-light.html'],['02-editorial.html','02-dark.html'],['03-workspace.html','03-desktop.html']]);
const mapped=new Map([['/','01-portal.html'],['/v2/','02-editorial.html'],['/v3/','03-workspace.html'],['/designs/','index.html']]);
const mime={'.webp':'image/webp','.png':'image/png','.jpg':'image/jpeg','.svg':'image/svg+xml'};
async function replaceAsync(source,pattern,replacer){const matches=[...source.matchAll(pattern)];const replacements=await Promise.all(matches.map(replacer));for(let i=matches.length-1;i>=0;i--){const m=matches[i];source=source.slice(0,m.index)+replacements[i]+source.slice(m.index+m[0].length);}return source;}
async function asset(url){const file=path.resolve(project,'dist','.'+url);if(!file.startsWith(path.join(project,'dist')+path.sep))throw new Error('Invalid resource');return {file,data:await readFile(file)};}
await mkdir(output,{recursive:true});
for(const [route,name] of previews){
 let html=await readFile(path.join(project,'dist',route),'utf8');
 html=await replaceAsync(html,/<link\b[^>]*rel="stylesheet"[^>]*>/g,async m=>{const href=m[0].match(/href="([^"]+)"/)?.[1];return href?.startsWith('/')?'<style>'+(await asset(href)).data.toString('utf8')+'</style>':m[0];});
 html=await replaceAsync(html,/<script\b([^>]*?)src="([^"]+)"([^>]*)><\/script>/g,async m=>{if(!m[2].startsWith('/'))return m[0];const code=(await asset(m[2])).data.toString('utf8');if(/(?:import|from)\s*['"]\./.test(code))throw new Error('Preview requires bundled scripts');return '<script type="module">'+code.replace(/<\/script/gi,'<\\/script')+'</script>';});
 html=await replaceAsync(html,/\b(src|href)="(\/_astro\/[^"]+|\/favicon\.svg|\/design-previews\/[^"]+)"/g,async m=>{const a=await asset(m[2]);const type=mime[path.extname(a.file)];if(!type)throw new Error('Unembedded resource '+m[2]);return m[1]+'="data:'+type+';base64,'+a.data.toString('base64')+'"';});
 html=html.replace(/href="(\/[^"]*)"/g,(_,href)=>'href="'+(mapped.get(href)||'http://127.0.0.1:4321'+href)+'"');
 if(/(?:src|href)="\/_astro\//.test(html))throw new Error('Missing preview asset');
 await writeFile(path.join(output,name),html);
 if(aliases.has(name))await writeFile(path.join(output,aliases.get(name)),html);
 console.log(name+' ('+Buffer.byteLength(html)+' bytes)');
}

