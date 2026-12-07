import release from '../../data/release.json';
export const GET=()=>new Response(JSON.stringify(release),{headers:{'Content-Type':'application/json; charset=utf-8'}});

