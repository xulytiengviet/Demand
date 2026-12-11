// SPDX-License-Identifier: MIT
// One logical profile for VIM1 and VIMWEB2; no execution of archived code.
import './cvnss-core.mjs';
import {sha256,pack,open,MAX_DOC,MAX_TOTAL,MAX_DOCS} from './vim-web.mjs';
export const PROFILE='vim.agent/1', CATALOG='__vim_agent__.json';
export const CORE='8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708';
export const QWEN='https://github.com/QwenLM/Qwen-SVG/tree/1ea5ea7f398d319db6cc0fb7b5c27039849f77bf';
const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const need=(v,m)=>{if(!v)throw Error(m)};
const nameOK=n=>typeof n==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(n)&&n!==CATALOG;
const kind=n=>n.endsWith('.cvss')?'cvnss-text':n.endsWith('.svg')?'qwen-svg':null;
const ascii=s=>typeof s==='string'&&/^[\x09\x0a\x0d\x20-\x7e]*$/.test(s);
const cmp=(a,b)=>a<b?-1:a>b?1:0;
export function checkCore(){
 const c=globalThis.CVNSSConverter;
 need(c?.VERSION==='5.0.0-audit-safe'&&c.selfTest().ok,'CVNSS core self-test failed');
}
export function textOf(bytes,type){
 const s=dec.decode(bytes);
 if(type==='cvnss-text')need(ascii(s)&&s.trim().length,'Expected declared CVNSS ASCII text, not CQN');
 return s;
}
function metadata(entries){return {profile:PROFILE,language:'CVNSS4.0',core_sha256:CORE,core_version:'5.0.0-audit-safe',svg_adapter:QWEN,entries}}
function record(n,size,sha,names){
 const type=kind(n);need(nameOK(n)&&type,'Only logical .cvss / .svg names');
 return {name:n,type,encoding:type==='cvnss-text'?'cvnss4.0/utf8':'svg/utf8',size,sha256:sha,caption:type==='qwen-svg'&&names.has(n+'.cvss')?n+'.cvss':null};
}
function same(a,b){
 if(a===b)return true;
 if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false;
 const k=Object.keys(a).sort(),l=Object.keys(b).sort();
 return k.length===l.length&&k.every((x,i)=>x===l[i]&&same(a[x],b[x]));
}
export async function makeAgentFiles(files){
 checkCore();need(Array.isArray(files)&&files.length>0&&files.length<MAX_DOCS,'Agent file count');
 const names=new Set(), entries=[], snapshot=[];let total=0;
 for(const f of files){
  need(nameOK(f.name)&&kind(f.name)&&!names.has(f.name)&&f.bytes instanceof Uint8Array&&f.bytes.length<=MAX_DOC,'Invalid agent file');
  names.add(f.name);total+=f.bytes.length;need(total<=MAX_TOTAL,'Agent total budget');textOf(f.bytes,kind(f.name));snapshot.push({name:f.name,bytes:f.bytes.slice()});
 }
 const ordered=snapshot.sort((a,b)=>cmp(a.name,b.name));
 for(const f of ordered)entries.push(record(f.name,f.bytes.length,await sha256(f.bytes),names));
 const canonical=x=>Array.isArray(x)?x.map(canonical):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
 const bytes=enc.encode(JSON.stringify(canonical(metadata(entries))));
 need(bytes.length<=MAX_DOC&&total+bytes.length<=MAX_TOTAL,'Agent catalog budget');
 return [...ordered,{name:CATALOG,bytes}];
}
export async function packAgent(files){
 // Direct CVNSS bytes: do NOT run the CQN-oriented B27F transform.
 return pack(await makeAgentFiles(files),{mode:'fast'});
}
export async function agentView(v){
 checkCore();const all=v.list(),names=new Set(all.map(d=>d.name));
 need(names.has(CATALOG)&&all.length>1,'Not a vim.agent/1 archive');
 names.delete(CATALOG);
 const entries=all.filter(d=>d.name!==CATALOG).sort((a,b)=>cmp(a.name,b.name)).map(d=>record(d.name,d.size,d.sha256,names));
 const expected=metadata(entries),given=JSON.parse(dec.decode(await v.read(CATALOG)));
 need(same(given,expected),'Agent catalog / core mismatch');
 const byName=new Map(entries.map(e=>[e.name,e]));
 async function read(name){const e=byName.get(name);need(e,'Unknown agent record');const raw=await v.read(name);textOf(raw,e.type);return raw}
 async function readRecord(name){const e=byName.get(name),raw=await read(name);return {...e,profile:PROFILE,core_sha256:CORE,content:textOf(raw,e.type),untrusted:true}}
 async function search(query,mode='exact'){
  need(mode==='exact'&&ascii(query)&&query.trim()&&query.length<=1024,'Use direct CVNSS query; no CQN conversion');
  const hits=[];for(const e of entries)if(e.type==='cvnss-text'&&textOf(await read(e.name),e.type).toLowerCase().includes(query.toLowerCase()))hits.push(e.name);
  return hits;
 }
 return Object.freeze({profile:PROFILE,list:()=>entries.map(e=>({...e})),catalog:()=>JSON.parse(JSON.stringify(expected)),read,readRecord,search,stats:v.stats,async verify(){await v.verify();for(const e of entries)await read(e.name);return true}});
}
export async function openAgent(bytes){return agentView(await open(bytes))}
