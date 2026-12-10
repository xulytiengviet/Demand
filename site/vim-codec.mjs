// SPDX-License-Identifier: MIT
// Browser adaptation of the public B27F record specification, plus a distinct ViOS trit profile.
import './cvnss-core.mjs';
import {idToTrits,tritsToId,pack5,unpack5,ABI} from './trit.mjs';
export const TRIT_ABI=ABI, B27_REV='8965d7d287bcd1c4e1613bfc43576e53bed5bedc', CVNSS_SHA256='8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708';
const c=globalThis.CVNSSConverter, A='abcdefghijklmnopqrstuvwxyz ', enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
if(!c||c.VERSION!=='5.0.0-audit-safe')throw Error('CVNSS core unavailable');
const check=(v,m)=>{if(!v)throw Error(m)};
export function join(parts){const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let i=0;for(const p of parts){out.set(p,i);i+=p.length}return out}
export async function streamCodec(bytes,format,encode,limit){
 const reader=new Blob([bytes]).stream().pipeThrough(encode?new CompressionStream(format):new DecompressionStream(format)).getReader();
 let size=0,parts=[];try{while(true){const {value,done}=await reader.read();if(done)break;size+=value.length;if(size>limit){await reader.cancel();throw Error('Codec output limit')}parts.push(value)}return join(parts)}finally{reader.releaseLock()}
}
function packed(s,kind){
 if(kind==='trit'){const t=new Int8Array(s.length*3);for(let i=0;i<s.length;i++)t.set(idToTrits(A.indexOf(s[i])),i*3);return pack5(t)}
 if(kind==='ascii')return enc.encode(s);
 const out=new Uint8Array(3*Math.ceil(s.length/5));for(let i=0,j=0;i<s.length;i+=5,j+=3){let v=0;for(const ch of s.slice(i,i+5))v=v*27+A.indexOf(ch);out[j]=v>>>16;out[j+1]=v>>>8;out[j+2]=v}return out;
}
function unpacked(b,n,kind){
 if(kind==='ascii'){const s=dec.decode(b);check(/^[a-z ]+$/.test(s),'alphabet');return s}
 if(kind==='trit'){const t=unpack5(b,n*3);let s='';for(let i=0;i<t.length;i+=3)s+=A[tritsToId(t.subarray(i,i+3))];return s}
 let s='';for(let i=0,j=0;i<n;i+=5,j+=3){const m=Math.min(5,n-i);let v=b[j]*65536+b[j+1]*256+b[j+2],t='';check(v<27**m,'Base27 digit');for(let k=0;k<m;k++){t=A[v%27]+t;v=Math.floor(v/27)}s+=t}return s
}
function record(tag,b,n=b.length){const h=new Uint8Array(5);h[0]=tag;new DataView(h.buffer).setUint32(1,n);return join([h,b])}
export function records(raw,kind){
 let s;try{s=dec.decode(raw)}catch{return null}
 let code='',literal='',parts=[];
 const flushCode=()=>{if(code){parts.push(record(kind==='ascii'?2:1,packed(code,kind),code.length));code=''}};
 const flushRaw=()=>{if(literal){parts.push(record(0,enc.encode(literal)));literal=''}};
 for(const m of s.matchAll(/[\p{L}\p{M}]+| +|[^\p{L}\p{M} ]+/gu)){const w=m[0];let q=null;
  if(/^ +$/.test(w))q=w;else if(w===w.toLowerCase()&&w.length<=64){const x=c.fromCqn(w).cvss;if(/^[a-z]+$/.test(x)&&c.fromCvss(x).cqn===w)q=x}
  if(q!==null){flushRaw();code+=q}else{flushCode();literal+=w}
 }flushCode();flushRaw();return join(parts)
}
export function inverse(bytes,max,kind){
 let i=0,total=0,parts=[];const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
 while(i<bytes.length){check(i+5<=bytes.length,'record header');const tag=bytes[i],n=view.getUint32(i+1);i+=5;check(n>0&&n<=max*6+1024&&tag<=2,'record bound');
  const k=tag===2?'ascii':kind, size=tag===0||tag===2?n:k==='trit'?Math.ceil(n*3/5):3*Math.ceil(n/5);
  check(i+size<=bytes.length,'truncated record');let p=bytes.subarray(i,i+size);i+=size;
  if(tag){const s=unpacked(p,n,k);p=enc.encode(s.replace(/[a-z]+/g,w=>c.fromCvss(w).cqn))}
  total+=p.length;check(total<=max,'inverse bound');parts.push(p)
 }return join(parts)
}
export async function b27f(raw,kind='base27'){
 const r=records(raw,kind);if(!r||!r.length)return null;
 const compressed=await streamCodec(r,'deflate-raw',true,r.length+1024);
 const h=new Uint8Array(41);h.set(enc.encode('B27F'));h[4]=kind==='ascii'?3:2;new DataView(h.buffer).setUint32(5,raw.length);h.set(new Uint8Array(await crypto.subtle.digest('SHA-256',raw)),9);
 return join([h,compressed])
}
export async function readB27F(bytes,n){
 check(bytes.length>=41&&dec.decode(bytes.subarray(0,4))==='B27F'&&new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getUint32(5)===n&&[2,3].includes(bytes[4]),'B27F header');
 const p=inverse(await streamCodec(bytes.subarray(41),'deflate-raw',false,n*6+1024),n,'base27');
 const h=new Uint8Array(await crypto.subtle.digest('SHA-256',p));check(p.length===n&&h.every((v,i)=>v===bytes[9+i]),'B27F integrity');return p
}
export async function tritCodec(raw){const r=records(raw,'trit');return r&&r.length?streamCodec(r,'deflate',true,r.length+1024):null}
export async function readTrit(bytes,n){return inverse(await streamCodec(bytes,'deflate',false,n*6+1024),n,'trit')}
export function cvss(text){return c.fromCqn(text).cvss}
