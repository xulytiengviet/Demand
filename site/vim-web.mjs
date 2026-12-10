// SPDX-License-Identifier: MIT
// Long Ngo — VIMWEB1 portable, unencrypted archive. Browser and Node 22.
import {b27f,readB27F,tritCodec,readTrit,cvss,TRIT_ABI,CVNSS_SHA256,streamCodec} from './vim-codec.mjs';
export const ABI='vim.web/2', LEGACY_ABI='vim.web/1', BLOCK=65536, MAX_TOTAL=16*1024*1024, MAX_DOC=1024*1024, MAX_DOCS=512, MAX_META=2*1024*1024, MAX_ARCHIVE=MAX_TOTAL+MAX_META+44;
const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}), magic=enc.encode('VIMWEB2\n'), legacy=enc.encode('VIMWEB1\n');
const fail=m=>{throw Error(m)};
const check=(b,m)=>{if(!b)fail(m)};
const integer=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
const digestOK=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
export async function sha256(bytes){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),x=>x.toString(16).padStart(2,'0')).join('')}
const concat=parts=>{const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let pos=0;for(const p of parts){out.set(p,pos);pos+=p.length}return out};
const nameOK=n=>typeof n==='string'&&n.length>0&&n.length<=200&&!/[\\/\u0000-\u001f\u007f]/u.test(n)&&n!=='.'&&n!=='..';
export const fold=s=>s.normalize('NFD').toLowerCase().replace(/\p{M}/gu,'').replace(/đ/g,'d');
async function transform(bytes,kind,limit){
  const stream=new Blob([bytes]).stream().pipeThrough(kind==='pack'?new CompressionStream('deflate'):new DecompressionStream('deflate'));
  const reader=stream.getReader();let n=0,parts=[];
  try{while(true){const {done,value}=await reader.read();if(done)break;n+=value.length;if(n>limit){await reader.cancel();fail('Giới hạn giải nén');}parts.push(value)}return concat(parts)}
  finally{reader.releaseLock()}
}
export async function pack(files,{mode='balanced',legacyFormat=false}={}){
  check(['fast','balanced','deep'].includes(mode),'Invalid mode');
  check(Array.isArray(files)&&files.length>0&&files.length<=MAX_DOCS,'Số file không hợp lệ');
  let total=0,offset=0;const names=new Set(),blocks=[],docs=[],payload=[],seen=new Map();
  for(const f of files){check(nameOK(f.name)&&!names.has(f.name)&&f.bytes instanceof Uint8Array&&f.bytes.length<=MAX_DOC,'Tên trùng hoặc file vượt giới hạn');names.add(f.name);total+=f.bytes.length;check(total<=MAX_TOTAL,'Tổng file vượt 16 MiB');
    const ids=[];
    for(let pos=0;pos<f.bytes.length;pos+=BLOCK){const raw=f.bytes.slice(pos,pos+BLOCK),sha=await sha256(raw);if(seen.has(sha)){ids.push(seen.get(sha));continue}
      const z=await transform(raw,'pack',BLOCK+1024);let stored=raw,codec='raw';
      const choose=async (name,x)=>{if(!x||x.length>=stored.length)return;if(name==='b27f'||name==='trit'){const restored=await (name==='b27f'?readB27F(x,raw.length):readTrit(x,raw.length));if(restored.length!==raw.length||await sha256(restored)!==sha)return}stored=x;codec=name};
      await choose('deflate',z);
      if(!legacyFormat&&mode!=='fast'){
        await choose('b27f',await b27f(raw));
        await choose('trit',await tritCodec(raw));
        if(mode==='deep'){await choose('b27f',await b27f(raw,'ascii'));if(typeof CompressionStream!=='undefined'){let bro=null;try{bro=await streamCodec(raw,'brotli',true,BLOCK+1024)}catch{}if(bro){try{const back=await streamCodec(bro,'brotli',false,raw.length);if(await sha256(back)===sha)await choose('brotli',bro)}catch{}}}}
      }
      const id=blocks.length;
      seen.set(sha,id);ids.push(id);blocks.push({sha256:sha,size:raw.length,offset,stored:stored.length,codec});payload.push(stored);offset+=stored.length;
    }docs.push({name:f.name,size:f.bytes.length,sha256:await sha256(f.bytes),blocks:ids});
  }
  const rawMeta=enc.encode(JSON.stringify({format:legacyFormat?'VIMWEB1':'VIMWEB2',abi:legacyFormat?LEGACY_ABI:ABI,security:'integrity-only',...(!legacyFormat?{tritAbi:TRIT_ABI,cvnssSha256:CVNSS_SHA256}:{}),documents:docs,blocks}));
  check(rawMeta.length<=MAX_META,'Manifest vượt giới hạn');
  let manifest=rawMeta;if(!legacyFormat){const z=await transform(rawMeta,'pack',MAX_META+1024);manifest=z.length<rawMeta.length?concat([Uint8Array.of(1),z]):concat([Uint8Array.of(0),rawMeta]);}
  check(manifest.length<=MAX_META,'Stored manifest limit');const header=new Uint8Array(44);header.set(legacyFormat?legacy:magic);new DataView(header.buffer).setUint32(8,manifest.length);header.set(new Uint8Array(await crypto.subtle.digest('SHA-256',manifest)),12);
  return concat([header,manifest,...payload]);
}
export async function open(input){
  check(input instanceof Uint8Array&&input.length>=44&&input.length<=MAX_ARCHIVE,'Kích thước archive không hợp lệ');
  const bytes=input.slice(),v1=legacy.every((v,i)=>bytes[i]===v);check(v1||magic.every((v,i)=>bytes[i]===v),'Sai magic: chỉ mở VIMWEB1/2, không mở VIM1 PQC');
  const n=new DataView(bytes.buffer).getUint32(8);check(integer(n,1,MAX_META)&&44+n<=bytes.length,'Manifest không hợp lệ');
  const raw=bytes.subarray(44,44+n),expected=Array.from(bytes.subarray(12,44),v=>v.toString(16).padStart(2,'0')).join('');
  check(await sha256(raw)===expected,'SHA-256 manifest không khớp');
  check(v1||raw[0]===0||raw[0]===1,'Manifest codec');
  const meta=v1?raw:raw[0]===0?raw.subarray(1):await transform(raw.subarray(1),'unpack',MAX_META);
  const m=JSON.parse(dec.decode(meta));check(m&&m.format===(v1?'VIMWEB1':'VIMWEB2')&&m.abi===(v1?LEGACY_ABI:ABI)&&m.security==='integrity-only'&&Array.isArray(m.documents)&&Array.isArray(m.blocks),'Không hỗ trợ format');
  check(v1||(m.tritAbi===TRIT_ABI&&m.cvnssSha256===CVNSS_SHA256),'Language ABI mismatch');
  check(integer(m.documents.length,1,MAX_DOCS)&&m.blocks.length<=MAX_TOTAL/BLOCK+MAX_DOCS,'Quá nhiều mục');
  let offset=0,total=0;const docs=new Map();
  for(const b of m.blocks){check(b&&digestOK(b.sha256)&&integer(b.size,1,BLOCK)&&integer(b.stored,1,b.size)&&b.offset===offset&&(b.codec==='raw'?b.stored===b.size:(v1?['deflate']:['deflate','b27f','trit','brotli']).includes(b.codec)&&b.stored<b.size),'Block không hợp lệ');offset+=b.stored;}
  check(44+n+offset===bytes.length,'Archive bị cắt hoặc có dữ liệu thừa');
  const used=new Set();
  for(const d of m.documents){check(d&&nameOK(d.name)&&!docs.has(d.name)&&digestOK(d.sha256)&&integer(d.size,0,MAX_DOC)&&Array.isArray(d.blocks)&&d.blocks.length===Math.ceil(d.size/BLOCK),'Document không hợp lệ');let size=0;
    for(const [i,id] of d.blocks.entries()){check(integer(id,0,m.blocks.length-1),'Block ID không hợp lệ');const b=m.blocks[id];check(b.size===Math.min(BLOCK,d.size-i*BLOCK),'Sai kích thước block');size+=b.size;used.add(id)}
    total+=size;check(size===d.size&&total<=MAX_TOTAL,'Vượt giới hạn tài liệu');docs.set(d.name,d)
  }
  check(used.size===m.blocks.length,'Block không tham chiếu');
  let blocksRead=0;
  async function read(name){const d=docs.get(name);check(d,'Không tìm thấy file');const parts=[];for(const id of d.blocks){const b=m.blocks[id],stored=bytes.subarray(44+n+b.offset,44+n+b.offset+b.stored);blocksRead++;
      const raw=b.codec==='raw'?stored.slice():b.codec==='b27f'?await readB27F(stored,b.size):b.codec==='trit'?await readTrit(stored,b.size):b.codec==='brotli'?await streamCodec(stored,'brotli',false,b.size):await transform(stored,'unpack',b.size);check(raw.length===b.size&&await sha256(raw)===b.sha256,'SHA-256 block không khớp');parts.push(raw)
    }const result=concat(parts);check(await sha256(result)===d.sha256,'SHA-256 file không khớp');return result}
  return Object.freeze({list:()=>m.documents.map(({name,size,sha256})=>({name,size,sha256})),read,
    stats:()=>({abi:m.abi,documents:docs.size,uniqueBlocks:m.blocks.length,originalBytes:total,archiveBytes:bytes.length,payloadBytes:offset,metadataBytes:44+n,savedBytes:total-bytes.length,codecs:m.blocks.reduce((a,b)=>(a[b.codec]=(a[b.codec]||0)+1,a),{}),blocksRead}),
    async verify(){for(const name of docs.keys())await read(name);return true},
    async search(query,mode='folded'){check(['folded','cvss','exact'].includes(mode),'Search mode');const norm=mode==='cvss'?s=>cvss(s.normalize('NFC').toLowerCase()):mode==='exact'?s=>s.normalize('NFC').toLowerCase():fold;check(typeof query==='string'&&query.trim()&&query.length<=1024,'Truy vấn không hợp lệ');const q=norm(query);check(q.length,'Truy vấn rỗng');const hits=[];for(const name of docs.keys()){let t;try{t=dec.decode(await read(name))}catch(e){if(e instanceof TypeError)continue;throw e}if(norm(t).includes(q))hits.push(name)}return hits}
  })
}
