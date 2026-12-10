import assert from 'node:assert/strict';import {createRequire} from 'node:module';import {pack,open} from '../site/vim-web.mjs';import {records,inverse,b27f,readB27F,tritCodec,readTrit} from '../site/vim-codec.mjs';import {idToTrits,tritsToId,pack5,unpack5} from '../site/trit.mjs';
const enc=new TextEncoder();const sample=enc.encode('tôi yêu tiếng việt sẽ sẻ hòa hoà\r\nTÔI e\u0301 😀 \uFEFF '.repeat(1000));
for(const k of ['base27','ascii','trit'])assert.deepEqual(inverse(records(sample,k),sample.length,k),sample);
for(let i=0;i<27;i++){const t=idToTrits(i);assert.equal(tritsToId(unpack5(pack5(t),3)),i)}
const f=await b27f(sample);assert.deepEqual(await readB27F(f,sample.length),sample);assert.deepEqual(await readTrit(await tritCodec(sample),sample.length),sample);
if(process.env.B27_REFERENCE){const require=createRequire(import.meta.url);const ref=require(process.env.B27_REFERENCE);assert.deepEqual(new Uint8Array(ref.decompress(Buffer.from(f))),sample)}
for(const legacyFormat of [true,false]){const p=await pack([{name:'vi.txt',bytes:sample}],{legacyFormat});const v=await open(p);assert.deepEqual(await v.read('vi.txt'),sample);assert.deepEqual(await v.search('tôi yêu','cvss'),['vi.txt']);assert.equal(v.stats().payloadBytes+v.stats().metadataBytes,p.length)}
console.log('CVNSS reversible records, B27F, trit ABI, VIMWEB1/2 OK');
