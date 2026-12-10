import {pack,open} from '../site/vim-web.mjs';
import assert from 'node:assert/strict';
const enc=new TextEncoder();
let seed=20261210;const rand=new Uint8Array(65536);for(let i=0;i<rand.length;i++){seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;rand[i]=seed&255}
const cases=[['repeat-vi',enc.encode('tôi yêu tiếng việt, nghiên cứu trí tuệ nhân tạo. '.repeat(1500))],['random-binary',rand],['short',enc.encode('Tôi yêu tiếng Việt.')]];
for(const [name,bytes] of cases){const results=[];for(const mode of ['legacy','fast','balanced','deep']){const t=performance.now();const p=await pack([{name:'sample',bytes}],{mode:mode==='legacy'?'fast':mode,legacyFormat:mode==='legacy'});const ms=performance.now()-t;const v=await open(p);assert.deepEqual(await v.read('sample'),bytes);results.push({mode,ms:Math.round(ms*100)/100,...v.stats()})}console.log(JSON.stringify({dataset:name,results}))}
