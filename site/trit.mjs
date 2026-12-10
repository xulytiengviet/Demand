// SPDX-License-Identifier: MIT
// ViOS trit/1: independent of GGUF and CVNSS spelling conversion.
export const ABI = 'vios.trit/1';
export function digit(v){if(!Number.isInteger(v)||v < -1||v > 1)throw new RangeError('expected trit -1, 0, +1');return v}
export function idToTrits(id){if(!Number.isInteger(id)||id<0||id>26)throw new RangeError('Base27 ID 0..26');return [Math.floor(id/9)-1,Math.floor(id/3)%3-1,id%3-1]}
export function tritsToId(t){if(t.length!==3)throw new RangeError('3 trits required');return 13+9*digit(t[0])+3*digit(t[1])+digit(t[2])}
export function pack5(t){const out=new Uint8Array(Math.ceil(t.length/5));for(let i=0;i<out.length;i++){let x=0;for(let j=0;j<5;j++)x=x*3+(i*5+j<t.length?digit(t[i*5+j])+1:1);out[i]=x}return out}
export function unpack5(bytes,n){if(!(bytes instanceof Uint8Array)||!Number.isSafeInteger(n)||n<0||Math.ceil(n/5)!==bytes.length)throw new RangeError('length');const out=[];for(const byte of bytes){if(byte>242)throw new RangeError('invalid byte');let v=byte;const a=Array(5);for(let j=4;j>=0;j--){a[j]=v%3-1;v=Math.floor(v/3)}out.push(...a)}if(out.slice(n).some(x=>x!==0))throw new RangeError('noncanonical padding');return Int8Array.from(out.slice(0,n))}
export function dot(weights,activations){if(weights.length!==activations.length)throw new RangeError('shape');let sum=0;for(let i=0;i<weights.length;i++){const a=activations[i];if(!Number.isSafeInteger(a)||a< -128||a>127)throw new RangeError('int8 activation');sum+=digit(weights[i])*a}return sum}
