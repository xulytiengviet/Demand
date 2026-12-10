"""VIMWEB1 import into authenticated VIM1. Never extracts to filesystem."""
import json
import re
import struct
from pathlib import Path
from vim_engine import pack,sha,unpack_block,MAX_DOC,MAX_TOTAL,MAX_DOCS,BLOCK
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
MAX_META=2*1024*1024
def need(b):
    if not b: raise ValueError("invalid VIMWEB1")
def integer(n,a,b): return type(n) is int and a<=n<=b
def digest(s): return isinstance(s,str) and re.fullmatch("[0-9a-f]{64}",s) is not None
def read_web(path):
    with open(path,"rb") as f: data=f.read(MAX_TOTAL+MAX_META+45)
    if data[:8]==b"VIMWEB2\n":
        import base64,subprocess
        p=subprocess.run(["node",str(Path(__file__).resolve().with_name("vim_web_decode.mjs")),str(Path(path).resolve())],capture_output=True,timeout=120,check=True)
        pairs=json.loads(p.stdout);result={name:base64.b64decode(value,validate=True) for name,value in pairs}
        need(len(result)==len(pairs) and 0<len(result)<=MAX_DOCS and all(len(v)<=MAX_DOC for v in result.values()) and sum(map(len,result.values()))<=MAX_TOTAL)
        return result
    need(44<=len(data)<=MAX_TOTAL+MAX_META+44 and data[:8]==b"VIMWEB1\n")
    n=struct.unpack_from(">I",data,8)[0];need(1<=n<=MAX_META and 44+n<=len(data))
    raw=data[44:44+n];need(sha(raw)==data[12:44].hex())
    m=json.loads(raw.decode("utf-8"));need(m["format"]=="VIMWEB1" and m["abi"]=="vim.web/1" and m["security"]=="integrity-only")
    blocks=m["blocks"];docs=m["documents"];need(isinstance(blocks,list) and isinstance(docs,list) and 1<=len(docs)<=MAX_DOCS and len(blocks)<=MAX_TOTAL//BLOCK+MAX_DOCS)
    off=0
    for b in blocks:
        need(digest(b["sha256"]) and integer(b["size"],1,BLOCK) and integer(b["stored"],1,b["size"]) and b["offset"]==off)
        need((b["codec"]=="raw" and b["size"]==b["stored"]) or (b["codec"]=="deflate" and b["stored"]<b["size"]))
        off+=b["stored"]
    need(44+n+off==len(data))
    result={};used=set();total=0
    for d in docs:
        name=d["name"];size=d["size"];ids=d["blocks"]
        need(isinstance(name,str) and 0<len(name.encode("utf-16-le"))//2<=200 and name not in result and name not in (".","..") and not any(c in "/\\" or ord(c)<32 or ord(c)==127 for c in name))
        need(integer(size,0,MAX_DOC) and digest(d["sha256"]) and isinstance(ids,list) and len(ids)==(size+BLOCK-1)//BLOCK)
        total+=size;need(total<=MAX_TOTAL);parts=[]
        for i,k in enumerate(ids):
            need(integer(k,0,len(blocks)-1));b=blocks[k];need(b["size"]==min(BLOCK,size-i*BLOCK));used.add(k)
            pos=44+n+b["offset"];part=unpack_block(data[pos:pos+b["stored"]],"zlib" if b["codec"]=="deflate" else "raw",b["size"]);need(sha(part)==b["sha256"]);parts.append(part)
        result[name]=b"".join(parts);need(sha(result[name])==d["sha256"])
    need(len(used)==len(blocks))
    return result
if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("source",type=Path);p.add_argument("output",type=Path);p.add_argument("--signer-seed",required=True,type=Path);p.add_argument("--recipient-public",required=True,type=Path);a=p.parse_args()
    print(pack(a.output,read_web(a.source),MLDSA65PrivateKey.from_seed_bytes(a.signer_seed.read_bytes()),MLKEM768PublicKey.from_public_bytes(a.recipient_public.read_bytes()),strategy="gear"))
