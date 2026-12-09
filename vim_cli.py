"""Local CLI; no secret material is printed or uploaded."""
import argparse
import json
import os
from pathlib import Path
from vim_engine import *

def private(path, data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f: f.write(data)
def public(path,data):
    with path.open("xb") as f: f.write(data)

def main():
    p=argparse.ArgumentParser(prog="vim-memory")
    s=p.add_subparsers(dest="cmd",required=True)
    k=s.add_parser("keygen");k.add_argument("directory",type=Path)
    q=s.add_parser("pack");q.add_argument("archive",type=Path);q.add_argument("files",nargs="+",type=Path)
    q.add_argument("--signer-seed",required=True,type=Path);q.add_argument("--recipient-public",required=True,type=Path)
    q.add_argument("--strategy",choices=["fixed","gear"],default="gear")
    for action in ("search","read","info","verify"):
        q=s.add_parser(action);q.add_argument("archive",type=Path)
        q.add_argument("--trusted-signer",required=True,type=Path);q.add_argument("--recipient-seed",required=True,type=Path)
        if action=="search":
            q.add_argument("query");q.add_argument("--mode",choices=MODES,default="folded");q.add_argument("--top-k",type=int,default=5)
        if action=="read":
            q.add_argument("name");q.add_argument("output",type=Path)
    a=p.parse_args()
    if a.cmd=="keygen":
        a.directory.mkdir(mode=0o700,parents=False,exist_ok=False)
        sk=MLDSA65PrivateKey.generate();rk=MLKEM768PrivateKey.generate()
        private(a.directory/"signer.seed",sk.private_bytes_raw());private(a.directory/"recipient.seed",rk.private_bytes_raw())
        public(a.directory/"signer.pub",sk.public_key().public_bytes_raw());public(a.directory/"recipient.pub",rk.public_key().public_bytes_raw())
        print(json.dumps({"signer_sha256":sha(sk.public_key().public_bytes_raw()),"warning":"Protect private seeds; identity binding is external; Windows ACL must be checked."}));return
    if a.cmd=="pack":
        docs={};total=0
        if len(a.files)>MAX_DOCS: raise ValueError("too many files")
        for f in a.files:
            if f.name in docs or f.is_symlink() or not f.is_file(): raise ValueError("duplicate or non-regular file")
            with f.open("rb") as stream: data=stream.read(MAX_DOC+1)
            total+=len(data)
            if len(data)>MAX_DOC or total>MAX_TOTAL: raise ValueError("input budget exceeded")
            docs[f.name]=data
        print(json.dumps(pack(a.archive,docs,MLDSA65PrivateKey.from_seed_bytes(a.signer_seed.read_bytes()),MLKEM768PublicKey.from_public_bytes(a.recipient_public.read_bytes()),strategy=a.strategy)));return
    with Vault(a.archive,MLDSA65PublicKey.from_public_bytes(a.trusted_signer.read_bytes()),MLKEM768PrivateKey.from_seed_bytes(a.recipient_seed.read_bytes())) as v:
        if a.cmd=="search": print(json.dumps(v.search(a.query,a.mode,a.top_k)))
        elif a.cmd=="info": print(json.dumps(v.stats()))
        elif a.cmd=="verify": print(json.dumps({"verified":v.verify_all()}))
        elif a.cmd=="read": public(a.output,v.read(a.name))
if __name__=="__main__": main()
