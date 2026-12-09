"""Generate and sign source manifest locally; no key generation or identity claims."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey,MLDSA65PublicKey
ROOT=Path(__file__).resolve().parents[1]
CTX=b"vim/source-attestation/v1"
def inventory():
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args])
    revision=git("rev-parse","HEAD").decode("ascii").strip()
    entries=git("ls-tree","-r","-z",revision).split(b"\0")
    files={}
    for entry in filter(None,entries):
        meta,name=entry.split(b"\t",1)
        mode,kind,oid=meta.decode("ascii").split()
        if kind!="blob" or mode not in ("100644","100755"):
            raise ValueError("non-regular source entry")
        files[name.decode("utf-8")]=hashlib.sha256(git("cat-file","blob",oid)).hexdigest()
    return json.dumps({"project":"vim","developer":"Long Ngo","commit":revision,"files":files},ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["manifest","sign","verify"])
    p.add_argument("manifest",type=Path)
    p.add_argument("--key",type=Path)
    p.add_argument("--signature",type=Path)
    a=p.parse_args()
    if a.action=="manifest":
        with a.manifest.open("xb") as out: out.write(inventory())
        return
    if not a.key or not a.signature:
        p.error("--key and --signature are required")
    raw=a.manifest.read_bytes()
    if raw!=inventory():
        raise ValueError("source manifest differs from current committed snapshot")
    if a.action=="sign":
        if a.key.resolve().is_relative_to(ROOT):
            raise ValueError("keep private seed outside the repository")
        key=MLDSA65PrivateKey.from_seed_bytes(a.key.read_bytes())
        with a.signature.open("xb") as out: out.write(key.sign(raw,CTX))
        print("public_key_sha256",hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest())
    else:
        key=MLDSA65PublicKey.from_public_bytes(a.key.read_bytes())
        key.verify(a.signature.read_bytes(),raw,CTX)
        print("Verified against supplied trusted key; identity binding is external.")
if __name__=="__main__": main()
