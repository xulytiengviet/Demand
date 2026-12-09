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
    paths=subprocess.check_output(["git","-C",str(ROOT),"ls-files","-z"]).decode("utf-8").split("\0")
    files={}
    for name in sorted(filter(None,paths)):
        p=ROOT/name
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(ROOT):
            raise ValueError("unsafe source file")
        files[name]=hashlib.sha256(p.read_bytes()).hexdigest()
    return json.dumps({"project":"vim","developer":"Long Ngo","files":files},ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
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
        raise ValueError("source manifest differs from current tracked files")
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
