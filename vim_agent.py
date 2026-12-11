"""Shared logical CVNSS-first agent profile, transported by VIM1 or VIMWEB2."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from xml.etree import ElementTree as ET

PROFILE = "vim.agent/1"
CATALOG = "__vim_agent__.json"
CORE = "8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708"
QWEN = "https://github.com/QwenLM/Qwen-SVG/tree/1ea5ea7f398d319db6cc0fb7b5c27039849f77bf"
MAX_DOC, MAX_TOTAL, MAX_DOCS = 1024**2, 16*1024**2, 512
def need(ok, msg):
    if not ok:
        raise ValueError(msg)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def kind(name):
    return "cvnss-text" if name.endswith(".cvss") else "qwen-svg" if name.endswith(".svg") else None
def ascii_text(s):
    return isinstance(s,str) and re.fullmatch(r"[\x09\x0a\x0d\x20-\x7e]*",s) is not None
def text_of(raw, typ):
    s=raw.decode("utf-8")
    if typ=="cvnss-text":
        need(ascii_text(s) and bool(s.strip()), "Expected declared CVNSS ASCII text, not CQN")
    return s
def record(name,size,digest,names):
    need(isinstance(name,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}",name) and kind(name), "Only logical .cvss / .svg names")
    typ=kind(name)
    return dict(name=name,type=typ,encoding="cvnss4.0/utf8" if typ=="cvnss-text" else "svg/utf8",size=size,sha256=digest,caption=name+".cvss" if typ=="qwen-svg" and name+".cvss" in names else None)
def metadata(entries):
    return dict(profile=PROFILE,language="CVNSS4.0",core_sha256=CORE,core_version="5.0.0-audit-safe",svg_adapter=QWEN,entries=entries)
def expected(rows):
    names={r["name"] for r in rows}
    need(0<len(rows)<MAX_DOCS and len(names)==len(rows),"Agent record count")
    return metadata([record(r["name"],r["size"],r["sha256"],names) for r in sorted(rows,key=lambda r:r["name"])])
def encode(m):
    return json.dumps(m,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
def make_agent_files(docs):
    need(isinstance(docs,dict) and CATALOG not in docs and 0<len(docs)<MAX_DOCS,"Agent record count")
    rows=[]
    for name,raw in docs.items():
        need(isinstance(name,str) and isinstance(raw,bytes) and len(raw)<=MAX_DOC,"Invalid agent file")
        text_of(raw,kind(name));rows.append(dict(name=name,size=len(raw),sha256=sha(raw)))
    m=expected(rows);out=dict(docs);out[CATALOG]=encode(m)
    need(len(out[CATALOG])<=MAX_DOC and sum(map(len,out.values()))<=MAX_TOTAL,"Agent catalog budget")
    return out
def validate_package(docs):
    need(CATALOG in docs,"Not an agent archive")
    rebuilt=make_agent_files({n:b for n,b in docs.items() if n!=CATALOG})
    actual=json.loads(docs[CATALOG]);wanted=json.loads(rebuilt[CATALOG])
    need(encode(actual)==encode(wanted),"Agent catalog / core mismatch")
    return wanted
def catalog(v):
    need(CATALOG in v.docs,"Not an agent archive")
    wanted=expected([d for n,d in v.docs.items() if n!=CATALOG])
    need(encode(json.loads(v.read(CATALOG)))==encode(wanted),"Agent catalog / core mismatch")
    return wanted
def read_record(v,name,limit=16000):
    need(type(limit) is int and 1<=limit<=16000,"Invalid read limit")
    e=next((e for e in catalog(v)["entries"] if e["name"]==name),None)
    need(e is not None,"Unknown agent record")
    s=text_of(v.read(name),e["type"])
    return dict(e,profile=PROFILE,core_sha256=CORE,content=s[:limit],truncated=len(s)>limit,untrusted=True)
def search(v,query,top_k=5):
    need(ascii_text(query) and query.strip() and len(query)<=1024,"Use direct CVNSS query; no CQN conversion")
    need(type(top_k) is int and 1<=top_k<=20,"Invalid top_k")
    m=catalog(v);names={e["name"] for e in m["entries"] if e["type"]=="cvnss-text"}
    return [dict(h,profile=PROFILE,core_sha256=CORE,untrusted=True) for h in v.search(query,"exact",top_k) if h["name"] in names]
def inspect_svg(raw):
    """Inert bounded XML inspection; no rendering, scripts, network or audio decode."""
    need(len(raw)<=MAX_DOC,"SVG budget")
    s=raw.decode("utf-8")
    need(not re.search(r"<!\s*(?:DOCTYPE|ENTITY)",s,re.I),"DTD/entities forbidden")
    root=ET.fromstring(s)
    def local(t): return t.rsplit("}",1)[-1]
    need(local(root.tag)=="svg","Expected SVG root")
    tags={}; count=0
    for e in root.iter():
        count+=1;need(count<=50000,"SVG element budget")
        k=local(e.tag);tags[k]=tags.get(k,0)+1
    return {"profile":PROFILE,"elements":count,"code_image":any(k in tags for k in ("path","rect","circle","ellipse","polygon","line","polyline")),"code_video":any(k in tags for k in ("animate","animateTransform","animateMotion","style")),"code_language":any(k in tags for k in ("text","tspan")),"code_audio":any(k in tags for k in ("cosine","band")),"tags":tags,"untrusted":True,"note":"Tag heuristics only; CSS style alone is not proof of animation. No execution."}
def main():
    from vim_engine import pack,Vault,MLDSA65PrivateKey,MLDSA65PublicKey,MLKEM768PublicKey,MLKEM768PrivateKey,converter_fingerprint
    converter_fingerprint()
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest="cmd",required=True)
    q=s.add_parser("pack");q.add_argument("archive",type=Path);q.add_argument("files",nargs="+",type=Path);q.add_argument("--signer-seed",type=Path,required=True);q.add_argument("--recipient-public",type=Path,required=True)
    for cmd in ("catalog","read","search","inspect-svg"):
        q=s.add_parser(cmd);q.add_argument("archive",type=Path);q.add_argument("--trusted-signer",type=Path,required=True);q.add_argument("--recipient-seed",type=Path,required=True)
        if cmd in ("read","inspect-svg"):q.add_argument("name")
        if cmd=="search":q.add_argument("query")
    a=p.parse_args()
    if a.cmd=="pack":
        docs={};total=0
        need(len(a.files)<MAX_DOCS,"Too many files")
        for f in a.files:
            need(f.name not in docs and not f.is_symlink() and f.is_file(),"Invalid input file")
            with f.open("rb") as stream: raw=stream.read(MAX_DOC+1)
            total+=len(raw);need(len(raw)<=MAX_DOC and total<=MAX_TOTAL,"Input budget")
            docs[f.name]=raw
        out=pack(a.archive,make_agent_files(docs),MLDSA65PrivateKey.from_seed_bytes(a.signer_seed.read_bytes()),MLKEM768PublicKey.from_public_bytes(a.recipient_public.read_bytes()),strategy="gear")
    else:
        with Vault(a.archive,MLDSA65PublicKey.from_public_bytes(a.trusted_signer.read_bytes()),MLKEM768PrivateKey.from_seed_bytes(a.recipient_seed.read_bytes())) as v:
            if a.cmd=="catalog":out=catalog(v)
            elif a.cmd=="read":out=read_record(v,a.name)
            elif a.cmd=="search":out=search(v,a.query)
            else:
                need(any(e["name"]==a.name and e["type"]=="qwen-svg" for e in catalog(v)["entries"]),"Not SVG record")
                out=inspect_svg(v.read(a.name))
    print(json.dumps(out,ensure_ascii=True))
if __name__=="__main__":
    main()
