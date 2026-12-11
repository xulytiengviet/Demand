"""vim VIM1 reference SDK. Developed for Long Ngo. Experimental format."""
import hashlib
import json
import os
import struct
import subprocess
import unicodedata
import zlib
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey

MAGIC = b"VIM1"
HEADER = struct.Struct(">4s32s1088s32sI")
SIG_SIZE = 3309
BLOCK = 65536
MAX_DOC = 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_DOCS = 512
MAX_INDEX = 32 * 1024 * 1024
MAX_TERMS = 250000
CTX = b"vim/VIM1/manifest"
MODES = ("exact", "folded", "cvss")
CONVERTER = Path(__file__).resolve().parent / "vendor" / "converter.cjs"
BLOB = "1d9d336bf19d8aa59807761cf02f99f35718748e"
CORE_SHA256 = "8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708"
MIN_CHUNK = 16384
GEAR = tuple(int.from_bytes(hashlib.sha256(bytes([i])).digest()[:8], "big") for i in range(256))

def chunks(raw, strategy="fixed"):
    if strategy == "fixed":
        for start in range(0,len(raw),BLOCK):
            yield raw[start:start+BLOCK]
        return
    if strategy != "gear":
        raise ValueError("unknown chunk strategy")
    start = h = 0
    for i,b in enumerate(raw,1):
        h = ((h << 1) + GEAR[b]) & ((1<<64)-1)
        n = i-start
        if n >= MIN_CHUNK and ((h & 32767)==0 or n>=BLOCK):
            yield raw[start:i]
            start,h = i,0
    if start<len(raw): yield raw[start:]


def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")

def converter_fingerprint():
    raw = CONVERTER.read_bytes()
    git_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if git_blob != BLOB or sha(raw) != CORE_SHA256:
        raise ValueError("CVNSS converter Git blob mismatch")
    return sha(raw)

def cvss(text):
    # Local trusted code only; do not execute code obtained from an archive.
    converter_fingerprint()
    p = subprocess.run(["node", "-e", "const fs=require('fs'); const c=require(process.argv[1]); process.stdout.write(c.fromCqn(fs.readFileSync(0,'utf8')).cvss)", str(CONVERTER)],
                       input=text.encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True)
    return p.stdout.decode("utf-8")

def normalize(text, mode):
    text = unicodedata.normalize("NFC", text).casefold()
    if mode == "exact":
        return text
    if mode == "folded":
        return "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn").replace("đ", "d")
    if mode == "cvss":
        return cvss(text)
    raise ValueError("unsupported query mode")

def grams(s):
    return {s[i:i+3] for i in range(len(s)-2)}

def derive(secret, salt):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"vim/VIM1/aes256gcm").derive(secret)

def nonce(i):
    return i.to_bytes(12, "big")

def block_aad(salt, i, digest):
    return b"vim/VIM1/block\0" + salt + nonce(i) + bytes.fromhex(digest)

def unpack_block(encoded, codec, length):
    if not 0 < length <= BLOCK:
        raise ValueError("bad block size")
    if codec == "raw":
        raw = encoded
    elif codec == "zlib":
        obj = zlib.decompressobj()
        raw = obj.decompress(encoded, length+1)
        if not obj.eof or obj.unused_data or obj.unconsumed_tail:
            raise ValueError("invalid or oversized compressed block")
    else:
        raise ValueError("unknown codec")
    if len(raw) != length:
        raise ValueError("wrong block length")
    return raw

def pack(path, documents, signing_key, recipient_public_key, *, strategy="fixed"):
    if strategy not in ("fixed","gear"):
        raise ValueError("unknown chunk strategy")
    if not isinstance(signing_key, MLDSA65PrivateKey) or not isinstance(recipient_public_key, MLKEM768PublicKey):
        raise TypeError("VIM1 requires ML-DSA-65 and ML-KEM-768")
    if not 0 < len(documents) <= MAX_DOCS:
        raise ValueError("document count outside reference bounds")
    if any(not isinstance(k,str) or not k or len(k)>512 or "\0" in k or not isinstance(v,bytes) or len(v)>MAX_DOC for k,v in documents.items()):
        raise ValueError("invalid document")
    if sum(map(len,documents.values())) > MAX_TOTAL:
        raise ValueError("input exceeds reference budget")
    from vim_agent import CATALOG, validate_package
    agent = validate_package(documents) if CATALOG in documents else None
    agent_types = {d["name"]:d["type"] for d in agent["entries"]} if agent else {}
    fingerprint = converter_fingerprint()
    secret, kem = recipient_public_key.encapsulate()
    salt = os.urandom(32)
    aead = AESGCM(derive(secret,salt))
    blocks, payloads, seen, docs = [], [], {}, []
    indices = {m:{} for m in MODES}
    offset = 0
    for name, raw in sorted(documents.items()):
        doc_id = len(docs)
        ids = []
        for data in chunks(raw,strategy):
            digest = sha(data)
            if digest in seen:
                ids.append(seen[digest])
                continue
            i = len(blocks)+1
            compressed = zlib.compress(data,6)
            codec, encoded = ("zlib",compressed) if len(compressed)<len(data) else ("raw",data)
            ciphertext = aead.encrypt(nonce(i),encoded,block_aad(salt,i,digest))
            blocks.append({"sha256":digest,"size":len(data),"offset":offset,"stored":len(ciphertext),"codec":codec})
            payloads.append(ciphertext)
            offset += len(ciphertext)
            seen[digest] = i
            ids.append(i)
        docs.append({"name":name,"size":len(raw),"sha256":sha(raw),"blocks":ids})
        if agent and agent_types.get(name)!="cvnss-text":
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for mode in MODES:
            index = indices[mode]
            if agent and mode!="exact":
                continue
            for gram in grams(normalize(text,mode)):
                if gram not in index and len(index)>=MAX_TERMS:
                    raise ValueError("index term budget exceeded")
                index.setdefault(gram,[]).append(doc_id)
    manifest = canonical({"format":"VIM1","developer":"Long Ngo","converter_sha256":fingerprint,
                          "documents":docs,"blocks":blocks,"indices":indices})
    if len(manifest)+16 > MAX_INDEX:
        raise ValueError("manifest too large")
    signer_id = bytes.fromhex(sha(signing_key.public_key().public_bytes_raw()))
    header = HEADER.pack(MAGIC,salt,kem,signer_id,len(manifest)+16)
    sealed = aead.encrypt(nonce(0),manifest,header)
    signature = signing_key.sign(header+sealed,CTX)
    # Exclusive output: never overwrite; a crash may leave an incomplete file.
    with open(path,"xb") as out:
        try:
            out.write(header+signature+sealed)
            for ciphertext in payloads:
                out.write(ciphertext)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            # Do not attempt recovery/overwrite; incomplete file fails validation.
            raise
    return {"documents":len(docs),"unique_blocks":len(blocks),"archive_bytes":Path(path).stat().st_size,"converter_sha256":fingerprint}

class Vault:
    def __init__(self,path,trusted_signer,recipient_private_key):
        if not isinstance(trusted_signer,MLDSA65PublicKey) or not isinstance(recipient_private_key,MLKEM768PrivateKey):
            raise TypeError("trusted ML-DSA-65 and ML-KEM-768 keys required")
        self.file = open(path,"rb")
        try:
            header = self._read(HEADER.size)
            magic,self.salt,kem,signer,n = HEADER.unpack(header)
            if magic!=MAGIC or not 16<=n<=MAX_INDEX or signer!=bytes.fromhex(sha(trusted_signer.public_bytes_raw())):
                raise ValueError("invalid header or untrusted signer")
            signature = self._read(SIG_SIZE)
            sealed = self._read(n)
            trusted_signer.verify(signature,header+sealed,CTX)
            self.aead = AESGCM(derive(recipient_private_key.decapsulate(kem),self.salt))
            plain = self.aead.decrypt(nonce(0),sealed,header)
            self.meta = json.loads(plain)
            if canonical(self.meta)!=plain or self.meta["format"]!="VIM1":
                raise ValueError("invalid manifest")
            self.base = self.file.tell()
            self.blocks_read = 0
            self._validate()
        except BaseException:
            self.file.close()
            raise
    def _read(self,n):
        data = self.file.read(n)
        if len(data)!=n:
            raise ValueError("truncated archive")
        return data
    def _validate(self):
        m = self.meta
        if m["developer"]!="Long Ngo" or m["converter_sha256"]!=converter_fingerprint():
            raise ValueError("unsupported language core")
        blocks,docs = m["blocks"],m["documents"]
        if not 0<len(docs)<=MAX_DOCS or len(blocks)>MAX_TOTAL//MIN_CHUNK+MAX_DOCS:
            raise ValueError("invalid counts")
        offset = 0
        for b in blocks:
            if not 0<b["size"]<=BLOCK or not 16<b["stored"]<=b["size"]+16 or b["offset"]!=offset or b["codec"] not in ("raw","zlib") or len(bytes.fromhex(b["sha256"]))!=32:
                raise ValueError("invalid block metadata")
            offset += b["stored"]
        if self.base+offset!=os.fstat(self.file.fileno()).st_size:
            raise ValueError("archive extent mismatch")
        self.docs = {}
        total = 0
        for d in docs:
            if not isinstance(d["name"],str) or not d["name"] or len(d["name"])>512 or d["name"] in self.docs or not 0<=d["size"]<=MAX_DOC or len(bytes.fromhex(d["sha256"]))!=32:
                raise ValueError("invalid document metadata")
            if any(type(i) is not int or not 1<=i<=len(blocks) for i in d["blocks"]):
                raise ValueError("invalid block reference")
            if sum(blocks[i-1]["size"] for i in d["blocks"])!=d["size"]:
                raise ValueError("invalid document size")
            total += d["size"]
            self.docs[d["name"]]=d
        if total>MAX_TOTAL or set(m["indices"])!=set(MODES):
            raise ValueError("invalid manifest limits")
        for index in m["indices"].values():
            if len(index)>MAX_TERMS:
                raise ValueError("index too large")
            for g,ids in index.items():
                if len(g)!=3 or any(type(i) is not int or not 0<=i<len(docs) for i in ids) or ids!=sorted(set(ids)):
                    raise ValueError("invalid posting list")
    def _block(self,i):
        self.blocks_read += 1
        b = self.meta["blocks"][i-1]
        self.file.seek(self.base+b["offset"])
        encoded = self.aead.decrypt(nonce(i),self._read(b["stored"]),block_aad(self.salt,i,b["sha256"]))
        raw = unpack_block(encoded,b["codec"],b["size"])
        if sha(raw)!=b["sha256"]:
            raise ValueError("block SHA-256 mismatch")
        return raw
    def read(self,name):
        d = self.docs[name]
        raw = b"".join(self._block(i) for i in d["blocks"])
        if sha(raw)!=d["sha256"]:
            raise ValueError("document SHA-256 mismatch")
        return raw
    def search(self,query,mode="folded",top_k=5):
        if not isinstance(query,str) or not 0<len(query)<=1024 or type(top_k) is not int or not 1<=top_k<=MAX_DOCS:
            raise ValueError("invalid query bounds")
        from vim_agent import CATALOG, ascii_text
        if CATALOG in self.docs and (mode!="exact" or not ascii_text(query)):
            raise ValueError("Agent archive requires direct CVNSS exact query")
        q = normalize(query,mode)
        if not q:
            raise ValueError("empty normalized query")
        gs = grams(q)
        idx = self.meta["indices"][mode]
        postings = sorted((idx.get(g,[]) for g in gs),key=len)
        candidates = set(postings[0]) if postings else set(range(len(self.docs)))
        for p in postings[1:]:
            candidates.intersection_update(p)
            if not candidates:
                break
        hits = []
        for i in sorted(candidates):
            d = self.meta["documents"][i]
            if CATALOG in self.docs and not d["name"].endswith(".cvss"):
                continue
            try:
                text = self.read(d["name"]).decode("utf-8")
            except UnicodeDecodeError:
                continue
            if q in normalize(text,mode):
                hits.append({"name":d["name"],"sha256":d["sha256"],"mode":mode})
                if len(hits)>=top_k:
                    break
        return hits
    def stats(self):
        return {"documents":len(self.docs),"unique_blocks":len(self.meta["blocks"]),"original_bytes":sum(d["size"] for d in self.docs.values()),"archive_bytes":os.fstat(self.file.fileno()).st_size,"blocks_read":self.blocks_read}
    def verify_all(self):
        for i in range(1,len(self.meta["blocks"])+1):
            self._block(i)
        for name in self.docs:
            self.read(name)
        return True
    def close(self):
        self.file.close()
    def __enter__(self):
        return self
    def __exit__(self,*exc):
        self.close()
