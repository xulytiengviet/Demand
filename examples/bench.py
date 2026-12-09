"""Reproducible synthetic smoke benchmark, not a corpus or competitive claim."""
import json
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from vim_engine import *
def main():
    docs={f"doc{i:03}.txt":(("Dữ liệu tiếng Việt phục vụ trí tuệ nhân tạo. "*128)+f" Mã nguồn {i:03}.").encode() for i in range(64)}
    sk=MLDSA65PrivateKey.generate();rk=MLKEM768PrivateKey.generate()
    results=[]
    with TemporaryDirectory() as tmp:
        for strategy in ("fixed","gear"):
            path=Path(tmp)/(strategy+".vim")
            t=time.perf_counter();pack(path,docs,sk,rk.public_key(),strategy=strategy);pack_ms=(time.perf_counter()-t)*1000
            with Vault(path,sk.public_key(),rk) as v:
                t=time.perf_counter();hits=v.search("ma nguon 042");query_ms=(time.perf_counter()-t)*1000
                assert [x["name"] for x in hits]==["doc042.txt"]
                stats=v.stats();assert v.verify_all()
                results.append(dict(stats,strategy=strategy,pack_ms=pack_ms,query_ms=query_ms,ratio=stats["original_bytes"]/stats["archive_bytes"]))
    print(json.dumps({"dataset":"synthetic repeated Vietnamese, 64 documents","results":results},indent=2))
if __name__=="__main__":main()
