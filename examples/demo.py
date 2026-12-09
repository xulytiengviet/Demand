import sys
sys.stdout.reconfigure(encoding="utf-8")
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from vim_engine import pack,Vault,MLDSA65PrivateKey,MLKEM768PrivateKey
with TemporaryDirectory() as tmp:
    s=MLDSA65PrivateKey.generate()
    k=MLKEM768PrivateKey.generate()
    p=Path(tmp)/"memory.vim"
    docs={"a.txt":"Tôi yêu tiếng Việt.".encode(),"b.txt":"Nghiên cứu trí tuệ nhân tạo.".encode()}
    print(pack(p,docs,s,k.public_key()))
    with Vault(p,s.public_key(),k) as vault:
        print(vault.search("tieng viet"))
        print(vault.read("a.txt").decode())
        assert vault.verify_all()
