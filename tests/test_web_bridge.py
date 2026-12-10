import tempfile,subprocess,unittest
from pathlib import Path
from vim_web_bridge import read_web
from vim_engine import pack,Vault,MLDSA65PrivateKey,MLKEM768PrivateKey
class WebInterop(unittest.TestCase):
    def test_browser_to_native(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"memory.vimw";out=p.with_suffix(".vim")
            subprocess.run(["node",str(Path(__file__).with_name("make_web_fixture.mjs")),str(p)],check=True)
            docs=read_web(p);self.assertEqual(docs["vietnam.txt"],("Tôi yêu tiếng Việt. "*5000).encode());self.assertEqual(docs["binary.bin"],bytes([0,255,42]))
            sk=MLDSA65PrivateKey.generate();rk=MLKEM768PrivateKey.generate()
            pack(out,docs,sk,rk.public_key())
            with Vault(out,sk.public_key(),rk) as v:
                self.assertEqual(v.read("vietnam.txt"),docs["vietnam.txt"]);self.assertTrue(v.verify_all())
            bad=bytearray(p.read_bytes());bad[-1]^=1;p.write_bytes(bad)
            with self.assertRaises((ValueError,Exception)):read_web(p)
