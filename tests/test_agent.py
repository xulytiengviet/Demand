import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from vim_agent import *
from vim_engine import pack,Vault,MLDSA65PrivateKey,MLKEM768PrivateKey
class AgentTests(unittest.TestCase):
    def test_native_and_svg(self):
        docs={"a.cvss":b"toiy iwy tizb vidf.","scene.svg":b'<svg xmlns="http://www.w3.org/2000/svg"><script>never()</script><text>hello</text><cosine bins="50:-9"/></svg>',"scene.svg.cvss":b"tizb vidf"}
        package=make_agent_files(docs)
        self.assertEqual(validate_package(package)["profile"],PROFILE)
        with TemporaryDirectory() as d:
            sk=MLDSA65PrivateKey.generate();rk=MLKEM768PrivateKey.generate()
            path=Path(d)/"memory.vim";pack(path,package,sk,rk.public_key())
            with Vault(path,sk.public_key(),rk) as v:
                self.assertEqual([h["name"] for h in search(v,"vidf")],["a.cvss","scene.svg.cvss"])
                self.assertEqual(search(v,"hello"),[])
                self.assertEqual(read_record(v,"a.cvss")["content"],docs["a.cvss"].decode())
                self.assertTrue(inspect_svg(v.read("scene.svg"))["code_audio"])
                self.assertEqual(v.read("scene.svg"),docs["scene.svg"])
                self.assertTrue(v.verify_all())
                with self.assertRaises(ValueError):v.search("vidf","cvss")
    def test_reject(self):
        with self.assertRaises(ValueError):make_agent_files({"a.cvss":"tiếng Việt".encode()})
        with self.assertRaises(ValueError):make_agent_files({"../a.cvss":b"vidf"})
        with self.assertRaises(ValueError):inspect_svg(b'<!DOCTYPE svg [<!ENTITY a "bad">]><svg/>')
        p=make_agent_files({"a.cvss":b"vidf"});p["a.cvss"]=b"other"
        with self.assertRaises(ValueError):validate_package(p)
    def test_web_bridge(self):
        import subprocess
        from vim_web_bridge import read_web
        with TemporaryDirectory() as d:
            path=Path(d)/"memory.vimw"
            subprocess.run(["node","tests/make_agent_fixture.mjs",str(path)],check=True)
            docs=read_web(path);self.assertEqual(validate_package(docs)["profile"],PROFILE)
            self.assertEqual(docs["a.cvss"],b"toiy iwy tizb vidf.")
            sk=MLDSA65PrivateKey.generate();rk=MLKEM768PrivateKey.generate()
            native=Path(d)/"memory.vim";pack(native,docs,sk,rk.public_key())
            with Vault(native,sk.public_key(),rk) as v:
                self.assertEqual(catalog(v),validate_package(docs))
                self.assertEqual([h["name"] for h in search(v,"vidf")],["a.cvss"])
