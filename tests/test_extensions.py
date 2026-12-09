import unittest
import random
from tempfile import TemporaryDirectory
from pathlib import Path
from vim_engine import *
class ExtensionTests(unittest.TestCase):
    def test_gear_roundtrip(self):
        data=random.Random(20261209).randbytes(230000)
        parts=list(chunks(data,"gear"))
        self.assertEqual(b"".join(parts),data)
        self.assertTrue(all(MIN_CHUNK<=len(p)<=BLOCK for p in parts[:-1]))
        self.assertEqual(parts,list(chunks(data,"gear")))
        with TemporaryDirectory() as tmp:
            sk=MLDSA65PrivateKey.generate();rk=MLKEM768PrivateKey.generate();p=Path(tmp)/"a.vim"
            pack(p,{"a":data,"b":"Tôi yêu tiếng Việt.".encode()},sk,rk.public_key(),strategy="gear")
            with Vault(p,sk.public_key(),rk) as v:
                self.assertEqual(v.stats()["blocks_read"],0)
                self.assertEqual([h["name"] for h in v.search("tieng viet")],["b"])
                self.assertEqual(v.stats()["blocks_read"],1)
                self.assertEqual(v.read("a"),data)
                self.assertTrue(v.verify_all())
