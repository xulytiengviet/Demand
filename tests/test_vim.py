import tempfile
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidSignature,InvalidTag
from vim_engine import *
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"a.vim"
        self.s=MLDSA65PrivateKey.generate()
        self.k=MLKEM768PrivateKey.generate()
        self.docs={"a":"Tôi yêu tiếng Việt.\r\n".encode(),"b":"trí tuệ nhân tạo".encode(),"c":b"\xff\x00","d":b"", "e":b"x"*BLOCK,"f":b"x"*BLOCK}
        self.stats=pack(self.path,self.docs,self.s,self.k.public_key())
    def tearDown(self):
        self.tmp.cleanup()
    def open(self):
        return Vault(self.path,self.s.public_key(),self.k)
    def test_roundtrip_dedup_and_search(self):
        with self.open() as v:
            self.assertEqual(self.stats["unique_blocks"],4)
            for name,data in self.docs.items():
                self.assertEqual(v.read(name),data)
            self.assertEqual([x["name"] for x in v.search("tieng viet")],["a"])
            self.assertEqual([x["name"] for x in v.search("tiếng Việt","exact")],["a"])
            self.assertEqual([x["name"] for x in v.search("tiếng Việt","cvss")],["a"])
            self.assertEqual([x["name"] for x in v.search("ô","exact")],["a"])
            self.assertTrue(v.verify_all())
    def test_wrong_keys(self):
        with self.assertRaises(ValueError):
            Vault(self.path,MLDSA65PrivateKey.generate().public_key(),self.k)
        with self.assertRaises(InvalidTag):
            Vault(self.path,self.s.public_key(),MLKEM768PrivateKey.generate())
    def test_signature_tamper(self):
        with self.path.open("r+b") as f:
            f.seek(HEADER.size)
            x=f.read(1);f.seek(-1,1);f.write(bytes([x[0]^1]))
        with self.assertRaises(InvalidSignature):
            self.open()
    def test_payload_tamper_selective(self):
        with self.path.open("r+b") as f:
            f.seek(-1,2);x=f.read(1);f.seek(-1,1);f.write(bytes([x[0]^1]))
        with self.open() as v:
            self.assertEqual(v.read("a"),self.docs["a"])
            with self.assertRaises(InvalidTag):
                v.verify_all()
    def test_truncation(self):
        with self.path.open("r+b") as f:
            f.truncate(self.path.stat().st_size-1)
        with self.assertRaises(ValueError):
            self.open()
    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            pack(self.path,self.docs,self.s,self.k.public_key())
    def test_bounded_decompression(self):
        with self.assertRaises(ValueError):
            unpack_block(zlib.compress(b"a"*1000000),"zlib",10)
if __name__=="__main__":
    unittest.main()
