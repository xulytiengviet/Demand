import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

ROOT=Path(__file__).resolve().parents[1]
class AttestationTests(unittest.TestCase):
    def test_sign_verify_and_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            sk=root/"ephemeral.seed";pk=root/"public.bin";wrong=root/"wrong.bin"
            key=MLDSA65PrivateKey.generate()
            sk.write_bytes(key.private_bytes_raw())
            pk.write_bytes(key.public_key().public_bytes_raw())
            wrong.write_bytes(MLDSA65PrivateKey.generate().public_key().public_bytes_raw())
            manifest=root/"manifest.json";sig=root/"manifest.sig"
            def run(action,*args):
                return subprocess.run([sys.executable,str(ROOT/"tools/attest.py"),action,str(manifest),*map(str,args)],capture_output=True)
            self.assertEqual(run("manifest").returncode,0)
            self.assertEqual(run("sign","--key",sk,"--signature",sig).returncode,0)
            self.assertEqual(run("verify","--key",pk,"--signature",sig).returncode,0)
            self.assertNotEqual(run("verify","--key",wrong,"--signature",sig).returncode,0)
            original=sig.read_bytes()
            sig.write_bytes(bytes([original[0]^1])+original[1:])
            self.assertNotEqual(run("verify","--key",pk,"--signature",sig).returncode,0)
            sig.write_bytes(original)
            manifest.write_bytes(manifest.read_bytes()+b" ")
            self.assertNotEqual(run("verify","--key",pk,"--signature",sig).returncode,0)
