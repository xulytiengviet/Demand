import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class CLITests(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);keys=d/"keys";a=d/"data.txt";p=d/"memory.vim";out=d/"out.txt"
            a.write_bytes("Tôi yêu tiếng Việt.".encode())
            def run(*args):
                return subprocess.check_output([sys.executable,str(ROOT/"vim_cli.py"),*map(str,args)])
            run("keygen",keys)
            run("pack",p,a,"--signer-seed",keys/"signer.seed","--recipient-public",keys/"recipient.pub")
            opts=["--trusted-signer",keys/"signer.pub","--recipient-seed",keys/"recipient.seed"]
            hits=json.loads(run("search",p,"tieng viet",*opts))
            self.assertEqual(hits[0]["name"],a.name)
            self.assertTrue(json.loads(run("verify",p,*opts))["verified"])
            run("read",p,a.name,out,*opts)
            self.assertEqual(a.read_bytes(),out.read_bytes())
