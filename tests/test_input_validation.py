import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from discovery import load_assets

HEADER='ip,mac,hostname,owner\n'
VALID='192.0.2.1,02:00:00:00:00:01,Example,IT\n'

class TestInputValidation(unittest.TestCase):
    def load(self,text):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'inventory.csv'; path.write_text(text,encoding='utf-8')
            return load_assets(path)
    def test_valid_record(self):
        self.assertEqual(self.load(HEADER+VALID)['02:00:00:00:00:01']['ip'],'192.0.2.1')
    def test_invalid_headers(self):
        with self.assertRaises(ValueError): self.load('x,mac,hostname,owner\n'+VALID)
    def test_invalid_ip(self):
        with self.assertRaises(ValueError): self.load(HEADER+VALID.replace('192.0.2.1','999.0.2.1'))
    def test_invalid_mac(self):
        with self.assertRaises(ValueError): self.load(HEADER+VALID.replace('02:00:00:00:00:01','invalid'))
    def test_missing_field(self):
        with self.assertRaises(ValueError): self.load(HEADER+'192.0.2.1,02:00:00:00:00:01,Example\n')
    def test_duplicate_mac(self):
        with self.assertRaises(ValueError): self.load(HEADER+VALID+VALID)
