import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from detection import compare_assets
from reporting import safe_csv_value

MAC='02:00:00:00:00:01'
ASSET={'mac':MAC,'ip':'192.0.2.1','hostname':'Example','owner':'IT'}

def inventory(**changes):
    return {MAC:{**ASSET,**changes}}

class TestNetworkGuardian(unittest.TestCase):
    def events(self,baseline,observed,live=False):
        return [a['event'] for a in compare_assets(baseline,observed,live_mode=live)]
    def test_new_device(self): self.assertEqual(self.events({},inventory()),['NEW_DEVICE'])
    def test_missing_device(self): self.assertEqual(self.events(inventory(),{}),['MISSING_DEVICE'])
    def test_ip_change(self): self.assertEqual(self.events(inventory(),inventory(ip='192.0.2.2')),['IP_CHANGED'])
    def test_hostname_change(self): self.assertEqual(self.events(inventory(),inventory(hostname='Other')),['HOSTNAME_CHANGED'])
    def test_unchanged_device(self): self.assertEqual(self.events(inventory(),inventory()),[])
    def test_live_new_device(self): self.assertEqual(self.events({},inventory(),True),['NEW_DEVICE'])
    def test_live_missing_device_suppression(self): self.assertEqual(self.events(inventory(),{},True),[])
    def test_live_hostname_change_suppression(self): self.assertEqual(self.events(inventory(),inventory(hostname=''),True),[])
    def test_live_ip_change(self): self.assertEqual(self.events(inventory(),inventory(ip='192.0.2.2',hostname=''),True),['IP_CHANGED'])
    def test_normal_csv_value(self): self.assertEqual(safe_csv_value('Example'),'Example')
    def test_csv_formula_injection(self):
        for value in ('=1+1','+1','-1','@SUM(A1:A2)','\t=1','  =1'):
            with self.subTest(value=value): self.assertEqual(safe_csv_value(value),"'"+value)
