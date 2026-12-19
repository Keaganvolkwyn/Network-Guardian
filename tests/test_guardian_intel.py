"""Offline tests; fixtures are fictional and never used by the application."""
import ipaddress
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import guardian_intel as g

XML = b'''<nmaprun><host><status state="up" reason="arp-response"/><address addr="192.168.1.2" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac"/><ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="test" version="1.0" method="probed" conf="10"><cpe>cpe:/a:example:product:1.0</cpe></service></port><port protocol="tcp" portid="80"><state state="filtered"/></port></ports></host><host><status state="up"/><address addr="192.168.2.2" addrtype="ipv4"/></host><runstats><finished exit="success"/></runstats></nmaprun>'''

class IntelTests(unittest.TestCase):
    def test_valid_scope(self):
        self.assertEqual(str(g.validate_scope('192.168.1.0/24',['192.168.1.9/24'])),'192.168.1.0/24')
    def test_public_scope_rejected(self):
        with self.assertRaises(ValueError): g.validate_scope('8.8.8.0/24',['8.8.8.1/24'])
    def test_off_link_rejected(self):
        with self.assertRaises(ValueError): g.validate_scope('192.168.2.0/24',['192.168.1.9/24'])
    def test_large_scope_rejected(self):
        with self.assertRaises(ValueError): g.validate_scope('192.168.0.0/16',['192.168.1.9/16'])
    def test_injection_rejected(self):
        with self.assertRaises(ValueError): g.validate_scope('192.168.1.0/24 --script=x',['192.168.1.9/24'])
    def test_vendor(self):
        self.assertEqual(g.vendor_for('00:11:22:33:44:55',{'001122':'Example'}),'Example')
        self.assertIn('Locally administered',g.vendor_for('02:11:22:33:44:55',{'021122':'Example'}))
        self.assertEqual(g.vendor_for('',{}),'Unknown (no MAC)')
    def test_xml_parse(self):
        hosts,services=g.parse_nmap(XML,ipaddress.ip_network('192.168.1.0/24'))
        self.assertEqual(len(hosts),1); self.assertEqual(len(services),1); self.assertEqual(services[0]['port'],23)
        self.assertEqual(services[0]['version'],'1.0')
    def test_incomplete_xml_rejected(self):
        with self.assertRaises(ValueError): g.parse_nmap(b'<nmaprun/>',ipaddress.ip_network('192.168.1.0/24'))
    def test_exposure(self):
        _,services=g.parse_nmap(XML,ipaddress.ip_network('192.168.1.0/24'))
        findings=g.exposure_findings(services)
        self.assertEqual(findings[0]['status'],'Needs verification')
    def test_no_feed(self):
        self.assertEqual(g.cve_candidates([],None)[0],[])
    def test_cve_candidates(self):
        _,services=g.parse_nmap(XML,ipaddress.ip_network('192.168.1.0/24'))
        def record(id,criteria,**kwargs):
            return {'cve':{'id':id,'configurations':[{'nodes':[{'cpeMatch':[{'vulnerable':True,'criteria':criteria,**kwargs}]}]}]}}
        data={'vulnerabilities':[record('TEST-EXACT','cpe:2.3:a:example:product:1.0:*:*:*:*:*:*:*'),record('TEST-RANGE','cpe:2.3:a:example:product:1.0:*:*:*:*:*:*:*',versionEndExcluding='2.0'),record('TEST-NONMATCH','cpe:2.3:a:example:product:2.0:*:*:*:*:*:*:*')]}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'feed.json'; path.write_text(json.dumps(data))
            candidates,meta=g.cve_candidates(services,path)
        self.assertEqual([x['title'] for x in candidates],['TEST-EXACT']); self.assertEqual(candidates[0]['status'],'Unconfirmed candidate')
    def test_siem_log(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); (root/'reports').mkdir()
            snapshot={'summary':{'observed_assets':1},'alerts':[{'severity':'Medium','event':'NEW_DEVICE','ip':'192.0.2.1','mac':'02:00:00:00:00:01','description':'Test'}]}
            with patch.object(g,'ROOT',root): path=g.append_siem(snapshot,root/'reports/test.json')
            rows=[json.loads(x) for x in path.read_text().splitlines()]
            self.assertEqual([r['event_type'] for r in rows],['collection','asset_alert'])

if __name__=='__main__': unittest.main()
