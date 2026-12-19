"""Fictional inventory exercise; no network or live file access."""
from collections import Counter
from datetime import datetime, timezone
from importlib import import_module


def fixtures():
    rows = [(10,1,'WORKSTATION-01','Finance'),(11,2,'WORKSTATION-02','HR'),
            (12,3,'FILE-SERVER','IT'),(13,4,'PRINTER-01','Administration'),
            (14,5,'WORKSTATION-03','Sales')]
    def asset(ip, ident, hostname, owner):
        return dict(ip=f'192.0.2.{ip}',mac=f'02:00:00:00:00:{ident:02x}',hostname=hostname,owner=owner)
    before = [asset(*r) for r in rows]
    after = [asset(*rows[0]),asset(21,2,'WORKSTATION-02','HR'),asset(*rows[2]),
             asset(*rows[4]),asset(50,153,'UNKNOWN','Unassigned')]
    return ({r['mac']:r for r in before}, {r['mac']:r for r in after})


EXPECTED = Counter({('NEW_DEVICE','Medium','192.0.2.50'):1,
                    ('MISSING_DEVICE','Low','192.0.2.13'):1,
                    ('IP_CHANGED','Informational','192.0.2.21'):1})


def run_mock(compare=None):
    """Run the real offline detection engine, not predetermined alert records."""
    if compare is None:
        engine = import_module('detection')
        compare = getattr(engine,'compare_assets',None) or getattr(engine,'detect_discrepancies',None)
        if not callable(compare):
            raise RuntimeError('Offline detection API not found. Use the v2.4 distribution or check detection.py.')
    baseline, observed = fixtures()
    # Default offline mode: missing and hostname rules are supported in a complete fixture.
    alerts = list(compare(baseline, observed))
    actual = Counter((a['event'],a['severity'],a['ip']) for a in alerts)
    assets=[]
    for mac,a in observed.items():
        previous=baseline.get(mac)
        assets.append({**a,'review':'In baseline (MAC match)' if previous else 'Not in baseline',
                       'vendor':'Fictional / not looked up','state':'Mock observation',
                       'source':'Fictional fixture','baseline_ip':previous['ip'] if previous else ''})
    return dict(mode='mock',disclaimer='Controlled lab • illustrative ticket • fictional data; not a real incident',
                timestamp=datetime.now(timezone.utc).isoformat(),
                summary=dict(approved_assets=len(baseline),observed_assets=len(observed),
                             matched_assets=len(baseline.keys() & observed.keys()),
                             new_devices=len(observed.keys()-baseline.keys()),
                             missing_devices=len(baseline.keys()-observed.keys()),
                             alerts_generated=len(alerts),expected_checks=3,
                             matched_checks=sum((actual & EXPECTED).values()),passed=actual==EXPECTED),
                baseline=list(baseline.values()),assets=assets,alerts=alerts,
                context=dict(data_source='Complete fictional comparison fixture; no network collection'),
                services=[],findings=[])
