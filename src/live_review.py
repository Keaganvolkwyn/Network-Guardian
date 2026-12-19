"""Review fresh local observations; never infer missing assets from partial data."""
import argparse
import csv
import json
import time
from pathlib import Path
from datetime import datetime, timezone
from detection import compare_assets
from discovery import load_assets
from reporting import stamp

ROOT = Path(__file__).resolve().parents[1]
MAX_AGE_SECONDS = 300


def review(root, compare=False, now=None):
    root = Path(root)
    observed_path = root/'data/live_observed.csv'
    baseline_path = root/'data/live_baseline.csv'
    if not observed_path.is_file():
        raise ValueError('Collect live observations first.')
    age = (time.time() if now is None else now) - observed_path.stat().st_mtime
    if age > MAX_AGE_SECONDS or age < -5:
        raise ValueError('Observation file is stale. Collect fresh network observations.')
    observed = load_assets(observed_path)
    if not observed:
        raise ValueError('No network observations available.')
    baseline = {}
    if compare:
        if not baseline_path.is_file():
            raise ValueError('A verified live baseline is required.')
        baseline = load_assets(baseline_path)
        if not baseline:
            raise ValueError('Live baseline is empty.')
    alerts = compare_assets(baseline, observed, live_mode=True) if compare else []
    summary = {'observed_assets':len(observed), 'approved_assets':len(baseline) if compare else None,
               'matched_assets':len(observed.keys() & baseline.keys()) if compare else None,
               'comparison_performed':bool(compare), 'visibility':'Partial',
               'data_source':'Windows neighbour table', 'observation_age_seconds':round(max(0,age),2),
               'alerts_generated':len(alerts) if compare else None}
    report = {'timestamp':datetime.now(timezone.utc).isoformat(),'summary':summary,'alerts':alerts}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compare', action='store_true', help='Assert that the local baseline was independently verified.')
    args = parser.parse_args()
    try:
        report = review(ROOT,args.compare)
        directory = ROOT/'reports'
        directory.mkdir(exist_ok=True)
        path = directory/f'live_{stamp()}.json'
        tmp = path.with_suffix('.json.tmp')
        tmp.write_text(json.dumps(report,indent=2),encoding='utf-8')
        tmp.replace(path)
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, str(exc)+'\n')
    s = report['summary']
    print('NETWORK GUARDIAN v0.3 - LIVE MODE')
    print(f"Observed devices : {s['observed_assets']}")
    print('Data source      : Windows neighbour table\nVisibility       : Partial')
    print(f"Observation age  : {s['observation_age_seconds']} seconds")
    print(f"Baseline supplied: {s['comparison_performed']}")
    print(f"Alerts generated : {s['alerts_generated']}" if args.compare else 'Alerts           : Not evaluated')
    print(f'Report           : {path.name}')

if __name__=='__main__':
    main()
