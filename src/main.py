"""Offline regression exercise using fictional documentation-address inventories."""
from pathlib import Path
from inventory import load_inventories
from detection import compare_assets
from reporting import build_summary, save_reports


def main():
    root=Path(__file__).resolve().parents[1]
    baseline,observed=load_inventories(root)
    alerts=compare_assets(baseline,observed)
    summary=build_summary(baseline,observed,alerts)
    print('NETWORK GUARDIAN — OFFLINE FIXTURE CHECK (NOT LIVE DATA)')
    for k,v in summary.items():
        print(f'{k}: {v}')
    for alert in alerts:
        print(alert['severity'],alert['event'],alert['description'])
    for path in save_reports(root/'reports',summary,alerts):
        print(path.relative_to(root))

if __name__=='__main__':
    main()
