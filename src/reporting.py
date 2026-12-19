"""Private structured evidence and spreadsheet-safe alert exports."""
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

FIELDS = ['timestamp','event','severity','ip','mac','hostname','owner','description','status']
SEVERITIES = ('Critical','High','Medium','Low','Informational')


def safe_csv_value(value):
    if not isinstance(value, str):
        return value
    if value.startswith(('\t','\r','\n')) or value.lstrip().startswith(('=','+','-','@','＝','＋','－','＠')):
        return "'" + value
    return value


def stamp():
    return datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')


def build_summary(baseline, observed, alerts):
    return {'approved_assets':len(baseline), 'observed_assets':len(observed),
            'matched_assets':len(baseline.keys() & observed.keys()),
            'new_devices':len(observed.keys() - baseline.keys()),
            'missing_devices':len(baseline.keys() - observed.keys()),
            'alerts_generated':len(alerts),
            'severity_breakdown':{s:sum(a['severity']==s for a in alerts) for s in SEVERITIES}}


def save_reports(directory, summary, alerts):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    suffix = stamp()
    csv_path, json_path = directory/f'alerts_{suffix}.csv', directory/f'report_{suffix}.json'
    with csv_path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        for item in alerts:
            writer.writerow({k:safe_csv_value(item.get(k,'')) for k in FIELDS})
    json_path.write_text(json.dumps({'summary':summary,'alerts':alerts},indent=2),encoding='utf-8')
    return csv_path, json_path
