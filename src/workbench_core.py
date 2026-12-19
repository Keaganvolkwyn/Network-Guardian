"""Network Guardian: live Windows neighbour-table investigation dashboard."""
import csv
import hashlib
from datetime import datetime, timezone
import json
import os
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BG, PANEL, BORDER = '#0b1220', '#131f31', '#26354b'
TEXT, MUTED, ACCENT = '#e7edf6', '#a2b2c9', '#46d4b0'
SEVERITY = {'Critical': '#ff8491', 'High': '#ff9f81', 'Medium': '#f2c36c',
            'Low': '#89b8ff', 'Informational': '#a2b2c9'}
PRIORITY = {name: i for i, name in enumerate(SEVERITY)}


def run_process(args):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=45,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def get_adapters():
    result = run_process(['powershell.exe', '-NoProfile', '-Command',
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-NetAdapter | Select-Object Name,InterfaceIndex,@{Name='Status';Expression={[string]$_.Status}} | ConvertTo-Json -Compress"])
    if result.returncode or not result.stdout.strip():
        raise RuntimeError('Could not list Windows network adapters.')
    rows = json.loads(result.stdout)
    if isinstance(rows, dict):
        rows = [rows]
    return sorted(rows, key=lambda r: (r['Status'] != 'Up', r['Name']))


def run_live(index, compare):
    from discovery import load_assets
    if compare and not (ROOT / 'data/live_baseline.csv').is_file():
        raise RuntimeError('A manually verified live baseline is required. Uncheck Compare to collect only.')
    baseline_path = ROOT / 'data/live_baseline.csv'
    baseline_hash = digest(baseline_path) if compare else None
    result = run_process(['powershell.exe', '-NoProfile', '-ExecutionPolicy',
                          'RemoteSigned', '-File', str(ROOT / 'src/collect_neighbors.ps1'),
                          '-InterfaceIndex', str(index)])
    if result.returncode:
        raise RuntimeError('Collection failed or no eligible neighbours were found. Check the selected adapter.')
    observation_path = ROOT / 'data/live_observed.csv'
    context = json.loads((ROOT / 'data/live_context.json').read_text(encoding='utf-8-sig'))
    observation_hash = digest(observation_path)
    if context['observation_sha256'] != observation_hash or context['interface_index'] != index:
        raise RuntimeError('Collection metadata does not match the observation file. Collect again.')
    args = [sys.executable, str(ROOT / 'src/live_review.py')]
    if compare:
        args.append('--compare')
    result = run_process(args)
    if result.returncode:
        known = ['A verified live baseline is required.', 'Live baseline is empty.',
                 'Collect live observations first.', 'No network observations available.',
                 'Observation file is stale. Collect fresh network observations.']
        for msg in known:
            if msg in result.stderr + result.stdout:
                raise RuntimeError(msg)
        raise RuntimeError('Live review failed. Check the private CSV files and CLI locally.')
    match = re.search(r'^Report\s*:\s*(live_[0-9_]+\.json)\s*$', result.stdout, re.M)
    if not match:
        raise RuntimeError('Live review did not return a report filename.')
    path = ROOT / 'reports' / match.group(1)
    with path.open(encoding='utf-8') as file:
        report = json.load(file)
    observed = load_assets(ROOT / 'data/live_observed.csv')
    baseline = load_assets(ROOT / 'data/live_baseline.csv') if compare else {}
    if digest(observation_path) != observation_hash or (compare and digest(baseline_path) != baseline_hash):
        raise RuntimeError('Inventory changed during review. Collect again.')
    summary = report['summary']
    if len(observed) != summary['observed_assets']:
        raise RuntimeError('Observation file changed during review. Run collection again.')
    if bool(summary.get('comparison_performed')) != compare:
        raise RuntimeError('Unexpected comparison state. Run collection again.')
    # Do not infer absent assets from this partial source.
    rows = []
    states = {(r['ip'], r['mac']): r['state'] for r in context['neighbours']}
    if set(states) != {(v['ip'], v['mac']) for v in observed.values()}:
        raise RuntimeError('Neighbour context does not match the reviewed records.')
    for mac, item in sorted(observed.items(), key=lambda pair: pair[1]['ip']):
        known = baseline.get(mac)
        rows.append({**item,
                     'hostname': known['hostname'] if known else item['hostname'],
                     'owner': known['owner'] if known else item['owner'],
                     'state': states.get((item['ip'], mac), 'Unknown'),
                     'baseline_ip': known['ip'] if known else '',
                     'review': ('In baseline (MAC match)' if known else 'Not in baseline') if compare else 'Not evaluated'})
    summary = {**summary, 'approved_assets': len(baseline) if compare else None,
               'matched_assets': len(observed.keys() & baseline.keys()) if compare else None}
    snapshot = {'summary': summary, 'alerts': report['alerts'], 'assets': rows,
                'context': context, 'baseline': list(baseline.values()),
                'baseline_sha256': baseline_hash, 'source_report': path.name,
                'source_report_sha256': digest(path)}
    snapshot_path = path.with_name(path.stem + '_evidence.json')
    write_json(snapshot_path, snapshot)
    return snapshot, snapshot_path



def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def write_json(path, data):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding='utf-8')
    tmp.replace(path)

def utc_now():
    return datetime.now(timezone.utc).isoformat()


