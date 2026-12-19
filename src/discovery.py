"""Read and validate four-column asset inventories."""
import csv
import ipaddress
import re
from pathlib import Path

FIELDS = ['ip', 'mac', 'hostname', 'owner']


def load_assets(path):
    assets = {}
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError('Invalid CSV headers; expected ip,mac,hostname,owner.')
        for row in reader:
            if None in row or any(row.get(k) is None for k in FIELDS):
                raise ValueError(f'Invalid field count on row {reader.line_num}.')
            item = {k: row[k].strip() for k in FIELDS}
            try:
                item['ip'] = str(ipaddress.IPv4Address(item['ip']))
            except ValueError as exc:
                raise ValueError(f'Invalid IPv4 address on row {reader.line_num}.') from exc
            mac = item['mac'].lower()
            if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
                raise ValueError(f'Invalid MAC address on row {reader.line_num}.')
            if mac in assets:
                raise ValueError(f'Duplicate MAC on row {reader.line_num}.')
            item['mac'] = mac
            assets[mac] = item
    return assets
