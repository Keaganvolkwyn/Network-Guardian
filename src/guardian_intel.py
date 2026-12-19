"""Live-only enrichment and authorised local-network assessment."""
import csv
import gzip
import ipaddress
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from workbench_core import ROOT, run_live, run_process, write_json, digest, utc_now

PORTS = '21,22,23,25,53,80,110,135,139,143,443,445,465,587,993,995,1433,3306,3389,5432,5900,6379,8080,8443,9200'
PRIVATE = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
MAX_SERVICE_HOSTS = 32


def validate_scope(text, adapter_addresses):
    """Accept one canonical, on-link RFC1918 IPv4 network, at most 256 addresses."""
    try:
        network = ipaddress.IPv4Network(text.strip(), strict=True)
    except ValueError as exc:
        raise ValueError('Enter a canonical IPv4 CIDR (e.g. 192.168.1.0/24).') from exc
    if network.prefixlen < 24 or not any(network.subnet_of(p) for p in PRIVATE):
        raise ValueError('Scope must be a private RFC1918 network, /24 or narrower.')
    if not any(network.subnet_of(ipaddress.IPv4Interface(a).network) for a in adapter_addresses):
        raise ValueError('Scope is not within the selected adapter’s connected IPv4 network.')
    return network


def adapter_info(index):
    index = int(index)
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
              f"$a=Get-NetAdapter -InterfaceIndex {index} -ErrorAction Stop; "
              f"$c=Get-NetIPConfiguration -InterfaceIndex {index} -ErrorAction Stop; "
              "[ordered]@{status=[string]$a.Status; ips=@($c.IPv4Address | ForEach-Object {\"$($_.IPAddress)/$($_.PrefixLength)\"}); gateways=@($c.IPv4DefaultGateway | ForEach-Object {$_.NextHop})} | ConvertTo-Json -Compress")
    r = run_process(['powershell.exe','-NoProfile','-Command',script])
    if r.returncode or not r.stdout.strip():
        raise RuntimeError('Cannot read selected adapter configuration.')
    info = json.loads(r.stdout)
    if info['status'] != 'Up':
        raise RuntimeError('Selected adapter is disconnected.')
    return info


def find_nmap():
    candidates = [shutil.which('nmap')]
    for env in ('ProgramFiles(x86)', 'ProgramFiles'):
        if os.environ.get(env):
            candidates.append(str(Path(os.environ[env]) / 'Nmap/nmap.exe'))
    for path in candidates:
        if path and Path(path).is_file():
            return Path(path)
    return None


def load_vendors(path):
    vendors = {}
    if path and path.is_file():
        for line in path.read_text(encoding='utf-8',errors='replace').splitlines():
            match = re.match(r'^([0-9A-Fa-f]{6,10})\s+(.+)$',line)
            if match:
                vendors[match.group(1).upper()] = match.group(2).strip()
    return vendors


def vendor_for(mac, vendors):
    if not mac:
        return 'Unknown (no MAC)'
    raw = mac.replace(':','').replace('-','').upper()
    if not re.fullmatch(r'[0-9A-F]{12}',raw):
        return 'Unknown (invalid MAC)'
    if int(raw[:2],16) & 2:
        return 'Locally administered / randomised possible'
    for n in (10,9,8,7,6):
        if raw[:n] in vendors:
            return vendors[raw[:n]]
    return 'Unknown (prefix not in local database)'


def parse_nmap(xml, network):
    root = ET.fromstring(xml)
    finished = root.find('runstats/finished')
    if root.tag != 'nmaprun' or finished is None or finished.get('exit') != 'success':
        raise ValueError('Nmap did not return a completed successful scan.')
    hosts, services = [], []
    for h in root.findall('host'):
        status = h.find('status')
        if status is None or status.get('state') != 'up':
            continue
        addresses = {a.get('addrtype'):a for a in h.findall('address')}
        ip = addresses.get('ipv4')
        if ip is None or ipaddress.IPv4Address(ip.get('addr')) not in network:
            continue
        address = ip.get('addr')
        mac = addresses.get('mac')
        host = {'ip':address,'mac':mac.get('addr','').lower() if mac is not None else '',
                'vendor':mac.get('vendor','') if mac is not None else '',
                'reason':status.get('reason','unknown')}
        hosts.append(host)
        for p in h.findall('ports/port'):
            state = p.find('state')
            if state is None or state.get('state') != 'open':
                continue
            svc = p.find('service')
            attrs = svc.attrib if svc is not None else {}
            services.append({'ip':address,'protocol':p.get('protocol','tcp'),
                'port':int(p.get('portid')), 'state':'open',
                'service':attrs.get('name','unknown'), 'product':attrs.get('product',''),
                'version':attrs.get('version',''), 'extra':attrs.get('extrainfo',''),
                'method':attrs.get('method','unknown'),'confidence':attrs.get('conf',''),
                'tunnel':attrs.get('tunnel',''), 'cpes':[c.text for c in svc.findall('cpe') if c.text] if svc is not None else []})
    return hosts, services


def nmap_scan(exe, arguments, network, timeout):
    # arguments constructed only from validated CIDR or validated discovered addresses.
    result = subprocess.run([str(exe), '-n', '-oX', '-', *arguments],cwd=ROOT,
        capture_output=True,timeout=timeout,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:
        raise RuntimeError('Nmap did not complete. Check Npcap, permissions and authorised scope locally.')
    return parse_nmap(result.stdout,network)


EXPOSURE_RULES = {
    'telnet': ('High','Telnet exposure','Verify whether cleartext remote administration is permitted; prefer SSH.'),
    'ftp': ('Medium','FTP exposure','Verify encryption and authentication policy; prefer SFTP or approved FTPS.'),
    'smb': ('Medium','SMB reachable','Check intended segment, access controls, patching and SMB configuration.'),
    'ms-wbt-server': ('Medium','RDP reachable','Verify access restrictions, NLA, MFA or approved gateway and patching.'),
    'redis': ('Medium','Redis reachable','Verify authentication, TLS and network access restrictions.'),
    'vnc': ('Medium','VNC reachable','Verify encryption, authentication and management-network restrictions.'),
    'mysql': ('Low','Database service reachable','Verify approved network exposure and authentication.'),
    'postgresql': ('Low','Database service reachable','Verify approved network exposure and authentication.'),
    'ms-sql-s': ('Low','Database service reachable','Verify approved network exposure and authentication.'),
}
PORT_RULES = {21:'ftp',23:'telnet',445:'smb',3389:'ms-wbt-server',6379:'redis',5900:'vnc',3306:'mysql',5432:'postgresql',1433:'ms-sql-s'}


def exposure_findings(services):
    out = []
    for s in services:
        name = s['service'].lower()
        key = name if name in EXPOSURE_RULES else PORT_RULES.get(s['port']) if s['method'] != 'probed' else None
        if not key:
            continue
        if s.get('tunnel') == 'ssl' and key in ('ftp','telnet'):
            continue
        level,title,action = EXPOSURE_RULES[key]
        out.append({'ip':s['ip'],'port':s['port'],'severity':level,'type':'Exposure review',
                    'title':title,'evidence':f"Open TCP port; Nmap service {name}; method {s['method']}",
                    'action':action,'status':'Needs verification'})
    return out


def cpe_key(value):
    # Strict limited exact-version candidate matching, not a CPE applicability evaluator.
    if value.startswith('cpe:/'):
        parts = value[5:].split(':')
    elif value.startswith('cpe:2.3:'):
        parts = value[8:].split(':')
    else:
        return None
    if len(parts) < 4 or any(not re.fullmatch(r'[a-zA-Z0-9_.+\-]+', x) or x == '-' for x in parts[:4]):
        return None
    return tuple(x.casefold() for x in parts[:4])


def cve_candidates(services, feed_path):
    if not feed_path:
        return [], {'feed':'Not configured','coverage':'No CVE matching performed'}
    path = Path(feed_path)
    opener = gzip.open if path.suffix.lower() == '.gz' else open
    # Limit decompressed input size; feed stays local.
    with opener(path,'rb') as f:
        raw = f.read(160_000_001)
    if len(raw)>160_000_000:
        raise ValueError('NVD feed exceeds 160 MB decompressed. Use recent/modified or smaller feed.')
    doc = json.loads(raw)
    if not isinstance(doc.get('vulnerabilities'),list):
        raise ValueError('Expected NVD CVE JSON 2.0 feed.')
    targets = {}
    for s in services:
        if s['method'] != 'probed':
            continue
        for cpe in s['cpes']:
            key = cpe_key(cpe)
            if key:
                targets.setdefault(key,[]).append(s)
    out, seen = [],set()
    for record in doc['vulnerabilities']:
        cve = record.get('cve',{})
        if cve.get('vulnStatus') == 'Rejected':
            continue
        for config in cve.get('configurations',[]):
            for node in config.get('nodes',[]):
                if node.get('negate') or config.get('negate'):
                    continue
                for match in node.get('cpeMatch',[]):
                    if not match.get('vulnerable') or any(k.startswith('versionStart') or k.startswith('versionEnd') for k in match):
                        continue
                    key = cpe_key(match.get('criteria',''))
                    for service in targets.get(key,[]):
                        identity = (service['ip'],service['port'],cve.get('id'))
                        if identity in seen:
                            continue
                        seen.add(identity)
                        out.append({'ip':service['ip'],'port':service['port'],'severity':'Unrated',
                            'type':'CVE candidate','title':cve.get('id','Unknown CVE'),
                            'evidence':match.get('criteria',''),
                            'action':'Verify complete NVD applicability, installed version, patch/backport and vendor advisory. No exploitation performed.',
                            'status':'Unconfirmed candidate'})
    return out, {'feed':path.name,'feed_timestamp':doc.get('timestamp','Unknown'),
        'feed_sha256':digest(path),'coverage':'Exact version CPE candidates only; ranges and full applicability not evaluated'}


def append_siem(snapshot, path):
    dest = ROOT / 'reports/guardian_events.jsonl'
    run_id = path.stem
    def event(kind, payload):
        return {'integration':'network_guardian','event_type':kind,'run_id':run_id,'timestamp':utc_now(), **payload}
    records = [event('collection',{'observed_assets':snapshot['summary']['observed_assets'],
        'active_hosts':len(snapshot.get('active_hosts',[])), 'services':len(snapshot.get('services',[])),
        'findings':len(snapshot.get('findings',[])), 'visibility':'Partial'})]
    records.extend(event('asset_alert',{'severity':a['severity'],'rule':a['event'],'ip':a['ip'],'mac':a['mac'],'description':a['description']}) for a in snapshot['alerts'])
    records.extend(event('assessment',{'severity':a['severity'],'rule':a['type'],'ip':a['ip'],'port':a['port'],'description':a['title']}) for a in snapshot.get('findings',[]))
    with dest.open('a',encoding='utf-8') as f:
        for record in records:
            f.write(json.dumps(record,ensure_ascii=True)+'\n')
    return dest


def collect(index, compare, scope=None, scan_services=False, feed_path=None, siem=False):
    exe = find_nmap()
    vendor_path = exe.parent/'nmap-mac-prefixes' if exe else None
    vendors = load_vendors(vendor_path)
    active_hosts, services = [],[]
    service_assessed = False
    active_started = None
    active_finished = None
    scan_note = 'Passive neighbour-table collection only.'
    if scope:
        if not exe:
            raise RuntimeError('Install Nmap with Npcap first; Nmap executable not found.')
        network = validate_scope(scope,adapter_info(index)['ips'])
        active_started = utc_now()
        active_hosts,_ = nmap_scan(exe,['-sn','--max-retries','1',str(network)],network,120)
        scan_note = f'Active discovery completed: {len(active_hosts)} responsive IPv4 addresses.'
        if scan_services and active_hosts:
            targets = sorted({h['ip'] for h in active_hosts},key=ipaddress.IPv4Address)
            if len(targets)>MAX_SERVICE_HOSTS:
                scan_note += ' Service scan skipped: narrow scope to at most 32 responsive hosts.'
            else:
                _,services = nmap_scan(exe,['-sT','-sV','--version-light','-Pn','--max-retries','1',
                    '--host-timeout','60s','-p',PORTS,*targets],network,300)
                service_assessed = True
                scan_note += ' Selected TCP ports assessed; filtered/unresponsive services may be missed.'
        elif scan_services:
            scan_note += ' Service scan skipped: no responsive targets.'
        active_finished = utc_now()
    snapshot,path = run_live(index,compare)
    # Nmap results are separate observations; only correlate same MAC, do not infer trust by IP.
    for a in snapshot['assets']:
        a['vendor'] = vendor_for(a['mac'],vendors)
        a['source'] = 'Windows neighbour table'
    existing = {a['mac'] for a in snapshot['assets']}
    baseline = {a['mac']:a for a in snapshot['baseline']}
    from detection import create_alert
    for h in active_hosts:
        mac = h['mac']
        h['vendor'] = vendor_for(mac,vendors) if mac else 'Unknown (no MAC)'
        if mac and any(a['mac']==mac and a['ip']==h['ip'] for a in snapshot['assets']):
            continue
        known = baseline.get(mac) if mac else None
        item = {'ip':h['ip'],'mac':mac,'hostname':known['hostname'] if known else '',
                'owner':known['owner'] if known else 'Unassigned','vendor':h['vendor'],
                'state':'Responsive (Nmap)','source':'Nmap discovery','baseline_ip':known['ip'] if known else '',
                'review':('MAC unavailable; not evaluated' if not mac else 'In baseline (MAC match)' if known else 'Not in baseline') if compare else 'Not evaluated'}
        snapshot['assets'].append(item)
        if mac:
            existing.add(mac)
            if compare and not known:
                if not any(a['event']=='NEW_DEVICE' and a['mac']==mac for a in snapshot['alerts']):
                    snapshot['alerts'].append(create_alert('NEW_DEVICE','Medium',item,'Responsive MAC absent from verified inventory.'))
            elif compare and known and known['ip']!=item['ip']:
                if not any(a['event']=='IP_CHANGED' and a['mac']==mac and a['ip']==item['ip'] for a in snapshot['alerts']):
                    snapshot['alerts'].append(create_alert('IP_CHANGED','Informational',item,'Observed IP differs from verified baseline.'))
    candidates,feed = cve_candidates(services,feed_path) if service_assessed else ([],{'feed':'Not evaluated in this collection'})
    snapshot.update({'active_hosts':active_hosts,'services':services,'findings':exposure_findings(services)+candidates,
                     'assessment':feed,'scan_note':scan_note,'scope':scope,'service_assessed':service_assessed,
                     'active_started_at':active_started,'active_finished_at':active_finished,'service_ports':PORTS if service_assessed else None,'vendor_database':str(vendor_path.name) if vendors else 'Unavailable',
                     'siem_enabled':bool(siem),'schema_version':2})
    # Preserve passive summary counts, add distinct evidence counts instead of double-counting observations.
    snapshot['summary']['alerts_generated'] = len(snapshot['alerts']) if compare else None
    snapshot['summary']['active_responsive_hosts'] = len(active_hosts)
    snapshot['summary']['asset_rows'] = len(snapshot['assets'])
    write_json(path,snapshot)
    if siem:
        try:
            append_siem(snapshot,path)
            snapshot['siem_status'] = 'Events appended locally; ingestion not verified'
        except OSError:
            snapshot['siem_status'] = 'Local log append failed; evidence preserved'
        write_json(path,snapshot)
    path.with_suffix('.sha256').write_text(digest(path)+'\n',encoding='ascii')
    return snapshot,path
