"""Compare observed assets with an independently verified inventory."""
from datetime import datetime, timezone


def create_alert(event, severity, asset, description):
    return {'timestamp': datetime.now(timezone.utc).isoformat(),
            'event': event, 'severity': severity,
            **{k: asset.get(k, '') for k in ('ip', 'mac', 'hostname', 'owner')},
            'description': description, 'status': 'Pending Review'}


def compare_assets(baseline, observed, live_mode=False):
    alerts = []
    for mac in sorted(observed.keys() - baseline.keys()):
        alerts.append(create_alert('NEW_DEVICE', 'Medium', observed[mac], 'Device not present in approved inventory.'))
    if not live_mode:
        for mac in sorted(baseline.keys() - observed.keys()):
            alerts.append(create_alert('MISSING_DEVICE', 'Low', baseline[mac], 'Approved device was not observed.'))
    for mac in sorted(baseline.keys() & observed.keys()):
        old, new = baseline[mac], observed[mac]
        item = {**new, 'hostname': new['hostname'] or old['hostname'], 'owner': new['owner'] or old['owner']}
        if old['ip'] != new['ip']:
            alerts.append(create_alert('IP_CHANGED', 'Informational', item, f"IP changed from {old['ip']} to {new['ip']}."))
        if not live_mode and old['hostname'] != new['hostname']:
            alerts.append(create_alert('HOSTNAME_CHANGED', 'Medium', item, f"Hostname changed from {old['hostname']} to {new['hostname']}."))
    return alerts


detect_discrepancies = compare_assets
