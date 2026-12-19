# Network Guardian 2.3
## SOC Workbench — User guide

**Platform:** Windows · Python 3.12 · wxPython · Nmap/Npcap  
**Purpose:** Discover network assets, reconcile them against an approved inventory, assess selected service exposures and document security investigations.

Network Guardian is a portfolio prototype, not a production SIEM or comprehensive vulnerability scanner. Only collect or assess networks that you own or have explicit permission to monitor. All displayed results are derived from observations or analyst-supplied information; no demonstration data is loaded by the GUI.

> **Privacy:** This application displays and stores real network identifiers. Keep `data/live_*`, private reports, case notes and SIEM logs local. Redact IP and MAC addresses, hostnames, usernames, DNS/gateway details, software versions and vulnerability evidence before sharing screenshots or recordings.

## 1. Start the application

Open the project folder in VS Code and start a PowerShell terminal. If the virtual environment is not already active, run:

```powershell
.\.venv\Scripts\Activate.ps1
```

For a fresh installation, install the required Python package from the upgrade bundle and install Nmap with Npcap using its normal Windows installer:

```powershell
python -m pip install --only-binary=:all: -r requirements-wx.txt
python -c "import wx; print(wx.version())"
nmap --version
```

Run the automated checks and open the GUI:

```powershell
python -m unittest discover -s tests -v
python src/gui.py
```

The current project has 29 automated tests. These passed on the development Windows machine, but they do not replace end-to-end functional testing. If dependencies are already installed, simply run `python src/gui.py`.

## 2. Run your first collection

1. Open **Collection** in the sidebar, or click **Collection settings**.
2. Click **Refresh adapters**, if needed, and select an adapter marked `Up` that connects to your authorised network.
3. Initially untick **Compare verified baseline** if you have not prepared an approved inventory.
4. Click **Collect & review** to collect passive observations from the Windows IPv4 neighbour table.
5. Review the **Overview** and **Assets** pages after collection completes.

Passive collection does not perform a service scan. It may show devices your computer communicated with earlier, and it can miss devices that have not communicated with your computer. A stale cache entry is not proof that a device is currently online.

## 3. Create an approved baseline

An approved baseline records assets that an operator has independently verified as authorised. Do not automatically approve every device discovered on the network.

1. Open **Baseline** and scroll down to **Open private baseline CSV**. Alternatively open `data/live_baseline.csv` directly in a text editor.
2. Verify device identity using your router's inventory, device settings or another trusted record.
3. Add only verified assets using the following four-column CSV structure:

```csv
ip,mac,hostname,owner
```

Add one device per row, with its actual expected IP, colon-separated MAC, hostname and owner. Leave unknown optional labels empty rather than inventing them. Save as CSV (UTF-8), without changing the header. The file must have at least one valid record to run comparison; duplicate MACs and malformed records are rejected.

4. Return to **Collection**, tick **Compare verified baseline** and run **Collect & review** again.
5. Open **Investigations** to inspect any discrepancies.

**Important:** The Baseline page shows the inventory associated with the selected evidence snapshot. A new collection with comparison enabled is needed to reflect edits. A MAC match is provisional, because MAC addresses can be changed or randomised.

## 4. Run an authorised active assessment

Active discovery sends network probes. Only proceed if every target in the selected scope is authorised.

1. Open **Collection** and select your active, authorised adapter.
2. Click **Use adapter scope**. Review the suggested CIDR and narrow it to your permitted scope if necessary. The tool accepts a connected private IPv4 subnet of `/24` or narrower.
3. Click **NVD feed…** and select `data/nvdcve-2.0-modified.json` if you want CVE candidate matching. The file chooser also supports gzip feeds. A feed is optional for basic exposure checks.
4. Enable **Compare verified baseline** if your baseline is ready.
5. Tick **TCP services + assessment**.
6. Optionally tick **Write private SIEM JSONL events**.
7. Click **Active discovery** and review the confirmation dialog. Confirm only when the entire scope is authorised.
8. When collection completes, review **Overview**, **Assets**, **Services**, **Assessment** and **Investigations**.

The application discovers responsive IPv4 addresses and can assess 25 selected TCP ports on up to 32 responsive hosts. It skips service assessment if there are more than 32 responsive targets or none at all. Discovery and service scans have bounded timeouts. The application also performs a passive neighbour-table collection as part of the run. No exploit scripts are used.

The modified NVD feed contains recently modified CVEs, not the full vulnerability database. The implementation matches exact-version CPE candidates and does not evaluate full product applicability or version ranges. A finding is a review lead, not a confirmed vulnerability. No findings does not establish that the network is secure.

## 5. Navigate the workspaces

| Workspace | What to do |
| --- | --- |
| Overview | Check collection time, scope, adapter, observed assets, responsive IPs, alert severity and assessment status. |
| Collection | Configure the adapter, permitted scope, assessment, feed, monitoring and SIEM output. |
| Assets | Search or sort observed devices; select a row to inspect the evidence and analyst context. |
| Investigations | Select an asset alert, assign an analyst, document evidence and save a case update. |
| Services | Review observed open TCP ports, service names, products, versions, detection method, confidence and CPE evidence. |
| Assessment | Select an exposure or CVE candidate to review evidence and recommended next steps. |
| Topology | Visualise observed IPs grouped by the inferred shared network segment. |
| Baseline | Review the approved inventory used for the displayed snapshot; open the private CSV to edit the next baseline. |
| Evidence | Browse saved snapshots, load previous evidence, export alert CSVs and open the reports folder. |
| SIEM | View the local JSONL path and instructions for configuring an external log collector. |

The Overview's **Observed assets** metric reflects the passive inventory count. **Responsive IPs** reflects the active discovery count. The Assets table can include additional active observations, so these numbers may differ. A dash means a metric was not evaluated, whereas a zero means the evaluated operation produced no results.

## 6. Investigate an alert like a SOC analyst

1. Open **Investigations** and select an alert.
2. Read the timestamp, detection type, severity, device identifiers and supporting description.
3. Set the case status to **Investigating**, enter the assigned analyst, and record your initial evidence and next steps.
4. Click **Save case update**.
5. Verify the device against trusted inventory or router records. Consider legitimate DHCP changes, randomised MACs and incomplete visibility before making a decision.
6. Select the alert again, update the notes and set the appropriate status: **Escalated**, **Closed - authorised**, **Closed - false positive**, or **Closed - confirmed incident**. Use the last status only when independent evidence supports a confirmed incident.
7. Save the case update again.

Example investigation note (illustrative wording, not a claim about a real device):

> Device absent from approved inventory. Identity and ownership remain unverified. Reviewed collection timestamp and available inventory records. Request confirmation from the network owner before determining whether escalation is required.

Case updates are stored separately from original evidence and are associated with the selected collection snapshot, rather than globally deduplicated incidents across runs. Reload that snapshot in **Evidence** to review its saved case history.

### Enrich an asset

In **Assets**, select a device and click **Edit analyst asset context**. Record verified manufacturer/model, device type, operating system, department, criticality, EDR status, vulnerability status and evidence/notes as available. This context is manually supplied and stored against the selected evidence snapshot; it is not independent automated fingerprinting.

## 7. Interpret services, findings and topology

- **Services:** An open port was observed from the assessment vantage point. Service names inferred from port numbers and detected version banners are not guaranteed to be correct. Check detection method and confidence.
- **Assessment:** Exposure rules identify services worth reviewing; CVE candidates require independent verification of the installed version, configuration, patch state and vendor advisory. Do not mark an asset compromised solely because a service is exposed.
- **Topology:** The graph represents inferred logical grouping of observed addresses. It does not establish physical switch connections, routes or traffic flows. Cached neighbours may be stale.

## 8. Monitor network changes

1. Open **Collection**, select your authorised adapter and enable baseline comparison if appropriate.
2. Set **Passive interval (min)** (1–60 minutes; the default is 5).
3. Enable **Write private SIEM JSONL events** if you want local event records.
4. Click **Start monitoring** and confirm the scope.
5. The application performs an initial passive collection and subsequent periodic passive collections while the window remains open. Review the new snapshots and alerts.
6. Click **Stop monitoring** when finished. An in-progress collection may finish before the application closes.

Monitoring does not repeat active service scans. Repeated observations may generate repeated alerts; these are not automatically deduplicated incidents. If adapter IP/gateway configuration changes, monitoring is designed to stop and request fresh authorisation.

## 9. Review and export evidence

1. Stop monitoring and finish any running collection.
2. Open **Evidence**, click **Refresh archive**, select a snapshot and click **Load selected**.
3. Inspect the historical collection. The app compares the SHA-256 hash against its saved `.sha256` sidecar when present, and rejects mismatches. Older snapshots without a sidecar are marked as legacy evidence.
4. Click **Export alerts CSV** to export alerts and associated analyst notes for the selected snapshot.
5. Click **Open reports folder** to access JSON evidence, hashes and exports locally.

A local hash detects changes relative to the saved hash; it is not a signed chain of custody or protection against someone modifying both the evidence and its hash. Loading historical evidence is not a fresh scan.

## 10. Enable SIEM event output

1. Tick **Write private SIEM JSONL events** in **Collection** before collecting.
2. Perform a live collection.
3. Open **SIEM** and click **Open SIEM log if present**. Verify that the local file `reports/guardian_events.jsonl` contains new JSON Lines records.
4. For Wazuh, install and enrol an authorised agent with a running manager, then follow the included `SIEM-WAZUH.md` guide. Copy the exact local log path from the GUI into the agent's existing `<ossec_config>` configuration:

```xml
<localfile>
  <location>C:\Path\To\Day-01-Network-Guardian\reports\guardian_events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

Restart the agent using your installation's documented procedure, collect new evidence and verify the events at the manager. Do not replace the entire configuration. The app itself does not transmit data to Wazuh. Local JSONL output alone is not proof of end-to-end SIEM ingestion.

## 11. Troubleshooting

| Symptom | What to check |
| --- | --- |
| `No module named wx` | Activate the project virtual environment and install the wxPython requirement. |
| Nmap not found | Check `nmap --version`; reopen VS Code after installation to refresh PATH. |
| Adapter disconnected | Refresh adapters and select one marked `Up` on the authorised network. |
| No eligible neighbours | Confirm the adapter is connected; the cache may not contain usable observations. Do not interpret this as an empty network. |
| Baseline error | Check `data/live_baseline.csv` exists and has the correct header and valid, verified records, or disable comparison for collection only. |
| Services page empty | Confirm active discovery was used, TCP services were enabled and assessment was not skipped; check the scan note in Overview. |
| Assessment page empty | Check whether assessment ran, whether a feed was loaded for CVE matching and whether relevant services were observed. |
| SIEM log absent | Enable JSONL output before collection; review the SIEM status in Overview. |
| Collection fails | Read the error, correct the configuration and collect again. Previously displayed evidence is historical, not a new successful scan. |
| Controls disabled | A collection may be in progress or monitoring may be active. Finish collection or stop monitoring before changing settings. |

## 12. Publication and acceptance checklist

- [ ] Verify dependencies and all 29 automated tests.
- [ ] Confirm passive collection, active discovery and service assessment separately.
- [ ] Verify baseline comparison and document a real alert investigation where available.
- [ ] Verify saved analyst context, case updates and evidence loading.
- [ ] Test periodic passive monitoring and local SIEM event output.
- [ ] Validate Wazuh ingestion separately if a manager is available.
- [ ] Verify that private data and reports are not staged for GitHub.
- [ ] Redact real identifiers and sensitive findings from all public screenshots and Loom footage.
- [ ] Document incomplete tests, limits of visibility and any features not yet verified on Windows.

```powershell
git check-ignore data/live_observed.csv data/live_baseline.csv data/live_context.json data/nvdcve-2.0-modified.json reports/guardian_events.jsonl
git status --short --untracked-files=all
git diff --cached --name-only
```

Ignore rules are not encryption and do not remove previously tracked files. Inspect staged contents and ensure no private evidence is present before publication.

**Validation status:** This guide is based on the supplied v2.3 GUI and v2 backend source, plus the Windows results provided: 29 passing tests, passive asset collection, vendor lookup and visible evidence/topology workspaces. Active assessment, monitoring, case persistence, hash-tampering rejection and full Wazuh ingestion still need end-to-end validation on the user's installation. No scan results are invented here.
