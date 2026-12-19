# Network Guardian 2.4 — SOC Workbench

Windows portfolio prototype for asset visibility, inventory reconciliation, exposure review, security investigation and evidence reporting. Includes the responsive wxPython UI and 13-step interactive walkthrough. Use only on a network you own or have explicit permission to assess.

## Quick start (Windows)

### 1. Install

Requirements: Windows, Python 3.12, and PowerShell. Optional: Nmap with Npcap for active discovery, service assessment and vendor lookup. Download Nmap from [nmap.org](https://nmap.org/download.html).

Clone the repository and install the GUI dependencies:

```powershell
git clone https://github.com/Keaganvolkwyn/Network-Guardian.git
Set-Location Network-Guardian
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
```

Alternatively, download the repository as a ZIP and extract it into its own folder before running the setup commands.

### 2. Run the offline mock lab (recommended first)

```powershell
.\.venv\Scripts\python.exe src/gui.py --mock
```

1. Click **Run mock test**.
2. Open **Overview** to inspect the result, then **Investigations** to review the three alerts.
3. Expected: five approved assets, five observed assets, four matching MAC addresses and three alerts.

| Alert | Severity |
| --- | --- |
| New device | Medium |
| Missing device | Low |
| IP address changed | Informational |

The demo uses only fictional inventories and does not perform network collection. It checks the actual detection engine's output against the expected alerts. Mock evidence is isolated from live evidence.

For a terminal-only demonstration with the fictional CSVs:

```powershell
.\.venv\Scripts\python.exe src/main.py
```

### 3. Run the live Windows tool

```powershell
.\.venv\Scripts\python.exe src/gui.py
```

After setup, you can also double-click `Launch.cmd`.

Open **Collection settings**, select your connected adapter and click **Collect & review** to read the Windows neighbour cache. Start with passive observations; enable baseline comparison only if you have a separately verified live inventory. Review results in **Overview** and **Investigations**.

Active discovery is optional and requires Nmap. Only use active collection and service assessment on a network you own or have explicit permission to assess. The **Walkthrough** and [user guide](docs/Network-Guardian-v2.3-User-Guide.md) explain the workspaces and their limitations.

Live observations are partial and cached records can be stale. Store private evidence locally. Never publish live reports, identifiers, or inventories.

### 4. Run the automated tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

See [SIEM-WAZUH.md](SIEM-WAZUH.md) for optional SIEM integration and the [user guide](docs/Network-Guardian-v2.3-User-Guide.md) for more details. Optional NVD JSON 2.0 feeds are available from [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds); the GUI accepts a recent/modified feed up to 160 MB decompressed.

## Package provenance and validation

This is a **reassembled source distribution**, not a byte-for-byte copy of the original Windows project. The v2.4 GUI, v2 backend (`guardian_intel.py`, `workbench_core.py`, `collect_neighbors.ps1`), original 12 intelligence tests and documentation were recovered from the previously delivered files. The six initial CLI/inventory/detection/reporting modules and 17 original test cases were reconstructed from documented interfaces, observed outputs and prior test names because the exact original files reside on the developer's PC and were not available here. The offline CSV fixtures are fictional, reconstructed from the original documented exercise. No private live files or reports are included.

This distribution incorporates the later offline mock-test patch. The 29 offline unit tests, fixture comparison, mock-lab checks and Python compilation passed during publication preparation. The Windows GUI, real network collection, active assessment, monitoring, walkthrough interactions and Wazuh ingestion need Windows acceptance testing. Previous Windows results of 29/29 refer to the earlier local v2.3 project, not proof of full end-to-end validation of this distribution. If you already have the original project, preserve its original core files and tests rather than replacing them with the reconstructed versions.

## Privacy and limitations

The app writes private data and evidence to `data/` and `reports/`. Git ignore rules exclude these except fictional fixture CSVs and empty folder markers. This is not encryption and does not remove previously tracked files. Review staged files and redact screenshots before public sharing. The tool is not an enterprise scanner or SIEM; observations are partial, MAC matches are provisional, CVE matches require manual verification, and evidence hashes are local integrity checks. See the user guide for scope and operational limits.
