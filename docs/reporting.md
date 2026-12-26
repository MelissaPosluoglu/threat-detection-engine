# Incident reporting and PDF export

## Purpose and scope

A report is a portable point-in-time summary of a single stored case. It supports human review, handover and documentation, not automated remediation or forensic chain of custody. Its title, severity, status, alerts, entities and evidence are drawn from the existing analysis; ATT&CK descriptions are potential technique mappings, not confirmation of malicious behavior.

## Dashboard

1. Install the dashboard and development dependencies with `python -m pip install -e ".[dev,dashboard]"`.
2. Run the existing Streamlit dashboard, select a stored dataset and open **Incidents**.
3. Select a case, expand **Export incident report (PDF)** and click **Prepare PDF report**.
4. Click **Download incident report**. The generated UTC timestamp identifies the snapshot. Prepare again to refresh it.

The report does not require the local status-editing flag. Imported data are only available through the existing dataset selection policy. A download is an explicit user action.

## CLI

From the repository root:

```powershell
python -m pip install -e ".[reporting]"
python -m threat_detection_engine.reporting --list
python -m threat_detection_engine.reporting --incident "<INCIDENT-ID>" --output data/local/reports/incident.pdf
```

Replace the placeholder with a full generated case identifier. The default database is `data/local/threat_detection_engine.db`. Use `--database <path>` to select another local database and optionally provide `--dataset-label` to distinguish its origin. An existing output file is not overwritten. Choose a new filename; report files under `data/local/` are ignored by Git.

## Document contents

| Section | Contents |
|---|---|
| Report header | Full case identifier, source dataset label, generated UTC timestamp |
| Case summary | Current severity and status at export, observation interval, affected accounts, IP addresses, hosts, outcome counts |
| Related detections | Rule and alert identifiers, severity, intervals, descriptions, linked event IDs |
| Potential MITRE ATT&CK | Existing unique technique mappings and rationale |
| Evidence timeline | All events included by the linked-case snapshot, ordered by UTC timestamp and event ID |
| Recorded status history | Existing transitions and timestamps, in recorded order |
| Interpretation | Analyst validation and limitations; no automatic conclusions about compromise or remediation |

## Implementation and safety boundary

- `storage.load_incident_snapshot()` uses a single SQLite read transaction and a read-only URI; no missing database is created. The existing reconstruction functions and history query are reused.
- `reporting.build_incident_report()` validates and sorts the linked objects, checks the recorded status chain, and produces immutable report data. Reports do not change state, generate new detections, or modify operational thresholds.
- `reporting.render_incident_pdf()` produces bytes in memory with ReportLab using paginated tables, repeated table headers and UTC timestamps. The exporter escapes markup and renders unsupported font characters and control codes as textual Unicode escapes. This is a readable summary rather than a byte-identical copy of the input.
- `dashboard_reporting.py` binds prepared bytes to the dataset ID, selected case and displayed status in the current Streamlit session. Leaving the case context, reloading or a failed regeneration clears the prepared file. A prepared report is intentionally a timestamped snapshot, not an automatically refreshed live report.
- Data are not anonymized. Do not publish reports from imported logs. Downloaded files are not protected by the application; users must apply appropriate access and retention controls. No server-side file is created by the dashboard.
- The exporter explicitly rejects oversized reports (over 5,000 linked events, 4,096 escaped characters in a rendered field or 350,000 escaped text characters across a report), inconsistent status histories, or layout failures rather than silently truncating evidence. Very large cases may require a separate machine-readable export in the future.

## Verification

Run the 17 reporting cases with:

```powershell
python -m pytest tests/test_reporting.py -v
```

For the synthetic demo, the Critical compromise case has two alerts, six evidence records (five failed, one successful), and techniques T1078 / T1110.001. The High password spraying case has one alert and five failed records, and technique T1110.003. Stored lifecycle histories depend on actual local actions. Neither report includes the unrelated case's records. The subsequent full Windows regression reported 161 passing cases and 12 subtests. The downloaded Critical case report was checked manually. The separate Evaluation workspace now also supports [synthetic evaluation reports](evaluation-reporting.md).
