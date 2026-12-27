# SOC dashboard and batch analysis

## Scope

The Streamlit dashboard is an investigation interface for stored authentication analyses, not a live monitoring system. It uses the Python detection engine, SQLite persistence and ATT&CK mapping implemented in the earlier phases. Its layout and charts are derived from loaded records rather than fixed demonstration counts.

## Start the application

From the repository root with the virtual environment active:

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

The Phase 5 local environment used Python 3.11 and Streamlit 1.69. Older Streamlit versions may not support recent dataframe selection and layout APIs used in the dashboard.

Open the local address. If no analysis has been saved yet, open **Analysis** and select **Analyze sample logs**. A fresh sample run contains 17 events, 3 alerts and 2 incidents. New incidents are Open. Reanalysis does not reset existing case statuses or histories. The dataset selector switches among available stored analyses; Reload refreshes the current view.

## Dashboard workspaces

| Page | Available features |
|---|---|
| Overview | Authentication/alert/incident counts, evidence-to-rule-to-incident relationship graph, selected incident focus, authentication activity, priority queue and navigation to a case |
| Analysis | Bundled sample analysis, opt-in local CSV import, input limits and accepted format |
| Events | Search by event ID, account, IP or host; outcome and host filters; selected event details, linked alerts and incidents; failed-attempt counts by source |
| Alerts | Search and severity filter, prioritized alert queue, evidence timeline, raw evidence, full identifier and ATT&CK mapping |
| Incidents | Search, severity and status filters, case queue, associations, evidence timeline, related alerts and techniques, full case identifier, status history and on-demand PDF report export |
| Evaluation | Separate synthetic fixture, confusion matrix, precision/recall/F1/FPR, threshold sensitivity, per-rule results, incorrect decisions, changes vs baseline and paired PDF/JSON export |

The filtered views derive matching counts from the selected dataset and filters. The relationship graph is a summarized investigation view, not a network topology. Evidence timestamps are displayed in UTC.

## Evaluation workspace

The Evaluation page is available without a saved demo analysis. Its header shows the synthetic fixture instead of the operational dataset selector. The three selectors control the experiment factor, temporary threshold trial, and metric scope. Metric cards and the matrix reflect the selected scope, while the sensitivity chart describes the target rule of the selected experiment. Rule performance lists every rule, Incorrect decisions exposes the expected and predicted outcomes and stipulated scenario context, and Changes vs baseline compares individual decisions.

The default fixture contains 24 scenarios, 137 events and 72 scenario/rule decisions. It is not the 17-event sample analysis. No evaluation selection modifies stored events, alerts, incident statuses or the detection defaults. Returning to an investigation view restores the selected stored dataset. See [evaluation methodology](evaluation.md) for baseline results and limitations.

## Local CSV imports

Uploads are disabled by default. To enable them in a trusted local session, stop Streamlit and restart with the environment flag:

```powershell
$env:TDE_ENABLE_LOCAL_IMPORTS = "1"
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

| Input constraint | Value |
|---|---|
| File type | Structured authentication CSV |
| Files per upload | 1–5 |
| Total uploaded bytes | 1 MiB (1,048,576 bytes) |
| Events per batch | 1–5,000 |
| Event IDs | Unique across the entire batch |
| Timestamps | Explicit timezone; normalized to UTC |

Example:

```csv
id,time,user,src_ip,destination_host,result
DEMO-001,2026-01-15T12:00:00Z,alice,192.0.2.10,server-01,SUCCESS
```

Accepted outcome values include SUCCESS, FAILED and FAILURE (case-insensitive). The parser validates required fields, timestamps and IP addresses; invalid input is rejected rather than silently dropping invalid rows. Multiple files selected together constitute one batch.

## Batch identity and persistence

- The bundled sample files use `data/local/threat_detection_engine.db`.
- Uploads are analyzed through `analysis.py`. Generated temporary file names avoid using the upload's original filename as a filesystem path. The temporary directory is removed after parsing.
- The batch ID is a SHA-256 digest of normalized event content sorted by event ID, with an analysis-version marker. File ordering does not affect identity; changed normalized content produces a different ID.
- Distinct uploads are stored in separate `data/local/imports/batch-<digest>.db` databases. Reimporting the same batch does not duplicate records or reset existing case statuses.
- Normalized records and analysis results remain on disk. Temporary file removal is not data retention enforcement.
- Separate batch databases are not correlated with each other. The batch hash is not an authentication or integrity guarantee.

The dashboard selects database paths from its server-side registry. Imported datasets are hidden when the import flag is disabled.

## Local case workflow

The Incidents page is read-only by default. To allow explicit local updates, set `TDE_ENABLE_LOCAL_STATUS_EDITS=1` and start Streamlit with a loopback address. The action available depends on the selected case's status:

| Current state | Action | Next state |
|---|---|---|
| Open | Start investigation | Investigating |
| Investigating | Mark resolved | Resolved |
| Resolved | Reopen incident | Investigating |

Accepted changes update the selected database and append UTC status history within a single write transaction. The case retains its detection severity and original evidence; the status badge and counters refresh. Stale displayed statuses are rejected. See [local incident workflow](incident-workflow.md) for the policy and transaction details.

Resolving a case does not remediate a host, block a source IP, or prove that an attack occurred.

## Evaluation report download

Select the experiment factor, threshold and metric scope on Evaluation. Expand **Export evaluation report (PDF / JSON)**, choose **Prepare evaluation report**, then download either format. The files share the same UTC snapshot and include all incorrect decisions in the selected scope, not just the error-tab filter. Prepared bytes are discarded when the selected experiment, scope or fixture changes, when leaving Evaluation, on Reload, or after a failed preparation. Exports use the synthetic fixture only and write no operational data. See [evaluation reporting](evaluation-reporting.md).

## Incident report download

Select a stored case in **Incidents**, then open **Export incident report (PDF)**. Select **Prepare PDF report** and **Download incident report**. The generated UTC timestamp indicates the snapshot time. Prepare again to refresh the report after changes.

Report data are read in one SQLite read-only transaction. Only linked alert and event records plus the selected case's status history are exported. No status edits, reanalysis or stored files are needed on the server. Prepared bytes are scoped to the current dataset, case ID and displayed status; changing context, leaving Incidents or selecting Reload clears them. Imported logs may contain sensitive identifiers. See [incident reporting](reporting.md).

## Public demo boundary

Use the separate `public_demo.py` entry point for hosting. Its startup creates a fresh temporary synthetic database from bundled sample CSVs, without accessing the developer's local or imported databases. Uploads and incident status changes are disabled even when local opt-ins are present. The Analysis page explains the pipeline and navigates to the already generated results instead of writing to shared storage. Filtering, evidence investigation, Evaluation, and report preparation remain available. See [public demo](public-demo.md).

The original `dashboard.py` remains intended for trusted local development. Its import flag is an environment opt-in, not authentication or a loopback check; the editing flag separately requires a configured loopback listener. Neither is authorization for a shared service. Do not expose the local workspace through a public proxy or tunnel.

Local databases and secrets must remain outside Git. Authentication, user-level data isolation for real logs, retention controls, tamper-resistant audit history and comprehensive deployment hardening are not implemented. The Docker image build, internal health and both hosted CI runs have been verified. The published-port container browser check on an updated Docker engine remains pending. The separate [public demo](https://threat-detection-engine.streamlit.app) is online; unsigned-in access, read-only investigation, disabled uploads and report preparation have been observed. Actual hosted file download/content checks remain separate.

See [testing and verification](testing.md) for the current automated and manual evidence.
