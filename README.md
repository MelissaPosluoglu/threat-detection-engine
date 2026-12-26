# Threat Detection Engine

**SIEM-inspired security monitoring, threat detection, and incident management**

An educational Blue Team project that processes structured authentication logs, identifies suspicious activity with configurable rules, and groups evidence-linked alerts into investigation cases. The prototype focuses on explainable detection engineering and maintainable Python software.

## Current implementation

- CSV log ingestion, validation, and UTC normalization
- Configurable brute-force and password spraying detection using sliding time windows
- Correlation of brute-force alerts with subsequent successful logins
- Deterministic alert IDs, severity classification, and traceable evidence
- Incident grouping based on shared evidence
- SQLite persistence and reconstruction of events, alerts, and incidents
- Static MITRE ATT&CK technique mapping for detection rules
- Interactive Streamlit dashboard with five investigation workspaces and a separate Evaluation page
- Bounded CSV imports and isolated, content-addressed batch databases
- Optional local incident editing with UTC status history and stale-action checks
- On-demand PDF incident reports with scoped evidence, ATT&CK annotations and recorded status history
- Paired evaluation PDF and JSON exports with configuration, metrics, experiment sensitivity, error analysis, and fixture fingerprint
- Local Docker Compose demo with automatic synthetic database initialization, a dedicated SQLite volume, and disabled local-only inputs and status edits
- GitHub Actions workflow for Windows/Linux regression tests and an isolated Docker smoke test (first hosted run pending)
- Reproducible labeled synthetic evaluation, confusion matrices, threshold sensitivity and error analysis
- Automated regression tests for ingestion, detection, incident handling, evaluation and presentation

## Architecture

```mermaid
flowchart TD
    A[Synthetic CSVs or enabled local imports] --> B[Log ingestion and validation]
    B --> C[Normalized events]
    C --> D[Detection and correlation engine]
    D --> E[Evidence-linked alerts]
    E --> F[Incident grouping]
    E --> G[MITRE ATT&CK mapping]
    C --> H[(SQLite)]
    E --> H
    F --> H
    H --> I[Streamlit SOC dashboard]
    I --> J[Local incident workflow]
    J --> H
```

The pipeline runs locally in batches. The dashboard calls the existing analysis and storage interfaces rather than reproducing detection logic. Distinct imported batches are not correlated across databases. The Evaluation page runs the same detector on separate labeled synthetic scenarios, compares rule decisions with ground truth and never writes to the incident databases.

## Detection rules

| Rule ID | Default heuristic | Severity | MITRE ATT&CK |
|---|---|---|---|
| `AUTH-BRUTE-FORCE` | At least five failed authentications for the same source IP, username, and host within five minutes | High | [T1110.001 – Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| `AUTH-PASSWORD-SPRAYING` | Failed authentications against at least five distinct accounts from the same IP on the same host within five minutes | High | [T1110.003 – Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| `AUTH-POTENTIAL-COMPROMISE` | A successful login matches a preceding brute-force alert within a five-minute follow-up window | Critical | [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

Thresholds and time windows are configurable. These rules and severity levels are educational design choices, not validated production policies. An alert indicates a suspicious pattern, not a confirmed attack.

## Getting started

Requirements: Python 3.11 or later and Git.

### Install (Windows PowerShell)

```powershell
git clone https://github.com/MelissaPosluoglu/threat-detection-engine.git
cd threat-detection-engine
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,dashboard]"
```

On macOS/Linux, activate the virtual environment with `source .venv/bin/activate`.

### Launch the dashboard

```powershell
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

Open `http://127.0.0.1:8502`. On a fresh checkout, select **Analysis → Analyze sample logs** to create the demo database. The dashboard then opens Overview.

| Workspace | Purpose |
|---|---|
| Overview | Review key counts, evidence-to-rule-to-incident relationships, authentication activity, and the incident queue. |
| Analysis | Run the synthetic sample logs or an explicitly enabled local CSV import. |
| Events | Search and filter records, inspect linked detections, and compare failed attempts by source. |
| Alerts | Triage alerts by severity and inspect evidence timelines and ATT&CK mappings. |
| Incidents | Investigate related alerts and evidence; review status history, export an incident PDF, and, when explicitly enabled, manage the case lifecycle. |
| Evaluation | Examine synthetic confusion matrices, per-rule metrics, threshold sensitivity, incorrect decisions and changes from baseline; independent of stored analyses. |

For trusted local development only, stop the server and optionally enable uploads and incident status editing before restarting:

```powershell
$env:TDE_ENABLE_LOCAL_IMPORTS = "1"
$env:TDE_ENABLE_LOCAL_STATUS_EDITS = "1"
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

Both options are disabled by default; incident editing also requires a configured loopback listener. These settings are not authentication. Keep uploads and editing disabled on any public demo. Never expose an editing-enabled local server through a proxy or tunnel. See [Dashboard usage and safety](docs/dashboard.md).

### Run the sample analysis with Python instead

```powershell
@'
from threat_detection_engine.analysis import analyze_log_files, persist_analysis
from threat_detection_engine.storage import load_analysis

result = analyze_log_files([
    "data/samples/authentication.csv",
    "data/samples/password_spraying.csv",
])
database_path = "data/local/threat_detection_engine.db"
persist_analysis(database_path, result)
events, alerts, incidents = load_analysis(database_path)
print(f"Stored events: {len(events)}")
print(f"Stored alerts: {len(alerts)}")
print(f"Stored incidents: {len(incidents)}")
'@ | python -
```

Expected results when using a fresh database and the supplied synthetic datasets:

| Metric | Value |
|---|---:|
| Authentication events | 17 |
| Security alerts | 3 |
| Security incidents | 2 |
| High-severity incidents | 1 |
| Critical-severity incidents | 1 |

The brute-force and potential account-compromise alerts share evidence and form one Critical incident. The password spraying alert forms a separate High incident. New cases start as Open. Re-running the same analysis preserves existing statuses and does not duplicate identical records; databases containing other analyses may have different totals.

### Reproduce the synthetic detection evaluation

```powershell
python -m threat_detection_engine.evaluation
python -m threat_detection_engine.evaluation_study
```

The independent development fixture contains 24 scenarios, 137 authentication events and 72 binary scenario/rule decisions. At the default settings:

| Scope | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Brute force | 8 | 2 | 1 | 13 | 80.00% | 88.89% | 84.21% | 13.33% |
| Password spraying | 5 | 1 | 1 | 17 | 83.33% | 83.33% | 83.33% | 5.56% |
| Account compromise | 2 | 2 | 3 | 17 | 50.00% | 40.00% | 44.44% | 10.53% |
| **Micro-average** | **15** | **5** | **5** | **47** | **75.00%** | **75.00%** | **75.00%** | **9.62%** |

The study varies one configuration factor at a time (15 displayed trials, 13 unique configurations) without changing operational defaults. These descriptive results characterize a small, deliberately designed synthetic development fixture, not real-world detection accuracy or a production threshold recommendation. See [evaluation methodology and results](docs/evaluation.md).

### Export an incident report

In **Incidents**, select one case, expand **Export incident report (PDF)**, choose **Prepare PDF report**, then download it. Reports contain only the selected case's linked records and are generated in memory from a consistent read-only database snapshot. Status editing is not required.

Alternatively, list the stored case identifiers and export one by its full ID:

```powershell
python -m threat_detection_engine.reporting --list
# Replace <INCIDENT-ID> with the complete identifier from the list.
python -m threat_detection_engine.reporting --incident "<INCIDENT-ID>" --output data/local/reports/incident.pdf
```

The reporting or dashboard dependency extra installs ReportLab; the development extra also includes the PDF reader used in tests. Choose a new output file for each CLI export (existing files are not overwritten). Keep exports of imported logs outside Git and share them only with authorized recipients. See [incident reporting](docs/reporting.md).

### Export an evaluation report

Open **Evaluation**, choose the experiment factor, threshold and metric scope, then expand **Export evaluation report (PDF / JSON)**. Select **Prepare evaluation report** and download either format. Both files describe the same UTC snapshot, including the selected settings, baseline comparison, confusion counts, sensitivity results and all incorrect decisions in scope.

The CLI supports the same bundled fixture independently of any stored incident databases:

```powershell
python -m threat_detection_engine.evaluation_reporting --output data/local/reports/evaluation.pdf
python -m threat_detection_engine.evaluation_reporting --output data/local/reports/evaluation.json
```

See [evaluation reporting](docs/evaluation-reporting.md) for parameters and interpretation.

### Run the isolated container demo

With a running Linux-container Docker Engine (28 or later) and Docker Compose v2:

```powershell
docker compose config
docker compose up --build -d
docker compose ps
```

Open [http://127.0.0.1:8503](http://127.0.0.1:8503). A separate named volume receives the automatically generated synthetic analysis (17 events, 3 alerts, 2 incidents). No host database or private CSV is copied or mounted. Both local-only feature flags are disabled. The original Python/Streamlit workflow remains available on port 8502.

```powershell
docker compose down
```

Stopping the container retains its dedicated volume. See [local container deployment](docs/deployment.md) for verification, boundaries and troubleshooting. The image build, internal startup and HTTP health check have been verified on Docker Desktop without publishing ports. A host-browser test on an updated Docker Engine remains pending.

### Continuous integration

The [CI workflow](.github/workflows/ci.yml) runs the full Python test suite on GitHub-hosted Windows and Linux runners using Python 3.11. Once both jobs succeed, a separate Linux job builds the demo image, checks internal HTTP health, validates demo data and container security settings, and verifies baseline PDF/JSON exports without publishing ports. The first hosted run must still be confirmed in the repository's Actions tab. See [CI verification and design](docs/ci.md).

### Run automated tests

```powershell
python -m pytest -v
```

Latest reported full Windows verification, after Docker initialization tests (26 December 2026): **184 passed, 12 subtests passed** in 8.32s. The Docker Desktop internal smoke check subsequently reported a healthy container and HTTP 200 on 27 December. The hosted CI workflow is configured but its first run remains to be confirmed. See [Testing and verification](docs/testing.md). Test pass counts are not real-world detection accuracy measurements.

## Repository structure

```text
threat-detection-engine/
├── .github/
│   └── workflows/
│       └── ci.yml
├── .dockerignore
├── Dockerfile
├── compose.yaml
├── .streamlit/
│   └── config.toml
├── dashboard_assets/
│   ├── evaluation.css
│   └── styles.css
├── dashboard.py
├── dashboard_evaluation.py
├── dashboard_reporting.py
├── dashboard_evaluation_reporting.py
├── data/
│   ├── evaluation/
│   │   ├── events.csv
│   │   └── scenarios.csv
│   └── samples/
│       ├── authentication.csv
│       └── password_spraying.csv
├── docs/
│   ├── architecture.md
│   ├── dashboard.md
│   ├── detection.md
│   ├── evaluation.md
│   ├── incident-management.md
│   ├── incident-workflow.md
│   ├── ingestion.md
│   ├── reporting.md
│   ├── evaluation-reporting.md
│   ├── deployment.md
│   ├── ci.md
│   ├── requirements.md
│   └── testing.md
├── scripts/
│   └── generate_evaluation_fixture.py
├── threat_detection_engine/
│   ├── __init__.py
│   ├── analysis.py
│   ├── attack_mapping.py
│   ├── config.py
│   ├── detection.py
│   ├── evaluation.py
│   ├── evaluation_study.py
│   ├── incident_workflow.py
│   ├── incidents.py
│   ├── ingestion.py
│   ├── models.py
│   ├── reporting.py
│   ├── evaluation_reporting.py
│   ├── demo.py
│   ├── storage.py
│   └── windowing.py
├── tests/
│   ├── test_analysis.py
│   ├── test_attack_mapping.py
│   ├── test_dashboard_evaluation.py
│   ├── test_detection.py
│   ├── test_evaluation.py
│   ├── test_evaluation_study.py
│   ├── test_incident_workflow.py
│   ├── test_incidents.py
│   ├── test_ingestion.py
│   ├── test_reporting.py
│   ├── test_evaluation_reporting.py
│   ├── test_demo.py
│   └── test_storage.py
├── .gitignore
├── pyproject.toml
└── README.md
```

The demo and imported batch databases are stored under the ignored `data/local/` directory, not in version control.

## Documentation

- [Software requirements and implementation status](docs/requirements.md)
- [Architecture and design decisions](docs/architecture.md)
- [Log ingestion and normalization](docs/ingestion.md)
- [Detection and correlation engine](docs/detection.md)
- [Incident management, persistence, and ATT&CK](docs/incident-management.md)
- [Dashboard usage, CSV import and data isolation](docs/dashboard.md)
- [Local incident workflow and audit history](docs/incident-workflow.md)
- [Detection evaluation and threshold sensitivity study](docs/evaluation.md)
- [Incident reporting and PDF export](docs/reporting.md)
- [Evaluation PDF and JSON reporting](docs/evaluation-reporting.md)
- [Local container deployment](docs/deployment.md)
- [Continuous integration](docs/ci.md)
- [Testing and verification](docs/testing.md)

## Roadmap

| Phase | Status |
|---|---|
| 1. Project setup and requirements | Completed |
| 2. Log ingestion and normalization | Completed |
| 3. Detection and correlation engine | Completed |
| 4. Incident management, SQLite persistence, and ATT&CK mapping | Completed (educational MVP) |
| 5. Interactive SOC dashboard and local case workflow | Completed (educational MVP) |
| 6. Detection evaluation | Implemented (synthetic development fixture) |
| 7. Reporting, Docker, and CI | In progress (reporting and internal Docker smoke test verified; CI configured, hosted run and container browser test pending) |
| 8. Portfolio documentation and demonstration | Planned |

The core uses Python and its standard-library SQLite interface. Pytest is used for testing. Streamlit, Pandas, and Plotly provide the interactive workspace; ReportLab provides PDF export. Docker Compose has been built and internally smoke-tested for a local synthetic demo. The GitHub Actions workflow is configured. A first hosted CI run, an updated-engine container browser check, and a public synthetic-data demonstration remain pending.

## Security and ethical scope

The project is intended for defensive education and controlled experiments. All included logs are synthetic. Do not publish production logs, credentials, personal information, or other sensitive security data. The project performs no active scanning, attack execution, blocking, or automated remediation.

## Limitations

This is a local, batch-oriented prototype, not a production-ready SIEM. It does not provide live telemetry ingestion, an authenticated multi-user interface, real-world detection evaluation, or enterprise-scale performance guarantees. Local status history is not tamper-proof and does not identify an authenticated analyst. Incident grouping depends on shared evidence; incident identity changes if the associated alert set changes. ATT&CK annotations represent hypotheses, not confirmed adversary actions. The thresholds and severity policy require operational calibration. A public demonstration is not yet deployed.
