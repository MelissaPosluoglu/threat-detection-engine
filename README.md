# Threat Detection Engine

**An explainable Blue Team security monitoring and incident investigation prototype.**

[![CI](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/workflows/ci.yml)

[![Live demo](https://img.shields.io/badge/Live_demo-Streamlit-2448cd)](https://threat-detection-engine.streamlit.app)

Python · SQLite · Streamlit · MITRE ATT&CK · ReportLab · Docker · GitHub Actions

**[Explore the live demo](https://threat-detection-engine.streamlit.app)** · [Architecture](docs/architecture.md) · [Evaluation methodology](docs/evaluation.md) · [Verified CI run](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52025460203)

[![Security overview showing authentication evidence, detection rules and linked incidents](docs/images/overview.png)](https://threat-detection-engine.streamlit.app)

*Security overview of the public synthetic demonstration.*

Threat Detection Engine turns structured authentication logs into evidence-linked alerts and investigation cases. It combines rule-based detection engineering, incident triage, a reproducible synthetic evaluation, and reporting in one SOC-inspired workspace. Every detection can be traced back to the authentication events that triggered it.

> An educational portfolio project, not a production SIEM. All bundled data is synthetic; an alert is a hypothesis, not proof of compromise.

## Demonstration

The application can be explored in two complementary modes:

| Environment | What you can do |
|---|---|
| Local workspace | Import authorized CSVs, analyze batches, manage incident status, investigate evidence and export reports |
| Public portfolio demo | Browse the bundled synthetic analysis, inspect detections, explore threshold sensitivity and download reports; no uploads or case status changes |

The [public demo](https://threat-detection-engine.streamlit.app) is hosted on Streamlit Community Cloud and has been opened successfully without signing in. It starts with a synthetic sample analysis. The free host may sleep or restart. See [public demo setup](docs/public-demo.md) for boundaries and verification status.

### Dashboard gallery

| Incident investigation | Detection evaluation |
|---|---|
| [![Investigation view with case details and evidence timeline](docs/images/incidents.png)](docs/images/incidents.png) | [![Evaluation view with metrics and threshold sensitivity](docs/images/evaluation.png)](docs/images/evaluation.png) |
| Trace a case through linked alerts and authentication evidence. | Inspect confusion counts, performance metrics and temporary threshold trials. |

Additional views: [Analysis](docs/images/analysis.png) · [Authentication events](docs/images/events.png) · [Detection alerts](docs/images/alerts.png).

## What it does

| Capability | Implementation |
|---|---|
| Ingestion | Structured CSV, validated inputs, normalized UTC timestamps and typed event records |
| Detection | Configurable sliding-window rules for brute force and password spraying, with subsequent-login correlation |
| Investigation | Deterministic identifiers, severity, shared-evidence incident grouping and potential ATT&CK techniques |
| Persistence | SQLite transactions, evidence relationships, isolated imported batches and UTC status history |
| Presentation | Overview, Analysis, Events, Alerts, Incidents and Evaluation |
| Reporting | Selected-case PDF and paired evaluation PDF/JSON with reproducible experiment context |
| Engineering | Automated tests, Windows/Linux CI, non-root Docker demo and detailed documentation |

## How it works

```mermaid
flowchart LR
    A[Synthetic or authorized local CSV] --> B[Validate and normalize]
    B --> C[Detection and correlation]
    C --> D[Evidence-linked alerts]
    D --> E[Incident grouping]
    B --> F[(SQLite)]
    D --> F
    E --> F
    F --> G[SOC dashboard]
    G --> H[Investigation and reports]
    G -->|Local only| I[Case workflow]
    I --> F
```

The independent evaluation pipeline runs the same detector on labeled synthetic scenarios, compares rule outcomes with known labels and produces confusion counts, metrics and threshold sensitivity. It does not write to operational databases or change the default detection settings. See the [architecture](docs/architecture.md) and [evaluation methodology](docs/evaluation.md).

### Detection rules

| Rule | Default heuristic | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute force | ≥5 failed authentications for the same source IP, username and host within 5 minutes | High | [T1110.001 – Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| Password spraying | Failures across ≥5 distinct accounts from the same IP on the same host within 5 minutes | High | [T1110.003 – Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| Potential account compromise | Matching successful login follows a preceding brute-force alert within 5 minutes | Critical | [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

Thresholds and severity choices are educational heuristics, not validated production policy. ATT&CK mappings describe possible techniques, not confirmed adversary actions.

## Quick start

Python 3.11 and Git are recommended. Clone the repository and create a virtual environment.

```powershell
git clone https://github.com/MelissaPosluoglu/threat-detection-engine.git
cd threat-detection-engine
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,dashboard]" -r requirements.txt
python -m pip check
```

On macOS/Linux, activate the environment with `source .venv/bin/activate`.

### Explore the synthetic demo

```powershell
python -m streamlit run public_demo.py --server.address 127.0.0.1 --server.port 8502
```

Open [http://127.0.0.1:8502](http://127.0.0.1:8502). The demonstration creates a fresh temporary database on startup and immediately displays **17 events, 3 alerts and 2 Open incidents**.

Suggested investigation:

1. **Overview:** follow the relationships from evidence to detection rules to two cases.
2. **Events / Alerts:** inspect the supporting authentication records.
3. **Incidents:** examine the Critical case, ATT&CK techniques, evidence timeline and download its PDF.
4. **Evaluation:** compare a temporary threshold trial to baseline and export the selected experiment as PDF or JSON.

### Run the local analyst workspace

```powershell
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

On a fresh checkout, use **Analysis → Analyze sample logs** to initialize the local database. For explicitly trusted local development only, stop the server, enable the options below, and restart:

```powershell
$env:TDE_ENABLE_LOCAL_IMPORTS = "1"
$env:TDE_ENABLE_LOCAL_STATUS_EDITS = "1"
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

These flags are not authentication. Never expose the local workspace through a public proxy or tunnel. Distinct imported batches are isolated and never correlated with one another. See [dashboard usage](docs/dashboard.md) and [incident workflow](docs/incident-workflow.md).

### Optional: Docker

With a running Linux-container Docker Engine **28 or later** and Docker Compose v2:

```powershell
docker compose up --build -d
docker compose ps
```

Open [http://127.0.0.1:8503](http://127.0.0.1:8503). The isolated container seeds a dedicated synthetic volume and disables uploads and case edits. Stop it with `docker compose down` (the named volume is retained).

The Docker image build, internal startup and HTTP health were verified locally and in CI. A published-port browser check on an updated local Docker Engine remains pending. See [container deployment](docs/deployment.md).

## Sample investigation

| Events | Alerts | Incidents | Example detections |
|---:|---:|---:|---|
| 17 | 3 | 2 | Brute force + potential account compromise (one Critical incident); password spraying (one High incident) |

Both incidents start Open in a fresh database. Re-running the local sample analysis does not duplicate identical records or reset existing case statuses.

## Detection evaluation

The bundled development fixture contains **24 scenarios, 137 events and 72 binary scenario/rule decisions**. Baseline results:

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Brute force | 8 | 2 | 1 | 13 | 80.00% | 88.89% | 84.21% | 13.33% |
| Password spraying | 5 | 1 | 1 | 17 | 83.33% | 83.33% | 83.33% | 5.56% |
| Account compromise | 2 | 2 | 3 | 17 | 50.00% | 40.00% | 44.44% | 10.53% |
| **Micro-average** | **15** | **5** | **5** | **47** | **75.00%** | **75.00%** | **75.00%** | **9.62%** |

The threshold study contains 15 displayed trials (13 unique configurations), varying one factor at a time. It demonstrates false-positive/false-negative trade-offs and dependency between the brute-force and compromise rules.

These are descriptive results for a deliberately designed synthetic development fixture. They are **not real-world detection accuracy**, independent validation or a production threshold recommendation.

```powershell
python -m threat_detection_engine.evaluation
python -m threat_detection_engine.evaluation_study
```

## Reporting

Prepare a selected-case PDF from **Incidents**, or a paired PDF/JSON snapshot of the selected experiment from **Evaluation**. Both use UTC timestamps and the report data are scoped to the current selection. Evaluation exports contain the fixture fingerprint, precise settings, comparison and incorrect decisions.

CLI examples (use new output filenames):

```powershell
python -m threat_detection_engine.reporting --list
python -m threat_detection_engine.reporting --incident "<INCIDENT-ID>" --output data/local/reports/incident.pdf
python -m threat_detection_engine.evaluation_reporting --output data/local/reports/evaluation.pdf
python -m threat_detection_engine.evaluation_reporting --output data/local/reports/evaluation.json
```

See [incident reporting](docs/reporting.md) and [evaluation reporting](docs/evaluation-reporting.md).

## Quality and verification

```powershell
python -m pytest -q
```

The [verified Phase 8 CI run](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52025460203) for commit `2676841` passed **192 test cases and 12 subtests** on each of Windows and Linux, plus dependency checks and the evaluation CLI. The Docker smoke job also passed internal HTTP 200, synthetic counts, non-root identity, capabilities, NoNewPrivs, Seccomp and baseline PDF/JSON export. The same 192 cases and 12 subtests passed locally on Windows on 27 December 2026. The public demo was opened successfully without authentication; its disabled uploads, read-only case view and report preparation were observed. Actual hosted file downloads and comprehensive real-browser acceptance are not covered by that check.

Test counts are software verification evidence, not a detection-accuracy score. See [testing](docs/testing.md) and [CI](docs/ci.md).

## Repository layout

```text
threat-detection-engine/
├── dashboard.py                  # Local SOC workspace
├── public_demo.py                # Synthetic-only public entry point
├── dashboard_evaluation.py       # Evaluation workspace
├── dashboard_*reporting.py       # Report preparation and downloads
├── dashboard_assets/             # Presentation styles
├── threat_detection_engine/      # Detection, ingestion, persistence,
│                                 # workflow, evaluation and reporting
├── data/samples/                 # Synthetic investigation dataset
├── data/evaluation/              # Labeled synthetic evaluation fixture
├── scripts/                      # Fixture generation
├── tests/                        # Automated verification
├── docs/                         # Design and usage documentation
│   └── images/                   # Dashboard screenshots
├── .github/workflows/ci.yml
├── .streamlit/config.toml
├── Dockerfile / compose.yaml
├── requirements.txt
└── pyproject.toml
```

Local databases and generated reports under `data/local/` are excluded from Git.

## Documentation

| Area | References |
|---|---|
| Design | [Architecture](docs/architecture.md) · [Requirements](docs/requirements.md) |
| Detection | [Ingestion](docs/ingestion.md) · [Detection rules](docs/detection.md) · [Incident management](docs/incident-management.md) |
| Analyst workspace | [Dashboard](docs/dashboard.md) · [Incident workflow](docs/incident-workflow.md) · [Incident reports](docs/reporting.md) |
| Evaluation | [Methodology](docs/evaluation.md) · [Evaluation reports](docs/evaluation-reporting.md) |
| Deployment | [Public demo](docs/public-demo.md) · [Docker](docs/deployment.md) · [CI](docs/ci.md) · [Testing](docs/testing.md) |

## Scope and limitations

This educational, batch-oriented prototype does not provide live telemetry, authenticated multi-user access, tamper-proof audit history, automatic remediation, production-scale performance or validated real-world detection accuracy. The public entry point is synthetic-only, read-only after initialization, and is not an environment for production logs. No active scanning, attack execution or blocking is performed.

The project prioritizes traceable detection logic, transparent evaluation and software engineering over claims of operational effectiveness. Independent validation and production controls are future work.
