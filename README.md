# SentinelScope

**SIEM-inspired security monitoring, threat detection, and event correlation**

SentinelScope is an educational Blue Team project that processes structured authentication logs, detects suspicious activity with configurable rules, and produces evidence-linked security alerts. It focuses on explainable detection engineering and maintainable Python software rather than attempting to replicate an enterprise SIEM.

## Current implementation

- CSV log ingestion and a normalized authentication event model
- Required field, timestamp, IP address, outcome, and duplicate ID validation
- UTC timestamp normalization and structured parsing errors
- Configurable, time-window-based brute-force and password spraying detection
- Correlation of brute-force alerts with subsequent successful logins
- Immutable, evidence-linked alerts with severity, affected entities, and observed time ranges
- A unified detection pipeline and synthetic demonstration datasets
- 36 automated tests covering ingestion, configuration, windowing, detection, and integration

## Architecture

```mermaid
flowchart TD
    A[Synthetic authentication CSVs] --> B[Log ingestion and validation]
    B --> C[Normalized AuthenticationEvent objects]
    C --> D[run_detection]
    D --> E[Brute-force rule]
    D --> F[Password spraying rule]
    E --> G[Account compromise correlation]
    C --> G
    E --> H[Combined DetectionAlert objects]
    F --> H
    G --> H
```

All detection rules consume normalized events. Alert evidence uses event IDs that can be traced back to the original input. The current pipeline runs locally, in memory, and does not send network traffic.

## Detection rules

| Rule ID | Default heuristic | Alert severity |
|---|---|---|
| `AUTH-BRUTE-FORCE` | Repeated failed authentication attempts for the same source IP, username, and host in a configurable time window | High |
| `AUTH-PASSWORD-SPRAYING` | Failed authentication attempts against multiple distinct accounts from the same IP on the same host | High |
| `AUTH-POTENTIAL-COMPROMISE` | A successful login matches a preceding brute-force alert in a configurable follow-up window | Critical |

These are initial severity and threshold policies for the educational MVP. Alerts indicate suspicious patterns, not confirmed attacks or compromised accounts.

## Getting started

Requirements: Python 3.11 or later and Git.

### Install (Windows PowerShell)

```powershell
git clone https://github.com/MelissaPosluoglu/SentinelScope.git
cd SentinelScope
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

On macOS/Linux, activate the virtual environment with `source .venv/bin/activate`.

### Run the sample analysis

Run the following PowerShell block from the repository root:

```powershell
@'
from sentinelscope.ingestion import load_authentication_events
from sentinelscope.detection import run_detection

events = (
    load_authentication_events("data/samples/authentication.csv")
    + load_authentication_events("data/samples/password_spraying.csv")
)
alerts = run_detection(events)

print(f"Analyzed events: {len(events)}")
print(f"Generated alerts: {len(alerts)}")
for alert in alerts:
    print(f"[{alert.severity.value.upper()}] {alert.title}")
    print(alert.description)
    print(f"Evidence: {alert.event_ids}")
'@ | python -
```

Expected results for the supplied synthetic datasets:

| Metric | Value |
|---|---:|
| Authentication events | 17 |
| Security alerts | 3 |
| High-severity alerts | 2 |
| Critical-severity alerts | 1 |

The two High alerts represent potential brute-force and password spraying activity. The Critical alert correlates an observed successful login with the preceding brute-force alert. The brute-force and account-compromise alerts intentionally reference some of the same evidence; these are rule alerts, not necessarily three independent incidents.

### Run automated tests

```bash
python -m pytest -v
```

Latest reported local verification at the Phase 3 milestone: 36 passed (12 ingestion tests and 24 detection/configuration/windowing/integration cases). The synthetic demonstration and test suite are not an evaluation of real-world detection accuracy.

## Repository structure

```text
SentinelScope/
├── data/
│   └── samples/
│       ├── authentication.csv
│       └── password_spraying.csv
├── docs/
│   ├── architecture.md
│   ├── detection.md
│   ├── ingestion.md
│   ├── requirements.md
│   └── testing.md
├── sentinelscope/
│   ├── __init__.py
│   ├── config.py
│   ├── detection.py
│   ├── ingestion.py
│   ├── models.py
│   └── windowing.py
├── tests/
│   ├── test_detection.py
│   └── test_ingestion.py
├── .gitignore
├── pyproject.toml
└── README.md
```

## Documentation

- [Software requirements and implementation status](docs/requirements.md)
- [Architecture and design decisions](docs/architecture.md)
- [Log ingestion and normalization](docs/ingestion.md)
- [Detection and correlation engine](docs/detection.md)
- [Testing and verification](docs/testing.md)

## Roadmap

| Phase | Status |
|---|---|
| Project setup and requirements | Completed |
| Log ingestion and normalization | Completed |
| Detection and correlation engine | Completed |
| Incident management and persistence | Planned |
| Interactive SOC dashboard | Planned |
| Detection evaluation | Planned |
| Reporting, Docker, and CI | Planned |
| Portfolio documentation and demonstration | Planned |

Planned technologies include SQLite for persistence, Pandas for analysis, Streamlit and Plotly for visualization, Docker for deployment, and GitHub Actions for CI. MITRE ATT&CK mapping and more comprehensive incident classification are also planned. The currently implemented runtime uses the Python standard library; Pytest is a development dependency.

## Security and ethical scope

SentinelScope is intended for defensive security education and controlled research. The included logs are synthetic. Do not publish production logs, credentials, personal information, or other sensitive security data. The project performs no active scanning, attack execution, blocking, or automated remediation.

## Limitations

This is an educational, batch-oriented implementation. It does not yet support streaming ingestion, persistent storage, incident lifecycle management, real-world performance evaluation, or enterprise-scale monitoring. Rule thresholds, grouping, and severity levels require calibration and contextual validation before any operational use.
