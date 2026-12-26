# Threat Detection Engine

**SIEM-inspired security monitoring, threat detection, and incident management**

Threat Detection Engine is an educational Blue Team project that processes structured authentication logs, identifies suspicious activity with configurable rules, and groups evidence-linked alerts into security incidents. The prototype focuses on explainable detection engineering and maintainable Python software.

## Current implementation

- CSV log ingestion, validation, and UTC normalization
- Configurable brute-force and password spraying detection using sliding time windows
- Correlation of brute-force alerts with subsequent successful logins
- Deterministic alert IDs, severity classification, and traceable evidence
- Incident grouping based on shared evidence
- SQLite persistence and reconstruction of events, alerts, and incidents
- Incident lifecycle management with timestamped status history
- Static MITRE ATT&CK technique mapping for detection rules
- Synthetic demonstration datasets and 67 locally passing automated tests

## Architecture

```mermaid
flowchart TD
    A[Synthetic authentication CSVs] --> B[Log ingestion and validation]
    B --> C[Normalized events]
    C --> D[Detection and correlation engine]
    D --> E[Evidence-linked alerts]
    E --> F[Incident grouping]
    E --> G[MITRE ATT&CK mapping]
    C --> H[(SQLite)]
    E --> H
    F --> H
    H --> I[Incident investigation and status history]
```

The current pipeline runs locally in batches. Detection, incident grouping, storage, and technique mapping are separate components.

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
python -m pip install -e ".[dev]"
```

On macOS/Linux, activate the virtual environment with `source .venv/bin/activate`.

### Run the sample analysis

Run from the repository root in PowerShell:

```powershell
@'
from threat_detection_engine.ingestion import load_authentication_events
from threat_detection_engine.detection import run_detection
from threat_detection_engine.incidents import build_incidents
from threat_detection_engine.storage import save_analysis, load_analysis
from threat_detection_engine.attack_mapping import get_techniques_for_incident

events = (
    load_authentication_events("data/samples/authentication.csv")
    + load_authentication_events("data/samples/password_spraying.csv")
)
alerts = run_detection(events)
incidents = build_incidents(alerts)

database_path = "data/local/threat_detection_engine.db"
save_analysis(database_path, events, alerts, incidents)
events, alerts, incidents = load_analysis(database_path)

print(f"Stored events: {len(events)}")
print(f"Stored alerts: {len(alerts)}")
print(f"Stored incidents: {len(incidents)}")

for incident in incidents:
    print(f"[{incident.severity.value.upper()}] {incident.title}")
    print(f"Status: {incident.status.value}")
    print(f"Related alerts: {len(incident.alert_ids)}")
    print(f"Evidence: {incident.event_ids}")
    for technique in get_techniques_for_incident(incident, alerts):
        print(f"ATT&CK: {technique.technique_id} - {technique.name}")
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

The brute-force and potential account-compromise alerts share evidence and are grouped into a single Critical incident. The password spraying alert forms a separate High incident. New incidents start as Open. Re-running the same analysis preserves existing statuses and does not duplicate identical records; a database containing other analyses may have different totals.

### Run automated tests

```powershell
python -m pytest -v
```

Latest reported local verification (26 December 2026): **67 passed**. See [Testing and verification](docs/testing.md) for the breakdown. Test pass counts are not real-world detection accuracy measurements.

## Repository structure

```text
threat-detection-engine/
├── data/
│   └── samples/
│       ├── authentication.csv
│       └── password_spraying.csv
├── docs/
│   ├── architecture.md
│   ├── detection.md
│   ├── incident-management.md
│   ├── ingestion.md
│   ├── requirements.md
│   └── testing.md
├── threat_detection_engine/
│   ├── __init__.py
│   ├── attack_mapping.py
│   ├── config.py
│   ├── detection.py
│   ├── incidents.py
│   ├── ingestion.py
│   ├── models.py
│   ├── storage.py
│   └── windowing.py
├── tests/
│   ├── test_attack_mapping.py
│   ├── test_detection.py
│   ├── test_incidents.py
│   ├── test_ingestion.py
│   └── test_storage.py
├── .gitignore
├── pyproject.toml
└── README.md
```

The generated database is stored under the ignored `data/local/` directory, not in version control.

## Documentation

- [Software requirements and implementation status](docs/requirements.md)
- [Architecture and design decisions](docs/architecture.md)
- [Log ingestion and normalization](docs/ingestion.md)
- [Detection and correlation engine](docs/detection.md)
- [Incident management, persistence, and ATT&CK](docs/incident-management.md)
- [Testing and verification](docs/testing.md)

## Roadmap

| Phase | Status |
|---|---|
| 1. Project setup and requirements | Completed |
| 2. Log ingestion and normalization | Completed |
| 3. Detection and correlation engine | Completed |
| 4. Incident management, SQLite persistence, and ATT&CK mapping | Completed (educational MVP) |
| 5. Interactive SOC dashboard | Planned |
| 6. Detection evaluation | Planned |
| 7. Reporting, Docker, and CI | Planned |
| 8. Portfolio documentation and demonstration | Planned |

The core uses Python and its standard-library SQLite interface. Pytest is used for testing. Pandas, Streamlit, Plotly, Docker, and GitHub Actions remain planned.

## Security and ethical scope

The project is intended for defensive education and controlled experiments. All included logs are synthetic. Do not publish production logs, credentials, personal information, or other sensitive security data. The project performs no active scanning, attack execution, blocking, or automated remediation.

## Limitations

This is a local, batch-oriented prototype, not a production-ready SIEM. It does not currently provide live telemetry ingestion, an authenticated multi-user interface, real-world detection evaluation, or enterprise-scale performance guarantees. Incident grouping is based on shared evidence, and incident identity changes if the associated alert set changes. ATT&CK annotations represent hypotheses, not confirmed adversary actions. The thresholds and severity policy require operational calibration.
