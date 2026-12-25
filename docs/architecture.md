# Architecture and Design Decisions

## Scope and design goals

Threat Detection Engine is a modular, batch-oriented security monitoring prototype. Its initial scope is structured authentication logs. The design prioritizes separation of concerns, explainability, testability, and reproducible development. It is not a production-ready SIEM.

## Processing flow

```mermaid
flowchart LR
    A[Raw CSV] --> B[ingestion.py]
    B --> C[AuthenticationEvent]
    C --> D[detection.py]
    E[config.py] --> D
    F[windowing.py] --> D
    D --> G[DetectionAlert]
    G --> H[Future incident management and storage]
```

1. The ingestion module parses each CSV row, validates the file and required fields, and returns normalized events.
2. Detection rules select relevant authentication events, group them by the entities defined by each rule, and analyze chronological windows.
3. Correlation combines a preceding brute-force alert with a matching successful authentication.
4. Alerts are assembled with severity, time range, affected entities, and event IDs. The unified pipeline sorts alerts chronologically.
5. The future incident-management layer will consume these alerts and introduce persistence and investigation workflows.

## Component responsibilities

| Component | Responsibility |
|---|---|
| `models.py` | Authentication outcome, normalized event, alert severity, and detection alert data types |
| `ingestion.py` | CSV parsing, input validation, UTC normalization, IP normalization, structured errors, file-level duplicate ID detection |
| `config.py` | Immutable rule settings and validation of threshold/window values |
| `windowing.py` | Reusable chronological sliding windows |
| `detection.py` | Brute force, password spraying, account compromise correlation, alert construction, pipeline orchestration |
| `data/samples/` | Deterministic, synthetic CSV demonstrations |
| `tests/` | Automated unit and integration verification |
| `pyproject.toml` | Package metadata, supported Python version, development extra, test discovery |

## Data model

### AuthenticationEvent

Represents a normalized observed authentication event.

| Attribute | Type | Meaning |
|---|---|---|
| event_id | str | Identifier; unique within each file and required to be unique across a unified detection run |
| timestamp | datetime | Timezone-aware timestamp, normalized to UTC by ingestion |
| username | str | Account associated with the attempted login |
| source_ip | str | Source IP, validated and normalized by ingestion |
| host | str | Target system |
| outcome | AuthenticationOutcome | `success` or `failure` |

### DetectionAlert

Represents a rule-generated indication of suspicious activity, not a confirmed incident.

| Attribute | Type | Meaning |
|---|---|---|
| rule_id | str | Stable rule identifier |
| title | str | Short human-readable alert name |
| severity | AlertSeverity | Low, medium, high, or critical |
| first_seen | datetime | Earliest supporting event timestamp |
| last_seen | datetime | Latest supporting event timestamp |
| source_ips | tuple[str, ...] | Distinct involved source IPs |
| usernames | tuple[str, ...] | Distinct affected accounts |
| hosts | tuple[str, ...] | Distinct target systems |
| event_ids | tuple[str, ...] | Supporting event IDs in chronological order |
| description | str | Human-readable reasoning for the alert |

Both event and alert models use frozen dataclasses with slots. This helps keep data records stable and reduces per-instance overhead; it is not a security boundary or general runtime type-validation mechanism. Tuples are used for immutable collections in the alert. Validation of incoming data is the ingestion module's responsibility.

## Design decisions and trade-offs

| Decision | Rationale | Trade-off |
|---|---|---|
| Python standard library for the core | Small dependency surface and straightforward deployment | Additional libraries may be useful for later analysis and persistence |
| Dataclasses and enumerations | Readable, typed domain model | Type annotations alone do not validate arbitrary caller input |
| UTC timestamps | Comparable event times across source systems | Timezone information must be present in input |
| Fail-fast file validation | Predictable imports that do not silently omit invalid rows | A single malformed row prevents the entire file from loading |
| Configurable detection rules | Thresholds can be tested and calibrated independently | Values are initial assumptions, not empirically validated defaults |
| Sorted event windows | Deterministic analysis of unsorted input | Requires materializing/sorting data and copies window snapshots |
| Alert evidence IDs | Explainability and traceability | Full investigation requires retaining the corresponding original events |
| Simple overlap suppression | Reduces repeated alerts with shared evidence | May suppress later evidence that is useful to analysts |
| Account correlation by exact source/account/host | Narrow, interpretable matching | Misses behavior that spans multiple identities, sources, or systems |

## Security boundaries

External CSV contents are treated as untrusted input. The parser rejects unsupported or invalid required values and identifies row errors. Authentication secrets are not collected. The repository excludes local data, generated database files, virtual environments, and common secret files via .gitignore; this is a safeguard, not a substitute for checking staged content.

Only synthetic demonstration data is included. The current implementation does not authenticate users, secure a remote API, scan systems, or execute attacks. Future ingestion of genuine telemetry would require additional privacy, access-control, retention, and error-redaction decisions.

## Future architecture

The planned incident management and SQLite persistence modules will sit behind the detection layer. A future dashboard will query stored events and alerts instead of embedding detection logic in presentation code. Reporting, MITRE ATT&CK mapping, detection evaluation, deployment, and continuous integration are planned, not implemented in the Phase 3 milestone.
