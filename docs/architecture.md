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
    G --> H[incidents.py]
    G --> I[attack_mapping.py]
    C --> J[(SQLite via storage.py)]
    G --> J
    H --> J
    J --> K[Streamlit SOC dashboard]
    K --> L[Local incident workflow]
    L --> J
```

1. The ingestion module parses each CSV row, validates the file and required fields, and returns normalized events.
2. Detection rules select relevant authentication events, group them by the entities defined by each rule, and analyze chronological windows.
3. Correlation combines a preceding brute-force alert with a matching successful authentication.
4. Alerts are assembled with severity, time range, affected entities, and event IDs. The unified pipeline sorts alerts chronologically.
5. Incident grouping merges alerts connected by shared supporting event IDs and selects the highest severity.
6. The storage layer persists the analysis in SQLite and reconstructs the domain objects on read.
7. Incident status can be updated with an associated history entry. Technique mapping annotates alerts and incidents for investigation.

## Component responsibilities

| Component | Responsibility |
|---|---|
| `models.py` | Authentication events, alerts, severity, incident status, and incident data types |
| `ingestion.py` | CSV parsing, input validation, UTC normalization, IP normalization, structured errors, file-level duplicate ID detection |
| `config.py` | Immutable rule settings and validation of threshold/window values |
| `windowing.py` | Reusable chronological sliding windows |
| `detection.py` | Brute force, password spraying, account compromise correlation, alert construction, pipeline orchestration |
| `incidents.py` | Deterministic incident grouping, severity selection, evidence aggregation |
| `storage.py` | SQLite schema, transactional persistence, reconstruction, incident lifecycle, status history and read-only case snapshot |
| `attack_mapping.py` | Static rule-to-technique mapping and incident-level technique deduplication |
| `analysis.py` | Bounded batch orchestration, temporary uploads, normalized content identity, separate batch persistence |
| `incident_workflow.py` | Local editing policy and permitted status transitions |
| `evaluation.py` | Independent scenario validation, rule-level decisions, confusion counts and metric computation |
| `evaluation_study.py` | One-factor threshold trials, error analysis, comparable decision transitions |
| `dashboard_evaluation.py` | Read-only presentation of synthetic experiment results, scoped metrics and decision inspection |
| `reporting.py` | Immutable case report data, validation and in-memory PDF rendering; CLI for explicit local export |
| `dashboard_reporting.py` | On-demand case report preparation, session-scoped download state |
| `evaluation_reporting.py` | Selected synthetic experiment snapshot, normalized fixture fingerprint, PDF and JSON rendering and CLI |
| `dashboard_evaluation_reporting.py` | On-demand paired exports and experiment-scoped download state |
| `demo.py` | Initialize a fresh synthetic demo database or verify an existing one without replacing its status/history |
| `Dockerfile`, `compose.yaml`, `.dockerignore` | Local non-root container, explicit build inputs, synthetic-only startup, dedicated volume and loopback port publishing |
| `.github/workflows/ci.yml` | GitHub-hosted Windows/Linux regression jobs, followed by isolated Docker build and smoke test |
| `dashboard.py` | Navigation, filters, selected dataset, evidence inspection and local actions |
| `public_demo.py` | Separate synthetic-only entry point; cached temporary SQLite database, no uploads or status editing |
| `requirements.txt` | Direct public dashboard dependency pins from the successful CI environment |
| `dashboard_assets/styles.css` and `.streamlit/config.toml` | Layout, theme, local server and upload configuration |
| `dashboard_assets/evaluation.css` | Scoped Evaluation page presentation |
| `data/samples/` | Deterministic, synthetic CSV demonstrations |
| `data/evaluation/` and `scripts/generate_evaluation_fixture.py` | Reproducible development fixture with separate scenario labels and observable logs |
| `tests/` | Automated unit and integration verification |
| `pyproject.toml` | Package metadata, supported Python version, development and dashboard extras, test discovery |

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
| alert_id | str (computed property) | Deterministic hash-derived identifier based on rule ID and sorted evidence IDs |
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

The domain records use frozen dataclasses with slots. This helps keep data records stable and reduces per-instance overhead; it is not a security boundary or general runtime type-validation mechanism. Tuples are used for immutable collections in the alert. Validation of incoming data is the ingestion module's responsibility.

### SecurityIncident

Represents a group of related alerts for analyst investigation.

| Attribute | Meaning |
|---|---|
| incident_id | Deterministic identifier derived from the associated alert IDs |
| title, severity | Selected from the highest-priority associated alert |
| first_seen, last_seen | Earliest and latest evidence times across the alert group |
| source_ips, usernames, hosts | Unions of entities referenced by the related alerts |
| alert_ids, event_ids | Related alert IDs and supporting evidence IDs |
| status | Open, Investigating, or Resolved |

Incident status is updated in persistent storage; a new in-memory incident is Open by default.

## Data persistence and relationships

```mermaid
erDiagram
    AUTHENTICATION_EVENTS ||--o{ ALERT_EVENTS : evidence
    SECURITY_ALERTS ||--o{ ALERT_EVENTS : references
    SECURITY_ALERTS ||--o{ INCIDENT_ALERTS : included_in
    SECURITY_INCIDENTS ||--o{ INCIDENT_ALERTS : groups
    SECURITY_INCIDENTS ||--o{ INCIDENT_STATUS_HISTORY : records
```

The junction tables reference events and alerts instead of duplicating evidence payloads. A database transaction saves the analysis records and relationships together. On read, domain objects are reconstructed from the stored data. See [incident management](incident-management.md) for the schema, lifecycle, and mapping.

## Dashboard and batch isolation

The batch orchestration layer combines ingestion, detection, incident grouping, and persistence. The sample dataset uses a fixed local database. Distinct imported batches use separate SQLite databases named by a SHA-256 digest of versioned, normalized event contents sorted by event ID. The dashboard loads the chosen database from a server-side registry and renders the existing domain objects.

The optional local incident workflow delegates status policy to the storage layer. The expected displayed status is compared with the current stored status inside the same SQLite write transaction that updates the incident and appends the history entry. Stale actions are rejected. See [dashboard usage](dashboard.md) and [incident workflow](incident-workflow.md).

## Design decisions and trade-offs

| Decision | Rationale | Trade-off |
|---|---|---|
| Python standard library for the core | Small dependency surface and straightforward deployment | SQLite is included in Python; additional libraries may be useful for later analysis and visualization |
| Dataclasses and enumerations | Readable, typed domain model | Type annotations alone do not validate arbitrary caller input |
| UTC timestamps | Comparable event times across source systems | Timezone information must be present in input |
| Fail-fast file validation | Predictable imports that do not silently omit invalid rows | A single malformed row prevents the entire file from loading |
| Configurable detection rules | Thresholds can be tested and calibrated independently | Values are initial assumptions, not empirically validated defaults |
| Sorted event windows | Deterministic analysis of unsorted input | Requires materializing/sorting data and copies window snapshots |
| Alert evidence IDs | Explainability and traceability | Full investigation requires retaining the corresponding original events |
| Simple overlap suppression | Reduces repeated alerts with shared evidence | May suppress later evidence that is useful to analysts |
| Account correlation by exact source/account/host | Narrow, interpretable matching | Misses behavior that spans multiple identities, sources, or systems |
| Deterministic IDs | Supports reproducible analysis and duplicate prevention | Incident identity changes when the associated alert set changes |
| Shared-evidence incident grouping | Explicit and explainable relationships | Related behaviors without shared events may remain separate; transitive grouping can merge broad clusters |
| SQLite and foreign keys | Local, dependency-light relational persistence | No distributed storage or enterprise-scale performance guarantees |
| Transactional lifecycle history | Status and history are written together | No authenticated analyst identity or tamper-resistant audit log |
| Separate batch databases | Prevent accidental correlation and status changes across distinct imports | No cross-dataset search or correlation |
| Bounded CSV uploads | Limit input size and event count | Not comprehensive resource-abuse protection |
| Streamlit presentation | Interactive analysis reusing the Python backend | Framework version dependencies; no authenticated multi-user dashboard |
| Local status opt-in and expected-state check | Explicit actions and rejection of stale displayed statuses | Not an authorization or general record-version system |
| Static ATT&CK map | Transparent, reviewable annotations | Limited technique coverage; no automatic adversary attribution |

## Security boundaries

External CSV contents are treated as untrusted input. The parser rejects unsupported or invalid required values and identifies row errors. Authentication secrets are not collected. The repository excludes local data, generated database files, virtual environments, and common secret files via .gitignore; this is a safeguard, not a substitute for checking staged content.

Only synthetic demonstration data is included. Uploads and imported datasets require an explicit local import flag; status editing separately requires opt-in and a loopback listener. Temporary uploads are removed, but normalized data persists. The flags and limits are safeguards for trusted local development, not security isolation for multiple users. The current implementation does not authenticate users, secure a remote API, scan systems, or execute attacks. Future ingestion of genuine telemetry would require additional privacy, access-control, retention, and error-redaction decisions.

## Separate evaluation pipeline

```mermaid
flowchart LR
    A[Labeled synthetic scenarios] --> C[Scenario-isolated evaluator]
    B[Synthetic event fixture] --> C
    C --> D[Existing detection engine]
    D --> E[Scenario and rule decisions]
    A --> F[Ground-truth comparison]
    E --> F
    F --> G[Metrics and threshold study]
    G --> H[Evaluation workspace and CLI]
```

The evaluation runs the existing detection engine independently for each scenario and compares the presence of a rule alert with its stipulated label. All three rules run in every trial, preserving cross-rule dependencies. Trial configurations are temporary and no evaluation result is written to the incident databases. The operational investigation views continue to read the selected stored analysis. See [evaluation methodology](evaluation.md) for formulas, fixture assumptions and limitations.

## Evaluation reporting pipeline

The Evaluation workspace computes a threshold study from the bundled labeled scenarios and pairs it with a SHA-256 digest of normalized fixture content. The reporting module selects one existing trial and scope, and derives metrics, scenario/rule outcomes, comparison deltas and sensitivity data using that study. PDF and JSON rendering share the immutable selection and UTC generation timestamp. Prepared downloads are bound to fixture digest, experiment axis, threshold and scope; a changed context or failed preparation discards previous bytes. Neither renderer accesses operational databases or changes engine defaults. See [evaluation reporting](evaluation-reporting.md).

## Local container demo

Docker packages the Python environment, dashboard, assets, and the two bundled synthetic fixtures. A deny-by-default build context excludes host databases, secrets, and unrelated files. The image seeds a SQLite database from the existing analysis pipeline under a non-root identity. Docker Compose places the demo database in a dedicated named volume and publishes the internal Streamlit port on the host's loopback interface. On startup, the initializer verifies the sample data against the existing volume and fails rather than mixing incompatible records. Local imports and case status edits are disabled in this deployment. The existing native development workflow is not modified. See [local container deployment](deployment.md).

## Continuous integration

The workflow uses a Windows and Linux Python 3.11 matrix. Both install project extras, check dependency consistency, run the full pytest suite, and execute the synthetic evaluation CLI. Once those jobs pass, a separate ephemeral Linux runner builds the existing Docker image and exercises it without any host port publication. It checks container health, HTTP response, synthetic database content, UID/GID, disabled local flags, effective capabilities, NoNewPrivs and an active Seccomp filter. Baseline evaluation PDF/JSON generation exercises the runtime image's reporting dependencies. Cleanup targets only the disposable CI project resources. Official actions are pinned to verified release commit SHAs and workflow access is read-only. See [CI workflow](ci.md).

## Incident reporting pipeline

The selected dataset and case ID identify the report source. The storage layer reconstructs records and loads the case history inside one SQLite read transaction using a read-only URI. It returns only the selected incident, linked alerts, linked events and status history. The reporting layer assembles immutable report data, validates history consistency, attaches the existing ATT&CK annotations and produces paginated PDF bytes with ReportLab. The dashboard prepares the file only on explicit request; the CLI writes only to an explicit new file. Export does not change severity, status, thresholds or database data.

The report records the generation time in UTC and distinguishes detected patterns from confirmed attacks. It is not a tamper-proof forensic record. See [incident reporting](reporting.md) for export boundaries.

## Public demonstration

The separate public entry point initializes a fresh temporary SQLite database from the bundled synthetic inputs through the existing pipeline. The dashboard registry is restricted to that database. Imported data and status mutations are disabled independently of local opt-ins; the sample action is navigation rather than persistence. SQLite read operations use read-only URI connections. Evaluation and in-memory exports remain interactive. See [public demo](public-demo.md).

## Future architecture

The SOC dashboard now calls the existing analysis and storage interfaces rather than reproducing detection logic in presentation code. Synthetic evaluation, case PDF reporting and evaluation PDF/JSON reporting are implemented; the local Docker build and internal startup/health check have been verified. The Phase 7 and Phase 8 hosted CI runs passed on Windows/Linux and Docker; the host-browser check on an updated Docker engine is pending. The separate public synthetic-data entry point is deployed on Streamlit Community Cloud. It was verified by local and hosted regressions, local browser observation and public unsigned-in browser access. Actual hosted download/content verification and comprehensive browser acceptance remain separate. Independent validation on representative data remains outside the current MVP. Live telemetry, authenticated users, and scalable persistence are outside the current MVP.
