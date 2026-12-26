# Incident Management, Persistence, and ATT&CK Mapping

## Purpose

Individual login attempts are events. Detection rules generate alerts when activity matches suspicious patterns. An incident groups related alerts into a case that a security analyst can investigate. In this application, an incident represents a potential security issue, not proof of an attack.

```mermaid
flowchart TD
    E1[Failed login events EVT-004 to EVT-008] --> A1[High: Potential brute force]
    E1 --> A2[Critical: Potential account compromise]
    E2[Successful login EVT-009] --> A2
    A1 --> I[Critical incident]
    A2 --> I
    E3[Multi-account failure events SPR-001 to SPR-005] --> A3[High: Potential password spraying]
    A3 --> I2[High incident]
```

## Incident grouping

`incidents.py` exposes `build_incidents(alerts)`. Alerts sharing at least one supporting event ID are grouped. The relationship is transitive: if A shares evidence with B and B shares evidence with C, all three belong to the same group.

The incident aggregates related alerts, evidence, affected accounts, source IPs, hosts, and the total observed time range. Its severity is the highest severity among related alerts; the highest-priority alert also determines the title. Unrelated alerts remain separate. Duplicate identical alerts are not counted twice, while conflicting alerts with the same ID are rejected.

### Deterministic identifiers

- Alert IDs use a SHA-256 hash of the rule ID and sorted evidence IDs.
- Incident IDs use a SHA-256 hash derived from the sorted associated alert IDs.
- Identical inputs produce reproducible identifiers. These hashes are identifiers, not encryption or evidence of authenticity.
- An incident ID changes if its alert membership changes. Stable identity across evolving or overlapping analysis batches is a future improvement.

## SQLite persistence

`storage.py` separates permanent storage from detection logic. The local database is normally placed at `data/local/threat_detection_engine.db`. It is excluded from Git.

### Relational schema

| Table | Purpose |
|---|---|
| `authentication_events` | Normalized authentication records |
| `security_alerts` | Rule alerts and metadata |
| `security_incidents` | Investigation cases, severity and status |
| `alert_events` | Many-to-many links between alerts and supporting events |
| `incident_alerts` | Links between incidents and their alerts |
| `incident_status_history` | Timestamped status transitions |

The junction tables store relationships rather than unnecessary copies of complete records. Primary keys identify records; foreign keys protect references. Check constraints restrict supported outcomes, severity levels, and incident states.

### Storage API

| Function | Responsibility |
|---|---|
| `initialize_database(database_path)` | Create the schema and required local directory |
| `connect_database(database_path)` | Open a connection with foreign-key enforcement and named row access |
| `save_analysis(database_path, events, alerts, incidents)` | Persist analysis records and their relationships within a transaction |
| `load_analysis(database_path)` | Read a consistent snapshot and reconstruct event, alert, and incident objects |
| `update_incident_status(database_path, incident_id, new_status)` | Validate a transition and write status plus history atomically |
| `load_status_history(database_path, incident_id)` | Retrieve an incident's status history |

Bound SQL parameters keep field values separate from SQL statements. Repeating an identical analysis does not duplicate it. Conflicting stored record content is checked; if a write fails, the transaction rolls back. Existing incident statuses are preserved when the same analysis is saved again.

## Incident lifecycle

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> Investigating
    Investigating --> Resolved
    Resolved --> Investigating: Reopen
```

A new incident starts as Open. An analyst can mark it Investigating and later Resolved. Reopening a resolved case returns it to Investigating. Unsupported transitions are rejected. Updating to the current status is a no-op and creates no audit entry.

Each actual transition records the previous status, new status, and UTC timestamp. Status and history are updated together so an unsuccessful transaction cannot leave one without the other.

Example (using a previously populated database):

```python
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import (
    load_analysis,
    update_incident_status,
    load_status_history,
)

database_path = "data/local/threat_detection_engine.db"
_, _, incidents = load_analysis(database_path)

for incident in incidents:
    if incident.status == IncidentStatus.OPEN:
        update_incident_status(
            database_path,
            incident.incident_id,
            IncidentStatus.INVESTIGATING,
        )
        print(load_status_history(database_path, incident.incident_id))
        break
```

This changes one open incident in the local database. No authentication or analyst identity is implemented, and the history is not a tamper-resistant audit system.

## MITRE ATT&CK mapping

MITRE ATT&CK describes adversary techniques. The application's static mapping allows a detected pattern to be discussed using a standardized technique identifier.

| Rule ID | Potential technique |
|---|---|
| AUTH-BRUTE-FORCE | [T1110.001 – Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| AUTH-PASSWORD-SPRAYING | [T1110.003 – Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| AUTH-POTENTIAL-COMPROMISE | [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

`attack_mapping.py` provides `get_techniques_for_rule`, `get_techniques_for_alert`, and `get_techniques_for_incident`. Incident mapping collects technique annotations from related alerts and removes duplicates. Unknown rules have no mapping; missing related alerts are rejected.

This is an annotation layer, not a separate attack detector. Mapping to a technique does not prove that the technique was used.

## Verification

The supplied synthetic datasets produced 17 events, 3 alerts, 2 incidents, 16 alert-event links, and 3 incident-alert links. Repeated saving did not duplicate the records, and loading reconstructed the expected objects.

| Incident | Severity | Related alerts | Technique mapping |
|---|---|---:|---|
| Potential account compromise | Critical | 2 | T1110.001, T1078 |
| Potential password spraying activity | High | 1 | T1110.003 |

Nine incident tests, fourteen storage tests, and eight mapping tests passed in the reported local Phase 4 verification. Together with the previous ingestion and detection tests, Phase 4 contained 67 passing cases. Phase 5 adds 28 cases for analysis and local workflow, bringing the reported total to 95 plus 12 passing subtests. See [testing](testing.md).

## Limitations and future work

- Shared-evidence grouping does not correlate incidents whose evidence does not overlap.
- Incident identities depend on current alert membership, which limits continuity across changing analysis batches.
- No authenticated analyst identity, multi-user access controls, or tamper-resistant history.
- Static ATT&CK annotations cover three rules only.
- No real-time processing, automatic response, or enterprise-scale database performance evaluation.
- Phase 5 exposes these interfaces in the SOC dashboard. Local status edits require explicit opt-in and validate the expected stored status within the write transaction. See [local incident workflow](incident-workflow.md).
