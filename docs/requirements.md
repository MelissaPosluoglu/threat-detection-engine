# Software Requirements

## Project Objective

Develop a modular security monitoring platform capable of identifying,
correlating, and visualizing suspicious security events.

## Functional Requirements

| ID | Requirement |
|---|---|
| FR-01 | Import structured security logs. |
| FR-02 | Normalize events into a unified data model. |
| FR-03 | Detect repeated failed authentication attempts. |
| FR-04 | Identify potential password spraying patterns. |
| FR-05 | Correlate related security events. |
| FR-06 | Classify incidents by severity. |
| FR-07 | Associate detection rules with MITRE ATT&CK techniques. |
| FR-08 | Persist events and incidents in a database. |
| FR-09 | Visualize alerts and security incidents. |
| FR-10 | Generate incident reports. |
| FR-11 | Evaluate detection performance using labeled datasets. |

## Non-Functional Requirements

| ID | Requirement |
|---|---|
| NFR-01 | Modular and maintainable software architecture. |
| NFR-02 | Configurable detection thresholds. |
| NFR-03 | Automated unit and integration testing. |
| NFR-04 | Reproducible development environment. |
| NFR-05 | Explainable detection results. |
| NFR-06 | Protection of sensitive security data. |

## Initial MVP Scope

The first functional version will focus on authentication logs,
event normalization, brute-force detection, and automated tests.

## Limitations

Threat Detection Engine is an educational security monitoring platform,
not a production-ready enterprise SIEM.

## Implementation status (Phase 3 milestone)

| Requirement | Status | Implementation/evidence |
|---|---|---|
| FR-01 | Implemented within MVP scope | CSV authentication log import |
| FR-02 | Implemented within MVP scope | Typed event model, UTC and outcome normalization |
| FR-03 | Implemented | Configurable brute-force heuristic |
| FR-04 | Implemented | Distinct-account failure heuristic |
| FR-05 | Implemented within MVP scope | Brute-force alert and successful login correlation |
| FR-06 | Partial | Alerts have severity; incident classification and lifecycle are planned |
| FR-07 | Planned | MITRE ATT&CK mapping |
| FR-08 | Planned | SQLite persistence |
| FR-09 | Planned | Interactive dashboard |
| FR-10 | Planned | Incident reporting |
| FR-11 | Planned | Independent labeled datasets and detection evaluation |
| NFR-01 | In progress | Separate models, ingestion, configuration, windowing, and detection |
| NFR-02 | Implemented within MVP scope | Validated configuration dataclasses |
| NFR-03 | Implemented within MVP scope | 36 locally passing unit/integration cases; CI planned |
| NFR-04 | Partial | Virtual environment and package/dependency metadata; exact dependency lock and Docker not yet present |
| NFR-05 | Implemented within MVP scope | Alert descriptions, time ranges, affected entities, evidence IDs |
| NFR-06 | Partial | Synthetic input and local-data/secret exclusion; full security and privacy controls not implemented |
