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

## Implementation status (Phase 8 milestone: public demo prepared)

| Requirement | Status | Implementation/evidence |
|---|---|---|
| FR-01 | Implemented within MVP scope | CSV authentication log import, bounded multi-file dashboard batches |
| FR-02 | Implemented within MVP scope | Typed event model, UTC and outcome normalization |
| FR-03 | Implemented | Configurable brute-force heuristic |
| FR-04 | Implemented | Distinct-account failure heuristic |
| FR-05 | Implemented within MVP scope | Brute-force and successful-login correlation; shared-evidence incident grouping |
| FR-06 | Implemented within MVP scope | Incident severity is derived from the highest-priority related alert; lifecycle states supported |
| FR-07 | Implemented within MVP scope | Static mappings for all three detection rules |
| FR-08 | Implemented within MVP scope | SQLite transactions, evidence relationships, status history, and reconstruction |
| FR-09 | Implemented within MVP scope | Five investigation views, filters, relationship graph, charts, evidence inspection, optional local status workflow and separate Evaluation page |
| FR-10 | Implemented within MVP scope | Selected-case PDF export with UTC timeline and status history, linked alerts, potential ATT&CK mappings and limitations; no database writes |
| FR-11 | Implemented within synthetic MVP scope | Labeled development fixture, scenario/rule confusion counts, precision, recall, F1, FPR, threshold sensitivity, error analysis, selected-experiment PDF and JSON reports; independent validation still required |
| NFR-01 | In progress | Separate models, ingestion, configuration, windowing, detection, incident grouping, storage, technique mapping, analysis orchestration, workflow policy, evaluation, threshold study and presentation |
| NFR-02 | Implemented within MVP scope | Validated configuration dataclasses |
| NFR-03 | Implemented within MVP scope | 184 cases and 12 subtests passed locally and in both hosted OS jobs; Docker smoke job passed. Phase 8 local regression passed 192 cases and 12 subtests, including public-demo AppTest. Hosted CI and real-browser acceptance remain pending |
| NFR-04 | Partial | Virtual environment, development/dashboard extras, Dockerfile and Compose configuration with Python 3.11 and synthetic demo initialization. Docker image build, internal startup and HTTP health verified. Direct Cloud dashboard dependencies pinned; transitive/image digest lock and host-browser check remain pending. |
| NFR-05 | Implemented within MVP scope | Alert descriptions, time ranges, affected entities, evidence IDs, incident associations, ATT&CK annotations |
| NFR-06 | Partial | Synthetic input, local-data/secret exclusion, parameterized SQL, database constraints, bounded uploads, separate batch databases, default-disabled local imports/status editing, separate synthetic-only public entry point with read-only database connections; no authentication or full privacy controls |
