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

SentinelScope is an educational security monitoring platform,
not a production-ready enterprise SIEM.
