# Incident Management and Persistence

## Overview

The incident management layer transforms related security alerts
into structured incidents and provides persistent storage,
incident status management, and MITRE ATT&CK classification.

## Incident Grouping

Alerts sharing supporting security events are grouped into
a common incident. Connected alert groups are merged
transitively.

Incident severity is determined by the highest severity
among its associated alerts.

Deterministic identifiers are generated using SHA-256
to support reproducible identification.

## Database Architecture

SQLite is used to persist security analysis results.

| Table | Purpose |
|---|---|
| authentication_events | Stores authentication events |
| security_alerts | Stores detection alerts |
| security_incidents | Stores security incidents |
| alert_events | Links alerts to their evidence |
| incident_alerts | Links incidents to related alerts |
| incident_status_history | Records status changes |

## Data Integrity

- Primary and foreign key constraints
- Parameterized SQL statements
- Atomic analysis persistence
- Duplicate record prevention
- Validation of conflicting records
- Preservation of existing incident statuses
- Reconstruction of stored security objects

## Incident Lifecycle

Supported incident states:

- Open
- Investigating
- Resolved

Status transitions are validated and recorded with UTC
timestamps in the incident status history.

Resolved incidents may be reopened for further investigation.

## MITRE ATT&CK Mapping

| Detection Rule | Technique |
|---|---|
| Potential Brute Force | T1110.001 - Password Guessing |
| Potential Password Spraying | T1110.003 - Password Spraying |
| Potential Account Compromise | T1078 - Valid Accounts |

The mapping represents potential adversarial techniques,
not confirmed attacks.

## Manual Verification

The current implementation was manually verified using
the synthetic authentication datasets.

| Metric | Result |
|---|---:|
| Security events | 17 |
| Security alerts | 3 |
| Security incidents | 2 |
| Alert-event relationships | 16 |
| Incident-alert relationships | 3 |

Repeated analysis persistence did not create duplicate records.

Incident status changes and their history were successfully
stored and retrieved.

## Current Limitations

- No authenticated analyst identity management
- No real-time incident processing
- Incident identifiers depend on their associated alerts
- Static MITRE ATT&CK mappings
- No enterprise-scale database performance evaluation

## Implementation Status

Core functionality has been implemented and manually verified.

Dedicated automated tests for the incident management,
persistence, lifecycle, and mapping components are pending.