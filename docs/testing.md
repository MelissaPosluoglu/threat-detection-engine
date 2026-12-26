# Testing and Verification

## Test environment

Pytest is installed through the development extra in `pyproject.toml`. The latest reported local Phase 6 backend milestone used Windows, Python 3.11.0, and Pytest 9.2.0.

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m pytest -v
```

## Latest reported verification

On 26 December 2026, the full local test run after completion of the Evaluation UI reported:

```text
144 passed, 12 subtests passed in 3.24s
```

Runtime is environment-specific and is not a performance benchmark. Parametrized tests count each generated case separately.

| Test module | Cases | What is verified |
|---|---:|---|
| `test_ingestion.py` | 12 | Normalization, outcome mapping, invalid values, missing columns, duplicates, sample import |
| `test_detection.py` | 24 | Configuration, sliding-window boundaries, detection rules, correlation, integration |
| `test_incidents.py` | 9 | Deterministic IDs, transitive grouping, unrelated alerts, duplicates and conflicts, empty input, sample grouping |
| `test_storage.py` | 14 | Schema, empty/missing database, round trip, duplicate persistence, conflicts, rollback, bound SQL values, lifecycle and audit history |
| `test_attack_mapping.py` | 8 | Three rule mappings, unknown rules, alert/incident mapping, deduplication, missing related alert |
| `test_analysis.py` | 13 | Batch identity, order independence, changed content, input limits, duplicate IDs, validation, isolated persistence and status preservation |
| `test_incident_workflow.py` | 15 | Local opt-in, loopback restriction, lifecycle, dataset isolation, stale actions, UTC history, preservation on reanalysis |
| `test_evaluation.py` | 22 | Fixture validation, metrics, rule-specific decisions, isolation, duplicate alerts and baseline reproducibility |
| `test_evaluation_study.py` | 16 | Trial grid, default equivalence, sensitivity, cross-rule effects, error lists and baseline comparisons |
| `test_dashboard_evaluation.py` | 11 | Scopes, HTML escaping, formatting, confusion matrix, scorecard, chart data and decision filters |
| **Total** | **144** | All 144 test cases passed in the reported full regression run; 12 additional subtests passed. |

## Phase 4 test design

### Incident grouping

The tests check that identical rule and evidence sets produce the same alert ID, and changed rule/evidence produces a different ID. Transitive shared evidence merges related alerts into one incident while unrelated alerts remain separate. Input ordering does not alter deterministic grouping. Identical duplicates are not counted twice, conflicting duplicate alerts are rejected, and empty input is supported.

### Persistence and lifecycle

A round-trip test verifies that saved domain objects can be reconstructed. Repeated persistence must not create duplicates; conflicting event IDs and failed transactions are checked. Parameterized SQL is exercised with an apostrophe in a field. This verifies that the value survives storage correctly, not that every possible security vulnerability has been excluded.

Lifecycle cases verify valid transitions, invalid transitions, reopening, no history entry for an unchanged status, preservation of existing statuses on reanalysis, and rejection of unknown incident IDs.

### ATT&CK mapping

Tests verify all three static mappings, unknown rules, alert-level and incident-level results, deduplication, and rejection of missing related alerts.

## Phase 5 test design

The analysis suite verifies deterministic batch identity, rejection of empty, malformed, oversized and duplicate-ID input, equivalent file and byte imports, persistence round trips, and separate storage for distinct imports. The workflow suite checks exact opt-in and loopback conditions, permitted and rejected transitions, disabled editing, stale expected-state checks, audit timestamps, reopening, no-op behavior, and preservation of status and history during reanalysis. It also checks isolation of identical case IDs stored in separate datasets.

## Phase 6 test design

The evaluator tests clarify the evaluation unit (one decision per scenario/rule), assert known TP/FP/FN/TN outcomes, and verify that undefined ratios stay undefined. They exercise independent label parsing, rejection of duplicate IDs and invalid inputs, scenario isolation and reproduction of the synthetic baseline.

The study tests verify that only one factor changes per trial, the baseline is reproducible and fixed labels are retained. The presentation tests verify that scope and threshold changes select the correct computed results, missing ratios remain N/A, and fixture text is escaped. These are presentation-helper tests, not automated browser tests.

The baseline Evaluation page was manually observed in the local Streamlit interface on 26 December 2026 with 24 scenarios, 137 events, 72 decisions, a 15/5/5/47 confusion matrix (TP/FP/FN/TN) and the correct baseline metrics. A separate manual check of alternate trial selection, error filtering and baseline differences is still needed.

### Run individual test modules

```powershell
python -m pytest tests/test_incidents.py -v
python -m pytest tests/test_storage.py -v
python -m pytest tests/test_attack_mapping.py -v
python -m pytest tests/test_analysis.py -v
python -m pytest tests/test_incident_workflow.py -v
python -m pytest tests/test_evaluation.py -v
python -m pytest tests/test_evaluation_study.py -v
python -m pytest tests/test_dashboard_evaluation.py -v
```

## Manual demonstration

| Metric | Observed |
|---|---:|
| Synthetic events | 17 |
| Detection alerts | 3 |
| Incidents | 2 |
| Alert-event relationships | 16 |
| Incident-alert relationships | 3 |

Saving the same analysis twice retained the same counts. Loading the database reconstructed both incidents and their evidence. A manual lifecycle demonstration recorded Open → Investigating → Resolved. Incident mapping returned T1078 and T1110.001 for the potential compromise incident and T1110.003 for the password spraying incident.

### Manual dashboard workflow verification

A local browser session on 26 December 2026 confirmed that the password spraying case could be moved through Open → Investigating → Resolved → Investigating → Resolved. The selected case stayed visible, the status badge and counters refreshed, and the Status history tab displayed all four recorded changes in UTC. The existing account-compromise case was already resolved; after the demonstrated transitions both cases were resolved. These are stored lifecycle states, not proof of remediation.

This manual check supplements backend regression tests; it is not automated browser coverage of every view or screen size.

## What the tests do not establish

The suite verifies behavior for defined cases. It does not establish full branch coverage, absence of vulnerabilities, operational readiness, or real-world detection accuracy. There is no automated CI pipeline or full automated browser test suite yet.

Additional edge cases worth testing include repeated timestamp ties, IPv6 normalization, malformed CSV quoting, exact follow-up time boundaries, overlapping analysis batches with changing incident membership, and larger datasets.

The evaluation phase now uses a separate labeled synthetic fixture and an explicit scenario/rule evaluation unit. Its measured confusion counts and metrics describe only these development scenarios. Independent validation remains necessary; automated test pass counts must never be treated as detection metrics.
