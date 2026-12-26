# Testing and Verification

## Test environment

Pytest is installed through the development extra in `pyproject.toml`. The latest reported local Phase 4 milestone used Windows, Python 3.11.0, and Pytest 9.2.0.

```powershell
python -m pip install -e ".[dev]"
python -m pytest -v
```

## Latest reported verification

On 26 December 2026, the local test run reported:

```text
67 passed in 0.43s
```

Runtime is environment-specific and is not a performance benchmark. Parametrized tests count each generated case separately.

| Test module | Cases | What is verified |
|---|---:|---|
| `test_ingestion.py` | 12 | Normalization, outcome mapping, invalid values, missing columns, duplicates, sample import |
| `test_detection.py` | 24 | Configuration, sliding-window boundaries, detection rules, correlation, integration |
| `test_incidents.py` | 9 | Deterministic IDs, transitive grouping, unrelated alerts, duplicates and conflicts, empty input, sample grouping |
| `test_storage.py` | 14 | Schema, empty/missing database, round trip, duplicate persistence, conflicts, rollback, bound SQL values, lifecycle and audit history |
| `test_attack_mapping.py` | 8 | Three rule mappings, unknown rules, alert/incident mapping, deduplication, missing related alert |
| **Total** | **67** | All passed in the reported local run |

## Phase 4 test design

### Incident grouping

The tests check that identical rule and evidence sets produce the same alert ID, and changed rule/evidence produces a different ID. Transitive shared evidence merges related alerts into one incident while unrelated alerts remain separate. Input ordering does not alter deterministic grouping. Identical duplicates are not counted twice, conflicting duplicate alerts are rejected, and empty input is supported.

### Persistence and lifecycle

A round-trip test verifies that saved domain objects can be reconstructed. Repeated persistence must not create duplicates; conflicting event IDs and failed transactions are checked. Parameterized SQL is exercised with an apostrophe in a field. This verifies that the value survives storage correctly, not that every possible security vulnerability has been excluded.

Lifecycle cases verify valid transitions, invalid transitions, reopening, no history entry for an unchanged status, preservation of existing statuses on reanalysis, and rejection of unknown incident IDs.

### ATT&CK mapping

Tests verify all three static mappings, unknown rules, alert-level and incident-level results, deduplication, and rejection of missing related alerts.

### Run individual test modules

```powershell
python -m pytest tests/test_incidents.py -v
python -m pytest tests/test_storage.py -v
python -m pytest tests/test_attack_mapping.py -v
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

## What the tests do not establish

The suite verifies behavior for defined cases. It does not establish full branch coverage, absence of vulnerabilities, operational readiness, or real-world detection accuracy. There is no automated CI pipeline yet.

Additional edge cases worth testing include repeated timestamp ties, IPv6 normalization, malformed CSV quoting, exact follow-up time boundaries, overlapping analysis batches with changing incident membership, and larger datasets.

The planned evaluation phase will use a separate labeled dataset and an explicit evaluation unit. It will measure true positives, false positives, false negatives, true negatives, precision, recall and false-positive rates, rather than treating test pass counts as detection metrics.
