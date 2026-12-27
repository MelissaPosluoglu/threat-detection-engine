# Testing and Verification

## Test environment

Pytest is installed through the development extra in `pyproject.toml`. The reported local Phase 7 milestone used Windows, Python 3.11.0, and Pytest 9.2.0.

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m pytest -v
```

## Verified Phase 7 baseline

On 27 December 2026, the full local test run after the CI update reported:

```text
184 passed, 12 subtests passed in 6.26s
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
| `test_reporting.py` | 17 | Scoped snapshot, read-only export, isolated history, UTC, PDF content and pagination, text escaping, export bounds, CLI and simulated dashboard controls |
| `test_evaluation_reporting.py` | 16 | Metric scope, fingerprint, baseline comparison, undefined values, PDF and JSON consistency, CLI and simulated download state |
| `test_demo.py` | 7 | Fresh sample initialization, idempotency, lifecycle preservation, unrelated/invalid database rejection, missing sample and CLI |
| **Total** | **184** | Phase 7 full Windows regression: all 184 passing cases and 12 subtests. |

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

## Phase 7.1 reporting verification

```powershell
python -m pytest tests/test_reporting.py -v
```

The 17 reporting cases use temporary synthetic databases and a PDF parser. They check linked record selection, separation of cases and datasets, unchanged database bytes, missing and unknown inputs, status history and UTC, PDF structure and content, pagination, special characters, explicit text bounds and non-overwriting CLI output. Tests of dashboard download state simulate the Streamlit controls; they do not prove browser behavior.

The two synthetic sample reports were generated, parsed and visually inspected. The available 94 local unittest cases (77 prior cases and 17 reporting cases) passed, as did a separate simulated Evaluation navigation check. The subsequent Windows run reported 161 passing cases and 12 subtests. The downloaded Critical incident PDF was checked against its linked evidence and recorded status history.

## What the tests do not establish

The suite verifies behavior for defined cases. It does not establish full branch coverage, absence of vulnerabilities, operational readiness, or real-world detection accuracy. Both the Phase 7 and Phase 8 hosted CI runs passed. Future changes require a new regression. There is no full automated browser test suite.

Additional edge cases worth testing include repeated timestamp ties, IPv6 normalization, malformed CSV quoting, exact follow-up time boundaries, overlapping analysis batches with changing incident membership, and larger datasets.

The evaluation phase now uses a separate labeled synthetic fixture and an explicit scenario/rule evaluation unit. Its measured confusion counts and metrics describe only these development scenarios. Independent validation remains necessary; automated test pass counts must never be treated as detection metrics.

## Phase 7.2 evaluation reporting verification

```powershell
python -m pytest tests/test_evaluation_reporting.py -v
python -m pytest -q
```

The 16 new tests check baseline and alternative trials, single-rule scope, complete decision lists, undefined metrics, dataset fingerprint, baseline comparison, UTC, PDF content, JSON and non-overwriting CLI output. Simulated Streamlit controls verify paired downloads and stale-state cleanup. The available local unittest subset and navigation smoke test passed. The subsequent full Windows regression reported 177 passing cases and 12 subtests. Three PDF/JSON pairs downloaded from the actual dashboard (brute-force thresholds 4, 5 and 6; micro-average) were checked against regenerated snapshots: all JSON fields and PDF text matched, including timestamps and selected configuration.

## Phase 7.3 local container verification

```powershell
python -m pytest tests/test_demo.py -v
python -m pytest -q
docker compose config
docker compose up --build -d
docker compose ps
docker compose logs --tail=80 dashboard
docker compose exec dashboard python -m threat_detection_engine.demo
```

The seven demo tests and all 117 available local unittest cases passed. Compose YAML was parsed and its loopback port, dedicated named volume and disabled feature flags checked. The subsequent full Windows regression reported 184 passing cases and 12 subtests. On 26–27 December 2026, Docker Desktop (Engine 27.3.1, Compose 2.30.3) successfully built the local image and started a one-off container without publishing host ports. The sample initialization returned 17 events, 3 alerts and 2 incidents, the UID was 10001, CapEff was zero, NoNewPrivs was 1 and Seccomp was 2. The container became healthy and the internal HTTP endpoint returned 200. Seccomp mode 2 establishes an active filter, not its specific policy. The temporary container was stopped; the named demo volume was retained. The host-browser check remains pending until Docker is updated. See [deployment verification](deployment.md).

## Phase 7.4 continuous integration

The GitHub Actions workflow is configured at `.github/workflows/ci.yml`. It runs the complete test suite and the evaluation CLI on Windows and Linux, then builds and exercises a fresh Docker container internally on a Linux runner. It checks container health, HTTP, demo data, non-root UID/GID, local-only flags, capabilities, NoNewPrivs, Seccomp and baseline PDF/JSON exports. The job removes only its disposable CI resources.

The configuration, SHA pins, Bash syntax and embedded Python syntax were checked locally. No new Python test cases were introduced by this workflow update. The [first hosted CI run](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52023395843) for commit `663086c` passed: 184 test cases and 12 subtests on Windows and Linux, plus the isolated Docker smoke test. The HTTP smoke test does not constitute a full browser test. See [CI](ci.md).


## Phase 8 public demo verification

```powershell
python -m pytest tests/test_public_demo.py -v
python -m pytest -q
```

Eight additional tests verify fresh synthetic data, isolation from a developer's existing database and imported batches, independent temporary resources and cleanup, missing sample failure, read-only database access, unchanged incident export/history, and the Streamlit public-mode UI with local opt-ins enabled. The seven backend cases passed in the verification environment; the AppTest needs the dashboard dependencies (not installed there). The original 117 available unittest cases also passed with the updated implementation. All eight public-demo tests passed on Windows in 10.22 seconds. The full regression passed 192 cases and 12 subtests in 14.28 seconds. The local browser displayed the expected synthetic data. The [Phase 8 hosted CI run](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52025460203) passed 192 cases and 12 subtests on both Windows and Linux; the Docker smoke job also passed. All eight public-demo tests are therefore covered by the hosted regression. The public Cloud application was opened without signing in; expected counts, disabled uploads, read-only incident investigation, baseline evaluation and report preparation were observed. Actual hosted file downloads/content and comprehensive browser interactions remain separate manual checks. See [public demo](public-demo.md). AppTest is not an end-to-end browser test.
