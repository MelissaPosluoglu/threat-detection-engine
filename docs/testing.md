# Testing and Verification

## Test environment

The project uses Pytest and an editable Python package installation. Development dependencies are declared in pyproject.toml. The latest reported local Phase 3 milestone run used Windows, Python 3.11.0, and Pytest 9.2.0.

```powershell
python -m pip install -e ".[dev]"
python -m pytest -v
```

To run the new detection tests only:

```powershell
python -m pytest tests/test_detection.py -v
```

## Latest reported verification

On 25 December 2026, the user's local test run reported:

```text
36 passed in 0.16s
```

This runtime is environment-specific and is not a performance benchmark.

| Test area | Cases | What is verified |
|---|---:|---|
| Ingestion | 12 | Event normalization, outcomes, invalid values, missing columns, duplicates, sample import |
| Configuration | 4 | Invalid rule thresholds and durations |
| Sliding window | 2 | Sort order, inclusive boundary, invalid duration |
| Brute force | 8 | Evidence and overlap suppression, threshold, distinct grouping entities, successful-event exclusion, duration, custom threshold |
| Password spraying | 2 | Distinct-account detection and rejection of repeated failures for a single account |
| Account compromise | 5 | Successful correlation, mismatched source/account/host, and late follow-up |
| Integration | 3 | Combined sample pipeline, duplicate IDs across input, empty input |
| **Total** | **36** | All passed in the reported local run |

Parametrized tests count each generated case separately.

## Manual demonstration

The Phase 3 local demonstration loaded the two synthetic CSV files containing 17 events and returned three alerts (two High and one Critical). The output matched the expected rule IDs and evidence sequences documented in detection.md.

## Test strategy

- Positive cases demonstrate the intended suspicious-pattern detection behavior.
- Negative cases ensure independent or insufficient activities are not incorrectly grouped.
- Boundary cases verify exact time boundaries and rejection of invalid configuration.
- Integration cases verify the combined ingestion and detection workflow.

## What the tests do not establish

Passing tests establish behavior for the tested cases; they do not prove the absence of bugs, code coverage of every branch, production readiness, or real-world detection accuracy. There is no automated CI pipeline yet.

Additional edge cases worth testing include repeated timestamp ties, IPv6 normalization, malformed CSV quoting, whitespace normalization, the exact follow-up time boundary, successful logins before any detection, and repeated successful logins after a precursor alert.

The planned evaluation phase will use a separate labeled dataset and clearly define an evaluation unit (such as scenario-level detection or an explicitly specified event/alert matching policy). It will report true positives, false positives, false negatives, precision, recall and false-positive rates, rather than treating test pass counts as detection metrics.
