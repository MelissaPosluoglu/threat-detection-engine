# Synthetic evaluation reporting

## Purpose

The Evaluation workspace exports a portable snapshot of one selected threshold trial and metric scope. It describes the bundled synthetic development fixture only, not a stored case or the accuracy of a production security system.

## Dashboard

1. Open **Evaluation**.
2. Select the experiment factor, threshold and metric scope.
3. Expand **Export evaluation report (PDF / JSON)** and choose **Prepare evaluation report**.
4. Download the PDF for human review or the JSON for machine-readable analysis.

Both downloads share one UTC generation timestamp. The experiment is temporary. Neither file changes detection defaults, operational data or incident status. The selected scope controls the decision list and errors, independent of the incorrect-decision filter. The sensitivity chart always describes the experiment's target rule.

## Report contents

| PDF | JSON |
|---|---|
| Configuration, fixture counts, selected scope and baseline metric deltas | Versioned schema, normalized fixture SHA-256, UTC timestamp and settings |
| Confusion matrix, all-rule performance, baseline comparison | Unrounded ratios, confusion counts, selected and baseline metrics by rule |
| Threshold chart and trial table, methodology and dependencies | Target-rule and micro metrics for every trial of the selected factor |
| All incorrect decisions in scope and changes vs baseline | Complete binary decision rows in scope, incorrect decisions, changes and limitations |

JSON ratios range from 0 to 1; undefined ratios are `null` (shown as N/A in PDF). Deltas use percentage points. SHA-256 identifies normalized fixture content, not a signed or tamper-proof report. PDF is a readable summary; the JSON is the complete machine-readable decision snapshot for the selected scope.

## Command line

```powershell
python -m threat_detection_engine.evaluation_reporting --output data/local/reports/evaluation.pdf
python -m threat_detection_engine.evaluation_reporting --axis spraying_min_users --threshold 7 --scope AUTH-PASSWORD-SPRAYING --output data/local/reports/spraying-study.json
```

Use a new output path ending in `.pdf` or `.json`. Existing files are not overwritten. If omitted, the axis is `brute_force_min_failures`, the threshold is the selected axis's baseline, and scope is `Micro-average`. Other supported axes are `spraying_min_users` and `compromise_follow_up_seconds`. Single-rule scopes are the three existing rule identifiers. Run with `--help` for options.

## Verification

The default fixture contains 24 scenarios, 137 events and 72 decisions. At baseline the pooled confusion matrix contains 15 TP, 5 FP, 5 FN and 47 TN. Precision, recall and F1 are all 75%; FPR is 9.62% (rounded). At spraying threshold 7 with spraying scope, precision is 100%, recall is 16.67%, F1 is 28.57% and FPR is 0%. These are descriptive synthetic results, not recommended thresholds.

```powershell
python -m pytest tests/test_evaluation_reporting.py -v
```

The 16 tests exercise the selected scope, baseline and alternatives, fingerprint, timestamps, undefined ratios, PDF parsing, JSON, non-overwriting CLI and simulated download state. The subsequent Windows run reported 177 passing cases and 12 subtests. Three real dashboard PDF/JSON downloads at brute-force thresholds 4, 5 and 6 (micro-average) matched recalculated snapshots, including all JSON values, PDF text, selected settings and UTC generation timestamps.

## Boundaries

The dashboard generates reports in memory on explicit request. Only the bundled synthetic fixture is used; imported operational logs and SQLite databases are not read by the evaluation exporter. Prepared exports are invalidated when the experiment context changes. Independent validation using representative data, operational controls and production hardening remain outside this milestone.
