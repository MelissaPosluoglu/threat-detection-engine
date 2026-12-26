# Detection evaluation

## Evaluation objective

The evaluation characterizes the behavior of the three authentication detection rules on a small, deliberately diverse synthetic dataset. Unlike the functional test suite, the comparison includes known false positives and false negatives. The exercise is educational: results are not estimates of real-world threat detection performance.

## Dataset and ground truth

The fixture contains 24 independent scenarios, 137 synthetic authentication events and three binary labels per scenario.

- `data/evaluation/scenarios.csv`: scenario identifier, title, stipulated context (narrative), and independent ground-truth labels for password guessing, password spraying, and account compromise.
- `data/evaluation/events.csv`: the observable authentication records, with a scenario identifier added to the existing CSV schema.
- `scripts/generate_evaluation_fixture.py`: reproducibly generates the two CSV files. The stipulated causes and observed records are authored together but no detection output is consulted when creating labels. Run it only when regenerating the fixture; it overwrites the two bundled CSVs.

Each label is 1 if that behavior is stipulated to occur within the scenario, and 0 if it is not. A case may contain multiple behaviors. Labels describe simulated context (for example, whether a successful authentication was authorized), which is intentionally not observable directly in the logs. The rule ID AUTH-BRUTE-FORCE is assessed against the password guessing label; AUTH-PASSWORD-SPRAYING against password spraying; AUTH-POTENTIAL-COMPROMISE against unauthorized account access.

The fixture uses fabricated account names, hosts and documentation-range IP addresses. It includes ordinary sign-ins, corrected mistakes, expired credentials, legitimate shared-source failures, stipulated malicious behavior, and incomplete evidence. No network activity is performed. The fixture is separate from the dashboard's sample analysis. It neither writes to nor reads incident databases.

## Evaluation unit

An evaluation decision is one scenario/rule pair, not one authentication event, one alert, or one incident. The detector runs once for each scenario independently to prevent accidental cross-scenario correlation. For each of the three rules, the predicted label is 1 if the detector generates at least one alert for that rule in the scenario. Repeated alerts for a rule count as one predicted positive. This produces 24 × 3 = 72 binary decisions at the baseline.

| Ground truth | Predicted by rule | Classification |
|---|---|---|
| Positive | Positive | True positive (TP) |
| Negative | Positive | False positive (FP) |
| Positive | Negative | False negative (FN) |
| Negative | Negative | True negative (TN) |

A correct alert from a different rule does not turn a missed label into a true positive. A scenario containing two labeled behaviors contributes separate decisions for the two behaviors.

## Metrics

| Metric | Definition | Interpretation |
|---|---|---|
| Precision | TP / (TP + FP) | Among predicted positive decisions, fraction matching the label |
| Recall | TP / (TP + FN) | Among positive labels, fraction detected |
| F1-score | 2TP / (2TP + FP + FN) | Harmonic balance of precision and recall |
| False positive rate | FP / (FP + TN) | Among negative labels, fraction incorrectly flagged |
| Accuracy | (TP + TN) / (TP + FP + FN + TN) | Fraction of all decisions classified correctly |

An undefined ratio (zero denominator) is represented by None and displayed as N/A, rather than silently interpreting it as zero or one. The micro-averaged metrics pool confusion counts across rules and then apply the formulas. They are not arithmetic means of the individual rule scores. Accuracy can be misleading in datasets with many negative cases.

## Reproduce the baseline

From the repository root with the virtual environment active:

```powershell
python -m threat_detection_engine.evaluation
```

The standard thresholds and time windows from the detection configuration are applied. The reported baseline was generated with the existing Phase 5 rule engine:

| Rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Password guessing | 8 | 2 | 1 | 13 | 80.00% | 88.89% | 84.21% | 13.33% |
| Password spraying | 5 | 1 | 1 | 17 | 83.33% | 83.33% | 83.33% | 5.56% |
| Account compromise | 2 | 2 | 3 | 17 | 50.00% | 40.00% | 44.44% | 10.53% |
| **Micro-average** | **15** | **5** | **5** | **47** | **75.00%** | **75.00%** | **75.00%** | **9.62%** |

The 21 raw alerts correspond to 20 positive scenario/rule decisions because one scenario contains two alerts for the same rule. The 72 decisions contain 20 positive and 52 negative ground-truth labels. The micro-averaged accuracy is 62/72 (86.11%).

## Example findings

- EVAL-003: an expired service credential produces repeated failures. The guessing heuristic triggers, but the stipulated context is benign (FP).
- EVAL-004: legitimate users behind a shared gateway encounter a login-service fault. The spraying heuristic triggers without stipulated spraying (FP).
- EVAL-017: both guessing and unauthorized access are stipulated, and both matching rules trigger (two TPs).
- EVAL-018: unauthorized access is stipulated but only a successful login is observable; the compromise correlation rule cannot establish the required prior evidence (FN).
- EVAL-019: guessing is stipulated, but the later successful login is legitimate. The guessing decision is a TP while the compromise decision is an FP.

These cases illustrate why alerts are hypotheses for analyst investigation. The compromise rule is intentionally narrow and depends on a preceding brute-force alert.

## Validation and tests

```powershell
python -m pytest tests/test_evaluation.py -v
```

Automated tests cover metric formulas and undefined ratios, scenario isolation, rule-specific classification, duplicate alert decisions, configuration propagation, fixture validation, positive and negative outcomes, and reproducibility of the baseline.

## Scope and limitations

This small fixture is a manually designed development benchmark with deliberately selected cases, not a random sample, an independent real-world validation dataset, or an estimate of attack prevalence. Its synthetic labels are not predictions and cannot demonstrate a detector's performance on genuine networks. Scenario-level evaluation does not measure event-level localization, alert-level deduplication precision, incident grouping accuracy, analyst effectiveness, or time to detection.

Tuning and measuring on the same cases cannot establish generalization; a separate held-out dataset would be necessary for a stronger validation claim. The dedicated Evaluation workspace visualizes the results without changing the persistent detection configuration or case statuses.


## Threshold sensitivity study

Run the experiment:

```powershell
python -m threat_detection_engine.evaluation_study
```

The study uses the same labeled development fixture for every trial. It compares alternatives one factor at a time: only the selected threshold changes; all other rule settings remain at the default configuration. The time windows for the brute-force and spraying detectors are unchanged.

| Study factor | Compared values | Default |
|---|---|---:|
| Brute-force minimum failures | 3, 4, 5, 6, 7 | 5 |
| Password spraying minimum distinct accounts | 3, 4, 5, 6, 7 | 5 |
| Account-compromise follow-up window | 30, 60, 180, 300, 600 seconds | 300 s |

There are 15 displayed trial rows (13 distinct configurations, because the default occurs in each factor's series). Every trial runs the original detection pipeline on the 24 independent scenarios, yielding 72 scenario/rule decisions. Ground-truth labels do not change between trials. Trial settings exist only in memory and do not write to config files, change operational rules or incident databases, or create persistent analyses.

### Selected results on the synthetic development fixture

| Selected factor and value | Target TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Brute force: 3 | 9 | 2 | 0 | 13 | 81.82% | 100.00% | 90.00% |
| Brute force: 5 (default) | 8 | 2 | 1 | 13 | 80.00% | 88.89% | 84.21% |
| Brute force: 7 | 0 | 0 | 9 | 15 | N/A | 0.00% | 0.00% |
| Spraying: 3 | 6 | 2 | 0 | 16 | 75.00% | 100.00% | 85.71% |
| Spraying: 5 (default) | 5 | 1 | 1 | 17 | 83.33% | 83.33% | 83.33% |
| Spraying: 7 | 1 | 0 | 5 | 18 | 100.00% | 16.67% | 28.57% |
| Compromise: 30 s | 0 | 1 | 5 | 18 | 0.00% | 0.00% | 0.00% |
| Compromise: 300 s (default) | 2 | 2 | 3 | 17 | 50.00% | 40.00% | 44.44% |

These results are illustrative, not recommendations to use particular thresholds in operational monitoring. For example, zero false positives can occur simply because a rule produces few or no positive decisions. Precision is undefined when there are no predicted positives, and perfect precision alone does not establish a good detector.

### Cross-rule dependency

The account-compromise detector requires a preceding brute-force alert. The study therefore executes **all three rules** for each configuration even while changing only one factor. When the brute-force minimum moves from its default of 5 to 6 on this fixture, the dependent compromise rule changes from TP=2, FP=2, FN=3 to TP=1, FP=1, FN=4. The number of ground-truth compromise cases remains unchanged. The micro-averaged F1 can therefore change even though the compromise configuration itself is unchanged.

### Error investigation

The baseline has 10 incorrect decisions across 9 distinct scenario IDs:

| Scenario | Rule | Outcome | Stipulated context |
|---|---|---|---|
| EVAL-003 | Guessing | FP | Expired service credential |
| EVAL-004 | Spraying | FP | Shared gateway failures |
| EVAL-005 | Guessing | FP | Legitimate user remembers password |
| EVAL-005 | Compromise | FP | Legitimate successful login after failures |
| EVAL-011 | Guessing | FN | Limited observed authentication records |
| EVAL-015 | Spraying | FN | Limited observed account failures |
| EVAL-018 | Compromise | FN | Unauthorized login without observed failure history |
| EVAL-019 | Compromise | FP | Guessing followed by a legitimate login |
| EVAL-020 | Compromise | FN | Incomplete sequence in the available records |
| EVAL-022 | Compromise | FN | Spraying followed by stipulated unauthorized access |

Note that two errors occur in EVAL-005, so the count of errors is a decision count rather than a scenario count. Each incorrect decision is linked to its rule, scenario ID, title and ground-truth narrative. The comparison API can also identify individual transitions such as FN to TP or TN to FP when comparing two reports generated from the same input scenarios. It verifies comparable scenario identifiers and label metadata; it is not a cryptographic proof that independently supplied reports have identical raw input.

### Tests

```powershell
python -m pytest tests/test_evaluation_study.py -v
```

The 16 study test cases verify baseline equivalence, valid settings, the one-factor trial grid, fixed label/decision totals, known sensitivity effects, cross-rule dependencies, error-list counts, and comparisons between matching scenario reports.

### Interpretation

The study is descriptive sensitivity analysis, not threshold optimization or a prospective validation result. The scenarios were deliberately selected, the sample is small, and a threshold chosen from the same fixture is subject to overfitting. Production policy would require representative data, held-out or prospective evaluation, operational cost considerations, monitoring and analyst review.


## Evaluation dashboard

Open the **Evaluation** page in the top navigation. It works even before a demo analysis database is created and always uses the bundled labeled evaluation fixture, not the selected stored analysis.

- **Experiment factor** selects the single threshold under study.
- **Threshold** selects a precomputed trial, with the current default labeled baseline.
- **Metric scope** selects micro-averaged results or one specific rule. The confusion matrix and metric cards use this scope; the sensitivity chart always shows the target rule of the chosen experiment.
- **Rule performance** compares all rules and pooled metrics at the selected configuration.
- **Incorrect decisions** filters false positives and false negatives and displays the stipulated context for the selected scenario/rule decision.
- **Changes vs baseline** lists changed decisions relative to the default configuration, within the selected scope.

Changes in the metric cards are expressed in percentage points relative to the baseline. Undefined metrics are shown as N/A. No data are persisted and no production threshold is recommended.

The presentation helpers are exercised by 11 additional automated tests: scoped counts, metric formatting, trial labels, fixture summaries, matrix mapping, scorecard updates, chart values, HTML escaping, error filters and decision changes. The default Evaluation workspace was manually observed in the local Streamlit browser on 26 December 2026; its baseline counts and metrics matched the CLI. Alternate trial and tab interactions and the final visual layout remain to be checked locally.
