# Detection and Correlation Engine

## Purpose

The detection layer transforms normalized authentication events into explainable, evidence-linked alerts. All rules are defensive heuristics for controlled, synthetic input. A triggered alert is a hypothesis requiring further investigation, not proof of malicious activity.

## Rule configuration

`config.py` defines immutable configuration objects. Brute-force and password spraying thresholds must be at least two; all configured time intervals must be positive.

| Config | Parameter | Default |
|---|---|---|
| BruteForceConfig | min_failures | 5 |
| BruteForceConfig | window | 5 minutes |
| PasswordSprayingConfig | min_distinct_users | 5 |
| PasswordSprayingConfig | window | 5 minutes |
| AccountCompromiseConfig | follow_up_window | 5 minutes |

Defaults were chosen to demonstrate the synthetic scenarios, not calibrated using production data. They can be changed through configuration objects.

## Sliding time windows

`iter_sliding_windows(events, window)` sorts input events by timestamp and event ID, then maintains a deque of active events. For each new event, it removes events whose elapsed time exceeds the configured duration, appends the new event, and yields a tuple snapshot. An event exactly on the lower time boundary is included.

Queue insertion and removal are efficient; sorting and copying each window snapshot introduce additional costs. This is a batch-oriented implementation suited to the current small datasets.

## Rule: potential brute force

- ID: `AUTH-BRUTE-FORCE`
- Default severity: High
- Function: `detect_brute_force(events, config=None)`

The rule filters failed authentication events and groups them by source IP, username, and target host. It checks each chronological window against the configured failure threshold. If the threshold is met, it creates an alert using the supporting events.

Multiple qualifying windows sharing evidence IDs with the most recently emitted alert for the group are suppressed. This reduces repetitive notifications; it is an initial policy rather than a full incident deduplication solution.

## Rule: potential password spraying

- ID: `AUTH-PASSWORD-SPRAYING`
- Default severity: High
- Function: `detect_password_spraying(events, config=None)`

The rule filters failed authentication events and groups them by source IP and target host. Rather than counting failed events alone, it counts distinct usernames in each window. If the distinct-account threshold is met, it creates an evidence-linked alert with the same initial overlap-suppression strategy.

This detects a suspicious pattern consistent with possible password spraying, but the password itself is not recorded and shared network infrastructure or legitimate activity can create similar patterns.

## Rule: potential account compromise

- ID: `AUTH-POTENTIAL-COMPROMISE`
- Default severity: Critical
- Function: `detect_account_compromise(events, brute_force_alerts, config=None)`

This rule correlates successful authentication events with previously generated brute-force alerts. The source IP, account, and target host must match exactly. The successful event must occur strictly after the preceding alert's last supporting timestamp, within the inclusive configured follow-up duration.

For each successful event, the most recent eligible brute-force alert is selected. The rule emits at most one correlation alert per precursor evidence tuple. The new alert includes the original failed events and the correlated successful event. The function expects precursor alerts derived from the same input dataset so their supporting event IDs can be resolved.

The assigned severity reflects a provisional prioritization policy. A successful login could be legitimate; the rule does not establish that an attacker gained access.

## Unified detection pipeline

`run_detection(events, *, brute_force_config=None, password_spraying_config=None, account_compromise_config=None)`:

1. Materializes the input and rejects duplicate event IDs across the entire dataset.
2. Executes brute-force detection.
3. Executes password spraying detection.
4. Correlates successful logins with preceding brute-force alerts.
5. Combines all alerts and sorts by last observed timestamp, rule ID, and evidence IDs.

Independent rules can generate alerts referencing the same events. The unified pipeline returns rule alerts; the separate `build_incidents(alerts)` function groups related alerts into incidents using shared evidence.

### Example: configure a rule

```python
from datetime import timedelta
from threat_detection_engine.config import BruteForceConfig
from threat_detection_engine.detection import run_detection

# events is a list of normalized AuthenticationEvent objects.
alerts = run_detection(
    events,
    brute_force_config=BruteForceConfig(
        min_failures=5,
        window=timedelta(minutes=5),
    ),
)
```

## Explainable output

Each alert exposes a deterministic `alert_id` based on its rule ID and sorted evidence IDs. The shared alert builder includes stable rule IDs, an alert title, severity, earliest and latest evidence timestamps, sorted unique involved entities, supporting event IDs, and a human-readable description.

The supplied datasets produce the following expected and locally observed demonstration results:

| Rule | Severity | Supporting event IDs |
|---|---|---|
| AUTH-BRUTE-FORCE | High | EVT-004 through EVT-008 |
| AUTH-POTENTIAL-COMPROMISE | Critical | EVT-004 through EVT-009 |
| AUTH-PASSWORD-SPRAYING | High | SPR-001 through SPR-005 |

## Limitations and future work

- Rules are deterministic heuristics; statistically calibrated anomaly detection is not implemented.
- Grouping is narrow, literal, and case-sensitive for usernames and hosts. It does not model distributed behavior or complex identity relationships.
- Shared network infrastructure and legitimate repeated failures can generate false positives.
- Overlap suppression may omit later useful evidence; account compromise correlation only uses emitted brute-force alerts and their observed end time.
- The current correlation scans candidate alerts and the batch windowing code materializes data. Large datasets require performance measurements and potentially improved indexing or streaming.
- The severity levels and thresholds are initial design choices. Real-world validation, independent labeled datasets, and precision/recall/false-positive measurements are planned.
- Static MITRE ATT&CK annotations and persistent incident lifecycle management are implemented in separate modules. Stable incident identity across changing alert sets, escalation workflows, and automated remediation are not implemented.
