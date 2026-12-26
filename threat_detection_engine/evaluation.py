"""Scenario-level evaluation of the existing authentication detection rules."""

import argparse
import csv
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from threat_detection_engine.config import (
    AccountCompromiseConfig,
    BruteForceConfig,
    PasswordSprayingConfig,
)
from threat_detection_engine.detection import run_detection
from threat_detection_engine.ingestion import REQUIRED_COLUMNS, parse_authentication_row
from threat_detection_engine.models import AuthenticationEvent


RULE_LABELS = {
    "AUTH-BRUTE-FORCE": "password_guessing",
    "AUTH-PASSWORD-SPRAYING": "password_spraying",
    "AUTH-POTENTIAL-COMPROMISE": "account_compromise",
}
RULE_IDS = tuple(RULE_LABELS)
DEFAULT_DATASET = Path(__file__).resolve().parents[1] / "data" / "evaluation"


@dataclass(frozen=True, slots=True)
class EvaluationScenario:
    scenario_id: str
    title: str
    narrative: str
    events: tuple[AuthenticationEvent, ...]
    expected_rules: frozenset[str]


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    scenario_id: str
    title: str
    narrative: str
    event_count: int
    alert_count: int
    expected_rules: frozenset[str]
    detected_rules: frozenset[str]

    def outcome(self, rule_id: str) -> str:
        """Return TP, FP, FN or TN for one rule in this scenario."""
        if rule_id not in RULE_IDS:
            raise ValueError(f"Unknown evaluation rule: {rule_id}")
        expected = rule_id in self.expected_rules
        detected = rule_id in self.detected_rules
        if expected:
            return "TP" if detected else "FN"
        return "FP" if detected else "TN"


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


@dataclass(frozen=True, slots=True)
class ConfusionCounts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def __post_init__(self):
        if any(type(n) is not int or n < 0 for n in (self.tp, self.fp, self.fn, self.tn)):
            raise ValueError("Confusion counts must be non-negative integers")

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.fn + self.tn

    @property
    def precision(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float | None:
        return _ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn)

    @property
    def false_positive_rate(self) -> float | None:
        return _ratio(self.fp, self.fp + self.tn)

    @property
    def accuracy(self) -> float | None:
        return _ratio(self.tp + self.tn, self.total)


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    scenarios: tuple[ScenarioResult, ...]

    def counts_for(self, rule_id: str) -> ConfusionCounts:
        if rule_id not in RULE_IDS:
            raise ValueError(f"Unknown evaluation rule: {rule_id}")
        outcomes = [scenario.outcome(rule_id) for scenario in self.scenarios]
        return ConfusionCounts(
            tp=outcomes.count("TP"),
            fp=outcomes.count("FP"),
            fn=outcomes.count("FN"),
            tn=outcomes.count("TN"),
        )

    @property
    def micro_counts(self) -> ConfusionCounts:
        """Pool scenario/rule decisions, not alerts or individual log rows."""
        counts = [self.counts_for(rule_id) for rule_id in RULE_IDS]
        return ConfusionCounts(
            tp=sum(c.tp for c in counts),
            fp=sum(c.fp for c in counts),
            fn=sum(c.fn for c in counts),
            tn=sum(c.tn for c in counts),
        )

    @property
    def event_count(self) -> int:
        return sum(scenario.event_count for scenario in self.scenarios)

    @property
    def alert_count(self) -> int:
        return sum(scenario.alert_count for scenario in self.scenarios)


def _rows(path: Path, columns: set[str]):
    """Read exactly the declared fixture columns and reject malformed rows."""
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        try:
            headers = reader.fieldnames or []
            if len(headers) != len(columns) or set(headers) != columns:
                raise ValueError(f"{path.name}: unexpected or duplicate column names")
            for row in reader:
                if None in row or any(value is None or not value.strip() for value in row.values()):
                    raise ValueError(f"{path.name}:{reader.line_num}: missing or extra values")
                yield reader.line_num, {key: value.strip() for key, value in row.items()}
        except csv.Error as error:
            raise ValueError(f"{path.name}: malformed CSV") from error


def load_evaluation_scenarios(directory: str | Path = DEFAULT_DATASET) -> tuple[EvaluationScenario, ...]:
    """Validate labels, parse log rows and group events by independent scenario."""
    directory = Path(directory)
    metadata = {}
    manifest = directory / "scenarios.csv"
    for line, row in _rows(manifest, {"scenario_id", "title", "narrative", *RULE_LABELS.values()}):
        scenario_id = row["scenario_id"]
        if scenario_id in metadata:
            raise ValueError(f"{manifest.name}:{line}: duplicate scenario ID")
        if any(row[label] not in {"0", "1"} for label in RULE_LABELS.values()):
            raise ValueError(f"{manifest.name}:{line}: labels must be 0 or 1")
        expected = frozenset(rule_id for rule_id, label in RULE_LABELS.items() if row[label] == "1")
        metadata[scenario_id] = (row["title"], row["narrative"], expected)

    if not metadata:
        raise ValueError("Evaluation requires at least one labeled scenario")

    groups = {scenario_id: [] for scenario_id in metadata}
    seen_ids = set()
    event_file = directory / "events.csv"
    for line, row in _rows(event_file, REQUIRED_COLUMNS | {"scenario_id"}):
        scenario_id = row["scenario_id"]
        if scenario_id not in groups:
            raise ValueError(f"{event_file.name}:{line}: unknown scenario ID")
        try:
            event = parse_authentication_row(row)
        except ValueError as error:
            raise ValueError(f"{event_file.name}:{line}: {error}") from error
        if event.event_id in seen_ids:
            raise ValueError(f"{event_file.name}:{line}: duplicate event ID")
        seen_ids.add(event.event_id)
        groups[scenario_id].append(event)

    result = []
    for scenario_id, (title, narrative, expected) in metadata.items():
        events = groups[scenario_id]
        if not events:
            raise ValueError(f"Scenario {scenario_id} has no events")
        result.append(EvaluationScenario(
            scenario_id, title, narrative,
            tuple(sorted(events, key=lambda event: (event.timestamp, event.event_id))),
            expected,
        ))
    return tuple(result)


def evaluate_scenarios(
    scenarios: Iterable[EvaluationScenario],
    *,
    brute_force_config: BruteForceConfig | None = None,
    password_spraying_config: PasswordSprayingConfig | None = None,
    account_compromise_config: AccountCompromiseConfig | None = None,
) -> EvaluationReport:
    """Run each scenario separately and compare rule presence against labels.

    No incident construction, database writes, or ground-truth inference from
    alerts is performed. Multiple alerts from one rule count as one decision.
    """
    results = []
    seen_scenarios = set()
    for scenario in scenarios:
        if not scenario.scenario_id or scenario.scenario_id in seen_scenarios:
            raise ValueError("Scenario IDs must be non-empty and unique")
        if not scenario.events:
            raise ValueError(f"Scenario {scenario.scenario_id} has no events")
        if not scenario.expected_rules.issubset(RULE_IDS):
            raise ValueError(f"Scenario {scenario.scenario_id} contains an unknown rule label")
        seen_scenarios.add(scenario.scenario_id)
        alerts = run_detection(
            scenario.events,
            brute_force_config=brute_force_config,
            password_spraying_config=password_spraying_config,
            account_compromise_config=account_compromise_config,
        )
        detected = frozenset(alert.rule_id for alert in alerts)
        if not detected.issubset(RULE_IDS):
            raise ValueError("Detection returned a rule without evaluation labels")
        results.append(ScenarioResult(
            scenario.scenario_id, scenario.title, scenario.narrative,
            len(scenario.events), len(alerts), scenario.expected_rules, detected,
        ))
    if not results:
        raise ValueError("Evaluation requires at least one labeled scenario")
    return EvaluationReport(tuple(results))


def format_metric(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.2%}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=DEFAULT_DATASET)
    args = parser.parse_args()
    report = evaluate_scenarios(load_evaluation_scenarios(args.dataset_dir))
    print("Synthetic detection evaluation (scenario/rule decisions)")
    print(f"Scenarios: {len(report.scenarios)} | Events: {report.event_count} | Alerts: {report.alert_count}")
    print(f"{'Rule':<28} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'Precision':>10} {'Recall':>9} {'F1':>9} {'FPR':>9}")
    for label, counts in [
        *((rule_id, report.counts_for(rule_id)) for rule_id in RULE_IDS),
        ("MICRO-AVERAGE", report.micro_counts),
    ]:
        print(
            f"{label:<28} {counts.tp:>3} {counts.fp:>3} {counts.fn:>3} {counts.tn:>3} "
            f"{format_metric(counts.precision):>10} {format_metric(counts.recall):>9} "
            f"{format_metric(counts.f1):>9} {format_metric(counts.false_positive_rate):>9}"
        )
    print(f"Total decisions: {report.micro_counts.total}")
    print("Descriptive synthetic results only; not production detection accuracy.")


if __name__ == "__main__":
    main()
