"""One-factor-at-a-time sensitivity analysis on labeled authentication scenarios."""

import argparse
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import timedelta
from enum import Enum
from pathlib import Path

from threat_detection_engine.config import (
    AccountCompromiseConfig,
    BruteForceConfig,
    PasswordSprayingConfig,
)
from threat_detection_engine.evaluation import (
    DEFAULT_DATASET,
    RULE_IDS,
    EvaluationReport,
    EvaluationScenario,
    evaluate_scenarios,
    format_metric,
    load_evaluation_scenarios,
)


class StudyAxis(str, Enum):
    BRUTE_FORCE = "brute_force_min_failures"
    PASSWORD_SPRAYING = "spraying_min_users"
    COMPROMISE = "compromise_follow_up_seconds"


RULE_FOR_AXIS = {
    StudyAxis.BRUTE_FORCE: "AUTH-BRUTE-FORCE",
    StudyAxis.PASSWORD_SPRAYING: "AUTH-PASSWORD-SPRAYING",
    StudyAxis.COMPROMISE: "AUTH-POTENTIAL-COMPROMISE",
}
AXIS_VALUES = {
    StudyAxis.BRUTE_FORCE: (3, 4, 5, 6, 7),
    StudyAxis.PASSWORD_SPRAYING: (3, 4, 5, 6, 7),
    StudyAxis.COMPROMISE: (30, 60, 180, 300, 600),
}


@dataclass(frozen=True, slots=True)
class EvaluationSettings:
    """Temporary settings for evaluation only; other windows remain at defaults."""

    brute_force_min_failures: int = BruteForceConfig().min_failures
    spraying_min_users: int = PasswordSprayingConfig().min_distinct_users
    compromise_follow_up_seconds: int = int(AccountCompromiseConfig().follow_up_window.total_seconds())

    def __post_init__(self):
        if type(self.brute_force_min_failures) is not int or self.brute_force_min_failures < 2:
            raise ValueError("Brute-force minimum must be an integer >= 2")
        if type(self.spraying_min_users) is not int or self.spraying_min_users < 2:
            raise ValueError("Spraying minimum must be an integer >= 2")
        if type(self.compromise_follow_up_seconds) is not int or self.compromise_follow_up_seconds <= 0:
            raise ValueError("Compromise follow-up must be positive whole seconds")

    def with_threshold(self, axis: StudyAxis, value: int) -> "EvaluationSettings":
        return replace(self, **{StudyAxis(axis).value: value})


DEFAULT_SETTINGS = EvaluationSettings()


@dataclass(frozen=True, slots=True)
class ThresholdTrial:
    axis: StudyAxis
    value: int
    settings: EvaluationSettings
    report: EvaluationReport

    @property
    def is_baseline(self) -> bool:
        return self.settings == DEFAULT_SETTINGS


@dataclass(frozen=True, slots=True)
class DecisionError:
    scenario_id: str
    title: str
    narrative: str
    rule_id: str
    outcome: str


@dataclass(frozen=True, slots=True)
class DecisionChange:
    scenario_id: str
    title: str
    rule_id: str
    baseline: str
    current: str


@dataclass(frozen=True, slots=True)
class ThresholdStudy:
    baseline: EvaluationReport
    trials: tuple[ThresholdTrial, ...]

    def trials_for(self, axis: StudyAxis) -> tuple[ThresholdTrial, ...]:
        axis = StudyAxis(axis)
        return tuple(trial for trial in self.trials if trial.axis == axis)


def evaluate_with_settings(
    scenarios: Iterable[EvaluationScenario],
    settings: EvaluationSettings = DEFAULT_SETTINGS,
) -> EvaluationReport:
    """Pass temporary settings to detection; never write a database or config."""
    return evaluate_scenarios(
        scenarios,
        brute_force_config=BruteForceConfig(min_failures=settings.brute_force_min_failures),
        password_spraying_config=PasswordSprayingConfig(min_distinct_users=settings.spraying_min_users),
        account_compromise_config=AccountCompromiseConfig(
            follow_up_window=timedelta(seconds=settings.compromise_follow_up_seconds),
        ),
    )


def run_threshold_study(scenarios: Iterable[EvaluationScenario]) -> ThresholdStudy:
    """Compare fixed alternatives while holding other settings at baseline."""
    scenarios = tuple(scenarios)
    baseline = evaluate_with_settings(scenarios)
    trials = []
    for axis, values in AXIS_VALUES.items():
        for value in values:
            settings = DEFAULT_SETTINGS.with_threshold(axis, value)
            report = baseline if settings == DEFAULT_SETTINGS else evaluate_with_settings(scenarios, settings)
            trials.append(ThresholdTrial(axis, value, settings, report))
    return ThresholdStudy(baseline, tuple(trials))


def decision_errors(
    report: EvaluationReport, *, rule_id: str | None = None,
) -> tuple[DecisionError, ...]:
    """Expose false-positive and false-negative decisions with labeled context."""
    if rule_id is not None and rule_id not in RULE_IDS:
        raise ValueError(f"Unknown evaluation rule: {rule_id}")
    errors = []
    for scenario in report.scenarios:
        for rule in RULE_IDS if rule_id is None else (rule_id,):
            outcome = scenario.outcome(rule)
            if outcome in {"FP", "FN"}:
                errors.append(DecisionError(
                    scenario.scenario_id, scenario.title, scenario.narrative, rule, outcome,
                ))
    return tuple(errors)


def compare_decisions(baseline: EvaluationReport, current: EvaluationReport) -> tuple[DecisionChange, ...]:
    """Compare outcomes for the same scenario labels, including cross-rule effects."""
    original = {scenario.scenario_id: scenario for scenario in baseline.scenarios}
    updated = {scenario.scenario_id: scenario for scenario in current.scenarios}
    if (
        len(original) != len(baseline.scenarios)
        or len(updated) != len(current.scenarios)
        or original.keys() != updated.keys()
    ):
        raise ValueError("Reports must contain the same unique scenarios")
    changes = []
    for scenario_id, previous in original.items():
        latest = updated[scenario_id]
        if (
            previous.expected_rules != latest.expected_rules
            or previous.event_count != latest.event_count
            or previous.title != latest.title
            or previous.narrative != latest.narrative
        ):
            raise ValueError("Reports must use the same labeled scenario metadata")
        for rule in RULE_IDS:
            old_outcome, new_outcome = previous.outcome(rule), latest.outcome(rule)
            if old_outcome != new_outcome:
                changes.append(DecisionChange(
                    scenario_id, previous.title, rule, old_outcome, new_outcome,
                ))
    return tuple(changes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=DEFAULT_DATASET)
    args = parser.parse_args()
    study = run_threshold_study(load_evaluation_scenarios(args.dataset_dir))
    print("Synthetic threshold study | one factor at a time")
    print(f"Scenarios: {len(study.baseline.scenarios)} | Decisions per trial: {study.baseline.micro_counts.total}")
    print("Default engine settings and stored analyses are unchanged.")
    for axis in StudyAxis:
        rule = RULE_FOR_AXIS[axis]
        print(f"\n{axis.value} | target {rule}")
        print(f"{'Value':>8} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'Precision':>10} {'Recall':>9} {'F1':>9} {'FPR':>9} {'Micro F1':>10}")
        for trial in study.trials_for(axis):
            counts = trial.report.counts_for(rule)
            value = str(trial.value) + ("*" if trial.is_baseline else "")
            print(
                f"{value:>8} {counts.tp:>3} {counts.fp:>3} {counts.fn:>3} {counts.tn:>3} "
                f"{format_metric(counts.precision):>10} {format_metric(counts.recall):>9} "
                f"{format_metric(counts.f1):>9} {format_metric(counts.false_positive_rate):>9} "
                f"{format_metric(trial.report.micro_counts.f1):>10}"
            )
    print("\nBrute-force sensitivity: dependent compromise rule")
    for trial in study.trials_for(StudyAxis.BRUTE_FORCE):
        counts = trial.report.counts_for(RULE_FOR_AXIS[StudyAxis.COMPROMISE])
        print(f"{trial.value}: TP={counts.tp} FP={counts.fp} FN={counts.fn} TN={counts.tn}")
    print("\nBaseline errors (one row per incorrect scenario/rule decision)")
    for error in decision_errors(study.baseline):
        print(f"{error.scenario_id} {error.outcome:<2} {error.rule_id:<27} {error.title}")
    print("\n* Baseline. Descriptive development-fixture results only; no recommended production threshold.")


if __name__ == "__main__":
    main()
