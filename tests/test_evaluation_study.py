from dataclasses import replace
from datetime import timedelta
import unittest

from threat_detection_engine.config import (
    AccountCompromiseConfig,
    BruteForceConfig,
    PasswordSprayingConfig,
)
from threat_detection_engine.evaluation import (
    RULE_IDS,
    ConfusionCounts,
    EvaluationReport,
    evaluate_scenarios,
    load_evaluation_scenarios,
)
from threat_detection_engine.evaluation_study import (
    AXIS_VALUES,
    DEFAULT_SETTINGS,
    EvaluationSettings,
    StudyAxis,
    compare_decisions,
    decision_errors,
    evaluate_with_settings,
    run_threshold_study,
)


GUESSING, SPRAYING, COMPROMISE = RULE_IDS


class EvaluationSettingsTests(unittest.TestCase):
    def test_defaults_match_detection_config(self):
        self.assertEqual(DEFAULT_SETTINGS.brute_force_min_failures, BruteForceConfig().min_failures)
        self.assertEqual(DEFAULT_SETTINGS.spraying_min_users, PasswordSprayingConfig().min_distinct_users)
        self.assertEqual(
            timedelta(seconds=DEFAULT_SETTINGS.compromise_follow_up_seconds),
            AccountCompromiseConfig().follow_up_window,
        )

    def test_invalid_settings_rejected(self):
        for name, value in (
            ("brute_force_min_failures", 1),
            ("spraying_min_users", 1),
            ("compromise_follow_up_seconds", 0),
            ("brute_force_min_failures", 3.5),
            ("spraying_min_users", True),
        ):
            with self.assertRaises(ValueError):
                replace(DEFAULT_SETTINGS, **{name: value})

    def test_only_selected_setting_is_replaced(self):
        self.assertEqual(
            DEFAULT_SETTINGS.with_threshold(StudyAxis.BRUTE_FORCE, 3),
            EvaluationSettings(3, DEFAULT_SETTINGS.spraying_min_users, DEFAULT_SETTINGS.compromise_follow_up_seconds),
        )
        self.assertEqual(DEFAULT_SETTINGS.brute_force_min_failures, 5)


class ThresholdStudyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = load_evaluation_scenarios()
        cls.study = run_threshold_study(iter(cls.scenarios))

    def trial(self, axis, value):
        return next(t for t in self.study.trials_for(axis) if t.value == value)

    def test_trial_grid_contains_baseline_once_per_axis(self):
        self.assertEqual(len(self.study.trials), 15)
        for axis, values in AXIS_VALUES.items():
            trials = self.study.trials_for(axis)
            self.assertEqual(tuple(t.value for t in trials), values)
            baseline_trial, = [t for t in trials if t.is_baseline]
            self.assertEqual(baseline_trial.report, self.study.baseline)

    def test_baseline_matches_existing_evaluation_and_remains_unchanged(self):
        direct = evaluate_scenarios(self.scenarios)
        self.assertEqual(direct, self.study.baseline)
        self.assertEqual(evaluate_with_settings(self.scenarios), direct)
        self.assertEqual(direct.micro_counts, ConfusionCounts(15, 5, 5, 47))

    def test_one_factor_per_trial(self):
        for trial in self.study.trials:
            changes = [
                axis for axis in StudyAxis
                if getattr(trial.settings, axis.value) != getattr(DEFAULT_SETTINGS, axis.value)
            ]
            self.assertEqual(changes, [] if trial.is_baseline else [trial.axis])

    def test_equal_decision_counts_and_ground_truth_in_every_trial(self):
        for trial in self.study.trials:
            self.assertEqual(trial.report.micro_counts.total, 72)
            self.assertEqual(trial.report.event_count, 137)
            for rule in RULE_IDS:
                counts = trial.report.counts_for(rule)
                baseline = self.study.baseline.counts_for(rule)
                self.assertEqual(counts.tp + counts.fn, baseline.tp + baseline.fn)
                self.assertEqual(counts.fp + counts.tn, baseline.fp + baseline.tn)

    def test_brute_force_sensitivity(self):
        low = self.trial(StudyAxis.BRUTE_FORCE, 3)
        high = self.trial(StudyAxis.BRUTE_FORCE, 7)
        self.assertEqual(low.report.counts_for(GUESSING), ConfusionCounts(9, 2, 0, 13))
        self.assertEqual(high.report.counts_for(GUESSING), ConfusionCounts(0, 0, 9, 15))
        self.assertIsNone(high.report.counts_for(GUESSING).precision)

    def test_spraying_sensitivity_tradeoff(self):
        low = self.trial(StudyAxis.PASSWORD_SPRAYING, 3)
        high = self.trial(StudyAxis.PASSWORD_SPRAYING, 7)
        self.assertEqual(low.report.counts_for(SPRAYING), ConfusionCounts(6, 2, 0, 16))
        self.assertEqual(high.report.counts_for(SPRAYING), ConfusionCounts(1, 0, 5, 18))
        self.assertEqual(high.report.counts_for(SPRAYING).precision, 1)
        self.assertAlmostEqual(high.report.counts_for(SPRAYING).recall, 1 / 6)

    def test_compromise_follow_up_sensitivity(self):
        short = self.trial(StudyAxis.COMPROMISE, 30)
        self.assertEqual(short.report.counts_for(COMPROMISE), ConfusionCounts(0, 1, 5, 18))

    def test_brute_force_change_affects_dependent_compromise_rule(self):
        trial = self.trial(StudyAxis.BRUTE_FORCE, 6)
        self.assertEqual(trial.report.counts_for(COMPROMISE), ConfusionCounts(1,1,4,18))
        self.assertEqual(trial.report.counts_for(SPRAYING), self.study.baseline.counts_for(SPRAYING))
        changes = compare_decisions(self.study.baseline, trial.report)
        self.assertTrue(any(c.rule_id == COMPROMISE for c in changes))

    def test_spraying_change_does_not_affect_other_rules(self):
        for trial in self.study.trials_for(StudyAxis.PASSWORD_SPRAYING):
            for rule in (GUESSING, COMPROMISE):
                self.assertEqual(trial.report.counts_for(rule), self.study.baseline.counts_for(rule))
                self.assertFalse(any(c.rule_id == rule for c in compare_decisions(self.study.baseline, trial.report)))

    def test_baseline_error_list_matches_confusion_counts(self):
        errors = decision_errors(self.study.baseline)
        self.assertEqual(len(errors), 10)
        self.assertEqual(sum(e.outcome == "FP" for e in errors), 5)
        self.assertEqual(sum(e.outcome == "FN" for e in errors), 5)
        for rule in RULE_IDS:
            filtered = decision_errors(self.study.baseline, rule_id=rule)
            counts = self.study.baseline.counts_for(rule)
            self.assertEqual(len(filtered), counts.fp + counts.fn)
            self.assertTrue(all(error.rule_id == rule and error.narrative for error in filtered))
        with self.assertRaises(ValueError):
            decision_errors(self.study.baseline, rule_id="UNKNOWN")

    def test_decision_comparison_reports_improvement(self):
        trial = self.trial(StudyAxis.BRUTE_FORCE, 3)
        changes = compare_decisions(self.study.baseline, trial.report)
        self.assertTrue(any(
            c.scenario_id == "EVAL-011" and c.rule_id == GUESSING
            and c.baseline == "FN" and c.current == "TP"
            for c in changes
        ))

    def test_identical_and_reordered_reports_have_no_changes(self):
        self.assertEqual(compare_decisions(self.study.baseline, self.study.baseline), ())
        reversed_report = EvaluationReport(tuple(reversed(self.study.baseline.scenarios)))
        self.assertEqual(compare_decisions(self.study.baseline, reversed_report), ())

    def test_different_ground_truth_or_scenarios_rejected(self):
        original = self.study.baseline.scenarios
        with self.assertRaises(ValueError):
            compare_decisions(self.study.baseline, EvaluationReport(original[1:]))
        relabeled = replace(original[0], expected_rules=frozenset({GUESSING}))
        with self.assertRaises(ValueError):
            compare_decisions(self.study.baseline, EvaluationReport((relabeled, *original[1:])))


if __name__ == "__main__":
    unittest.main()
