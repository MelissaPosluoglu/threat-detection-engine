import csv
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from threat_detection_engine.config import BruteForceConfig
from threat_detection_engine.evaluation import (
    DEFAULT_DATASET,
    RULE_IDS,
    ConfusionCounts,
    EvaluationScenario,
    evaluate_scenarios,
    format_metric,
    load_evaluation_scenarios,
)
from threat_detection_engine.models import AuthenticationEvent, AuthenticationOutcome


GUESSING, SPRAYING, COMPROMISE = RULE_IDS


def failure(event_id, seconds):
    return AuthenticationEvent(
        event_id=event_id,
        timestamp=datetime(2026, 2, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds),
        username="alice",
        source_ip="192.0.2.10",
        host="auth-01",
        outcome=AuthenticationOutcome.FAILURE,
    )


def case(scenario_id, count, expected=(), start=0):
    return EvaluationScenario(
        scenario_id, "Test scenario", "Synthetic stipulated context.",
        tuple(failure(f"{scenario_id}-{i}", start+i*10) for i in range(count)),
        frozenset(expected),
    )


class ConfusionMetricTests(unittest.TestCase):
    def test_metric_formulas(self):
        counts = ConfusionCounts(tp=6, fp=2, fn=3, tn=9)
        self.assertEqual(counts.total, 20)
        self.assertAlmostEqual(counts.precision, 6/8)
        self.assertAlmostEqual(counts.recall, 6/9)
        self.assertAlmostEqual(counts.f1, 12/17)
        self.assertAlmostEqual(counts.false_positive_rate, 2/11)
        self.assertAlmostEqual(counts.accuracy, 15/20)

    def test_zero_denominators_are_undefined(self):
        empty = ConfusionCounts()
        for value in (empty.precision, empty.recall, empty.f1,
                      empty.false_positive_rate, empty.accuracy):
            self.assertIsNone(value)
        self.assertEqual(format_metric(None), "N/A")
        self.assertEqual(format_metric(0), "0.00%")

    def test_defined_zero_metrics_are_not_undefined(self):
        counts = ConfusionCounts(fn=1, tn=2)
        self.assertIsNone(counts.precision)
        self.assertEqual(counts.recall, 0)
        self.assertEqual(counts.f1, 0)
        self.assertEqual(counts.false_positive_rate, 0)
        self.assertEqual(counts.accuracy, 2/3)

    def test_negative_counts_rejected(self):
        with self.assertRaises(ValueError):
            ConfusionCounts(fp=-1)


class EvaluationDecisionTests(unittest.TestCase):
    def test_four_outcomes_and_rule_specific_labels(self):
        report = evaluate_scenarios([
            case("TP", 5, [GUESSING]),
            case("FP", 5),
            case("FN", 2, [GUESSING]),
            case("TN", 2),
        ])
        self.assertEqual(report.counts_for(GUESSING), ConfusionCounts(1,1,1,1))
        self.assertEqual(report.counts_for(SPRAYING), ConfusionCounts(tn=4))
        self.assertEqual(report.counts_for(COMPROMISE), ConfusionCounts(tn=4))
        self.assertEqual(report.micro_counts, ConfusionCounts(1,1,1,9))

    def test_scenarios_are_never_combined(self):
        # Same entity, overlapping timestamps; individually below threshold.
        report = evaluate_scenarios([case("A", 3), case("B", 3)])
        self.assertEqual(report.alert_count, 0)
        self.assertEqual(report.micro_counts, ConfusionCounts(tn=6))

    def test_multiple_alerts_are_one_decision(self):
        first = case("A", 5, [GUESSING])
        second = case("B", 5, start=900)
        combined = replace(first, events=first.events+second.events)
        report = evaluate_scenarios([combined])
        self.assertEqual(report.alert_count, 2)
        self.assertEqual(report.counts_for(GUESSING), ConfusionCounts(tp=1))
        self.assertEqual(report.micro_counts.total, 3)

    def test_config_is_forwarded_to_detection(self):
        scenario = case("A", 3, [GUESSING])
        default = evaluate_scenarios([scenario])
        adjusted = evaluate_scenarios([scenario], brute_force_config=BruteForceConfig(min_failures=3))
        self.assertEqual(default.counts_for(GUESSING).fn, 1)
        self.assertEqual(adjusted.counts_for(GUESSING).tp, 1)

    def test_wrong_rule_is_not_true_positive(self):
        report = evaluate_scenarios([case("A",5,[SPRAYING])])
        self.assertEqual(report.counts_for(GUESSING).fp, 1)
        self.assertEqual(report.counts_for(SPRAYING).fn, 1)

    def test_empty_input_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_scenarios([])
        with self.assertRaises(ValueError):
            evaluate_scenarios([case("A",0)])

    def test_duplicate_scenario_ids_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_scenarios([case("A",2),case("A",2)])

    def test_unknown_rule_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_scenarios([case("A",2,["UNKNOWN"])])
        report = evaluate_scenarios([case("A",2)])
        with self.assertRaises(ValueError):
            report.counts_for("UNKNOWN")

    def test_fixture_baseline_is_reproducible(self):
        scenarios = load_evaluation_scenarios(DEFAULT_DATASET)
        report = evaluate_scenarios(scenarios)
        self.assertEqual(len(report.scenarios), 24)
        self.assertEqual(report.event_count, 137)
        self.assertEqual(report.alert_count, 21)
        self.assertEqual(report.counts_for(GUESSING), ConfusionCounts(8,2,1,13))
        self.assertEqual(report.counts_for(SPRAYING), ConfusionCounts(5,1,1,17))
        self.assertEqual(report.counts_for(COMPROMISE), ConfusionCounts(2,2,3,17))
        self.assertEqual(report.micro_counts, ConfusionCounts(15,5,5,47))


class EvaluationInputTests(unittest.TestCase):
    LABEL_COLUMNS = ["scenario_id","title","narrative","password_guessing",
                     "password_spraying","account_compromise"]
    EVENT_COLUMNS = ["scenario_id","id","time","user","src_ip","destination_host","result"]

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.labels = [["A","Example","Independent scenario description","1","0","0"]]
        self.events = [["A","EV-1","2026-02-01T10:00:00+01:00","alice","192.0.2.10","auth-01","FAILURE"]]

    def write_fixture(self, labels=None, events=None, label_columns=None, event_columns=None):
        for name, headers, rows in (
            ("scenarios.csv", label_columns or self.LABEL_COLUMNS, self.labels if labels is None else labels),
            ("events.csv", event_columns or self.EVENT_COLUMNS, self.events if events is None else events),
        ):
            with (self.root/name).open("w",encoding="utf-8",newline="") as file:
                writer = csv.writer(file)
                writer.writerow(headers)
                writer.writerows(rows)

    def test_loads_log_and_separate_label(self):
        self.write_fixture()
        scenario, = load_evaluation_scenarios(self.root)
        self.assertEqual(scenario.expected_rules, frozenset([GUESSING]))
        self.assertEqual(scenario.events[0].timestamp.hour, 9)
        self.assertEqual(scenario.events[0].event_id, "EV-1")
        self.assertEqual(evaluate_scenarios([scenario]).counts_for(GUESSING).fn, 1)

    def test_invalid_label(self):
        self.labels[0][-1] = "unknown"
        self.write_fixture()
        with self.assertRaisesRegex(ValueError,"labels must be 0 or 1"):
            load_evaluation_scenarios(self.root)

    def test_missing_label_column(self):
        self.write_fixture(label_columns=self.LABEL_COLUMNS[:-1])
        with self.assertRaisesRegex(ValueError,"column names"):
            load_evaluation_scenarios(self.root)

    def test_unknown_event_scenario(self):
        self.events[0][0] = "MISSING"
        self.write_fixture()
        with self.assertRaisesRegex(ValueError,"unknown scenario"):
            load_evaluation_scenarios(self.root)

    def test_duplicate_scenario_in_manifest(self):
        self.write_fixture(labels=self.labels*2)
        with self.assertRaisesRegex(ValueError,"duplicate scenario"):
            load_evaluation_scenarios(self.root)

    def test_duplicate_event_across_scenarios(self):
        duplicate = self.events[0].copy()
        duplicate[0] = "B"
        second_label = self.labels[0].copy()
        second_label[0] = "B"
        self.write_fixture(labels=self.labels+[second_label],events=self.events+[duplicate])
        with self.assertRaisesRegex(ValueError,"duplicate event"):
            load_evaluation_scenarios(self.root)

    def test_missing_scenario_events(self):
        self.write_fixture(events=[])
        with self.assertRaisesRegex(ValueError,"has no events"):
            load_evaluation_scenarios(self.root)

    def test_invalid_authentication_event(self):
        self.events[0][2] = "2026-02-01T10:00:00"
        self.write_fixture()
        with self.assertRaisesRegex(ValueError,"timezone"):
            load_evaluation_scenarios(self.root)

    def test_extra_value_rejected(self):
        self.events[0].append("unexpected")
        self.write_fixture()
        with self.assertRaisesRegex(ValueError,"missing or extra values"):
            load_evaluation_scenarios(self.root)


if __name__ == "__main__":
    unittest.main()
