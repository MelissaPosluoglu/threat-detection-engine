"""Presentation data and HTML tests without requiring dashboard extras."""

from dataclasses import replace
import unittest

from dashboard_evaluation import (
    MICRO_SCOPE,
    chart_data,
    changes_html,
    counts_for_scope,
    delta_text,
    error_detail_html,
    errors_html,
    filtered_errors,
    heading_html,
    matrix_html,
    metric_text,
    performance_html,
    scorecard_html,
    threshold_label,
)
from threat_detection_engine.evaluation import RULE_IDS, ConfusionCounts, load_evaluation_scenarios
from threat_detection_engine.evaluation_study import (
    StudyAxis,
    compare_decisions,
    run_threshold_study,
)


class EvaluationPresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.study = run_threshold_study(load_evaluation_scenarios())
        cls.report = cls.study.baseline
        cls.trial = next(t for t in cls.study.trials if t.is_baseline)

    def test_micro_and_rule_scope_counts(self):
        self.assertEqual(counts_for_scope(self.report, MICRO_SCOPE), ConfusionCounts(15,5,5,47))
        self.assertEqual(counts_for_scope(self.report, RULE_IDS[2]), ConfusionCounts(2,2,3,17))

    def test_undefined_metrics_and_deltas(self):
        self.assertEqual(metric_text(None), "N/A")
        self.assertEqual(delta_text(None, .5), "Not comparable")
        self.assertEqual(delta_text(.75, .75), "0.00 pp")
        self.assertEqual(delta_text(.6, .75), "-15.00 pp")
        self.assertEqual(delta_text(.8, .75), "+5.00 pp")

    def test_threshold_labels_distinguish_baseline_and_units(self):
        self.assertEqual(threshold_label(StudyAxis.BRUTE_FORCE,5,mark_baseline=True), "5 · baseline")
        self.assertEqual(threshold_label(StudyAxis.COMPROMISE,30), "30 s")
        self.assertEqual(threshold_label(StudyAxis.COMPROMISE,300,mark_baseline=True), "5 min · baseline")

    def test_header_uses_actual_fixture_counts(self):
        page = heading_html(self.report)
        for count in (24, 137, 72):
            self.assertIn(f"<strong>{count}</strong>", page)

    def test_matrix_cells_map_to_correct_outcomes(self):
        matrix = matrix_html(ConfusionCounts(tp=2, fp=3, fn=5, tn=7))
        for label, count in (("TP · True positive",2),("FN · False negative",5),
                             ("FP · False positive",3),("TN · True negative",7)):
            self.assertIn(f"<span>{label}</span><strong>{count}</strong>", matrix)

    def test_scorecard_changes_with_trial_and_scope(self):
        card = scorecard_html(self.report, self.report, self.trial, MICRO_SCOPE)
        self.assertIn("Default configuration", card)
        self.assertEqual(card.count("75.00%"), 3)
        self.assertIn("9.62%", card)
        trial = next(t for t in self.study.trials_for(StudyAxis.PASSWORD_SPRAYING) if t.value == 7)
        card = scorecard_html(trial.report, self.report, trial, RULE_IDS[1])
        self.assertIn("Experimental configuration", card)
        self.assertIn("100.00%", card)
        self.assertIn("16.67%", card)
        self.assertIn("24 scenario/rule decisions", card)

    def test_chart_uses_target_rule_and_undefined_points(self):
        points = chart_data(self.study, StudyAxis.BRUTE_FORCE)
        self.assertEqual([p["value"] for p in points], [3,4,5,6,7])
        self.assertEqual(sum(p["baseline"] for p in points), 1)
        self.assertAlmostEqual(points[2]["precision"], .8)
        self.assertIsNone(points[-1]["precision"])
        self.assertEqual(points[-1]["recall"], 0)

    def test_performance_table_includes_every_rule_and_micro(self):
        table = performance_html(self.report, RULE_IDS[0])
        for label in ("Brute force", "Password spraying", "Account compromise", "Micro-average"):
            self.assertIn(label, table)
        self.assertEqual(table.count('class="selected"'), 1)
        self.assertIn("75.00%", table)

    def test_error_filters_use_scope_and_outcome(self):
        self.assertEqual(len(filtered_errors(self.report, MICRO_SCOPE)), 10)
        self.assertEqual(len(filtered_errors(self.report, MICRO_SCOPE, "FP")), 5)
        self.assertEqual(len(filtered_errors(self.report, RULE_IDS[2], "FN")), 3)
        with self.assertRaises(ValueError):
            filtered_errors(self.report, MICRO_SCOPE, "TP")

    def test_error_details_escape_fixture_content(self):
        error = filtered_errors(self.report, MICRO_SCOPE)[0]
        changed = replace(error, title='<script>alert(1)</script>', narrative='<img src=x>')
        scenario = next(s for s in self.report.scenarios if s.scenario_id == error.scenario_id)
        for html in (errors_html([changed]), error_detail_html(changed, scenario)):
            self.assertNotIn("<script>", html)
            self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img src=x&gt;", error_detail_html(changed, scenario))

    def test_change_table_renders_actual_outcome_change(self):
        trial = next(t for t in self.study.trials_for(StudyAxis.BRUTE_FORCE) if t.value == 3)
        changes = compare_decisions(self.report, trial.report)
        table = changes_html(changes)
        self.assertIn("EVAL-011", table)
        self.assertIn('evaluation-badge fn">FN', table)
        self.assertIn('evaluation-badge tp">TP', table)


if __name__ == "__main__":
    unittest.main()
