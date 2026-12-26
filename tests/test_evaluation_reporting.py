"""Regression tests for synthetic evaluation exports and download state."""
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pypdf import PdfReader

import dashboard_evaluation_reporting as ui
from threat_detection_engine.evaluation import RULE_IDS, load_evaluation_scenarios
from threat_detection_engine.evaluation_reporting import (
    MICRO_SCOPE, evaluate_fixture, select_export, fixture_fingerprint, export_payload,
    render_evaluation_json, render_evaluation_pdf, export_filename, main,
)
from threat_detection_engine.evaluation_study import StudyAxis, compare_decisions
from threat_detection_engine.reporting import ReportError


class EvaluationReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = load_evaluation_scenarios()
        cls.study_run = evaluate_fixture(cls.scenarios)

    def setUp(self):
        self.baseline = select_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5)

    def alternative(self, axis=StudyAxis.PASSWORD_SPRAYING, threshold=7, scope=RULE_IDS[1]):
        return select_export(self.__class__.study_run, axis, threshold, scope)

    def test_baseline_counts_and_decisions(self):
        p = export_payload(self.baseline)
        m = p["metrics"]["selected"]
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"]), (15, 5, 5, 47))
        self.assertEqual(m["total"], 72)
        self.assertEqual(m["precision"], .75)
        self.assertEqual(len(p["decisions"]), 72)
        self.assertEqual(len(p["incorrect_decisions"]), 10)
        self.assertEqual(p["changes_vs_baseline"], [])

    def test_single_rule_scope(self):
        p = export_payload(self.alternative())
        m = p["metrics"]["selected"]
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"]), (1, 0, 5, 18))
        self.assertAlmostEqual(m["recall"], 1/6)
        self.assertEqual(len(p["decisions"]), 24)
        self.assertEqual({d["rule_id"] for d in p["decisions"]}, {RULE_IDS[1]})
        self.assertEqual(len(p["incorrect_decisions"]), 5)

    def test_undefined_metrics_are_null(self):
        b = render_evaluation_json(self.alternative(StudyAxis.BRUTE_FORCE, 7, RULE_IDS[0]))
        p = json.loads(b)
        self.assertIsNone(p["metrics"]["selected"]["precision"])
        self.assertEqual(p["metrics"]["selected"]["f1"], 0)
        self.assertIsNone(p["metrics"]["delta_percentage_points"]["precision"])
        self.assertNotIn(b"NaN", b)

    def test_fingerprint_order_independent(self):
        reordered = tuple(replace(s, events=tuple(reversed(s.events))) for s in reversed(self.scenarios))
        self.assertEqual(fixture_fingerprint(reordered), self.__class__.study_run.fixture_sha256)

    def test_fingerprint_changes_with_input(self):
        case = self.scenarios[0]
        changed = (replace(case, title=case.title + " changed"), *self.scenarios[1:])
        self.assertNotEqual(fixture_fingerprint(changed), self.__class__.study_run.fixture_sha256)

    def test_all_rule_metrics_match_study(self):
        export = self.alternative()
        p = export_payload(export)
        for row in p["all_rule_metrics"]:
            report = export.trial.report
            expected = report.micro_counts if row["scope"] == MICRO_SCOPE else report.counts_for(row["scope"])
            self.assertEqual(row["selected"]["total"], expected.total)
            self.assertEqual(row["selected"]["f1"], expected.f1)

    def test_sensitivity_targets_axis_not_scope(self):
        export = self.alternative(scope=RULE_IDS[0])
        t = export_payload(export)["threshold_sensitivity"]
        self.assertEqual(t["rule_id"], RULE_IDS[1])
        self.assertEqual([x["threshold"] for x in t["trials"]], [3, 4, 5, 6, 7])
        self.assertEqual([x["threshold"] for x in t["trials"] if x["is_baseline"]], [5])
        self.assertEqual([x["threshold"] for x in t["trials"] if x["is_selected"]], [7])

    def test_changes_and_settings(self):
        export = self.alternative(scope=MICRO_SCOPE)
        p = export_payload(export)
        self.assertEqual(len(p["changes_vs_baseline"]), len(compare_decisions(export.run.study.baseline, export.trial.report)))
        selected = p["experiment"]["selected_settings"]
        prior = p["experiment"]["baseline_settings"]
        self.assertEqual(selected["spraying_min_users"], 7)
        self.assertEqual(prior["spraying_min_users"], 5)
        self.assertEqual(selected["brute_force_window_seconds"], prior["brute_force_window_seconds"])
        self.assertEqual(selected["compromise_follow_up_seconds"], prior["compromise_follow_up_seconds"])

    def test_timestamp_is_normalized_and_aware(self):
        dt = datetime(2026, 12, 26, 12, tzinfo=timezone(timedelta(hours=1)))
        e = select_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5, generated_at=dt)
        self.assertEqual(export_payload(e)["generated_at_utc"], "2026-12-26T11:00:00+00:00")
        with self.assertRaises(ValueError):
            select_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5, generated_at=dt.replace(tzinfo=None))

    def test_invalid_selection_rejected(self):
        for threshold, scope in ((2, MICRO_SCOPE), (5, "invalid"), (True, MICRO_SCOPE)):
            with self.assertRaises(ValueError):
                select_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, threshold, scope)
        with self.assertRaises(ValueError):
            export_filename(self.baseline, "csv")

    def test_pdf_baseline_content(self):
        pdf = PdfReader(BytesIO(render_evaluation_pdf(self.baseline)))
        self.assertGreaterEqual(len(pdf.pages), 3)
        text = "\n".join(p.extract_text() for p in pdf.pages)
        for expected in ("Detection evaluation report", "75.00%", "9.62%", "Threshold sensitivity",
                         "Error analysis", "not real-world", self.__class__.study_run.fixture_sha256):
            self.assertIn(expected, text)

    def test_pdf_undefined_precision(self):
        export = self.alternative(StudyAxis.BRUTE_FORCE, 7, RULE_IDS[0])
        pdf = PdfReader(BytesIO(render_evaluation_pdf(export)))
        self.assertIn("N/A", pdf.pages[0].extract_text())
        self.assertIn("0.00%", pdf.pages[0].extract_text())

    def test_cli_writes_and_refuses_overwrite(self):
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            target = Path(folder) / "new.json"
            args = ["--output", str(target)]
            self.assertEqual(main(args), 0)
            first = target.read_bytes()
            self.assertEqual(json.loads(first)["metrics"]["selected"]["total"], 72)
            with self.assertRaises(SystemExit) as exc:
                main(args)
            self.assertEqual(exc.exception.code, 1)
            self.assertEqual(target.read_bytes(), first)

    def test_downloads_share_context_and_timestamp(self):
        st = self.fake_streamlit(True)
        with patch.dict(sys.modules, {"streamlit": st}):
            ui.render_evaluation_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5, MICRO_SCOPE)
        self.assertEqual(st.download_button.call_count, 2)
        prepared = st.session_state[ui.EXPORT_STATE_KEY]
        self.assertTrue(prepared.pdf.startswith(b"%PDF-"))
        payload = json.loads(prepared.json)
        self.assertEqual(payload["experiment"]["threshold"], 5)
        self.assertEqual(payload["scope"]["id"], MICRO_SCOPE)
        text = PdfReader(BytesIO(prepared.pdf)).pages[0].extract_text()
        self.assertIn(prepared.generated_at, text)

    def test_selection_change_discards_downloads(self):
        st = self.fake_streamlit(True)
        with patch.dict(sys.modules, {"streamlit": st}):
            ui.render_evaluation_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5, MICRO_SCOPE)
            st.button.return_value = False
            st.download_button.reset_mock()
            ui.render_evaluation_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 7, MICRO_SCOPE)
        self.assertNotIn(ui.EXPORT_STATE_KEY, st.session_state)
        st.download_button.assert_not_called()

    def test_failed_preparation_removes_old_downloads(self):
        st = self.fake_streamlit(True)
        with patch.dict(sys.modules, {"streamlit": st}):
            ui.render_evaluation_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5, MICRO_SCOPE)
            st.download_button.reset_mock()
            with patch.object(ui, "render_evaluation_json", side_effect=ReportError("test error")):
                ui.render_evaluation_export(self.__class__.study_run, StudyAxis.BRUTE_FORCE, 5, MICRO_SCOPE)
        self.assertNotIn(ui.EXPORT_STATE_KEY, st.session_state)
        st.download_button.assert_not_called()
        st.error.assert_called_once()

    @staticmethod
    def fake_streamlit(click):
        return SimpleNamespace(
            session_state={}, expander=lambda *a, **k: nullcontext(),
            spinner=lambda *a, **k: nullcontext(), columns=lambda n: [nullcontext() for _ in range(n)],
            button=Mock(return_value=click), download_button=Mock(), caption=Mock(), error=Mock(),
        )
