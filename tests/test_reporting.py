"""Reporting tests use the same synthetic demo and disposable SQLite files."""

from dataclasses import replace
from datetime import datetime, timezone, timedelta
from io import BytesIO, StringIO
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
import sys
from contextlib import nullcontext
from contextlib import closing, redirect_stdout, redirect_stderr

from pypdf import PdfReader

from dashboard_reporting import (
    EXPORT_STATE_KEY, PreparedReport, export_context, matching_prepared_report, render_report_export,
)
from threat_detection_engine.analysis import analyze_log_files, persist_analysis
from threat_detection_engine.models import AlertSeverity, IncidentStatus
from threat_detection_engine.reporting import (
    ReportError, build_incident_report, main, render_incident_pdf, report_filename,
)
from threat_detection_engine.storage import (
    load_analysis, load_incident_snapshot, update_incident_status,
)


ROOT = Path(__file__).resolve().parents[1]
FIXED = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)


def pdf_text(data):
    reader = PdfReader(BytesIO(data), strict=True)
    return reader, "\n".join(page.extract_text() for page in reader.pages)


class IncidentReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = analyze_log_files(sorted((ROOT / "data" / "samples").glob("*.csv")))
        cls.compromise = next(i for i in cls.analysis.incidents if i.severity == AlertSeverity.CRITICAL)
        cls.spraying = next(i for i in cls.analysis.incidents if i.severity == AlertSeverity.HIGH)

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.database = self.directory / "demo # report.db"
        persist_analysis(self.database, self.analysis)

    def report(self, case=None, database=None):
        return build_incident_report(
            database or self.database, (case or self.compromise).incident_id,
            dataset_label="Synthetic demonstration dataset", generated_at=FIXED,
        )

    def test_selected_case_has_only_linked_data(self):
        report = self.report()
        self.assertEqual(report.incident, self.compromise)
        self.assertEqual(len(report.alerts), 2)
        self.assertEqual(len(report.evidence), 6)
        self.assertEqual((report.failures, report.successes), (5, 1))
        self.assertEqual({e.event_id for e in report.evidence}, set(self.compromise.event_ids))
        self.assertEqual({a.alert_id for a in report.alerts}, set(self.compromise.alert_ids))
        self.assertEqual({t.technique_id for t in report.techniques}, {"T1078", "T1110.001"})
        self.assertNotIn("SPR-001", [e.event_id for e in report.evidence])

    def test_other_case_is_separate(self):
        report = self.report(self.spraying)
        self.assertEqual((len(report.alerts), len(report.evidence)), (1, 5))
        self.assertEqual((report.failures, report.successes), (5, 0))
        self.assertEqual([t.technique_id for t in report.techniques], ["T1110.003"])

    def test_snapshot_and_export_do_not_modify_database(self):
        before = self.database.read_bytes()
        expected = load_analysis(self.database)
        report = self.report()
        render_incident_pdf(report)
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(load_analysis(self.database), expected)
        self.assertEqual(list(self.directory.iterdir()), [self.database])

    def test_missing_database_not_created(self):
        missing = self.directory / "missing.db"
        with self.assertRaises(FileNotFoundError):
            self.report(database=missing)
        self.assertFalse(missing.exists())

    def test_unknown_incident_rejected(self):
        with self.assertRaises(KeyError):
            load_incident_snapshot(self.database, "INC-not-present")

    def test_status_history_and_point_in_time_snapshot(self):
        old = self.report()
        for status in (IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING):
            update_incident_status(self.database, self.compromise.incident_id, status)
        new = self.report()
        self.assertEqual(old.incident.status, IncidentStatus.OPEN)
        self.assertEqual(old.history, ())
        self.assertEqual(new.incident.status, IncidentStatus.INVESTIGATING)
        self.assertEqual([h.new_status for h in new.history],
                         [IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING])
        self.assertTrue(all(h.changed_at.utcoffset() == timedelta(0) for h in new.history))

    def test_identical_case_id_in_two_databases_has_separate_history(self):
        separate = self.directory / "separate.db"
        persist_analysis(separate, self.analysis)
        update_incident_status(self.database, self.compromise.incident_id, IncidentStatus.INVESTIGATING)
        self.assertEqual(self.report().incident.status, IncidentStatus.INVESTIGATING)
        self.assertEqual(self.report(database=separate).incident.status, IncidentStatus.OPEN)
        self.assertEqual(self.report(database=separate).history, ())

    def test_inconsistent_history_is_rejected(self):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("UPDATE security_incidents SET status = ? WHERE incident_id = ?",
                               ("resolved", self.compromise.incident_id))
        with self.assertRaisesRegex(ReportError, "history"):
            self.report()

    def test_report_timestamps_and_order(self):
        report = build_incident_report(
            self.database, self.compromise.incident_id,
            generated_at=datetime(2026, 12, 26, 13, tzinfo=timezone(timedelta(hours=1))),
        )
        self.assertEqual(report.generated_at, FIXED)
        self.assertEqual(report.evidence, tuple(sorted(report.evidence, key=lambda e: (e.timestamp, e.event_id))))
        with self.assertRaises(ReportError):
            build_incident_report(self.database, self.compromise.incident_id, generated_at=FIXED.replace(tzinfo=None))

    def test_pdf_contains_expected_content_and_no_unrelated_evidence(self):
        update_incident_status(self.database, self.compromise.incident_id, IncidentStatus.INVESTIGATING)
        report = self.report()
        data = render_incident_pdf(report)
        self.assertTrue(data.startswith(b"%PDF-"))
        reader, text = pdf_text(data)
        self.assertGreaterEqual(len(reader.pages), 2)
        for expected in [report.incident.incident_id, "Investigating", "T1078", "T1110.001",
                         "EVT-004", "EVT-009", "2026-12-26 12:00:00 UTC", "not proof"]:
            self.assertIn(expected, text)
        self.assertNotIn("SPR-001", text)
        self.assertNotIn(str(self.database), text)
        self.assertEqual(reader.metadata.title, "Incident investigation report")
        self.assertRegex(report_filename(report), r"^incident-[0-9a-f]{16}\.pdf$")

    def test_pdf_escapes_markup_and_represents_unrenderable_text(self):
        report = self.report()
        strange = replace(report.evidence[0], username="x <b>&</b>\n\U0001f600")
        report = replace(report, evidence=(strange, *report.evidence[1:]))
        _, text = pdf_text(render_incident_pdf(report))
        self.assertIn("<b>&</b>", text)
        self.assertIn(r"\U0001f600", "".join(text.split()))

    def test_oversized_text_fails_without_partial_pdf(self):
        report = replace(self.report(), dataset_label="x" * 4200)
        with self.assertRaisesRegex(ReportError, "size"):
            render_incident_pdf(report)

    def test_multipage_evidence_preserves_all_rows(self):
        report = self.report()
        evidence = tuple(replace(report.evidence[0], event_id=f"EVIDENCE-{i:03d}") for i in range(120))
        reader, text = pdf_text(render_incident_pdf(replace(report, evidence=evidence)))
        self.assertGreater(len(reader.pages), 3)
        for event in evidence:
            # Whitespace can occur inside an identifier due to PDF line wrapping.
            self.assertIn(event.event_id, "".join(text.split()))

    def test_cli_writes_new_pdf_without_overwriting(self):
        target = self.directory / "report.pdf"
        args = ["--database", str(self.database), "--incident", self.compromise.incident_id, "--output", str(target)]
        with redirect_stdout(StringIO()):
            self.assertEqual(main(args), 0)
        original = target.read_bytes()
        self.assertTrue(original.startswith(b"%PDF-"))
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
            main(args)
        self.assertEqual(exc.exception.code, 1)
        self.assertEqual(target.read_bytes(), original)

    def test_prepared_report_is_scoped_to_case_dataset_and_status(self):
        context = export_context("demo", self.compromise)
        prepared = PreparedReport(context, "incident.pdf", "UTC", b"%PDF-1")
        for changed in (
            export_context("other", self.compromise),
            export_context("demo", self.spraying),
            export_context("demo", replace(self.compromise, status=IncidentStatus.INVESTIGATING)),
        ):
            state = {EXPORT_STATE_KEY: prepared}
            self.assertIs(matching_prepared_report(state, context), prepared)
            self.assertIsNone(matching_prepared_report(state, changed))
            self.assertNotIn(EXPORT_STATE_KEY, state)


    def test_dashboard_prepares_and_downloads_only_selected_case(self):
        st = SimpleNamespace(
            session_state={}, expander=lambda *a, **k: nullcontext(),
            spinner=lambda *a, **k: nullcontext(), caption=Mock(), warning=Mock(),
            error=Mock(), button=Mock(return_value=False), download_button=Mock(),
        )
        with patch.dict(sys.modules, {"streamlit": st}):
            render_report_export(self.compromise, self.database, "demo", "Demo dataset")
            st.download_button.assert_not_called()
            self.assertNotIn(EXPORT_STATE_KEY, st.session_state)
            st.button.return_value = True
            render_report_export(self.compromise, self.database, "demo", "Demo dataset")
            data = st.download_button.call_args.kwargs["data"]
            self.assertTrue(data.startswith(b"%PDF-"))
            self.assertIn(self.compromise.incident_id, pdf_text(data)[1])
            st.error.assert_not_called()
            st.button.return_value = False
            st.download_button.reset_mock()
            render_report_export(self.spraying, self.database, "demo", "Demo dataset")
            st.download_button.assert_not_called()
            self.assertNotIn(EXPORT_STATE_KEY, st.session_state)

    def test_dashboard_failed_refresh_removes_previous_download(self):
        prepared = PreparedReport(export_context("demo", self.compromise), "old.pdf", "UTC", b"%PDF-1")
        st = SimpleNamespace(
            session_state={EXPORT_STATE_KEY: prepared}, expander=lambda *a, **k: nullcontext(),
            spinner=lambda *a, **k: nullcontext(), caption=Mock(), warning=Mock(),
            error=Mock(), button=Mock(return_value=True), download_button=Mock(),
        )
        with patch.dict(sys.modules, {"streamlit": st}):
            render_report_export(self.compromise, self.directory / "missing.db", "demo", "Demo dataset")
        st.error.assert_called_once()
        st.download_button.assert_not_called()
        self.assertNotIn(EXPORT_STATE_KEY, st.session_state)


if __name__ == "__main__":
    unittest.main()
