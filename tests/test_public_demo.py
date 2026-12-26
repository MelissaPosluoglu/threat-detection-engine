"""Public demo isolation and read-only access checks."""

from contextlib import closing
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import shutil
import sqlite3
import unittest
from unittest.mock import patch

import public_demo
from threat_detection_engine.analysis import analyze_log_files, persist_analysis
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.reporting import build_incident_report, render_incident_pdf
from threat_detection_engine.storage import (
    connect_readonly_database, load_analysis, load_status_history,
    update_incident_status,
)

ROOT = Path(__file__).resolve().parents[1]


class PublicDemoTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        samples = self.root / "data" / "samples"
        shutil.copytree(ROOT / "data" / "samples", samples)
        self.samples = samples
        self.local = self.root / "data" / "local" / "threat_detection_engine.db"
        self.root_patch = patch.object(public_demo, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def create(self):
        resource = public_demo.create_public_demo()
        self.addCleanup(resource.close)
        return resource

    def test_seed_only_synthetic_with_open_cases(self):
        resource = self.create()
        events, alerts, incidents = load_analysis(resource.database_path)
        self.assertEqual((len(events), len(alerts), len(incidents)), (17, 3, 2))
        self.assertTrue(all(i.status == IncidentStatus.OPEN for i in incidents))
        self.assertTrue(all(not load_status_history(resource.database_path, i.incident_id)
                            for i in incidents))
        self.assertFalse(self.local.exists())

    def test_existing_local_database_and_imports_are_ignored(self):
        analysis = analyze_log_files(sorted(self.samples.glob("*.csv")))
        persist_analysis(self.local, analysis)
        case = analysis.incidents[0]
        update_incident_status(self.local, case.incident_id, IncidentStatus.INVESTIGATING)
        imported = self.local.parent / "imports" / ("batch-" + "a" * 64 + ".db")
        persist_analysis(imported, analysis)
        original = (self.local.read_bytes(), imported.read_bytes())
        resource = self.create()
        self.assertNotEqual(resource.database_path, self.local)
        self.assertTrue(all(i.status == IncidentStatus.OPEN
                            for i in load_analysis(resource.database_path)[2]))
        self.assertEqual((self.local.read_bytes(), imported.read_bytes()), original)

    def test_independent_resources_and_cleanup(self):
        first, second = self.create(), self.create()
        self.assertNotEqual(first.database_path, second.database_path)
        self.assertEqual(load_analysis(first.database_path), load_analysis(second.database_path))
        first.close()
        self.assertFalse(first.database_path.exists())
        self.assertTrue(second.database_path.exists())

    def test_missing_sample_fails_without_local_database(self):
        (self.samples / "authentication.csv").unlink()
        with self.assertRaises(OSError):
            public_demo.create_public_demo()
        self.assertFalse(self.local.exists())

    def test_readonly_connection_rejects_writes(self):
        database = self.create().database_path
        before = database.read_bytes()
        with closing(connect_readonly_database(database)) as conn:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM authentication_events")
        self.assertEqual(database.read_bytes(), before)

    def test_readonly_access_never_creates_missing_database(self):
        missing = self.root / "missing.db"
        for read in (connect_readonly_database, load_analysis,
                     lambda p: load_status_history(p, "unknown")):
            with self.assertRaises(FileNotFoundError):
                read(missing)
        self.assertFalse(missing.exists())

    def test_report_and_history_leave_public_database_unchanged(self):
        database = self.create().database_path
        before = database.read_bytes()
        _, _, incidents = load_analysis(database)
        for case in incidents:
            self.assertEqual(load_status_history(database, case.incident_id), [])
            report = build_incident_report(database, case.incident_id)
            self.assertTrue(render_incident_pdf(report).startswith(b"%PDF-"))
        self.assertEqual(database.read_bytes(), before)


@unittest.skipUnless(find_spec("streamlit"), "Streamlit dashboard extra required")
class PublicDemoAppTests(unittest.TestCase):
    def test_public_actions_ignore_local_opt_ins(self):
        # AppTest executes the Streamlit script, not a real browser. Explicit
        # local opt-ins must not expose local data or enable mutable controls.
        import dashboard
        from streamlit.testing.v1 import AppTest

        with TemporaryDirectory() as directory:
            local = Path(directory) / "private.db"
            local.write_bytes(b"private sentinel - must not be loaded or changed")
            imports = Path(directory) / "imports"
            imports.mkdir()
            imported = imports / ("batch-" + "b" * 64 + ".db")
            imported.write_bytes(b"private imported sentinel")
            with patch.dict(os.environ, {"TDE_ENABLE_LOCAL_IMPORTS": "1",
                                         "TDE_ENABLE_LOCAL_STATUS_EDITS": "1"}), \
                 patch.object(dashboard, "DATABASE_PATH", local), \
                 patch.object(dashboard, "IMPORTS_DIRECTORY", imports), \
                 patch.object(dashboard, "persist_analysis", side_effect=AssertionError("Unexpected write")), \
                 patch.object(dashboard, "apply_incident_transition", side_effect=AssertionError("Unexpected edit")):
                app = AppTest.from_file(str(ROOT / "public_demo.py"), default_timeout=30).run()
                self.assertFalse(app.exception)
                self.assertFalse(app.error)
                self.assertEqual(app.selectbox(key="selected_database").options, ["Synthetic demo"])

                app.button(key="navigate_Analysis").click().run()
                self.assertFalse(app.exception)
                self.assertFalse(app.get("file_uploader"))
                labels = [button.label for button in app.button]
                self.assertIn("Explore sample results", labels)
                self.assertNotIn("Analyze sample logs", labels)
                next(button for button in app.button if button.label == "Explore sample results").click().run()
                self.assertFalse(app.exception)

                app.button(key="navigate_Incidents").click().run()
                self.assertFalse(app.exception)
                self.assertFalse(app.error)
                labels = [button.label for button in app.button]
                self.assertIn("Prepare PDF report", labels)
                self.assertFalse(set(labels) & {"Start investigation", "Mark resolved", "Reopen incident"})
                app.button(key="prepare_incident_pdf").click().run()
                self.assertFalse(app.exception)
                self.assertFalse(app.error)
                self.assertTrue(app.session_state["_prepared_incident_pdf"].contents.startswith(b"%PDF-"))

                app.button(key="navigate_Evaluation").click().run()
                self.assertFalse(app.exception)
                self.assertFalse(app.error)
                app.button(key="prepare_evaluation_report").click().run()
                self.assertFalse(app.exception)
                self.assertFalse(app.error)
                self.assertTrue(app.session_state["_prepared_evaluation_export"].pdf.startswith(b"%PDF-"))
                self.assertEqual(local.read_bytes(), b"private sentinel - must not be loaded or changed")
                self.assertEqual(imported.read_bytes(), b"private imported sentinel")
