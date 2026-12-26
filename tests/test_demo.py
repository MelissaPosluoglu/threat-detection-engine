"""Seed the isolated sample database without introducing an operational data path."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest

from threat_detection_engine.analysis import analyze_log_files, persist_analysis
from threat_detection_engine.demo import initialize_demo, main, SAMPLE_NAMES
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import load_analysis, load_status_history, update_incident_status


class DemoInitializationTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.samples = self.root / "data" / "samples"
        self.samples.mkdir(parents=True)
        for name in SAMPLE_NAMES:
            copyfile(Path(__file__).resolve().parents[1] / "data" / "samples" / name,
                     self.samples / name)
        self.database = self.root / "data" / "local" / "threat_detection_engine.db"

    def test_seed_fresh_database(self):
        self.assertEqual(initialize_demo(self.root), (17, 3, 2))
        events, alerts, incidents = load_analysis(self.database)
        self.assertEqual((len(events), len(alerts), len(incidents)), (17, 3, 2))
        self.assertTrue(all(i.status == IncidentStatus.OPEN for i in incidents))

    def test_repeat_initialization_is_read_only(self):
        initialize_demo(self.root)
        original = self.database.read_bytes()
        self.assertEqual(initialize_demo(self.root), (17, 3, 2))
        self.assertEqual(self.database.read_bytes(), original)

    def test_preserves_existing_status_and_audit(self):
        initialize_demo(self.root)
        _, _, incidents = load_analysis(self.database)
        case = incidents[0]
        update_incident_status(self.database, case.incident_id, IncidentStatus.INVESTIGATING)
        original = self.database.read_bytes()
        history = load_status_history(self.database, case.incident_id)
        self.assertEqual(initialize_demo(self.root), (17, 3, 2))
        self.assertEqual(self.database.read_bytes(), original)
        self.assertEqual(load_status_history(self.database, case.incident_id), history)
        _, _, incidents = load_analysis(self.database)
        self.assertEqual(next(i.status for i in incidents if i.incident_id == case.incident_id),
                         IncidentStatus.INVESTIGATING)

    def test_unrelated_database_not_replaced(self):
        other = analyze_log_files([self.samples / SAMPLE_NAMES[0]])
        persist_analysis(self.database, other)
        original = self.database.read_bytes()
        with self.assertRaisesRegex(ValueError, "does not match"):
            initialize_demo(self.root)
        self.assertEqual(self.database.read_bytes(), original)

    def test_missing_sample_does_not_create_database(self):
        (self.samples / SAMPLE_NAMES[1]).unlink()
        with self.assertRaises(OSError):
            initialize_demo(self.root)
        self.assertFalse(self.database.exists())

    def test_invalid_database_not_replaced(self):
        self.database.parent.mkdir(parents=True)
        original = b"not a sqlite database"
        self.database.write_bytes(original)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
            main(["--root", str(self.root)])
        self.assertEqual(exc.exception.code, 1)
        self.assertEqual(self.database.read_bytes(), original)

    def test_cli_reports_seed_counts(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--root", str(self.root)]), 0)
        self.assertIn("17 events, 3 alerts, 2 incidents", output.getvalue())
