from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from threat_detection_engine.analysis import (
    analyze_log_files,
    analyze_uploaded_csvs,
    persist_analysis,
    persist_imported_batch,
)
from threat_detection_engine.ingestion import LogParseError
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import load_analysis, update_incident_status


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"
AUTHENTICATION = SAMPLES / "authentication.csv"
SPRAYING = SAMPLES / "password_spraying.csv"
HEADER = "id,time,user,src_ip,destination_host,result\n"


class AnalysisTests(TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_sample_analysis(self):
        result = analyze_log_files([AUTHENTICATION, SPRAYING])
        self.assertEqual((len(result.events), len(result.alerts), len(result.incidents)), (17, 3, 2))

    def test_batch_id_is_order_independent(self):
        first = analyze_log_files([AUTHENTICATION, SPRAYING])
        second = analyze_log_files([SPRAYING, AUTHENTICATION])
        self.assertEqual(first, second)

    def test_batch_id_changes_when_event_content_changes(self):
        path = self.root / "example.csv"
        path.write_text(HEADER + "EX-1,2026-01-15T10:00:00Z,alice,192.0.2.10,server-01,SUCCESS\n")
        first = analyze_log_files([path])
        path.write_text(HEADER + "EX-1,2026-01-15T10:00:00Z,bob,192.0.2.10,server-01,SUCCESS\n")
        second = analyze_log_files([path])
        self.assertNotEqual(first.batch_id, second.batch_id)

    def test_empty_batch_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "at least one"):
            analyze_log_files([])
        path = self.root / "empty.csv"
        path.write_text(HEADER)
        with self.assertRaisesRegex(ValueError, "at least one"):
            analyze_log_files([path])

    def test_duplicate_ids_across_files_rejected(self):
        with self.assertRaisesRegex(ValueError, "unique event IDs"):
            analyze_log_files([AUTHENTICATION, AUTHENTICATION])

    def test_invalid_csv_is_rejected(self):
        path = self.root / "invalid.csv"
        path.write_text(HEADER + "EX-1,invalid,alice,192.0.2.10,server-01,SUCCESS\n")
        with self.assertRaises(LogParseError):
            analyze_log_files([AUTHENTICATION, path])

    def test_batch_limit(self):
        with patch("threat_detection_engine.analysis.MAX_BATCH_EVENTS", 2):
            with self.assertRaisesRegex(ValueError, "at most 2 events"):
                analyze_log_files([AUTHENTICATION])

    def test_persistence_round_trip(self):
        result = analyze_log_files([AUTHENTICATION, SPRAYING])
        database = self.root / "demo.db"
        persist_analysis(database, result)
        events, alerts, incidents = load_analysis(database)
        self.assertEqual((len(events), len(alerts), len(incidents)), (17, 3, 2))
        self.assertEqual({e.event_id for e in events}, {e.event_id for e in result.events})

    def test_imports_are_isolated_and_reanalysis_preserves_status(self):
        first = analyze_log_files([AUTHENTICATION, SPRAYING])
        second = analyze_log_files([AUTHENTICATION])
        directory = self.root / "imports"
        first_database = persist_imported_batch(directory, first)
        second_database = persist_imported_batch(directory, second)
        self.assertNotEqual(first_database, second_database)
        incident_id = first.incidents[0].incident_id
        update_incident_status(first_database, incident_id, IncidentStatus.INVESTIGATING)
        self.assertEqual(first_database, persist_imported_batch(directory, first))
        first_events, _, first_incidents = load_analysis(first_database)
        second_events, _, _ = load_analysis(second_database)
        self.assertEqual((len(first_events), len(second_events)), (17, 10))
        self.assertEqual(next(i.status for i in first_incidents if i.incident_id == incident_id), IncidentStatus.INVESTIGATING)

    def test_uploaded_bytes_produce_same_batch(self):
        result = analyze_uploaded_csvs([AUTHENTICATION.read_bytes(), SPRAYING.read_bytes()])
        expected = analyze_log_files([AUTHENTICATION, SPRAYING])
        self.assertEqual(result, expected)

    def test_uploaded_file_count_limit(self):
        with self.assertRaisesRegex(ValueError, "between 1 and 5"):
            analyze_uploaded_csvs([b""] * 6)

    def test_uploaded_byte_limit(self):
        with self.assertRaisesRegex(ValueError, "1 MiB"):
            analyze_uploaded_csvs([b"x" * 1_048_577])

    def test_import_rejects_modified_batch_identifier(self):
        result = analyze_log_files([AUTHENTICATION])
        wrong_id = replace(result, batch_id="../invalid")
        with self.assertRaisesRegex(ValueError, "identifier"):
            persist_imported_batch(self.root / "imports", wrong_id)
