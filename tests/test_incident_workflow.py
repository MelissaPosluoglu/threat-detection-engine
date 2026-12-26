"""Regression tests for local incident actions and stale status protection."""

from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from threat_detection_engine.analysis import analyze_log_files, persist_analysis
from threat_detection_engine.incident_workflow import (
    LOCAL_STATUS_EDITS_ENV,
    allowed_status_targets,
    apply_incident_transition,
    local_status_edits_enabled,
)
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import (
    IncidentStatusConflictError,
    load_analysis,
    load_status_history,
    update_incident_status,
)


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"
OPEN = IncidentStatus.OPEN
INVESTIGATING = IncidentStatus.INVESTIGATING
RESOLVED = IncidentStatus.RESOLVED


class IncidentWorkflowPolicyTests(TestCase):
    def test_editing_disabled_by_default(self):
        self.assertFalse(local_status_edits_enabled({}, "127.0.0.1"))

    def test_exact_opt_in_and_loopback_required(self):
        for address in ("127.0.0.1", "::1", "localhost"):
            with self.subTest(address=address):
                self.assertTrue(local_status_edits_enabled({LOCAL_STATUS_EDITS_ENV: "1"}, address))
        for value in ("0", "true", "", "yes"):
            with self.subTest(value=value):
                self.assertFalse(local_status_edits_enabled({LOCAL_STATUS_EDITS_ENV: value}, "127.0.0.1"))

    def test_non_loopback_listener_rejected(self):
        for address in (None, "0.0.0.0", "::", "192.0.2.1", "example.com"):
            with self.subTest(address=address):
                self.assertFalse(local_status_edits_enabled({LOCAL_STATUS_EDITS_ENV: "1"}, address))

    def test_targets_match_existing_storage_policy(self):
        self.assertEqual(allowed_status_targets(OPEN), (INVESTIGATING,))
        self.assertEqual(allowed_status_targets(INVESTIGATING), (RESOLVED,))
        self.assertEqual(allowed_status_targets(RESOLVED), (INVESTIGATING,))


class IncidentWorkflowStorageTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_log_files([
            SAMPLES / "authentication.csv",
            SAMPLES / "password_spraying.csv",
        ])

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "demo.db"
        persist_analysis(self.database, self.result)
        self.incident_id = self.result.incidents[0].incident_id

    def current_status(self, database=None):
        _, _, incidents = load_analysis(database or self.database)
        return next(i.status for i in incidents if i.incident_id == self.incident_id)

    def history(self, database=None):
        return load_status_history(database or self.database, self.incident_id)

    def transition(self, expected, target, *, enabled=True, database=None, incident_id=None):
        apply_incident_transition(
            database or self.database,
            incident_id or self.incident_id,
            expected,
            target,
            edits_enabled=enabled,
        )

    def test_start_investigation_persists_utc_audit(self):
        self.transition(OPEN, INVESTIGATING)
        self.assertEqual(self.current_status(), INVESTIGATING)
        history = self.history()
        self.assertEqual(len(history), 1)
        self.assertEqual((history[0]["previous_status"], history[0]["new_status"]), ("open", "investigating"))
        self.assertEqual(datetime.fromisoformat(history[0]["changed_at"]).utcoffset(), timezone.utc.utcoffset(None))

    def test_resolve_and_reopen(self):
        self.transition(OPEN, INVESTIGATING)
        self.transition(INVESTIGATING, RESOLVED)
        self.transition(RESOLVED, INVESTIGATING)
        self.assertEqual(self.current_status(), INVESTIGATING)
        self.assertEqual(
            [(h["previous_status"], h["new_status"]) for h in self.history()],
            [("open", "investigating"), ("investigating", "resolved"), ("resolved", "investigating")],
        )

    def test_disabled_edit_cannot_write(self):
        with self.assertRaises(PermissionError):
            self.transition(OPEN, INVESTIGATING, enabled=False)
        self.assertEqual(self.current_status(), OPEN)
        self.assertEqual(self.history(), [])

    def test_invalid_transition_rejected(self):
        with self.assertRaises(ValueError):
            self.transition(OPEN, RESOLVED)
        self.assertEqual(self.current_status(), OPEN)
        self.assertEqual(self.history(), [])

    def test_same_status_is_not_an_interface_action(self):
        with self.assertRaises(ValueError):
            self.transition(OPEN, OPEN)
        self.assertEqual(self.history(), [])

    def test_stale_action_even_if_target_already_saved(self):
        self.transition(OPEN, INVESTIGATING)
        with self.assertRaises(IncidentStatusConflictError):
            self.transition(OPEN, INVESTIGATING)
        self.assertEqual(len(self.history()), 1)
        self.assertEqual(self.current_status(), INVESTIGATING)

    def test_stale_start_cannot_reopen_resolved_incident(self):
        self.transition(OPEN, INVESTIGATING)
        self.transition(INVESTIGATING, RESOLVED)
        with self.assertRaises(IncidentStatusConflictError):
            self.transition(OPEN, INVESTIGATING)
        self.assertEqual(self.current_status(), RESOLVED)
        self.assertEqual(len(self.history()), 2)

    def test_datasets_with_identical_incident_ids_are_isolated(self):
        another_database = self.database.with_name("another.db")
        persist_analysis(another_database, self.result)
        self.transition(OPEN, INVESTIGATING, database=another_database)
        self.assertEqual(self.current_status(), OPEN)
        self.assertEqual(self.current_status(another_database), INVESTIGATING)
        self.assertEqual(self.history(), [])
        self.assertEqual(len(self.history(another_database)), 1)

    def test_unknown_incident_rejected(self):
        with self.assertRaises(KeyError):
            self.transition(OPEN, INVESTIGATING, incident_id="INC-not-found")
        self.assertEqual(self.current_status(), OPEN)
        self.assertEqual(self.history(), [])

    def test_existing_storage_api_preserves_noop_behavior(self):
        update_incident_status(self.database, self.incident_id, INVESTIGATING)
        update_incident_status(self.database, self.incident_id, INVESTIGATING)
        self.assertEqual(self.current_status(), INVESTIGATING)
        self.assertEqual(len(self.history()), 1)

    def test_reanalysis_preserves_status_and_history(self):
        self.transition(OPEN, INVESTIGATING)
        persist_analysis(self.database, self.result)
        self.assertEqual(self.current_status(), INVESTIGATING)
        self.assertEqual(len(self.history()), 1)
