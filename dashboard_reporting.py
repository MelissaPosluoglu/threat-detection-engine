"""On-demand download controls for the currently selected stored case."""

from __future__ import annotations

from dataclasses import dataclass
import sqlite3

from threat_detection_engine.models import SecurityIncident
from threat_detection_engine.reporting import (
    ReportError,
    build_incident_report,
    render_incident_pdf,
    report_filename,
    utc_label,
)


EXPORT_STATE_KEY = "_prepared_incident_pdf"


@dataclass(frozen=True)
class PreparedReport:
    context: tuple[str, str, str]
    filename: str
    generated_at: str
    contents: bytes


def export_context(dataset_id: str, incident: SecurityIncident) -> tuple[str, str, str]:
    return dataset_id, incident.incident_id, incident.status.value


def matching_prepared_report(state, context):
    """Discard prepared bytes for a different dataset, case or displayed status."""
    prepared = state.get(EXPORT_STATE_KEY)
    if not isinstance(prepared, PreparedReport) or prepared.context != context:
        state.pop(EXPORT_STATE_KEY, None)
        return None
    return prepared


def render_report_export(incident, database_path, dataset_id, dataset_label):
    import streamlit as st

    context = export_context(dataset_id, incident)
    prepared = matching_prepared_report(st.session_state, context)
    with st.expander("Export incident report (PDF)"):
        st.caption(
            "Generates a point-in-time report containing this case, its related alerts, "
            "linked evidence, potential ATT&CK techniques and status history."
        )
        if dataset_id != "demo":
            st.warning("Imported logs may contain sensitive identifiers. Share reports only with authorized recipients.")
        if st.button("Prepare PDF report", key="prepare_incident_pdf", width="stretch"):
            st.session_state.pop(EXPORT_STATE_KEY, None)
            prepared = None
            try:
                with st.spinner("Preparing incident report..."):
                    report = build_incident_report(database_path, incident.incident_id, dataset_label=dataset_label)
                    if export_context(dataset_id, report.incident) != context:
                        raise ReportError("Case status changed. Reload the selected analysis and try again.")
                    prepared = PreparedReport(
                        context=context,
                        filename=report_filename(report),
                        generated_at=utc_label(report.generated_at),
                        contents=render_incident_pdf(report),
                    )
                    st.session_state[EXPORT_STATE_KEY] = prepared
            except ReportError as error:
                st.error(str(error))
            except (OSError, sqlite3.Error, KeyError, ValueError):
                st.error("The selected case could not be exported. Reload the analysis and try again.")
        if prepared is not None:
            st.caption(f"Prepared snapshot: {prepared.generated_at}. Prepare again to refresh.")
            st.download_button(
                "Download incident report",
                data=prepared.contents,
                file_name=prepared.filename,
                mime="application/pdf",
                key="download_incident_pdf",
                width="stretch",
            )
