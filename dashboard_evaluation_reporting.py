"""On-demand, paired PDF and JSON exports of the selected evaluation trial."""
from dataclasses import dataclass

from threat_detection_engine.evaluation_reporting import (
    export_filename, render_evaluation_json, render_evaluation_pdf, select_export,
)
from threat_detection_engine.evaluation_study import StudyAxis
from threat_detection_engine.reporting import ReportError, utc_label

EXPORT_STATE_KEY = "_prepared_evaluation_export"


@dataclass(frozen=True)
class PreparedEvaluationReport:
    context: tuple[str, str, int, str]
    generated_at: str
    pdf_name: str
    json_name: str
    pdf: bytes
    json: bytes


def matching_prepared_report(state, context):
    prepared = state.get(EXPORT_STATE_KEY)
    if not isinstance(prepared, PreparedEvaluationReport) or prepared.context != context:
        state.pop(EXPORT_STATE_KEY, None)
        return None
    return prepared


def render_evaluation_export(run, axis, value, scope):
    import streamlit as st

    context = (run.fixture_sha256, StudyAxis(axis).value, value, scope)
    prepared = matching_prepared_report(st.session_state, context)
    with st.expander("Export evaluation report (PDF / JSON)"):
        st.caption(
            "Export the selected experiment, metric scope, baseline comparison, and all incorrect "
            "decisions in that scope. Only the bundled synthetic fixture is used."
        )
        if st.button("Prepare evaluation report", key="prepare_evaluation_report", width="stretch"):
            st.session_state.pop(EXPORT_STATE_KEY, None)
            prepared = None
            try:
                with st.spinner("Preparing evaluation reports..."):
                    export = select_export(run, axis, value, scope)
                    prepared = PreparedEvaluationReport(
                        context=context,
                        generated_at=utc_label(export.generated_at),
                        pdf_name=export_filename(export, "pdf"),
                        json_name=export_filename(export, "json"),
                        pdf=render_evaluation_pdf(export),
                        json=render_evaluation_json(export),
                    )
                    st.session_state[EXPORT_STATE_KEY] = prepared
            except ReportError as error:
                st.error(str(error))
            except (OSError, ValueError, KeyError):
                st.error("The selected evaluation could not be exported. Reload and try again.")
        if prepared is not None:
            st.caption(f"Prepared snapshot: {prepared.generated_at}. Prepare again to refresh.")
            pdf_col, json_col = st.columns(2)
            with pdf_col:
                st.download_button("Download PDF report", data=prepared.pdf,
                                   file_name=prepared.pdf_name, mime="application/pdf",
                                   key="download_evaluation_pdf", width="stretch")
            with json_col:
                st.download_button("Download JSON data", data=prepared.json,
                                   file_name=prepared.json_name, mime="application/json",
                                   key="download_evaluation_json", width="stretch")
