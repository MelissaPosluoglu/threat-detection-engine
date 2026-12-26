"""Read-only synthetic evaluation workspace for the Streamlit dashboard."""

from html import escape
from dashboard_evaluation_reporting import EXPORT_STATE_KEY, render_evaluation_export
from threat_detection_engine.evaluation_reporting import evaluate_fixture

from threat_detection_engine.evaluation import RULE_IDS, load_evaluation_scenarios
from threat_detection_engine.evaluation_study import (
    DEFAULT_SETTINGS,
    RULE_FOR_AXIS,
    StudyAxis,
    compare_decisions,
    decision_errors,
)


MICRO_SCOPE = "Micro-average"
RULE_NAMES = dict(zip(RULE_IDS, (
    "Brute force", "Password spraying", "Account compromise",
)))
AXIS_NAMES = {
    StudyAxis.BRUTE_FORCE: "Brute-force minimum failures",
    StudyAxis.PASSWORD_SPRAYING: "Spraying minimum distinct accounts",
    StudyAxis.COMPROMISE: "Compromise follow-up window",
}
METRICS = (
    ("Precision", "precision"),
    ("Recall", "recall"),
    ("F1 score", "f1"),
    ("False positive rate", "false_positive_rate"),
)
OUTCOMES = {
    "TP": "True positive",
    "FP": "False positive",
    "FN": "False negative",
    "TN": "True negative",
}


def safe(value):
    return escape(str(value), quote=True)


def metric_text(value):
    return "N/A" if value is None else f"{value:.2%}"


def delta_text(current, baseline):
    if current is None or baseline is None:
        return "Not comparable"
    delta = (current - baseline) * 100
    return "0.00 pp" if abs(delta) < .005 else f"{delta:+.2f} pp"


def counts_for_scope(report, scope):
    return report.micro_counts if scope == MICRO_SCOPE else report.counts_for(scope)


def scope_name(scope):
    return "All rules · micro-average" if scope == MICRO_SCOPE else RULE_NAMES[scope]


def threshold_label(axis, value, *, mark_baseline=False):
    axis = StudyAxis(axis)
    if axis == StudyAxis.COMPROMISE:
        label = f"{value // 60} min" if value % 60 == 0 else f"{value} s"
    else:
        label = str(value)
    if mark_baseline and value == getattr(DEFAULT_SETTINGS, axis.value):
        return f"{label} · baseline"
    return label


def badge(outcome):
    return f'<span class="evaluation-badge {safe(outcome.lower())}">{safe(outcome)}</span>'


def heading_html(report):
    facts = (
        (len(report.scenarios), "Scenarios"),
        (report.event_count, "Events"),
        (report.micro_counts.total, "Decisions"),
    )
    return (
        '<div class="evaluation-heading"><div><h1>Detection evaluation</h1>'
        '<p>Labeled synthetic scenarios · independent of stored analyses</p></div>'
        '<div class="evaluation-dataset">'
        + "".join(
            f'<div><strong>{value}</strong><span>{safe(label)}</span></div>'
            for value, label in facts
        )
        + '</div></div>'
    )


def scorecard_html(report, baseline, trial, scope):
    counts = counts_for_scope(report, scope)
    previous = counts_for_scope(baseline, scope)
    mode = "Default configuration" if trial.is_baseline else "Experimental configuration"
    fields = "".join(
        f'<div class="evaluation-kpi"><div class="evaluation-kpi-label">{safe(label)}</div>'
        f'<strong>{metric_text(getattr(counts, field))}</strong>'
        f'<span>{safe(delta_text(getattr(counts, field), getattr(previous, field)))} vs baseline</span></div>'
        for label, field in METRICS
    )
    settings = trial.settings
    detail = (
        f"{settings.brute_force_min_failures} failures · "
        f"{settings.spraying_min_users} accounts · "
        f"{threshold_label(StudyAxis.COMPROMISE, settings.compromise_follow_up_seconds)} follow-up"
    )
    return (
        '<section class="evaluation-scorecard"><div class="evaluation-score-head">'
        f'<div><span class="evaluation-mode">{safe(mode)}</span>'
        f'<h2>{safe(scope_name(scope))}</h2></div>'
        f'<div class="evaluation-settings">{safe(detail)}</div></div>'
        f'<div class="evaluation-score-grid">{fields}</div>'
        f'<div class="evaluation-score-foot">{counts.total} scenario/rule decisions · '
        'pp = percentage points · settings are temporary</div></section>'
    )


def matrix_html(counts):
    return (
        '<section class="evaluation-matrix-panel">'
        '<h2>Confusion matrix</h2>'
        '<p class="evaluation-note">Ground truth × predicted rule outcome</p>'
        '<div class="evaluation-matrix-scroll"><table class="evaluation-matrix">'
        '<thead><tr><th scope="col">Ground truth</th>'
        '<th scope="col">Alert</th><th scope="col">No alert</th></tr></thead><tbody>'
        '<tr><th scope="row">Positive</th>'
        f'<td class="evaluation-cell correct"><span>TP · True positive</span><strong>{counts.tp}</strong></td>'
        f'<td class="evaluation-cell incorrect"><span>FN · False negative</span><strong>{counts.fn}</strong></td></tr>'
        '<tr><th scope="row">Negative</th>'
        f'<td class="evaluation-cell incorrect"><span>FP · False positive</span><strong>{counts.fp}</strong></td>'
        f'<td class="evaluation-cell correct"><span>TN · True negative</span><strong>{counts.tn}</strong></td></tr>'
        '</tbody></table></div>'
        '<div class="evaluation-matrix-foot">'
        f'<div><span>Positive labels</span><strong>{counts.tp + counts.fn}</strong></div>'
        f'<div><span>Negative labels</span><strong>{counts.fp + counts.tn}</strong></div>'
        '</div></section>'
    )


def performance_html(report, scope):
    header = (
        '<div class="evaluation-table-scroll"><table class="evaluation-table">'
        '<thead><tr><th scope="col">Detection rule</th>'
        '<th scope="col">TP</th><th scope="col">FP</th><th scope="col">FN</th><th scope="col">TN</th>'
        '<th scope="col">Precision</th><th scope="col">Recall</th>'
        '<th scope="col">F1 score</th><th scope="col">FPR</th></tr></thead><tbody>'
    )
    rows = []
    for rule in (*RULE_IDS, MICRO_SCOPE):
        counts = counts_for_scope(report, rule)
        label = "Micro-average" if rule == MICRO_SCOPE else RULE_NAMES[rule]
        selected = ' class="selected"' if rule == scope else ""
        rows.append(
            f'<tr{selected}><th scope="row">{safe(label)}</th>'
            f'<td>{counts.tp}</td><td>{counts.fp}</td><td>{counts.fn}</td><td>{counts.tn}</td>'
            f'<td>{metric_text(counts.precision)}</td><td>{metric_text(counts.recall)}</td>'
            f'<td>{metric_text(counts.f1)}</td><td>{metric_text(counts.false_positive_rate)}</td></tr>'
        )
    return header + "".join(rows) + '</tbody></table></div>'


def filtered_errors(report, scope, outcome="All"):
    if outcome not in ("All", "FP", "FN"):
        raise ValueError("Invalid error filter")
    return tuple(
        error for error in decision_errors(report, rule_id=None if scope == MICRO_SCOPE else scope)
        if outcome == "All" or error.outcome == outcome
    )


def errors_html(errors):
    rows = "".join(
        '<tr>'
        f'<td class="evaluation-mono">{safe(error.scenario_id)}</td>'
        f'<th scope="row">{safe(error.title)}</th>'
        f'<td>{safe(RULE_NAMES[error.rule_id])}</td><td>{badge(error.outcome)}</td></tr>'
        for error in errors
    )
    return (
        '<div class="evaluation-table-scroll"><table class="evaluation-table evaluation-errors-table">'
        '<thead><tr><th scope="col">Scenario</th><th scope="col">Context</th>'
        '<th scope="col">Rule</th><th scope="col">Outcome</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></div>'
    )


def error_detail_html(error, scenario):
    """Render the stipulated context and actual evaluation decision; escape text."""
    expected = "Positive" if error.rule_id in scenario.expected_rules else "Negative"
    prediction = "Alert" if error.rule_id in scenario.detected_rules else "No alert"
    return (
        '<section class="evaluation-error-detail">'
        f'<div class="evaluation-error-top">{badge(error.outcome)}'
        f'<span class="evaluation-mono">{safe(error.scenario_id)}</span></div>'
        f'<h3>{safe(error.title)}</h3><p class="evaluation-rule-name">{safe(RULE_NAMES[error.rule_id])}</p>'
        '<div class="evaluation-error-facts">'
        f'<div><span>Ground truth</span><strong>{expected}</strong></div>'
        f'<div><span>Prediction</span><strong>{prediction}</strong></div>'
        '</div><h4>Stipulated scenario context</h4>'
        f'<p>{safe(error.narrative)}</p>'
        f'<div class="evaluation-note">{scenario.event_count} observed events · '
        f'{scenario.alert_count} generated alerts across all rules</div></section>'
    )


def changes_html(changes):
    rows = "".join(
        f'<tr><td class="evaluation-mono">{safe(change.scenario_id)}</td>'
        f'<th scope="row">{safe(change.title)}</th>'
        f'<td>{safe(RULE_NAMES[change.rule_id])}</td>'
        f'<td>{badge(change.baseline)}</td><td>{badge(change.current)}</td></tr>'
        for change in changes
    )
    return (
        '<div class="evaluation-table-scroll"><table class="evaluation-table evaluation-errors-table">'
        '<thead><tr><th scope="col">Scenario</th><th scope="col">Context</th><th scope="col">Rule</th>'
        '<th scope="col">Baseline</th><th scope="col">Selected trial</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></div>'
    )


def chart_data(study, axis):
    """Each point describes the target rule, with undefined ratios kept as None."""
    axis = StudyAxis(axis)
    rows = []
    for trial in study.trials_for(axis):
        counts = trial.report.counts_for(RULE_FOR_AXIS[axis])
        rows.append({
            "value": trial.value,
            "label": threshold_label(axis, trial.value, mark_baseline=True),
            "baseline": trial.is_baseline,
            **{field: getattr(counts, field) for _, field in METRICS},
        })
    return rows


def sensitivity_figure(study, axis, selected_value):
    import plotly.graph_objects as go

    points = chart_data(study, axis)
    x = list(range(len(points)))
    palette = {
        "precision": ("#284bd3", "solid", "circle"),
        "recall": ("#087e75", "solid", "square"),
        "f1": ("#6450a8", "dot", "diamond"),
        "false_positive_rate": ("#a66a13", "dash", "triangle-up"),
    }
    fig = go.Figure()
    for label, field in METRICS:
        color, dash, symbol = palette[field]
        fig.add_scatter(
            x=x, y=[p[field] for p in points],
            customdata=[p["label"] for p in points],
            name=label, mode="lines+markers", connectgaps=False,
            line=dict(color=color, width=2.5, dash=dash),
            marker=dict(color=color, size=7, symbol=symbol),
            hovertemplate="%{customdata}<br>%{y:.2%}<extra>%{fullData.name}</extra>",
        )
    selected_index = next(i for i, p in enumerate(points) if p["value"] == selected_value)
    fig.add_vrect(
        x0=selected_index-.16, x1=selected_index+.16,
        fillcolor="#284bd3", opacity=.08, line_width=0, layer="below",
    )
    fig.update_layout(
        height=330,
        margin=dict(l=12, r=12, t=35, b=14),
        paper_bgcolor="#fffefa", plot_bgcolor="#fffefa",
        font=dict(color="#34415d", size=12, family="Inter, Aptos, Segoe UI, sans-serif"),
        legend=dict(orientation="h", x=0, y=1.04, xanchor="left", yanchor="bottom", font=dict(size=12)),
        xaxis=dict(
            tickmode="array", tickvals=x, ticktext=[p["label"] for p in points],
            range=[-.35, len(points)-.65], showgrid=False, fixedrange=True,
            tickfont=dict(size=12), automargin=True,
        ),
        yaxis=dict(
            range=[0, 1.05], tickformat=".0%", dtick=.25, gridcolor="#d7dce5",
            zeroline=False, fixedrange=True, automargin=True,
        ),
        hovermode="x unified",
    )
    return fig


def evaluation_view():
    """Render bundled fixture results without interacting with local databases."""
    import streamlit as st

    try:
        # Only 13 distinct configurations over 24 tiny scenarios; rerunning
        # avoids a cache becoming stale when the bundled CSV fixture changes.
        run = evaluate_fixture(load_evaluation_scenarios())
        study = run.study
    except (OSError, ValueError):
        st.session_state.pop(EXPORT_STATE_KEY, None)
        st.error("The bundled evaluation fixture is unavailable or invalid. Check data/evaluation.")
        return

    baseline = study.baseline
    st.html(heading_html(baseline))

    with st.container(key="evaluation_controls"):
        factor_col, trial_col, scope_col = st.columns([1.25, 1, 1.15], gap="medium")
        with factor_col:
            axis = st.selectbox(
                "Experiment factor", list(StudyAxis), format_func=AXIS_NAMES.__getitem__,
                key="evaluation_axis",
            )
        axis = StudyAxis(axis)
        trials = study.trials_for(axis)
        values = [trial.value for trial in trials]
        baseline_index = next(i for i, trial in enumerate(trials) if trial.is_baseline)
        with trial_col:
            value = st.selectbox(
                "Threshold", values, index=baseline_index,
                format_func=lambda n: threshold_label(axis, n, mark_baseline=True),
                key=f"evaluation_threshold_{axis.value}",
            )
        with scope_col:
            scope = st.selectbox(
                "Metric scope", [MICRO_SCOPE, *RULE_IDS], format_func=scope_name,
                key="evaluation_scope",
            )

    trial = next(trial for trial in trials if trial.value == value)
    report = trial.report
    counts = counts_for_scope(report, scope)
    st.html(scorecard_html(report, baseline, trial, scope))

    matrix_col, chart_col = st.columns([.95, 1.45], gap="medium")
    with matrix_col:
        st.html(matrix_html(counts))
    with chart_col:
        with st.container(key="evaluation_sensitivity"):
            st.html(
                '<h2 class="evaluation-panel-heading">Threshold sensitivity</h2>'
                f'<p class="evaluation-note">Target: {safe(RULE_NAMES[RULE_FOR_AXIS[axis]])} · '
                'one factor changes; other settings stay at baseline</p>'
            )
            st.plotly_chart(
                sensitivity_figure(study, axis, value), width="stretch",
                theme=None, config={"displayModeBar": False},
            )
            st.html('<p class="evaluation-note evaluation-chart-foot">Highlighted band = selected trial · '
                    'baseline is labeled · N/A ratios appear as gaps</p>')

    performance_tab, error_tab, changes_tab = st.tabs(
        ["Rule performance", "Incorrect decisions", "Changes vs baseline"],
    )
    with performance_tab:
        st.html(
            '<div class="evaluation-tab-heading"><h2>Rule performance</h2>'
            '<p class="evaluation-note">All three rules and pooled decisions · selected scope highlighted</p></div>'
            + performance_html(report, scope)
        )
        if axis == StudyAxis.BRUTE_FORCE:
            dependent = report.counts_for(RULE_IDS[2])
            previous = baseline.counts_for(RULE_IDS[2])
            if previous.recall is None or dependent.recall is None:
                comparison = (
                    f"Recall: {metric_text(previous.recall)} at baseline; "
                    f"{metric_text(dependent.recall)} in the selected trial."
                )
            elif previous.recall == dependent.recall:
                comparison = (
                    f"Its recall remains {metric_text(dependent.recall)} "
                    "(baseline and selected trial)."
                )
            else:
                comparison = (
                    f"Its recall changes from {metric_text(previous.recall)} at baseline "
                    f"to {metric_text(dependent.recall)} in the selected trial."
                )
            st.html(
                '<div class="evaluation-dependency"><strong>Cross-rule dependency</strong>'
                '<p>Account compromise depends on a preceding brute-force alert. '
                f'{safe(comparison)}</p></div>'
            )

    with error_tab:
        st.html('<div class="evaluation-tab-heading"><h2>Incorrect decisions</h2>'
                '<p class="evaluation-note">Inspect false positives and false negatives against stipulated labels.</p></div>')
        filter_col, summary_col = st.columns([1, 2], vertical_alignment="bottom")
        with filter_col:
            err_filter = st.selectbox(
                "Outcome", ["All", "FP", "FN"],
                format_func=lambda code: "All errors" if code == "All" else OUTCOMES[code],
                key="evaluation_error_filter",
            )
        errors = filtered_errors(report, scope, err_filter)
        with summary_col:
            st.html(f'<p class="evaluation-note evaluation-error-count">{len(errors)} matching decisions · '
                    f'{counts.fp} false positives · {counts.fn} false negatives in this scope</p>')
        if errors:
            error_list, inspector = st.columns([1.4, 1], gap="medium")
            with error_list:
                st.html(errors_html(errors))
            with inspector:
                choices = {f"{e.scenario_id}:{e.rule_id}": e for e in errors}
                picker_key = "evaluation_error_selection"
                if st.session_state.get(picker_key) not in choices:
                    st.session_state.pop(picker_key, None)
                selected = st.selectbox(
                    "Inspect decision", list(choices), key=picker_key,
                    format_func=lambda key: f"{choices[key].scenario_id} · {RULE_NAMES[choices[key].rule_id]}",
                )
                error = choices[selected]
                scenario = next(s for s in report.scenarios if s.scenario_id == error.scenario_id)
                st.html(error_detail_html(error, scenario))
        else:
            st.info("No incorrect decisions match the selected trial, scope, and error filter.")

    with changes_tab:
        changes = tuple(
            change for change in compare_decisions(baseline, report)
            if scope == MICRO_SCOPE or change.rule_id == scope
        )
        st.html(
            '<div class="evaluation-tab-heading"><h2>Decision changes</h2>'
            f'<p class="evaluation-note">{len(changes)} changed scenario/rule decisions in this scope · '
            'relative to the default configuration</p></div>'
        )
        if changes:
            st.html(changes_html(changes))
        else:
            st.info("No decisions changed in this scope compared with baseline.")

    render_evaluation_export(run, axis, value, scope)

    st.html(
        '<div class="evaluation-boundary"><strong>Evaluation scope</strong> · '
        'Development fixture, not real-world detection accuracy. One binary decision per scenario and rule. '
        'No database writes or operational threshold changes. Independent validation remains necessary.</div>'
    )
