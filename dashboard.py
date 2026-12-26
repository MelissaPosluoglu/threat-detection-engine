"""SOC workspace for stored authentication analyses and incident investigation."""

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from pathlib import Path
import os
import sqlite3

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard_evaluation import evaluation_view
from dashboard_reporting import EXPORT_STATE_KEY, render_report_export
from dashboard_evaluation_reporting import EXPORT_STATE_KEY as EVALUATION_EXPORT_STATE_KEY

from threat_detection_engine.analysis import (
    MAX_BATCH_EVENTS,
    MAX_UPLOAD_BYTES,
    MAX_UPLOAD_FILES,
    analyze_log_files,
    analyze_uploaded_csvs,
    persist_analysis,
    persist_imported_batch,
)
from threat_detection_engine.attack_mapping import (
    get_techniques_for_alert,
    get_techniques_for_incident,
)
from threat_detection_engine.incident_workflow import (
    allowed_status_targets,
    apply_incident_transition,
    local_status_edits_enabled,
)
from threat_detection_engine.models import (
    AuthenticationOutcome,
    AlertSeverity,
    IncidentStatus,
)
from threat_detection_engine.storage import (
    IncidentStatusConflictError,
    load_analysis,
    load_status_history,
)


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = ROOT / "data" / "local" / "threat_detection_engine.db"
IMPORTS_DIRECTORY = ROOT / "data" / "local" / "imports"
SAMPLE_FILES = (
    ROOT / "data" / "samples" / "authentication.csv",
    ROOT / "data" / "samples" / "password_spraying.csv",
)
STYLESHEET = ROOT / "dashboard_assets" / "styles.css"
EVALUATION_STYLESHEET = ROOT / "dashboard_assets" / "evaluation.css"

SEVERITIES = (
    AlertSeverity.CRITICAL,
    AlertSeverity.HIGH,
    AlertSeverity.MEDIUM,
    AlertSeverity.LOW,
)
SEVERITY_COLORS = {
    AlertSeverity.CRITICAL: "#a53534",
    AlertSeverity.HIGH: "#d9901b",
    AlertSeverity.MEDIUM: "#a48d43",
    AlertSeverity.LOW: "#159b96",
}


def safe(value):
    """Escape log-derived strings before adding them to static HTML."""
    return escape(str(value), quote=True)


def utc_text(timestamp):
    return timestamp.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M:%S")


def observed_window(events):
    if not events:
        return "No stored events"
    first = min(event.timestamp for event in events)
    last = max(event.timestamp for event in events)
    return f"{utc_text(first)} — {utc_text(last)} UTC"


def heading(title, description):
    st.markdown(
        f'<div class="page-heading"><div><h1>{safe(title)}</h1>'
        f'<p>{safe(description)}</p></div></div>',
        unsafe_allow_html=True,
    )


def section(title, note=""):
    st.markdown(
        f'<div class="panel-title">{safe(title)}</div>'
        + (f'<div class="panel-note">{safe(note)}</div>' if note else ""),
        unsafe_allow_html=True,
    )


def metric_cards(events, alerts, incidents):
    failed = sum(e.outcome == AuthenticationOutcome.FAILURE for e in events)
    active = sum(i.status != IncidentStatus.RESOLVED for i in incidents)
    critical = sum(i.severity == AlertSeverity.CRITICAL for i in incidents)
    active_critical = sum(
        i.severity == AlertSeverity.CRITICAL
        and i.status != IncidentStatus.RESOLVED
        for i in incidents
    )
    items = [
        ("Authentication events", len(events), f"{failed} failed attempts", ""),
        ("Detection alerts", len(alerts), f"{len({a.rule_id for a in alerts})} triggered rules", "alerts"),
        ("Security incidents", len(incidents), f"{active} unresolved", "incidents"),
        ("Critical incidents", critical, f"{active_critical} unresolved", "critical"),
    ]
    blocks = [
        f'<div class="metric-card {kind}"><div class="metric-label">{safe(label)}</div>'
        f'<div class="metric-value">{count:,}</div><div class="metric-foot">{safe(foot)}</div></div>'
        for label, count, foot, kind in items
    ]
    st.markdown('<div class="metric-grid">' + "".join(blocks) + "</div>", unsafe_allow_html=True)


def event_frame(events):
    """Convert domain records into rows for filters and tables."""
    return pd.DataFrame(
        [
            {
                "Time (UTC)": utc_text(event.timestamp),
                "Event ID": event.event_id,
                "Account": event.username,
                "Source IP": event.source_ip,
                "Target host": event.host,
                "Outcome": event.outcome.value.title(),
            }
            for event in sorted(events, key=lambda e: (e.timestamp, e.event_id), reverse=True)
        ],
        columns=["Time (UTC)", "Event ID", "Account", "Source IP", "Target host", "Outcome"],
    )


def timeline_data(events):
    """Aggregate only observed events in adaptive UTC time buckets."""
    frame = pd.DataFrame(
        [
            {"time": event.timestamp, "outcome": event.outcome.value}
            for event in events
        ],
        columns=["time", "outcome"],
    )
    if frame.empty:
        return pd.DataFrame(columns=["success", "failure"]), "5 minutes"
    frame["time"] = pd.to_datetime(frame["time"], utc=True)
    span = frame["time"].max() - frame["time"].min()
    if span <= pd.Timedelta(hours=12):
        frequency, label = "5min", "5 minutes"
    elif span <= pd.Timedelta(days=14):
        frequency, label = "1h", "1 hour"
    elif span <= pd.Timedelta(days=365):
        frequency, label = "1D", "1 day"
    else:
        frequency, label = "7D", "7 days"
    frame["bucket"] = frame["time"].dt.floor(frequency)
    counts = (
        frame.groupby(["bucket", "outcome"])
        .size()
        .unstack(fill_value=0)
        .reindex(columns=["success", "failure"], fill_value=0)
        .sort_index()
    )
    # Empty intervals are explicitly represented within bounded date ranges.
    full_index = pd.date_range(counts.index.min(), counts.index.max(), freq=frequency)
    if len(full_index) <= 500:
        counts = counts.reindex(full_index, fill_value=0)
    return counts, label


def render_timeline(events):
    counts, label = timeline_data(events)
    st.markdown('<div class="lower-heading">Authentication activity</div>', unsafe_allow_html=True)
    st.caption(f"Event counts per {label} · UTC")
    if counts.empty:
        st.info("No authentication events to plot.")
        return
    figure = go.Figure()
    for outcome, color in (("success", "#159b96"), ("failure", "#d9901b")):
        figure.add_bar(
            x=counts.index,
            y=counts[outcome],
            name=outcome.title(),
            marker_color=color,
            hovertemplate="%{x|%d %b %H:%M UTC}<br>%{y} %{fullData.name}<extra></extra>",
        )
    figure.update_layout(
        barmode="stack",
        height=235,
        margin=dict(l=18, r=12, t=18, b=18),
        paper_bgcolor="#f8f6f3",
        plot_bgcolor="#f8f6f3",
        font=dict(color="#36435f", size=13, family="Inter, Aptos, Segoe UI, sans-serif"),
        legend=dict(orientation="h", x=1, y=1.16, xanchor="right"),
        bargap=0.28,
        xaxis=dict(
            showgrid=False,
            tickformat="%H:%M" if label == "5 minutes" and counts.index.min().date() == counts.index.max().date() else "%d %b %H:%M",
            nticks=7,
            fixedrange=True,
        ),
        yaxis=dict(
            gridcolor="#d9d9db", zeroline=False, rangemode="tozero",
            nticks=5, tickformat="d", fixedrange=True,
        ),
    )
    st.plotly_chart(figure, width="stretch", theme=None, config={"displayModeBar": False})


def render_severity(alerts):
    section("Alert severity", f"{len(alerts)} generated alerts")
    total = len(alerts)
    counts = Counter(alert.severity for alert in alerts)
    rows = []
    for severity in SEVERITIES:
        count = counts[severity]
        width = 100 * count / total if total else 0
        rows.append(
            f'<div class="sev-row"><span>{severity.value.title()}</span>'
            f'<div class="sev-track"><span class="sev-fill" style="width:{width:.2f}%;'
            f'background:{SEVERITY_COLORS[severity]}"></span></div>'
            f'<span class="sev-count">{count}</span></div>'
        )
    st.markdown('<div class="sev-list">' + "".join(rows) + "</div>", unsafe_allow_html=True)


def sorted_incidents(incidents):
    return sorted(
        incidents,
        key=lambda incident: (SEVERITIES.index(incident.severity), -incident.last_seen.timestamp()),
    )


def render_case_table(incidents):
    if not incidents:
        st.info("No matching incidents.")
        return
    rows = []
    for incident in sorted_incidents(incidents):
        severity, status = incident.severity.value, incident.status.value
        rows.append(
            '<tr><td><div class="case-name">' + safe(incident.title) +
            '</div><div class="case-id">' + safe(incident.incident_id[:16]) +
            '…</div></td><td><span class="case-badge ' + severity + '">' + severity.title() +
            '</span></td><td><span class="case-badge ' + status + '">' + status.title() +
            '</span></td><td class="code-text">' + safe(", ".join(incident.hosts) or "—") +
            '</td><td>' + str(len(incident.alert_ids)) + '</td><td class="code-text">' +
            safe(utc_text(incident.last_seen)) + '</td></tr>'
        )
    st.markdown(
        '<div class="case-table-scroll"><table class="case-table">'
        '<thead><tr><th>Incident</th><th>Severity</th><th>Status</th>'
        '<th>Target host</th><th>Alerts</th><th>Last seen (UTC)</th></tr></thead><tbody>'
        + "".join(rows) + "</tbody></table></div>",
        unsafe_allow_html=True,
    )


def compact_window(first, last):
    first = first.astimezone(timezone.utc)
    last = last.astimezone(timezone.utc)
    if first.date() == last.date():
        return f"{first:%d %b %Y} · {first:%H:%M}–{last:%H:%M} UTC"
    return f"{first:%d %b %Y, %H:%M} — {last:%d %b %Y, %H:%M} UTC"


def overview_header_html(events, alerts, incidents):
    figures = [
        (len(events), "Events", ""),
        (len(alerts), "Alerts", "alerts"),
        (len(incidents), "Incidents", "incidents"),
        (sum(i.status == IncidentStatus.OPEN for i in incidents), "Open", "open"),
    ]
    stats = "".join(
        f'<div class="overview-metric"><strong class="{kind}">{count:,}</strong><span>{label}</span></div>'
        for count, label, kind in figures
    )
    window = (
        compact_window(min(e.timestamp for e in events), max(e.timestamp for e in events))
        if events else "No stored events"
    )
    return (
        '<div class="overview-heading"><h1>Security overview</h1>'
        f'<div class="overview-metrics">{stats}</div><div class="overview-window">{safe(window)}</div></div>'
    )


RULE_DISPLAY = {
    "AUTH-BRUTE-FORCE": ("Brute force", "Repeated failed authentication attempts"),
    "AUTH-PASSWORD-SPRAYING": ("Password spraying", "Failed logins across multiple accounts"),
    "AUTH-POTENTIAL-COMPROMISE": ("Potential account compromise", "Failed logins followed by a successful login"),
}


def short_case_title(incident):
    names = {
        "Potential account compromise": "Account compromise",
        "Potential password spraying activity": "Password spraying",
        "Potential brute-force activity": "Brute force",
    }
    return names.get(incident.title, incident.title)


def case_priority(incident):
    return (
        incident.status == IncidentStatus.RESOLVED,
        SEVERITIES.index(incident.severity),
        -incident.last_seen.timestamp(),
        incident.incident_id,
    )


def graph_cases(incidents, selected, maximum=4):
    """Bound the graph without ever excluding the case selected for inspection."""
    ordered = sorted_incidents(incidents)
    shown = ordered[:maximum]
    if selected is not None and selected not in shown:
        shown = sorted_incidents(shown[:maximum - 1] + [selected])
    return shown


def branch_connector(count, reverse=False):
    """HTML/CSS-only branches; no SVG nodes that the sanitizer could remove."""
    direction = "case-connector reverse" if reverse else "evidence-connector"
    traces = []
    for index in range(count):
        branch_y = (index + 0.5) * 100 / count
        top = min(50, branch_y)
        height = abs(50 - branch_y)
        shape = "flat" if height < 0.01 else "up" if branch_y < 50 else "down"
        traces.append(
            f'<span class="branch-trace {shape}" '
            f'style="--trace-top:{top:.2f}%;--trace-height:{height:.2f}%"></span>'
        )
    junction = '<span class="branch-junction"></span>' if reverse and count else ""
    return (
        f'<div class="relationship-connector {direction}" aria-hidden="true">'
        + "".join(traces) + junction + '</div>'
    )


def relationship_graph_html(events, alerts, incidents, selected):
    event_by_id = {event.event_id: event for event in events}
    alert_by_id = {alert.alert_id: alert for alert in alerts}
    linked_ids = {event_id for incident in incidents for event_id in incident.event_ids}
    unlinked = len(set(event_by_id) - linked_ids)
    shown = graph_cases(incidents, selected)
    intro = (
        '<section class="relationship-section"><h2>Detection relationships</h2>'
        '<p>How authentication events become investigation cases</p>'
    )
    if not shown:
        return intro + '<div class="relationship-card">No incident relationships in this analysis.</div>' + (
            f'<div class="relationship-note">{unlinked} events not linked to incidents</div></section>'
        )
    lanes = []
    for incident in shown:
        # This is the union of evidence for the incident, not a claim that every
        # event contributed to every related alert.
        evidence = sorted(
            (event_by_id[event_id] for event_id in set(incident.event_ids) if event_id in event_by_id),
            key=lambda event: (event.timestamp, event.event_id),
        )
        related = sorted(
            (alert_by_id[alert_id] for alert_id in incident.alert_ids if alert_id in alert_by_id),
            key=lambda alert: (alert.last_seen, alert.rule_id, alert.alert_id),
        )
        visible_alerts = related[:4]
        failures = sum(e.outcome == AuthenticationOutcome.FAILURE for e in evidence)
        successes = len(evidence) - failures
        failed_accounts = len({e.username for e in evidence if e.outcome == AuthenticationOutcome.FAILURE})
        if failures and successes:
            evidence_summary = f"{failures} failures + {successes} success" + ("" if successes == 1 else "es")
        elif failures and failed_accounts == failures and failed_accounts > 1:
            evidence_summary = f"{failures} failed accounts"
        elif failures:
            evidence_summary = f"{failures} failed attempt" + ("" if failures == 1 else "s")
        else:
            evidence_summary = f"{successes} successful login" + ("" if successes == 1 else "s")
        dots = "".join(
            f'<span class="relationship-dot {event.outcome.value}" title="{safe(event.event_id + " · " + event.outcome.value)}"></span>'
            for event in evidence[:8]
        )
        if len(evidence) > 8:
            dots += f'<span class="relationship-more">+{len(evidence) - 8}</span>'
        host = ", ".join(sorted({event.host for event in evidence})) or ", ".join(incident.hosts) or "No recorded host"
        evidence_card = (
            f'<div class="relationship-card evidence-node"><div class="relationship-title">{safe(host)}</div>'
            f'<div class="relationship-subtitle">{safe(evidence_summary)}</div>'
            f'<div class="relationship-dots" aria-label="Supporting authentication events">{dots}</div></div>'
        )
        rule_cards = []
        for alert in visible_alerts:
            title, explanation = RULE_DISPLAY.get(alert.rule_id, (alert.title, alert.description))
            rule_cards.append(
                '<div class="relationship-card rule-card"><div class="node-heading">'
                f'<span class="relationship-title">{safe(title)}</span>{badge_text(alert.severity.value.title(), alert.severity.value)}'
                f'</div><div class="relationship-subtitle">{safe(explanation)}</div></div>'
            )
        if len(related) > len(visible_alerts):
            rule_cards.append(
                f'<div class="relationship-more">+ {len(related) - len(visible_alerts)} more alerts in case detail</div>'
            )
        if not visible_alerts:
            rule_cards.append('<div class="relationship-card">No related alert records</div>')
        rules = '<div class="relationship-rules">' + "".join(rule_cards) + '</div>'
        is_selected = selected is not None and incident.incident_id == selected.incident_id
        severity = incident.severity.value
        selected_class = " selected" if is_selected else ""
        incident_card = (
            f'<div class="relationship-card incident-node{selected_class}"><div class="node-heading">'
            f'<span class="relationship-title">{safe(short_case_title(incident))}</span>'
            f'{badge_text(incident.status.value.title(), incident.status.value)}</div>'
            f'<div class="relationship-severity {severity}"><span class="severity-point"></span>{severity.title()}</div></div>'
        )
        branch_color = "#264ed4" if incident.severity == AlertSeverity.CRITICAL else "#d9901b" if incident.severity == AlertSeverity.HIGH else "#159b96"
        branch_count = len(visible_alerts) + int(len(related) > len(visible_alerts))
        lane_height = max(118, 94 * branch_count)
        lanes.append(
            f'<div class="relationship-lane" style="--branch:{branch_color};--lane-height:{lane_height}px">'
            + evidence_card + branch_connector(branch_count) + rules
            + branch_connector(branch_count, reverse=True) + incident_card + '</div>'
        )
    note = f'{unlinked:,} other event{"s" if unlinked != 1 else ""} not linked to incidents'
    if len(incidents) > len(shown):
        note += f" · Showing {len(shown)} of {len(incidents)} cases"
    return (
        intro + '<div class="relationship-scroll"><div class="relationship-graph">'
        '<div class="relationship-labels"><div class="relationship-label evidence-label">EVIDENCE</div><div></div>'
        '<div class="relationship-label rule-label">DETECTION RULES</div><div></div>'
        '<div class="relationship-label incident-label">INCIDENTS</div></div>'
        + "".join(lanes) + '</div></div>'
        f'<div class="relationship-note">{safe(note)}</div></section>'
    )


def focus_card_html(incident, alerts):
    techniques = get_techniques_for_incident(incident, alerts)
    accounts = ", ".join(incident.usernames)
    chips = "".join(
        f'<span class="spotlight-chip">{safe(account)}</span>'
        for account in incident.usernames[:12]
    )
    if len(incident.usernames) > 12:
        chips += f'<span class="spotlight-chip">+ {len(incident.usernames) - 12}</span>'
    technique_rows = "".join(
        f'<div class="spotlight-technique">{safe(technique.technique_id)} · {safe(technique.name)}</div>'
        for technique in techniques[:4]
    )
    if len(techniques) > 4:
        technique_rows += f'<div class="spotlight-technique">+ {len(techniques) - 4} more</div>'
    if not techniques:
        technique_rows = '<div class="spotlight-technique">No mapped technique</div>'
    # The detail card reflects stored relationships and lifecycle state.
    severity = incident.severity.value
    first = incident.first_seen.astimezone(timezone.utc)
    last = incident.last_seen.astimezone(timezone.utc)
    span = f"{first:%H:%M}–{last:%H:%M} UTC" if first.date() == last.date() else compact_window(first, last)
    return (
        f'<div class="spotlight-status {severity}"><span class="severity-point"></span>'
        f'{incident.status.value.title()} · {severity.title()}</div>'
        f'<div class="spotlight-title">{safe(incident.title)}</div>'
        '<div class="spotlight-stats">'
        f'<div class="spotlight-stat"><strong>{len(incident.usernames)}</strong><span>involved accounts</span></div>'
        f'<div class="spotlight-stat"><strong>{len(incident.alert_ids)}</strong><span>related alerts</span></div></div>'
        '<div class="spotlight-fields">'
        f'<span class="spotlight-label">Host</span><span>{safe(", ".join(incident.hosts) or "—")}</span>'
        f'<span class="spotlight-label">Source</span><span>{safe(", ".join(incident.source_ips) or "—")}</span>'
        f'<span class="spotlight-label">Time</span><span>{safe(span)}</span></div>'
        '<div class="spotlight-label">Involved accounts</div>'
        f'<div class="spotlight-chips">{chips or safe(accounts or "—")}</div>'
        f'<div class="spotlight-label">ATT&amp;CK techniques</div>{technique_rows}'
    )


def queue_html(incidents, selected):
    if not incidents:
        return '<div class="relationship-note">No stored cases.</div>'
    rows = []
    for incident in sorted(incidents, key=case_priority)[:6]:
        severity = incident.severity.value
        selected_class = " selected" if selected and selected.incident_id == incident.incident_id else ""
        rows.append(
            f'<div class="queue-row{selected_class}"><div><div class="queue-title">{safe(incident.title)}</div>'
            f'<div class="queue-host">{safe(", ".join(incident.hosts) or "—")}</div></div>'
            f'<div class="queue-status"><strong class="{severity}">{severity.title()}</strong> · {incident.status.value.title()}</div></div>'
        )
    return "".join(rows)


def investigate_case(incident_id):
    """Native button callback: open exactly the selected case, not a static mockup."""
    st.session_state["workspace_page"] = "Incidents"
    st.session_state["_requested_incident"] = incident_id
    st.session_state["incident_search"] = ""
    st.session_state["incident_severity"] = "All"
    st.session_state["incident_status"] = "All"


def overview(events, alerts, incidents):
    st.markdown(overview_header_html(events, alerts, incidents), unsafe_allow_html=True)
    graph_col, focus_col = st.columns([3.05, 1], gap="medium")
    selected = None
    with focus_col:
        ordered = sorted(incidents, key=case_priority)
        if ordered:
            # Allocate the spotlight before its native picker so the blue card
            # stays prominent at the top even though the picker controls it.
            spotlight = st.container(key="focus_card")
            ids = [incident.incident_id for incident in ordered]
            by_id = {incident.incident_id: incident for incident in ordered}
            with st.container(key="focus_picker"):
                if len(ids) > 1:
                    identifier = st.selectbox(
                        "Focus incident",
                        ids,
                        format_func=lambda value: by_id[value].title,
                        key="focus_incident_" + sha256(repr(ids).encode()).hexdigest()[:16],
                    )
                else:
                    identifier = ids[0]
            selected = by_id[identifier]
            with spotlight:
                st.markdown(focus_card_html(selected, alerts), unsafe_allow_html=True)
                st.button(
                    "Investigate incident ↗",
                    key="investigate_focus",
                    width="stretch",
                    on_click=investigate_case,
                    args=(selected.incident_id,),
                )
        else:
            with st.container(key="focus_card"):
                st.markdown('<div class="spotlight-title">No incidents to investigate</div><div class="spotlight-label">Run an analysis or select a stored dataset.</div>', unsafe_allow_html=True)
    with graph_col:
        st.html(relationship_graph_html(events, alerts, incidents, selected))

    with st.container(key="overview_lower"):
        activity, queue = st.columns([1.0, 1.15], gap="large")
        with activity:
            render_timeline(events)
        with queue:
            st.markdown('<div class="lower-heading">Incident queue</div>', unsafe_allow_html=True)
            st.markdown(queue_html(incidents, selected), unsafe_allow_html=True)
            if len(incidents) > 6:
                st.caption("Showing six priority cases. Open Incidents to see all.")
    st.markdown('<div class="site-footer">Local SQLite · Stored analysis · Not live telemetry</div>', unsafe_allow_html=True)



def summary_strip(items):
    cells = [
        f'<div class="summary-cell"><div class="summary-label">{safe(label)}</div>'
        f'<div class="summary-value {safe(kind)}">{safe(value)}</div></div>'
        for label, value, kind in items
    ]
    st.markdown('<div class="summary-strip">' + "".join(cells) + "</div>", unsafe_allow_html=True)


def badge_text(label, kind):
    return f'<span class="case-badge {safe(kind)}">{safe(label)}</span>'


def inspector_header(title, identifier, badges):
    st.markdown(
        '<div class="inspector-head">' + "".join(badge_text(label, kind) for label, kind in badges)
        + f'<h3>{safe(title)}</h3><div class="case-id">{safe(identifier)}</div></div>',
        unsafe_allow_html=True,
    )


def detail_fields(fields):
    cells = [
        f'<div><div class="detail-label">{safe(label)}</div>'
        f'<div class="detail-value">{safe(value)}</div></div>'
        for label, value in fields
    ]
    st.markdown('<div class="investigation-fields">' + "".join(cells) + "</div>", unsafe_allow_html=True)


def observation_note(text):
    st.markdown(f'<div class="inspection-note">{safe(text)}</div>', unsafe_allow_html=True)


def timeline_row(timestamp, title, meta, badge, kind):
    timestamp = timestamp.astimezone(timezone.utc)
    return (
        f'<div class="evidence-item"><div class="evidence-time">{timestamp:%H:%M:%S}'
        f'<div class="evidence-date">{timestamp:%d %b %Y}</div></div>'
        f'<div class="evidence-marker"><span class="evidence-dot {safe(kind)}"></span></div>'
        f'<div class="evidence-body"><div class="evidence-title"><span>{safe(title)}</span>'
        + badge_text(badge, kind)
        + f'</div><div class="evidence-meta">{safe(meta)}</div></div></div>'
    )


def supporting_text(text):
    """Readable secondary copy on the light investigation workspace."""
    st.markdown(
        f'<p class="workspace-supporting-text">{safe(text)}</p>',
        unsafe_allow_html=True,
    )


def workspace_warning(text):
    """Keep local-upload guidance readable without changing alert semantics."""
    st.markdown(
        f'<div class="workspace-warning" role="note">{safe(text)}</div>',
        unsafe_allow_html=True,
    )


def render_evidence_timeline(events, evidence_ids):
    """Show observed authentication evidence in time order, not a speculative attack narrative."""
    wanted = set(evidence_ids)
    evidence = sorted(
        (event for event in events if event.event_id in wanted),
        key=lambda event: (event.timestamp, event.event_id),
    )
    section("Evidence timeline", f"{len(evidence)} supporting authentication events · UTC")
    if not evidence:
        supporting_text("No supporting event records are available.")
        return
    rows = [
        timeline_row(
            event.timestamp,
            f"{event.username} → {event.host}",
            f"{event.event_id} · Source {event.source_ip}",
            event.outcome.value.title(),
            event.outcome.value,
        )
        for event in evidence
    ]
    st.markdown('<div class="evidence-timeline">' + "".join(rows) + "</div>", unsafe_allow_html=True)
    missing = wanted - {event.event_id for event in evidence}
    if missing:
        st.warning(f"{len(missing)} referenced event records are unavailable.")


def render_techniques(techniques):
    if not techniques:
        supporting_text("No ATT&CK mapping for these rules.")
        return
    cells = [
        f'<div class="technique-item"><a href="{safe(technique.url)}" target="_blank" '
        f'rel="noopener noreferrer">{safe(technique.technique_id)} · {safe(technique.name)}</a>'
        f'<div class="technique-description">{safe(technique.rationale)}</div></div>'
        for technique in techniques
    ]
    st.markdown('<div class="technique-list">' + "".join(cells) + "</div>", unsafe_allow_html=True)


def render_related_alerts(alerts):
    if not alerts:
        supporting_text("No related alerts.")
        return
    for alert in sorted(alerts, key=lambda a: (a.last_seen, a.alert_id)):
        st.markdown(
            '<div class="technique-item"><div class="evidence-title">'
            f'<span>{safe(alert.title)}</span>{badge_text(alert.severity.value.title(), alert.severity.value)}'
            f'</div><div class="case-id">{safe(alert.rule_id)} · {safe(utc_text(alert.last_seen))} UTC</div>'
            f'<div class="technique-description">{safe(alert.description)}</div></div>',
            unsafe_allow_html=True,
        )


def events_header_html(events, visible):
    """Keep the dataset time range distinct from filtered event counters."""
    failures = sum(e.outcome == AuthenticationOutcome.FAILURE for e in visible)
    figures = (
        (f"{len(visible):,}/{len(events):,}", "Matching", ""),
        (f"{failures:,}", "Failed", "failure"),
        (f"{len(visible) - failures:,}", "Successful", "success"),
        (f"{len({e.source_ip for e in visible}):,}", "Source IPs", ""),
    )
    window = (
        compact_window(min(e.timestamp for e in events), max(e.timestamp for e in events))
        if events else "No stored events"
    )
    stats = "".join(
        f'<div class="events-kpi"><strong class="{kind}">{safe(value)}</strong>'
        f'<span>{safe(label)}</span></div>'
        for value, label, kind in figures
    )
    return (
        '<div class="events-heading"><div class="events-heading-title">'
        '<h1>Authentication events</h1>'
        f'<p>{safe(window)}</p></div><div class="events-kpis">{stats}</div></div>'
    )


def render_failed_sources(events):
    st.html('<h2 class="events-panel-title">Failed attempts by source</h2>')
    counts = Counter(e.source_ip for e in events if e.outcome == AuthenticationOutcome.FAILURE)
    if not counts:
        supporting_text("No failed attempts in the current selection.")
        return
    maximum = max(counts.values())
    top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:5]
    rows = [
        f'<li class="events-source-row"><span class="events-source-ip">{safe(ip)}</span>'
        f'<span class="events-source-track" aria-hidden="true"><span '
        f'style="width:{100 * count / maximum:.2f}%"></span></span>'
        f'<span class="events-source-count">{count:,}</span></li>'
        for ip, count in top
    ]
    st.html('<ul class="events-source-list">' + "".join(rows) + "</ul>")
    if len(counts) > 5:
        supporting_text("Top five source addresses by failure count.")


def event_inspector_html(event, related_alerts, related_incidents):
    """Render the selected event and its real evidence links."""
    outcome = event.outcome.value
    fields = (
        ("Observed (UTC)", utc_text(event.timestamp)),
        ("Source IP", event.source_ip),
        ("Account", event.username),
        ("Target host", event.host),
    )
    details = "".join(
        f'<dt>{safe(label)}</dt><dd>{safe(value)}</dd>'
        for label, value in fields
    )
    detections = []
    for alert in sorted(related_alerts, key=lambda a: (
        SEVERITIES.index(a.severity), a.last_seen, a.alert_id
    )):
        techniques = get_techniques_for_alert(alert)
        technique_text = " · ".join(
            f"{technique.technique_id} · {technique.name}" for technique in techniques
        ) or alert.rule_id
        title = RULE_DISPLAY.get(alert.rule_id, (alert.title, ""))[0]
        severity = alert.severity.value
        detections.append(
            '<li class="events-linked-item"><div class="events-linked-line">'
            f'<strong>{safe(title)}</strong>'
            f'<span class="events-risk {severity}">{safe(severity.title())}</span>'
            '</div>'
            f'<div class="events-linked-meta">{safe(technique_text)}</div></li>'
        )
    cases = []
    for incident in sorted(related_incidents, key=case_priority):
        severity = incident.severity.value
        cases.append(
            '<li class="events-linked-item"><div class="events-linked-line">'
            f'<strong>{safe(incident.title)}</strong>'
            f'<span class="events-risk {severity}">'
            f'{safe(incident.status.value.title())} · {safe(severity.title())}'
            '</span></div></li>'
        )

    def linked_list(items, empty_message):
        if items:
            return '<ul class="events-linked-list">' + "".join(items) + "</ul>"
        return f'<p class="events-inspector-empty">{safe(empty_message)}</p>'

    return (
        '<article class="events-inspector">'
        f'<div class="events-inspector-outcome {outcome}"><span></span>{safe(outcome.title())}</div>'
        f'<h2>{safe(event.username)} → {safe(event.host)}</h2>'
        f'<div class="events-inspector-id">{safe(event.event_id)}</div>'
        '<div class="events-linked-stats">'
        f'<div><strong>{len(related_alerts):,}</strong><span>Linked alert{"s" if len(related_alerts) != 1 else ""}</span></div>'
        f'<div><strong>{len(related_incidents):,}</strong><span>Linked incident{"s" if len(related_incidents) != 1 else ""}</span></div>'
        '</div>'
        f'<dl class="events-inspector-fields">{details}</dl>'
        '<section class="events-inspector-section"><h3>Linked detections</h3>'
        + linked_list(detections, "No detections reference this event.")
        + '</section><section class="events-inspector-section"><h3>Related incidents</h3>'
        + linked_list(cases, "No incidents reference this event.")
        + "</section></article>"
    )


def events_view(events, alerts, incidents):
    with st.container(key="events_workspace"):
        # Allocate the header above the native inputs, then render the counts
        # after evaluating all three filters on the stored events.
        header = st.container()
        query_col, outcome_col, host_col = st.columns([1.55, 1, 1], gap="medium")
        with query_col:
            query = st.text_input("Search events", placeholder="Event ID, account, IP or host")
        with outcome_col:
            outcome = st.selectbox("Outcome", ["All", "Success", "Failure"])
        with host_col:
            hosts = sorted({event.host for event in events})
            host = st.selectbox("Target host", [None] + hosts, format_func=lambda value: value if value is not None else "All hosts")

        visible = sorted(
            (
                event for event in events
                if (outcome == "All" or event.outcome.value == outcome.lower())
                and (host is None or event.host == host)
                and query.strip().casefold() in " ".join(
                    [event.event_id, event.username, event.source_ip, event.host]
                ).casefold()
            ),
            key=lambda e: (e.timestamp, e.event_id),
            reverse=True,
        )
        with header:
            st.html(events_header_html(events, visible))
        if not visible:
            st.info("No authentication events match the current filters.")
            return

        log, inspector = st.columns([1.84, 1], gap="medium")
        with log:
            with st.container(key="events_log"):
                st.html(
                    '<h2 class="events-panel-title">Event stream</h2>'
                    '<p class="events-panel-note">Select a row to inspect linked detections.</p>'
                )
                frame = event_frame(visible).drop(columns=["Target host"])
                frame["Outcome"] = frame["Outcome"].map(lambda value: f"● {value}")
                try:
                    # Keep the cells calm and let the outcome text/dot carry
                    # the color. Native selection remains fully interactive.
                    styled = frame.style.set_properties(**{
                        "color": "#14213f", "background-color": "#fffefa"
                    }).map(
                        lambda value: (
                            "color:#85500c;font-weight:600" if value == "● Failure"
                            else "color:#08665d;font-weight:600"
                        ),
                        subset=["Outcome"],
                    )
                except ImportError:
                    styled = frame

                linked_ids = {
                    event_id for alert in alerts for event_id in alert.event_ids
                } | {
                    event_id for incident in incidents for event_id in incident.event_ids
                }
                # On a fresh table, inspect the newest evidence-linked record
                # if available. The actual row selection and inspector agree.
                default_index = next(
                    (index for index, event in enumerate(visible) if event.event_id in linked_ids),
                    0,
                )
                # Distinct datasets or filtered record sets cannot inherit
                # unrelated selection indices even when event IDs are reused.
                fingerprint = sha256(
                    repr((
                        st.session_state.get("selected_database", "demo"),
                        tuple(visible),
                    )).encode("utf-8")
                ).hexdigest()[:16]
                selection = st.dataframe(
                    styled,
                    hide_index=True,
                    width="stretch",
                    height=min(407, 40 + 32 * len(visible)),
                    row_height=32,
                    key=f"event_grid_{fingerprint}",
                    on_select="rerun",
                    selection_mode="single-row-required",
                    selection_default={"selection": {"rows": [default_index]}},
                )
                selected_rows = selection.selection.rows
                index = selected_rows[0] if selected_rows else default_index
                event = visible[index] if 0 <= index < len(visible) else visible[default_index]
                st.html(f'<p class="events-table-count">{len(visible):,} matching event{"s" if len(visible) != 1 else ""}</p>')

            with st.container(key="events_sources"):
                render_failed_sources(visible)

        with inspector:
            related_alerts = [alert for alert in alerts if event.event_id in alert.event_ids]
            related_incidents = [
                incident for incident in incidents if event.event_id in incident.event_ids
            ]
            st.html(event_inspector_html(event, related_alerts, related_incidents))


def select_queue_record(records, kind, requested=None):
    """Render a bounded clickable queue, with a searchable selector for long lists."""
    identifier_of = (lambda item: item.alert_id) if kind == "alert" else (lambda item: item.incident_id)
    by_id = {identifier_of(record): record for record in records}
    ids = list(by_id)
    digest = sha256(repr(ids).encode("utf-8")).hexdigest()[:16]
    state_key = f"{kind}_queue_record_{digest}"
    if requested in by_id:
        st.session_state[state_key] = requested
    selected_id = st.session_state.get(state_key, ids[0])
    if selected_id not in by_id:
        selected_id = ids[0]
    if len(ids) > 24:
        # Compact searchable fallback: rendering hundreds of button cards is
        # expensive and would make the investigator workspace harder to use.
        selected_id = st.selectbox(
            f"Select {kind}",
            ids,
            index=ids.index(selected_id),
            format_func=lambda value: f"{by_id[value].severity.value.title()} · {by_id[value].title} · {value[:12]}",
            key=state_key + "_large",
        )
    else:
        for record_id, record in by_id.items():
            st.button(
                record.title,
                key=f"pick_{kind}_{digest}_{record_id}",
                type="primary" if record_id == selected_id else "secondary",
                width="stretch",
                on_click=choose_queue_record,
                args=(state_key, record_id),
            )
            severity = record.severity.value
            detail = (
                f"{len(record.event_ids)} events · {utc_text(record.last_seen)} UTC"
                if kind == "alert"
                else f"{record.status.value.title()} · {len(record.alert_ids)} alerts · {', '.join(record.hosts)}"
            )
            st.markdown(
                '<div class="queue-picker-meta">'
                + badge_text(severity.title(), severity) + safe(detail) + '</div>',
                unsafe_allow_html=True,
            )
    return by_id[selected_id]


def choose_queue_record(key, record_id):
    st.session_state[key] = record_id


def alerts_header_html(alerts, visible):
    """Show filtered alert counts without counting shared evidence twice."""
    figures = (
        (f"{len(visible):,}/{len(alerts):,}", "Matching", ""),
        (f"{sum(a.severity == AlertSeverity.CRITICAL for a in visible):,}", "Critical", "critical"),
        (f"{sum(a.severity == AlertSeverity.HIGH for a in visible):,}", "High", "high"),
        (f"{len({eid for a in visible for eid in a.event_ids}):,}", "Unique evidence events", ""),
    )
    stats = "".join(
        f'<div class="alerts-kpi"><strong class="{kind}">{safe(value)}</strong>'
        f'<span>{safe(label)}</span></div>'
        for value, label, kind in figures
    )
    return (
        '<div class="alerts-heading"><h1>Detection alerts</h1>'
        f'<div class="alerts-kpis">{stats}</div></div>'
    )


def select_triage_alert(records):
    """Native alert selection with a compact, severity-ordered queue."""
    by_id = {record.alert_id: record for record in records}
    ids = list(by_id)
    digest = sha256(
        repr((st.session_state.get("selected_database", "demo"), ids)).encode()
    ).hexdigest()[:16]
    state_key = f"triage_alert_{digest}"
    selected_id = st.session_state.get(state_key, ids[0])
    if selected_id not in by_id:
        selected_id = ids[0]
    if len(ids) > 24:
        selected_id = st.selectbox(
            "Select alert",
            ids,
            index=ids.index(selected_id),
            format_func=lambda value: (
                f"{by_id[value].severity.value.title()} · {by_id[value].title} · {value[:12]}"
            ),
            key=state_key + "_large",
        )
    else:
        for record_id, record in by_id.items():
            selected = record_id == selected_id
            row_kind = "selected" if selected else "idle"
            with st.container(key=f"alert_triage_row_{row_kind}_{record_id}"):
                st.button(
                    record.title,
                    key=f"triage_pick_{digest}_{record_id}",
                    type="primary" if selected else "secondary",
                    width="stretch",
                    on_click=choose_queue_record,
                    args=(state_key, record_id),
                )
                severity = record.severity.value
                observed = record.last_seen.astimezone(timezone.utc)
                st.html(
                    '<div class="alert-triage-meta">'
                    f'<span class="alert-triage-risk {severity}"><i></i>{safe(severity.title())}</span>'
                    '<span class="alert-triage-separator">·</span>'
                    f'<span>{len(record.event_ids):,} events</span>'
                    '<span class="alert-triage-separator">·</span>'
                    f'<time datetime="{safe(observed.isoformat())}" title="{safe(utc_text(observed))} UTC">'
                    f'{observed:%d %b, %H:%M:%S} UTC</time></div>'
                )
    return by_id[selected_id]


def alert_focus_html(alert):
    """Selected alert summary; preserve actual rule, evidence and UTC times."""
    severity = alert.severity.value
    first = alert.first_seen.astimezone(timezone.utc)
    last = alert.last_seen.astimezone(timezone.utc)
    same_day = first.date() == last.date()

    def observed(timestamp):
        return f"{timestamp:%H:%M:%S} UTC" if same_day else f"{timestamp:%d %b %Y, %H:%M:%S} UTC"

    fields = (
        ("Account" if len(alert.usernames) == 1 else "Accounts", ", ".join(alert.usernames) or "—", ""),
        ("Source IP" if len(alert.source_ips) == 1 else "Source IPs", ", ".join(alert.source_ips) or "—", ""),
        ("Target host" if len(alert.hosts) == 1 else "Target hosts", ", ".join(alert.hosts) or "—", ""),
        ("Supporting events", str(len(alert.event_ids)), ""),
        ("First seen", observed(first), utc_text(first) + " UTC"),
        ("Last seen", observed(last), utc_text(last) + " UTC"),
    )
    field_html = "".join(
        f'<div><dt>{safe(label)}</dt><dd title="{safe(full_time or value)}">{safe(value)}</dd></div>'
        for label, value, full_time in fields
    )
    date_label = (
        f'<span class="alert-focus-date">{first:%d %b %Y}</span>' if same_day else ""
    )
    return (
        '<article class="alert-focus">'
        '<div class="alert-focus-top">'
        f'<div class="alert-focus-severity {severity}"><span></span>{safe(severity.title())}</div>'
        f'{date_label}</div>'
        f'<h2>{safe(alert.title)}</h2>'
        f'<div class="alert-focus-rule">{safe(alert.rule_id)}</div>'
        f'<p class="alert-focus-description">{safe(alert.description)}</p>'
        f'<dl class="alert-focus-fields">{field_html}</dl></article>'
    )


def render_alert_evidence_timeline(events, evidence_ids):
    """Group real supporting events by UTC date for a compact timeline."""
    wanted = set(evidence_ids)
    evidence = sorted(
        (event for event in events if event.event_id in wanted),
        key=lambda event: (event.timestamp, event.event_id),
    )
    st.html(
        '<h2 class="alerts-panel-title">Evidence timeline</h2>'
        f'<p class="alerts-panel-note">{len(evidence):,} supporting authentication event'
        f'{"s" if len(evidence) != 1 else ""} · UTC</p>'
    )
    groups = []
    current_day = None
    rows = []
    for event in evidence:
        timestamp = event.timestamp.astimezone(timezone.utc)
        day = timestamp.date()
        if day != current_day:
            if current_day is not None:
                groups.append(
                    f'<div class="alert-evidence-date">{current_day:%d %b %Y}</div>'
                    '<ol class="alert-evidence-list">' + "".join(rows) + '</ol>'
                )
            current_day = day
            rows = []
        outcome = event.outcome.value
        rows.append(
            f'<li class="alert-evidence-row {outcome}">'
            f'<time datetime="{safe(timestamp.isoformat())}">{timestamp:%H:%M:%S}</time>'
            '<span class="alert-evidence-marker" aria-hidden="true"><i></i></span>'
            '<div class="alert-evidence-content">'
            f'<strong>{safe(event.username)} → {safe(event.host)}</strong>'
            f'<span>{safe(event.event_id)} · Source {safe(event.source_ip)}</span></div>'
            f'<span class="alert-evidence-outcome {outcome}">{safe(outcome.title())}</span></li>'
        )
    if current_day is not None:
        groups.append(
            f'<div class="alert-evidence-date">{current_day:%d %b %Y}</div>'
            '<ol class="alert-evidence-list">' + "".join(rows) + '</ol>'
        )
        st.html('<div class="alert-evidence-timeline">' + "".join(groups) + '</div>')
    else:
        supporting_text("No supporting event records are available.")
    missing = wanted - {event.event_id for event in evidence}
    if missing:
        st.warning(f"{len(missing)} referenced event records are unavailable.")


def alerts_view(events, alerts):
    with st.container(key="alerts_workspace"):
        header = st.container()
        query_col, severity_col = st.columns([2, 1], gap="medium")
        with query_col:
            query = st.text_input("Search alerts", placeholder="Rule, title, account, IP or host")
        with severity_col:
            severity = st.selectbox("Severity", ["All"] + [s.value.title() for s in SEVERITIES])
        visible = sorted(
            (
                alert for alert in alerts
                if (severity == "All" or alert.severity.value == severity.lower())
                and query.strip().casefold() in " ".join([
                    alert.alert_id, alert.rule_id, alert.title, *alert.usernames,
                    *alert.source_ips, *alert.hosts,
                ]).casefold()
            ),
            key=lambda a: (SEVERITIES.index(a.severity), -a.last_seen.timestamp(), a.alert_id),
        )
        with header:
            st.html(alerts_header_html(alerts, visible))
        if not visible:
            st.info("No alerts match the current filters.")
            return

        queue, detail = st.columns([1, 2.45], gap="medium")
        with queue:
            with st.container(key="alerts_triage"):
                st.html(
                    '<h2 class="alerts-panel-title">Triage queue</h2>'
                    '<p class="alerts-panel-note">Highest severity first</p>'
                )
                alert = select_triage_alert(visible)
            with st.container(key="alerts_severity"):
                render_severity(visible)
        with detail:
            with st.container(key="alerts_detail"):
                st.html(alert_focus_html(alert))
                evidence_tab, technique_tab = st.tabs(["Evidence timeline", "ATT&CK mapping"])
                with evidence_tab:
                    render_alert_evidence_timeline(events, alert.event_ids)
                    with st.expander("Raw evidence records"):
                        wanted = set(alert.event_ids)
                        st.dataframe(
                            event_frame([e for e in events if e.event_id in wanted]),
                            hide_index=True, width="stretch",
                        )
                with technique_tab:
                    section("Potential ATT&CK techniques")
                    render_techniques(get_techniques_for_alert(alert))
                with st.expander("Full alert identifier"):
                    st.code(alert.alert_id, language=None, wrap_lines=True)


def render_history(incident, database_path):
    section("Recorded status transitions", "Audit history · UTC")
    try:
        history = load_status_history(database_path, incident.incident_id)
    except (OSError, sqlite3.Error):
        st.warning("Status history could not be loaded.")
        return
    if not history:
        supporting_text("No recorded status transitions.")
        return
    rows = []
    for change in history:
        timestamp = datetime.fromisoformat(change["changed_at"])
        rows.append(timeline_row(
            timestamp,
            f'{change["previous_status"].title()} → {change["new_status"].title()}',
            "Recorded incident status change",
            change["new_status"].title(),
            change["new_status"],
        ))
    st.markdown('<div class="evidence-timeline">' + "".join(rows) + "</div>", unsafe_allow_html=True)


def incidents_header_html(incidents, visible, status_edits_enabled=False):
    """Report the filtered case counts while keeping the stored total visible."""
    figures = (
        (f"{len(visible):,}/{len(incidents):,}", "Matching", ""),
        (f"{sum(i.status == IncidentStatus.OPEN for i in visible):,}", "Open", ""),
        (f"{sum(i.status == IncidentStatus.INVESTIGATING for i in visible):,}", "Investigating", ""),
        (f"{sum(i.status == IncidentStatus.RESOLVED for i in visible):,}", "Resolved", "resolved"),
    )
    count = len(incidents)
    mode = "Local status editing" if status_edits_enabled else "Read only"
    stats = "".join(
        f'<div class="incidents-kpi"><strong class="{kind}">{safe(value)}</strong>'
        f'<span>{safe(label)}</span></div>'
        for value, label, kind in figures
    )
    return (
        '<div class="incidents-heading"><div class="incidents-heading-title">'
        '<h1>Incident investigation</h1>'
        f'<p>{count:,} stored case{"s" if count != 1 else ""} · {safe(mode)}</p></div>'
        f'<div class="incidents-kpis">{stats}</div></div>'
    )


def select_incident_case(records, requested=None):
    """Select a real stored case, including navigation from the Overview."""
    by_id = {record.incident_id: record for record in records}
    ids = list(by_id)
    digest = sha256(
        repr((st.session_state.get("selected_database", "demo"), ids)).encode()
    ).hexdigest()[:16]
    state_key = f"incident_case_{digest}"
    if requested in by_id:
        st.session_state[state_key] = requested
    selected_id = st.session_state.get(state_key, ids[0])
    if selected_id not in by_id:
        selected_id = ids[0]
    if len(ids) > 24:
        widget_key = state_key + "_large"
        if requested in by_id or st.session_state.get(widget_key) not in by_id:
            st.session_state[widget_key] = selected_id
        selected_id = st.selectbox(
            "Select incident",
            ids,
            format_func=lambda value: (
                f"{by_id[value].severity.value.title()} · {by_id[value].title} · {value[:16]}"
            ),
            key=widget_key,
        )
        st.session_state[state_key] = selected_id
    else:
        for record_id, record in by_id.items():
            selected = record_id == selected_id
            row_kind = "selected" if selected else "idle"
            with st.container(key=f"incident_case_row_{row_kind}_{record_id}"):
                st.button(
                    record.title,
                    key=f"case_pick_{digest}_{record_id}",
                    type="primary" if selected else "secondary",
                    width="stretch",
                    on_click=choose_queue_record,
                    args=(state_key, record_id),
                )
                alert_count = len(record.alert_ids)
                severity = record.severity.value
                status = record.status.value
                st.html(
                    '<div class="incident-case-meta">'
                    f'{badge_text(severity.title(), severity)}'
                    '<span class="incident-case-separator">·</span>'
                    f'<span class="incident-case-status {status}">{safe(status.title())}</span>'
                    '<span class="incident-case-separator">·</span>'
                    f'<span>{alert_count:,} alert{"s" if alert_count != 1 else ""}</span>'
                    '<span class="incident-case-separator">·</span>'
                    f'<span>{safe(", ".join(record.hosts) or "—")}</span></div>'
                )
    return by_id[selected_id]


def case_associations_html(incident):
    figures = (
        ("Related alerts", len(incident.alert_ids)),
        ("Evidence records", len(incident.event_ids)),
        ("Involved account" if len(incident.usernames) == 1 else "Involved accounts", len(incident.usernames)),
        ("Target host" if len(incident.hosts) == 1 else "Target hosts", len(incident.hosts)),
    )
    return (
        '<h2 class="incidents-panel-title">Case associations</h2>'
        '<dl class="incident-associations">'
        + "".join(
            f'<div><dt>{safe(label)}</dt><dd>{value:,}</dd></div>'
            for label, value in figures
        )
        + "</dl>"
    )


def incident_focus_html(incident):
    """Use stored severity and lifecycle status; no status writes in this view."""
    severity = incident.severity.value
    status = incident.status.value
    first = incident.first_seen.astimezone(timezone.utc)
    last = incident.last_seen.astimezone(timezone.utc)
    same_day = first.date() == last.date()

    def observed(timestamp):
        return f"{timestamp:%H:%M:%S}" if same_day else f"{timestamp:%d %b %Y, %H:%M:%S}"

    fields = (
        ("Affected account" if len(incident.usernames) == 1 else "Affected accounts", ", ".join(incident.usernames) or "—"),
        ("Source IP" if len(incident.source_ips) == 1 else "Source IPs", ", ".join(incident.source_ips) or "—"),
        ("Target host" if len(incident.hosts) == 1 else "Target hosts", ", ".join(incident.hosts) or "—"),
        ("Related alerts", f"{len(incident.alert_ids):,}"),
        ("First seen (UTC)", observed(first)),
        ("Last seen (UTC)", observed(last)),
    )
    field_html = "".join(
        f'<div><dt>{safe(label)}</dt><dd>{safe(value)}</dd></div>'
        for label, value in fields
    )
    date_label = (
        f'<span class="alert-focus-date">{first:%d %b %Y}</span>' if same_day else ""
    )
    return (
        '<article class="alert-focus incident-focus">'
        '<div class="alert-focus-top"><div class="incident-focus-badges">'
        f'<span class="incident-focus-badge {severity}"><i></i>{safe(severity.title())}</span>'
        f'<span class="incident-focus-badge {status}"><i></i>{safe(status.title())}</span>'
        f'</div>{date_label}</div>'
        f'<h2>{safe(incident.title)}</h2>'
        f'<div class="incident-focus-id" title="{safe(incident.incident_id)}">'
        f'{safe(incident.incident_id[:16])}{"…" if len(incident.incident_id) > 16 else ""}</div>'
        f'<dl class="alert-focus-fields">{field_html}</dl></article>'
    )


def local_status_editing_available():
    """Evaluate the server-side switch on each render and write callback."""
    return (
        not st.session_state.get("_public_demo", False)
        and local_status_edits_enabled(os.environ, st.get_option("server.address"))
    )


STATUS_ACTION_LABELS = {
    (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING): "Start investigation",
    (IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED): "Mark resolved",
    (IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING): "Reopen incident",
}


def commit_incident_status(identifier, incident_id, expected_status, new_status):
    """Handle a native button callback against the explicitly selected batch."""
    current_identifier = st.session_state.get("selected_database", "demo")

    def notice(kind, message):
        st.session_state["incident_status_notice"] = (current_identifier, kind, message)

    if st.session_state.get("_public_demo", False):
        notice("warning", "Status editing is disabled in the public demo.")
        return

    if current_identifier != identifier:
        notice("warning", "The selected dataset changed. No status was saved.")
        return

    # Resolve the path on the server again. The browser never supplies a
    # filesystem path, and the same gate is enforced even for a stale click.
    databases = available_databases(os.environ.get("TDE_ENABLE_LOCAL_IMPORTS") == "1")
    database_path = databases.get(identifier)
    if database_path is None or database_path.is_symlink():
        notice("error", "This dataset is not available for a status update.")
        return

    try:
        apply_incident_transition(
            database_path,
            incident_id,
            expected_status,
            new_status,
            edits_enabled=local_status_editing_available(),
        )
    except IncidentStatusConflictError:
        notice("warning", "The incident status changed since this view opened. Review the refreshed case before trying again.")
        st.session_state["_requested_incident"] = incident_id
        st.session_state["incident_status"] = "All"
        return
    except PermissionError:
        notice("error", "Local incident status editing is disabled.")
        return
    except KeyError:
        notice("error", "The selected incident is no longer available.")
        return
    except (OSError, sqlite3.Error, ValueError):
        notice("error", "The status change could not be saved. Reload the dataset and try again.")
        return

    # Callbacks run before the next page render. Keep the saved case selected,
    # even when its new status would otherwise exclude it from the old filter.
    st.session_state["_requested_incident"] = incident_id
    if st.session_state.get("incident_status", "All") not in ("All", new_status.value.title()):
        st.session_state["incident_status"] = "All"
    notice(
        "success",
        f"Incident status updated: {expected_status.value.title()} → {new_status.value.title()}. "
        "The change has been recorded in Status history.",
    )


def render_incident_workflow(incident, status_edits_enabled):
    """An explicit local action; changing a case status is not remediation."""
    if not status_edits_enabled:
        return

    targets = allowed_status_targets(incident.status)
    identifier = st.session_state.get("selected_database", "demo")
    with st.container(key="incident_workflow"):
        description_col, action_col = st.columns([2.65, 1], gap="medium", vertical_alignment="center")
        with description_col:
            target_names = " / ".join(target.value.title() for target in targets)
            st.html(
                '<div class="incident-workflow-description">'
                '<h3>Case workflow</h3>'
                f'<p class="incident-workflow-transition">{safe(incident.status.value.title())}'
                f' <span aria-hidden="true">→</span> {safe(target_names)}</p>'
                '<p class="incident-workflow-note">Local status changes are recorded in the audit history. '
                'Resolving a case does not remediate the affected system.</p></div>'
            )
        with action_col:
            for target in targets:
                action = STATUS_ACTION_LABELS.get((incident.status, target), f"Set {target.value}")
                key = sha256(
                    repr((identifier, incident.incident_id, incident.status.value, target.value)).encode()
                ).hexdigest()[:20]
                st.button(
                    action,
                    key=f"incident_status_action_{key}",
                    type="primary",
                    width="stretch",
                    on_click=commit_incident_status,
                    args=(identifier, incident.incident_id, incident.status, target),
                )


def incidents_view(events, alerts, incidents, database_path, *, status_edits_enabled=False):
    with st.container(key="incidents_workspace"):
        header = st.container()
        query_col, severity_col, status_col = st.columns([1.55, 1, 1], gap="medium")
        with query_col:
            query = st.text_input("Search cases", placeholder="Incident, account, IP or host", key="incident_search")
        with severity_col:
            severity = st.selectbox("Severity", ["All"] + [s.value.title() for s in SEVERITIES], key="incident_severity")
        with status_col:
            status = st.selectbox("Status", ["All"] + [s.value.title() for s in IncidentStatus], key="incident_status")
        visible = [
            incident for incident in sorted_incidents(incidents)
            if (severity == "All" or incident.severity.value == severity.lower())
            and (status == "All" or incident.status.value == status.lower())
            and query.strip().casefold() in " ".join([
                incident.incident_id, incident.title, *incident.usernames,
                *incident.source_ips, *incident.hosts,
            ]).casefold()
        ]
        with header:
            st.html(incidents_header_html(incidents, visible, status_edits_enabled))
        status_notice = st.session_state.pop("incident_status_notice", None)
        if status_notice and status_notice[0] == st.session_state.get("selected_database", "demo"):
            show_notice = {"success": st.success, "warning": st.warning, "error": st.error}
            show_notice[status_notice[1]](status_notice[2])
        requested = st.session_state.pop("_requested_incident", None)
        if not visible:
            st.session_state.pop(EXPORT_STATE_KEY, None)
            st.info("No cases match the current filters.")
            return

        queue, detail = st.columns([1, 2.5], gap="medium")
        with queue:
            with st.container(key="incidents_cases"):
                st.html(
                    '<h2 class="incidents-panel-title">Case queue</h2>'
                    '<p class="incidents-panel-note">Highest severity first</p>'
                )
                incident = select_incident_case(visible, requested=requested)
            with st.container(key="incidents_associations"):
                st.html(case_associations_html(incident))
        with detail:
            with st.container(key="incidents_detail"):
                st.html(incident_focus_html(incident))
                render_incident_workflow(incident, status_edits_enabled)
                dataset_id = st.session_state.get("selected_database", "demo")
                render_report_export(incident, database_path, dataset_id, database_label(dataset_id))
                evidence_tab, detection_tab, history_tab = st.tabs(
                    ["Evidence timeline", "Detections & ATT&CK", "Status history"]
                )
                with evidence_tab:
                    # Reuse the compact, UTC-grouped evidence visualization
                    # from Alerts so both investigation pages stay consistent.
                    render_alert_evidence_timeline(events, incident.event_ids)
                    with st.expander("Raw evidence records"):
                        wanted_ids = set(incident.event_ids)
                        st.dataframe(
                            event_frame([event for event in events if event.event_id in wanted_ids]),
                            hide_index=True, width="stretch",
                        )
                with detection_tab:
                    section("Related detections")
                    render_related_alerts([alert for alert in alerts if alert.alert_id in incident.alert_ids])
                    section("Potential ATT&CK techniques")
                    render_techniques(get_techniques_for_incident(incident, alerts))
                with history_tab:
                    render_history(incident, database_path)
                with st.expander("Full incident identifier"):
                    st.code(incident.incident_id, language=None, wrap_lines=True)


def available_databases(local_imports_enabled, *, public_database=None):
    """In public mode, never enumerate or expose any local database."""
    if public_database is not None:
        return {"demo": public_database}
    databases = {"demo": DATABASE_PATH}
    if local_imports_enabled:
        for path in sorted(IMPORTS_DIRECTORY.glob("batch-*.db")):
            if (
                path.is_file()
                and not path.is_symlink()
                and len(path.stem.removeprefix("batch-")) == 64
                and all(char in "0123456789abcdef" for char in path.stem.removeprefix("batch-"))
            ):
                databases[path.stem] = path
    return databases


def database_label(identifier):
    return "Demo dataset" if identifier == "demo" else f"Imported batch · {identifier[6:18]}"


def open_analysis_result(identifier, result):
    """Switch workspace and show a success message on the next Streamlit run."""
    st.session_state["_pending_analysis"] = identifier
    st.session_state["analysis_notice"] = (
        f"Analysis complete: {len(result.events)} events, "
        f"{len(result.alerts)} alerts, {len(result.incidents)} incidents."
    )
    st.rerun()


def analysis_pipeline_html():
    """Illustrate the real batch-processing stages, not live activity."""
    stages = (
        ("input", "Authentication CSV", "Select one batch of log files"),
        ("normalize", "Normalize & validate", "Check fields, timestamps and IDs"),
        ("detect", "Apply detection rules", "Find suspicious login patterns"),
        ("store", "Group & store", "Build incidents and save linked evidence"),
    )
    return (
        '<section class="analysis-pipeline" aria-label="Analysis workflow">'
        '<h2>Analysis workflow</h2><ol class="analysis-flow">'
        + "".join(
            f'<li class="analysis-stage {kind}"><div class="analysis-stage-node">'
            f'<span class="analysis-stage-dot" aria-hidden="true"></span>'
            f'<h3>{safe(title)}</h3><p>{safe(description)}</p></div></li>'
            for kind, title, description in stages
        )
        + "</ol></section>"
    )


def analysis_demo_html(*, public_demo=False):
    """Present the actual bundled CSV inputs without fabricating results."""
    files = "".join(
        '<li class="analysis-demo-file"><span class="analysis-file-icon" aria-hidden="true">CSV</span>'
        f'<span class="analysis-file-name">{safe(path.name)}</span></li>'
        for path in SAMPLE_FILES
    )
    intro = ("Explore a precomputed synthetic authentication analysis." if public_demo
             else "Run the detection pipeline on synthetic authentication events.")
    note = ("The public demo is initialized automatically in an isolated temporary database. "
            "Its stored analysis is read-only." if public_demo
            else "Results are saved to the demo database. Repeat runs keep existing incident statuses and avoid duplicate records.")
    return (
        '<div class="analysis-demo-intro">'
        '<h2>Explore the sample logs</h2>'
        f'<p>{safe(intro)}</p>'
        '</div><div class="analysis-demo-count">'
        f'<strong>{len(SAMPLE_FILES)}</strong><span>included CSV files · one analysis batch</span>'
        '</div><ul class="analysis-demo-files">'
        + files
        + f'</ul><p class="analysis-demo-note">{safe(note)}</p>'
    )


def analysis_view(local_imports_enabled, *, public_demo=False):
    # The public entry point cannot enable uploads, even if a local opt-in exists.
    local_imports_enabled = local_imports_enabled and not public_demo
    with st.container(key="analysis_workspace"):
        heading("Run analysis", "Explore the analysis pipeline and synthetic sample logs." if public_demo
                else "Import authentication logs and turn linked evidence into investigation cases.")
        st.html(analysis_pipeline_html())

        import_col, demo_col = st.columns([1.25, 1], gap="medium")
        with import_col:
            with st.container(key="analysis_import"):
                mode = "Local imports enabled" if local_imports_enabled else "Local imports disabled"
                mode_class = "enabled" if local_imports_enabled else "disabled"
                st.html(
                    '<div class="analysis-import-head">'
                    '<h2>Import authentication CSV</h2>'
                    f'<span class="analysis-mode {mode_class}">{safe(mode)}</span>'
                    '<p>Analyze your files together in a separate, isolated batch.</p>'
                    '</div>'
                    '<div class="analysis-limits">'
                    f'<div><strong>{MAX_UPLOAD_FILES}</strong><span>files max.</span></div>'
                    f'<div><strong>{MAX_UPLOAD_BYTES / (1024 * 1024):g} MiB</strong><span>total upload</span></div>'
                    f'<div><strong>{MAX_BATCH_EVENTS:,}</strong><span>events max.</span></div>'
                    '</div>'
                )
                if public_demo:
                    st.info("Public demo: CSV uploads are disabled. The bundled synthetic dataset is the only data source.")
                    supporting_text("Run the local version to analyze your own authorized logs.")
                elif not local_imports_enabled:
                    st.info("CSV imports are available only in explicitly enabled local sessions. You can still run the synthetic sample logs.")
                    supporting_text("For local development, set TDE_ENABLE_LOCAL_IMPORTS=1 before starting Streamlit.")
                else:
                    workspace_warning("Use only synthetic or authorized logs. Do not upload production or personal data in a public demo.")
                    files = st.file_uploader(
                        "CSV files",
                        type=["csv"],
                        accept_multiple_files=True,
                        key="authentication_upload",
                        help=f"Up to {MAX_UPLOAD_FILES} files, 1 MiB and {MAX_BATCH_EVENTS:,} events per batch.",
                    )
                    if files:
                        total_bytes = sum(file.size for file in files)
                        st.html(
                            f'<p class="analysis-selection">{len(files)} selected · '
                            f'{total_bytes / 1024:,.1f} KiB total</p>'
                        )
                    else:
                        supporting_text("Select CSV files containing authentication events.")
                    if st.button("Analyze uploaded files", type="primary", width="stretch", disabled=not files):
                        try:
                            if len(files) > MAX_UPLOAD_FILES or sum(file.size for file in files) > MAX_UPLOAD_BYTES:
                                raise ValueError(f"Select up to {MAX_UPLOAD_FILES} CSV files and at most 1 MiB in total")
                            with st.spinner("Validating and analyzing uploaded CSV files…"):
                                result = analyze_uploaded_csvs(file.getvalue() for file in files)
                                database_path = persist_imported_batch(IMPORTS_DIRECTORY, result)
                        except (OSError, sqlite3.Error, ValueError) as error:
                            st.error("Analysis failed. Resolve the input issue and try again.")
                            st.text(str(error))
                        else:
                            open_analysis_result(database_path.stem, result)
                    supporting_text("Uploaded files are parsed temporarily. Normalized results remain in a separate local SQLite database.")

        with demo_col:
            with st.container(key="analysis_demo"):
                st.html(analysis_demo_html(public_demo=public_demo))
                if public_demo:
                    st.button("Explore sample results", type="primary", width="stretch",
                              on_click=navigate_page, args=("Overview",))
                elif st.button("Analyze sample logs", type="primary", width="stretch"):
                    try:
                        with st.spinner("Running detection and incident grouping…"):
                            result = analyze_log_files(SAMPLE_FILES)
                            persist_analysis(DATABASE_PATH, result)
                    except (OSError, sqlite3.Error, ValueError) as error:
                        st.error("The sample analysis could not be completed.")
                        st.text(str(error))
                    else:
                        open_analysis_result("demo", result)

        with st.container(key="analysis_schema"):
            st.html('<h2>Accepted CSV format</h2>')
            example, requirements = st.columns([1.4, 1], gap="large")
            with example:
                st.html('<h3 class="analysis-subheading">Example record</h3>')
                st.code(
                    "id,time,user,src_ip,destination_host,result\n"
                    "DEMO-001,2026-01-15T12:00:00Z,alice,192.0.2.10,server-01,SUCCESS",
                    language="text",
                )
            with requirements:
                st.html(
                    '<h3 class="analysis-subheading">Input requirements</h3>'
                    '<ul class="analysis-requirements">'
                    '<li><strong>Event IDs</strong> must be unique across selected files.</li>'
                    '<li><strong>Timestamps</strong> must include a timezone.</li>'
                    '<li><strong>Results</strong> must be SUCCESS, FAILED or FAILURE.</li>'
                    '</ul>'
                )
            st.html(
                '<p class="analysis-schema-note">Separate imported batches are not correlated with one another.</p>'
            )


def navigate_page(name):
    st.session_state["workspace_page"] = name


def main(*, public_demo_factory=None):
    st.set_page_config(
        page_title="Threat Detection Engine",
        page_icon=":material/security:",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    st.markdown("<style>" + STYLESHEET.read_text(encoding="utf-8") + "\n" + EVALUATION_STYLESHEET.read_text(encoding="utf-8") + "</style>", unsafe_allow_html=True)

    public_demo = public_demo_factory is not None
    st.session_state["_public_demo"] = public_demo
    public_database = None
    if public_demo:
        try:
            public_resource = public_demo_factory()
            public_database = public_resource.database_path
            if not isinstance(public_database, Path) or not public_database.is_file():
                raise ValueError("Synthetic demo database is unavailable")
        except (OSError, sqlite3.Error, ValueError, KeyError):
            st.error("The synthetic demonstration could not be initialized. Please reload later.")
            st.stop()
    local_imports_enabled = not public_demo and os.environ.get("TDE_ENABLE_LOCAL_IMPORTS") == "1"
    databases = available_databases(local_imports_enabled, public_database=public_database)
    pending = st.session_state.pop("_pending_analysis", None)
    if pending in databases:
        st.session_state["selected_database"] = pending
        st.session_state["workspace_page"] = "Overview"
    if "selected_database" not in st.session_state:
        remembered = st.session_state.get("_last_stored_dataset", "demo")
        if remembered != "demo" and remembered in databases:
            st.session_state["selected_database"] = remembered
    if "selected_database" in st.session_state and st.session_state["selected_database"] not in databases:
        st.session_state["selected_database"] = "demo"

    with st.container(key="topbar"):
        brand, navigation, dataset, reload_col = st.columns([1.48, 3.4, 1.05, .55], gap="medium", vertical_alignment="center")
        with brand:
            st.markdown(
                '<div class="brand"><svg class="brand-mark" viewBox="0 0 40 40" aria-hidden="true">'
                '<path d="M7 31L20 9L34 31" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round"/>'
                '<circle cx="7" cy="31" r="6" fill="currentColor"/><circle cx="20" cy="9" r="6" fill="currentColor"/>'
                '<circle cx="34" cy="31" r="6" fill="currentColor"/></svg>'
                '<span class="brand-name">Threat Detection Engine</span></div>',
                unsafe_allow_html=True,
            )
        with navigation:
            pages = ("Overview", "Analysis", "Events", "Alerts", "Incidents", "Evaluation")
            page = st.session_state.get("workspace_page", "Overview")
            if page not in pages:
                page = "Overview"
            with st.container(key="main_navigation"):
                nav_columns = st.columns([1.13, 1, .84, .83, 1.06, 1.13], gap="small")
                for column, name in zip(nav_columns, pages):
                    with column:
                        st.button(
                            name,
                            key=f"navigate_{name}",
                            type="primary" if page == name else "secondary",
                            width="stretch",
                            on_click=navigate_page,
                            args=(name,),
                        )
        with dataset:
            if page == "Evaluation":
                identifier = None
                st.html('<div class="evaluation-nav-fixture">Synthetic fixture</div>')
            else:
                identifier = st.selectbox(
                    "Stored analysis",
                    list(databases),
                    format_func=(lambda _: "Synthetic demo") if public_demo else database_label,
                    key="selected_database",
                    label_visibility="collapsed",
                )
                st.session_state["_last_stored_dataset"] = identifier
        with reload_col:
            if st.button("↻ Reload", width="stretch"):
                st.session_state.pop(EXPORT_STATE_KEY, None)
                st.session_state.pop(EVALUATION_EXPORT_STATE_KEY, None)

    if public_demo:
        st.caption("Public demonstration · Synthetic data only · Read-only investigations · Evaluation and exports available")

    notice = st.session_state.pop("analysis_notice", None)
    if notice:
        st.success(notice)

    if page != "Evaluation":
        st.session_state.pop(EVALUATION_EXPORT_STATE_KEY, None)

    if page != "Incidents":
        st.session_state.pop(EXPORT_STATE_KEY, None)

    # Analysis remains available even before the initial database exists.
    if page == "Analysis":
        with st.container(key="workspace_detail"):
            analysis_view(local_imports_enabled, public_demo=public_demo)
        return

    # Evaluation uses only the bundled labeled fixture, not a stored dataset.
    if page == "Evaluation":
        with st.container(key="evaluation_workspace"):
            evaluation_view()
        return

    database_path = databases[identifier]
    try:
        events, alerts, incidents = load_analysis(database_path)
    except FileNotFoundError:
        st.session_state.pop(EXPORT_STATE_KEY, None)
        st.warning("No saved analysis found. Open Analysis and run the sample logs first.")
        st.stop()
    except (sqlite3.Error, ValueError, KeyError) as error:
        st.session_state.pop(EXPORT_STATE_KEY, None)
        st.error(f"The stored analysis could not be loaded ({type(error).__name__}).")
        st.stop()

    if page == "Overview":
        overview(events, alerts, incidents)
    else:
        with st.container(key="workspace_detail"):
            if page == "Events":
                events_view(events, alerts, incidents)
            elif page == "Alerts":
                alerts_view(events, alerts)
            else:
                incidents_view(
                    events, alerts, incidents, database_path,
                    status_edits_enabled=not public_demo and local_status_editing_available(),
                )


if __name__ == "__main__":
    main()
