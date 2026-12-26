"""Read-only incident reports and on-demand PDF generation.

No report is persisted by the dashboard. The CLI writes only to an
explicitly chosen new file. ReportLab is needed only for PDF rendering.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
import re
import sqlite3
from xml.sax.saxutils import escape

from threat_detection_engine.attack_mapping import (
    AttackTechnique,
    get_techniques_for_incident,
)
from threat_detection_engine.models import (
    AuthenticationEvent,
    AuthenticationOutcome,
    DetectionAlert,
    IncidentStatus,
    SecurityIncident,
)
from threat_detection_engine.storage import (
    ALLOWED_STATUS_TRANSITIONS,
    load_analysis,
    load_incident_snapshot,
)


REPORT_VERSION = "incident-report-v1"
MAX_REPORT_EVENTS = 5_000
MAX_TEXT_FIELD = 4_096
MAX_REPORT_TEXT = 350_000


class ReportError(ValueError):
    """A report cannot be generated faithfully within supported bounds."""


@dataclass(frozen=True, slots=True)
class StatusChange:
    previous_status: IncidentStatus
    new_status: IncidentStatus
    changed_at: datetime


@dataclass(frozen=True, slots=True)
class IncidentReport:
    incident: SecurityIncident
    alerts: tuple[DetectionAlert, ...]
    evidence: tuple[AuthenticationEvent, ...]
    techniques: tuple[AttackTechnique, ...]
    history: tuple[StatusChange, ...]
    dataset_label: str
    generated_at: datetime

    @property
    def failures(self) -> int:
        return sum(event.outcome == AuthenticationOutcome.FAILURE for event in self.evidence)

    @property
    def successes(self) -> int:
        return sum(event.outcome == AuthenticationOutcome.SUCCESS for event in self.evidence)


def _utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ReportError("Report timestamps must include timezone information")
    return timestamp.astimezone(timezone.utc)


def utc_label(timestamp: datetime) -> str:
    """Preserve subsecond precision if present."""
    return _utc(timestamp).isoformat(sep=" ").replace("+00:00", " UTC")


def build_incident_report(
    database_path: str | Path,
    incident_id: str,
    *,
    dataset_label: str = "Stored analysis",
    generated_at: datetime | None = None,
) -> IncidentReport:
    """Collect a single consistent DB snapshot; return immutable report data."""
    incident, alerts, events, raw_history = load_incident_snapshot(database_path, incident_id)
    if not dataset_label.strip():
        raise ReportError("A dataset label is required")
    if len(events) > MAX_REPORT_EVENTS:
        raise ReportError(f"Reports support at most {MAX_REPORT_EVENTS:,} linked events")
    if {a.alert_id for a in alerts} != set(incident.alert_ids):
        raise ReportError("Missing linked alerts")
    if {e.event_id for e in events} != set(incident.event_ids):
        raise ReportError("Missing linked evidence")

    history = tuple(
        StatusChange(
            IncidentStatus(row["previous_status"]),
            IncidentStatus(row["new_status"]),
            _utc(datetime.fromisoformat(row["changed_at"])),
        )
        for row in raw_history
    )
    status = IncidentStatus.OPEN
    for change in history:
        if change.previous_status != status or change.new_status not in ALLOWED_STATUS_TRANSITIONS[status]:
            raise ReportError("Stored status history is inconsistent")
        status = change.new_status
    if status != incident.status:
        raise ReportError("Stored status history does not match the incident")

    return IncidentReport(
        incident=incident,
        alerts=tuple(sorted(alerts, key=lambda a: (a.first_seen, a.last_seen, a.alert_id))),
        evidence=tuple(sorted(events, key=lambda e: (e.timestamp, e.event_id))),
        techniques=get_techniques_for_incident(incident, alerts),
        history=history,
        dataset_label=dataset_label,
        generated_at=_utc(generated_at or datetime.now(timezone.utc)),
    )


def report_filename(report: IncidentReport) -> str:
    """Use a validated generated identifier rather than log-derived names."""
    identifier = report.incident.incident_id
    if not re.fullmatch(r"INC-[0-9a-f]{64}", identifier):
        raise ReportError("Invalid generated incident identifier")
    return f"incident-{identifier[4:20]}.pdf"


def _printable(value: object) -> str:
    """Represent non-WinAnsi characters and log control codes explicitly.

    The built-in PDF fonts deliberately use their portable Latin repertoire.
    Unsupported code points are printed as their Unicode escape, never dropped.
    """
    result = []
    for char in str(value):
        if char.isprintable():
            try:
                char.encode("cp1252")
            except UnicodeEncodeError:
                pass
            else:
                result.append(char)
                continue
        result.append(char.encode("unicode_escape").decode("ascii"))
    return "".join(result)


def _escaped(value: object) -> str:
    return escape(_printable(value))


def render_incident_pdf(report: IncidentReport) -> bytes:
    """Make a paginated evidence report in memory, without writing files."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.platypus import (
            LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
        )
        from reportlab.platypus.doctemplate import LayoutError
    except ImportError as exc:
        raise ReportError("Install the PDF reporting dependency: reportlab>=4.4,<5") from exc

    incident = report.incident
    report_filename(report)  # Verify the generated incident identifier.
    if len(report.evidence) > MAX_REPORT_EVENTS:
        raise ReportError("Too many evidence records")
    ink = colors.HexColor("#132044")
    muted = colors.HexColor("#45536c")
    line = colors.HexColor("#c1cbd9")
    surface = colors.HexColor("#eef1f7")
    navy = colors.HexColor("#14234e")
    accent = colors.HexColor("#3154cf")
    green = colors.HexColor("#096958")
    amber = colors.HexColor("#91600e")
    white = colors.white
    width = A4[0] - 96
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=42, rightMargin=42, topMargin=65,
        bottomMargin=48, title="Incident investigation report",
        author="Threat Detection Engine", subject="Read-only incident snapshot",
    )
    styles = {
        "title": ParagraphStyle("ReportTitle", fontName="Helvetica-Bold", fontSize=23, leading=27, textColor=ink, spaceAfter=8),
        "subtitle": ParagraphStyle("ReportSubtitle", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=ink, spaceAfter=7, splitLongWords=True),
        "heading": ParagraphStyle("ReportHeading", fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=ink, spaceBefore=13, spaceAfter=6, keepWithNext=True),
        "body": ParagraphStyle("ReportBody", fontName="Helvetica", fontSize=9.4, leading=13, textColor=ink, spaceAfter=4, splitLongWords=True),
        "muted": ParagraphStyle("ReportMuted", fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=muted, spaceAfter=4, splitLongWords=True),
        "small": ParagraphStyle("ReportSmall", fontName="Helvetica", fontSize=8, leading=10.4, textColor=ink, splitLongWords=True),
        "header": ParagraphStyle("TableHeader", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=white),
        "fact": ParagraphStyle("Fact", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=white, splitLongWords=True),
        "fact_label": ParagraphStyle("FactLabel", fontName="Helvetica", fontSize=8, leading=10, textColor=colors.HexColor("#e2e8fb")),
        "failure": ParagraphStyle("Failure", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=amber),
        "success": ParagraphStyle("Success", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=green),
    }
    text_budget = 0

    def p(value, style="body"):
        nonlocal text_budget
        content = _escaped(value)
        text_budget += len(content)
        if len(content) > MAX_TEXT_FIELD or text_budget > MAX_REPORT_TEXT:
            raise ReportError("Report text exceeds the supported PDF size; no partial report was exported")
        return Paragraph(content or "Not recorded", styles[style])

    def heading(value):
        return p(value, "heading")

    def table(headers, rows, fractions):
        data = [[p(h, "header") for h in headers], *rows]
        result = LongTable(
            data, colWidths=[width * f for f in fractions], repeatRows=1,
            hAlign="LEFT", splitByRow=1, splitInRow=1,
        )
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [white, surface]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LINEBELOW", (0, 1), (-1, -1), .35, line),
        ]))
        return result

    def fact_row(items):
        data = [[p(label, "fact_label") for label, _ in items],
                [p(value, "fact") for _, value in items]]
        result = Table(data, colWidths=[width / len(items)] * len(items), hAlign="LEFT")
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), navy),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, 0), 9),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 0),
            ("TOPPADDING", (0, 1), (-1, 1), 3),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
            ("LINEBEFORE", (1, 0), (-1, -1), .5, colors.HexColor("#62729a")),
        ]))
        return result

    story = [
        p("Incident investigation report", "title"),
        p(incident.title, "subtitle"),
        p(f"Case ID: {incident.incident_id}", "muted"),
        p(f"Dataset: {report.dataset_label}  |  Generated: {utc_label(report.generated_at)}", "muted"),
        Spacer(1, 7),
        fact_row([
            ("Severity", incident.severity.value.title()),
            ("Status at export", incident.status.value.title()),
            ("Related alerts", len(report.alerts)),
            ("Linked events", len(report.evidence)),
        ]),
        heading("Case summary"),
        p(f"Observed interval: {utc_label(incident.first_seen)} to {utc_label(incident.last_seen)}"),
        p(f"Accounts ({len(incident.usernames)}): {', '.join(incident.usernames)}"),
        p(f"Source IPs ({len(incident.source_ips)}): {', '.join(incident.source_ips)}"),
        p(f"Target hosts ({len(incident.hosts)}): {', '.join(incident.hosts)}"),
        p(f"Linked authentication outcomes: {report.failures} failed / {report.successes} successful"),
        p("Detection indicates a potential security incident; analyst validation is required.", "muted"),
        heading("Related detections"),
    ]
    for alert in report.alerts:
        story += [
            p(f"{alert.title}  |  {alert.severity.value.title()}  |  {alert.rule_id}"),
            p(f"Alert ID: {alert.alert_id}", "muted"),
            p(f"{utc_label(alert.first_seen)} to {utc_label(alert.last_seen)}", "muted"),
            p(alert.description),
            p("Evidence IDs: " + ", ".join(sorted(alert.event_ids)), "small"),
            Spacer(1, 6),
        ]

    story.append(heading("Potential MITRE ATT&CK techniques"))
    if report.techniques:
        for technique in report.techniques:
            story += [
                p(f"{technique.technique_id} | {technique.name}"),
                p(technique.rationale, "muted"),
                p(technique.url, "small"),
                Spacer(1, 4),
            ]
    else:
        story.append(p("No ATT&CK technique is mapped to the linked rules.", "muted"))

    story += [
        PageBreak(),
        p("Evidence and audit history", "subtitle"),
        p(f"Case ID: {incident.incident_id}", "muted"),
        heading("Linked evidence timeline (UTC)"),
        p("Only events associated with this incident are shown, in timestamp and event-ID order.", "muted"),
    ]
    if report.evidence:
        rows = [
            [p(utc_label(e.timestamp).removesuffix(" UTC"), "small"),
             p(e.event_id, "small"), p(e.username, "small"), p(e.source_ip, "small"),
             p(e.host, "small"), p(e.outcome.value.title(), e.outcome.value)]
            for e in report.evidence
        ]
        story.append(table(["Time (UTC)", "Event ID", "Account", "Source IP", "Target", "Outcome"],
                           rows, [.22, .16, .16, .17, .18, .11]))
    else:
        story.append(p("No linked events.", "muted"))

    story.append(heading("Recorded status history (UTC)"))
    if report.history:
        rows = [
            [p(utc_label(change.changed_at), "small"),
             p(change.previous_status.value.title(), "small"),
             p(change.new_status.value.title(), "small")]
            for change in report.history
        ]
        story.append(table(["Changed at", "Previous status", "New status"], rows, [.46, .27, .27]))
    else:
        story.append(p("No status changes recorded; the initial case status is Open.", "muted"))

    story += [
        heading("Interpretation and analyst follow-up"),
        p("The rules indicate suspicious authentication patterns, not proof of unauthorized access. "
          "Prioritize investigation according to severity; verify account activity with authorized sources, "
          "check surrounding telemetry and document conclusions according to local incident procedures. "
          "A case status of Resolved does not imply confirmed remediation."),
        p("This is a point-in-time export from the selected stored analysis. It is not a forensic chain-of-custody "
          "record or a complete activity history. Imported logs may contain sensitive identifiers; share only with authorized recipients.", "muted"),
        p("Text outside the portable PDF font repertoire and control characters are represented with Unicode escapes. "
          f"Schema: {REPORT_VERSION}.", "muted"),
    ]

    def decorate(canvas, _doc):
        canvas.saveState()
        page_width, page_height = A4
        canvas.setFillColor(navy)
        canvas.rect(0, page_height - 37, page_width, 37, fill=1, stroke=0)
        canvas.setFillColor(white)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(42, page_height - 23, "Threat Detection Engine")
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(page_width - 42, page_height - 23, "Incident reporting")
        canvas.setStrokeColor(accent)
        canvas.setLineWidth(1.7)
        canvas.line(42, page_height - 39, page_width - 42, page_height - 39)
        canvas.setStrokeColor(line)
        canvas.setLineWidth(.5)
        canvas.line(42, 34, page_width - 42, 34)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(muted)
        canvas.drawString(42, 21, "Point-in-time analysis | Handle according to data sensitivity")
        canvas.drawRightString(page_width - 42, 21, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    try:
        doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    except LayoutError as exc:
        raise ReportError("The PDF layout could not fit the stored fields; no partial report was exported") from exc
    return buffer.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export a stored incident as a PDF report.")
    parser.add_argument("--database", type=Path, default=Path("data/local/threat_detection_engine.db"))
    parser.add_argument("--dataset-label", default="Stored analysis")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--list", action="store_true", help="List stored case identifiers")
    selection.add_argument("--incident", help="Full incident identifier (use --list)")
    parser.add_argument("--output", type=Path, help="New .pdf file; existing files are not overwritten")
    args = parser.parse_args(argv)
    try:
        if args.list:
            if args.output is not None:
                parser.error("--output requires --incident")
            _, _, incidents = load_analysis(args.database)
            for incident in incidents:
                print(f"{incident.incident_id} | {incident.severity.value.upper()} | {_printable(incident.title)}")
            return 0
        if args.output is None or args.output.suffix.lower() != ".pdf":
            parser.error("--incident requires --output with a .pdf extension")
        report = build_incident_report(args.database, args.incident, dataset_label=args.dataset_label)
        pdf = render_incident_pdf(report)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("xb") as file:
            file.write(pdf)
        print(f"PDF report created: {args.output}")
        return 0
    except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
        parser.exit(1, f"Report could not be generated: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
