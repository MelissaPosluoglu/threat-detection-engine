"""Portable exports of a selected synthetic detection evaluation experiment."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from xml.sax.saxutils import escape

from threat_detection_engine.config import BruteForceConfig, PasswordSprayingConfig
from threat_detection_engine.evaluation import (
    RULE_IDS, ConfusionCounts, EvaluationReport, EvaluationScenario,
    format_metric, load_evaluation_scenarios,
)
from threat_detection_engine.evaluation_study import (
    DEFAULT_SETTINGS, RULE_FOR_AXIS, AXIS_VALUES, StudyAxis,
    ThresholdStudy, ThresholdTrial, compare_decisions, run_threshold_study,
)
from threat_detection_engine.reporting import ReportError, utc_label


SCHEMA_VERSION = "evaluation-report-v1"
MICRO_SCOPE = "Micro-average"
SCOPES = (MICRO_SCOPE, *RULE_IDS)
RULE_NAMES = dict(zip(RULE_IDS, ("Brute force", "Password spraying", "Account compromise")))
AXIS_NAMES = {
    StudyAxis.BRUTE_FORCE: "Brute-force minimum failures",
    StudyAxis.PASSWORD_SPRAYING: "Spraying minimum distinct accounts",
    StudyAxis.COMPROMISE: "Compromise follow-up window",
}
METRIC_FIELDS = (
    ("Precision", "precision"), ("Recall", "recall"),
    ("F1 score", "f1"), ("False positive rate", "false_positive_rate"),
)
LIMITATION = (
    "Descriptive results from the synthetic development fixture only. "
    "They are not real-world detection accuracy or a production threshold recommendation. "
    "Independent validation on representative data remains necessary."
)


@dataclass(frozen=True, slots=True)
class EvaluationRun:
    """Pair the evaluated fixture fingerprint with its computed study."""
    fixture_sha256: str
    study: ThresholdStudy


def fixture_fingerprint(scenarios: tuple[EvaluationScenario, ...]) -> str:
    """Digest normalized labels, metadata and events, independent of input row order."""
    records = []
    for case in sorted(scenarios, key=lambda s: s.scenario_id):
        events = [
            [e.event_id, e.timestamp.astimezone(timezone.utc).isoformat(),
             e.username, e.source_ip, e.host, e.outcome.value]
            for e in sorted(case.events, key=lambda e: (e.timestamp, e.event_id))
        ]
        records.append([case.scenario_id, case.title, case.narrative, sorted(case.expected_rules), events])
    canonical = json.dumps(records, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return sha256(canonical.encode("utf-8")).hexdigest()


def evaluate_fixture(scenarios: tuple[EvaluationScenario, ...]) -> EvaluationRun:
    scenarios = tuple(scenarios)
    return EvaluationRun(fixture_fingerprint(scenarios), run_threshold_study(scenarios))


def counts_for(report: EvaluationReport, scope: str) -> ConfusionCounts:
    if scope not in SCOPES:
        raise ValueError("Unknown metric scope")
    return report.micro_counts if scope == MICRO_SCOPE else report.counts_for(scope)


def scope_label(scope: str) -> str:
    return "All rules - micro-average" if scope == MICRO_SCOPE else RULE_NAMES[scope]


def threshold_text(axis: StudyAxis, value: int, *, baseline=False) -> str:
    unit = " s" if axis == StudyAxis.COMPROMISE else ""
    label = f"{value}{unit}"
    return label + (" (baseline)" if baseline else "")


@dataclass(frozen=True, slots=True)
class EvaluationExport:
    run: EvaluationRun
    trial: ThresholdTrial
    scope: str
    generated_at: datetime

    @property
    def context(self) -> tuple[str, str, int, str]:
        return self.run.fixture_sha256, self.trial.axis.value, self.trial.value, self.scope

    @property
    def counts(self) -> ConfusionCounts:
        return counts_for(self.trial.report, self.scope)

    @property
    def baseline_counts(self) -> ConfusionCounts:
        return counts_for(self.run.study.baseline, self.scope)


def select_export(
    run: EvaluationRun, axis: StudyAxis, value: int, scope: str = MICRO_SCOPE,
    *, generated_at: datetime | None = None,
) -> EvaluationExport:
    axis = StudyAxis(axis)
    if scope not in SCOPES:
        raise ValueError("Unknown metric scope")
    if type(value) is not int or value not in AXIS_VALUES[axis]:
        raise ValueError("Threshold is not part of the selected experiment")
    trial = next(t for t in run.study.trials_for(axis) if t.value == value)
    timestamp = generated_at or datetime.now(timezone.utc)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Export timestamp must include timezone information")
    return EvaluationExport(run, trial, scope, timestamp.astimezone(timezone.utc))


def export_filename(export: EvaluationExport, extension: str) -> str:
    if extension not in ("pdf", "json"):
        raise ValueError("Unsupported export format")
    scope = "micro" if export.scope == MICRO_SCOPE else export.scope.lower().removeprefix("auth-")
    return f"evaluation-{export.trial.axis.value.replace('_', '-')}-{export.trial.value}-{scope}.{extension}"


def _metrics(c: ConfusionCounts) -> dict:
    return {
        **asdict(c), "total": c.total,
        **{field: getattr(c, field) for _, field in METRIC_FIELDS},
        "accuracy": c.accuracy,
    }


def _settings(trial_settings) -> dict:
    return {
        **asdict(trial_settings),
        "brute_force_window_seconds": int(BruteForceConfig().window.total_seconds()),
        "spraying_window_seconds": int(PasswordSprayingConfig().window.total_seconds()),
    }


def _delta(current, baseline):
    return None if current is None or baseline is None else (current - baseline) * 100


def _delta_label(value):
    return "N/A" if value is None else ("0.00 pp" if abs(value) < .005 else f"{value:+.2f} pp")


def export_payload(export: EvaluationExport) -> dict:
    """Build one JSON-compatible snapshot, reusing existing evaluation formulas."""
    study = export.run.study
    trial = export.trial
    current = trial.report
    scope = export.scope
    baseline = study.baseline
    original = {case.scenario_id: case for case in baseline.scenarios}
    rules = RULE_IDS if scope == MICRO_SCOPE else (scope,)
    changes = [
        asdict(change) for change in compare_decisions(baseline, current)
        if change.rule_id in rules
    ]
    decisions = [
        {
            "scenario_id": case.scenario_id,
            "title": case.title,
            "narrative": case.narrative,
            "event_count": case.event_count,
            "rule_id": rule,
            "expected": rule in case.expected_rules,
            "baseline_detected": rule in original[case.scenario_id].detected_rules,
            "detected": rule in case.detected_rules,
            "baseline_outcome": original[case.scenario_id].outcome(rule),
            "outcome": case.outcome(rule),
        }
        for case in current.scenarios for rule in rules
    ]
    target = RULE_FOR_AXIS[trial.axis]
    counts = export.counts
    prior = export.baseline_counts
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": export.generated_at.isoformat(),
        "fixture": {
            "kind": "synthetic-development",
            "normalized_sha256": export.run.fixture_sha256,
            "scenario_count": len(current.scenarios),
            "event_count": current.event_count,
            "decision_count_all_rules": current.micro_counts.total,
            "decision_unit": "one binary decision per scenario and rule",
        },
        "experiment": {
            "axis": trial.axis.value, "threshold": trial.value,
            "unit": "seconds" if trial.axis == StudyAxis.COMPROMISE else "count",
            "target_rule": target,
            "is_baseline": trial.is_baseline,
            "selected_settings": _settings(trial.settings),
            "baseline_settings": _settings(DEFAULT_SETTINGS),
        },
        "scope": {"id": scope, "label": scope_label(scope), "rule_ids": list(rules)},
        "metrics": {
            "selected": _metrics(counts),
            "baseline": _metrics(prior),
            "delta_percentage_points": {
                field: _delta(getattr(counts, field), getattr(prior, field))
                for _, field in METRIC_FIELDS
            },
        },
        "all_rule_metrics": [
            {"scope": key, "selected": _metrics(counts_for(current, key)),
             "baseline": _metrics(counts_for(baseline, key))}
            for key in (*RULE_IDS, MICRO_SCOPE)
        ],
        "threshold_sensitivity": {
            "rule_id": target,
            "trials": [
                {"threshold": t.value, "is_baseline": t.is_baseline,
                 "is_selected": t.value == trial.value,
                 "settings": _settings(t.settings),
                 "target_metrics": _metrics(t.report.counts_for(target)),
                 "micro_metrics": _metrics(t.report.micro_counts)}
                for t in study.trials_for(trial.axis)
            ],
        },
        "decisions": decisions,
        "incorrect_decisions": [d for d in decisions if d["outcome"] in ("FP", "FN")],
        "changes_vs_baseline": changes,
        "methodology": {
            "aggregation": "micro-average pools confusion counts; single-rule scope uses that rule only",
            "metric_scale": "ratios in [0,1]; undefined ratios are null",
            "deltas": "selected minus baseline, in percentage points",
            "experiment": "one selected factor changes; other settings remain at default; all three rules run",
            "scope_note": "decision rows and error list use selected scope; sensitivity always uses the target rule",
            "limitation": LIMITATION,
        },
    }


def render_evaluation_json(export: EvaluationExport) -> bytes:
    return (json.dumps(export_payload(export), ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _safe_pdf(value):
    # Keep user-authored fixture text literal. Portable PDF fonts cannot render all Unicode.
    printable = "".join(
        char.encode("cp1252", errors="backslashreplace").decode("cp1252")
        if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in str(value)
    )
    return escape(printable)


def render_evaluation_pdf(export: EvaluationExport) -> bytes:
    """Export a typeset research summary and error analysis as in-memory PDF."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.graphics.shapes import Drawing, Line, Circle, Rect, String
        from reportlab.platypus import (
            LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
        )
        from reportlab.platypus.doctemplate import LayoutError
    except ImportError as exc:
        raise ReportError("Install the PDF reporting dependency: reportlab>=4.4,<5") from exc

    payload = export_payload(export)
    trial = export.trial
    axis = trial.axis
    selected_metrics = payload["metrics"]["selected"]
    prior_metrics = payload["metrics"]["baseline"]
    deltas = payload["metrics"]["delta_percentage_points"]
    ink = colors.HexColor("#132044")
    navy = colors.HexColor("#14234e")
    muted = colors.HexColor("#45536c")
    line = colors.HexColor("#c1cbd9")
    surface = colors.HexColor("#eef1f7")
    selected = colors.HexColor("#e2e8fc")
    green = colors.HexColor("#12614e")
    red = colors.HexColor("#9b3435")
    white = colors.white
    width = A4[0] - 96
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=42, rightMargin=42,
        topMargin=57, bottomMargin=48, title="Detection evaluation report",
        author="Threat Detection Engine", subject="Synthetic threshold study results",
    )
    styles = {
        "title": ParagraphStyle("Title", fontName="Helvetica-Bold", fontSize=23, leading=27, textColor=ink, spaceAfter=7),
        "subtitle": ParagraphStyle("Subtitle", fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=ink, spaceAfter=6),
        "heading": ParagraphStyle("Heading", fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=ink, spaceBefore=11, spaceAfter=6, keepWithNext=True),
        "body": ParagraphStyle("Body", fontName="Helvetica", fontSize=9.3, leading=12.4, textColor=ink, spaceAfter=4, splitLongWords=True),
        "muted": ParagraphStyle("Muted", fontName="Helvetica", fontSize=8.4, leading=11, textColor=muted, spaceAfter=4, splitLongWords=True),
        "small": ParagraphStyle("Small", fontName="Helvetica", fontSize=8, leading=10.4, textColor=ink, splitLongWords=True),
        "headcell": ParagraphStyle("HeaderCell", fontName="Helvetica-Bold", fontSize=7.8, leading=10, textColor=white),
        "kpi": ParagraphStyle("KPI", fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=white),
        "kpi_label": ParagraphStyle("KPIlabel", fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#e2e8fb")),
        "positive": ParagraphStyle("Positive", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=green),
        "negative": ParagraphStyle("Negative", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=red),
    }
    text_budget = 0

    def p(value, style="body"):
        nonlocal text_budget
        content = _safe_pdf(value)
        text_budget += len(content)
        if len(content) > 4096 or text_budget > 350_000:
            raise ReportError("Evaluation PDF text exceeds supported bounds; no partial report was exported")
        return Paragraph(content or "-", styles[style])

    def heading(value):
        return p(value, "heading")

    def table(headers, rows, fractions, highlight=None):
        data = [[p(h, "headcell") for h in headers]]
        data.extend([[p(x, "small") for x in row] for row in rows])
        result = LongTable(data, colWidths=[width * f for f in fractions], repeatRows=1,
                           hAlign="LEFT", splitByRow=1, splitInRow=1)
        commands = [
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [white, surface]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW", (0, 1), (-1, -1), .35, line),
        ]
        if highlight is not None:
            commands.append(("BACKGROUND", (0, highlight+1), (-1, highlight+1), selected))
        result.setStyle(TableStyle(commands))
        return result

    def kpis():
        data = [
            [p(label, "kpi_label") for label, _ in METRIC_FIELDS],
            [p(format_metric(selected_metrics[field]), "kpi") for _, field in METRIC_FIELDS],
            [p(_delta_label(deltas[field]) + " vs baseline", "kpi_label") for _, field in METRIC_FIELDS],
        ]
        result = Table(data, colWidths=[width/4]*4, hAlign="LEFT")
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), navy),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, 0), 9),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 0),
            ("TOPPADDING", (0, 1), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 2), (-1, 2), 9),
            ("LINEBEFORE", (1, 0), (-1, -1), .5, colors.HexColor("#62729a")),
        ]))
        return result

    def matrix():
        c = selected_metrics
        data = [
            [p("Ground truth", "headcell"), p("Rule triggered", "headcell"), p("No rule alert", "headcell")],
            [p("Positive", "small"), p(f"TP  {c['tp']}", "positive"), p(f"FN  {c['fn']}", "negative")],
            [p("Negative", "small"), p(f"FP  {c['fp']}", "negative"), p(f"TN  {c['tn']}", "positive")],
        ]
        result = Table(data, colWidths=[width*.30, width*.35, width*.35], hAlign="LEFT")
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("BACKGROUND", (0, 1), (0, 2), surface),
            ("BACKGROUND", (1, 1), (1, 1), colors.HexColor("#dceee7")),
            ("BACKGROUND", (2, 2), (2, 2), colors.HexColor("#dceee7")),
            ("BACKGROUND", (2, 1), (2, 1), colors.HexColor("#f8e4de")),
            ("BACKGROUND", (1, 2), (1, 2), colors.HexColor("#f8e4de")),
            ("GRID", (0, 1), (-1, -1), .5, line),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        return result

    def metric_row(key, c):
        return [key, c["tp"], c["fp"], c["fn"], c["tn"],
                *[format_metric(c[field]) for _, field in METRIC_FIELDS]]

    def sensitivity_chart(points):
        chart = Drawing(width, 210)
        left, right, bottom, top = 36, width-17, 33, 164
        step = (right-left)/(len(points)-1)
        xs = [left+i*step for i in range(len(points))]
        index = next(i for i, t in enumerate(points) if t["is_selected"])
        band_width = 23
        chart.add(Rect(xs[index]-band_width/2, bottom, band_width, top-bottom,
                       fillColor=selected, strokeColor=None))
        for fraction in (0, .25, .5, .75, 1):
            y = bottom+(top-bottom)*fraction
            chart.add(Line(left, y, right, y, strokeColor=line, strokeWidth=.45))
            chart.add(String(left-6, y-3, f"{fraction:.0%}", textAnchor="end",
                             fontName="Helvetica", fontSize=8, fillColor=muted))
        palette = [
            ("precision", "#3154cf", []), ("recall", "#087e75", []),
            ("f1", "#6450a8", [2, 2]), ("false_positive_rate", "#91600e", [5, 3]),
        ]
        for j, (field, hex_color, dash) in enumerate(palette):
            color = colors.HexColor(hex_color)
            legend_x = 8+j*width/4
            chart.add(Line(legend_x, 190, legend_x+16, 190, strokeColor=color, strokeWidth=1.6,
                           strokeDashArray=dash or None))
            chart.add(String(legend_x+20, 187, METRIC_FIELDS[j][0],
                             fontSize=7.6, fontName="Helvetica", fillColor=muted))
            last = None
            for x, point in zip(xs, points):
                value = point["target_metrics"][field]
                if value is None:
                    last = None
                    continue
                y = bottom+(top-bottom)*value
                if last is not None:
                    chart.add(Line(last[0], last[1], x, y, strokeColor=color, strokeWidth=1.75,
                                   strokeDashArray=dash or None))
                chart.add(Circle(x, y, 2.6, fillColor=color, strokeColor=white, strokeWidth=.5))
                last = (x, y)
        for x, point in zip(xs, points):
            chart.add(String(x, 19, threshold_text(axis, point["threshold"]),
                             fontSize=8, fontName="Helvetica", textAnchor="middle", fillColor=ink))
            if point["is_baseline"]:
                chart.add(String(x, 8, "baseline", fontSize=7, textAnchor="middle", fillColor=muted))
        return chart

    mode = "Default configuration" if trial.is_baseline else "Experimental configuration"
    fixture = payload["fixture"]
    settings = payload["experiment"]["selected_settings"]
    performance = payload["all_rule_metrics"]
    headers = ["Rule / scope", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "FPR"]
    fractions = [.25, .065, .065, .065, .065, .125, .12, .12, .125]
    story = [
        p("Detection evaluation report", "title"),
        p(f"{mode} | {scope_label(export.scope)}", "subtitle"),
        p(f"Generated: {utc_label(export.generated_at)} | Labeled synthetic development fixture", "muted"),
        p(f"{fixture['scenario_count']} scenarios | {fixture['event_count']} events | "
          f"{fixture['decision_count_all_rules']} total decisions | {selected_metrics['total']} scoped decisions"),
        p(f"Experiment: {AXIS_NAMES[axis]} = {threshold_text(axis, trial.value)}; "
          f"default = {threshold_text(axis, getattr(DEFAULT_SETTINGS, axis.value))}"),
        p(f"Selected settings: {settings['brute_force_min_failures']} failures, "
          f"{settings['spraying_min_users']} distinct accounts, "
          f"{settings['compromise_follow_up_seconds']} s follow-up. "
          f"Brute-force and spraying windows: {settings['brute_force_window_seconds']} s / "
          f"{settings['spraying_window_seconds']} s.", "muted"),
        Spacer(1, 6), kpis(),
        heading("Confusion matrix"),
        matrix(),
        p(f"Positive labels: {selected_metrics['tp']+selected_metrics['fn']} | "
          f"Negative labels: {selected_metrics['fp']+selected_metrics['tn']} | "
          f"Accuracy: {format_metric(selected_metrics['accuracy'])}", "muted"),
        heading("Rule performance - selected configuration"),
        table(headers, [metric_row(scope_label(r["scope"]), r["selected"]) for r in performance],
              fractions, highlight=next(i for i,r in enumerate(performance) if r["scope"] == export.scope)),
        heading("Selected scope vs baseline"),
        table(["Metric", "Baseline", "Selected", "Change"], [
            [label, format_metric(prior_metrics[field]), format_metric(selected_metrics[field]),
             _delta_label(deltas[field])] for label, field in METRIC_FIELDS
        ], [.31,.23,.23,.23]),
        p("pp = percentage points; N/A = undefined ratio or undefined comparison.", "muted"),
        p(LIMITATION, "muted"),
    ]

    points = payload["threshold_sensitivity"]["trials"]
    target = payload["threshold_sensitivity"]["rule_id"]
    story += [
        PageBreak(), p("Threshold sensitivity", "title"),
        p(f"Target rule: {RULE_NAMES[target]} | {AXIS_NAMES[axis]}", "subtitle"),
        p("The selected factor varies while other settings remain at baseline. "
          "The chart and table refer to the target rule, even when the headline scope is different.", "muted"),
        sensitivity_chart(points),
        p("Shaded band = selected threshold; N/A precision is omitted rather than plotted as zero. "
          "Thresholds are shown in discrete trial order.", "muted"),
        table(["Threshold", *headers[1:]], [
            metric_row(threshold_text(axis, t["threshold"], baseline=t["is_baseline"]), t["target_metrics"])
            for t in points
        ], fractions, highlight=next(i for i,t in enumerate(points) if t["is_selected"])),
        heading("Cross-rule dependency"),
    ]
    if axis == StudyAxis.BRUTE_FORCE:
        compromise = next(r for r in performance if r["scope"] == RULE_IDS[2])
        story.append(p("Account compromise requires a preceding brute-force alert. "
                       f"Its recall is {format_metric(compromise['baseline']['recall'])} at baseline and "
                       f"{format_metric(compromise['selected']['recall'])} in the selected trial."))
    else:
        story.append(p("All three rules run in every trial. Rule dependencies are retained; study metrics "
                       "must not be interpreted as independent production measurements."))
    story += [
        heading("Evaluation methodology"),
        p("One decision represents the presence or absence of a rule alert for a labeled scenario. "
          "Multiple alerts from the same rule count as one decision. Each scenario is evaluated separately."),
        p("Precision = TP/(TP+FP); recall = TP/(TP+FN); F1 = 2TP/(2TP+FP+FN); "
          "FPR = FP/(FP+TN). Micro-averaging pools confusion counts before calculating ratios. "
          "A zero denominator is undefined (N/A)."),
        p("Normalized fixture SHA-256: " + export.run.fixture_sha256, "muted"),
        p("The fingerprint identifies the normalized input content; it is not a signature or proof of authenticity.", "muted"),
        p("Exports do not modify stored analyses, case status or engine settings. The JSON companion "
          "contains complete scenario/rule decisions in scope and unrounded metric ratios.", "muted"),
    ]

    errors = payload["incorrect_decisions"]
    changes = payload["changes_vs_baseline"]
    story += [
        PageBreak(), p("Error analysis", "title"),
        p(f"{scope_label(export.scope)} | {threshold_text(axis, trial.value)} | "
          f"{len(errors)} incorrect decisions", "subtitle"),
        p("All FP and FN decisions in the selected metric scope are included, independent of the on-screen error filter.", "muted"),
        heading("Incorrect scenario/rule decisions"),
    ]
    if errors:
        story.append(table(["Scenario", "Detection rule", "Outcome", "Context"], [
            [d["scenario_id"], RULE_NAMES[d["rule_id"]], d["outcome"],
             d["title"] + ": " + d["narrative"]] for d in errors
        ], [.14,.18,.12,.56]))
    else:
        story.append(p("No incorrect decisions in this scope.", "muted"))
    story += [heading("Changes compared with baseline"), p(f"{len(changes)} decision changes in scope.", "muted")]
    if changes:
        story.append(table(["Scenario", "Detection rule", "Baseline", "Selected"], [
            [d["scenario_id"], RULE_NAMES[d["rule_id"]], d["baseline"], d["current"]] for d in changes
        ], [.22,.40,.19,.19]))
    else:
        story.append(p("No decisions changed compared with baseline.", "muted"))

    def decorate(canvas, _doc):
        canvas.saveState()
        pw, ph = A4
        canvas.setFillColor(navy)
        canvas.rect(0, ph-37, pw, 37, fill=1, stroke=0)
        canvas.setFillColor(white)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(42, ph-23, "Threat Detection Engine")
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(pw-42, ph-23, "Evaluation reporting")
        canvas.setStrokeColor(colors.HexColor("#3154cf"))
        canvas.setLineWidth(1.7)
        canvas.line(42, ph-39, pw-42, ph-39)
        canvas.setStrokeColor(line)
        canvas.setLineWidth(.5)
        canvas.line(42,34,pw-42,34)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(42,21,"Synthetic development fixture | " + export.run.fixture_sha256[:12])
        canvas.drawRightString(pw-42,21,f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    try:
        doc.build(story,onFirstPage=decorate,onLaterPages=decorate)
    except LayoutError as exc:
        raise ReportError("The evaluation PDF could not fit the fixture data; no partial report was exported") from exc
    return buffer.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--axis", choices=[a.value for a in StudyAxis], default=StudyAxis.BRUTE_FORCE.value)
    parser.add_argument("--threshold", type=int, help="Defaults to the selected factor's baseline")
    parser.add_argument("--scope", choices=SCOPES, default=MICRO_SCOPE)
    parser.add_argument("--output", type=Path, required=True, help="New .pdf or .json file")
    args = parser.parse_args(argv)
    try:
        if args.output.suffix.lower() not in (".pdf", ".json"):
            raise ValueError("Choose .pdf or .json output")
        axis = StudyAxis(args.axis)
        threshold = args.threshold if args.threshold is not None else getattr(DEFAULT_SETTINGS, axis.value)
        run = evaluate_fixture(load_evaluation_scenarios())
        export = select_export(run, axis, threshold, args.scope)
        data = render_evaluation_pdf(export) if args.output.suffix.lower() == ".pdf" else render_evaluation_json(export)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("xb") as file:
            file.write(data)
        print(f"Evaluation report created: {args.output}")
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Report could not be generated: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
