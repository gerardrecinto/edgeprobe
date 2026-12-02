from __future__ import annotations

import json
import time

from edgeprobe.models import Category, Report, Severity, severity_rank


def terminal_report(report: Report) -> str:
    lines = [
        "────────────────────────────────────────────────────────────",
        "  edgeprobe",
        "────────────────────────────────────────────────────────────",
        f"  {status_icon(report.status)}  {report.status}",
        f"  snapshot:   {report.snapshot.name}",
        f"  kernel:     {report.snapshot.kernel_release or 'unknown'}",
        f"  confidence: {round(report.confidence * 100)}%",
        "",
        f"  SUMMARY",
        f"  {report.summary}",
        "",
    ]

    if report.signals:
        lines.append("  SIGNALS")
        for signal in report.signals:
            lines.extend(
                [
                    f"  - {signal.severity.upper()} · {signal.category}",
                    f"    {signal.title}",
                    f"    evidence: {signal.evidence}",
                    f"    fix: {signal.remediation}",
                ]
            )
    else:
        lines.append("  SIGNALS")
        lines.append("  - none")

    if report.passed_checks:
        lines.append("")
        lines.append("  PASSED CHECKS")
        for check in report.passed_checks:
            lines.append(f"  - {check}")

    lines.append("────────────────────────────────────────────────────────────")
    return "\n".join(lines)


def json_report(report: Report) -> str:
    payload = {
        "status": report.status,
        "snapshot": report.snapshot.name,
        "kernel": report.snapshot.kernel_release,
        "confidence": report.confidence,
        "summary": report.summary,
        "signals": [
            {
                "category": signal.category,
                "severity": signal.severity,
                "title": signal.title,
                "evidence": signal.evidence,
                "remediation": signal.remediation,
            }
            for signal in report.signals
        ],
        "passed_checks": list(report.passed_checks),
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def tldr_report(report: Report) -> str:
    counts = {sev: sum(1 for s in report.signals if s.severity == sev) for sev in Severity}
    head = f"{report.status} {report.snapshot.name}: {counts[Severity.CRITICAL]} critical, {counts[Severity.WARN]} warn"
    if not report.signals:
        return head
    first = min(report.signals, key=lambda signal: severity_rank(signal.severity))
    return f"{head}. Fix first: {first.title}. {first.remediation}"


def status_icon(status: str) -> str:
    return "✗" if status == "ACTION REQUIRED" else "!" if status == "WATCH" else "✓"


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def prometheus_report(report: Report, now: float | None = None) -> str:
    """Text for the node_exporter textfile collector. Every category and severity is written, so a
    cleared problem drops to 0 instead of disappearing."""
    counts = {(c, s): 0 for c in Category for s in (Severity.CRITICAL, Severity.WARN)}
    for signal in report.signals:
        if (signal.category, signal.severity) in counts:
            counts[(signal.category, signal.severity)] += 1
    code = {"READY": 0, "WATCH": 1, "ACTION REQUIRED": 2}[report.status]
    lines = [
        "# HELP edgeprobe_status Host readiness: 0 ready, 1 watch, 2 action required.",
        "# TYPE edgeprobe_status gauge",
        f"edgeprobe_status {code}",
        "# HELP edgeprobe_signals Active signals by category and severity.",
        "# TYPE edgeprobe_signals gauge",
    ]
    for (category, severity), count in counts.items():
        lines.append(f'edgeprobe_signals{{category="{_label(category)}",severity="{_label(severity)}"}} {count}')
    lines += [
        "# HELP edgeprobe_last_run_timestamp_seconds When this file was written.",
        "# TYPE edgeprobe_last_run_timestamp_seconds gauge",
        f"edgeprobe_last_run_timestamp_seconds {int(time.time() if now is None else now)}",
    ]
    return "\n".join(lines) + "\n"
