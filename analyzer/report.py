"""Builds downloadable Markdown and JSON reports."""

import json
from dataclasses import asdict
from datetime import datetime, timezone

from analyzer.models import AnalysisResult, ParsedEmail

TOOL_NAME = "AI Phishing Email Analyzer"


def defang(text: str) -> str:
    """Make URLs unclickable (http -> hxxp), a common practice when sharing suspicious links."""
    return (text.replace("http://", "hxxp://")
                .replace("https://", "hxxps://")
                .replace("www.", "www[.]"))


def timestamp() -> str:
    """Return the current UTC time as an ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def to_markdown(email: ParsedEmail, result: AnalysisResult, generated_at: str | None = None) -> str:
    """Return the analysis as a human-readable Markdown report.

    URLs are defanged so the report is safe to paste into a ticket or share.
    """
    generated_at = generated_at or timestamp()
    techniques = ", ".join(result.attack_techniques) or "None"

    lines = [
        "# Phishing Analysis Report",
        "",
        f"**Generated:** {generated_at}  ",
        f"**Tool:** {TOOL_NAME}",
        "",
        "## Email",
        "",
        f"- **Subject:** {email.subject or '(none)'}",
        f"- **From:** {email.display_name} <{email.from_address}>",
        f"- **Reply-To:** {email.reply_to or '(none)'}",
        f"- **Return-Path:** {email.return_path or '(none)'}",
        "",
        "## Verdict",
        "",
        f"- **Risk:** {result.verdict}",
        f"- **Score:** {result.score}",
        f"- **MITRE ATT&CK:** {techniques}",
        "",
    ]

    if result.ai_explanation:
        heading = "AI Explanation" if result.ai_available else "Summary"
        lines += [f"## {heading}", "", defang(result.ai_explanation), ""]

    lines += [f"## Findings ({len(result.findings)})", ""]
    if result.findings:
        lines += ["| Severity | Rule | Description | Evidence |", "|---|---|---|---|"]
        for f in result.findings:
            evidence = defang(f.evidence).replace("|", "\\|") if f.evidence else ""
            lines.append(f"| {f.severity.title()} | {f.rule_id} | {f.description} | {evidence} |")
    else:
        lines.append("No phishing indicators were found.")

    return "\n".join(lines) + "\n"


def to_json(email: ParsedEmail, result: AnalysisResult, generated_at: str | None = None) -> str:
    """Return the analysis as JSON for use by other tools.

    URLs are kept as-is (not defanged) so the data stays accurate for machine processing.
    The email body is left out to keep the report small and avoid storing message content.
    """
    report = {
        "generated_at": generated_at or timestamp(),
        "tool": TOOL_NAME,
        "email": {
            "subject": email.subject,
            "from_address": email.from_address,
            "display_name": email.display_name,
            "reply_to": email.reply_to,
            "return_path": email.return_path,
            "links": [asdict(link) for link in email.links],
            "attachments": [asdict(a) for a in email.attachments],
        },
        "verdict": result.verdict,
        "score": result.score,
        "attack_techniques": result.attack_techniques,
        "ai_available": result.ai_available,
        "ai_explanation": result.ai_explanation,
        "findings": [asdict(f) for f in result.findings],
    }
    return json.dumps(report, indent=2)
