"""Tests for report generation."""

import json
from pathlib import Path

from analyzer.pipeline import analyze_email
from analyzer.report import defang, to_json, to_markdown

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
FIXED_TIME = "2026-11-28T12:00:00+00:00"


def analyze(name):
    return analyze_email((SAMPLES / name).read_text(encoding="utf-8"), use_ai=False)


def test_defang_makes_urls_unclickable():
    assert defang("http://evil.example and https://www.bank.example") == (
        "hxxp://evil.example and hxxps://www[.]bank.example"
    )


def test_markdown_report_contains_verdict_and_findings():
    email, result = analyze("phishing_contoso_login.eml")
    report = to_markdown(email, result, generated_at=FIXED_TIME)
    assert "**Risk:** High" in report
    assert "URL-TEXT-MISMATCH" in report
    assert FIXED_TIME in report


def test_markdown_report_defangs_urls():
    email, result = analyze("phishing_contoso_login.eml")
    report = to_markdown(email, result, generated_at=FIXED_TIME)
    assert "http://192.0.2.10" not in report
    assert "hxxp://192.0.2.10" in report


def test_markdown_report_for_clean_email():
    email, result = analyze("legitimate_contoso_newsletter.eml")
    assert "No phishing indicators were found." in to_markdown(email, result)


def test_json_report_is_valid_and_complete():
    email, result = analyze("phishing_contoso_login.eml")
    data = json.loads(to_json(email, result, generated_at=FIXED_TIME))
    assert data["verdict"] == "High"
    assert data["generated_at"] == FIXED_TIME
    assert len(data["findings"]) == len(result.findings)
    assert data["email"]["attachments"][0]["filename"] == "Account_Statement.html"
