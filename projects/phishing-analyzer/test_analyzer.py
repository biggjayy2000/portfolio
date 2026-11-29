"""A few checks around the sample emails and the score bands.

Run from this folder:

    python3 -m pytest
"""

import hashlib
import json
import subprocess
import sys
from email.message import EmailMessage
from pathlib import Path

from analyze import (
    analyze_file,
    analyze_message,
    classify_filename,
    render_markdown,
    verdict_for,
)

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "samples"


def finding_ids(result):
    return [item["id"] for item in result["findings"]]


def test_verdict_thresholds():
    assert verdict_for(0) == "Probably Safe"
    assert verdict_for(14) == "Probably Safe"
    assert verdict_for(15) == "Suspicious"
    assert verdict_for(39) == "Suspicious"
    assert verdict_for(40) == "Likely Phishing"


def test_classify_filename():
    assert classify_filename("photo.png") == ("png", False, False)
    assert classify_filename("update.js") == ("js", True, False)
    assert classify_filename("Invoice-20418.pdf.exe") == ("exe", True, True)
    assert classify_filename("Report.PDF.EXE") == ("exe", True, True)
    # Two dots, but .gz is not in the risky list.
    assert classify_filename("archive.tar.gz") == ("gz", False, False)
    assert classify_filename("notes") == ("", False, False)


def test_reply_to_mismatch_alone_is_suspicious():
    msg = EmailMessage()
    msg["From"] = "Dana Chen <dana.chen@company.example>"
    msg["Reply-To"] = "someone@gmail.com"
    msg["Subject"] = "Hello"
    msg.set_content("Can you send me the notes from yesterday?")
    result = analyze_message(msg, "memory.eml")
    assert result["score"] == 15
    assert result["verdict"] == "Suspicious"
    assert finding_ids(result) == ["reply_to_mismatch"]


def test_attachment_text_is_not_scanned_for_phrases():
    msg = EmailMessage()
    msg["From"] = "News <news@securityweekly.example>"
    msg["Reply-To"] = "news@securityweekly.example"
    msg["Subject"] = "Weekly notes"
    msg["Authentication-Results"] = "mx.company.example; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content("Here are the notes. Nothing odd in the message itself.")
    msg.add_attachment(
        b"Please verify your account. This is urgent.\n",
        maintype="text",
        subtype="plain",
        filename="weekly-notes.txt",
    )
    result = analyze_message(msg, "memory.eml")
    assert result["findings"] == []
    assert result["attachments"][0]["filename"] == "weekly-notes.txt"


def test_newsletter_is_probably_safe():
    result = analyze_file(SAMPLES / "newsletter.eml")
    assert result["verdict"] == "Probably Safe"
    assert result["score"] == 0
    assert result["findings"] == []
    assert result["authentication"]["spf"] == "pass"
    assert result["authentication"]["dkim"] == "pass"
    assert result["authentication"]["dmarc"] == "pass"
    assert result["attachments"][0]["filename"] == "weekly-notes.txt"
    assert len(result["attachments"][0]["sha256"]) == 64
    assert len(result["links"]) == 2


def test_credential_harvest_flags_auth_and_lookalike_link():
    result = analyze_file(SAMPLES / "credential-harvest.eml")
    assert result["verdict"] == "Likely Phishing"
    ids = set(finding_ids(result))
    assert {"spf_fail", "dkim_fail", "dmarc_fail", "reply_to_mismatch", "ip_url", "link_mismatch"} <= ids
    assert result["authentication"]["spf"] == "fail"
    assert result["links"][0]["host"] == "203.0.113.50"


def test_invoice_hashes_the_double_extension():
    result = analyze_file(SAMPLES / "fake-invoice.eml")
    assert result["verdict"] == "Likely Phishing"
    attachment = result["attachments"][0]
    assert attachment["filename"] == "Invoice-20418.pdf.exe"
    assert attachment["double_extension"] is True
    # The attachment is this sentence, not a program. The line break before
    # the MIME boundary is the boundary itself, so it is not part of the file.
    payload = b"This is a harmless text file used as a sample. It is not a program."
    assert attachment["sha256"] == hashlib.sha256(payload).hexdigest()
    ids = set(finding_ids(result))
    assert "double_extension" in ids
    assert "risky_attachment" not in ids
    assert "shortener" in ids
    assert "link_mismatch" in ids


def test_gift_card_flags_reply_to_and_phrase():
    result = analyze_file(SAMPLES / "ceo-gift-card.eml")
    assert result["verdict"] == "Likely Phishing"
    ids = set(finding_ids(result))
    assert "reply_to_mismatch" in ids
    assert "return_path_mismatch" in ids
    assert "spf_fail" in ids
    assert result["links"] == []
    assert any(
        item["id"] == "lure_phrase" and "gift cards" in item["detail"]
        for item in result["findings"]
    )


def test_score_is_the_sum_of_findings():
    for name in (
        "credential-harvest.eml",
        "fake-invoice.eml",
        "ceo-gift-card.eml",
        "newsletter.eml",
    ):
        result = analyze_file(SAMPLES / name)
        assert result["score"] == sum(item["points"] for item in result["findings"])
        assert result["verdict"] == verdict_for(result["score"])


def test_markdown_report_includes_verdict_and_hash():
    result = analyze_file(SAMPLES / "fake-invoice.eml")
    text = render_markdown(result)
    assert text.startswith("# Phishing analysis")
    assert "Likely Phishing" in text
    assert "SHA-256" in text
    assert result["attachments"][0]["sha256"] in text


def test_cli_writes_markdown_and_json(tmp_path):
    script = ROOT / "analyze.py"
    out = tmp_path / "report.md"
    saved = subprocess.run(
        [sys.executable, str(script), str(SAMPLES / "newsletter.eml"), "-o", str(out)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Probably Safe" in saved.stdout
    assert "Probably Safe" in out.read_text(encoding="utf-8")

    as_json = subprocess.run(
        [sys.executable, str(script), str(SAMPLES / "ceo-gift-card.eml"), "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    data = json.loads(as_json.stdout)
    assert data["verdict"] == "Likely Phishing"
    assert data["score"] == sum(item["points"] for item in data["findings"])
