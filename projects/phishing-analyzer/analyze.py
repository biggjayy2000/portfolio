#!/usr/bin/env python3
"""Score a .eml file for common phishing clues.

This reads a saved email and prints a point score. It does not open links,
talk to a mail server, or run attachments. Standard library only.

I wrote it to practice the checks I would do on a suspicious email a user
forwarded to the help desk.
"""

import argparse
import email
import hashlib
import json
import re
import sys
from email import policy
from pathlib import Path


# Points for each clue. Round numbers on purpose, so the report is easy to
# add up by hand. The bands below are the whole "verdict" system.
POINTS = {
    "spf_fail": 20,
    "spf_softfail": 10,
    "dkim_fail": 20,
    "dmarc_fail": 20,
    "reply_to_mismatch": 15,
    "return_path_mismatch": 15,
    "link_mismatch": 20,
    "ip_url": 20,
    "shortener": 10,
    "lure_phrase": 8,
    "risky_attachment": 25,
    "double_extension": 30,
}

# 0-14 Probably Safe, 15-39 Suspicious, 40+ Likely Phishing.
SAFE_MAX = 14
SUSPICIOUS_MAX = 39

# One email that says "urgent" five different ways should not outscore a
# failed DMARC check. I only add points for the first few phrase hits.
MAX_SCORED_PHRASES = 3

# Hosts I kept seeing in write-ups of phishing links. Not a complete list.
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "tiny.cc",
    "shorturl.at",
}

# The last extension is the one that runs. I left out a lot on purpose
# (Office macros, for example) so the list stays something I can remember.
RISKY_EXTENSIONS = {
    "exe",
    "scr",
    "js",
    "jse",
    "vbs",
    "vbe",
    "bat",
    "cmd",
    "ps1",
    "msi",
    "jar",
    "hta",
    "lnk",
    "iso",
    "img",
}

# Short on purpose. A long keyword list flags normal mail.
LURE_PHRASES = [
    "verify your account",
    "verify your password",
    "unusual sign-in",
    "password expires",
    "account will be suspended",
    "confirm your identity",
    "wire transfer",
    "gift cards",
    "gift card",
    "payment required",
    "act now",
    "do not call",
    "urgent",
]

# First address in a header. Group 1 is the domain, so a display name is ignored.
ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
# The visible words and the href are different fields. This only catches the
# simple <a href="...">...</a> form, which is what the samples use.
HREF_RE = re.compile(
    r"<a\s[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)


def verdict_for(score):
    """Turn a point total into one of the three labels."""
    if score > SUSPICIOUS_MAX:
        return "Likely Phishing"
    if score > SAFE_MAX:
        return "Suspicious"
    return "Probably Safe"


def domain_of(value):
    """Return the domain of the first address in a header, or None.

    Bounce addresses usually have a different local-part than the From
    address (bounces@ vs news@), so I compare domains only.
    """
    if not value:
        return None
    match = ADDRESS_RE.search(str(value))
    if not match:
        return None
    return match.group(1).lower().rstrip(".")


def header_text(msg, name, default="(none)"):
    value = msg.get(name)
    if value is None or str(value).strip() == "":
        return default
    # Unfold a wrapped header into one line for the report.
    return re.sub(r"\s+", " ", str(value)).strip()


def authentication_status(msg):
    """Read SPF, DKIM, and DMARC from Authentication-Results.

    The receiving server writes this header. I am not re-checking DNS.
    If the same check appears twice I keep the first value, which is enough
    for these samples and is something I would want to revisit.
    """
    headers = msg.get_all("Authentication-Results") or []
    blob = "\n".join(str(item) for item in headers)
    status = {"present": bool(headers)}
    for name in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{name}\s*=\s*([A-Za-z0-9]+)", blob, re.IGNORECASE)
        status[name] = match.group(1).lower() if match else "not found"
    return status


def clean_url(url):
    return url.strip().rstrip(".,);>]\"'")


def host_of(url):
    match = re.match(r"https?://([^/\s?#]+)", url.strip(), re.IGNORECASE)
    if not match:
        return ""
    return match.group(1).lower().rstrip(".")


def host_is_ip(host):
    # Good enough for the samples. This is not a full IP parser.
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""))


def is_shortener(host):
    host = (host or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host in SHORTENERS


def looks_like_url(text):
    """True when the link text is pretending to be the destination.

    "Click here" is not the mismatch I am looking for. A visible
    https://account.microsoft.com that actually goes somewhere else is.
    """
    text = text.strip()
    if re.match(r"https?://", text, re.IGNORECASE):
        return True
    return bool(re.match(
        r"^(?:www\.)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s]*)?$",
        text,
    ))


def hosts_look_different(href, visible):
    if not looks_like_url(visible):
        return False
    candidate = visible.strip()
    if not re.match(r"https?://", candidate, re.IGNORECASE):
        candidate = "http://" + candidate
    left = host_of(href)
    right = host_of(candidate)
    if not left or not right:
        return False
    return left != right


def strip_tags(raw):
    # Not a real HTML parser. It is enough to find phrases and bare URLs.
    text = re.sub(r"<[^>]+>", " ", raw)
    return re.sub(r"\s+", " ", text).strip()


def message_parts(msg):
    """Text bodies, skipping attachments.

    Attachment text is hashed later. I do not want a keyword inside a
    file to count as something the sender wrote in the message.
    """
    parts = []
    if not msg.is_multipart():
        if msg.get_content_type() in ("text/plain", "text/html"):
            parts.append(msg.get_content())
        return parts
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        parts.append(part.get_content())
    return parts


def collect_links(parts):
    """Pull href targets and bare URLs out of the body.

    If the visible text of a link is itself a URL, that text is the disguise,
    not a second link, so I do not list it again.
    """
    links = []
    seen = set()
    disguises = set()
    for raw in parts:
        for href, inner in HREF_RE.findall(raw):
            href = clean_url(href)
            text = strip_tags(inner)
            if text.lower().startswith(("http://", "https://")):
                disguises.add(clean_url(text))
            key = (href, text)
            if key in seen:
                continue
            seen.add(key)
            links.append({"href": href, "text": text, "host": host_of(href)})
        for url in URL_RE.findall(strip_tags(raw)):
            url = clean_url(url)
            if url in disguises or any(url == link["href"] for link in links):
                continue
            links.append({"href": url, "text": "", "host": host_of(url)})
    return links


def classify_filename(filename):
    """Return (extension, is_risky, is_double).

    invoice.pdf.exe is a double extension: it looks like a PDF, and the
    last part is a program. archive.tar.gz is also two dots, but .gz is
    not in my risky list, so I leave it alone.
    """
    base = filename.strip().replace("\\", "/").split("/")[-1].lower()
    pieces = base.split(".")
    if len(pieces) < 2 or not pieces[-1]:
        return "", False, False
    extension = pieces[-1]
    risky = extension in RISKY_EXTENSIONS
    double = risky and len(pieces) >= 3 and all(pieces[1:])
    return extension, risky, double


def collect_attachments(msg):
    found = []
    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = b""
        extension, risky, double = classify_filename(filename)
        found.append({
            "filename": filename,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "extension": extension,
            "risky": risky,
            "double_extension": double,
        })
    return found


def find_phrases(text):
    # Word boundaries so "urgent" does not match inside another word, and
    # "gift card" does not also match the phrase "gift cards".
    hits = []
    for phrase in LURE_PHRASES:
        if re.search(r"\b" + re.escape(phrase) + r"\b", text, re.IGNORECASE):
            hits.append(phrase)
    return hits


def add_finding(findings, seen, finding_id, points, detail):
    # The same link can show up in both the plain part and the HTML part.
    key = (finding_id, detail)
    if key in seen:
        return
    seen.add(key)
    findings.append({"id": finding_id, "points": points, "detail": detail})


def analyze_message(msg, file_label):
    """Run every check and return a dict the report and the tests both use."""
    findings = []
    seen = set()
    notes = []

    auth = authentication_status(msg)
    if not auth["present"]:
        notes.append(
            "No Authentication-Results header, so SPF, DKIM, and DMARC were not checked."
        )
    else:
        if auth["spf"] == "fail":
            add_finding(findings, seen, "spf_fail", POINTS["spf_fail"], "SPF result is fail")
        elif auth["spf"] == "softfail":
            add_finding(
                findings, seen, "spf_softfail", POINTS["spf_softfail"],
                "SPF result is softfail",
            )
        if auth["dkim"] == "fail":
            add_finding(findings, seen, "dkim_fail", POINTS["dkim_fail"], "DKIM result is fail")
        if auth["dmarc"] == "fail":
            add_finding(findings, seen, "dmarc_fail", POINTS["dmarc_fail"], "DMARC result is fail")
        if all(auth[name] == "not found" for name in ("spf", "dkim", "dmarc")):
            notes.append(
                "Authentication-Results was present, but I could not find spf=, dkim=, or dmarc=."
            )

    from_domain = domain_of(msg.get("From"))
    reply_domain = domain_of(msg.get("Reply-To"))
    return_domain = domain_of(msg.get("Return-Path"))
    if from_domain and reply_domain and from_domain != reply_domain:
        add_finding(
            findings, seen, "reply_to_mismatch", POINTS["reply_to_mismatch"],
            f"Reply-To domain {reply_domain} does not match From domain {from_domain}",
        )
    if from_domain and return_domain and from_domain != return_domain:
        add_finding(
            findings, seen, "return_path_mismatch", POINTS["return_path_mismatch"],
            f"Return-Path domain {return_domain} does not match From domain {from_domain}",
        )

    parts = message_parts(msg)
    links = collect_links(parts)
    for link in links:
        href = link["href"]
        text = link["text"]
        host = link["host"]
        if text and hosts_look_different(href, text):
            add_finding(
                findings, seen, "link_mismatch", POINTS["link_mismatch"],
                f'Link text "{text}" does not match the real target {href}',
            )
        if host_is_ip(host):
            add_finding(
                findings, seen, "ip_url", POINTS["ip_url"],
                f"Link points at an IP address instead of a name: {href}",
            )
        if is_shortener(host):
            add_finding(
                findings, seen, "shortener", POINTS["shortener"],
                f"Link goes through a URL shortener ({host}): {href}",
            )

    # Phrases are checked in the subject and the body, not in every header.
    subject = header_text(msg, "Subject", "(no subject)")
    blob = strip_tags(subject + "\n" + "\n".join(parts))
    phrases = find_phrases(blob)
    for phrase in phrases[:MAX_SCORED_PHRASES]:
        add_finding(
            findings, seen, "lure_phrase", POINTS["lure_phrase"],
            f'Lure phrase: "{phrase}"',
        )
    extra = phrases[MAX_SCORED_PHRASES:]
    if extra:
        notes.append(
            "Phrase points are capped at "
            f"{MAX_SCORED_PHRASES}. Not scored: " + ", ".join(extra) + "."
        )

    attachments = collect_attachments(msg)
    for item in attachments:
        if item["double_extension"]:
            add_finding(
                findings, seen, "double_extension", POINTS["double_extension"],
                f"Attachment {item['filename']} hides a .{item['extension']} "
                "file behind another extension",
            )
        elif item["risky"]:
            add_finding(
                findings, seen, "risky_attachment", POINTS["risky_attachment"],
                f"Attachment {item['filename']} uses a risky extension (.{item['extension']})",
            )

    score = sum(item["points"] for item in findings)
    return {
        "file": file_label,
        "subject": subject,
        "from": header_text(msg, "From"),
        "reply_to": header_text(msg, "Reply-To"),
        "return_path": header_text(msg, "Return-Path"),
        "authentication": auth,
        "findings": findings,
        "notes": notes,
        "links": links,
        "attachments": attachments,
        "score": score,
        "verdict": verdict_for(score),
    }


def analyze_file(path):
    path = Path(path)
    raw = path.read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)
    return analyze_message(msg, str(path))


def render_text(result):
    """Plain report for the terminal. The markdown writer shows the same fields."""
    lines = [
        "Phishing Email Analyzer",
        "=======================",
        f"File: {result['file']}",
        f"Subject: {result['subject']}",
        f"From: {result['from']}",
        f"Reply-To: {result['reply_to']}",
        f"Return-Path: {result['return_path']}",
        "",
        f"Verdict: {result['verdict']}",
        f"Score: {result['score']}",
        "",
        "Authentication:",
    ]
    auth = result["authentication"]
    if not auth["present"]:
        lines.append("  No Authentication-Results header on this message.")
    else:
        lines.append(f"  SPF: {auth['spf']}")
        lines.append(f"  DKIM: {auth['dkim']}")
        lines.append(f"  DMARC: {auth['dmarc']}")
    lines.append("")
    lines.append("Findings:")
    if not result["findings"]:
        lines.append("  none")
    else:
        for item in result["findings"]:
            lines.append(f"  +{item['points']:<3} {item['detail']}")
    if result["notes"]:
        lines.append("")
        lines.append("Notes:")
        for note in result["notes"]:
            lines.append(f"  - {note}")
    lines.append("")
    lines.append("Links:")
    if not result["links"]:
        lines.append("  none")
    else:
        for link in result["links"]:
            lines.append(f"  - {link['href']}")
            if link["text"]:
                lines.append(f"    visible text: {link['text']}")
    lines.append("")
    lines.append("Attachments:")
    if not result["attachments"]:
        lines.append("  none")
    else:
        for item in result["attachments"]:
            lines.append(f"  - {item['filename']}")
            lines.append(f"    SHA-256: {item['sha256']}")
    lines.append("")
    lines.append("Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.")
    lines.append("Authentication-Results only counts if a mail server you trust added it.")
    lines.append("This score is a hint, not a final decision.")
    lines.append("")
    return "\n".join(lines)


def render_markdown(result):
    lines = [
        "# Phishing analysis",
        "",
        f"- **File:** {result['file']}",
        f"- **Subject:** {result['subject']}",
        f"- **From:** {result['from']}",
        f"- **Reply-To:** {result['reply_to']}",
        f"- **Return-Path:** {result['return_path']}",
        f"- **Verdict:** {result['verdict']}",
        f"- **Score:** {result['score']}",
        "",
        "## Authentication",
        "",
    ]
    auth = result["authentication"]
    if not auth["present"]:
        lines.append("No Authentication-Results header on this message.")
    else:
        lines.append(f"- SPF: {auth['spf']}")
        lines.append(f"- DKIM: {auth['dkim']}")
        lines.append(f"- DMARC: {auth['dmarc']}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not result["findings"]:
        lines.append("None.")
    else:
        for item in result["findings"]:
            lines.append(f"- **+{item['points']}** — {item['detail']}")
    if result["notes"]:
        lines.append("")
        lines.append("## Notes")
        lines.append("")
        for note in result["notes"]:
            lines.append(f"- {note}")
    lines.append("")
    lines.append("## Links")
    lines.append("")
    if not result["links"]:
        lines.append("None.")
    else:
        for link in result["links"]:
            if link["text"]:
                lines.append(f"- `{link['href']}` (visible text: `{link['text']}`)")
            else:
                lines.append(f"- `{link['href']}`")
    lines.append("")
    lines.append("## Attachments")
    lines.append("")
    if not result["attachments"]:
        lines.append("None.")
    else:
        for item in result["attachments"]:
            lines.append(f"- `{item['filename']}`")
            lines.append(f"  - SHA-256: `{item['sha256']}`")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.")
    lines.append("")
    lines.append("Authentication-Results only counts if a mail server you trust added it.")
    lines.append("This score is a hint, not a final decision.")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Score a .eml file for common phishing clues.",
    )
    parser.add_argument("eml", help="Path to a .eml file")
    parser.add_argument(
        "-o", "--output",
        help="Save the report as Markdown to this path",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the result as JSON instead of the text report",
    )
    args = parser.parse_args(argv)

    path = Path(args.eml)
    if not path.is_file():
        print(f"Could not read {path}", file=sys.stderr)
        return 1

    result = analyze_file(path)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_text(result), end="")
    if args.output:
        Path(args.output).write_text(render_markdown(result), encoding="utf-8")
        if not args.json:
            print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
