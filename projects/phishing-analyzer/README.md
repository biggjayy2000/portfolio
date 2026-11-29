# Phishing Email Analyzer

I built this to practice the checks I would actually do if someone forwarded me a
suspicious email. It reads a `.eml` file on disk and prints a short report with a
point score. It does not open links, talk to a mail server, or run attachments.

I am applying for SOC analyst and help desk roles. I have CompTIA A+ and the Google
Cybersecurity certificate, and I wanted a small project that made me look at real
message headers instead of only reading about them. The samples are fake emails I
wrote. They are not from real attacks.

## What it does

Given a `.eml` file, the script checks:

- SPF, DKIM, and DMARC results in the `Authentication-Results` header
- Whether the From domain matches Reply-To and Return-Path
- URLs in the body, and the domain of each one
- Links whose visible text looks like a URL but does not match the real href
- Links whose host is an IP address
- A short list of URL shorteners (`bit.ly`, `tinyurl.com`, and a few others)
- A short list of urgent or credential-lure phrases
- Attachments with a risky extension, or a double extension like `invoice.pdf.exe`,
  plus the SHA-256 of the file

It prints a readable report. `-o report.md` saves the same information as Markdown.
`--json` prints the result as JSON.

## How to run it

You need Python 3. Nothing else to install.

```bash
cd projects/phishing-analyzer

python3 analyze.py samples/credential-harvest.eml
python3 analyze.py samples/fake-invoice.eml -o examples/fake-invoice.md
python3 analyze.py samples/newsletter.eml --json
```

The files in `examples/` are output I saved with `-o`. Running the commands again
rewrites them.

## Example output

This is a real run against `samples/credential-harvest.eml`:

```text
Phishing Email Analyzer
=======================
File: samples/credential-harvest.eml
Subject: Action required: verify your account within 24 hours
From: Microsoft Account Team <account-security@microsoft.com>
Reply-To: helpdesk@micros0ft-login.example
Return-Path: <bounce@cheap-domains.example>

Verdict: Likely Phishing
Score: 154

Authentication:
  SPF: fail
  DKIM: fail
  DMARC: fail

Findings:
  +20  SPF result is fail
  +20  DKIM result is fail
  +20  DMARC result is fail
  +15  Reply-To domain micros0ft-login.example does not match From domain microsoft.com
  +15  Return-Path domain cheap-domains.example does not match From domain microsoft.com
  +20  Link text "https://account.microsoft.com/security" does not match the real target http://203.0.113.50/login/update
  +20  Link points at an IP address instead of a name: http://203.0.113.50/login/update
  +8   Lure phrase: "verify your account"
  +8   Lure phrase: "unusual sign-in"
  +8   Lure phrase: "password expires"

Notes:
  - Phrase points are capped at 3. Not scored: account will be suspended, act now.

Links:
  - http://203.0.113.50/login/update
    visible text: https://account.microsoft.com/security

Attachments:
  none

Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.
Authentication-Results only counts if a mail server you trust added it.
This score is a hint, not a final decision.
```

The other three saved reports are in `examples/`. The newsletter scores 0.

## How the scoring works

Each clue adds points. The total maps to a verdict:

| Score | Verdict |
| --- | --- |
| 0–14 | Probably Safe |
| 15–39 | Suspicious |
| 40 or more | Likely Phishing |

| Check | Points |
| --- | --- |
| SPF fail | 20 |
| SPF softfail | 10 |
| DKIM fail | 20 |
| DMARC fail | 20 |
| Reply-To domain differs from From | 15 |
| Return-Path domain differs from From | 15 |
| Link text does not match the real href | 20 |
| Link host is an IP address | 20 |
| Known URL shortener | 10 |
| Lure phrase | 8 each, and only the first 3 |
| Risky attachment (`.exe`, `.js`, `.ps1`, and a few others) | 25 |
| Double extension that ends in one of those (`.pdf.exe`) | 30 |

A pass, or `none`, does not add points. A missing `Authentication-Results` header
is a note, not points, because a message someone saved out of their own mailbox
does not always have it. A normal attachment is listed with its hash and does not
add points. I compare domains, not the whole address, because the bounce address
on a real newsletter often has a different local-part (`bounces@` vs `news@`).

I picked the numbers so one mild clue stays under Suspicious, a single Reply-To
mismatch lands on Suspicious, and the obvious samples clear 40. On the four
samples that comes out as:

| Sample | Score | Verdict |
| --- | --- | --- |
| `samples/credential-harvest.eml` | 154 | Likely Phishing |
| `samples/fake-invoice.eml` | 114 | Likely Phishing |
| `samples/ceo-gift-card.eml` | 114 | Likely Phishing |
| `samples/newsletter.eml` | 0 | Probably Safe |

These numbers are not magic. I did not tune them on a real mailbox. A normal
message that says "urgent" will pick up points it did not deserve.

## MITRE ATT&CK

This is practice for [T1566 Phishing](https://attack.mitre.org/techniques/T1566/).

The credential-harvest sample is the link version of that technique
([T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/)).
The invoice is the attachment version
([T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/)).
The gift-card email is the same idea with no link and no file, which is common
when someone is pretending to be an executive. The newsletter is there so I can
see the script stay quiet.

The script does not detect the technique id. It looks for clues that often show
up when someone is trying this.

## Samples

| File | What it is |
| --- | --- |
| `samples/credential-harvest.eml` | Fake Microsoft notice. The link text is a Microsoft URL. The href is an IP address. SPF, DKIM, and DMARC fail. |
| `samples/fake-invoice.eml` | Overdue invoice. The link goes through `bit.ly`. The attachment is named `Invoice-20418.pdf.exe`. |
| `samples/ceo-gift-card.eml` | "CEO" asking for gift cards. Reply-To is Gmail, and the return path is a different domain. |
| `samples/newsletter.eml` | A normal mailing-list note. Auth passes, and the attachment is a `.txt` file. |

Please do not click the links. The script never opens them. The IP address is from
the documentation range `203.0.113.0/24`, and the other hosts are `.example` names
or a shortener path I made up. The `.pdf.exe` attachment is one sentence of text,
not a program. Its SHA-256 is
`5b4b62158fd49e6cf39c9054ed9a16365d8583bcd4b51a5eda1f0d2a10b90323`.

## What I learned

- `Authentication-Results` is where the receiving server already wrote down SPF,
  DKIM, and DMARC. I can practice reading it without doing DNS lookups. I also
  learned not to trust that header unless I know my own server added it. Anyone
  can type `spf=pass` into a file.
- The words you see on a link and the `href` are different fields. I kept looking
  at the pretty version of a message and missing that.
- `invoice.pdf.exe` is a trick on the person opening it. The last extension is the
  one that runs. Hashing the file does not tell me it is malicious. It gives me a
  value I could compare or search later.
- The phrase list is the weak check. "Urgent" shows up in real IT mail. I capped
  it at three hits so a chatty message cannot outscore a failed DMARC result, and
  it can still be wrong. The cap follows the order of my list, not the order the
  words appear in the email, which is a bit arbitrary.
- The newsletter scoring 0 mattered as much as the phishing ones scoring high. A
  tool that flags everything is not useful on a help desk.

## Ideas to improve it

- Let me pass in the domains that are actually ours, so a Reply-To at `gmail.com`
  counts for more when the From says it is our CEO.
- Look at the `Received` headers. The samples have one, and I ignore it.
- Parse URLs with something better than a regular expression. This one misses
  odd quoting, and it does not understand IPv6.
- Add macro-enabled Office files (`.docm`, `.xlsm`) to the attachment list.
- Look up the SHA-256 somewhere. I left that out so the script stays offline and
  has no dependencies.
- Tune the phrase list against real mail. Four made-up messages are not enough
  to know the false-positive rate.

## Tests

```bash
python3 -m pytest
```

pytest is only used for the tests. The analyzer itself is the standard library.
The tests cover the four samples, the score bands, the attachment hash, and
saving a Markdown report.
