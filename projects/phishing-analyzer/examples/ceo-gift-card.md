# Phishing analysis

- **File:** samples/ceo-gift-card.eml
- **Subject:** Quick favor today
- **From:** "Dana Chen, CEO" <dana.chen@company.example>
- **Reply-To:** dana.chen.ceo@gmail.com
- **Return-Path:** <mailer@promo-deals.example>
- **Verdict:** Likely Phishing
- **Score:** 114

## Authentication

- SPF: fail
- DKIM: fail
- DMARC: fail

## Findings

- **+20** — SPF result is fail
- **+20** — DKIM result is fail
- **+20** — DMARC result is fail
- **+15** — Reply-To domain gmail.com does not match From domain company.example
- **+15** — Return-Path domain promo-deals.example does not match From domain company.example
- **+8** — Lure phrase: "gift cards"
- **+8** — Lure phrase: "do not call"
- **+8** — Lure phrase: "urgent"

## Links

None.

## Attachments

None.

---

Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.

Authentication-Results only counts if a mail server you trust added it.
This score is a hint, not a final decision.
