# Phishing analysis

- **File:** samples/fake-invoice.eml
- **Subject:** Invoice INV-20418 overdue - payment required today
- **From:** Accounts Payable <ap@vendor-billing.example>
- **Reply-To:** ap@vendor-billing.example
- **Return-Path:** <ap@vendor-billing.example>
- **Verdict:** Likely Phishing
- **Score:** 114

## Authentication

- SPF: softfail
- DKIM: none
- DMARC: fail

## Findings

- **+10** — SPF result is softfail
- **+20** — DMARC result is fail
- **+20** — Link text "https://vendor-billing.example/invoices/20418" does not match the real target https://bit.ly/not-a-real-invoice-sample
- **+10** — Link goes through a URL shortener (bit.ly): https://bit.ly/not-a-real-invoice-sample
- **+8** — Lure phrase: "payment required"
- **+8** — Lure phrase: "act now"
- **+8** — Lure phrase: "urgent"
- **+30** — Attachment Invoice-20418.pdf.exe hides a .exe file behind another extension

## Links

- `https://bit.ly/not-a-real-invoice-sample` (visible text: `https://vendor-billing.example/invoices/20418`)

## Attachments

- `Invoice-20418.pdf.exe`
  - SHA-256: `5b4b62158fd49e6cf39c9054ed9a16365d8583bcd4b51a5eda1f0d2a10b90323`

---

Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.

Authentication-Results only counts if a mail server you trust added it.
This score is a hint, not a final decision.
