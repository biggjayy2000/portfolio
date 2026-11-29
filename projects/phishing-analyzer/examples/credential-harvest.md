# Phishing analysis

- **File:** samples/credential-harvest.eml
- **Subject:** Action required: verify your account within 24 hours
- **From:** Microsoft Account Team <account-security@microsoft.com>
- **Reply-To:** helpdesk@micros0ft-login.example
- **Return-Path:** <bounce@cheap-domains.example>
- **Verdict:** Likely Phishing
- **Score:** 154

## Authentication

- SPF: fail
- DKIM: fail
- DMARC: fail

## Findings

- **+20** — SPF result is fail
- **+20** — DKIM result is fail
- **+20** — DMARC result is fail
- **+15** — Reply-To domain micros0ft-login.example does not match From domain microsoft.com
- **+15** — Return-Path domain cheap-domains.example does not match From domain microsoft.com
- **+20** — Link text "https://account.microsoft.com/security" does not match the real target http://203.0.113.50/login/update
- **+20** — Link points at an IP address instead of a name: http://203.0.113.50/login/update
- **+8** — Lure phrase: "verify your account"
- **+8** — Lure phrase: "unusual sign-in"
- **+8** — Lure phrase: "password expires"

## Notes

- Phrase points are capped at 3. Not scored: account will be suspended, act now.

## Links

- `http://203.0.113.50/login/update` (visible text: `https://account.microsoft.com/security`)

## Attachments

None.

---

Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.

Authentication-Results only counts if a mail server you trust added it.
This score is a hint, not a final decision.
