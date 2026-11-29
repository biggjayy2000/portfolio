# Phishing analysis

- **File:** samples/newsletter.eml
- **Subject:** This week: patch Tuesday notes
- **From:** Security Weekly <news@securityweekly.example>
- **Reply-To:** news@securityweekly.example
- **Return-Path:** <bounces@securityweekly.example>
- **Verdict:** Probably Safe
- **Score:** 0

## Authentication

- SPF: pass
- DKIM: pass
- DMARC: pass

## Findings

None.

## Links

- `https://securityweekly.example/2025/11/patch-tuesday`
- `https://securityweekly.example/unsubscribe`

## Attachments

- `weekly-notes.txt`
  - SHA-256: `1380d1c927d2b802179db6c16938c8f22fe1f4225d2f9f581bd41e4a22eb6276`

---

Thresholds: 0-14 Probably Safe, 15-39 Suspicious, 40 or more Likely Phishing.

Authentication-Results only counts if a mail server you trust added it.
This score is a hint, not a final decision.
