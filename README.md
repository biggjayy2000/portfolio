# Security portfolio

One page for the home-lab work: five tools, two engagements, and the write-ups below.

**Tools I built**

- **[websec-audit](https://github.com/biggjayy2000/websec-audit)** — a web security scanner with an
  authorization guard and severity-ranked reports.
- **[logtriage](https://github.com/biggjayy2000/logtriage)** — detection over SSH auth and web access
  logs, with eight MITRE-mapped rules and incident reports.
- **[iac-audit](https://github.com/biggjayy2000/iac-audit)** — reads Terraform and CloudFormation
  before anything is deployed and reports the misconfigurations.
- **[Phishing Email Analyzer](projects/phishing-analyzer/)** — a small Python script that reads a
  `.eml` file and scores common phishing clues. It lives in this repository.
- **[Detection Rules Pack](projects/detection-rules/)** — twelve Sigma rules and four YARA rules,
  with fake logs and pytest. It lives in this repository.

**Engagements**

- **[juice-shop-pentest](https://github.com/biggjayy2000/juice-shop-pentest)** — a penetration test with
  four confirmed findings, a client-ready report, and 20 screenshots of evidence.
- **[ad-home-lab](https://github.com/biggjayy2000/ad-home-lab)** — building and enumerating an Active
  Directory domain controller, from anonymous LDAP to SYSVOL and Kerberos, across 29 screenshots.

**Write-ups on this page**

Incident response:

- [Network incident analysis](writeups/network-incident-analysis/index.html) — a tcpdump capture
  where the outage was DNS, ICMP "udp port 53 unreachable," not the website.
- [Website compromise](writeups/website-compromise-incident-report/index.html) — a default admin
  password, a planted download, and a redirect to a fake domain.
- [TCP SYN flood](writeups/tcp-syn-flood-incident-report/index.html) — a travel agency web server
  overwhelmed by SYN requests, and the containment that followed.
- [Access control investigation](writeups/access-control-incident-investigation/index.html) — a
  payroll log entry from `Legal\Administrator` on Up2-NoGud.

Risk and compliance:

- [Database server assessment](writeups/vulnerability-assessment-database-server/index.html) — a
  public MySQL server, scored with NIST SP 800-30.
- [Bank risk register](writeups/bank-risk-register-assessment/index.html) — five risks, likelihood
  times severity, with a public financial-records database at 9.
- [Security risk assessment](writeups/security-risk-assessment/index.html) — shared passwords, a
  default database password, an open firewall, and no MFA.

Six other lab writeups are linked from the page and held in
**[labs](https://github.com/biggjayy2000/labs)**: Active Directory reconnaissance, an internal
security audit, NIST CSF incident analysis, SQL log investigation, Linux permissions, and password
hash auditing.

Open `index.html` in a browser — the page is self-contained (no CDN, no external fonts), so it works
from a `file://` path or any static host.

## Live

**<https://biggjayy2000.github.io/portfolio/>** — GitHub Pages, `main` / `/ (root)`, HTTPS enforced.
Pushes to `main` rebuild it automatically.

## Contents

```
index.html                      the page
images/                         screenshots rendered from real tool output
home-page.png                   a full-page capture, for quick sharing
projects/phishing-analyzer/     the phishing email checker, with samples
projects/detection-rules/       Sigma and YARA rules, with sample logs and tests
writeups/                       incident reports and risk assessments, one folder each
```

Every screenshot on the page comes from a real run — the tools' terminal output, the Juice Shop request
captured in Burp, and the lab's nmap output. No mock-ups.
