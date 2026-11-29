# Detection Rules Pack

I wrote these to practice the kind of detections I would look for on a SOC shift.
They are Sigma rules for Windows logs and a few YARA rules for files. The logs in
`samples/` are fake events I typed in. Nothing here came from a real network.

I am applying for SOC analyst and help desk roles. I have CompTIA A+ and the Google
Cybersecurity certificate. Writing the rules made me look up the event IDs instead
of only reading the names.

## What is in here

- 12 Sigma rules in `rules/`
- 4 YARA rules in `yara/`
- JSON-lines logs in `samples/`, one file that should fire the rule and one that should not
- `matcher.py`, a small Python script that checks the selection logic
- `test_rules.py` for pytest

`matcher.py` is not a Sigma compiler. It understands the conditions I actually used:
field equals, a list meaning "any of these", `contains` / `startswith` / `endswith`,
a filter, and `count() by SomeField > N`. Comparisons ignore case. It does not apply
the `timeframe` yet.

## The rules

| Rule | What it catches | ATT&CK | Log source |
| --- | --- | --- | --- |
| Many failed logons from one address | Six or more 4625 events from the same IP | T1110 | Windows Security |
| User added to the local Administrators group | 4732 where the group name contains Administrators | T1098 | Windows Security |
| New local user account created | 4720 | T1136.001 | Windows Security |
| Encoded PowerShell command | powershell.exe with `-EncodedCommand` or `FromBase64String` | T1059.001 | Sysmon process creation (Event ID 1) |
| Office application started cmd or PowerShell | Word, Excel, or PowerPoint spawning a shell | T1204.002 | Sysmon process creation (Event ID 1) |
| Scheduled task created | 4698 | T1053.005 | Windows Security |
| Windows security log cleared | 1102 | T1070.001 | Windows Security |
| RDP logon from a non-private address | 4624 logon type 10 from a public IP | T1021.001 | Windows Security |
| whoami, net, or nltest recon command | Those command lines | T1087 | Sysmon process creation (Event ID 1) |
| certutil used to download or decode a file | certutil.exe with urlcache, `-decode`, or `-split` | T1105 | Sysmon process creation (Event ID 1) |
| New Windows service installed | 7045 | T1543.003 | Windows System |
| bitsadmin transfer started | bitsadmin.exe with `/transfer` | T1197 | Sysmon process creation (Event ID 1) |

The recon rule also tags T1033 (whoami) and T1018 (nltest). I put T1087 in the table
because most of the commands are account discovery.

Each rule file has a short `falsepositives` list. The noisy ones are scheduled-task
creation and the recon commands. Windows and installers create tasks all day, and
help desk runs `whoami` on purpose. I marked those `low` so I would not pretend they
belong on a paging queue as written.

## How to test

You need Python 3, pytest, and PyYAML. YARA tests also need `yara-python`. If that
package is missing, those tests skip and the Sigma tests still run.

```bash
cd projects/detection-rules
python3 -m pip install pytest pyyaml
python3 -m pytest
```

Try one rule against a sample log:

```bash
python3 matcher.py rules/failed_logons.yml samples/failed_logons_match.jsonl
python3 matcher.py rules/failed_logons.yml samples/failed_logons_miss.jsonl
```

The first command prints 6 hits. The second prints 0. Two failed logons are not a
burst, and a successful 4624 is a different event.

Optional, if `yara-python` is installed:

```bash
python3 -m pip install yara-python
python3 -m pytest
```

GitHub Actions runs the same pytest command, and it installs `yara-python` so the
file rules run there too.

## YARA rules

| Rule | What it looks for |
| --- | --- |
| phishing_html_credential_form | An HTML form that contains the word password |
| office_macro_auto_exec | `AutoOpen` / `Document_Open` together with `WScript.Shell` |
| eicar_test_string | The EICAR test marker. The sample file is the standard test string, not a virus. |
| php_eval_post | A PHP file that calls `eval($_POST` |

A real login page would trip the HTML rule. I would not run that rule across a
whole web server without expecting noise.

## What I learned

- The event ID is the easy part. 4625, 4720, 4732, 4698, 1102, and 7045 are just
  numbers until you read which field holds the user or the group.
- `count() by IpAddress` is a different kind of rule from a single event. One
  failed logon matched the selection and still did not fire, which is what I wanted.
- Searching for `-enc` also matches `-Encoding`. I took that out and kept
  `-EncodedCommand` and `FromBase64String`.
- 172.16.0.0/12 is not one prefix. I listed 172.16 through 172.31 because the
  matcher does not understand CIDR.
- Office spawning `cmd.exe` is a parent-child check. The same `cmd.exe` from
  Explorer is normal, so the parent image matters.
- YARA rules that look for ordinary words (`password`, `whoami`) will hit admin
  work. Writing the false-positive line was as useful as writing the detection.

## Ideas to improve

- Apply the `timeframe` instead of counting every event in the file.
- Ignore scheduled tasks under `\Microsoft\Windows\` before calling 4698 a lead.
- Teach the matcher CIDR so the RDP filter is one line.
- Convert the rules with a real Sigma backend and run them in a lab SIEM. I have
  not done that.
- Scan real Office files, not just a `.vba` text file I saved beside the rule.
