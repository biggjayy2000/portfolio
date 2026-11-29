"""Check each Sigma rule against a small fake log, and the YARA rules if yara-python is installed.

Run from the repo root or from this folder:

    python3 -m pytest projects/detection-rules
"""

from pathlib import Path

import pytest

from matcher import event_matches, hits_for, load_events, load_rule

ROOT = Path(__file__).resolve().parent
RULES = sorted((ROOT / "rules").glob("*.yml"))


def test_every_rule_has_metadata_and_samples():
    assert len(RULES) >= 10
    for path in RULES:
        rule = load_rule(path)
        assert rule["title"]
        assert rule["logsource"]["product"] == "windows"
        assert rule["falsepositives"], path.name
        assert any(str(tag).startswith("attack.t") for tag in rule["tags"]), path.name
        assert (ROOT / "samples" / f"{path.stem}_match.jsonl").is_file()
        assert (ROOT / "samples" / f"{path.stem}_miss.jsonl").is_file()


def test_match_samples_fire_and_miss_samples_do_not():
    for path in RULES:
        rule = load_rule(path)
        hits = hits_for(rule, load_events(ROOT / "samples" / f"{path.stem}_match.jsonl"))
        quiet = hits_for(rule, load_events(ROOT / "samples" / f"{path.stem}_miss.jsonl"))
        assert hits, path.name
        assert quiet == [], (path.name, quiet)


def test_failed_logons_need_a_burst():
    rule = load_rule(ROOT / "rules" / "failed_logons.yml")
    one = {"EventID": 4625, "TargetUserName": "jsmith", "IpAddress": "203.0.113.10"}
    assert event_matches(rule, one)
    assert hits_for(rule, [one]) == []
    burst = hits_for(rule, load_events(ROOT / "samples" / "failed_logons_match.jsonl"))
    assert len(burst) == 6


def test_encoding_flag_is_not_the_same_as_encoded_command():
    rule = load_rule(ROOT / "rules" / "encoded_powershell.yml")
    quiet = load_events(ROOT / "samples" / "encoded_powershell_miss.jsonl")
    assert all(not event_matches(rule, event) for event in quiet)


def test_rdp_from_a_private_address_does_not_fire():
    rule = load_rule(ROOT / "rules" / "rdp_external_logon.yml")
    private = {"EventID": 4624, "LogonType": 10, "IpAddress": "172.20.5.5"}
    public = {"EventID": 4624, "LogonType": 10, "IpAddress": "203.0.113.44"}
    assert not event_matches(rule, private)
    assert event_matches(rule, public)


def test_yara_rules_hit_the_matching_sample_only():
    yara = pytest.importorskip("yara")
    rules = yara.compile(filepaths={
        path.stem: str(path) for path in sorted((ROOT / "yara").glob("*.yar"))
    })
    expect = {
        "phish.html": {"phishing_html_credential_form"},
        "macro.vba": {"office_macro_auto_exec"},
        "eicar.com": {"eicar_test_string"},
        "shell.php": {"php_eval_post"},
        "newsletter.html": set(),
        "notes.txt": set(),
        "readme.txt": set(),
        "hello.php": set(),
    }
    for name, wanted in expect.items():
        matches = {item.rule for item in rules.match(str(ROOT / "yara_samples" / name))}
        assert matches == wanted, name
