#!/usr/bin/env python3
"""Match fake log events against the Sigma rules in rules/.

This is not a Sigma compiler and it does not talk to a SIEM. It only
understands the conditions I used in this folder:

- every field in a selection must match (AND)
- a list under one field means any of those values (OR)
- field|contains, field|startswith, and field|endswith
- several selection groups, combined with AND
- a filter group that excludes a match
- count() by SomeField > N

Comparisons are case-insensitive. I got tired of missing Whoami vs whoami.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import yaml


def load_rule(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_events(path):
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def _as_list(value):
    if isinstance(value, list):
        return value
    return [value]


def _text(value):
    return str(value).casefold()


def field_matches(field_expr, expected, event):
    """True when this one selection field matches the event."""
    if "|" in field_expr:
        name, modifier = field_expr.split("|", 1)
    else:
        name, modifier = field_expr, None
    actual = event.get(name)
    if actual is None:
        return False
    if modifier is None:
        wanted = {_text(item) for item in _as_list(expected)}
        return _text(actual) in wanted
    haystack = _text(actual)
    for item in _as_list(expected):
        needle = _text(item)
        if modifier == "contains" and needle in haystack:
            return True
        if modifier == "startswith" and haystack.startswith(needle):
            return True
        if modifier == "endswith" and haystack.endswith(needle):
            return True
        if modifier not in ("contains", "startswith", "endswith"):
            raise ValueError(f"I have not implemented the Sigma modifier {modifier}")
    return False


def group_matches(group, event):
    return all(field_matches(field, expected, event) for field, expected in group.items())


def event_matches(rule, event):
    """Apply every selection group and drop events that hit a filter."""
    detection = rule["detection"]
    selections = [value for key, value in detection.items() if key.startswith("selection")]
    filters = [value for key, value in detection.items() if key.startswith("filter")]
    if not selections:
        return False
    if not all(group_matches(group, event) for group in selections):
        return False
    if any(group_matches(group, event) for group in filters):
        return False
    return True


def hits_for(rule, events):
    """Return the events that would fire this rule.

    A count() condition fires only when one grouped value shows up more
    than N times. I do not apply the timeframe yet. The samples are short
    enough that every event is inside the window.
    """
    matched = [event for event in events if event_matches(rule, event)]
    condition = rule["detection"]["condition"]
    counted = re.search(r"count\(\)\s+by\s+([A-Za-z0-9_]+)\s*>\s*(\d+)", condition)
    if not counted:
        return matched
    field = counted.group(1)
    threshold = int(counted.group(2))
    buckets = {}
    for event in matched:
        buckets.setdefault(event.get(field), []).append(event)
    hits = []
    for group in buckets.values():
        if len(group) > threshold:
            hits.extend(group)
    return hits


def main(argv=None):
    parser = argparse.ArgumentParser(description="Try one Sigma rule against a JSON-lines log.")
    parser.add_argument("rule", help="Path to a .yml rule")
    parser.add_argument("log", help="Path to a .jsonl file")
    args = parser.parse_args(argv)
    rule = load_rule(args.rule)
    events = load_events(args.log)
    hits = hits_for(rule, events)
    print(f"{rule['title']}: {len(hits)} hit(s)")
    for event in hits:
        print(json.dumps(event, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
