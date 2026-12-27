"""Replay Learn Ease authentication events and evaluate SOC detections."""

import argparse
from collections import Counter, OrderedDict, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv6Address, ip_address
import json
from pathlib import Path
import sys


FAILURE = "signin_failed"
SUCCESS = "signin_succeeded"
CHANGES = {"account_email_changed", "account_password_changed"}
GOOGLE_REJECTION = "google_signin_rejected"
APP_CHANGES = {"google_account_email_changed", "account_data_deleted"}
EVENT_TYPES = {FAILURE, SUCCESS, GOOGLE_REJECTION, *CHANGES, *APP_CHANGES}
RULES = ("password_spray", "success_after_failures", "suspected_account_takeover")
SPRAY_WINDOW = timedelta(minutes=5)
SIGNIN_WINDOW = timedelta(minutes=10)
CHANGE_WINDOW = timedelta(minutes=15)


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    event_type: str
    account_id: str | None
    source_ip: str | None
    session_id: str | None
    reason: str | None = None

    @property
    def outcome(self):
        return "failure" if self.event_type in {FAILURE, GOOGLE_REJECTION} else "success"

    def details(self):
        details = {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "event_type": self.event_type,
            "outcome": self.outcome,
            "account_id": self.account_id,
            "source_ip": self.source_ip,
            "session_id": self.session_id,
        }
        if self.reason is not None:
            details["reason"] = self.reason
        return details


@dataclass(frozen=True)
class Alert:
    rule: str
    priority: str
    summary: str
    evidence: tuple[Event, ...]

    @property
    def trigger(self):
        return self.evidence[-1]

    def details(self):
        return {
            "rule": self.rule,
            "priority": self.priority,
            "summary": self.summary,
            "trigger_event_id": self.trigger.event_id,
            "evidence": [event.details() for event in self.evidence],
        }


def required_text(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a nonempty string")
    return value


def parse_event(record):
    if not isinstance(record, dict):
        raise ValueError("event must be a JSON object")
    event_type = required_text(record, "event_type")
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown event type {event_type!r}")
    timestamp = required_text(record, "timestamp")
    if not timestamp.endswith("Z"):
        raise ValueError("timestamp must be an ISO 8601 datetime ending in Z")
    session_id = None
    if event_type in {SUCCESS, *CHANGES, "google_account_email_changed"} or record.get("session_id") is not None:
        session_id = required_text(record, "session_id")
    account_id = None
    if event_type != GOOGLE_REJECTION or record.get("account_id") is not None:
        account_id = required_text(record, "account_id")
    source_ip = None
    if event_type in {FAILURE, *CHANGES} or record.get("source_ip") is not None:
        address = ip_address(required_text(record, "source_ip"))
        if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        source_ip = str(address)
    reason = required_text(record, "reason") if record.get("reason") is not None else None
    event = Event(
        required_text(record, "event_id"),
        datetime.fromisoformat(timestamp),
        event_type,
        account_id,
        source_ip,
        session_id,
        reason,
    )
    if "outcome" in record and record["outcome"] != event.outcome:
        raise ValueError(f"outcome must be {event.outcome!r} for {event.event_type}")
    return event


def order_events(records, parser=parse_event):
    events = {}
    for location, record in records:
        try:
            event = parser(record)
            if event.event_id in events and events[event.event_id] != event:
                raise ValueError(f"conflicting event ID {event.event_id!r}")
        except ValueError as error:
            raise ValueError(f"{location}: {error}") from error
        events.setdefault(event.event_id, event)
    return sorted(events.values(), key=lambda event: event.timestamp)


def jsonl_records(path):
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, start=1):
            if line.strip():
                location = f"{path}:{number}"
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{location}: {error.msg}") from error
                yield location, record


def prune(events, cutoff):
    while events and events[0].timestamp < cutoff:
        events.popleft()


def detect(events, signin_threshold=3):
    spray_windows = defaultdict(OrderedDict)
    signin_windows = defaultdict(deque)
    suspicious_sessions = {}
    alerts = []

    for event in events:
        signin_key = (event.account_id, event.source_ip)
        session_key = (event.account_id, event.session_id)
        if event.event_type == FAILURE:
            window = spray_windows[event.source_ip]
            cutoff = event.timestamp - SPRAY_WINDOW
            while window and next(iter(window.values())).timestamp < cutoff:
                window.popitem(last=False)
            prior_accounts = len(window)
            window[event.account_id] = event
            window.move_to_end(event.account_id)
            if prior_accounts == 3 and len(window) == 4:
                alerts.append(Alert(
                    "password_spray",
                    "medium",
                    "One source failed sign-ins for four accounts within five minutes.",
                    tuple(window.values()),
                ))

            failures = signin_windows[signin_key]
            prune(failures, event.timestamp - SIGNIN_WINDOW)
            failures.append(event)
        elif event.event_type == SUCCESS:
            failures = signin_windows.pop(signin_key, deque())
            prune(failures, event.timestamp - SIGNIN_WINDOW)
            suspicious_sessions.pop(session_key, None)
            if len(failures) >= signin_threshold:
                alert = Alert(
                    "success_after_failures",
                    "medium",
                    f"Sign-in succeeded after {len(failures)} failures for the same account and source.",
                    (*failures, event),
                )
                alerts.append(alert)
                suspicious_sessions[session_key] = alert
        elif event.event_type in CHANGES and (signin_alert := suspicious_sessions.pop(session_key, None)) is not None:
            if event.timestamp - signin_alert.trigger.timestamp <= CHANGE_WINDOW:
                alerts.append(Alert(
                    "suspected_account_takeover",
                    "high",
                    "The flagged sign-in session changed a sensitive account setting.",
                    (*signin_alert.evidence, event),
                ))

    return alerts


def alert_report(events, alerts):
    lines = [
        "# Learn Ease alert report",
        "",
        f"Replay processed {len(events)} unique events and produced {len(alerts)} alerts.",
    ]
    for alert in alerts:
        columns = ("UTC time", "Event ID", "Event", "Outcome", "Account", "Source", "Session")
        keys = ("timestamp", "event_id", "event_type", "outcome", "account_id", "source_ip", "session_id")
        if any(event.reason is not None for event in alert.evidence):
            columns += ("Reason",)
            keys += ("reason",)
        lines.extend([
            "",
            f"## {alert.rule}",
            "",
            f"**Priority** {alert.priority.capitalize()}",
            "",
            alert.summary,
            "",
            "| " + " | ".join(columns) + " |",
            "| " + " | ".join("---" for _ in columns) + " |",
        ])
        for event in alert.evidence:
            details = event.details()
            cells = [
                (details.get(key) or "—").replace("|", "&#124;").replace("\n", " ").replace("\r", " ")
                for key in keys
            ]
            lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def evaluate(path):
    with path.open(encoding="utf-8") as stream:
        scenarios = json.load(stream)
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("scenario file must contain a nonempty JSON array")

    models = {"Baseline": 1, "Tuned": 3}
    results = {model: {rule: [0, 0, 0] for rule in RULES} for model in models}
    case_rows = []
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise ValueError("scenario must be a JSON object")
        name = required_text(scenario, "name")
        if not isinstance(scenario.get("events"), list):
            raise ValueError(f"{name}: events must be an array")
        expected = scenario.get("expected")
        if not isinstance(expected, dict) or expected.keys() != set(RULES):
            raise ValueError(f"{name}: expected must list each detection rule")
        if any(not isinstance(ids, list) or any(not isinstance(item, str) for item in ids)
               for ids in expected.values()):
            raise ValueError(f"{name}: expected trigger IDs must be arrays of strings")

        events = order_events(
            (f"{name}, event {number}", record)
            for number, record in enumerate(scenario["events"], start=1)
        )
        case_differences = []
        baseline_extras = []
        tuned_alerts = []
        for model, threshold in models.items():
            actual = {rule: [] for rule in RULES}
            for alert in detect(events, signin_threshold=threshold):
                actual[alert.rule].append(alert.trigger.event_id)
                if model == "Tuned":
                    tuned_alerts.append(f"`{alert.rule}` on `{alert.trigger.event_id}`")
            for rule in RULES:
                labeled = Counter(expected[rule])
                observed = Counter(actual[rule])
                extras = observed - labeled
                counts = results[model][rule]
                counts[0] += (labeled & observed).total()
                counts[1] += extras.total()
                counts[2] += (labeled - observed).total()
                if model == "Baseline":
                    baseline_extras.extend(f"`{rule}` on `{event_id}`" for event_id in extras.elements())
                if model == "Tuned" and expected[rule] != actual[rule]:
                    case_differences.append(
                        f"`{rule}` expected {expected[rule]!r}, got {actual[rule]!r}"
                    )
        case_rows.append((name, case_differences, baseline_extras, tuned_alerts))

    passed = sum(not differences for _, differences, _, _ in case_rows)
    lines = [
        "# Learn Ease detection evaluation",
        "",
        f"The tuned rules matched the exact expected trigger IDs in **{passed} of {len(case_rows)}** synthetic scenarios.",
        "",
        "The baseline flags a successful sign-in after one failed attempt. The tuned rule requires three failures for the same account and source. Both use a ten-minute window, and the resulting sign-in alert feeds the sensitive-change rule.",
        "",
        "Each detection is scored by its rule and triggering event ID within its scenario. These counts describe the fixture set.",
        "",
        "| Rule | Version | Expected alerts produced | Extra alerts | Expected alerts missed |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for rule in RULES:
        for model, rule_results in results.items():
            counts = " | ".join(str(count) for count in rule_results[rule])
            lines.append(f"| `{rule}` | {model} | {counts} |")
    lines.extend(["", "## Scenario results", ""])
    for name, differences, baseline_extras, tuned_alerts in case_rows:
        result = "Pass" if not differences else " / ".join(differences)
        lines.append(f"- **{name}** · {result}")
        lines.append(f"  - Tuned alerts · {', '.join(tuned_alerts) or 'None'}")
        if baseline_extras:
            lines.append(f"  - Baseline extra alerts · {', '.join(baseline_extras)}")
    return "\n".join(lines), passed == len(case_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan a JSONL stream")
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=("markdown", "json"), default="markdown")
    check = commands.add_parser("evaluate", help="compare rules on labeled scenarios")
    check.add_argument(
        "path", type=Path, nargs="?",
        default=Path(__file__).resolve().parent / "data" / "scenarios.json",
    )
    args = parser.parse_args()

    try:
        if args.command == "evaluate":
            report, passed = evaluate(args.path)
            print(report)
            return 0 if passed else 1

        events = order_events(jsonl_records(args.path))
        alerts = detect(events)
        if args.format == "json":
            print(json.dumps({
                "unique_events": len(events),
                "alerts": [alert.details() for alert in alerts],
            }, indent=2))
        else:
            print(alert_report(events, alerts))
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
