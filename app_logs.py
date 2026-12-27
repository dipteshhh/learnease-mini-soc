"""Read Learn Ease backend audit logs and report suspicious activity."""

import argparse
from collections import OrderedDict, defaultdict, deque
from datetime import timedelta
import json
from pathlib import Path
import sys

from soc import (
    APP_CHANGES,
    CHANGE_WINDOW,
    GOOGLE_REJECTION,
    SUCCESS,
    Alert,
    alert_report,
    order_events,
    parse_event,
    prune,
)


AUDIT_MESSAGE = "LearnEase security audit"
REJECTION_WINDOW = timedelta(minutes=5)
REJECTION_LIMIT = 5
EMAIL_CHANGE = "google_account_email_changed"


class GoogleSigninDetector:
    def __init__(self):
        self.rejections = defaultdict(lambda: deque(maxlen=REJECTION_LIMIT))
        self.flagged_sessions = {}
        self.next_cleanup = None

    def discard_expired_state(self, now):
        if self.next_cleanup is not None and now < self.next_cleanup:
            return
        self.next_cleanup = now + timedelta(minutes=1)
        for source, window in list(self.rejections.items()):
            if window[-1].timestamp < now - REJECTION_WINDOW:
                del self.rejections[source]
        for session, signin in list(self.flagged_sessions.items()):
            if signin.trigger.timestamp < now - CHANGE_WINDOW:
                del self.flagged_sessions[session]

    def consume(self, event):
        self.discard_expired_state(event.timestamp)
        if event.event_type == GOOGLE_REJECTION and event.source_ip is not None:
            window = self.rejections[event.source_ip]
            prune(window, event.timestamp - REJECTION_WINDOW)
            previous_count = len(window)
            window.append(event)
            if previous_count == REJECTION_LIMIT - 1:
                return Alert(
                    "google_rejection_burst",
                    "medium",
                    "Five rejected Google sign-in requests shared a source within five minutes.",
                    tuple(window),
                )
        elif event.event_type == SUCCESS and event.source_ip is not None:
            window = self.rejections.get(event.source_ip)
            if window is None:
                return None
            prune(window, event.timestamp - REJECTION_WINDOW)
            if not window:
                del self.rejections[event.source_ip]
            if len(window) == REJECTION_LIMIT:
                signin = Alert(
                    "google_signin_after_rejections",
                    "medium",
                    "A successful sign-in shared a source with a recent rejection burst.",
                    (*window, event),
                )
                self.flagged_sessions[(event.account_id, event.session_id)] = signin
                return signin
        elif event.event_type in APP_CHANGES:
            signin = self.flagged_sessions.get((event.account_id, event.session_id))
            if signin is not None and event.timestamp - signin.trigger.timestamp <= CHANGE_WINDOW:
                action = "changed the observed Google email" if event.event_type == EMAIL_CHANGE else "deleted account data"
                return Alert(
                    "account_change_after_flagged_google_signin",
                    "medium",
                    f"The flagged sign-in session {action}. The preceding rejections are linked by source.",
                    (*signin.evidence, event),
                )
            if event.event_type == EMAIL_CHANGE:
                return Alert(
                    "google_email_change_observed",
                    "low",
                    "A successful Google sign-in updated the email associated with this Learn Ease account.",
                    (event,),
                )
        return None


def audit_records(stream):
    for number, line in enumerate(stream, start=1):
        try:
            log = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(log, dict):
            continue
        message = log.get("message")
        # Exporters can preserve application JSON inside a string message.
        if isinstance(message, str) and message.lstrip().startswith("{"):
            try:
                log = json.loads(message)
            except json.JSONDecodeError:
                continue
        if not isinstance(log, dict) or log.get("message") != AUDIT_MESSAGE:
            continue
        record = log.get("context")
        if isinstance(record, str):
            try:
                record = json.loads(record)
            except json.JSONDecodeError:
                record = None
        yield f"audit log line {number}", record


def app_event(record):
    event = parse_event(record)
    if event.event_type not in {GOOGLE_REJECTION, SUCCESS, *APP_CHANGES}:
        raise ValueError(f"unexpected Learn Ease audit event type {event.event_type!r}")
    return event


def scan(stream, output_format):
    events = order_events(audit_records(stream), parser=app_event)
    detector = GoogleSigninDetector()
    alerts = [alert for event in events if (alert := detector.consume(event)) is not None]
    if output_format == "json":
        print(json.dumps({
            "unique_events": len(events),
            "alerts": [alert.details() for alert in alerts],
        }, indent=2))
    else:
        print(alert_report(events, alerts))
    if not events:
        print("No Learn Ease audit records found in the supplied log stream.", file=sys.stderr)
    return 0


def watch(stream):
    detector = GoogleSigninDetector()
    recent = OrderedDict()
    last_timestamp = None
    for location, record in audit_records(stream):
        try:
            event = app_event(record)
            cutoff = event.timestamp - CHANGE_WINDOW
            while recent and next(iter(recent.values())).timestamp < cutoff:
                recent.popitem(last=False)
            if event.event_id in recent:
                if recent[event.event_id] != event:
                    raise ValueError(f"conflicting event ID {event.event_id!r}")
                continue
            if last_timestamp is not None and event.timestamp < last_timestamp:
                raise ValueError("event arrived out of timestamp order. Use scan to replay out-of-order logs.")
        except ValueError as error:
            print(f"warning: {location}: {error}", file=sys.stderr, flush=True)
            continue
        recent[event.event_id] = event
        last_timestamp = event.timestamp
        if (alert := detector.consume(event)) is not None:
            print(json.dumps(alert.details()), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="mode", required=True)
    replay = actions.add_parser("scan", help="replay backend logs from a file or stdin")
    replay.add_argument("path", nargs="?", default="-")
    replay.add_argument("--format", choices=("markdown", "json"), default="markdown")
    actions.add_parser("watch", help="emit alerts as JSON Lines from a live stdin stream")
    args = parser.parse_args()
    try:
        if args.mode == "watch":
            return watch(sys.stdin)
        if args.path == "-":
            return scan(sys.stdin, args.format)
        with Path(args.path).open(encoding="utf-8") as stream:
            return scan(stream, args.format)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
