# Learn Ease SOC Lab

A local security monitoring project for Learn Ease, a senior design app. The lab replays synthetic authentication and account audit logs, correlates events into alerts, and demonstrates how an analyst would investigate and respond to a suspected account takeover.

## Run the demo

Use Python 3.11 or later. Run these commands from the project directory.

```sh
python3 soc.py scan data/demo.jsonl
python3 soc.py evaluate
```

The demo generates three alerts from 12 events. The evaluation exits with status 1 if the tuned rules differ from the labeled trigger IDs, and status 2 if the input cannot be read or parsed.

Use `--format json` with `scan` to get structured alerts with event evidence. Give `scan` a path to replay another JSON Lines file. Give `evaluate` a scenario file path to check another labeled fixture set.

## Monitor Learn Ease backend logs

The Learn Ease backend emits marked security audit records at `LOG_LEVEL=info`. The records cover Google credential rejections, successful sign-ins, changes to the Google-verified email observed when signing in, and completed account-data deletions. Email-change tracking starts when a user next signs in. Learn Ease has no password-change route or visibility into Google-side password changes.

Replay an exported backend log or pipe a live log stream into the monitor. Run these commands from the SOC lab directory.

```sh
python3 app_logs.py scan /path/to/backend.log
railway logs --service backend --json | python3 app_logs.py watch
```

The Railway command uses your linked project and environment. The live monitor emits one JSON object per alert, keeps correlation state while it runs, and reports out-of-order records to stderr. Use `scan` to sort and reprocess a saved export. [Railway log command](https://docs.railway.com/cli/logs)

The monitor alerts on five Google sign-in rejections from the same recorded source in five minutes and on a subsequent successful sign-in from that source while the burst is still in the window. It then looks for an email change or data deletion in the exact same account and session within 15 minutes. An observed Google email change also generates a low-priority alert on its own.

A rejected Google credential often has no verified Learn Ease account ID. The burst and subsequent sign-in are linked by recorded IP, which could be shared. Check that Express resolves the expected client IP through the deployed proxy chain before treating that signal as client-specific. [Google ID token verification](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) · [Express proxy configuration](https://expressjs.com/en/5x/guide/behind-proxies/)

## Detection rules

| Rule | Priority | Trigger |
| --- | --- | --- |
| `password_spray` | Medium | A source reaches four distinct accounts with failed sign-ins in a rolling five-minute window. The rule fires again if the active count falls below four and then returns to four. |
| `success_after_failures` | Medium | An account signs in successfully after three or more failures from the same source within ten minutes. A successful sign-in clears that account and source's failure streak. |
| `suspected_account_takeover` | High | A session flagged by the sign-in rule changes the account's email or password within 15 minutes. The rule requires an exact account and session match and emits once per flagged sign-in. |

All windows include their boundary. The takeover rule can also detect the same pattern against a single account. The cross-account alert supplies additional context when it occurs.

The baseline flags a successful sign-in after one failure. The tuned threshold of three filters routine cases in the fixtures. It also leaves sequences with only one or two same-source failures below the sign-in alert threshold. Shared networks can group unrelated attempts under one source IP, so analysts should verify actor identity before confirming a takeover.

## Event format

Each line in the input file contains one JSON object.

| Field | Format |
| --- | --- |
| `event_id` | Stable, unique event identifier |
| `timestamp` | ISO 8601 UTC datetime ending in `Z` |
| `event_type` | `signin_failed`, `signin_succeeded`, `account_email_changed`, or `account_password_changed` |
| `outcome` | `failure` for a failed sign-in and `success` for a successful sign-in or a completed account change. The scanner infers the outcome for older records that omit this field. |
| `account_id` | Stable account identifier |
| `source_ip` | IPv4 or IPv6 address recorded by the app |
| `session_id` | Non-authenticating audit identifier required for successful sign-ins and account changes. Optional for failures. |

The scanner sorts events by time, preserves input order for equal timestamps, and counts identical events with the same ID once. Conflicting records for the same ID stop the replay with an error. The demo and scenarios contain only synthetic identifiers and documentation IP addresses.

## Evidence and results

- [Analyst case report](reports/incident.md)
- [Generated demo alerts](reports/alerts.md)
- [Structured demo logs](data/demo.jsonl)
- [Baseline and tuned rule comparison](reports/detection-evaluation.md)
- [Labeled test scenarios](data/scenarios.json)
- [Learn Ease backend integration and verification](integration/README.md)
- [Audit events emitted during the local integration test](data/app-audit-demo.jsonl)
