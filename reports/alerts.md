# Learn Ease alert report

Replay processed 12 unique events and produced 3 alerts.

## password_spray

**Priority** Medium

One source failed sign-ins for four accounts within five minutes.

| UTC time | Event ID | Event | Outcome | Account | Source | Session |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-27T14:01:20Z | demo-03 | signin_failed | failure | student-301 | 203.0.113.44 | — |
| 2026-12-27T14:02:45Z | demo-05 | signin_failed | failure | student-302 | 203.0.113.44 | — |
| 2026-12-27T14:03:15Z | demo-06 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:04:00Z | demo-07 | signin_failed | failure | student-303 | 203.0.113.44 | — |

## success_after_failures

**Priority** Medium

Sign-in succeeded after 3 failures for the same account and source.

| UTC time | Event ID | Event | Outcome | Account | Source | Session |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-27T14:01:00Z | demo-02 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:02:00Z | demo-04 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:03:15Z | demo-06 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:05:00Z | demo-08 | signin_succeeded | success | student-204 | 203.0.113.44 | session-204-a |

## suspected_account_takeover

**Priority** High

The flagged sign-in session changed a sensitive account setting.

| UTC time | Event ID | Event | Outcome | Account | Source | Session |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-27T14:01:00Z | demo-02 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:02:00Z | demo-04 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:03:15Z | demo-06 | signin_failed | failure | student-204 | 203.0.113.44 | — |
| 2026-12-27T14:05:00Z | demo-08 | signin_succeeded | success | student-204 | 203.0.113.44 | session-204-a |
| 2026-12-27T14:07:00Z | demo-10 | account_email_changed | success | student-204 | 203.0.113.44 | session-204-a |
