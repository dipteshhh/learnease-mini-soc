# Suspected takeover of a Learn Ease test account

This is a synthetic incident response exercise. All accounts, sessions, and events are test data. The response actions below are proposed for the scenario.

| Triage field | Assessment |
| --- | --- |
| Priority | High pending verification of the account changes |
| Confidence | High that the recorded events are linked by account and session. Moderate that the session was unauthorized. |
| Affected test account | `student-204` |
| Source and session | `203.0.113.44`, `session-204-a` |
| Observed scope | Four accounts received failed sign-ins from the source. Only `student-204` recorded a successful sign-in and settings changes from that source in the replay. |

## Timeline on December 27, 2026 (UTC)

| Time | Observation | Evidence |
| --- | --- | --- |
| 14:01:00–14:03:15 | Three sign-ins failed for `student-204` from `203.0.113.44`. | `demo-02`, `demo-04`, `demo-06` |
| 14:04:00 | A failure for `student-303` brought the source to four distinct accounts in five minutes. The other accounts were `student-204`, `student-301`, and `student-302`. | `demo-03`, `demo-05`, `demo-06`, `demo-07` |
| 14:05:00 | A sign-in to `student-204` succeeded from the same source and opened `session-204-a`. | `demo-02`, `demo-04`, `demo-06`, `demo-08` |
| 14:07:00 | The account email changed in that session, triggering the takeover alert. | `demo-02`, `demo-04`, `demo-06`, `demo-08`, `demo-10` |
| 14:09:00 | The account password changed in the same session. | `demo-12` |

The email and password changes increase the urgency because they could affect account recovery. The logs do not establish who controlled the session, whether the account owner authorized the changes, or whether anyone accessed account data. An IP address can represent a shared network, so the source alone cannot identify an actor.

## Proposed response

1. **Contain the affected account.** Revoke `student-204`’s active sessions and preserve the authentication and account-change records for review.
2. **Verify ownership and look for related activity.** Contact the account owner through a previously verified channel. Review sign-ins and settings changes for all four accounts around the incident window.
3. **Recover and verify.** If the changes were unauthorized, restore the verified recovery email, require a password reset, and check that revoked sessions fail and the verified owner can sign in. Review subsequent sign-ins and account changes for recurrence.

[Demo event stream](../data/demo.jsonl) · [Generated alert report](alerts.md)
