# Learn Ease backend integration

The [backend patch](learnease-backend-audit.patch) adds security audit events to the Learn Ease Google sign-in and account-data deletion routes. The SOC consumes the resulting logs using [app_logs.py](../app_logs.py). The patch includes a database migration and a regression test for the audit events.

The backend records successful sign-ins, rejected Google credentials, verified email changes observed at sign-in, and completed account-data deletion. It uses opaque account identifiers and separate session correlation IDs. The audit records omit raw user identifiers, email addresses, Google credentials, and session cookies.

## Verification

The TypeScript build and all **481 backend tests** passed with the patch applied to Learn Ease commit `d7fb2e1`. A local HTTP smoke test used the app’s Express handlers, a mocked Google provider, and a disposable database. The backend emitted nine audit records. The batch and live monitors independently produced the same four alerts.

From the SOC repository root, run either mode against the saved audit records:

```sh
python3 app_logs.py scan data/app-audit-demo.jsonl
python3 app_logs.py watch < data/app-audit-demo.jsonl
```

The four alerts cover a Google rejection burst, a successful sign-in from that source, a verified email change observed during that sign-in, and account-data deletion from the same session. The audit records use dummy accounts and loopback requests.

The production rollout and verification against production logs are pending. Railway reported the Learn Ease production services offline after the workspace trial expired.
