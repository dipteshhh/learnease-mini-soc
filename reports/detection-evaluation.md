# Learn Ease detection evaluation

The tuned rules matched the exact expected trigger IDs in **7 of 7** synthetic scenarios.

The baseline flags a successful sign-in after one failed attempt. The tuned rule requires three failures for the same account and source. Both use a ten-minute window, and the resulting sign-in alert feeds the sensitive-change rule.

Each detection is scored by its rule and triggering event ID within its scenario. These counts describe the fixture set.

| Rule | Version | Expected alerts produced | Extra alerts | Expected alerts missed |
| --- | --- | ---: | ---: | ---: |
| `password_spray` | Baseline | 4 | 0 | 0 |
| `password_spray` | Tuned | 4 | 0 | 0 |
| `success_after_failures` | Baseline | 4 | 3 | 0 |
| `success_after_failures` | Tuned | 4 | 0 | 0 |
| `suspected_account_takeover` | Baseline | 2 | 1 | 0 |
| `suspected_account_takeover` | Tuned | 2 | 0 | 0 |

## Scenario results

- **Account takeover sequence with normal background** · Pass
  - Tuned alerts · `password_spray` on `demo-07`, `success_after_failures` on `demo-08`, `suspected_account_takeover` on `demo-10`
- **Routine password typo followed by an account change** · Pass
  - Tuned alerts · None
  - Baseline extra alerts · `success_after_failures` on `typo-02`, `suspected_account_takeover` on `typo-03`
- **Cross-account failures only, with the source rule rearmed after inactivity** · Pass
  - Tuned alerts · `password_spray` on `broad-04`, `password_spray` on `broad-09`
- **Source, account, and session isolation with failure streak reset** · Pass
  - Tuned alerts · `success_after_failures` on `isolate-06`
- **Events just outside each correlation window** · Pass
  - Tuned alerts · `success_after_failures` on `expiry-12`
  - Baseline extra alerts · `success_after_failures` on `expiry-08`
- **Inclusive window boundaries with out-of-order and duplicated input** · Pass
  - Tuned alerts · `password_spray` on `window-06`, `success_after_failures` on `window-07`, `suspected_account_takeover` on `window-08`
- **Duplicate failure must not count toward the sign-in threshold** · Pass
  - Tuned alerts · None
  - Baseline extra alerts · `success_after_failures` on `duplicate-03`
