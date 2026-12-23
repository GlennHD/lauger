# Test coverage: 94.3%

`cargo test` and the browser test run 15,361 of 16,290 lines of Rust. Tests themselves are not counted.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="trend-dark.svg">
  <img src="trend-light.svg" alt="Coverage over time" width="760">
</picture>

Measured for `1117a8a`. GitHub Actions writes this branch after each change to the code in main.

| File | Covered | Lines |
|---|---|---|
| `src/quiet.rs` | 72.1% | 31 of 43 |
| `src/nodes.rs` | 85.0% | 119 of 140 |
| `src/plan.rs` | 86.1% | 366 of 425 |
| `src/import.rs` | 86.9% | 637 of 733 |
| `src/main.rs` | 86.9% | 313 of 360 |
| `src/report.rs` | 87.2% | 387 of 444 |
| `src/search.rs` | 87.3% | 1,602 of 1,836 |
| `src/sso.rs` | 89.2% | 91 of 102 |
| `src/fields.rs` | 91.3% | 700 of 767 |
| `src/deletion.rs` | 91.3% | 157 of 172 |
| `src/filter.rs` | 91.7% | 55 of 60 |
| `src/reuse.rs` | 92.4% | 231 of 250 |
| `src/request.rs` | 92.4% | 73 of 79 |
| `src/restart.rs` | 92.9% | 92 of 99 |
| `src/monitor.rs` | 93.7% | 163 of 174 |
| `src/unseen.rs` | 94.0% | 109 of 116 |
| `src/auth.rs` | 94.6% | 768 of 812 |
| `src/backup.rs` | 94.8% | 164 of 173 |
| `src/audit.rs` | 95.2% | 236 of 248 |
| `src/webhook.rs` | 95.8% | 138 of 144 |
| `src/steps.rs` | 96.1% | 122 of 127 |
| `src/related.rs` | 96.5% | 55 of 57 |
| `src/expiry.rs` | 96.5% | 497 of 515 |
| `src/api.rs` | 96.7% | 1,436 of 1,485 |
| `src/people.rs` | 96.9% | 185 of 191 |
| `src/common_values.rs` | 97.1% | 102 of 105 |
| `src/store.rs` | 97.2% | 210 of 216 |
| `src/investigations.rs` | 97.2% | 772 of 794 |
| `src/remote.rs` | 97.4% | 150 of 154 |
| `src/reminders.rs` | 97.7% | 84 of 86 |
| `src/notify.rs` | 97.7% | 170 of 174 |
| `src/timeline.rs` | 97.8% | 88 of 90 |
| `src/history.rs` | 97.8% | 837 of 856 |
| `src/ioc.rs` | 98.0% | 401 of 409 |
| `src/given.rs` | 98.3% | 59 of 60 |
| `src/templates.rs` | 98.4% | 540 of 549 |
| `src/updates.rs` | 98.4% | 121 of 123 |
| `src/import/report.rs` | 98.5% | 131 of 133 |
| `src/queue.rs` | 98.7% | 149 of 151 |
| `src/checklists.rs` | 98.7% | 154 of 156 |
| `src/admin.rs` | 98.7% | 310 of 314 |
| `src/combined.rs` | 98.8% | 425 of 430 |
| `src/profiles.rs` | 98.9% | 279 of 282 |
| `src/metrics.rs` | 99.0% | 199 of 201 |
| `src/affected.rs` | 99.3% | 151 of 152 |
| `src/lists.rs` | 99.4% | 159 of 160 |
| `src/columns.rs` | 100.0% | 252 of 252 |
| `src/home.rs` | 100.0% | 55 of 55 |
| `src/journal.rs` | 100.0% | 210 of 210 |
| `src/keys.rs` | 100.0% | 29 of 29 |
| `src/kibana.rs` | 100.0% | 118 of 118 |
| `src/links.rs` | 100.0% | 64 of 64 |
| `src/message.rs` | 100.0% | 14 of 14 |
| `src/names.rs` | 100.0% | 52 of 52 |
| `src/pace.rs` | 100.0% | 31 of 31 |
| `src/page.rs` | 100.0% | 30 of 30 |
| `src/preferences.rs` | 100.0% | 62 of 62 |
| `src/repeats.rs` | 100.0% | 38 of 38 |
| `src/sharing.rs` | 100.0% | 28 of 28 |
| `src/signed_in.rs` | 100.0% | 19 of 19 |
| `src/team_links.rs` | 100.0% | 75 of 75 |
| `src/time.rs` | 100.0% | 66 of 66 |
