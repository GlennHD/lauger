# Roadmap

What lauger needs so that a team of 40 or more analysts can rely on it for years.
It is ranked, and split into pieces that can be built separately. Sizes: **S** is up
to about 300 lines with tests, **M** up to 1,000, **L** more.

Fixed limits: no enrichment, searches only ever read from Elasticsearch, and
everything works without internet access or paid services.

## Order

| # | Piece | Size | Needs | Can start |
|---|---|---|---|---|
| 1 | [Safe storage](#1-safe-storage) | M | | now |
| 2 | [Tests on every change](#2-tests-on-every-change) | S | | now |
| 3 | [Audit log](#3-audit-log) | M | | now |
| 4 | [IOC import](#4-ioc-import) | M | | now |
| 5 | [Searched before](#5-searched-before) | L | 1 | after 1 |
| 6 | [Admins and fair limits](#6-admins-and-fair-limits) | M | 3 | after 3 |
| 7 | [Investigations](#7-investigations) | L | 1 | after 1 |
| 8 | [Search only new data](#8-search-only-new-data) | M | 5 | after 5 |
| 9 | [Packaging and monitoring](#9-packaging-and-monitoring) | M | | now |
| 10 | [Backup and expiry](#10-backup-and-expiry) | M | 1, 3, 6 | after 6 |
| 11 | [Notifications](#11-notifications) | M | 1 | after 1 |
| 12 | [API for automation](#12-api-for-automation) | S | 3 | after 3 |
| 13 | [Later](#13-later) | | | |

**Building at the same time.** 1, 2, 3, 4 and 9 barely touch each other. After that,
5, 7 and 11 can go together, and so can 6 and 12 with some care in `src/auth.rs`.
`src/api.rs` and `web/app.js` are where conflicts happen, so each piece gets its own
`src/<piece>.rs` with its own routes, and its own `web/<piece>.js`, as the metrics
page has. The shared files should only gain a line or two.

## Bugs to fix first

Found by using the server against the simulated cluster of 18,000 indices.

| | Bug | Effect | Fix in |
|---|---|---|---|
| B1 | Two servers can use one results folder if their ports differ. | Each overwrites the other's `templates.json`. In a test, a saved template was lost without an error. | 1 |
| B2 | Results files are created readable by every account on the server (mode 644, folder 755). | They hold real log data. | 1 |
| B3 | After a restart, a stopped search reports progress as finished: 6,336 of 6,336 indices, when 17,988 were in scope. | The state and coverage are still right, but the API's numbers mislead and the page can't say how much is left. The "plan" record has the real total. | 1 |
| B4 | The list shows "0" under Matched for searches that failed or have not started. | It looks like nothing was found, though nothing was searched. It should be empty, and partial searches need a mark. | 5 |
| B5 | `GET /health` replies `ok` when the disk is full and every search fails. | A load balancer or monitor sees nothing wrong. | 9 |
| B6 | The list doesn't say when a search was made, and can't be searched by IOC. | Hard to use beyond a few dozen searches. | 5 |
| B7 | Searches that fail in planning, or were never started, vanish on a restart. | Nobody can see that they were tried. | 1 |
| B8 | The empty table heading above the row buttons has no name. | Minor, for screen readers. It was the only finding of an automated check (axe) on four pages, light and dark. | 2 |

With 10,000 small saved searches the server started in 1.8 seconds and used 590 MB of
memory. The list was one 2.5 MB reply without pages. It works, but memory grows with
every search ever made.

## The pieces

### 1. Safe storage

**Problem.** Results files are good storage for searches. Notes, tags, lists and
history need something that can be changed safely, looked up quickly, and moved to a
new version of lauger.

**What the analyst sees.** Nothing new, except that searches that failed in planning
stay listed, and a stopped search says how much is left.

**Design.** Add one SQLite file, `lauger.db`, in the results folder.

- Results files stay the only truth about what was searched and found. The database
  has an index of them, which can be rebuilt, and what people write, which can't.
- SQLite is built into the program, so there is no second service to run.
  PostgreSQL would allow several servers, but one is enough for this load.
- Keep it on a local or block disk (AWS EBS). SQLite
  [advises against network file systems](https://sqlite.org/useovernet.html), so not EFS.
- The database has a version number. A new version of lauger makes a copy, then
  changes the database in one transaction. An older one refuses to open a newer file.
  Kibana works [much the same way](https://www.elastic.co/docs/deploy-manage/upgrade/deployment-or-cluster/saved-object-migrations).
- A lock on the folder makes a second server refuse to start.
- Folders are made with mode 700 and files with 600.
- Move `templates.json` into the database, and keep the old file.

**Files.** New `src/store.rs`. `src/api.rs` (opening), `src/templates.rs`,
`src/journal.rs` and `src/search.rs` (creating files, `cut_off_report`), `Cargo.toml`.

**Test.** Open a database from each older version. Stop the server during a change.
Start a second server. Delete the index and check that it is rebuilt the same.

### 2. Tests on every change

**Problem.** Nothing runs the tests when code reaches main, and several pieces will be
built at once.

**What the analyst sees.** Fewer things that break after an upgrade.

**Design.** GitHub Actions: build, tests and clippy on each push. A browser test on the
simulated cluster that makes a search, reads the results and runs axe in light and dark.
A check of dependencies for known security holes. Each night, more random
failures (`LAUGER_SEEDS`) and `lab/check.py` on a real Elasticsearch.

**Files.** New `.github/workflows/` and `tests/browser/`. `web/app.js` for B8.

**Test.** A branch that breaks a test, and one that breaks a label, must both fail.

### 3. Audit log

**Problem.** Results hold sensitive log data, and everyone sees every search. After an
incident, someone will ask who read or exported what. Today only sign-ins are printed.

**What the analyst sees.** Nothing. Admins get a file, and later a page.

**Design.** One JSON line per action in `audit/<month>.ndjson`, with
[ECS](https://www.elastic.co/docs/reference/ecs) field names, like
[Kibana's audit events](https://www.elastic.co/docs/reference/kibana/kibana-audit-events).

- Covers sign-in and sign-out, refusals, making, starting and stopping searches,
  opening results, exports, and later admin changes.
- Has the user, address, action, search and outcome. Never credentials or events.
- The line is written before results are sent. If it can't be written, results are
  not sent.
- Polling a page counts as opening it once.
- Elastic Agent can collect the file. lauger never writes to Elasticsearch.

**Files.** New `src/audit.rs`. Short calls in `src/api.rs` and `src/auth.rs`.

**Test.** A list of every route and the line it must write, so a new route without one
fails. A full disk must block exports.

### 4. IOC import

**Problem.** IOCs arrive as MISP, STIX or CSV files. Copying values out by hand loses
the source and the expiry date, and invites mistakes.

**What the analyst sees.** Drop a file on the IOC table. A preview shows what was
understood, what was not and why, and which rows are expired. Nothing is left out
without saying so.

**Design.** Files only. lauger does not fetch feeds.

- **CSV:** choose which column is what. lauger guesses first.
- **MISP JSON and CSV:** [`to_ids`](https://circl.lu/doc/misp/automation) marks attributes meant for detection. Others are
  shown, but not selected. The event becomes the comment.
- **STIX 2.1:** read patterns that compare one value, or several with OR. Refuse the
  rest by name, because half of an AND is a different IOC. Show revoked and expired
  indicators, not selected.
- Limit the size of a file, and how deep it nests.

**Files.** New `src/import.rs` and `web/import.js`. One route, and the types
in `src/ioc.rs`.

**Test.** Sample files for each format, made by hand. Every IOC in a file must end up
in the table or in the list of problems.

### 5. Searched before

**Problem.** Forty analysts get the same report and search for the same IOCs, over the
same frozen data. This is the most expensive waste left, and nobody can answer
"have we looked for this?"

**What the analyst sees.** While filling in the table: "Searched by bob on 3 May,
1 Jan to 1 May, 12 of 40 data streams, complete". A page for each IOC lists every
search of it. The list of searches has dates, pages, and finds IOCs.

**Design.** Index each IOC with its search, target, range, fields, filters and coverage.
TheHive shows where else an [observable was seen](https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/observables/about-observables/)
in a similar way, but does not track coverage, which matters most here.

- Never call an IOC clean. Say what was searched, and what was not.
- A search with filters, other fields or partial coverage is shown as such, and never
  counts as covering the data.
- Everyone sees that a search was made. Matches need `Server::check_access`, and
  someone without access is told that they are hidden, not that there are none.
- It only informs. Skipping data because a colleague searched it is not
  safe: they may have had less access, and events may have arrived since.
- Keep reports on disk instead of in memory, now that the index has the summary.

**Files.** New `src/history.rs` and `web/history.js`. `src/api.rs` (list),
`web/app.js` (list, and one line for each IOC).

**Test.** Compare with a simple scan of all results files, for random searches. Two
users with different access. 50,000 searches in under a second.

### 6. Admins and fair limits

**Problem.** Only the owner can stop a search. If they are on holiday, a heavy one can
only be stopped by restarting the server for everyone. The queue is fair to each
search, not each analyst, so ten searches get ten shares. And owners are named by realm,
so moving to single sign-on cuts people off from their own searches.

**What the analyst sees.** "3 of your 5 searches are running, 2 are waiting." Admins get
a page with running searches, their load, and settings.

**Design.**

- An admin is whoever has a chosen Elasticsearch role (`--admin-role`). lauger
  still keeps no user list. API keys are never admins, because Elasticsearch doesn't
  list their roles.
- Admins can stop any search, pause new ones, set limits and link an old user name to a
  new one. **They can't see results they have no access to.**
- Share the queue by analyst first, then by search. Limit searches running for each
  analyst, and allow frozen data only at set hours if wanted.
- **Carry on for someone else** makes a new search for what is missing, with the new
  analyst's access, linked to the old one.

**Files.** `src/queue.rs`, `src/auth.rs`, new `src/admin.rs` and `web/admin.js`.

**Test.** One analyst with 20 searches and one with a single search get equal turns. An
admin without access to the data is refused its events.

### 7. Investigations

**Problem.** One incident takes many searches by several people, over weeks. Links
and conclusions end up in chat, and are gone when someone leaves.

**What the analyst sees.** A page for each investigation: its searches, one table of
all IOCs with combined coverage, notes, tags, who is on it, and open or closed. It
exports as one report with what was and wasn't searched.

**Design.** Small on purpose. lauger holds the searching, and a link points to
the case in a tool made for that, such as
[Elastic Security](https://www.elastic.co/docs/explore-analyze/cases/create-cases) or TheHive.

- Notes are plain text, with their author and time. Edits keep the earlier text.
- Everyone can read and add. Opening one never shows matches from a search that the
  analyst can't read, and the page says that some are hidden.
- Analysts can mark a match as expected or suspicious, with a reason.
- Two people changing the same thing get a warning, not a lost change.

**Files.** New `src/investigations.rs` and `web/investigations.js`. One button on
the page of a search.

**Test.** Two people editing at once. Hidden matches must not show in counts, tables or
exports. Combined coverage compared with the simulated cluster.

### 8. Search only new data

**Problem.** Checking the same IOCs again next month searches all the old data again.

**What the analyst sees.** **Search new data** on a finished search. The new one
starts where the last ended, and the page shows both ranges together.

**Design.** A new search, linked to the old one, with its IOCs, fields and filters.

- Events can arrive late, with an `@timestamp` in the range already searched. So start
  3 days before the old end by default, adjustable, and say that events later than that
  are missed.
- Gaps in the old search are offered too, and stay gaps until they are searched.
- Overlapping events count once, by index and id. Where saved events are capped, show
  the two counts apart instead of adding them.
- Indices that data streams gained since are included.

**Files.** `src/api.rs`, `src/journal.rs` (a link in the first record), `web/app.js`.

**Test.** On the simulated cluster, add events between the searches, some late. The
combined claim must never cover more than what was read.

### 9. Packaging and monitoring

**Problem.** There is no supported way to install, upgrade or watch lauger.

**What the analyst sees.** It stays up. After a restart, a notice lists their stopped
searches with one button to carry on with all of them.

**Design.**

- A container image without root, with a read-only file system and one volume. Also a
  plain Linux program with a systemd unit for EC2. Both install without internet.
- An example for AWS: a load balancer, one server and an encrypted EBS volume.
- For Kubernetes, exactly one replica that stops before the new one starts, because
  the folder is locked. A Helm chart can wait.
- `/health` says that the program runs. A new `/ready` also checks the disk and
  the database. If Elasticsearch is down, say so there but stay ready, or a load
  balancer would take the page away too.
- Counters in Prometheus' text format on a separate address: requests by tier, errors,
  time spent waiting, running searches, free disk space.
- On a stop signal, take no new work and finish writing.
- Refuse new searches when the disk is nearly full.

**Files.** New `Dockerfile`, `deploy/`, `src/monitor.rs`. `src/main.rs`, and `serve` in
`src/api.rs`.

**Test.** Build the image and run a search in it. Stop it during one, upgrade, carry on,
and compare with a search that was never stopped. Fill the disk.

### 10. Backup and expiry

**Problem.** Results files hold copies of log data and grow forever. Some of it may
have to be deleted by a certain date, and none of it is backed up.

**What the analyst sees.** "Events are deleted on 3 May 2027" on a search, and a way to
keep one longer with a reason.

**Design.**

- `lauger backup <folder>` makes a consistent copy while the server runs, and
  `lauger restore` checks one before using it. Snapshots of the disk also work.
- Delete events first, and keep the record of what was searched. Otherwise
  "searched before" forgets. Whether matches and counts stay is a setting.
- Off until an admin turns it on, and only after a preview of what it would delete.
  OpenCTI [does the same](https://filigran.io/docs/opencti/configure/retention/).
- Investigations that are open, or marked to keep, are never touched. Each deletion
  goes in the audit log.

**Files.** New `src/retention.rs` and `src/backup.rs`. `src/journal.rs` and
`src/search.rs`, which must know that events were deleted, `src/main.rs`.

**Test.** Restore a backup taken during heavy use. After expiry, coverage is unchanged,
and the page says that events were deleted, never that there were none.

### 11. Notifications

**Problem.** Searches over frozen data take hours, and analysts keep checking.

**What the analyst sees.** A bell with finished, failed and first-match messages, and
the state in the tab's title. They can follow a colleague's search.

**Design.** In the page first. After that, one webhook set by an admin, to an
address inside the network. It sends the search's link and state only, because whoever
reads the channel may not have access to the data. Partial is never worded as done.

**Files.** New `src/notify.rs` and `web/notify.js`. One call where a search ends.

**Test.** A webhook that hangs must not slow a search. Someone without access gets no
message about a match.

### 12. API for automation

**Problem.** Scripts and SOAR tools have to sign in like a browser and keep a cookie.

**What the analyst sees.** An example in `API.md` that runs a search from a script.

**Design.** Accept `Authorization: ApiKey ...` on each request, checked with
Elasticsearch and remembered for a few minutes. Add `/api/v1/`, and promise not to
break it. An optional key on `POST /searches` keeps a repeated request from making two.
Automated searches still need a choice for frozen data.

**Files.** `src/auth.rs`, `src/api.rs`, `API.md`.

**Test.** A revoked key stops working within the time promised. Requests from other
websites are still refused.

### 13. Later

- **More IOC types:** URLs, email addresses, file names. Wait for searching each index
  by its own fields, which is being built.
- **Shared IOC lists** with versions, so that a search says which one it used.
- **Scheduled searches.** These need stored credentials. See the decisions below.
- **Other clusters** (`other:logs-*`). Coverage must also count a cluster that did not
  answer. Elasticsearch can leave one out without an error.
- **Known-harmless values:** warn before searching for `8.8.8.8` or a private range, from
  a list the team keeps.
- **Accessibility:** beyond the automated check in 2, try each new page with only a
  keyboard and with a screen reader, and offer local time next to UTC.

## Decisions

Each has a default, so nothing waits for an answer.

| Decision | Who | Until then |
|---|---|---|
| How long to keep events, results and the audit log | Team lead, legal | Keep everything |
| Which Elasticsearch role makes someone a lauger admin | Elastic admins | No admins |
| Whether everyone may read notes in investigations | Team lead | Yes, as with searches |
| How many requests may run at once, and when frozen data may be searched | Elastic admins | 8 requests, at most half on frozen, at any hour |
| Whether lauger may hold a key for scheduled searches | Team lead, Elastic admins | No: the page shows what is due, and an analyst starts it |
| Where messages may be sent | Team lead | Only in the page |
| Whether other clusters must be searched | Team lead | No |
| How late events can arrive | Elastic admins | 3 days |

## What this is based on

The server and page were used against the simulated cluster (`src/sim.rs`), with 10,000
made-up saved searches, two servers in one folder, a restart during a search and a full
disk. The real cluster in `lab/` was not run for this, so nothing here says how fast
Elasticsearch is. Comparisons come from the current documentation of Kibana, Elastic
Security, MISP, OpenCTI and TheHive.
