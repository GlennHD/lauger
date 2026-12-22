# Roadmap

What lauger needs so that a team of 40 or more analysts can rely on it for years.
It is ranked, and split into pieces that can be built separately. Sizes: **S** is up
to about 300 lines with tests, **M** up to 1,000, **L** more.

Fixed limits: no enrichment, searches only ever read from Elasticsearch, and
everything works without internet access or paid services.

## Order

| # | Piece | Size | Needs | Can start |
|---|---|---|---|---|
| 6 | [Admins and fair limits](#6-admins-and-fair-limits) | S | | now |
| 7 | [Investigations](#7-investigations) | L | | now |
| 9 | [Packaging and monitoring](#9-packaging-and-monitoring) | M | | now |
| 10 | [Expiry](#10-expiry) | M | | now |
| 11 | [Notifications](#11-notifications) | M | | now |
| 12 | [API for automation](#12-api-for-automation) | S | | now |
| 13 | [Later](#13-later) | | | |

**Building at the same time.** 7, 8 and 11 can go together, and so can 6 and 12 with some care in `src/auth.rs`.
`src/api.rs` and `web/app.js` are where conflicts happen, so each piece gets its own
`src/<piece>.rs` with its own routes, and its own `web/<piece>.js`, as the metrics
page has. The shared files should only gain a line or two.

## Known limits

With 30,000 made-up saved searches (964 MB) the server starts in 0.1 seconds and uses 60 MB
of memory. The first start after an upgrade reads every file, which took a minute. The
metrics took up to 0.4 seconds, and grow with the number of searches.

## The pieces

### 6. Admins and fair limits

Admins, their page, fair turns and limits are done (`src/admin.rs`). Left to do:

- **Carry on for someone else** makes a new search for what is missing, with the new
  analyst's access, linked to the old one. Until then, **Change and search again** starts
  from the beginning.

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
- `/health` says that the program runs, and `/ready` that the disk can be written.
  `/ready` must also check the database. If Elasticsearch is down, say so there but stay ready, or a load
  balancer would take the page away too.
- Counters in Prometheus' text format on a separate address: requests by tier, errors,
  time spent waiting, running searches, free disk space.
- On a stop signal, take no new work and finish writing.
- Refuse new searches when the disk is nearly full.

**Files.** New `Dockerfile`, `deploy/`, `src/monitor.rs`. `src/main.rs`, and `serve` in
`src/api.rs`.

**Test.** Build the image and run a search in it. Stop it during one, upgrade, carry on,
and compare with a search that was never stopped. Fill the disk.

### 10. Expiry

**Problem.** Results files hold copies of log data and grow forever. Some of it may
have to be deleted by a certain date.

**What the analyst sees.** "Events are deleted on 3 May 2027" on a search, and a way to
keep one longer with a reason.

**Design.**

- Delete events first, and keep the record of what was searched. Otherwise
  "searched before" forgets. Whether matches and counts stay is a setting.
- Off until an admin turns it on, and only after a preview of what it would delete.
  OpenCTI [does the same](https://filigran.io/docs/opencti/configure/retention/).
- Investigations that are open, or marked to keep, are never touched. Each deletion
  goes in the audit log.

**Files.** New `src/retention.rs`. `src/journal.rs` and
`src/search.rs`, which must know that events were deleted, `src/main.rs`.

**Test.** After expiry, coverage is unchanged,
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

- **Nightly checks:** more random failures (`LAUGER_SEEDS`) and `lab/check.py` on a real
  Elasticsearch. The checks on each push don't run these, to keep them short.
- **More IOC types:** URLs, email addresses, file names. Wait for searching each index
  by its own fields, which it now does.
- **Shared IOC lists** with versions, so that a search says which one it used.
- **Scheduled searches.** These need credentials that work while nobody is signed in. See
  [the options](#options-for-scheduled-searches).
- **Results of an earlier search for other IOCs.** Searching again needs the same IOCs. With
  one more in the list, only that one would have to be searched in old data.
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
| Which Elasticsearch role makes someone a lauger admin (`--admin-role`) | Elastic admins | No admins |
| Whether everyone may read notes in investigations | Team lead | Yes, as with searches |
| How many requests may run at once, and when frozen data may be searched | Elastic admins | 8 requests, at most half on frozen, at any hour. Admins can set hours on their page |
| Whether lauger may hold a key for [scheduled searches](#options-for-scheduled-searches) | Team lead, Elastic admins | No: an analyst uses **Search new data** |
| Where messages may be sent | Team lead | Only in the page |
| Whether other clusters must be searched | Team lead | No |

### Options for scheduled searches

A search that starts by itself needs access to the data while nobody is signed in. Now
lauger only has credentials in memory, so someone who steals its disk or a backup gets
results, but no way into Elasticsearch. Every option but the first gives that up.

| Option | What it gives | What it costs |
|---|---|---|
| **1. Remind, don't run** | An analyst chooses "every week". The page shows what is due, and one click runs it with **Search new data**. | No stored credentials. Someone has to click, so nothing runs in a holiday. |
| **2. One key for lauger** | The Elastic admins make a read-only API key for scheduled searches. It comes from the server's environment or a secret store, not from lauger's database. | Whoever takes over the server can read all that the key can, until it is revoked. Elasticsearch's audit log shows the key, not the person. lauger must check that whoever made the schedule may read the data, or the key becomes a way around access rules. |
| **3. A key for each analyst** | lauger makes an API key as the analyst, with read access to only the data in that schedule and an end date. | Many keys to protect, encrypted on disk with a secret that is kept elsewhere. A key keeps the access that the analyst had when it was made, also after they change jobs or leave, until it ends or is revoked. Analysts need `manage_own_api_key`. |
| **4. Store passwords or refresh tokens** | Nothing that 3 does not do better. | A stolen password works everywhere. Don't. |

**Advice:** build 1 first. It is small, and since only new data is read, a click a week costs
little. If searches must run unattended, choose 2 with a key limited to the data streams
that scheduled searches need, and let only [admins](README.md#admins-and-limits) make
schedules. That is one key to watch and to replace. Choose 3 only if analysts have very
different access.

## What this is based on

The server and page were used against the simulated cluster (`src/sim.rs`), with 10,000
made-up saved searches, two servers in one folder, a restart during a search and a full
disk. The real cluster in `lab/` was not run for this, so nothing here says how fast
Elasticsearch is. Comparisons come from the current documentation of Kibana, Elastic
Security, MISP, OpenCTI and TheHive.
