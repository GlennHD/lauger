# Roadmap

What lauger needs so that a team of 40 or more analysts can rely on it for years.
It is ranked, and split into pieces that can be built separately. Sizes: **S** is up
to about 300 lines with tests, **M** up to 1,000, **L** more.

Fixed limits: no enrichment, searches only ever read from Elasticsearch, and
everything works without internet access or paid services.

## Done

Plan, search and resume. The web page and its API, sign-in and single sign-on. Different
fields in each index, checks on real hot to frozen data. The audit log, the database and
backups. Import from CSV, MISP and STIX. Who searched for an IOC before, searching only
new data, carrying on a colleague's search, investigations. Admins, fair limits and
metrics. Automated checks, a container image and a guide for AWS.

## Order

Most useful first. A team can start using lauger before any of these are built.

| # | Piece | Size | Needs | Can start |
|---|---|---|---|---|
| 11 | [Notifications in the page](#11-notifications) | S | | now |
| 10 | [Expiry](#10-expiry) | M | | now |
| 12 | [API for automation](#12-api-for-automation) | S | | now |
| 14 | [A simpler search page](#14-a-simpler-search-page) | S | 11 | after 11 |
| 11 | [Notifications by webhook](#11-notifications) | S | 11 in the page | after 11 |
| 13 | [Later](#13-later) | | | |

**Building at the same time.** The first three can go together: 11 is mostly new files, 10 is in
the results files, and 12 is in `src/auth.rs`. Then the next two can go together. 14 waits
for 11 because both change the buttons of a search.

`src/api.rs` and `web/app.js` are where conflicts happen, so each piece gets its own
`src/<piece>.rs` with its own routes, and its own `web/<piece>.js`, as the metrics
page has. The shared files should only gain a line or two.

## Known limits

With 30,000 made-up saved searches (964 MB) the server starts in 0.1 seconds and uses 60 MB
of memory. The first start after an upgrade reads every file, which took a minute. The
metrics took up to 0.4 seconds, and grow with the number of searches.

## The pieces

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

**Design.** In the page first, which is enough for a team to start with. After that, one webhook set by an admin, to an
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

### 14. A simpler search page

**Problem.** The page grew quickly, and using it for a day as an analyst, a team lead and an
admin showed parts that overlap.

**What the analyst sees.**

- One **Search again** button instead of three that sound alike: **Search new data**,
  **Change and search again** and **Search what is missing**. It offers what makes sense for
  that search, and says what each choice reads again.
- A warning, before searching, for IOCs that would match nearly everything, such as `8.8.8.8`,
  a private range or the team's own domain. Admins keep the list. The analyst can search
  anyway.
- In the audit log, one line for opening an investigation instead of two, and the
  same user names as on other pages, with the realm only where two are alike.

**Files.** `web/app.js`, `web/audit.js`, `src/audit.rs`. New `src/harmless.rs` with a step in
`src/store.rs`.

**Test.** Every state of a search offers only choices that work. An IOC on the
list is still searched and reported like any other.

### 13. Later

- **Nightly checks:** more random failures (`LAUGER_SEEDS`) and `lab/check.py` on a real
  Elasticsearch. The checks on each push don't run these, to keep them short.
- **More IOC types:** URLs, email addresses, file names. Wait for searching each index
  by its own fields, which it now does.
- **More ways to write a value:** domains with a dot at the end, and IPv4 addresses as
  `::ffff:198.51.100.7` in text fields. The README lists these as not found.
- **Shared IOC lists** with versions, so that a search says which one it used.
- **Scheduled searches.** These need credentials that work while nobody is signed in. See
  [the options](#options-for-scheduled-searches).
- **Results of an earlier search for other IOCs.** Searching again needs the same IOCs. With
  one more in the list, only that one would have to be searched in old data.
- **Other clusters** (`other:logs-*`). Coverage must also count a cluster that did not
  answer. Elasticsearch can leave one out without an error.
- **Accessibility:** beyond the automated check, try each new page with only a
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
disk. Later they were used for a day's work as an analyst, a team lead and an admin on
the real Elasticsearch in `lab/`. That one is small, so nothing here says how fast a
large one is. Comparisons come from the current documentation of Kibana, Elastic
Security, MISP, OpenCTI and TheHive.
