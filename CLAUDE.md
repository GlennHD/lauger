# lauger

lauger ("log auger") is a Rust command line tool for IOC searches in
Elasticsearch over long time ranges. It sits beside Kibana, where analysts
otherwise split long ranges into many separate queries. Enrichment is out of scope.

## Rules

- Elasticsearch is read-only. Get approval before anything that changes it.
- Never present partial results as complete. If a request times out, a shard
  fails or an index is not searched, say the result is incomplete and exit
  with an error.
- Never report "no match" for data that was not searched.
- Get time ranges from `@timestamp`, never from index names.
- Support both data streams and standalone indices.
- Never print or commit `.env` or the API key. Use the lab key only.
- Keep code simple.

## Build and run

`.env` in the project root must set `ELASTIC_URL` and `ELASTIC_API_KEY`.

    cargo build
    cargo test
    cargo clippy --all-targets -- -D warnings
    cargo fmt
    cargo run --bin lauger -- plan logs-lauger.fake-default --last 365d
    cargo run --bin lauger -- plan "lauger-fakedata-*" --last 365d
    cargo run --bin lauger -- search logs-lauger.fake-default --iocs iocs.txt --last 365d
    cargo run --bin lauger -- search --again results.ndjson
    cargo run --bin lauger -- import report.json --out iocs.txt
    cargo run --bin lauger -- search --template Firewall --iocs iocs.txt --last 365d
    cargo run --bin lauger -- serve
    cargo run --bin lauger -- serve --sign-in

GitHub runs `.github/workflows/checks.yml` on main and on pull requests only, to save
minutes, and skips `test` for changes to documentation alone, so run the same locally before merging into main: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` and `npm test` in
`tests/browser/`. Dependencies are checked for known holes when `Cargo.toml` or
`Cargo.lock` change. Fix a test that fails now and then; don't retry it or give it more
time.

Each target holds 36,000 test events, in 26 and 180 indices.
`lauger-planted-iocs` holds a few planted domains and hashes.

## Good to know

- Use the terms in `GLOSSARY.md` in code, output and saved files.
- ILM renames indices when they reach cold (`restored-`) and frozen
  (`partial-`). The old name stays as an alias for standalone indices.
- `plan` looks up indices in small groups, then lists them again and looks up
  whatever ILM renamed or created meanwhile. An index that can't be looked up is
  set apart, and a search reports it as not searched.
- `plan` must not read events, because frozen data is expensive to read. Counts
  and the first and last time come from what Elasticsearch already knows. Adding a
  query or a parent aggregation to the min and max makes it read every event.
- Event counts and times cover only events inside `--last`.
- Sizes are for the whole index (primary shards) and use
  `total_data_set_size_in_bytes`, because frozen indices report almost no
  local store size.
- Events without an `@timestamp` cannot match a time range, so `plan` does not
  count them.

- Data on another cluster (`east:logs-*`, `src/remote.rs`) says less: no settings, mappings or sizes. Elasticsearch leaves out a
  cluster that it can't reach without an error, so every reply goes through `remote::skipped`. Take names apart with
  `remote::split`, and never test them for `.ds-` or `partial-` directly. Nobody but the owner can read matches from
  there, because privileges here say nothing about it, unless admins share them (`src/sharing.rs`).
  `remote::states` asks which clusters can be reached, only for the admin page: a search never relies on it.
- `src/pace.rs` guesses when a running search ends, by tier. It is only a hint, and changes no result.
- `src/quiet.rs` finds data without events for more than a day, from the first and last event of each index. It is
  only a hint, and changes no result.
- `src/nodes.rs` counts which nodes hold the shards that answered or failed. Also only a hint. It must cost no request
  unless something failed, and never say that a node answered, because Elasticsearch doesn't say which copy did.

- `search` searches one index at a time (`--parallel` raises this) and halves any
  time slice that times out. Anything it cannot search becomes a gap, and an
  IOC with a gap is "partial", never "no match". Indices where an IOC type's
  fields are unmapped are only counted, unless they are unmapped everywhere.
- Fields come from the mapping of each index (`src/fields.rs`), never from a fixed
  list. Build queries from the types an index has: `regexp` on an `ip` field, for
  example, is an error. An IOC that no field can match needs no clause, because an
  empty query matches every event.
- Email addresses and file names (`Kind::Email`, `Kind::Filename`) can hold characters that mean something in a
  pattern, so put them through `ioc::escape`. Only fields for the name alone are searched, not paths. The page
  shows the two types only once they are asked for (`typesInUse`), because most searches have none.
- An event can hold values that no search finds (`src/unseen.rs`). Elasticsearch lists
  values it ignored in `_ignored`, and `dynamic: false` or `enabled: false` leaves out
  whole fields. Field lookups say which indices to check, so the others cost nothing.
- Elasticsearch needs about 0.4 MB of memory for each domain and field, on each shard.
  `search_piece` looks for fewer IOCs at once if there are many fields, or if a search
  was too heavy. Runtime fields refuse `case_insensitive` patterns.
- `search` remembers how large a request each tier can manage (`Manageable`), and tries
  larger ones now and then, because smaller slices are not faster for domains. If even the
  smallest slice times out, it stops cutting up its neighbours, or one stuck index could
  take days.
- The results file lists the indices in scope ("plan" record), so a resumed search
  can tell if one was deleted before it was searched.
- If ILM moves an index to a tier that the analyst excluded, it is left alone.
- After ILM renames an index of a data stream, someone who can only read the stream
  gets 403 for the old name, not 404.
- Looking below a domain (`*.bad.example`) makes Elasticsearch read every distinct value in
  the index, however short the time slice. So `any_of` puts all domains in one
  pattern, and `narrow` halves the list to find which ones matched.
- If shards fail, `search` asks each shard on its own and keeps what works.
  Requests to a busy or unreachable cluster are retried with growing waits, and
  what still fails is tried once more at the end.
- The results file is also a journal (`src/journal.rs`). `search --resume <file>`
  keeps the same scope, skips finished work and searches what is missing.
- `search` searches cheaper tiers first and asks before frozen (`--confirm` changes
  which tiers). Tiers left out are reported as excluded.
- `search` covers events that were indexed when it started.
- `serve` runs the web page and the API in `API.md`. It refuses to listen beyond
  this computer without `--sign-in` and HTTPS, its own or a proxy's. Each search is a task (`src/api.rs`) around the same code
  as `search`, and all of them share one limit on requests (`src/queue.rs`),
  by analyst first, then by search.
- The page for admins has tabs (`ADMIN_TABS` in `web/admin.js`): put anything new in the one where it belongs. Their message for
  everyone (`src/message.rs`) comes with the notifications.
- Admins (`src/admin.rs`) have the Elasticsearch role in `--admin-role`. Their requests go in
  `admin::router`, which refuses others. Being an admin must never replace `check_access`. A
  started search is `waiting` until `admin::begin_waiting` gives it a turn, so call
  that whenever one starts or ends.
- Searches can have a name (`src/names.rs`), which is only for people: it is in the database, not in the results file,
  and nothing may depend on it. `searchName` and `searchHint` in `web/app.js` say what to show without one.
- `search::mark_left_out` tells tiers that were left out by choice (`left_out`) from everything else that is
  missing. The page then says "completed" and "no match" (`stateText`, `resultText`), and must always show `tierMarks`
  next to that. Anything else that is missing is "partial". `partial` in the API stays.
- Text on the page is short: one idea per line, no sentence that repeats what is shown. `plainError` in
  `web/app.js` puts Elasticsearch's errors in plain words and keeps the original one click away.
- The menu at the top right has the links that admins set (`src/team_links.rs`, `web/team-links.js`). Everyone can
  click them, so only `http` and `https` addresses may be saved. The top bar is full: put what isn't a page for all in the menu.
- **Open in Kibana** (`src/kibana.rs`, `web/kibana.js`) only makes a link, and lauger never contacts Kibana. The link goes through
  Kibana's `/app/r`, with everything as compressed JSON: never put an IOC into an address or a query as text.
- The home page (`src/home.rs`, `web/home.js`) is "#/", and a new search is "#/new". It gets everything in one request, from
  the same functions as the lists, so the access rules are the same. A search in "found" says that it matched, so it is only
  there for whoever can read it, and the page never says that some are missing.
- User names change, and admins can link old ones to new ones (`src/links.rs`). Ask
  `Analyst::owns` whether a search is theirs, `Analyst::trusts` whether they may start it,
  and `Analyst::can_read` whether they may see results. Never compare owners directly.
- `can_read` only knows what `Analyst::learn` asked before. Owners are asked about too,
  because they can lose access. The "plan" record has the data that Elasticsearch didn't
  call readable when it was searched ("unconfirmed"), where that can't be noticed.
- A results file can end anywhere, also between events and the record that says where
  they are from. So the access check counts every index in its plans.
- With `--sign-in` (`src/auth.rs`), analysts use their own Elasticsearch access and
  lauger searches as them. Credentials and sessions are only in memory: never
  write them to disk, logs or errors. Each search has an owner in its results file.
- Everyone sees every search, but anything that returns matches or events must call
  `Server::check_access` first, and anything that changes a search `Server::find_own`.
- Elasticsearch doesn't say when a role hides documents or fields. `auth::limited` finds out
  before each search, and such an index gets a gap ("limited by a role"), though it is searched.
- Whatever returns results or changes something is written to the audit log first
  (`src/audit.rs`, `AUDIT.md`), and must not happen if that fails. Never put
  credentials or anything from an event in it. A test lists every request and what
  it writes, so a new request needs a line there.
- Scripts send an API key with each request (`src/keys.rs`), and each key is an owner of its
  own. Limits count by `Analyst::user`, so more keys give nobody a larger share. What is in
  `api::stable` is also `/api/v1/`, which API.md promises to keep: never rename or remove
  a field there. `src/repeats.rs` keeps a repeated request from making a second search.
- Single sign-on (`src/sso.rs`) goes through Elasticsearch's SAML and OpenID Connect
  APIs. A session and its searches share one `Token`, because refresh tokens work once.
- `README.md` gets a new person to a first search, `docs/analysts.md` is for analysts and
  `docs/server.md` for whoever runs the server. Say each thing in one of them, and change them, with
  their pictures, when the page or an option changes. `docs/record/record.mjs` makes every picture, light
  and dark, from the real program and `src/demo.rs`. Never add one with real data.
- `checks.yml` also measures how much of the Rust code the tests run (`.github/coverage.py`), and keeps it on the
  `coverage` branch, which only GitHub Actions writes. Nothing goes to another service.
- `deploy/` and `Dockerfile` are how teams install it. Counters (`src/monitor.rs`) never
  name an IOC, index, search or analyst. `src/restart.rs` stops cleanly and lists what a
  restart cut off.
- In `checks.yml`, `rust` and `browser` run side by side, and `test` says whether both passed. Main skips them only if
  exactly the same files (git's tree hash) passed in the pull request that was merged, from a branch of this repository.
  Never trust a run from a fork for that: it can change the workflow. `build` starts right away, but `release` waits for `test`.
- Main can require the checks `test` and `updates`, so they must report on every pull request: never rename those jobs or
  give their `pull_request` a `paths` filter. `dependencies` has one, so it can't be required.
- After a push to main passes, `checks.yml` publishes a build, and the hosted VM installs it by
  itself (`deploy/lauger-update`, `deploy/gcp.md`). So whatever reaches main reaches people. The updater needs
  `--version`, `backup`, `/ready` and these counters: `build_info`, `active_searches` and `unused_seconds`. It
  never updates itself or `lauger.service`, so a build must work with the old ones, also with no `settings` in its state. `tests/updates/test.py` tries it.
- **Check for updates** only changes `look` in `updates.json`: the updater checks when that file changes, and ignores what it doesn't know.
- Admins choose when updates happen (`src/updates.rs`, `web/updates.js`), never what is installed. lauger writes
  `updates.json`, and the updater, which is root, trusts nothing in it (`read_wishes`). Never let lauger or the page reach
  `/etc/lauger-update` or the token. `gcp-setup.sh` keeps options that were added to the service by hand.
- Results files in `searches/` are the only truth about what was searched and found. A
  finished one ends with a "report" record; one without it was cut off and can be
  resumed. The file exists from the moment a search is made, and a "failed" record
  says why it failed.
- What the team writes or sets is in one SQLite database, `lauger.db` (`src/store.rs`).
  To add tables, add a step to the end of `STEPS`. Never change a step that is in
  main. Don't keep anything there about coverage that the results files can't confirm.
- `src/reuse.rs` decides what a repeated search (`--again`, "Search up to now") can take from
  the earlier one, which `earlier` in its first record names. An index counts as unchanged by
  its write numbers (`seq_no`), never by its dates. If in doubt, search it again. Copied
  records have `reused` or `partly_reused`. The earlier search can be a colleague's, so
  `Server::earlier` checks the access each time. If a change to lauger makes it find other
  events or fields, raise `SEARCHES_LIKE`, or old results hide what it would find now. The
  comment there says what else to do, so that "no match" from before isn't trusted either:
  `search::mark_outdated` and `history::indices` turn it into "partial".
- `src/history.rs` indexes the results files in the database: who searched for each IOC, and
  what that covered. `catch_up` reads new and changed files when the server starts, and
  `Server::remember` when a search is made or ends. Never write there what a file doesn't
  confirm. To change its tables, add a step that also sets `modified` to -1, so that every
  file is read again. `history::indices` says what became of every index in a file.
- `Server.searches` holds only searches that are running or planned, or were used in the last
  minutes. Call `Server::open_search` before `find`, and ask `src/history.rs` for
  anything about all searches.
- Notifications (`src/notify.rs`, `web/notify.js`) keep one line for each search: its last
  news. What else they say comes from `Server::summaries`, like the list of searches, so
  the access rules are the same. A match is left out for whoever can't read the data. What
  the page asks by itself must not keep a session open (`BY_ITSELF` in `src/auth.rs`).
- What a colleague gave someone in an investigation (`src/given.rs`) comes with the notifications too. It keeps no text, and only
  says what still holds.
- Reminders (`src/reminders.rs`, `web/reminders.js`) only say on the home page that it is time to search again. Nothing may start
  by itself, because lauger keeps no credentials. `again` moves a reminder to the new search.
- Expiry (`src/expiry.rs`, `web/expiry.js`) removes saved events from results files, and
  nothing else: counts and coverage stay, and "searched" records say how many events were
  removed. It is off until an admin has seen a preview. Age counts from when lauger read an event
  from Elasticsearch, so copied records have `read`. Anything new that saves events, or
  shows that there are none, must know about `events_removed`.
- Messages to a channel (`src/webhook.rs`) never say whether something matched. Their address
  is a secret: never put it, or an error that can hold it, in a reply, the audit log or the
  output. They only go to a site from `--webhook-site`, without following redirects.
- Times on the page go through `clock`, `day` or `minute` with `zoneName()` next to them, or `zoned` for the heading of a
  column (`web/preferences.js`). `utc` and `utcDay` are for what must be in UTC whoever looks. The server only knows UTC.
- An investigation (`src/investigations.rs`, `web/investigations.js`) only stores what people
  write, and which searches are in it. `src/combined.rs` works out what these covered
  together, from their results files, each time. An IOC is only "no match" if they
  covered every index and time that any of them had for it, with the same filters and
  fields. If only events after some time are missing, it is "no match until" that time, which
  must always be shown with it. Any search that is hidden, running or lost makes it partial. `src/scale.rs`
  compares this with what the simulated cluster knows. `src/report.rs` writes the report.
- `src/affected.rs` (`web/affected.js`) lists the computers, users and addresses in saved events. Not every event is saved, so
  `complete` must be false whenever one could be missing. The summary for a ticket is there too, and says what the page says.
- The magnifier next to a value of an event begins a new search (`iocTypeOf` in `web/affected.js` says which values can be IOCs).
- `src/signed_in.rs` lets admins see and end sessions. Only Elasticsearch can keep someone from signing in again.
- `src/related.rs` finds other investigations with the same IOCs. Never let it say, or sort by, whether they matched.
- Edits in an investigation send the `version` they started from. If that is old, the
  reply is 409 with the `current` one, and nothing is saved.
- Only one server can use a results folder. Make files with `store::create_new` and
  folders with `store::create_dir`, so that other accounts can't read them.
- A template (`src/templates.rs`, `web/templates.js`) is for one type of IOC (`Class`) in one kind of log: its data and
  fields, and nothing that belongs to a single search. `combine` puts several together and must never search less
  than each would alone. `combineTemplates` in the page does the same, and the browser test compares them. A search
  keeps its own data and fields, so nothing may look them up in a template later.
- So each type can have its own data: `Scope.targets`, where empty means that all of `target` is for every type. The
  "plan" record says which indices are only for some types (`only_for`). A type without any data is "not chosen": it is
  not searched, has no gaps and must never be "no match", and everything that shows a search must say so.
- `coverageView` in `web/templates.js` is the one table that shows what data and fields cover, and changes them: on the
  page of a template, in its editor and in the fields of a search.
- `smartTable` in `web/table.js` makes tables that filter and sort by their headings. What is chosen is in the address
  (`#/searches?state=partial&sort=name`), so links to a filtered list work. `src/columns.rs` does it for searches, over all
  of them. A filter or order that depends on what was found must use `Seen`, or being listed would tell of a match.
- Owners can delete a search (`src/deletion.rs`), or several one by one, but not while it runs, is in an investigation or is kept. The results
  file goes last, after the audit log and everything in the database. A new table with something about a search
  needs a line in `TABLES` there.
- An IOC that would find a very common value (`src/common_values.rs`, `web/common-values.js`)
  gets a warning, and never anything else: it must be searched and reported like any other.
- `waysToSearchAgain` in `web/app.js` decides what **Search again** offers. The browser test
  has every state in it.
- Admins choose who sees and changes the work of others (`src/sharing.rs`, `web/sharing.js`). `Analyst` has the rules, so ask them each
  time and keep no answer. The defaults are how it was before, and apply where there are no admins.
- Lists of IOCs (`src/lists.rs`, `web/lists.js`) only fill in the form. A search has its own copy, so nothing may look its
  IOCs up in a list later.
- Checklists (`src/checklists.rs`, `web/checklists.js`) are copied into an investigation as next steps.
- Next steps (`src/steps.rs`, `web/steps.js`) belong to an investigation and go through `change_one`, like notes. Someone's own
  are on their home page.
- The timeline of an investigation (`src/timeline.rs`, `web/timeline.js`) has only times and text that someone wrote, never an event,
  because everyone can read it, unless admins say otherwise. Whatever shows its text asks `timeline::may_read` first.
- People (`src/profiles.rs`, `web/profiles.js`): wherever the page names someone, use `person(name, id)`, which adds their
  picture, and never "you". A picture is an untrusted file, so only what `redraw` made of it is saved. Being around counts
  what someone did, not an open tab, and what they have open stays in memory.
- A tab can stay open during an update. Each reply has the id of the newest page (`src/page.rs`), and
  `loadNewPage` in `web/app.js` loads it unless `isWriting`. So a new place to write in must count there.
- `lauger backup` (`src/backup.rs`) copies every file in the results folder and below
  it, except `*.tmp` and the lock. So new kinds of files need nothing extra.
- The metrics page (`src/metrics.rs`, `web/metrics.js`) adds up what each search
  recorded in its report under "work", and only asks Elasticsearch what the
  analyst can read. It covers all saved searches, through `src/history.rs`. The results
  file has the sizes in its "plan" record and a "cut" record for each slice that
  was too large. Leave out what was not recorded, and never count work twice.
- The metrics by person (`src/people.rs`, `web/people.js`) read the audit log when someone asks, and keep nothing
  on disk. Only the last time someone was active also comes from `src/profiles.rs`. Only admins see everyone until one opens it to all. Never add anything that tells what a search found.
  A new audit action needs a decision in `part_of`.
- `src/import/report.rs` finds IOCs in ordinary text. It selects only what is clearly meant as one, and says why it doubts the others.
- `src/import.rs` reads CSV, MISP and STIX files. Everything that could be an IOC ends
  up in its list or in its problems. Files are untrusted: nothing they point to is fetched.
- Raw message text is only searched with `--search-message`, because it is heavy.

- `src/sim.rs` is a simulated large cluster that knows what each search really
  covered, and `src/scale.rs` uses it. `LAUGER_SEEDS=0..200 cargo test
  no_false_claims` tries more random failures. `cargo test big_cluster_server -- --ignored
  --nocapture` serves a simulated cluster of 18,000 indices to try lauger on.

- `lab/load.py` runs a real server for 40 analysts and 4 scripts on 18,000 simulated indices,
  with old searches, expiry, restarts and outages, and shows how long each page took. It
  takes a while, so run it after changing what the server does for many searches at once.
- While `Server::searches` or the database is held, everyone waits. Read files and do
  other slow work before taking them, and look up one search by its index.
- A handler that takes no body still reads one (`_: Bytes`), or the connection can close.
- Times are a `Time` (`src/time.rs`), in whole milliseconds. jiff's own `Timestamp` ends a day
  before the year 9999 does, which is often used for "never".

- `lab/` is a throwaway Elasticsearch with real hot, warm, cold and frozen nodes, and
  Keycloak. Anything in it may be changed. `lab/check.py` compares lauger with what
  was planted, and `lab/schemas.py` does the same for many ways to map the same fields,
  `lab/team.py` for analysts with different access, and `lab/keys.py` for API keys.
  Run them after changing how `search`, `plan` or sign-in talk to Elasticsearch.

- `lab/clusters.py` checks searches of another cluster, against any two throwaway ones. Run it after changing `src/remote.rs`.

- `lab/live/` keeps adding made-up events to a lab that testers share, as a service on a VM. Get
  approval before running it, or what `live.py console` prints, against anything but the throwaway one.

## Build order

plan, search, retries and checkpoints, web API (axum), web page.
What comes next is in `ROADMAP.md`. Remove a piece or a bug from it once it is done.
