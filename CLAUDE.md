# lauger

lauger ("log auger") is a Rust command line tool for IOC threat hunting in
Elasticsearch over long time ranges. It sits beside Kibana, where hunters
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
- Do not run `src/bin/generate.rs` or `src/bin/generate_ds.rs`: they write the
  lab test data.
- Keep code simple.

## Build and run

`.env` in the project root must set `ELASTIC_URL` and `ELASTIC_API_KEY`.

    cargo build
    cargo test
    cargo clippy --all-targets
    cargo run --bin lauger -- plan logs-lauger.fake-default --last 365d
    cargo run --bin lauger -- plan "lauger-fakedata-*" --last 365d
    cargo run --bin lauger -- hunt logs-lauger.fake-default --iocs iocs.txt --last 365d
    cargo run --bin lauger -- serve
    cargo run --bin lauger -- serve --sign-in

Each target holds 36,000 test events, in 26 and 180 indices.
`lauger-planted-iocs` holds a few planted domains and hashes.

## Good to know

- Use the terms in `GLOSSARY.md` in code, output and saved files.
- ILM renames indices when they reach cold (`restored-`) and frozen
  (`partial-`). The old name stays as an alias for standalone indices.
- `plan` looks up indices in small groups, then lists them again and looks up
  whatever ILM renamed or created meanwhile. An index that can't be looked up is
  set apart, and a hunt reports it as not searched.
- `plan` must not read events, because frozen data is expensive to read. Counts
  and the first and last time come from what Elasticsearch already knows. Adding a
  query or a parent aggregation to the min and max makes it read every event.
- Event counts and times cover only events inside `--last`.
- Sizes are for the whole index (primary shards) and use
  `total_data_set_size_in_bytes`, because frozen indices report almost no
  local store size.
- Events without an `@timestamp` cannot match a time range, so `plan` does not
  count them.

- `hunt` searches one index at a time (`--parallel` raises this) and halves any
  time slice that times out. Anything it cannot search becomes a gap, and an
  IOC with a gap is "partial", never "no match". Indices where an IOC type's
  fields are unmapped are only counted, unless they are unmapped everywhere.
- `hunt` remembers how large a search each tier can manage. If even the smallest
  slice times out, it stops cutting up its neighbours, or one stuck index could
  take days.
- The results file lists the indices in scope ("plan" record), so a resumed hunt
  can tell if one was deleted before it was searched.
- If ILM moves an index to a tier that the hunter excluded, it is left alone.
- After ILM renames an index of a data stream, someone who can only read the stream
  gets 403 for the old name, not 404.
- A wildcard such as `*.bad.example` makes Elasticsearch read every distinct value in
  the index, however short the time slice. So `any_of` puts all domains in one
  pattern, and `narrow` halves the list to find which ones matched.
- If shards fail, `hunt` asks each shard on its own and keeps what works.
  Requests to a busy or unreachable cluster are retried with growing waits, and
  what still fails is tried once more at the end.
- The results file is also a journal (`src/journal.rs`). `hunt --resume <file>`
  keeps the same scope, skips finished work and searches what is missing.
- `hunt` searches cheaper tiers first and asks before frozen (`--confirm` changes
  which tiers). Tiers left out are reported as excluded.
- `hunt` covers events that were indexed when it started.
- `serve` runs the web page and the API in `API.md`. It refuses to listen beyond
  this computer without `--sign-in` and HTTPS, its own or a proxy's. Each hunt is a task (`src/api.rs`) around the same code
  as `hunt`, and all of them share one limit on searches (`src/queue.rs`).
- With `--sign-in` (`src/auth.rs`), hunters use their own Elasticsearch access and
  lauger searches as them. Credentials and sessions are only in memory: never
  write them to disk, logs or errors. Each hunt has an owner in its results file.
- Everyone sees every hunt, but anything that returns matches or events must call
  `Server::check_access` first, and anything that changes a hunt `Server::find_own`.
- Single sign-on (`src/sso.rs`) goes through Elasticsearch's SAML and OpenID Connect
  APIs. A session and its hunts share one `Token`, because refresh tokens work once.
- Results files in `hunts/` are the server's only storage. A finished one ends
  with a "report" record; one without it was cut off and can be resumed.
- Raw message text is only searched with `--search-message`, because it is heavy.

- `src/sim.rs` is a simulated large cluster that knows what each search really
  covered, and `src/scale.rs` uses it. `LAUGER_SEEDS=0..200 cargo test
  no_false_claims` tries more random failures. `cargo test big_cluster_server -- --ignored
  --nocapture` serves a simulated cluster of 18,000 indices to try lauger on.

- `lab/` is a throwaway Elasticsearch with real hot, warm, cold and frozen nodes, and
  Keycloak. Anything in it may be changed. `lab/check.py` compares lauger with what
  was planted. Run it after changing how `hunt`, `plan` or sign-in talk to Elasticsearch.

## Build order

plan, hunt, retries and checkpoints, web API (axum), web page.
