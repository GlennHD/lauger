# Web API

`lauger serve` runs hunts on the server, so they carry on when a browser closes.
It listens on `http://127.0.0.1:8080` by default, and refuses requests that come
from other websites. Listening beyond this computer needs sign-in and HTTPS.

Requests and replies are JSON. Errors look like `{"error": "..."}` with status
400 (bad request), 401 (sign in first), 404 (no such hunt), 409 (not possible in the hunt's current
state) or 502 (Elasticsearch failed). Times are RFC 3339 in UTC. Results use the
terms in [GLOSSARY.md](GLOSSARY.md).

## Sign-in

Without `--sign-in`, everyone uses the key in `.env` and none of this is needed.
With it, everything except these three requests replies 401 until the hunter has
signed in. Hunts of other hunters reply 404.

- `GET /api/session` replies `{"sign_in": true, "user": "bob"}`. `sign_in` says
  whether the server uses sign-in. `user` is null if nobody is signed in.
- `POST /api/sign-in` takes `{"username": "...", "password": "..."}` or
  `{"api_key": "..."}` (encoded, or as `id:key`). It replies like `session` and sets
  a cookie. Refused credentials reply 401, and too many failures 429 with
  `Retry-After`.
- `POST /api/sign-out` ends the session. Running hunts carry on.

If Elasticsearch stops accepting the credentials of a running hunt, the hunt
becomes `failed`. After signing in again, `start` searches what is missing.

## States

| State | Meaning | `start` | `stop` |
|---|---|---|---|
| `planning` | Looking up indices, tiers and sizes. | | yes |
| `ready` | Planned. Waiting for `start`. | yes | |
| `searching` | Searching. Results so far are shown. | | yes |
| `stopped` | Stopped part way, by `stop` or a server restart. | yes | |
| `partial` | Finished, but something in scope was not searched. | yes | |
| `complete` | Finished, and everything in scope was searched. | | |
| `failed` | Could not go on. `message` says why. | yes | |

`start` on a stopped, partial or failed hunt searches only what is missing.

There are no queue positions. All running hunts share one limit on searches
(`--parallel`) and take turns, one search at a time.

## GET /api/targets

What there is to search. `patterns` group standalone indices whose names differ
only by a date or number. Data streams whose names start with a dot belong to
Elastic itself and are left out, but can still be typed as a target.

```json
{
  "data_streams": ["logs-lauger.fake-default"],
  "patterns": [{ "pattern": "lauger-fakedata-*", "indices": 180 }]
}
```

## POST /api/iocs

Check an IOC list without searching. The text has one IOC per line; blank lines
and lines starting with `#` are ignored. A type can follow the IOC, after a comma
or tab. Otherwise it is worked out.

```json
{ "iocs": "198.51.100.7\nbad[.]example,domain\nnot an ioc" }
```

```json
{
  "iocs": [
    { "ioc": "198.51.100.7", "ioc_type": "ip" },
    { "ioc": "bad.example", "ioc_type": "domain" }
  ],
  "rejected": [{ "line": 3, "text": "not an ioc", "reason": "..." }],
  "lines": [
    { "line": 1, "ioc": "198.51.100.7", "ioc_type": "ip" },
    { "line": 2, "ioc": "bad.example", "ioc_type": "domain" },
    { "line": 3, "reason": "..." }
  ]
}
```

`iocs` has no duplicates. `lines` has every line that is not blank or a comment.

Types are `ip`, `cidr`, `domain`, `domain+subdomains`, `md5`, `sha1` and `sha256`.
`domain` matches that exact name. `domain+subdomains` is written `*.bad.example`,
and matches `bad.example` and every name below it.

## POST /api/hunts

Create a hunt and plan it, as the hunter who is signed in. Nothing is searched for IOCs until `start`.

```json
{
  "target": "logs-lauger.fake-default,lauger-fakedata-*",
  "iocs": "198.51.100.7\nbad.example",
  "last": "180d",
  "search_message": false
}
```

- `target`: data streams, indices or patterns, separated by commas.
- Range: either `last` in days, or `from` and `to` (`to` defaults to now).
- `search_message`: optional. Also search raw message text, which is very heavy.

Replies 201 with the hunt, as below, in state `planning`. A list with any
rejected line is refused with 400, and `rejected` is added to the error.

## GET /api/hunts

All hunts, newest first: `{"hunts": [...]}`. Each is like the one below, without
`iocs`, `plan` and `report`, and with `matches`, the number of IOCs that match so
far. Hunts that were never started are forgotten when the server restarts.

## GET /api/hunts/{id}

Poll this while the hunt is `planning` or `searching`.

```json
{
  "id": "20261222T031500123Z",
  "state": "searching",
  "message": null,
  "target": "lauger-fakedata-*",
  "from": "2026-06-25T03:15:00.123+00:00",
  "to": "2026-12-22T03:15:00.123+00:00",
  "search_message": false,
  "ioc_count": 2,
  "matches": 1,
  "iocs": [{ "ioc": "198.51.100.7", "ioc_type": "ip" }],
  "plan": {
    "tiers": [{ "tier": "frozen", "indices": 90, "shards": 90, "events": 18000, "bytes": 5242880 }],
    "total": { "indices": 180, "shards": 180, "events": 36000, "bytes": 10485760 },
    "empty_indices": 0,
    "first_event": "2026-06-26T00:00:00+00:00",
    "no_data_before": null,
    "needs_choice": ["frozen"]
  },
  "report": {
    "coverage": "partial",
    "problem": "the hunt is not finished",
    "progress": { "done": 40, "total": 180 },
    "results": [
      {
        "ioc": "198.51.100.7", "ioc_type": "ip",
        "result": "match", "coverage": "partial",
        "events": 4, "events_minimum": true, "events_saved": 4,
        "first_match": "2026-07-01T10:00:00+00:00",
        "last_match": "2026-07-03T10:00:00+00:00"
      }
    ],
    "tiers": [{ "tier": "frozen", "indices": 90, "searched": 0, "partial": 0, "excluded": 0 }],
    "no_data_before": null,
    "not_searched": [
      {
        "index": "lauger-fakedata-2026.07.01", "reason": "timed out", "detail": "the search timed out",
        "ioc_types": ["ip"], "from": "2026-07-01T00:00:00+00:00", "to": "2026-07-01T00:01:00+00:00"
      }
    ],
    "not_searched_count": 1,
    "unmapped": [{ "fields": "domain", "indices": 180 }],
    "undated_events": null
  }
}
```

- `plan` is null until planning is done, and after a server restart.
- `plan.tiers[].tier` is where the data really is. It can be a mix, such as
  `cold+frozen`. Sizes and shard counts are for primary shards.
- `plan.no_data_before`: set if the data starts more than a day after `from`. The
  hunt says nothing about the time before it. If `total.indices` is 0, there is
  no data in the range at all.
- `plan.needs_choice`: tiers that `start` needs a choice for.
- `report` is null until the first search.
- `result` is `match`, `no match` or `partial`. While a hunt is unfinished, an IOC
  without matches is always `partial`, never `no match`.
- `events_minimum`: show the count with a plus sign, such as `4+`.
- `events_saved`: at most 10,000 events are saved per IOC.
- `report.tiers`: indices `searched` completely, `partial` (some of it was not
  searched) and `excluded`. While searching, the rest are still to do. Empty for
  a stopped hunt after a server restart.
- `report.no_data_before`: the same as in `plan`, but kept after a server restart.
- `reason` is `timed out`, `failed`, `excluded` or `not searchable`.
- `not_searched` holds the first 1,000. `not_searched_count` counts all of them.
- `undated_events`: matching events without an `@timestamp`, which are not in the
  results. Null if they have not been checked.

## POST /api/hunts/{id}/start

Start a hunt, or carry on with one.

```json
{ "tiers": { "frozen": "search", "cold": "exclude" } }
```

Each choice is `search` or `exclude`, for `hot`, `warm`, `cold` or `frozen`. Tiers
left out of the request are searched, except those in `plan.needs_choice`, which
must be there or the reply is 409. Send `{}` if there is nothing to choose.
Excluded tiers can be searched later: call `start` again with `search`.

Replies 202 with the hunt. If the data has moved since it was planned, it is
planned again. If that brings up a tier that needs a choice, the hunt goes back
to `ready`, and `message` says so.

## POST /api/hunts/{id}/stop

No body. Finished work is kept. Replies 202; the state becomes `stopped` a
moment later.

## GET /api/hunts/{id}/events

Saved events, in the order they were found.

Query: `ioc` (optional, exactly as in `results`), `limit` (1 to 1000, default
100) and `after` (the `next` of the page before).

```json
{
  "events": [
    {
      "ioc": "198.51.100.7", "ioc_type": "ip",
      "index": "lauger-fakedata-2026.07.01", "id": "abc",
      "event": { "@timestamp": "2026-07-01T10:00:00Z", "source": { "ip": "198.51.100.7" } }
    }
  ],
  "next": 48213
}
```

`next` is null on the last page. While a hunt is searching, more may still come.

## GET /api/hunts/{id}/events.csv

The same events as a CSV download, with an optional `ioc`. Columns: `timestamp`,
`ioc`, `ioc_type`, `index`, `id`, `event` (the whole event as JSON).

## GET /api/hunts/{id}/file

The whole results file (NDJSON), which `lauger hunt --resume` also accepts.
