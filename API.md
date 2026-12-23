# Web API

To use it from a script, start with [Scripts](#scripts).

`lauger serve` runs searches on the server, so they carry on when a browser closes.
It listens on `http://127.0.0.1:8080` by default, and refuses requests that come
from other websites. Listening beyond this computer needs sign-in and HTTPS.

Requests and replies are JSON. Errors look like `{"error": "..."}` with status
400 (bad request), 401 (sign in first), 403 (not allowed), 404 (no such search), 409 (not possible in the search's current
state) or 502 (Elasticsearch failed). Times are RFC 3339 in UTC. Results use the
terms in [GLOSSARY.md](GLOSSARY.md).

## Sign-in

Without `--sign-in`, everyone uses the key in `.env` and none of this is needed.
With it, everything except these requests replies 401 until the analyst has
signed in.

- `GET /api/session` replies `{"sign_in": true, "user": "bob", "id": "native1/bob", "admin": false, "sso": [{"name":
  "lauger-saml", "label": "Company account"}], "version": "build-57"}`. `sign_in` says
  whether the server uses sign-in. `user`, `id` and `version` are null if nobody is signed in.
  `sso` lists the realms for single sign-on.
- `POST /api/sign-in` takes `{"username": "...", "password": "..."}` or
  `{"api_key": "..."}` (encoded, or as `id:key`). It replies like `session` and sets
  a cookie. Refused credentials reply 401, and too many failures 429 with
  `Retry-After`.
- `POST /api/sso` takes `{"name": "lauger-saml"}` and replies `{"redirect": "..."}`,
  the address to send the browser to. The identity provider sends it back to
  `POST /sso/saml` or `GET /sso/oidc`, which set the session cookie and go on to
  the page. If that fails, the page opens with `?sso=failed` or `?sso=again`.
- `POST /api/sign-out` ends the session. Running searches carry on.

Everyone sees every search. Each has `owner` (a name, or null if it was made without
sign-in), `yours`, and `can_read`: whether you may see its results. You may see
those of your own searches, unless Elasticsearch says that you can't read some of that
data any more, and of others if Elasticsearch lets you read all the data they covered.
If not, `matches`, `plan` and `message` are null, `report` has only `coverage`,
`progress`, `tiers` and `not_searched_count`, and `events`, `timeline`, `events.csv` and
`file` reply 403. So do `start` and `stop` on searches that aren't yours.

If Elasticsearch stops accepting the credentials of a running search, the search
becomes `failed`. After signing in again, `start` searches what is missing.

## Scripts

Scripts and SOAR tools send an [Elasticsearch API key](https://www.elastic.co/docs/deploy-manage/api-keys/elasticsearch-api-keys)
with each request, and need no session or cookie:

```
Authorization: ApiKey <the "encoded" form of the key, or id:key>
```

This needs `--sign-in`. Without it, everyone uses the key in `.env`, and a request with a key
of its own is refused with 400, so leave the header out.

### What a script can do

- **It searches with the access of its key,** and needs the index privileges listed in the
  [server guide](docs/server.md#access-to-data). Make a key for each script, limited to the data it searches.
- **The key is an analyst of its own.** Its searches belong to the key, not to the user who
  made it. That user sees their results if they can read all the data. Only the key can start
  them, and only the key or an admin can stop them.
- **A key that was given fewer privileges than its user sees only its own results,** never those of
  others, because Elasticsearch doesn't tell lauger what such a key can read.
- **It counts towards its user's limits.** More keys give nobody more searches or requests
  at once.
- **It is in the [audit log](AUDIT.md),** as the key and its user. Keys are never admins.
- **A revoked key stops working within 5 minutes,** and a search that it runs fails at its next
  request to Elasticsearch. If Elasticsearch can't check a key, the reply is 502. A refused key is
  not tried again for 5 minutes either.

lauger keeps the key in memory only, and never in a file or a log. A new key is a new analyst.
It can't start the searches of the old one, but `again` carries on from them, if it can read
their results.

### What stays the same

The requests below work under `/api/v1/`, and scripts should use only those. They keep working
in the same way: fields keep their names and meaning, and none are taken away. New
fields and new optional settings can come at any time, so ignore what you don't know.
A change that could break a script gets a new `/api/v2/`, next to the old one.

`session`, `targets`, `GET /templates`, `fields`, `iocs`, `import`, `history`, and `searches` with everything under it.

Everything else in this document is made for the page. It accepts keys too, but can change
with any version. That includes the same requests without `v1`.

### Sending a request twice

If a reply gets lost, a script can't know whether its search was made. Send
`Idempotency-Key` with `POST /searches` or `.../again`, with 1 to 200 characters that belong to
this one search, such as the number of an alert. The same request with the same key then
replies 200 with the search that is already there, as it is now, instead of 201 with a second one. For another
request it replies 409. lauger remembers a key for 7 days, separately for each analyst.

### An example

In a shell:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/api-dark.svg">
  <img src="docs/images/api-light.svg" alt="A script makes a search with an API key, starts it, and reads that it is complete and what matched">
</picture>

This Python script searches 180 days for two IOCs, and leaves frozen data out. It needs only
Python, `LAUGER_URL` (such as `https://lauger.example.com`) and `LAUGER_KEY`.

```python
import json, os, sys, time, urllib.request

def call(path, body=None, **headers):
    request = urllib.request.Request(
        os.environ["LAUGER_URL"] + "/api/v1/" + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "ApiKey " + os.environ["LAUGER_KEY"],
                 "Content-Type": "application/json", **headers})
    with urllib.request.urlopen(request, timeout=60) as reply:
        return json.load(reply)

def wait(search, states):
    while search["state"] in states:
        time.sleep(5)
        search = call("searches/" + search["id"])
    return search

search = call("searches", {
    "target": "logs-*", "last": "180d", "iocs": "198.51.100.7\nbad.example",
}, **{"Idempotency-Key": "alert-4711"})
search = wait(search, ["planning"])

if search["state"] == "ready":
    # Frozen data is slow and expensive, so lauger never searches it without being told
    choices = {tier: "exclude" for tier in search["plan"]["needs_choice"]}
    search = call(f"searches/{search['id']}/start", {"tiers": choices})
search = wait(search, ["planning", "waiting", "searching"])

for result in (search["report"] or {}).get("results", []):
    print(result["ioc"], result["result"], result["events"])
if search["state"] != "complete":
    sys.exit(f"Not everything was searched: {search['state']}. {search['message'] or ''}")
```

**Only `complete` means that everything was searched.** An IOC that is `partial` has no match
so far, which is not the same as "no match". With frozen data left out, this script always
ends like that if there is any.

## States

| State | Meaning | `start` | `stop` |
|---|---|---|---|
| `planning` | Looking up indices, tiers and sizes. | | yes |
| `ready` | Planned. Waiting for `start`. | yes | |
| `waiting` | Started, but over a limit or paused by an admin. Begins by itself. `message` says why. | | yes |
| `searching` | Searching. Results so far are shown. | | yes |
| `stopped` | Stopped by `stop` or a server restart, maybe before it searched anything. | yes | |
| `partial` | Finished, but something in scope was not searched. | yes | |
| `complete` | Finished, and everything in scope was searched. | | |
| `failed` | Could not go on. `message` says why. | yes | |

`start` on a stopped, partial or failed search covers only what is missing.

There are no queue positions. All running searches share one limit on requests
(`--parallel`, 8 unless changed). The analyst with the fewest requests running goes next,
and then the search of theirs with the fewest. Requests for frozen data only get some of the slots (`--parallel-frozen`,
half unless changed), so those for faster data don't wait behind them.

## Audit log

Requests that show results or change something are written to the [audit
log](AUDIT.md). If that is not possible, they reply 500 and nothing is sent or started.
Only admins can read the log, see below.

## Admins

With `--admin-role`, analysts with that Elasticsearch role are admins, and `session` says
`"admin": true`. For everyone else these requests reply 403. Admins still can't see
matches or events that they have no access to.

- `GET /api/admin` replies with `requests` (`running`, `frozen` for how many of them, and
  `waiting`), `most` (what the server was started with), `limits`, `set_by`, `set_at`, and
  `searches`: all that are planning, waiting or searching. Each is as in
  `GET /api/searches`, with `progress` and `load` (`running` and `waiting` requests, and
  the `seconds` its finished ones took).
- `POST /api/admin/limits` replaces all limits: `{"searches_each": 3, "requests_each": null,
  "searches": null, "requests": 6, "frozen_requests": 2, "frozen_hours": {"from": 20, "to": 6},
  "paused": null}`. `_each` ones
  are for each analyst. Null or left out means no other limit. A text in `paused` keeps
  new searches waiting, and is shown as the reason.
  Outside the `frozen_hours` (UTC) no request for frozen data begins. A search with nothing
  else left has that hour in `rests_until`, and `GET /api/searches/{id}` has the
  `frozen_hours`.
- `POST /api/admin/searches/{id}/stop` takes `{"reason": "..."}`. Replies 202.
- `POST /api/admin/searches/{id}/priority` takes `{"low": true, "reason": "..."}`, or
  `{"low": false}`.

- `GET /api/admin/audit?user=bob&action=export-events&outcome=failure&search=<id>&to=2026-12-31&before=<number>`
  reads the audit log, newest first. All of these are optional, and `user` can be a part
  of the name. Replies `{"entries": [{"number": 42, "time": "...", "user": "native1/bob",
  "user_name": "bob", "address": "...", "action": "export-events", "refused": false, "details": {...}}],
  "next": 17, "back_to": "...", "damaged": 0, "owners": [...]}`. With a `next`, there is more to look at:
  pass it as `before`, even if there are no entries. `back_to` is how far it looked,
  and `damaged` counts lines that could not be read. AUDIT.md explains the actions.
  `owners` is everyone who has made a search or template, to see which names look alike.
- `POST /api/admin/webhook` takes `{"address": "https://chat.example.com/hooks/..."}`, or
  null to turn messages off. The address must be on a site given with `--webhook-site`. It
  is saved only if a test message gets there, or else the reply is 502. The request needs
  an `Origin` header, which is used for the links in the messages. `GET /api/admin` has
  `webhook`: the allowed `sites`, `set` (null, or the `site`, `by` and `time`, never the
  address) and `last` (the `time` of the last message, and the `problem` or null).
- `POST /api/admin/names` takes `{"old": "native1/bob", "new": "saml1/bob", "reason": "..."}`
  and links a user name that changed. `yours` is then true for the new one. Results under
  a linked name need read access from everyone, and its searches can't be started:
  `can_start` is false. `GET /api/admin` lists the links as `names`, and as `owners`
  everyone who has made a search or template.
- `POST /api/admin/names/remove` takes `{"old": "native1/bob"}`.
- `POST /api/admin/common-values` takes `{"value": "*.corp.example", "what": "Our own domain"}`
  and adds a [very common value](#very-common-values), or changes what is said about it.
  `corp.example` is only that name, and `*.corp.example` every name below it too.
  `GET /api/admin` lists them as `common_values`, with `by` and `time`, which are null for
  the ones that came with lauger.
- `POST /api/admin/common-values/remove` takes `{"value": "*.corp.example"}`.
- `POST /api/admin/team-links` takes `{"name": "Kibana", "address": "https://kibana.corp.example"}`
  and puts a link in everyone's menu, or changes the address of the one with this name. It
  must start with https:// or http:// and have no user name or password. `GET /api/admin`
  lists them as `team_links`, with `by` and `time`.
- `POST /api/admin/message` takes `{"text": "Frozen data is slow until noon"}`, of up to 300 characters, and shows it to everyone
  until it is null. `GET /api/admin` and `GET /api/notifications` have it as `message`.
- `GET /api/admin` has the state of the server as `health`: the `requests` and which `failed` `since` it started, whether
  `elasticsearch` answered the last one, the `disk` (`free`, `size` in bytes, `low` if no search may start), and what is `saved`.
- `GET /api/admin/clusters` replies with `asked` and the other `clusters` that Elasticsearch knows, each with its `name`, whether it
  is `connected` now, its `version` and an `error`, which are null if there is none.
- `GET /api/admin/sign-ins` lists the `people` who are signed in: `id`, `name`, how many `sessions`, `since` when, and when they
  last `used` lauger. API keys are not in it. `POST /api/admin/sign-ins/end` takes `{"id": "native1/bob", "reason": "Lost laptop"}`
  and ends all of their sessions. Running searches carry on.
- `POST /api/admin/people/remove-picture` takes `{"id": "native1/bob"}`.
- `POST /api/admin/team-links/remove` takes `{"name": "Kibana"}`.
- `POST /api/admin/kibana` takes `{"address": "https://kibana.corp.example/s/soc"}`, or null for no
  links to Kibana. Of a longer address, only what comes before `/app/` is kept. `GET /api/admin` has
  it as `kibana`, with `by` and `time`, or null.
- `POST /api/admin/sharing` takes `{"clusters": false, "lists": false, "timelines": true}`, which are the defaults. Each says
  whether something is for everyone: `clusters`, seeing matches on other clusters, which can show people data that they
  can't read in Elasticsearch; `lists`, changing lists of IOCs and checklists; and `timelines`, reading and changing the
  timelines of investigations. `GET /api/admin` has them as `sharing`, with `rules`, `by` and `time`.
- `GET /api/team-links` is for everyone: `{"links": [{"name": "Kibana", "address": "..."}]}`.
- `POST /api/admin/updates` takes `{"automatic": true, "hours": {"from": 2, "to": 5}}`, in UTC, or `null`
  for any hour. It is for servers that [update themselves](deploy/gcp.md#automatic-updates), and others
  reply 409. `GET /api/admin` has `updates`: these two, `set_by`, `set_at`, the `version` that runs, and
  `updater`, which is null if there is none. That has its `news`, when it last `checked`, the `newer` build
  that is ready or null, whether it is `up_to_date` or still `looking` after a check, whether someone `paused` it on the server, whether it is `too_old` for this page, and
  whether an update was `asked` for that it has not begun yet.
- `POST /api/admin/updates/check` asks the updater to look for a newer build now, and installs nothing. It
  replies 202, and `looking` turns false once `newer` and `checked` have the answer.
- `POST /api/admin/updates/now` installs a newer build, if there is one, without waiting for a quiet moment.
  It replies 202, or 409 if updates are paused on the server.

- `GET /api/admin/expiry?days=90` shows what a limit for saved events would remove, and changes
  nothing: `{"days": null, "starts": null, "set_by": null, "set_at": null, "kept": [...],
  "last": null, "preview": {"first_removal": "...", "read_before": "...", "searches": 12,
  "events": 3400, "bytes": 5242880, "hidden_searches": 2, "kept_searches": 1, "oldest":
  [...]}}`. `days` is the limit now, null if events never expire. `searches` are past the
  limit on `first_removal` and not kept. `events` and `bytes` leave out the
  `hidden_searches`, whose data you can't read: they may have events that would go too.
  `last` is the last removal, with its `problems`.
- `POST /api/admin/expiry` takes `{"days": 90, "seen": 12}`, with the `searches` of the
  preview that the admin saw, or `{"days": null}` to turn it off. Replies 409 if it would
  now remove the events of more searches than that. Removed events can't be brought back.

Everyone sees the reasons: a search has `stopped_by` and `low_priority`, each null or
`{"by": "grace", "reason": "...", "time": "..."}`.

## Health checks

These need no sign-in. `GET /health` replies `ok` while the program runs. `GET /ready`
replies `ok` if searches can be saved, and 503 if the results folder or its database
can't be written, such as when the disk is full. If Elasticsearch did not answer the
last request it still replies 200, and says so. Counters for a monitoring system are
on a port of their own: see [Monitoring](docs/server.md#monitoring).

`POST /api/searches`, `.../start` and resuming reply 503 while the server is stopping,
and 507 when its disk is nearly full.

## Searches cut off by a restart

`GET /api/interrupted` lists your own searches that a restart or a crash stopped, as
`{"searches": [{"id": "...", "target": "..."}]}`. `POST /api/interrupted` with
`{"action": "resume"}` carries on with all of them, with the tiers chosen before, and
`{"action": "dismiss"}` takes them off the list. A search for which data has since
moved to a tier that needs a choice stays `ready` until it is started.

## Notifications

`GET /api/notifications` replies with the latest news about your own searches and those
you follow, newest first, at most 50 and from the last 30 days:

```json
{
  "notifications": [
    { "id": 1798016400123, "time": "2026-12-23T09:00:00.123+00:00", "kind": "partial", "read": false, "search": {...} }
  ],
  "following": ["20261222T031500123Z"],
  "given": [{ "id": 7, "time": "...", "kind": "step", "read": false, "by": "ann", "investigation": { "id": 3, "title": "Phish" }, "step": "Ask IT" }],
  "message": { "text": "Frozen data is slow until noon", "by": "eve", "time": "..." }
}
```

- Each search has at most one, about the last thing that happened. `search` is what
  `GET /api/searches` says about it now, with the same rules for who sees `matches` and
  `message`.
- `kind` is `complete`, `partial`, `failed`, `stopped`, `ready` (it was started, but needs
  a choice about a tier) or `match`: it is still searching, and found its first match.
  If it repeats an earlier search, only events that the earlier one did not have count.
- Without read access to the data there is no `match`, and nothing says so.
- You get no `stopped` for your own search, unless an admin stopped it.
- `given` is what colleagues gave you in open investigations: a `step`, the `lead`, or a place on it (`person`). It goes away
  once the step is done or belongs to someone else.
- `POST /api/notifications/read` takes `{"ids": [1798016400123], "given": [7]}`, at most 50 of each. `given` is optional.
- `POST /api/searches/{id}/follow` takes `{"follow": true}` or `false`, for a colleague's
  search. It gives no access to results.

A request with the header `X-Lauger-By-Itself` does not count as using the session. The
page sends it when it asks for notifications, so that a forgotten tab is still signed out.

## The home page

`GET /api/home` replies with everything on the home page at once:

```json
{ "team": false, "made": true, "templates": 3, "due": [...], "searches": [...], "found": [...], "steps": [...], "investigations": [...] }
```

- `searches`: up to 8, first those that are running or waiting, then the newest. They are as in `GET /api/searches`, with
  `progress` (or null) while they run.
- `due`: searches that you have a [reminder](#post-apisearchesidreminder) for that is due, the oldest first, with `reminder`.
- `found`: the 5 newest searches of the last 30 days, of anyone, in which you can see a match. Nothing says that others
  were left out, because that would tell that they matched.
- `steps`: up to 8 steps that you have to do in open investigations, such as `{"investigation": 3, "title": "Phish",
  "text": "Block it"}`.
- `investigations`: the 5 open ones that changed last, as in `GET /api/investigations`.
- `?team=false` limits `searches` and `investigations` to your own, and `?team=true` shows everyone's. Without it you get
  your own, or everyone's if you have made no search yet. `team` says which.
- `made` is false if you have made no search yet. `templates` counts everyone's.

## People

`GET /api/people` replies with everyone who has used lauger, for their pictures and for who is around:

```json
{ "me": "native1/ann", "people": [
  { "id": "native1/bob", "name": "bob", "names": ["bob"], "picture": "5f0c...", "role": "Night shift",
    "contact": "#soc", "time_zone": "Asia/Tokyo", "around": true,
    "at": { "search": "20261222T031500123Z", "name": "Beacons", "first_ioc": "192.0.2.77", "ioc_count": 3 } }
] }
```

- `names` also has the names that an admin linked to this one. Two people can have the same name in different realms.
- `around` means that they did something in the last 5 minutes. An open tab is not enough, and scripts don't count.
- `role`, `contact` and `time_zone` are what they say about themselves, or null.
- `at` is the search or investigation (`{"investigation": 3, "name": "..."}`) that they have open, or null.
- Without sign-in there is nobody: `me` is null and `people` is empty.

The other requests:

- `POST /api/people/around` takes `{"active": true, "at": {"search": "..."}}`, which the page sends every minute, and
  replies like `GET /api/people`. `active` is false if the person did nothing in that minute.
- `POST /api/people/picture` takes `{"picture": "<a JPEG or PNG file in base64>"}` of up to 2048 by 2048 pixels, or null to
  remove your own. lauger saves a new picture of 256 by 256 pixels, and never the file itself.
- `POST /api/people/profile` replaces your own `{"role": "...", "contact": "...", "time_zone": "Asia/Tokyo"}`. What is missing
  is removed.
- `GET /api/people/pictures/{name}` replies with a picture, as a JPEG. A new picture has a new name.

## GET and POST /api/preferences

What each analyst chose for themselves: `{"time_zone": "America/Chicago", "kibana_space": "soc", "days": 90, "team_space": "security"}`.
`time_zone` is null for UTC, or `computer` for the one of the browser. `kibana_space` is the space that
**Open in Kibana** uses, or null for the one of the team, which is `team_space` and null without a Kibana address.
`days` is how far
back a new search on the page goes, or null for 30. Searches made with the API say it themselves. POST takes the first three. The API always replies with times in UTC.

## POST /api/searches/{id}/reminder

`{"days": 7}` reminds you to search up to now every 7 days, and null stops that. Replies `{"reminder": {"days": 7, "due":
"2026-12-30T00:00:00.000+00:00"}}`, which `GET /api/searches/{id}` has too. Nothing is searched by itself: the search is in `due` of
`GET /api/home` from then on. Setting it again starts a new wait. `POST /api/searches/{id}/again` moves your reminder to the new search.

## GET /api/targets

What there is to search. `patterns` group standalone indices whose names differ
only by a date or number. Data streams whose names start with a dot belong to
Elastic itself and are left out, but can still be typed as a target. Data on other clusters
has the name of the cluster in front, such as `east:logs-*`. A cluster that doesn't answer in time is left out here.

```json
{
  "data_streams": ["logs-lauger.fake-default"],
  "patterns": [{ "pattern": "lauger-fakedata-*", "indices": 180 }]
}
```

## Templates

A template says where to look for one type of IOC in one kind of log: which data it is in, and
which of its fields hold these IOCs. Its `type` is `ip`, `domain`, `hash`, `email` or `filename`. Templates are kept in the
database in the results folder. Everyone can use
all of them, and only the owner and admins can change or delete one. They hold names
only: searches still run with the analyst's own access.

`GET /api/templates` lists them:

```json
{
  "templates": [
    {
      "id": 1, "version": 3, "type": "ip", "name": "Firewall", "description": "Firewalls of all sites",
      "target": "logs-panw.panos-*,logs-fortinet.*", "fields": { "ip": { "add": [], "leave_out": ["nat.*"] }, ... },
      "owner": "bob", "yours": false, "can_change": false,
      "changed": "2026-12-22T10:00:00+00:00", "changed_by": "bob", "split_from": null,
      "searches": 12, "last_used": "2026-12-23T09:00:00+00:00", "last_used_by_you": null
    }
  ]
}
```

- `owner` and `changed_by` are null without sign-in. `changed` is null for a template from
  before lauger wrote it down.
- `searches` counts the searches of the whole team that used it.
- `split_from`: templates used to be for all types at once. Each became one for `ip`, which kept its `id`, and new ones
  for `domain` and `hash`. This is the `id` it had, and null once it is changed. In `versions`,
  `type` is null for one from before that.

`POST /api/templates` takes `type`, `name`, `target`, and optionally `description` and `fields` (see
[Fields](#fields)), which can only have fields for that type. It replies 201 with the new template, or 409 if the
name is taken by another one of that type.

`GET /api/templates/{id}` replies with one, and with all of its `versions`, newest first.

`POST /api/templates/{id}` changes one. It takes the same as a new one, though its `type` stays, and the
`version` that the change is based on. If someone else changed it since, the reply is 409 with
the `current` template, and nothing is saved.

`POST /api/templates/{id}/delete` takes `{}`. Searches that used it stay as they are.

### Lists of IOCs

Lists that the team saves, for everyone to use. Only the owner and admins can change or delete one, or everyone if admins chose that. Not part of `/api/v1/`.
A search keeps its own copy of its IOCs.

- `GET /api/ioc-lists`: `{"lists": [{"id": 1, "version": 2, "name": "Phishing in May", "owner": "bob", "count": 40,
  "changed": "...", "can_change": true}]}`.
- `GET /api/ioc-lists/{id}`: the same for one, with its `iocs` as rows that `POST /api/searches` takes.
- `POST /api/ioc-lists` takes a `name`, and `iocs` as in a [new search](#post-apisearches), up to 10,000. It replies 201, or
  409 if the name is taken.
- `POST /api/ioc-lists/{id}` replaces one. It also takes the `version` that the change is based on. If someone else
  changed it since, the reply is 409 with the `current` one, and nothing is saved.
- `POST /api/ioc-lists/{id}/delete` takes `{}`.

### What a template covers

`POST /api/templates/check` takes `{"target": "...", "fields": {...}}`, saved or not. It reads the
mappings of that data, but no events, and says where a search could look for each type of IOC:

```json
{
  "sources": [
    {
      "name": "logs-panw.panos-emea", "found_by": ["logs-panw.*"], "indices": 26, "unread": 0,
      "types": {
        "ip": { "covered": 26, "perhaps": 0, "fields": [{ "field": "source.ip", "type": "ip", "indices": 26 }], "not_searchable": [] },
        "domain+subdomains": { "covered": 0, "perhaps": 0, "fields": [], "not_searchable": [] },
        ...
      }
    }
  ],
  "empty": ["logs-fortinet.*"]
}
```

- Each data stream and standalone index is one source. `found_by` has the names in `target` that find it. `types` also has `md5`, `sha1`, `sha256`, `email` and `filename`.
- `covered` counts the indices with a field for that type. `perhaps` counts those with nothing but an
  object that can hold any field (`flattened`), and `unread` those whose mapping could not be read.
- `not_searchable` lists fields that can't be searched, as `{"detail": "...", "indices": 3}`.
- `empty` has the names that find nothing you can read. A search with one of them does not start.

This is what you can read now. Only the report of a search says what was searched.

### Searching with templates

`POST /api/searches` takes `"templates": [{"id": 1}, {"id": 4, "version": 2}]`. The search looks for
each IOC in the data of the templates for its type, and in that of `target`, which can then be left out.

- If `target` is left out and no template is for a type in the list, those IOCs are not searched. The search
  lists the type in `not_chosen`, and their results are `partial`, with the reason `not chosen`. If that is true
  of all of them, the reply is 400.
- Templates for types that are not in the list are not used.
- Fields that any of them adds are added for all of the data of their type.
- A field is left out only if every template for its type leaves it out and `target` has no other data. So
  together they never search less than each would alone. `fields` of the search itself still wins.
- A template that leaves out data (`-logs-old-*`) can only be used with others that have the same data, because
  Elasticsearch would take that away from the others too. Otherwise the reply is 400.
- With `version`, the reply is 409 if the template has changed since. Without it, the `id` of a template from before
  they had types also stands for those that were split from it, so that older scripts search the same.
- The search gets its own copy, as its `targets` and `fields`. Its `templates` say where that
  came from, with the versions. Changing or deleting a template never changes a search.

## GET /api/metrics

Totals for the whole team, for all saved searches made in the last `days` (optional).
One that is running counts what it had searched before it was last started.
Elasticsearch is only asked which data you can read.

```json
{
  "searches": 12, "analysts": 3,
  "searched": {
    "iocs": 480, "different_iocs": 310, "events": 36000, "bytes": 10485760, "indices": 180,
    "tiers": [{ "tier": "frozen", "indices": 90, "events": 18000, "bytes": 5242880 }]
  },
  "found": { "iocs": 4, "events": 61, "searches": 3, "hidden_searches": 2 },
  "saved": {
    "timeouts": 40, "queries": 25, "minutes": 50,
    "setting": { "minutes_per_query": 2, "set_by": null }
  },
  "left_out": { "too_old": 1, "filtered": 0, "undated": 0 },
  "unit": "week",
  "steps": [{ "from": "2026-12-21", "searches": 12, "events": 36000, "iocs": 480, "queries_avoided": 25 }]
}
```

- `searched`: only indices that were searched completely. Each counts once for
  each search, however often it was resumed. `bytes` is the share of an index that
  is in the time range, going by its events.
- `found` leaves out searches with data that Elasticsearch doesn't confirm the analyst
  can read, and `hidden_searches` counts those.
- `saved.queries` is the fewest extra queries it would take to cover the same time
  by hand, without repeating one that was too large for lauger. Slices of many
  indices that overlap in time count once. `minutes` is `queries` ×
  `minutes_per_query`, and is an estimate.
- `left_out`: `too_old` searches did not record events, sizes or timeouts. The number
  of events that pass a filter is not recorded, so `filtered` ones are not in
  `events`, `bytes` and `indices`. `undated` ones are in no step.
- `unit` is `day`, `week` or `month`, depending on the period.

`POST /api/metrics` takes `{"minutes_per_query": 5}`, from 1 to 60. Any analyst can
change it, for everyone. It is kept in the database in the results folder.

## GET /api/metrics/people

The same by person, for the last `days` (optional). Admins get everyone, and others only
themselves, unless an admin opened it to all (`access`). Without sign-in the list is empty.

```json
{
  "access": "admins", "everyone": true, "from": "2026-11-24", "active_since": "2026-12-01",
  "people": [{
    "id": "native1/bob", "name": "bob", "script": false, "you": false, "around": false,
    "last_active": "2026-12-23T09:12:44.120+00:00", "active_days": 9,
    "used": { "searches": 6, "results": 9, "exports": 1 },
    "searches": 12, "iocs": 480, "events": 36000
  }],
  "unit": "day",
  "steps": [{ "from": "2026-12-01", "people": 4 }]
}
```

- `around`: they did something in the last 5 minutes.
- `last_active` also counts what is not in the audit log, such as reading a list, since lauger keeps that.
- `active_days` and `used` come from the audit log, which starts on
  `active_since`. They leave out what lauger refused. `used` is on how many days someone used each part:
  `searches`, `results`, `exports`, `investigations`, `templates` and `admin`.
- `searches`, `iocs` and `events` count like the totals of the team, from saved searches.
- Nothing here says what was found, because not everyone may know that.
- `script`: an API key. These are not in `steps`, which count people.
- Someone who did nothing in that time is not in the list.

`POST /api/admin/metrics/people` takes `{"access": "everyone"}` or `{"access": "admins"}`. Only for admins.

## Fields

lauger finds the fields for each type of IOC in the mapping of each index. Templates
and searches can add to them, and leave some out, with `fields`:

```json
{ "ip": { "add": ["station", "*_peer"], "leave_out": ["nat.*"] }, "domain": {}, "hash": {} }
```

These are names, or patterns where `*` stands for anything. All parts are optional.
`leave_out` wins over `add`.

`POST /api/fields` takes `{"target": "logs-*", "fields": {...}}`, where `fields` is
optional. So is `targets`, if each type has its own data, such as `{"ip": "logs-*", "hash": "edr-*"}`. It looks up mappings only, and replies with:

```json
{
  "fields": { "client_address": "keyword", "dst_ip": "keyword", "host.name": "keyword" },
  "used": { "ip": [{ "field": "dst_ip", "type": "keyword" }], "domain": [], "hash": [] },
  "suggested": { "ip": [{ "field": "client_address", "type": "keyword" }] }
}
```

- `fields`: every field that can be searched. The type is `mixed` if indices differ.
- `used`: the ones a search looks in, in any index that has them.
- `suggested`: not searched, but their names or types suggest that they hold IOCs.

## POST /api/import

Read IOCs from a CSV, MISP or STIX 2 file, without searching. `text` is the content
of the file, up to 10 MB. `columns` is optional, for CSV: what each column is
(`ioc`, `type`, `comment` or `ignore`), if the guess was wrong.

```json
{ "text": "ioc,note\n203.0.113.7,C2\nnonsense,x\n", "columns": ["ioc", "comment"] }
```

The reply:

```json
{
  "format": "CSV",
  "iocs": [{ "ioc": "203.0.113.7", "ioc_type": "ip", "comment": "note: C2", "mark": "", "selected": true }],
  "problems": [{ "at": "line 3", "text": "nonsense", "reason": "..." }],
  "notes": ["The first line was read as headings: ioc, note."],
  "columns": [{ "name": "ioc", "used_as": "ioc", "example": "203.0.113.7" }]
}
```

`mark` says why to think twice, such as `revoked`. `selected` is false if it should
only be searched if the analyst asks. `columns` is empty except for plain CSV.
Everything in the file that could be an IOC is in `iocs` or in `problems`.

With `"report": true`, `text` is ordinary text such as a threat report, and `format` in the reply is `text`. Each IOC is listed once,
with the text around it as its comment. Whatever may not be meant as an IOC isn't `selected`, such as links that aren't
defanged, private addresses and file names.

## Very common values

Some values are in nearly every log, such as `8.8.8.8` or a private address. If an IOC
would find one, `POST /api/iocs` has `"common": {"value": "10.0.0.0/8", "what": "Private
addresses"}` on its line, and otherwise null. A search that is `ready` lists them in
`common`, as `[{"ioc": "10.1.2.3", "common": {...}}]`. This is only a warning: they are
searched and reported like any other.

## POST /api/iocs

Check an IOC list without searching. The list is either text or rows.

As text, it has one IOC per line. Blank lines and lines starting with `#` are
ignored. A type and a comment can follow, separated by commas or tabs.

```json
{ "iocs": "198.51.100.7\nbad[.]example,domain,from a report\nnot an ioc" }
```

As rows, only `ioc` is needed. `fields` limits this IOC to these fields. `*` in the
list stands for the ones that lauger finds, so `["*", "station"]` adds one.

```json
{ "iocs": [{ "ioc": "bad[.]example", "type": "domain", "fields": ["url.domain"], "comment": "C2" }] }
```

The reply to the first example:

```json
{
  "iocs": [
    { "ioc": "198.51.100.7", "ioc_type": "ip", "fields": ["*"], "automatic_fields": true, "comment": "" },
    { "ioc": "*.bad.example", "ioc_type": "domain+subdomains", "fields": ["*"], "automatic_fields": true, "comment": "from a report" }
  ],
  "lines": [{ "line": 1, "ioc": "198.51.100.7", "...": "..." }],
  "rejected": [{ "line": 3, "text": "not an ioc", "reason": "..." }]
}
```

- `iocs` has no duplicates. A duplicate adds its fields and comment to the first.
- `lines` has every line that was understood, with its number.
- Types are `ip`, `cidr`, `domain+subdomains`, `domain+exact`, `md5`, `sha1`,
  `sha256`, `email` and `filename`. `domain+subdomains` is written `*.bad.example`, and matches
  `bad.example` and every name below it. `domain+exact` matches only that name.
  You can also send `domain`, which means `domain+subdomains`, as does no type.
- For a URL, only the host is used, and the URL goes into the comment. Other text
  after an IOC also becomes a comment, unless it holds another IOC.

## Earlier searches of an IOC

Who already searched for an IOC, over what, and what was missed. Everyone sees that a
search was made. What it found needs the same access as the search itself, and showing
it is written to the [audit log](AUDIT.md).

An earlier search covers only its own data, range, fields and filters, as far as its
analyst could read them, and only events that were there at the time. So this never
says that an IOC needs no search.

`POST /api/history` takes `{"iocs": [{"ioc": "*.bad.example", "ioc_type":
"domain+subdomains"}]}`, written as `/api/iocs` replies them. It replies the same way,
without the IOCs that nobody searched for:

```json
{
  "iocs": [{
    "ioc": "*.bad.example", "ioc_type": "domain+subdomains",
    "searches": 3, "related_searches": 1, "hidden_results": false,
    "running": null, "latest": {...}, "latest_match": {...}
  }]
}
```

- `searches`: how many searched at least some data for this IOC. `related_searches`
  looked only for others that say something about it. 1,000 means 1,000 or more.
- `running`: a search that is planning or searching now, or null.
- `latest`: the newest that searched something, or null.
- `latest_match`: the newest with a match that you may see, or null.
- `hidden_results`: whether you may not see the results of some. Then a null
  `latest_match` does not mean that there was no match.

`GET /api/history?ioc=*.bad.example&ioc_type=domain%2Bsubdomains` replies with all of
them, newest first, including those that searched nothing: `{"searches": [...], "next":
"1766387712000.52"}`. For the next page, add `before` with the value of `next`, until it
is null. `limit` is 50 unless set, and at most 200.

Each search looks like this:

```json
{
  "id": "20261222T031500123Z", "created": "2026-12-22T03:15:00+00:00", "state": "partial",
  "owner": "bob", "yours": false, "can_read": true,
  "ioc": "*.bad.example", "ioc_type": "domain+subdomains", "relation": "same", "comment": "C2",
  "target": "logs-*", "from": "2026-01-01T00:00:00+00:00", "to": "2026-05-01T00:00:00+00:00",
  "filters": [], "fields": {...}, "ioc_fields": ["*"], "automatic_fields": true, "search_message": false,
  "searched": true, "tiers": ["hot", "warm", "cold", "frozen"], "left_out": null, "search_left_out": null,
  "indices": { "total": 206, "searched": 180, "partial": 1, "unmapped": 20, "not_searched": 5 },
  "coverage": "partial", "reasons": ["timed out"], "no_data_before": null,
  "result": "match", "events": 4, "events_minimum": true,
  "first_match": "2026-02-01T10:00:00+00:00", "last_match": "2026-02-03T10:00:00+00:00"
}
```

- `ioc` is what was searched for. `relation` compares it with what you asked about:
  `same`, `wider` (it includes yours, such as a range that holds an IP, so its matches
  can be of something else) or `narrower` (only the exact domain).
- `searched` is false if no data was searched for this IOC.
- `indices` counts what the results file confirms for this IOC. `unmapped` ones have no
  fields for it, or lack one that a filter needs. Null if the file is too old to say.
- Without access, `coverage` is that of the whole search, and `result`, `events`,
  `events_minimum`, `first_match`, `last_match`, `reasons` and `no_data_before` are null.

## POST /api/searches

Create a search and plan it, as the analyst who is signed in. Nothing is searched for IOCs until `start`,
unless `"start": true` is in the request. It then goes on by itself, but stays `ready` if a
tier needs a choice or there is no data in the range, and `message` says so.

```json
{
  "target": "logs-lauger.fake-default,lauger-fakedata-*",
  "iocs": "198.51.100.7\nbad.example",
  "last": "180d",
  "search_message": false
}
```

- `target`: data streams, indices or patterns, separated by commas. Can be left out with
  `templates`.
- `templates`: optional. See [Searching with templates](#searching-with-templates).
- Range: either `last` in days, or `from` and `to` (`to` defaults to now).
  `last` starts at midnight UTC of that day. The reply has the exact `from` and `to`.
- `iocs`: text or rows, as above.
- `filters`: optional. Only events that pass all of them are searched, such as
  `[{"field": "host.name", "operator": "is", "values": ["web-1", "web-2"]}]`.
  Operators are `is`, `is_not` (any of the values), `exists` and `not_exists`.
- `fields`: optional. What to add to the fields that lauger finds, and what to leave
  out, as described under [Fields](#fields).
- `search_message`: optional. Also search raw message text, which is very heavy.
- `name`: optional, at most 100 characters. Only for people, so it need not be unique.

Replies 201 with the search, as below, in state `planning`. A list with any
rejected line is refused with 400, and `rejected` is added to the error.

## GET /api/searches

The searches of everyone, newest first, in pages: `{"searches": [...], "next":
"1766373300123.42", "yours": {"active": 3, "waiting": 1}}`. Each is like the one below, without
`iocs`, `plan` and `report`, and with `matches`, the number of IOCs that match so
far. `matches` is null if nothing was searched yet, and then `coverage` is null too.
With `coverage` `partial`, `matches` is a minimum. `created` is when the search was
made, or null if its results file has another name.

- `name` is what the owner called it, or null. `first_ioc` helps to tell searches without a name apart.
- `left_out` lists what the analyst left out by choice, if nothing else is missing: tiers, such as `"frozen"`, and
  types of IOC that no data was chosen for (`"IPs"`, `"domains"`, `"hashes"`, `"email addresses"` or `"file names"`). The state is still `partial`.
  Otherwise it is null. Results of an IOC have it too, under the same rule, but only with tiers.

Query, all optional:

- `limit` (1 to 200, default 50) and `before` (the `next` of the page before). `next`
  is null on the last page.
- `find`: only searches with this text in the name, an IOC, a comment, `target`, the name of the
  owner, the state, or the field or values of a filter.
- `ioc`: the same, but only in IOCs and comments.
- `mine`: `true` for only your own.
- `name`, `data`: only searches with this text in the name, or in the names of their data or templates.
- `analyst`: an `id` from `GET /api/searches/analysts`, or `me`.
- `state`: one or more states, with commas. Here `left_out` is a partial search that only misses what its analyst
  left out by choice, and `partial` is any other.
- `result`: one or more of `match`, `no-match`, `incomplete` (nothing matched so far, but not everything was
  searched), either `left-out` (only tiers that the analyst left out by choice) or `partial` (more), `none` (nothing was searched yet) and `hidden` (you can't read the results, whatever they are).
- `tier`: one or more of `hot`, `warm`, `cold` and `frozen`, in which data was searched.
- `made_from`, `made_to`: days such as `2026-12-01`, both included, in UTC.
- `data_from`, `data_to`: the same, for searches whose time range has at least a part of these days.
- `sort`: `created`, `name`, `analyst`, `from`, `iocs`, `matched` or `state`, with `-` in front to begin with the
  largest. Without it, `-created`. What has nothing in that column comes last.

`tiers` in each search lists where data was searched. A tier in `left_out` can be in it too, if part of it was
searched before the rest was left out.

`yours` counts all your searches that are running or waiting for a turn, whatever the page
shows.

## GET /api/searches/ids and /api/searches/analysts

`ids` takes the same query, and replies with `{"ids": [...], "count": 84}`: your own searches that fit and are not
running, from all pages. `count` is everything that fits. `analysts` lists who made searches, as `{"analysts":
[{"id": "native1/ann", "name": "ann", "you": false}]}`. Neither is part of `/api/v1/`.

## GET /api/searches/{id}

Poll this while the search is `planning` or `searching`.

```json
{
  "id": "20261222T031500123Z",
  "created": "2026-12-22T03:15:00+00:00",
  "name": "Phishing kit, December",
  "first_ioc": "198.51.100.7",
  "left_out": null,
  "state": "searching",
  "coverage": "partial",
  "message": null,
  "target": "lauger-fakedata-*",
  "targets": {},
  "not_chosen": [],
  "from": "2026-06-25T03:15:00.123+00:00",
  "to": "2026-12-22T03:15:00.123+00:00",
  "search_message": false,
  "filters": [],
  "fields": { "ip": { "add": [], "leave_out": [] }, "...": {} },
  "templates": [{ "id": 1, "version": 3, "name": "Firewall", "type": "ip" }],
  "ioc_count": 2,
  "matches": 1,
  "iocs": [{ "ioc": "198.51.100.7", "ioc_type": "ip", "fields": ["*"], "automatic_fields": true, "comment": "" }],
  "plan": {
    "tiers": [{ "tier": "frozen", "indices": 90, "shards": 90, "events": 18000, "bytes": 5242880, "unsized_indices": 0 }],
    "total": { "indices": 180, "shards": 180, "events": 36000, "bytes": 10485760, "unsized_indices": 0 },
    "quiet": { "data": 1, "with_holes": 0, "holes": [], "count": 0 },
    "empty_indices": 0,
    "failed_indices": 0,
    "first_event": "2026-06-26T00:00:00+00:00",
    "no_data_before": null,
    "needs_choice": ["frozen"],
    "fields": {
      "indices": 180, "unread": 0,
      "types": [
        {
          "ioc_type": "ip", "asked": ["*"],
          "fields": [{ "field": "dst_ip", "type": "keyword", "nested": null, "indices": 150 }],
          "not_searchable": [{ "detail": "src_ip has type long", "indices": 10 }],
          "indices": 180, "indices_without": 20, "without": ["logs-mail-default"], "without_count": 1
        }
      ],
      "missing": ["mistyped_ip"],
      "suggested": { "ip": [{ "field": "client_address", "type": "keyword" }] }
    }
  },
  "report": {
    "coverage": "partial",
    "problem": "the search is not finished",
    "progress": { "done": 40, "total": 180 },
    "results": [
      {
        "ioc": "198.51.100.7", "ioc_type": "ip",
        "fields": ["*"], "automatic_fields": true, "comment": "",
        "matched_fields": { "dst_ip": 4 }, "indices_without_fields": 20,
        "result": "match", "coverage": "partial",
        "events": 4, "events_minimum": true, "events_saved": 4,
        "first_match": "2026-07-01T10:00:00+00:00",
        "last_match": "2026-07-03T10:00:00+00:00"
      }
    ],
    "tiers": [{ "tier": "frozen", "indices": 90, "searched": 0, "partial": 0, "excluded": 0 }],
    "no_data_before": null,
    "quiet": { "...": "as in the plan" },
    "not_searched": [
      {
        "index": "lauger-fakedata-2026.07.01", "reason": "timed out", "detail": "the search timed out",
        "ioc_types": ["ip"], "from": "2026-07-01T00:00:00+00:00", "to": "2026-07-01T00:01:00+00:00"
      }
    ],
    "not_searched_count": 1,
    "shards": {
      "total": 180, "answered": 178, "failed": 2, "unassigned": 0, "whole_indices": 0, "replicas": false,
      "summary": "2 of 180 shards timed out or failed. All of them were on hot-1.",
      "nodes": [{ "node": "hot-1", "shards": 90, "failed": 2 }, { "node": "hot-2", "shards": 90, "failed": 0 }]
    },
    "unmapped": [{ "fields": "domain", "indices": 180 }],
    "fields": { "...": "as in the plan" },
    "work": {
      "tiers": [{ "tier": "hot", "indices": 40, "events": 8000, "bytes": 2097152 }],
      "timeouts": 3, "queries_avoided": 2
    },
    "undated_events": null
  }
}
```

- `target` is all of the data. `targets` says which part of it each type of IOC is searched in, such as `{"ip":
  "logs-panw.*", "hash": "logs-edr.*"}`, if templates were used. Empty means that all of it is for every type.
- `not_chosen`: types in the list that no data was chosen for (`ip`, `domain`, `hash`, `email` or `filename`). They are not searched, so
  their results are never "no match". The report has it too.
- `plan` is null until planning is done, and after a server restart.
- `plan.tiers[].tier` is where the data really is. It can be a mix, such as
  `cold+frozen`. Sizes and shard counts are for primary shards.
- `plan.failed_indices`: indices that could not be looked up, for example because
  they are closed. The search goes on without them and reports them as not searched.
- `reasons`: only on results that were not searched for everywhere, once the search is
  finished. `timed out`, `failed`, `not searchable`, `excluded`, `limited by a role`, `unmapped` (no
  index has the fields), `no @timestamp` (a match has no time) or `not checked`
  (events without a time were not looked for), `not chosen` (no data for this type of IOC: see `not_chosen`), or
  `older version`: see `report.outdated`.
- `report.outdated`: true if an older version of lauger ran the search and missed ways in
  which some of these IOCs can be logged. Their results are then never "no match". It
  can't be started again, but `again` searches everything.
- `plan.no_data_before`: set if the data starts more than a day after `from`. The
  search says nothing about the time before it. If `total.indices` is 0, there is
  no data in the range at all.
- `plan.quiet`: data streams and groups of indices (`data` of them) without events for more than a day:
  the longest 200 `holes` of `count`, in `with_holes` of them. A hint only, from the first and last event of each
  index. `report.quiet` is the same, kept after a server restart.
- `unsized_indices`: indices on other clusters, which don't say how large they are. `bytes` leaves them out.
- `plan.needs_choice`: tiers that `start` needs a choice for.
- `plan.fields`: the fields found for each type of IOC, and in how many of the `indices` that are searched for it.
  `without` names the data streams and indices that have none, up to 20 of
  `without_count`. `missing` has names and patterns that were asked for and that no
  index has. `unread` indices are looked up again when they are searched.
- `matched_fields`: the fields that matched, and in how many of the saved events.
- `indices_without_fields`: indices that a "no match" says nothing about, because they
  have no field for this type of IOC.
- `report` is null until the first search, and `coverage` repeats the one in it.
- `report.progress`: indices done, and how many there are to search. After a server
  restart, `total` includes excluded ones. It is null for older files that did not
  record it. While searching, it can have `ends`: the `time` when it will probably end, `without` these tiers,
  for which that isn't known yet. It goes by how long the latest indices took, so treat it as a rough guess.
- `result` is `match`, `no match` or `partial`. While a search is unfinished, an IOC
  without matches is always `partial`, never `no match`.
- `events_minimum`: the count is a minimum, because not everything was searched.
- `events_saved`: at most 10,000 events are saved per IOC.
- `report.tiers`: indices `searched` completely, `partial` (some of it was not
  searched) and `excluded`. While searching, the rest are still to do. Empty for
  a stopped search after a server restart.
- `report.no_data_before`: the same as in `plan`, but kept after a server restart.
- `reason` is `timed out`, `failed`, `excluded`, `not searchable` or `limited by a role`.
- `not_searched` holds the first 200, with excluded ones last.
  `not_searched_count` counts all of them. `nodes` is there if a single shard is missing: the nodes that had a copy of it.
- `report.shards`: the shards that this search asked, each counted once. Null until the search is finished, and for older
  ones. `failed` ones timed out or failed for at least part of the time range, and `unassigned` of these are on no node.
  `nodes` has the ones with the most failed shards first. Elasticsearch doesn't say which copy answered, so with `replicas` a shard counts on
  each node that has one. `whole_indices` failed before any single shard was asked, such as closed ones, and their
  shards are not counted, unless they are on no node. `summary` says it in words, which can change. A hint for whoever runs the cluster.
- `work`: what the metrics count, over all runs of the search. Null in older files
  that did not record it.
- `expiry` (next to `report`): when the saved events will be removed: `{"days": 90, "removal":
  "...", "in_open_investigation": false, "kept": {"until": "...", "by": "bob", "reason": "...",
  "time": "..."}}`. `removal` is null while it is in an open investigation, and `kept` is null
  if nobody chose to. All of it is null if no events are saved, if events never
  expire, or if you may not see the results.
- `events_removed`: how many saved events of a result expired. They did match and are still
  counted in `events`, but no longer in `events_saved`. Never show them as if there
  were none. `report.events_removed_at` is when that last happened, or null.
- `undated_events`: matching events without an `@timestamp`, which are not in the
  results. If there are any, coverage is partial. Null if they have not been checked.

## POST /api/searches/{id}/start

Start a search, or carry on with one.

```json
{ "tiers": { "frozen": "search", "cold": "exclude" } }
```

Each choice is `search` or `exclude`, for `hot`, `warm`, `cold` or `frozen`. Tiers
left out of the request are searched, except those in `plan.needs_choice`, which
must be there or the reply is 409. Send `{}` if there is nothing to choose.
Excluded tiers can be searched later: call `start` again with `search`.

Replies 202 with the search. If the data has moved since it was planned, it is
planned again. If that brings up a tier that needs a choice, the search goes back
to `ready`, and `message` says so.

## POST /api/searches/{id}/again

Search for the same again, from the same start up to now. No body. The search
must be `stopped`, `partial`, `complete` or `failed`, or the reply is 409. For someone
else's search, the analyst needs read access to all its data, or the reply is 403. The new
search is theirs, and runs with their access.

It makes and plans a new search, and replies 201 like `POST /api/searches`. Call `start`
on that one. Results for indices that have not changed are copied from the earlier search,
as described in the [guide for analysts](docs/analysts.md#search-again).

The new search has the id of the old one in `earlier`, and its plan and report tell more:

```json
{
  "earlier": {
    "indices": 155,
    "from": [{ "search": "20261122T031500123Z", "created": "2026-11-22T03:15:00+00:00", "indices": 155 }],
    "problem": null, "owner": null, "earlier_to": "2026-11-22T03:15:00.123+00:00",
    "new": 1, "changed": 5, "unfinished": 0, "gone": 0
  }
}
```

- `indices`: how many are not searched again, and `from` the searches that really read
  them. That can be one before the earlier one.
- `problem`: why nothing can be used again, such as access that the analyst lost since. Then the counts
  after it are null.
- `owner`: who made the earlier search, if that is not the owner of this one.
- The rest is searched: `new` indices, `changed` ones (or not certain to be the same), and
  those that the earlier search left `unfinished`. Of these, parts that it did
  search are used if nothing changed.
- `gone`: indices of the earlier search without data in this range now. The new search
  says nothing about them.
- `new_matches`: only in the report. How many IOCs have matching events so far that the
  earlier search did not have.
- `plan.left`: `tiers` and `total` like those of the plan, for what is still to search.
- `report.results[].new_events`: matching events that the earlier search did not have, once
  the search is finished.
- `report.work.reused`: like `work.tiers`, for indices that another search read. The metrics
  leave them out.

## POST /api/searches/{id}/stop

No body. Finished work is kept. Replies 202; the state becomes `stopped` a
moment later.

## POST /api/searches/{id}/name

`{"name": "Phishing kit"}`, or an empty one to take it away. For a search of the caller, at any time. Replies with the
`name` as it was saved, without needless spaces. Not part of `/api/v1/`.

## POST /api/searches/{id}/delete

No body. Deletes a search of the caller for good, with its results file. The audit log keeps an entry. Searches
that repeated it keep the results that they copied. Not part of `/api/v1/`. Replies 409 while others rely on it:

- it is planning, waiting or searching, or a running search goes on from it
- it is in an investigation, open or closed. `investigations` in the reply lists them, with `id`, `title` and `status`
- someone chose to keep its events longer

## POST /api/searches/delete

`{"ids": [...]}`, at most 100. Deletes several searches one by one, by the same rules and with an entry in the audit log
for each. Not part of `/api/v1/`. Replies 200, also if some or all stay:

```json
{
  "deleted": ["20261222T031500123Z"],
  "staying": [{ "why": "investigation", "count": 1, "searches": [{ "id": "20261221T101500123Z", "investigations": [] }] }]
}
```

`why` is `not_yours`, `running`, `continued` (a running search goes on from it), `investigation`, `kept` or `gone`.
`searches` has the first 5, each as in the list, but without results. If something breaks, the error has `deleted` too.

`POST /api/searches/delete/check` takes any number of ids and deletes nothing. It replies with `can_delete`, a list of
ids, and `staying`.

## GET /api/searches/{id}/events

Saved events, in the order they were found.

Query: `ioc` (optional, exactly as in `results`), `limit` (1 to 1000, default
100), `filters` (optional, the same JSON as in a new search, but compared letter for
letter) and `after` (the `next` of the page before).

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

`next` is null on the last page. While a search is searching, more may still come.
`events_removed` is how many more there were for this IOC, or for all, that expired.

## GET /api/searches/{id}/events.csv

The same events as a CSV download, with optional `ioc` and `filters`. Columns: `timestamp`,
`ioc`, `ioc_type`, `comment`, `index`, `id`, `event` (the whole event as JSON). For events
that expired there is one line for each IOC, with `NOT IN THIS FILE` and their number as `event`.

## GET /api/searches/{id}/timeline

How many saved events there are in each step of time, with optional `ioc` and
`filters`: `{"from": "...", "step_ms": 86400000, "counts": [0, 4], "events": 4,
"unplaced": 0}`. `unplaced` events have no usable time. `events_removed` expired
and are not in the counts.

## GET /api/searches/{id}/affected

The computers, users and addresses in its saved events, those with the most IOCs first, at most 1,000:
`{"affected": [{"kind": "computer", "field": "host.name", "name": "pc-017",
"address": "10.20.4.17", "iocs": ["192.0.2.77"],
"events": 4, "first": "...", "last": "..."}], "total": 9, "nameless": 0, "complete": true}`. `kind` is
`computer`, `user` or `address`, which is the other side of the IOC. A computer that was
only seen with one address has it in `address`, without a line of its own. `nameless` events have none of them. If
`complete` is false, some matching events were not searched for, not saved, or have expired.
`GET /api/investigations/{id}/affected` does the same for all searches in an investigation that you may see,
without matches that someone called expected. Their number is in `expected`. A search also has
`"over_time": {"from": "...", "step_ms": 86400000, "iocs": [{"ioc": "192.0.2.77", "ioc_type": "ip", "counts": [0, 4],
"unplaced": 0}], "total": 1}`, with the saved events of at most 100 IOCs in at most about 60 steps. Those in the most steps come first. Not part of `/api/v1/`.

## GET /api/searches/{id}/query

The whole search as one Elasticsearch request, to check it or run it in Kibana:
`{"request": "GET logs-*/_search", "body": {...}}`.

## GET /api/searches/{id}/kibana

`?ioc=198.51.100.7&ioc_type=ip` replies `{"address": "https://..."}`, which opens the matches of
this IOC in Kibana's Discover. Needs access to the results. It is 404 without a match, or if no admin
has set where Kibana is: then `kibana` in the search is false. Not part of `/api/v1/`.

`GET /api/searches/{id}/kibana/around?field=host.name&value=pc-017&time=2026-07-01T10:00:00Z` replies the same with a link to
all events of a computer, user or address from an hour before that time to an hour after, in all data of the search and
without its filters. `field` is one that `affected` replies with.

## GET /api/searches/{id}/file

The whole results file (NDJSON), which `lauger search --resume` also accepts.

## POST /api/searches/{id}/keep

`{"until": "2027-07-01T00:00:00Z", "reason": "..."}` keeps its saved events until then, at
most 366 days from now, or `{"until": null}` lets them expire as usual. Needs access to the
results. Admins can end it without that. Replies `{"kept": ...}`, as in the search.
`POST /api/investigations/{id}/keep` does the same for all searches in an investigation.

## Investigations

Searches about one incident, with what people wrote about them. Everyone can read and
change all of them. Results are only in the report, and only from searches that you may
see.

- `GET /api/investigations` lists them, last changed first: `{"investigations": [...],
  "next": "...", "tags": [...], "people": [...]}`. Optional: `status` (`open`, `closed`
  or `all`, default `open`), `text` (in the title, summary, conclusion, notes, tags or
  IOCs), `person` (an id from `people`, or `me`), `tag`, `search` (the id of a search in it),
  `limit`, and `before` with the `next` of the page before.
- `POST /api/investigations` makes one: `{"title": "...", "summary": "...", "link":
  "https://...", "tags": ["phishing"], "searches": ["<id>"]}`. Only `title` is needed.
  Replies 201 with the investigation.
- `GET /api/investigations/{id}` has everything but results: `version`, `title`,
  `summary`, `link`, `status`, `conclusion`, `owner` (the lead), `people`, `tags`,
  `searches`, `steps`, `timeline`, `notes`, `changes` and `known_people`. `timeline` is null for whoever may not read it, which
  `reads_timeline` says too. `can_change_people` says whether they may change `owner` and `people`; if not, that is 403.
- `POST /api/investigations/{id}` changes the parts it names: `{"version": 3, "title":
  "...", "summary": "...", "link": "...", "tags": [...], "owner": "<person>", "people":
  ["<person>"], "status": "closed", "conclusion": "..."}`. Closing needs a conclusion. A
  closed one refuses all other changes with 409 until its `status` is `open` again.
- `POST /api/investigations/{id}/searches`: `{"add": ["<id>"], "remove": ["<id>"]}`.
- `POST /api/investigations/{id}/notes`: `{"text": "..."}`.
- `POST /api/investigations/{id}/notes/{note}`: `{"version": 1, "text": "..."}`. An empty
  text removes the note. `GET` lists all its `versions`.
- `POST /api/investigations/{id}/steps` adds something to do: `{"text": "...", "person": "<person>"}`. `person` is optional.
- `POST /api/investigations/{id}/steps/{step}` replaces it: `{"version": 1, "text": "...", "person": null, "done": true}`. An
  empty text removes the step.
- `POST /api/investigations/{id}/timeline` adds something that happened: `{"time": "2026-07-01T10:00:00Z", "text": "..."}`.
- `POST /api/investigations/{id}/timeline/{entry}` replaces it: `{"version": 1, "time": "...", "text": "..."}`. An empty text removes it.
- `GET /api/checklists` has the checklists of the team: `{"checklists": [{"id": 1, "version": 2, "name": "Phishing", "owner":
  "bob", "steps": ["..."], "changed": "...", "can_change": true}]}`. `POST` adds one: `{"name": "...", "steps": ["..."]}`, with up to
  50 steps. `POST /api/checklists/{id}` replaces one and also takes its `version`, and `/delete` below that takes `{}`. Only the owner and admins can do that, or everyone if admins chose that.
- `POST /api/investigations/{id}/checklist` adds the steps of one that aren't there yet: `{"checklist": 1}`.
- `POST /api/investigations/{id}/marks` says what a match is: `{"ioc": "...", "ioc_type":
  "ip", "mark": "expected", "reason": "...", "replaces": null}`. `mark` is `expected`,
  `suspicious` or null, and `replaces` is the `id` of the mark you saw, if any. It needs
  access to the match, and replies with the report.
- `POST /api/investigations/{id}/marks/several` does it for several, or for none if one can't be saved: `{"iocs": [{"ioc":
  "...", "ioc_type": "ip", "replaces": null}], "mark": "expected", "reason": "..."}`.

`version` is the one you started from. If someone was faster, the reply is 409 with
`current`, and nothing is saved. Send yours again with the version in there to replace it.

### GET /api/investigations/{id}/related

Up to 5 other investigations that searched for the same IOCs, those with the most first:
`{"related": [{"id": 4, "title": "Beacons", "status": "open", "updated": "...", "shared": 7, "iocs": [...]}]}`. `iocs` has up to 3
of the `shared` ones. Very common values are left out, and only the first 1,000 IOCs are compared. It doesn't say whether anything matched.

### GET /api/investigations/{id}/report

What the searches found and covered together. `report.html` is the same as a page to
hand on, and `report.csv` as a table of IOCs.

```json
{
  "coverage": "partial", "matches": 1, "no_matches": 0, "no_matches_until": 0, "partial": 1, "hidden_searches": 1,
  "indices": 180, "from": "...", "to": "...", "no_data_before": null, "filters": [], "left_out": [],
  "searches": [{ "id": "20261222T031500123Z", "part": "counted" }],
  "results": [{
    "ioc": "198.51.100.7", "ioc_type": "ip", "comment": "", "fields": ["*"], "automatic_fields": true,
    "result": "match", "until": null, "coverage": "partial", "reasons": ["hidden"], "events": 4, "events_minimum": true,
    "first_match": "...", "last_match": "...", "matched_fields": ["dst_ip"],
    "indices": { "total": 180, "searched": 160, "partial": 0, "unmapped": 20, "not_searched": 0 },
    "searches": [{ "id": "20261222T031500123Z", "result": "match" }], "gaps": 0, "mark": null
  }],
  "gaps": [[{ "data": "logs-web", "reason": "excluded", "indices": 3, "from": "...", "to": "..." }]],
  "made": "...", "made_for": "bob"
}
```

- `result` is `no match` only if the searches together covered everything that any of
  them had in scope, for this IOC. It is `no match until` if they covered all of it up to
  the time in `until`, and only newer events are missing. Then `coverage` is `partial`, and
  the CSV file has the time in `result`. Anything else without a match is `partial`. Both have
  `reasons`: `not asked`, `other times`, `filters`, `fields`, `not searched`, `timed out`,
  `failed`, `excluded`, `not searchable`, `limited by a role`, `not checked` (events without a time), `no
  @timestamp`, `unmapped`, `not chosen` (no data for this type of IOC), `no data`, `hidden`, `running`, `nothing searched` or `lost`.
- `events` is the most that one search saw, because searches can overlap.
- `left_out` of a result lists tiers, if analysts left them out by choice and nothing else is missing. Otherwise it is
  null. `tiers` are those that were searched, without these.
- `filters` and `left_out` (fields) of the report are what all of the searches have in common.
- `events_removed_at`: when saved events of these searches last expired, or null. Results
  and counts still include them.
- `gaps` of a result is the place of its list in `gaps`.
- `part` is `counted`, `running`, `nothing searched`, `hidden` or `lost`.
