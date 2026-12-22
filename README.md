# lauger

lauger ("log auger") searches Elasticsearch for indicators of compromise (IOCs)
over long time ranges, and reports exactly what was and wasn't searched.

It sits beside Kibana. Searching months of logs there often means splitting the
range into many separate queries and keeping track of them by hand. With lauger
you give it one IOC list and one range. It splits the work up, retries what
fails, and tells you if any of the data was missed.

lauger only reads from Elasticsearch. It does not enrich or score IOCs.

> **Status:** early. It has been tried on small Elasticsearch 9.5 clusters, with real
> cold and frozen data, and on a simulated large one. It has not been tried on a real
> cluster at production scale. Claude, the AI that helped write it, has reviewed its
> security, but no independent person has. See [Limits](#limits).

## Set up

You need [Rust](https://rustup.rs) 1.88 or later, and an Elasticsearch API key.
The key needs these index privileges on the data you want to search:

| Privilege | Used for |
|---|---|
| `read` | Searching |
| `view_index_metadata` | Listing indices, their fields and their shards |
| `monitor` | Index sizes |

Give the key nothing that can write.

Data streams need nothing more. Standalone indices get a new name when they reach
cold or frozen, and access goes by name. So a key for `firewall-*` also needs
`restored-firewall-*` and `partial-*firewall-*`. Without those, lauger reports the
renamed indices as not searched.

Create a file named `.env` in the project folder. Git ignores it.

```
ELASTIC_URL=https://elasticsearch.example.com:9200
ELASTIC_API_KEY=your-encoded-api-key
```

`ELASTIC_API_KEY` is the "encoded" form that Kibana shows when you create a key.
Then build:

```
cargo build --release
```

The program is `target/release/lauger` (`lauger.exe` on Windows). The examples
below call it `lauger`. Run it from the project folder, so that it finds `.env`.

Don't run the programs in `src/bin`. They write test data to the cluster.

## IOC lists

One IOC per line. Blank lines and lines starting with `#` are ignored.

```
# From a report
203.0.113.7
198.51.100.0/24
bad[.]example[.]com
*.bad.example
44d88612fea8a8f36de82e1278abb02f
```

IPs, IP ranges, domains, MD5, SHA-1 and SHA-256 are supported. `bad.example`
also matches every subdomain, and means the same as `*.bad.example`. To match only
that exact name, which is lighter to search, write `bad.example,domain+exact`.

lauger works out each type. A type and a comment can follow the IOC, after commas:
`setup.exe,domain,from a report`. Without the type, names that end like a file are
refused. For a URL, lauger searches for the host only. If any line is not
understood, the whole list is refused, so no IOC is silently dropped.

### Import from MISP, STIX or CSV

```
lauger import report.json --out iocs.txt
```

This reads a MISP export (JSON or CSV), a STIX 2 bundle or a CSV file, and writes an
IOC list to check and then search. On the web page, select **Import file** or drop
the file on the table. Files are read, never fetched.

- Indicators that are revoked, expired, deleted or not marked for detection
  (`to_ids`) are shown but not selected. So are observables that are not indicators,
  and URLs, because only their host can be searched. In the list they are commented out.
- Whatever can't be searched is listed with the reason, such as email addresses, and
  STIX patterns that join conditions with AND.
- For CSV, lauger guesses what each column is. Change that on the page, or with
  `--columns ioc,type,comment,ignore`.
- A file can be up to 10 MB and hold 10,000 IOCs.

## Use it from the command line

See what a search would cover, without searching for any IOCs:

```
lauger plan "logs-*" --last 180d
```

This lists each index with its data tier, time range, event count and size.

Then search:

```
lauger search "logs-*" --iocs iocs.txt --last 180d
```

- Data streams, single indices and patterns all work, separated by commas. Quote
  patterns. If one of several matches nothing you can see, lauger stops and names it.
- Faster tiers are searched first. lauger asks before searching the frozen tier.
  Use `--yes` to search it without asking, or `--no` to leave it out.
- `--confirm cold,frozen` changes which tiers it asks about.
- One request runs at a time. `--parallel 4` is faster, but puts more load on the
  cluster. At most half of the requests use frozen data at the same time, unless
  `--parallel-frozen` says otherwise.
- `--search-message` also searches raw message text. This is very heavy.
- `--fields ip=station,*_peer` adds fields to search for IPs, and `--leave-out
  ip=nat.*` leaves some out. They also take `domain=` and `hash=`. See
  [Which fields are searched](#which-fields-are-searched).

Results are saved in `lauger-search-<time>.ndjson`, or in the file given with
`--out`. If a search is cut off, or something was missed, carry on from that file.
Only what is missing gets searched:

```
lauger search --resume lauger-search-20260102T030405Z.ndjson
```

The exit code is 0 only if everything in scope was searched. It does not say
whether anything matched.

### Which fields are searched

Field names differ between sources, so lauger reads the mapping of each index and
searches it by the fields it has:

- **IPs**: every field of type `ip`, and names such as `dst_ip` that are stored as text.
- **Domains and hashes**: by name. lauger knows the
  [ECS](https://www.elastic.co/docs/reference/ecs) names and common ones from other
  sources, such as `url_domain` and `file_sha256`.
- **Flattened fields**, which keep a whole object as one field: in all of their keys, for
  every type of IOC.
- **What you add**, as names or as patterns such as `*_ip`.

To see the fields in your data, and others that may hold IOCs:

```
lauger fields "logs-*"
```

This only reads mappings. Three kinds of field are left out unless you add them:
`host.ip` and `observer.ip`, because a machine's own address is in all of its events,
and `threat.*`, because it holds known IOCs and not what happened.

### Search only new data

To look for the same IOCs again later, repeat the search from its results file:

```
lauger search --again lauger-search-20260102T030405Z.ndjson
```

In the browser, select **Search again** on a finished search, then **Search up to now**. It covers the same data and
IOCs from the same start up to now, but only reads what is new or has changed. Results
for the rest are copied from the earlier search, and the page says how many indices that
is, from which search, and why. IOCs with events that the earlier search did not have
show as "2 new".

This does not go by dates. Elasticsearch numbers every write to an index, so lauger can see
that nothing was added, changed or deleted, without reading any events. Results are used
again only if all of these are the same as then:

- the number of the last write to each shard, and the number of events in the range
- which index it is, also after ILM moved it to cold or frozen
- the IOCs, the filters, and the fields that would be searched
- who searches: the user name, the roles and the API key

So an event that arrives late is found, however old its `@timestamp` is. An index that got
one is searched again in full, as is any index that lauger is not sure about. Of an index
that the earlier search did not finish, only the missing part is searched.

**Search up to now** also works on a colleague's search, for example one that stopped
while they are away. It makes a search of your own, which runs with your access and names
both of you. You need read access to all the data that theirs covers, without roles that
hide documents or fields. Its results are then used for every index that has not changed
and in which you see as many events as they did. Their search stays as it was.

Good to know:

- Two changes go unnoticed: a runtime field that got another script but kept its name and
  type, and a role that was changed to show other events, but exactly as many. To
  read everything again, select **Search again** and **Fill in the form**, or leave out
  `--again`.
- Data that was deleted since is not in the new search. lauger says how many
  indices that are, and the earlier search keeps its results.
- Searches made before this existed did not save the write numbers, so the first time
  everything is searched.
- From Elasticsearch 9.2, ILM can copy an index before it freezes it. lauger still
  recognizes the index of a data stream, but searches a standalone one once more.

## Use it from the browser

```
lauger serve
```

Open <http://127.0.0.1:8080>. Paste IOCs into the table, one per
line or as columns from a spreadsheet. lauger fills in the type, how it is matched,
the fields to search and a comment. Change any of it, and add filters such as
`host.name is web-1` to search only some of the events. Then choose the data and the time range,
and select **Search**. The data of your last search is already chosen. If the range
includes frozen data, lauger first asks whether to search it. To see what would be
searched before anything is, select **Check coverage first**, and then **Start search**.

An IOC that is in nearly every log, such as `8.8.8.8` or a private address, gets a
warning, and lauger then always shows the coverage first. It never removes the IOC: you
can, or search for it like any other. [Admins](#admins-and-limits) keep the list of these values.

Point at an icon, or move to it with the Tab key, to see what it does.

**Select all** picks everything you can search, or only what is shown while the list
is filtered. **Save as template** keeps the selection under a name for later searches.
Patterns in a template are matched again for each search, so they include new data.

**Fields** shows where lauger will look for IPs, domains and hashes in the chosen data.
Change it to add fields or patterns, or to leave some out. A template keeps this too.

Searches run on the server, so you can close the tab and come back. If the server
stops, unfinished searches can be carried on after it restarts. Results are saved in
the `searches` folder, or the one given with `--dir`. See [Stored data](#stored-data).

The bell tells you when a search ends, needs a choice or finds its first match, and the
title of the tab shows the state of the open search. On a colleague's search, select
**Tell me when this search ends**. You hear about matches only if you may read the data.
If nobody uses the page for an hour, it signs out, and the title says **Sign in**.

In the results you can sort, filter, see matches over time, and open events to
filter for or filter out their values. **Show query** gives you the search as one
Elasticsearch request for Kibana. **Search again** offers what works for that search, and
says what each choice reads: only what is missing, everything up to now without what has
not changed, or the form filled in with the same settings. Filters and changed fields narrow what was searched, so the results
always show them.

**Investigations** keep the searches about one incident together, with notes, tags,
a lead and other people, and a link to the case in another tool. Add a search from its
own page, or make a new one from the investigation. Its results are put into one table,
which only says "no match" if the searches together covered the same data, times and
fields for that IOC. **Search again** fills the search form with the IOCs that are still
partial. The report downloads as a web page to read or print, and as CSV. Close an
investigation with a conclusion, and it can still be found years later by its
title, notes, tags, people or IOCs. If two people change the same thing, the second one
sees the other version before anything is saved.

**Metrics** shows what lauger has done for the team: events and data covered, IOCs
checked, matches, and an estimate of the time saved. The estimate is the number of
extra queries that the same searches would have taken by hand, times the minutes for
each one. Anyone can set the minutes. Searches from older versions don't have all of
these numbers, and are left out where they don't.

The page uses a JSON API, described in [API.md](API.md). Scripts can use it too, with an
Elasticsearch API key on each request: see [Scripts](API.md#scripts).

### Share it with a team

By default the page is for one person, on this computer only. To let others use
it, turn on sign-in and HTTPS:

```
lauger serve --sign-in --listen 0.0.0.0 --port 8443 --tls-cert cert.pem --tls-key key.pem
```

lauger refuses to listen beyond this computer without both. `cert.pem` needs the
name that analysts type in the browser, and any chain certificates.

- **Analysts sign in with their own Elasticsearch access:** a user name and
  password, an API key, or [single sign-on](#single-sign-on).
- **Elasticsearch decides what each analyst can see.** lauger searches as the
  analyst and has no user list. Everyone needs the index privileges listed in
  [Set up](#set-up). Users without any role in Elasticsearch can't sign in. The server needs `ELASTIC_URL`, but no `ELASTIC_API_KEY`.
- **Everyone can use every template,** and sees the names in it. Only its owner can
  change it. A template gives nobody access to more data.
- **Everyone sees every search:** who ran it, its IOCs, filters, range, status and
  coverage. Matches and events also need read access to all the data streams and
  indices that the search covers, without document or field level security. An analyst
  without that can run the same search as themselves. Only the owner can start a
  search, and only the owner or an [admin](#admins-and-limits) can stop it. An API key that was given fewer privileges than its user counts as an
  analyst of its own.
- **An audit log says who did what:** signed in, searched, opened or exported results.
  [AUDIT.md](AUDIT.md) says what is in it, who can read it, and how to send it to
  another system.
- **Running searches carry on** after the tab closes or the analyst signs out.
  Credentials are only kept in the server's memory. After a restart, analysts sign
  in again, and the **Searches** page offers to carry on with all that were cut off.
- Sessions end after 12 hours, or 1 hour without use. Failed sign-ins are limited
  to 4 per user name and 20 per address in 15 minutes.

#### Admins and limits

Analysts take turns: each gets an equal share of the requests to Elasticsearch, however
many searches they run. For the rest there are admins:

```
lauger serve --sign-in --admin-role lauger_admin ...
```

Everyone with that Elasticsearch role is an admin. The role can be empty, because
lauger only looks at its name, and Elasticsearch stays the place where you give and take
rights. Taking the role away works within about 5 minutes. Without `--admin-role` there
are no admins, and none of the limits below apply. API keys are never admins.

The **Admin** page shows what is running and how busy it keeps the cluster. There an
admin can:

- **Stop anyone's search,** with a reason. Its owner sees who did it and why, keeps
  what was found, and can carry on.
- **Give a search low priority,** with a reason. All other searches then go first, until
  an admin takes it back.
- **Limit searches and requests at once,** for each analyst and for the whole team.
  Searches above a limit wait and begin by themselves. Requests can't go above
  `--parallel` and `--parallel-frozen`.
- **Set hours for frozen data,** in UTC, for example from 20:00 to 06:00. Searches do all
  other data at any hour, then wait and go on by themselves. Those that wait like this
  don't count towards the limits, so more than the limit can be running when the hours
  begin. Restarting the server stops them, like all searches.
- **Pause new searches,** for example during an upgrade. Those that are running go on.

- **Send messages to a channel** of the team's chat when a search ends. See
  [below](#messages-to-a-channel).
- **Link an old user name to a new one.** lauger names owners by realm, so someone who
  moves to single sign-on is a new user. After the link, their old searches and templates
  are theirs again. They can stop those searches but not start them: **Search up
  to now** makes a new one with their present access. Make sure that both names are the
  same person. A wrong link shows nobody any results, because results under a linked
  name need read access from everyone, and it can be removed.

- **Keep the list of very common values,** such as public DNS servers, private addresses
  and your own domains. Analysts get a warning before they search for one. It is still
  searched. The list starts with some that every team has. Without admins it stays as it is.
- **Let saved events expire,** as [below](#expiry-of-saved-events).
- **Read the [audit log](AUDIT.md),** to see who searched, opened or exported what. That
  they looked is in the log too.

Admins see no more data than other analysts: matches and events still need read access to
all the data that a search covers. What they do is in the audit log.

#### Messages to a channel

lauger can write in a channel of Slack, Mattermost or another chat that takes
`{"text": "..."}` when a search ends or needs a choice. Whoever runs the server
first allows the site of the chat:

```
lauger serve --sign-in --admin-role lauger_admin --webhook-site https://chat.example.com ...
```

Then an admin sets the address of an incoming webhook on the **Admin** page. It must be on
that site, so an admin can't make the server send requests to anything else. It is saved
only if a test message gets there. Before that, and without the option, nothing is sent.

A message has the name of the data, the state and a link. It never says whether
something matched, because the channel may have readers without access to the data. If
the names of data streams are a secret too, don't use this.

The address is a secret, because whoever has it can write to the channel. It is kept in
`lauger.db`, not encrypted, and so in backups too. It is not on the page, in the audit log
or in the output. If someone may have seen it, make a new one in the chat.

If the chat does not answer, lauger tries twice more and then gives up. The Admin page
says whether the last message was delivered. A restart loses messages that were not sent
yet, but the bell in the page still has the news.

#### Behind a load balancer

If HTTPS ends at a load balancer or reverse proxy, such as an AWS Application Load
Balancer, name it instead of a certificate:

```
lauger serve --sign-in --listen 0.0.0.0 --port 8080 --public-url https://lauger.example.com --proxy 10.0.0.0/16
```

`--proxy` is where the load balancer's connections come from. Keep it as narrow as
you can, because lauger believes what these addresses say about the analyst's address.
Everything else is refused. The load balancer must keep the `Host` header and set
`X-Forwarded-For` and `X-Forwarded-Proto`. AWS does this if the "preserve host
header" setting is on. `GET /health` is for its health checks, and `GET /ready` also notices
a full disk.

Passwords cross the network between the load balancer and lauger. To encrypt that
part too, add `--tls-cert` and `--tls-key`, and have the load balancer use HTTPS.

#### Single sign-on

lauger can use the same SAML or OpenID Connect provider as Kibana. Elasticsearch
checks the sign-in and maps the analyst to roles, as it does for Kibana. An Elastic
admin has to set this up:

1. Check that the license includes single sign-on, and that the token service is on
   (`xpack.security.authc.token.enabled`). It is by default when Elasticsearch uses
   HTTPS.
2. Register lauger with the identity provider as an application of its own, with one
   of these addresses to return to:
   - SAML: `https://lauger.example.com/sso/saml`
   - OpenID Connect: `https://lauger.example.com/sso/oidc`
3. Add a realm for lauger to Elasticsearch. Kibana's can't be shared, because each
   realm has one address to return to. Copy the settings of Kibana's realm, and
   change these:
   - SAML: `sp.entity_id` and `sp.acs` (the address above).
   - OpenID Connect: `rp.client_id`, `rp.client_secret` (in the keystore) and
     `rp.redirect_uri` (the address above). `rp.response_type` must be `code`.
4. Make role mappings for the new realm that give analysts the index privileges
   listed in [Set up](#set-up). Mappings that name Kibana's realm don't apply to it.
5. Create a user for lauger itself, with a role that has only the cluster privileges
   `manage_saml` or `manage_oidc`, and `manage_token`. It can't read any data.

Set `ELASTIC_SSO_USER` and `ELASTIC_SSO_PASSWORD` to that user, in `.env` or the
environment. Then name the realm, and a label for its button if you like:

```
lauger serve --sign-in --sso saml:lauger-saml="Company account" ...
```

`--sso` can be repeated. Good to know:

- Elasticsearch's access tokens last about 20 minutes, so lauger renews them for as
  long as a search runs, up to 7 days. After that, the analyst signs in again and
  carries on with the search.
- Analysts start from lauger's page. A tile in the identity provider's portal should
  link to that page.
- Signing out of lauger does not sign out of the identity provider.

#### Good to know

To try sign-in on one computer, use `lauger serve --sign-in`. Use a separate
`--dir` for each cluster, because user names can mean different people there. A new
certificate is picked up when the server restarts.

## Stored data

The results folder holds one file for each search, and `lauger.db` with what the team
saves, such as templates, investigations and settings.

- **One server for each folder.** A second one refuses to start.
- **A search over many indices has a large file,** because it lists each one and how it was
  searched: about 0.7 MB for every 1,000 indices, plus the events it saves. So 10,000 searches
  of 18,000 indices take about 130 GB. Deleting old events does not make that part smaller.
- **Use a local or block disk,** such as AWS EBS. The database is not safe on a network
  file system such as EFS or NFS.
- **Only the account that runs lauger can read the files,** on Linux and macOS. On
  Windows they get the access rights of the folder. They are not encrypted.
- **Upgrades keep everything.** A new version of lauger updates the database when it
  starts, all or nothing, and keeps a copy such as `lauger.db.version-2`. An older
  version refuses to open a newer database. To go back, stop lauger, delete `lauger.db`,
  `lauger.db-wal` and `lauger.db-shm`, and rename the copy to `lauger.db`. What was saved
  after the upgrade is lost, but not searches.
- **From versions before the database,** `templates.json` and `metrics.json` are taken
  over once and then no longer used.

### Expiry of saved events

Results files hold copies of the events that matched, and lauger keeps them until an admin
sets a limit. On the **Admin** page, enter a number of days and choose **Show what this
would remove**. Only then can you turn it on. Nothing in Elasticsearch ever changes.

- **What goes:** the saved events that lauger read longer ago than the limit. This can't
  be undone.
- **What stays:** what was searched and what was not, which IOCs matched, how often, in
  which fields, and when first and last. So a match stays a match, "searched before" still
  works, and pages and files say that events were removed. There is no setting to remove these
  too. An IOC can itself say something about a person, so check whether your rules allow that.
- **When:** the first events go 7 days after the limit was set or made shorter, and then
  every hour. The page of a search shows its date.
- **Keeping events longer:** whoever can see the results can choose **Keep them longer**, with
  a reason and for up to a year at a time. Admins see what is kept, and can end it.
- **Investigations:** searches in an open one are left alone, and for 14 days after it was closed.
  After that, a closed one can be kept in the same way.
- **Search up to now** copies events from the earlier search. They expire as early as the
  originals do.
- **Other copies are not touched:** backups, and files that people downloaded. Delete old
  backups yourself. A restored backup brings back its events, until they expire again.

Without `--admin-role`, nothing expires. If the events of a search can't be removed, for example
because its file is damaged, the Admin page says so.

### Back up and restore

```
lauger backup /backups/lauger-2026-12-22
```

This copies everything to a new folder, and the server can keep running. A search that
is running is saved as it is at that moment, and can be carried on after a restore. Run
it every night, for example with cron, on the computer that runs lauger and as the same
user. Use `--dir` if the server has one. Then copy the result to another disk. The exit
code is 0 only if the backup is complete. lauger never deletes old backups.

To go back to one, stop the server, move the old results folder away, and run:

```
lauger restore /backups/lauger-2026-12-22
```

This first checks that nothing in the backup is missing or damaged. It never overwrites
anything, so the results folder (or `--dir`) must be new or empty. Backups hold the same
log data as the results folder, so protect them like it. Certificates, `.env` and
service settings are not in them.

## What the results mean

| Result | Meaning |
|---|---|
| **match** | At least one event matched. |
| **no match** | No events matched, and everything in scope was searched. |
| **partial** | No events have matched so far, but not everything in scope was searched. The IOC could still be there. |

A match can also have partial coverage. Its event count is then a minimum, such
as `4+`.

Anything that was not searched is listed with the index, the time range and the
reason: it timed out, failed, was excluded, or has a field that can't be searched.
[GLOSSARY.md](GLOSSARY.md) defines all the terms.

### What "no match" does not tell you

"No match" covers the fields that lauger searches, in the data that exists and
that the API key or signed-in analyst can see. Check these before relying on it:

- **Data that is gone or never arrived.** If the data starts well after the start
  of your range, lauger says so ("NO DATA before"), but the search can still be
  complete. It does not look for gaps in the middle of the range.
- **Data the key can't read.** Elasticsearch leaves out indices that a pattern
  matches but the key has no access to, and lauger can't see that they exist.
- **Events that a role hides.** If a role of whoever searches hides some documents or
  fields, results are partial, "limited by a role". One case goes unnoticed: an API key
  with roles of its own, whose owner has a role that hides fields.
- **Other fields.** lauger shows which fields it searches, and suggests others that
  may hold IOCs, but it can't recognize every name. An IOC that is only in another
  field or in raw text is not found. `--search-message` adds the `message` field. It
  does not apply to IP ranges or domains with subdomains, which can't be looked up in
  text. Domains with the type `domain+exact` are looked up there.
- **IPs stored as text.** They only match if the field holds nothing but the address,
  so `198.51.100.7:443` and `::ffff:198.51.100.7` are not found. IPv6 addresses are found in their usual
  spellings. IPv6 ranges need a field of type `ip`, and make a result partial where
  there is none.
- **Unmapped fields.** If some indices have no field for a type of IOC, lauger
  counts and names them but still says "no match". If no index has one, the result is
  "partial". The same goes for a filter's field: events without it can't pass
  `is` or `exists`. Flattened fields are searched, but an index with no other field
  still counts as having none.
- **Values that Elasticsearch did not index.** It keeps an event even if a value doesn't
  fit its field, is too long, or is in a field that the mapping leaves out. Where that
  affects a field for IOCs, lauger makes the result partial and names the field. For
  fields that are not mapped it looks at 50 events of each index, so a rare one can be
  missed. Elasticsearch does not report values that are too long for a flattened field.
- **Runtime fields.** They are searched, but Elasticsearch runs a script on every event.
  On large indices that can time out, and then the result is partial.
- **Subdomains of exact domains.** With the type `domain+exact`, only that exact
  name is found.
- **Events without an `@timestamp`.** They can't match a time range. lauger warns
  if any of them match an IOC, but leaves them out of the results.
- **New events.** A search covers what was indexed when it started. An investigation
  puts searches of different days together, and expects events to arrive within 3 days.
  One that arrives later, after the search of its time, is missed.

## Limits

- **Not proven on a large cluster.** lauger is tested against a simulated one: 200
  data streams, 18,000 indices in four tiers, 100 IOCs and 40 searches at once, with
  timeouts, failed shards, and indices that move or disappear. That checks its
  bookkeeping, not the speed of Elasticsearch. Real cold and frozen data has been
  tried, but only on the small cluster in [lab](lab/README.md), with snapshots on a
  local disk instead of cloud storage. The load on a busy cluster has not been tried. Start with a short range and the
  default limits.
- **Without `--sign-in`, one user on one computer.** Everyone who can open the
  page shares one API key and sees every search made that way. Do not put it on a
  network through a proxy or tunnel.
- **Sign-in protects the page, not the server.** Whoever runs the server can read
  the results files, and the credentials in its memory.
- **Saved results are checked by name.** An analyst who can no longer read some of the
  data can't open their old results of it either, within 5 minutes. lauger can't see
  that for data they could only read through an alias, or if they now see fewer
  documents or fields of it.
- **IOCs are shared.** Everyone who can sign in sees the IOCs, comments and filters
  of every search, so keep secrets out of them.
- **Single sign-on is only tested with Keycloak,** through a real Elasticsearch. Okta,
  Entra ID and others have not been tried.
- **Domains can be slow on huge indices.** To find subdomains, Elasticsearch goes
  through every distinct host name in an index, even for a short range. lauger looks
  for many domains at once, but if one pass takes longer than `--timeout`, that index
  is reported as timed out. A higher `--timeout` or `domain+exact` helps.
- **No remote clusters.** Cross-cluster search targets such as `other:logs-*` are
  refused.
- **Saved events are capped** at 10,000 per IOC. Counts still include them all.
- **Results files hold real log data**, and are not encrypted. Protect them like
  the logs themselves.
- **Email addresses, file names and URL paths** are not supported as IOCs.

## Install on a server

[deploy](deploy/README.md) has a container image, a guide for AWS, a Kubernetes example
and what to monitor. `--monitor 127.0.0.1:9100` serves counters for a monitoring
system, and `--min-free` sets how much disk space new searches need.

## Development

```
cargo test
cargo clippy --all-targets
```

The tests use a fake Elasticsearch, so they need no cluster. [lab](lab/README.md) has
a real one to run on your computer, with all four data tiers and single sign-on.

[ROADMAP.md](ROADMAP.md) lists what is planned, and known bugs.

The icons in `web/icons.svg` are from [Lucide](https://lucide.dev), under the licenses in
that file. They are built into the program, so the page loads nothing from outside.
