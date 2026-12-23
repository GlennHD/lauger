# Audit log

`lauger serve` writes down who signed in, searched, opened results, exported or
changed something, and when. After an incident, it answers who saw or took what.

It is in the `audit` folder inside the results folder, with one file per month, such
as `2026-12.ndjson`. It can't be turned off. If lauger can't write to it, for example
because the disk is full, results, exports, new searches and sign-ins are refused.
Signing out and stopping a search always work.

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/images/audit-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/audit-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/audit-dark.webp">
  <img src="docs/images/audit-light.webp" alt="The audit log on the page, filtered to show only who opened results">
</picture>

## Who can read it

- **On the server:** only the account that runs lauger, and administrators of that
  computer. On Linux the folder has mode 700 and the files 600. On Windows they get
  the access rights of the results folder.
- **In lauger:** admins, on **Admin**, **Audit log**. Whoever has the role in
  `--admin-role` can see what their colleagues did, and that they looked is in the log
  too. Without `--admin-role` nobody can. The page does not check the log for changes:
  `lauger audit` does.
- **Where you send it:** whoever can read the place you choose. Analysts often have
  access to `logs-*`, so give it a data stream that this doesn't cover, or they can
  read what their colleagues did.

It says which people did what and from which address. Tell the team that it exists, and
check whether local rules limit who may read it or how long it may be kept. lauger
never deletes it.

## What is in it

| `event.action` | Written when |
|---|---|
| `sign-in` | Someone signed in, or was refused |
| `sign-out` | Someone signed out |
| `end-sessions` | An admin ended the sessions of `person`, with the reason |
| `use-api-key` | A script sent an API key with a request, or one was refused |
| `create-search` | A search was made, with its data, templates, range, and number of IOCs and filters. `search.earlier` is the search it repeats, if any |
| `start-search` | A search was started or carried on, with the tiers left out. A new search that starts by itself has this right after `create-search` |
| `stop-search` | A search was stopped by its owner |
| `name-search` | The owner of a search gave it a name, or took it away |
| `delete-search` | A search was deleted by its owner, alone or with others (one entry for each), with its data, range and number of IOCs. Its results file is gone, so this and the earlier entries are all that is left of it |
| `take-over-search` | Someone carries on with a search that is not theirs, and gets its results. The new search is in the next entry, `create-search` |
| `admin-stop-search` | An admin stopped a search, with the reason |
| `change-priority` | An admin gave a search low or normal priority, with the reason |
| `change-limits` | An admin changed the limits, or paused new searches |
| `change-webhook` | An admin set or removed the address for messages to a channel. Only its site is written, because the rest is a secret |
| `link-user-name` | An admin linked an old user name to a new one, with the reason |
| `unlink-user-name` | An admin removed such a link |
| `open-results` | Someone opened a search with results that they may see |
| `open-history` | Someone was shown what a search found for an IOC, while entering it or on its page |
| `open-events` | Someone looked at saved events, at the chart of them, or at the computers and users in them. The page of a search with matches shows those by itself |
| `open-in-kibana` | Someone asked for a link that opens a match in Kibana, or what a computer, user or address did around one. What they do there is only in the logs of Kibana and Elasticsearch |
| `export-events` | Someone downloaded events as CSV |
| `export-file` | Someone downloaded the results file |
| `create-template`, `change-template`, `delete-template` | A template was made, changed or deleted |
| `change-setting` | A setting for the whole team was changed |
| `change-common-values` | An admin changed the list of very common values, with the value |
| `change-team-links` | An admin changed the links in the menu, with the name and address |
| `change-updates` | An admin chose when new builds of lauger are installed: `automatic` or not, and between which hours |
| `check-for-updates` | An admin chose **Check for updates**, with the version that ran then |
| `ask-for-update` | An admin chose to update, with the version that ran then. If there is a newer one, `start-server` follows with its version |
| `change-picture` | Someone saved or removed their profile picture, or an admin removed it, with whose it is |
| `change-profile` | Someone changed what their profile says about them |
| `change-ioc-list` | A list of IOCs was saved, changed or deleted, with its name and how many IOCs it has |
| `change-checklist` | A checklist was saved, changed or deleted, with its name |
| `change-message` | An admin changed or removed the message for everyone, with its text |
| `change-kibana` | An admin set or removed the address of Kibana, with the address |
| `change-sharing` | An admin changed whether matches on other `clusters`, changing `lists` and checklists, and `timelines` are for everyone |
| `create-investigation` | An investigation was opened, with the searches put in it |
| `change-investigation` | An investigation was changed: which parts, which note, step or entry of the timeline, or which searches were added or taken out, but not what was written |
| `open-investigation` | Someone opened an investigation, or earlier versions of a note |
| `open-report` | Someone was shown the combined results of an investigation, or the computers and users in them, with the searches whose results they saw |
| `export-report` | Someone downloaded that as a report or CSV, with the same |
| `change-expiry` | An admin changed after how many days saved events are removed, or turned that off, with the limit before |
| `keep-events` | Someone chose to keep the saved events of a search or investigation longer, with the date and reason, or ended that |
| `remove-events` | The saved events of a search expired. Written before they are removed, by lauger itself, and also if the search had none: otherwise the log would say which searches had matches |
| `open-audit-log` | An admin read this log, with what they looked for |
| `open-people-metrics` | Someone was shown the metrics of their colleagues by person, with the period |
| `start-server` | lauger started |

`event.outcome` is `failure` if lauger refused it, for example because the person has no
access to the data.

In lauger, opening an investigation shows as one line, though it is two entries here:
`open-investigation` and `open-report`. Names are short there, with the realm only where
two people have the same name. Point at a name to see all of it.

A script sends its key with every request, so `use-api-key` is written once an hour for each
key and address, and once an hour for each address with refused ones. Its `user.id` is
`_es_api_key/` and the key's id, and `user.name` has its user and the key's name, such as
`bob (API key nightly)`. Looking for `bob` on the page finds both.

A page that stays open asks again every few seconds. So `open-results`, `open-history`
and `open-events` are written once an hour for each person, address and search,
`open-investigation` and `open-report` once an hour for each investigation and set of
searches, `open-people-metrics` once an hour for each period, and `open-audit-log` once an hour for each filter. Every export is written.

One entry, on several lines here:

```json
{
  "@timestamp": "2026-12-22T07:05:12.345Z",
  "ecs": { "version": "9.0.0" },
  "event": {
    "kind": "event", "module": "lauger", "dataset": "lauger.audit", "sequence": 42,
    "action": "export-events", "category": ["database"], "type": ["access"], "outcome": "success"
  },
  "user": { "id": "native1/bob", "name": "bob", "domain": "native1" },
  "source": { "ip": "203.0.113.5" },
  "lauger": {
    "search": { "id": "20261222T031500123Z", "owner": "native1/ann" },
    "previous_hash": "5f0c..."
  }
}
```

Names are from the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs)
where it has them. The rest is under `lauger`. `user.domain` is the Elasticsearch realm.

### What is not in it

- **Passwords, API keys, tokens and cookies.**
- **Anything from an event.** An entry names the search. Filters on events can hold
  values from them, so they are left out.
- **What people write in an investigation,** such as notes, the title or the conclusion.
  The entry has the investigation's number, and the page lists who changed what.
- **The IOCs.** They are in the results file with the search's id.
- **The user name of a refused sign-in,** because people type passwords into the wrong
  box. Elasticsearch's own audit log can have it.
- **Sign-ins that never reached Elasticsearch,** because there were too many failures
  or Elasticsearch did not answer. The failures before them are there.
- **Sessions that ran out.** Only signing out is written.
- **Which notifications someone got or read, which searches they follow or want to be reminded of.** They say no more
  than the list of searches.
- **Who is around, and what they have open.** That is only in memory. The time when each person was last active is in the
  database.
- **The lists of searches and investigations, metrics of the team, templates and queries.** They show no events, though
  the list says how many IOCs matched, to those with access.
- **Searches from the command line.**
- **Who it was, without `--sign-in`.** Everyone is the same then, so there is no `user`.

## Changes don't go unnoticed

Each entry has a number (`event.sequence`) and the SHA-256 hash of the line before it
(`lauger.previous_hash`). Changing, removing, adding or moving a line breaks this chain.
To check it:

```
lauger audit --dir searches
```

It says where the chain breaks, and then ends with an error.

**The chain alone does not stop someone who controls the server.** They could write a
whole new log with correct hashes, or cut off its end. Only a copy somewhere else shows
that, so send the log to another system as it is written. The command prints the number and hash of the last
line. For an older log, compare those with the copy.

## Send it to another system

The files are plain NDJSON that only grow, so any log shipper can read them. lauger never
sends them itself, because it only reads from Elasticsearch.

With Elastic Agent, add the
[Custom Logs (Filestream)](https://www.elastic.co/docs/reference/integrations/filestream)
integration on the server:

- **Paths:** `<results folder>/audit/*.ndjson`. The agent's account needs to read it.
- **Dataset name:** one that analysts can't read, as above.
- **Parsers:**

  ```yaml
  - ndjson:
      target: ""
      overwrite_keys: true
      add_error_key: true
  ```

By default the integration waits until a file has 1,024 bytes. That is only a few lines,
but it can delay the first entries of a month. This setup has not been tried yet.

Use a role for the agent that can add documents but not change or delete them, and
keep the server's administrators out of that data. Then nobody can change both copies.

## Good to know

- Entries are handed to the operating system right away, but a power failure can still
  lose the last few seconds.
- An entry says that lauger was about to send something. It can't know whether the
  download arrived.
- `lauger backup` copies the log too. A server that starts from a restored backup carries
  on from the last line in it, so its numbers repeat some that were already used.
- Old months can be moved away. The check then says which number the log starts with.
- If the server stops in the middle of a line, the next start removes that part and says so in
  `start-server`, under `lauger.unfinished_bytes_removed`.
