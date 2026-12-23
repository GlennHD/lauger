# Glossary

lauger uses Elastic's words where they exist. Terms marked * are lauger's own.

## Result for each IOC

| Term | Meaning |
|---|---|
| match | At least one event matched. |
| no match * | No events matched, and everything in scope was searched. |
| partial | No events have matched so far, but not everything in scope was searched. |

A match stays a match when coverage is partial. Its event count is then a
minimum, which `lauger search` shows with a plus sign, such as `4+`, and the page on hover.

## Coverage

| Term | Meaning |
|---|---|
| scope * | The indices, time range, filters, IOCs and fields asked for. |
| complete * | Everything in scope was searched. |
| partial | Something in scope was not searched. |
| no events for part of the range | A data stream or group of indices has no events for more than a day. Its data may be gone, or never arrived. This doesn't change any result, because everything there is was searched. |
| other cluster | One that Elasticsearch searches as `cluster:index`, called "remote cluster" there. |
| shard timed out or failed | It didn't answer for at least part of the time range, however often lauger asked. Each shard counts once. |
| unmapped | The index has none of the fields that hold this type of IOC, or lacks a field that a filter needs. This makes a result partial only if it is true of every index searched. |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/gaps-dark.svg">
  <img src="docs/images/gaps-light.svg" alt="A slice that times out is cut in half and searched. One that keeps failing is a gap, so an IOC that was not found is partial, not no match" width="640">
</picture>

If all that is missing is a tier that the analyst left out by choice, the page doesn't say partial, but
"no match" for an IOC and "completed" for the search. Next to that is always a square for each tier,
filled if it was searched. If no data was chosen for a type of IOC, it says so too, such as "completed, hashes not
searched". The API still says `partial`, with what is missing in `left_out`.

## Who searches

| Term | Meaning |
|---|---|
| analyst | Whoever is signed in. A script's API key counts as an analyst of its own. |
| owner * | The analyst who made a search. |
| name * | What the owner calls a search, or "Untitled". Names need not be unique. |
| script * | A program that sends an API key with each request instead of signing in. |

## State of a search

| Term | Meaning |
|---|---|
| planning * | Looking up indices, tiers and sizes. |
| ready * | Planned, and waiting for the analyst to start it. |
| waiting * | Started, but over a limit that an admin set, or while new searches are paused. It begins by itself. |
| searching * | Running. Results so far are partial. |
| stopped * | Cut off part way. It can carry on. |
| partial, complete | Finished, with that coverage. |
| failed | Could not go on, and the message says why. |

## Why something was not searched

| Term | Meaning |
|---|---|
| timed out | The search did not finish, even over the smallest slice of time. |
| failed | Elasticsearch returned an error, or a shard did not answer. |
| excluded * | The analyst chose to leave it out, such as the frozen tier. |
| not searchable * | The field exists, but is not indexed, or has a type that this IOC can't be matched in. |
| limited by a role * | A role in Elasticsearch hides some of its events or fields from whoever searched, so lauger can't say what is in them. |

lauger does not say "skipped", because Elasticsearch uses it for shards it ruled
out without searching, which is not a gap.

## Searching again

| Term | Meaning |
|---|---|
| the rest * | What a search has not searched yet. It goes on with the same search. |
| up to now * | A new search for the same, that keeps the results of data that has not changed. |
| with changes * | A new search, from the form filled in with the old one. It reads everything again. |
| earlier search * | The search that this one repeats, up to a later time. |
| take over * | Make a search of your own that goes on where a colleague's ended, up to now. In the audit log this is `take-over-search`. |
| not changed * | Nothing was written to the index since the earlier search, and it would be searched in the same way. So its results are used again. |
| new events * | Matching events that the earlier search did not have. Their `@timestamp` can be old. |

## Notifications

| Term | Meaning |
|---|---|
| notification * | The last thing that happened to a search: it ended, needs a choice, or found something while it was still searching. Also what a colleague gave you in an investigation. |
| reminder * | Says on the home page that it is time to search up to now again, every few days. Nothing starts by itself. |
| follow * | Get notifications about a colleague's search. Gives no access to its results. |

## Investigations

| Term | Meaning |
|---|---|
| next step * | Something still to do in an investigation, for one person or for nobody yet. |
| timeline * | What happened in an incident, in order. Analysts write it, and an event can give the time. |
| checklist * | Steps that the team takes every time. Adding one to an investigation copies its steps. |
| investigation * | Searches about one incident, with notes, people and one report. |
| lead * | Who is responsible for an investigation. Handing over makes someone else the lead. |
| combined scope * | The data, times and fields that any search in an investigation covered. |
| no match * | In the report of an investigation: its searches together covered all of the combined scope for this IOC. An IOC that only one of them looked for is partial, unless that one covered everything. |
| no match until * | In the report of an investigation: the same, but only for events up to that time. Not all of the later ones were searched. Always say it with the time. |
| hidden * | A search in it whose results you may not see. It makes every IOC without a match partial for you. |
| expected, suspicious * | What an analyst says a match is, with a reason. |
| order of matches * | The first and last match of each IOC, one below the other. It doesn't say what was in between. |
| computers and users * | Who is in the matching events that lauger saved, also in a single search. An address is the one on the other side of the IOC. |
| closed * | Ended, with a conclusion. Nothing in it can change until it is opened again. |

## Metrics

| Term | Meaning |
|---|---|
| covered * | In the time range of an index that was searched completely. Elasticsearch can rule out much of it without reading it. |
| queries avoided * | The fewest extra queries it would take to cover the same time by hand, without repeating one that was too large for lauger. |
| active * | Did something that the audit log has, such as signing in, searching or opening results. Days are in UTC. |
| time saved * | An estimate: queries avoided × the minutes that one query by hand takes, which the team can set. |

## Data tiers

How one standalone index moves through them, and what Elasticsearch calls it there:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tiers-dark.svg">
  <img src="docs/images/tiers-light.svg" alt="An index moves from hot to warm, cold and frozen. In cold its name starts with restored-, and in frozen with partial-" width="640">
</picture>

## Other terms

| Term | Meaning |
|---|---|
| admin * | An analyst who has the Elasticsearch role that `--admin-role` names. Can stop any search and set limits, but reads no more data than before. |
| expiry * | Removing the copies of events in results files after a number of days that an admin sets. Results, counts and coverage stay. |
| expired * | Said of an event that matched and was saved, but whose copy was removed since. It never means that there was no match. |
| kept * | Said of a search or investigation whose saved events don't expire until a date, because someone gave a reason. |
| linked name * | An old user name whose searches and templates belong to a new one, because an admin said they are the same person. Gives no access to results. |
| frozen hours * | The hours, in UTC, in which frozen data may be searched. An admin sets them. |
| low priority * | An admin decided that all other searches go before this one. |
| filter | A condition that events must pass to be searched, as in Kibana. "No match" says nothing about events that a filter leaves out. |
| exact * | The whole value is the same, apart from upper and lower case. For a domain, subdomains don't count. |
| with subdomains * | The domain itself and every name below it. This is how domains are matched unless you choose exact. |
| very common value * | Something that is in nearly every log, such as 8.8.8.8 or the team's own domain. Admins keep the list. An IOC that would find one gets a warning, and is searched and reported like any other. |
| team link * | A link that an admin put in the menu at the top right, such as one to Kibana. |
| open in Kibana * | A link from a match to Kibana's Discover, with the IOC, data, filters and time filled in. An admin sets the address of Kibana. |
| list of IOCs * | IOCs that someone saved for the team to search for again. A search keeps its own copy. |
| template * | Where to look for one type of IOC (IPs, domains, hashes, email addresses or file names) in one kind of log, such as Firewall: the data, and which of its fields hold them. A search can use several, looks for each IOC only with those for its type, and keeps its own copy. Not an Elasticsearch index template. |
| no data chosen * | No template or data was chosen for a type of IOC in the list, so these IOCs are not searched. Never "no match". |
| automatic fields * | The fields that lauger finds in the mapping of each index for a type of IOC: by type for IPs, and by name. Templates and searches can add to them or leave some out. |
| IOC | Indicator of compromise: an IP, IP range, domain, file hash, email address or file name. |
| hot, warm, cold, frozen | Elastic's data tiers, from fastest to slowest. |
| first match, last match * | The earliest and latest `@timestamp` that matched. Not "first seen" and "last seen", which ECS uses for when an intelligence source reported the indicator. |
