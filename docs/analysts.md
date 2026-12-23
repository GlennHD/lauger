# Guide for analysts

How to search for IOCs, read the results and work on them with others. To set lauger up,
see the [README](../README.md) for yourself, or [Run lauger for a team](server.md).

If your team runs lauger, open its address and sign in with your own Elasticsearch
access. You see only results from data that you can read.

**The home page** shows running and recent searches, what was found lately, open investigations, yours or your
team's, and your next steps in them. Paste IOCs there to see who searched for them before, and select **Search for these** to go on.

**The menu at the top right** shows who you are, and has links that your admins chose, such as one to Kibana. Select
your name to edit your profile: a picture, your role, how to reach you and your local time. Your team sees all of it. **About lauger** says which build runs.

**Find,** in the same menu or with Ctrl+K (⌘K on a Mac), looks for a search, IOC, investigation, person, template or page.

**Preferences,** in the same menu, sets the time zone that the page shows, such as Central (CT) or any other, the space that **Open in Kibana** goes to,
and how many days back a new search begins with.
The name of the zone is next to the times, and hovering shows UTC as well. Times are in UTC until you choose, and stay so in files,
summaries for a ticket, days to filter by and frozen hours.

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/home-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/home-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/home-dark.webp">
  <img src="images/home-light.webp" alt="Three IOCs are pasted on the home page, which shows what earlier searches found, then the searches of the team">
</picture>

## Search

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/new-search-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/new-search-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/new-search-dark.webp">
  <img src="images/new-search-light.webp" alt="A search gets a name, pasted IOCs, a time range and templates for each type of IOC. Then its coverage shows the data and fields, before it starts">
</picture>

Paste IOCs on the home page, or select **Searches**, **New search**.

1. **Give it a name,** if you like. Otherwise it is "Untitled", and you can rename it later.
2. **Paste IOCs into the table,** one per line or as columns from a spreadsheet: IPs, IP
   ranges, domains, MD5, SHA-1, SHA-256, email addresses and file names. `bad[.]example` works too. lauger fills
   in the type and how it is matched, and you can change both.
3. **Choose the time range.**
4. **Choose the data.** Tick [templates](#templates) for each type in your list, such as Firewall for IPs and
   Endpoint for hashes. A type without any is marked, because it is not searched. To pick single data streams and
   indices for every type, select **Show data streams and indices**. The data of your last search is already chosen.
5. **Select Check coverage.** It shows what would be searched: how much data, on which tiers, and in which fields. This
   reads no events.
6. **Select Start search.**

Frozen data is slow and heavy, so it is left out unless you tick it. The search is still **Completed**, and
the squares next to it show which tiers were searched: hot, warm, cold and frozen, from left to right.

The page says about how long is left, going by the latest indices. Colder data is slower, so that
is not counted until a few of its indices are done.

You can close the tab, because searches run on the server. The bell tells you when one ends,
needs a choice or finds its first match.

Good to know:

- **Domains include their subdomains,** unless you set **Match** to **Exact**, which is lighter to search.
- **Under each IOC** you see whether anyone searched for it before, and what that covered.
- **A warning** means that an IOC is in nearly every log, such as `8.8.8.8`. Remove it, or
  search for it like any other.
- **Lists** has IOCs that the team saved. Add one to the table, or save the table as a list. Only its owner and admins can
  replace or delete a list, unless your admins opened that to everyone.
- **From text** finds the IOCs in a report, an email or a web page that you paste. Links that aren't defanged, private addresses,
  file names and similar are listed but not selected, because they are often harmless. Look through the list before you add it.
- **Import file** takes MISP exports (JSON or CSV), STIX 2 bundles and CSV files, up to 10 MB and 10,000
  IOCs. Revoked, expired and similar IOCs are listed but not selected, and so are
  URLs, because only their host can be searched. What can't be searched is listed with the reason.
- **A file name** goes without its folder. If it has a space, or ends like a website, such as `invoice.zip`, choose **file
  name** as its type. The domain of an email address isn't searched too, so add it as an IOC if you want it.
- **More options** has the filters, the fields and the raw message text. If something is set there, it says so when closed.
- **Filters,** such as `host.name is web-1`, search only some of the events.
- **Fields** shows where lauger looks. It reads this from your data: every field of type `ip`, and common
  names for the other types. Add your own names or patterns, such as `*_ip`. `host.ip`, `observer.ip`
  and `threat.*` are left out unless you add them, because they don't show what happened.
- **Also search raw message text** is very heavy. Use it only for a few IOCs and a short range.

### Other clusters

If your Elasticsearch is connected to others (cross-cluster search), their data is in the list too, with the name of
the cluster in front: `east:logs-*`. `*:logs-*` is all of them, without this one. `-east:*` leaves one out. It works
the same in templates and on the command line. What is different:

- **If a cluster can't be reached, the search stops and says so.** Kibana would show the results of the others, as if
  there was nothing more.
- **Only you see your matches there.** Colleagues see the search and its coverage, because lauger can't check whether
  they may read data on another cluster. Admins can open them to the whole team.
- **Up to now** reads all of that data again, and its size stays unknown.

### Templates

A template says where to look for one type of IOC in one kind of log, such as IPs in firewall logs: which data, and
which of its fields. It is for one type, because few logs have all of them. A hash is then never
partial because of logs without hashes. Everyone can use every template. Only whoever made it and admins can change it, but you can duplicate it.

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/template-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/template-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/template-dark.webp">
  <img src="images/template-light.webp" alt="In the Firewall template, one IP field is left out and another added. The table shows which data has fields for IPs">
</picture>

- **To make one,** open **Templates**. If there are none yet, lauger suggests some by the names of your data, and checks
  which types of IOC they have fields for.
  In a new search, **Save as template** keeps the chosen data and fields.
- **What it covers** shows which fields would be searched in each data stream, before you search. Take out data that
  says "none".
- **To change the fields,** select **Edit**. It is the same table: the cross on a field leaves it out, and the top row
  adds fields and patterns, such as `*_ip`. Both count for all the data of the template.
- **Prefer patterns** such as `logs-panw.panos-*`. They also find data that is added later.
- **Several templates at once** search all of their data, each for its own type. A field that one of them leaves out is
  still searched if another one for that type may need it. The page then says so, and you can leave it out everywhere.
- **Each search keeps its own copy.** Changing or deleting a template never changes a search that used it. When
  you repeat one, you can switch to the template as it is now.
- **"Not searched"** in the results means that no data was chosen for that type of IOC. It never means "no match".
- **Every version is kept,** with who changed what, and can be brought back.

## Read the results

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/results-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/results-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/results-dark.webp">
  <img src="images/results-light.webp" alt="The results of a search, the events of one match over time, the fields of one event, and a filter for its computer">
</picture>

| Result | Meaning |
|---|---|
| **match** | At least one event matched. If something failed, it says below why there may be more. |
| **no match** | No events matched, and everything in scope was searched. With squares next to it, that is true of the filled tiers. You left the others out, and the IOC could be in there. |
| **partial** | No events have matched so far, but not everything in scope was searched. The IOC could still be there. |

Below the results, **Coverage** says what was searched. Whatever was not is listed with the index, the
time range and the reason: it timed out, failed, was excluded, is hidden by a role, or has a field that can't be
searched.

It also says how many shards answered, and on which nodes they are. If some timed out or failed, a box says whether they are
on the same node. Pass that on to whoever runs the cluster: one node in trouble is something they can fix, and then
**Search again** can search the rest. If a shard has replicas, Elasticsearch doesn't say which copy it asked, so each node with one counts.

Open the events of an IOC to see them over time, and to filter by their values. You can download events as CSV. The menu
(**More**) has the search as one Elasticsearch request for Kibana, and its results file.

**Matches over time** shows how often each IOC matched. One that keeps coming back at the same pace can be a beacon. Like the
part below it, it only knows events that lauger saved, and says when there may be more.

**Computers and users** lists who is in the matching events: names, users, and the address on the other side of the IOC. Those
with the most IOCs come first. It only knows events that lauger saved, and says when there may be more. The copy button
takes the names along, and the magnifier begins a new search for the addresses. In an investigation, it covers all searches together, without matches that you called expected.

**To follow a lead,** open an event and use the magnifier next to an address, domain, hash, email address or file name. The form for a
new search opens with that value, and the same data and time range. If the search is in an open investigation, the new one goes there too.

**Summary for a ticket**, under **More**, has the results as text, with what was not searched. IOCs are written as
`bad[.]example`, so that nobody opens them by accident.

**Open in Kibana**, next to a match, shows its events in Discover, from a minute before the first match to a minute
after the last. You only see it if an admin has set the address of Kibana. The data, the fields and the filters are
those of the search. Kibana reads all of it in one request, so a match over many months can be slow there. If Kibana
says that shards failed, it does not show everything: trust the count in lauger.
Next to a computer, user or address, it shows everything that it did in the data of the search, from an hour before its first
match to an hour after. An event has the same button for its computer.

### Search again

**Search again** offers what works for that search:

- **Only the rest:** only what is missing, for example frozen data that you left out.
- **Up to now:** the same IOCs and data, from the same start until now. It reads only what is new
  or has changed since, and marks new events, such as "2 new". It also works on a colleague's search, if you can read all of its data.
  To do this regularly, select **Remind me to search again** under **More**. Your home page then offers it when it is time.
  lauger never searches by itself.
- **With changes:** the form filled in with the same settings. It reads everything again.

lauger knows what has not changed because Elasticsearch numbers every write to an index. So an event that
arrives late is found, however old it is. Two things go unnoticed: a runtime field with a new script but the
same name, and a role that now shows other events, but exactly as many. If that could matter, use
**With changes**.

### What "no match" does not tell you

- **Data that is gone or never arrived.** Under Coverage, open **No events for part of the range**: it lists what has none
  for more than a day, such as a firewall that stopped sending logs. lauger looks at the first and last event of
  each index, so it can miss a gap inside one.
- **Data you can't read.** Elasticsearch leaves out indices that you have no access to, so
  lauger can't know about them. If a role hides some events or fields, the result is partial. One case
  goes unnoticed: an API key with roles of its own, whose owner has a role that hides fields.
- **Other fields.** lauger suggests fields that may hold IOCs, but it can't recognize every name. If only some indices
  lack a field for a type of IOC, it names them and still says "no match".
- **Email addresses in fields that hold more,** such as `Ann <ann@bad.example>`, and **file names in fields that hold
  the whole path,** such as `process.executable`. Only fields for the name alone are searched, such as `file.name`.
- **IPs in text fields that hold more than the address,** such as `198.51.100.7:443`, and IPv4 addresses written as `::ffff:198.51.100.7` there. An IPv6 range is only found in fields of type `ip`.
- **Values that Elasticsearch did not index,** because they don't fit the field or are too long. lauger notices
  most of these and says partial. It can miss rare ones in fields that are not mapped, and values that are too long
  for a flattened field.
- **Events without an `@timestamp`.** lauger warns if one matches, but leaves it out of the results.
- **New events.** A search covers what was indexed when it started.

## Work together

**Everyone sees every search:** who ran it, its IOCs, range and coverage. Matches and events also need read access
to all of its data. So keep secrets out of IOC comments. Only the owner can start a search, and only the owner or an
admin can stop it.

To hear when a colleague's search ends, open it and select **Tell me when this search ends**. To take over from them,
choose **Search again**, then **Up to now**. That makes a search of your own.

**To see who someone is** and how to reach them, click their name.

**To see who is around,** look at the faces at the top, and select them for the search or investigation that each person has
open. The page of a search or investigation names who else has it open. Everyone who did something in the last 5 minutes
counts, and an open tab alone does not.

**To find a search,** use the funnels in the headings of the list, or select a heading to sort. They look at all searches,
not only the ones shown. The address keeps your filters, so you can bookmark the list or send a colleague the link.

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/searches-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/searches-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/searches-dark.webp">
  <img src="images/searches-light.webp" alt="Recording: the list of searches is filtered by name, and the three that are left are selected and deleted together.">
</picture>

**To delete a search of your own,** use the bin in the list of searches, or its menu. Its results, saved events and coverage are
gone for everyone, and it no longer counts as an earlier search for its IOCs or in the metrics. The audit log keeps a line about it.
Stop a running search first, and take one out of its investigations before you delete it. Searches that repeated it keep their results.
To delete several, tick them, or tick the box in the heading and choose **Select all that fit**. lauger first says how many go, and which stay and why.

**Investigations** keep the searches about one incident together, with notes, people and a lead.

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/investigation-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/investigation-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/investigation-dark.webp">
  <img src="images/investigation-light.webp" alt="A match in an investigation is called suspicious, with a reason, and a note is added">
</picture>

- **Start one** under **Investigations**, or from a search with **Add to an investigation**.
- **Results of all searches** says "no match" only if the searches together covered the same data, times and fields for
  that IOC. Squares next to it show the tiers, if some were left out by choice. **Search again** there fills in the form with the IOCs that were not searched for everywhere. Events are expected to arrive
  within 3 days, so one that comes later can be missed between two searches.
- **Use the same fixed dates** (**Between two times**) for searches that belong together, with an end that has already passed.
  "Last 180 days" starts at midnight UTC, so searches of the same day start together, but each ends when it was made.
- **"No match until" a time** means that everything up to then was searched for that IOC, and newer events were not. You see
  it when a colleague searches for other IOCs later. The time can be up to 3 days before the search was made, because events
  can arrive late. When you pass the result on, always include the time.
- **Order of matches** shows what came first, from the first to the last match of each IOC.
- **Say what a match is,** suspicious or expected, with a reason. **Assess** does it for all matches in the table that nobody
  has assessed yet, so filter the table first.
- **Same IOCs in** names other investigations with IOCs of this one, so that nobody works on the same incident twice.
  Point at one to see which. Very common values don't count.
- **Next steps** say what is still to do and who does it. Yours are on your home page too, and the bell
  tells you when a colleague gives you one, makes you the lead or adds you. The button
  next to **Add step** has the checklists of the team, such as what to do about phishing. Only the owner of one and admins can change it,
  unless your admins opened that to everyone.
- **What happened** is the timeline of the incident, in your words. To add an event with its time, open it on the page of its
  search and use the clock. Everyone can read it, like notes, and it is in the report. Admins can limit it
  to the people on the investigation.
- **To hand over,** edit the investigation and change its lead.
- **Close it** with a conclusion. It can still be found years later, by its title, notes, tags, people or IOCs.
- **Download the report** as a web page to read or print, or as CSV.

**Metrics** shows what lauger has done for the team, with an estimate of the time saved. **People** there shows when
each person was active and what they use lauger for. Admins see everyone, and others only themselves, unless an admin
opens it to all.

If a search says that its events were removed, an admin has set a limit for how long they are kept. Its result
still counts. **Keep them longer** prevents this for a search or a closed investigation.

## Command line

This uses the key in `.env`, as set up in the [README](../README.md#your-first-search). `lauger <command> --help` lists all options.

```
lauger plan "logs-*" --last 180d                      # what a search would cover
lauger fields "logs-*"                                # which fields it would search
lauger search "logs-*" --iocs iocs.txt --last 180d
lauger search --resume lauger-search-....ndjson       # only what is missing
lauger search --again lauger-search-....ndjson        # up to now, only what is new
lauger import report.json --out iocs.txt              # from MISP, STIX or CSV
lauger import report.txt --report --out iocs.txt      # from the text of a report
```

- **Data:** data streams, indices and patterns, separated by commas. Put patterns in quotes.
- **Frozen data:** lauger asks first. `--yes` searches it without asking, and `--no` leaves it out.
- **Results** are saved in `lauger-search-<time>.ndjson`, or the file given with `--out`.
- **The exit code** is 0 only if everything in scope was searched. It does not say whether anything matched.
- **Speed:** `--parallel 4` runs more requests at once, with more load on the cluster.
- **Fields:** `--fields ip=station,*_peer` adds some, and `--leave-out ip=nat.*` leaves some out.

An IOC list has one IOC per line. A type and a comment can follow, after commas:

```
# From a report
203.0.113.7
198.51.100.0/24
bad[.]example[.]com
www.bad.example,domain+exact,only this name
setup.exe,domain,names that end like a file need the type
44d88612fea8a8f36de82e1278abb02f
```

If lauger does not understand a line, it refuses the whole list, so that no IOC is silently dropped.

The [glossary](../GLOSSARY.md) defines all the terms.
