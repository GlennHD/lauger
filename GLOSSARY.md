# Glossary

lauger uses Elastic's words where they exist. Terms marked * are lauger's own.

## Result for each IOC

| Term | Meaning |
|---|---|
| match | At least one event matched. |
| no match * | No events matched, and everything in scope was searched. |
| partial | No events have matched so far, but not everything in scope was searched. |

A match stays a match when coverage is partial. Its event count is then a
minimum, shown with a plus sign, such as `4+`.

## Coverage

| Term | Meaning |
|---|---|
| scope * | The indices, time range, filters, IOCs and fields asked for. |
| complete * | Everything in scope was searched. |
| partial | Something in scope was not searched. |
| unmapped | The index has none of the fields that hold this type of IOC, or lacks a field that a filter needs. This makes a result partial only if it is true of every index searched. |

## State of a search

| Term | Meaning |
|---|---|
| planning * | Looking up indices, tiers and sizes. |
| ready * | Planned, and waiting for the analyst to start it. |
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
| not searchable * | The field exists, but is not indexed or has an unexpected type. |

lauger does not say "skipped", because Elasticsearch uses it for shards it ruled
out without searching, which is not a gap.

## Other terms

| Term | Meaning |
|---|---|
| filter | A condition that events must pass to be searched, as in Kibana. "No match" says nothing about events that a filter leaves out. |
| exact * | The whole value is the same, apart from upper and lower case. For a domain, subdomains don't count. |
| with subdomains * | The domain itself and every name below it. This is how domains are matched unless you choose exact. |
| standard fields * | The ECS fields searched for a type of IOC, unless the analyst changes them. |
| IOC | Indicator of compromise: an IP, IP range, domain or file hash. |
| hot, warm, cold, frozen | Elastic's data tiers, from fastest to slowest. |
| first match, last match * | The earliest and latest `@timestamp` that matched. Not "first seen" and "last seen", which ECS uses for when an intelligence source reported the indicator. |
