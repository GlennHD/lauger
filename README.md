<div align="center">

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/hero-phone-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/images/hero-phone-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.svg">
  <img src="docs/images/hero-light.svg" alt="lauger. Search months of logs for IOCs. Know exactly what was searched.">
</picture>

[![Checks](https://github.com/GlennHD/lauger/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/GlennHD/lauger/actions/workflows/checks.yml)
[![Test coverage](https://github.com/GlennHD/lauger/raw/coverage/badge.svg)](https://github.com/GlennHD/lauger/tree/coverage)
[![Dependencies](https://github.com/GlennHD/lauger/actions/workflows/dependencies.yml/badge.svg?branch=main)](https://github.com/GlennHD/lauger/actions/workflows/dependencies.yml)

**[First search](#your-first-search)** · **[For analysts](docs/analysts.md)** · **[For a team](docs/server.md)** · **[API](API.md)** · **[Limits](#limits)**

</div>

lauger ("log auger") searches Elasticsearch for indicators of compromise (IOCs) over long time ranges,
and reports exactly what was and wasn't searched.

It sits beside Kibana, where months of logs often mean many separate queries that you keep track
of by hand. Here it is one IOC list and one range. lauger only reads, and does not enrich or score IOCs.

<picture>
  <source media="(prefers-reduced-motion: reduce) and (max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/search-phone-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce) and (max-width: 600px)" srcset="docs/images/search-phone-still-light.webp">
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/images/search-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/search-still-light.webp">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/search-phone-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/images/search-phone-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/search-dark.webp">
  <img src="docs/images/search-light.webp" alt="Recording: IOCs are looked up on the home page, three kinds of logs chosen and coverage checked. The search then goes through 6 months of logs, and ends with two matches, one IOC without a match, and complete coverage.">
</picture>

## Why you can trust a "no match"

lauger splits a search into small pieces, and keeps count of each one. What times out is cut in half and searched
again. What still fails is a gap that you can see.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/gaps-dark.svg">
  <img src="docs/images/gaps-light.svg" alt="A piece that times out is cut in half and searched. One that keeps failing becomes a gap, so an IOC that was not found is partial." width="640">
</picture>

</div>

| Result | Meaning |
|---|---|
| 🟢&nbsp;**match** | At least one event matched. |
| ⚪&nbsp;**no&nbsp;match** | No events matched, and everything in scope was searched. |
| 🟠&nbsp;**partial** | No events have matched so far, but not everything in scope was searched. The IOC could still be there. |

"No match" covers only the fields that lauger searches, in the data that you can read. See
[what it does not tell you](docs/analysts.md#what-no-match-does-not-tell-you).

## What else it does

- **All data tiers.** Cheap data first. Frozen data only if you say so.
- **Carries on.** A search that was cut off continues where it stopped, and a repeated one reads only what is new.
- **Suggests the fields to search** from your own data, in data streams and standalone indices.
- **For a team.** Everyone signs in with their own Elasticsearch access, and works on investigations together.
- **Imports** MISP, STIX and CSV, and has an [API](API.md) for scripts and SOAR tools.

> [!IMPORTANT]
> **Status: early.** It has been tried on small Elasticsearch 9.5 clusters, with real cold and frozen data, and on a
> simulated large one, but not on a real cluster at production scale. No independent person has reviewed its
> security. See [Limits](#limits).

## Your first search

If your team already runs lauger, you need none of this. Open its page, sign in, and
read the [guide for analysts](docs/analysts.md).

### 1. Build it

You need Git, [Rust](https://rustup.rs) 1.89 or later, and a C compiler:

- **Linux:** for example `sudo apt install build-essential`.
- **macOS:** `xcode-select --install`.
- **Windows:** the Visual Studio C++ Build Tools, which the Rust installer offers.

```
git clone https://github.com/GlennHD/lauger.git
cd lauger
cargo build --release
```

This takes a few minutes. The program is `target/release/lauger`, or
`target\release\lauger.exe` on Windows. The examples below call it `lauger`.

### 2. Give it read access

lauger needs an Elasticsearch API key that can read your logs. To make one, paste this
into Kibana's **Dev Tools**, with your own data instead of `logs-*`:

```
POST /_security/api_key
{
  "name": "lauger",
  "expiration": "90d",
  "role_descriptors": {
    "lauger": {
      "indices": [
        { "names": ["logs-*"], "privileges": ["read", "view_index_metadata", "monitor"] }
      ]
    }
  }
}
```

If you may not make keys, send this to your Elastic admin. The three privileges are for
searching, for listing indices and their fields, and for index sizes. Add none that can write.
For indices that are not part of a data stream, see [Access to data](docs/server.md#access-to-data).

Create a file named `.env` in the `lauger` folder, with the address of Elasticsearch (not Kibana) and
the `encoded` value from the reply. Git ignores this file.

```
ELASTIC_URL=https://elasticsearch.example.com:9200
ELASTIC_API_KEY=your-encoded-api-key
```

If it uses a certificate from your own authority, as a new Elasticsearch does by
default, set `SSL_CERT_FILE` in `.env` too, to the full path of that authority's certificate (PEM).

No Elasticsearch at hand? [lab](lab/README.md) starts one on your computer, with made-up data.

### 3. Search

Run it from the `lauger` folder, so that it finds `.env`:

```
lauger serve
```

Open <http://127.0.0.1:8080>, paste some IOCs and select **Search for these**. Choose the data and the time range, and
select **Check coverage** and then **Start search**. Frozen data is left out unless you tick it, because it is slow and
expensive to read. The [guide for analysts](docs/analysts.md) goes on from here.

Or stay on the command line. Put one IOC on each line of `iocs.txt`, then:

```
lauger search "logs-*" --iocs iocs.txt --last 180d
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/terminal-dark.svg">
  <img src="docs/images/terminal-light.svg" alt="The command line: totals for each tier, progress, then the result of each IOC and its coverage.">
</picture>

If that fails, see [When something breaks](docs/server.md#when-something-breaks).

## Documentation

| For | Read |
|---|---|
| Analysts | [Guide for analysts](docs/analysts.md): searching, reading results, investigations, the command line |
| Whoever runs the server | [Run lauger for a team](docs/server.md): setup, sign-in, roles, backups, upgrades, trouble |
| Scripts and SOAR tools | [Web API](API.md) |
| Whoever checks who did what | [Audit log](AUDIT.md) |
| Everyone | [Glossary](GLOSSARY.md) and [roadmap](ROADMAP.md) |

## Limits

- **Not proven on a large cluster.** lauger is tested against a simulated one: 200 data
  streams, 18,000 indices, 100 IOCs and 40 searches at once, with timeouts, failed shards,
  and indices that move or disappear. That checks its bookkeeping, not the speed of
  Elasticsearch or the load on a busy cluster. Start with a short range and the default limits.
- **Without `--sign-in`, it is for one person on one computer.** Do not put it on a network
  through a proxy or tunnel. To share it, [run it for a team](docs/server.md).
- **Domains can be slow on huge indices.** To find subdomains, Elasticsearch goes through every
  distinct host name in an index, even for a short range. If one pass takes longer than
  `--timeout`, that index is reported as timed out. A higher `--timeout`, or
  matching only the exact name, helps.
- **No remote clusters.** Targets such as `other:logs-*` are refused.
- **No email addresses, file names or URL paths** as IOCs. For a URL, lauger searches for the host.
- **Saved events are capped** at 10,000 per IOC. Counts still include them all.
- **Results files hold real log data,** and are not encrypted. Protect them like the logs.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) says how to test and what to look out for, and [SECURITY.md](SECURITY.md) how to
report a security problem.

## License

[MIT](LICENSE): use it for anything, and keep the copyright notice in copies.

The icons in `web/icons.svg` are from [Lucide](https://lucide.dev), under the licenses in
that file. They are built into the program, so the page loads nothing from outside.
