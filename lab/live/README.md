# Fresh events for a lab

`live.py` keeps sending made-up log events to a lab Elasticsearch, so that testers have new data to
search with lauger. It plants known IOCs in them at fixed times. This is the only thing in `lab/` that
writes to an Elasticsearch on another computer, so never point it at one with real logs.

It is a small Python program without other packages, and runs as a service, such as on the
[Google Cloud VM](../../deploy/gcp.md) that lauger runs on.

## What it creates

Five data streams, each with one index template, `lauger-live-<source>`, and one ILM policy for all of them,
`lauger-live-ilm`. It creates no roles or users, and doesn't touch other data.

| Data stream | Share of events | How it stores IPs, domains and hashes |
|---|---|---|
| `logs-lauger.live.firewall-default` | 40% | ECS: `source.ip`, `destination.ip` |
| `logs-lauger.live.dns-default` | 25% | ECS: `source.ip`, `dns.question.name`, `dns.resolved_ip` |
| `logs-lauger.live.proxy-default` | 15% | Other names, not stored as IPs: `client_ip`, `dst_ip`, `url_domain`, and `message` |
| `logs-lauger.live.endpoint-default` | 10% | ECS: `file.hash.md5`, `.sha1` and `.sha256` |
| `logs-lauger.live.windows-default` | 10% | One flattened field, `event_data` |

**Everything says that it is lauger's.** The names of the data streams start with `logs-lauger.live.`, and every event has the
tags `lauger` and `made-up`. In Kibana, `tags : "lauger"` finds all of these events, and `not tags : "lauger"` hides them.
The older test data (`logs-lauger.fake-default`, `lauger-fakedata-*` and `lauger-planted-iocs`) has lauger in its name, but not the tags.

**There is always data in hot, warm, cold and frozen.** `lauger-live-ilm` starts a new index every hour. An index spends about
an hour in hot, in warm and in cold, then goes to frozen, and is deleted after 7 days. ILM looks every 10 minutes, so
each move can be about 10 minutes late. The first data reaches frozen after about 2 hours and 20 minutes.

This makes 120 indices a day, so up to about 840 frozen ones. Elasticsearch allows 3,000 frozen shards for each frozen node,
so don't keep them much longer. The lab needs a node for each tier, two for warm (for the replica), and the snapshot
repository `found-snapshots`, which Elastic Cloud has. Without a frozen node, ILM waits before that phase and never deletes anything.

## What it costs

At 60 events a minute, which is the default:

| | |
|---|---|
| Events | 86,400 a day |
| Sent by the VM | about 9 MB a day, 270 MB a month. Google's free tier has 1 GB a month, which lauger shares |
| Disk in Elasticsearch | 10 to 20 MB a day for each copy. That is up to 150 MB, nearly all of it in snapshots for frozen data |
| Memory on the VM | about 20 MB. systemd stops it at 64 MB |

It stops for the day after sending 10 MB, also if it was restarted, so it can't use more than
310 MB a month. These were measured on Elasticsearch 9.5.5 in Docker, not on Elastic Cloud. The installer was tried on Debian 13.

## Set it up

1. **Prepare Elasticsearch.** Run `python3 live.py console`, paste what it prints in Kibana under **Dev Tools**, select
   all of it and run it. It makes the templates and the data streams. This needs the cluster privilege
   `manage_index_templates` and `manage_ilm`, and `create_index` and `view_index_metadata` on `logs-lauger.live.*`. The last reply lists the five data streams.
   Each must have the policy `lauger-live-ilm`, and a template that starts with `lauger-live-`. If one has another, stop: that template has a higher priority.
2. **Make its API key**, also in Dev Tools. This needs `manage_own_api_key`, and a key never has more access than
   whoever makes it:

   ```
   POST _security/api_key
   {
     "name": "lauger-live",
     "role_descriptors": {
       "add_events": {
         "indices": [
           {
             "names": ["logs-lauger.live.firewall-default", "logs-lauger.live.dns-default", "logs-lauger.live.endpoint-default", "logs-lauger.live.proxy-default", "logs-lauger.live.windows-default"],
             "privileges": ["create_doc"]
           }
         ]
       }
     }
   }
   ```

   Copy the `encoded` value. This key can only add events to these data streams. It can't read, change or delete any.
3. **Install it.** Send `live.py`, `lauger-live.service` and `setup.sh` to the VM, and run this in their folder. It asks for
   the key, and uses the address of Elasticsearch that lauger has there:

   ```
   sudo ./setup.sh
   ```

It ends with "It works", or with what went wrong.

## What to search for

`python3 live.py iocs` prints this list to paste in lauger, with `logs-lauger.live.*` as the data to search:

| IOC | Planted | In |
|---|---|---|
| `203.0.113.50` | every hour at :07 | firewall, proxy, windows |
| `c2.live-beacon.example` | every hour at :23 | dns, proxy, windows |
| `2001:db8:bad::50` | every day at 14:12 | firewall, windows |
| a file: `a2955ada2677ea4d9b6c7dd61be85ed147d62ccd9ad50d27a9982424d43507ed` (SHA-256), `f76fe36cb8e4589e42fe0c63783415166e0e97d6` (SHA-1), `5b0cc3152a8fe2f59ed710d4765aeb3c` (MD5) | every day at 09:41 | endpoint, and windows with only the SHA-256 |
| `203.0.113.52` | every day at 18:05 | the raw message of proxy, so it is only found with **Also search raw message text** |
| `203.0.113.51` | every Monday at 03:30 | firewall |
| `203.0.113.59`, `live-never.example` | never | nowhere |

Times are UTC, and each source gets one event. Nothing is planted while the service is stopped, so the log says what
really arrived: `journalctl -u lauger-live -o cat | grep planted`. All addresses and names are reserved for
documentation and tests, so none of them belong to anyone.

## Change or stop it

- **Another rate:** change `EVENTS_PER_MINUTE` in `/etc/lauger-live/settings`, then `sudo systemctl restart lauger-live`. A higher
  rate also needs a higher `MAX_MB_PER_DAY`: twice the events need about 15 MB a day, and up to twice the disk.
- **Pause:** `sudo systemctl stop lauger-live`, and `start` to go on. After a restart of the VM it runs again.
- **Stop it from Kibana:** delete the API key `lauger-live` under **Stack Management > API keys**. The service then ends by itself.
- **See what it does:** `journalctl -u lauger-live -n 20`

To remove everything, run `sudo ./setup.sh --remove` on the VM first, and then this in Dev Tools. It deletes the events for good:

```
DELETE _data_stream/logs-lauger.live.*

DELETE _index_template/lauger-live-*

DELETE _ilm/policy/lauger-live-ilm

DELETE _security/api_key
{ "name": "lauger-live", "owner": true }
```
