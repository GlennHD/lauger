# Run lauger for a team

For whoever runs the server. Analysts have [their own guide](analysts.md).

One `lauger serve` serves the whole team. It has a data folder of its own, needs to reach Elasticsearch, and
needs no internet access. Analysts sign in with their own Elasticsearch access, and lauger searches as them. So
it has no user list, and Elasticsearch decides what each analyst sees.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/setup-dark.svg">
  <img src="images/setup-light.svg" alt="Analysts sign in to lauger with their own Elasticsearch access. lauger searches as them, only reads, and keeps searches and the audit log on the server" width="640">
</picture>

1. [Give analysts access to the data](#access-to-data)
2. [Install it](#install)
3. [Choose how it gets HTTPS](#https)
4. [Choose an admin role](#admins)
5. [Back it up every night](#back-up-and-restore)
6. [Watch it](#monitoring)

To see sign-in first on your own computer, run `lauger serve --sign-in`.

## Access to data

Each analyst needs these index privileges, and nothing that can write:

| Privilege | Used for |
|---|---|
| `read` | Searching |
| `view_index_metadata` | Listing indices, their fields and their shards |
| `monitor` | Index sizes |

A role for this, in Kibana's **Dev Tools**:

```
PUT /_security/role/lauger_analyst
{
  "indices": [
    {
      "names": ["logs-*", "firewall-*", "restored-firewall-*", "partial-*firewall-*"],
      "privileges": ["read", "view_index_metadata", "monitor"]
    }
  ]
}
```

Data streams, such as `logs-*`, need only their own name. Standalone indices, such as `firewall-*`, get a new name
when they reach cold or frozen, and access goes by name. Without the `restored-` and `partial-` names, lauger
reports the renamed ones as not searched.

To search [other clusters](analysts.md#other-clusters) too, analysts need `read`, `read_cross_cluster` and
`view_index_metadata` for the data there. With certificates between the clusters, roles with the same names on the other
cluster decide that. With API keys between them, `remote_indices` in the role here does. The **Status** tab of the admin
page shows which of them can be reached now.

Users without any role in Elasticsearch can't sign in. Elasticsearch itself must use HTTPS, or lauger refuses to turn
sign-in on, except when both are on one computer.

## Install

Use a server with 4 vCPU and 8 GB of memory to start with, and a local or block disk such as AWS EBS. The database is
not safe on a network file system such as EFS or NFS. The data holds real log events and lauger does not encrypt it,
so encrypt the disk.

Only one server can use a data folder. Never run two copies, or let something start a second one.

Plan for how many indices people search at once. In a test with 18,000 indices:

- Each running search took about 40 MB of memory, so 44 at once needed less than 2 GB.
- Each search left a file of about 13 MB, because it lists every index and how it was searched. 10,000 such searches
  take 130 GB. [Expiry](#expiry) only removes the events in them. A search over 100 indices takes about 0.1 MB.

### As a Linux service

Build the program as in the [README](../README.md#1-build-it), on this server or on a machine with the same Linux
release. Then, in the `lauger` folder:

```
sudo useradd --system --no-create-home --shell /usr/sbin/nologin lauger
sudo install -m 755 target/release/lauger /usr/local/bin/lauger
sudo install -d -m 700 /etc/lauger
echo 'ELASTIC_URL=https://elasticsearch.example.com:9200' | sudo tee /etc/lauger/env
sudo cp deploy/lauger.service /etc/systemd/system/
sudo systemctl edit --full lauger        # set your address and proxy, see HTTPS below
sudo systemctl enable --now lauger
systemctl status lauger
```

The data goes to `/var/lib/lauger/searches`. To put it on a disk of its own, mount that on `/var/lib/lauger` first.
The settings hold no Elasticsearch key, because analysts bring their own.

For AWS, see also [lauger on AWS](../deploy/aws.md).
For a lab with a few testers, a [free Google Cloud VM](../deploy/gcp.md) is enough.

### As a container

Build the image on a machine with internet access, and carry it to the server if that has none:

```
docker build -t lauger:0.1.0 .
docker save lauger:0.1.0 | gzip > lauger-0.1.0.tar.gz
docker load < lauger-0.1.0.tar.gz
```

Then start it, here with a certificate of its own:

```
docker run -d --name lauger --restart unless-stopped --stop-timeout 60 \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -e ELASTIC_URL=https://elasticsearch.example.com:9200 \
  -v lauger-data:/data -v /etc/lauger/tls:/tls:ro -p 443:8080 \
  lauger:0.1.0 serve --sign-in --listen 0.0.0.0 --dir /data/searches \
  --tls-cert /tls/cert.pem --tls-key /tls/key.pem
```

It runs as user 65532, which must be able to read the certificate and key. For other commands, such as a backup, use
`docker exec lauger /usr/local/bin/lauger ...`.

For Kubernetes, start from [kubernetes.yaml](../deploy/kubernetes.yaml).

### A certificate from your own authority

If Elasticsearch has one, set `SSL_CERT_FILE` next to `ELASTIC_URL`, to the full path of that authority's
certificate (PEM). It replaces the usual list of authorities. The account that runs lauger must be able to read it.

## HTTPS

lauger refuses to listen beyond its own computer without `--sign-in` and HTTPS. Choose one:

**A load balancer or proxy handles HTTPS.** Name it:

```
lauger serve --sign-in --listen 0.0.0.0 --port 8080 --public-url https://lauger.example.com --proxy 10.0.0.0/16
```

- `--public-url` is the address that analysts type.
- `--proxy` is where the proxy's connections come from. Keep it as narrow as you can, because lauger
  believes what these addresses say about the analyst's address. Others are refused.
- The proxy must keep the `Host` header, and set `X-Forwarded-For` and `X-Forwarded-Proto`.
- Passwords cross the network between the two. To encrypt that part as well, add `--tls-cert` and `--tls-key`.

**lauger handles it.** Give it a certificate, with its chain, for the name that analysts type:

```
lauger serve --sign-in --listen 0.0.0.0 --port 8443 --tls-cert cert.pem --tls-key key.pem
```

Restart the server after you replace the certificate.

## Sign-in

Analysts sign in with an Elasticsearch user name and password, an API key, or single sign-on. Sessions end after 12
hours, or 1 hour without use. Admins see who is signed in under **People**, and can sign someone out. To keep an account
out, disable it in Elasticsearch first. Failed sign-ins are limited to 4 per user name and 20 per address in 15 minutes.

Everyone who can sign in sees every search with its IOCs, comments and filters, but matches and events only if
they can read all of its data. An API key with fewer privileges than its user counts as an analyst of its own.

Whoever runs the server can read the results files, and the credentials in its memory. They are never written to disk.

### Single sign-on

lauger can use the same SAML or OpenID Connect provider as Kibana. It has only been tested with Keycloak. An Elastic
admin has to set this up:

1. Check that the license includes single sign-on, and that the token service is on
   (`xpack.security.authc.token.enabled`). It is by default when Elasticsearch uses HTTPS.
2. Register lauger with the identity provider as an application of its own, with one of these addresses to return to:
   - SAML: `https://lauger.example.com/sso/saml`
   - OpenID Connect: `https://lauger.example.com/sso/oidc`
3. Add a realm for lauger to Elasticsearch. Kibana's can't be shared, because each realm has one address to return
   to. Copy the settings of Kibana's realm, and change these:
   - SAML: `sp.entity_id` and `sp.acs` (the address above).
   - OpenID Connect: `rp.client_id`, `rp.client_secret` (in the keystore) and `rp.redirect_uri` (the address above).
     `rp.response_type` must be `code`.
4. Make role mappings that give analysts in the new realm their [access to data](#access-to-data). Mappings that name
   Kibana's realm don't apply to it.
5. Create a user for lauger itself, with a role that has only the cluster privileges `manage_saml` or `manage_oidc`,
   and `manage_token`. It can't read any data.
6. Set `ELASTIC_SSO_USER` and `ELASTIC_SSO_PASSWORD` to that user, next to `ELASTIC_URL`.
7. Name the realm, and a label for its button: `--sso saml:lauger-saml="Company account"`. This can be repeated.

Good to know:

- A search can run for up to 7 days. After that, the analyst signs in again and carries on with it.
- A tile in the identity provider's portal should link to lauger's page.
- Signing out of lauger does not sign out of the identity provider.
- Analysts who move to single sign-on are new users to lauger. An admin can link their old name to the new one.

## Admins

```
lauger serve --sign-in --admin-role lauger_admin ...
```

Everyone with that Elasticsearch role is an admin. It can be an empty role, because lauger only looks at its name:
`PUT /_security/role/lauger_admin` with `{}`. Without `--admin-role` there are no admins. API keys are never admins.

Admins see no more results than before. On the **Admin** page, in the menu at the top right, they can:

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="images/admin-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="images/admin-still-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="images/admin-dark.webp">
  <img src="images/admin-light.webp" alt="An admin limits each analyst to 5 searches at once, allows frozen data from 20:00 to 06:00 UTC only, and saves">
</picture>

- **See how the server is doing:** free disk space and how long it lasts, failed requests, and whether Elasticsearch answers.
- **Stop a search** or give it low priority, with a reason. Its owner keeps what was found and can carry on.
- **Change or delete any template,** for example when its owner has left.
- **Set limits** on searches and requests at once, for each analyst and for the team. Analysts already take turns.
  `--parallel` (8) and `--parallel-frozen` (half of that) are the most requests that the server ever runs at once.
- **Set hours for frozen data,** in UTC. Searches do all other data first, then wait and go on by themselves.
- **Pause new searches,** for example during an upgrade of the cluster.
- **Keep the list of very common values,** such as your own domains, for which analysts get a warning.
- **Show a message** at the top of everyone's page, such as "Frozen data is slow until noon".
- **Put links in the menu** at the top right, such as to Kibana. Everyone sees them, so leave out anything secret.
- **Remove a profile picture** that doesn't belong there.
- **Let analysts open a match in Kibana.** Enter the address of Kibana, with the space that analysts use, such as
  `https://kibana.corp.example/s/soc`. lauger never contacts Kibana: it only makes links. Analysts need access to
  Discover in that space, and see there only what their own access allows.
- **Choose who can see and change what.** On **Team**, each of these is for everyone or for fewer people:
  - **Matches from other clusters:** only whoever searched (the default), or the whole team. lauger can't check who may read
    another cluster, so opening this can show people data that Elasticsearch doesn't let them read. For data on this
    cluster, everyone still needs their own access. Changing it back hides the matches at once.
  - **Lists of IOCs and checklists:** their owner and admins can change them (the default), or everyone can.
  - **Timelines of investigations:** for everyone (the default), or only for the lead and the people on the investigation.
    Then only these people and admins can add someone. Admins see a timeline only after they add themselves, which
    everyone can see in the changes. Notes and next steps stay open to everyone.
- **Let saved events expire.** See [below](#expiry).
- **Link an old user name to a new one,** so that old searches and templates are theirs again. Make sure that both
  are the same person. This gives nobody access to results.
- **Send messages to a channel.** See [below](#messages-to-a-channel).
- **See the metrics by person,** on **Metrics**, **People**: when each was active, on how many days they used what, and
  how much they searched. It never says what they found. Admins can let everyone see it there. These are numbers about named
  colleagues, so tell the team, and check whether local rules allow them. That someone looked is in the audit log.
- **Read the audit log:** who signed in, searched, opened or exported what. [AUDIT.md](../AUDIT.md) says what is in it
  and how to send it to another system.

### Messages to a channel

lauger can write in Slack, Mattermost or another chat that takes `{"text": "..."}` when a search ends or needs a choice.
Allow the chat's site with `--webhook-site https://chat.example.com`. An admin then sets the address of an incoming
webhook on the **Admin** page.

A message has the name of the search, who ran it, how it ended and a link. Without a name, it has the data instead. It
never says whether something matched, because the channel may have readers without access. If names of searches or
data streams are secret too, don't use this. The
webhook's address is a secret as well, and is in `lauger.db` and in backups, not encrypted.

### Expiry

Results files keep copies of the events that matched until an admin sets a limit in days. The **Admin** page first shows
what it would remove. Nothing in Elasticsearch ever changes.

- **What goes:** saved events that lauger read longer ago than the limit. This can't be undone. The first go 7 days
  after the limit was set or made shorter.
- **What stays:** the IOCs, what was searched, and what matched, where, when and how often. There is no setting to remove these.
- **What is left alone:** searches in an open investigation, and for 14 days after it was closed. Whoever can
  see results can also keep them longer, for up to a year at a time. Admins see what is kept, and can end it.
- **Copies elsewhere,** such as backups and downloads, are yours to delete.

## Back up and restore

The data folder has one file for each search, `lauger.db` with what the team wrote or set, and the audit log. This
copies all of it to a new folder while the server runs:

```
sudo install -d -o lauger -m 700 /var/backups/lauger
sudo -u lauger lauger backup /var/backups/lauger/$(date +%F) --dir /var/lib/lauger/searches
```

In a container:

```
docker exec lauger /usr/local/bin/lauger backup /data/backup-2026-12-22 --dir /data/searches
docker cp lauger:/data/backup-2026-12-22 .
```

- **Run it every night,** and copy the result to another machine. The exit code is 0 only if it is complete.
- **Delete old ones yourself.** Protect them like the logs: they hold events and are not encrypted.
- **They leave out** certificates, the service file and `/etc/lauger/env`.

To go back to a backup:

```
sudo systemctl stop lauger
sudo mv /var/lib/lauger/searches /var/lib/lauger/searches-old
sudo -u lauger lauger restore /var/backups/lauger/2026-12-22 --dir /var/lib/lauger/searches
sudo systemctl start lauger
```

This first checks that nothing in the backup is missing or damaged, and never overwrites anything. Try it once before you need it.

## Upgrade

A server set up with [gcp-setup.sh](../deploy/gcp.md#automatic-updates) can do this by itself, and admins choose when on the **Admin** page. By hand:

1. Make a backup.
2. Build the new version: `git pull`, then `cargo build --release` or `docker build`.
3. `sudo systemctl stop lauger`. Running searches save what they have found.
4. `sudo install -m 755 target/release/lauger /usr/local/bin/lauger`
5. `sudo systemctl start lauger`. Analysts sign in again, and **Searches** offers to carry on with what was cut off.

The new version updates the database when it starts, all or nothing, and first keeps a copy such as `lauger.db.version-2`.

Templates used to be for every type of IOC at once. The version that changed this turns each into one for IPs, one for
domains and one for hashes, with the same name, data and owner. Earlier searches and versions stay as they were. **Templates**
then offers to delete those whose data has no fields for their type.

An older version refuses to open a newer database. To go back, stop lauger, delete `lauger.db`, `lauger.db-wal` and
`lauger.db-shm`, rename the copy to `lauger.db`, and start the older version. Notes, templates and settings saved after the
upgrade are lost, but not searches.

## Monitoring

| Address | Means |
|---|---|
| `/health` | The program runs. |
| `/ready` | Searches can be saved: the folder and the database can be written. It stays 200 when Elasticsearch is down, and says so in the text, so that analysts can still read results. |
| `/metrics` | Counters in Prometheus' text format, only on the `--monitor` address. |

`--monitor 0.0.0.0:9100` serves all three over plain HTTP on a port of their own. It has no sign-in, so let only your
monitoring system reach it. Nothing there names an IOC, an index, a search or an analyst.

| Counter | Watch for |
|---|---|
| `lauger_disk_free_bytes`, `lauger_disk_low` | A full disk. Below `--min-free` (1024 MB) new searches are refused. |
| `lauger_elasticsearch_unreachable` | 1 while requests get no answer. |
| `lauger_request_errors_total{kind=...}` | `busy` and `timeout` mean the cluster is overloaded. |
| `lauger_requests_total{data=...}`, `lauger_request_seconds_total` | Load on the cluster, frozen data apart from the rest. |
| `lauger_requests_waiting`, `lauger_queue_seconds_total` | Analysts waiting for a turn: `--parallel` may be too low. |
| `lauger_retries_total`, `lauger_retry_wait_seconds_total` | Time lost to trouble. |
| `lauger_active_searches{state=...}` | Searches planning, waiting and searching. |
| `lauger_unused_seconds` | Time since someone last used the page or the API. Restart when it is high. |

## When something breaks

Look at the log first: `journalctl -u lauger -n 50`, or `docker logs lauger`. Then `/ready`.

| What you see | What to check |
|---|---|
| `ELASTIC_URL is not set` | The `.env` file is read from the folder that you run lauger in. A service reads `/etc/lauger/env`. |
| `returned 401: unable to authenticate` | The key was revoked, has expired, or is not the `encoded` value. |
| `returned 403: action [...] is unauthorized` | The end of the message names the privileges that would allow it. See [Access to data](#access-to-data). |
| `invalid peer certificate` | Elasticsearch has a certificate from your own authority: set [`SSL_CERT_FILE`](#a-certificate-from-your-own-authority). Or the name in `ELASTIC_URL` is not in the certificate. |
| `Connect` errors, `trying again` | The address or port is wrong, or a firewall is in between. `ELASTIC_URL` is Elasticsearch, usually port 9200, and not Kibana. |
| `sign-in needs an ELASTIC_URL that starts with https://` | Passwords would cross the network unprotected. Turn on HTTPS in Elasticsearch. |
| `listening beyond this computer needs --sign-in, and HTTPS` | Add the options from [HTTPS](#https). |
| `another lauger server is using ...` | Only one server can use a data folder. Stop the other one. |
| `Address already in use` | Another program has the port. Choose one with `--port`. |
| Behind a proxy, every page says `open https://... instead` | `--public-url` is not exactly what analysts type, `--proxy` does not include the proxy's address, or the proxy changes the `Host` header. |
| An analyst can't sign in | Without any role in Elasticsearch, nobody can. After too many failures, wait 15 minutes. |
| An analyst sees no data, or indices are "not searched" | A privilege is missing, or the `restored-` and `partial-` names of standalone indices. |
| New searches, results and sign-ins are refused | The disk is full, or the data folder can't be written. Without its audit log, lauger shows no results. |
| Many results are partial with "timed out" | The cluster is slow. Search fewer indices or a shorter range, or raise `--timeout` (60 seconds). |
| The cluster is too busy | Stop or slow searches down on the **Admin** page, and set limits or hours for frozen data. |
| Searches are "stopped" after a restart | That is normal. Their owners can carry on under **Searches**. |

`lauger audit --dir /var/lib/lauger/searches` checks whether anyone changed the audit log.
