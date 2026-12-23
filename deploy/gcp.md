# lauger for a few testers on a free Google Cloud VM

A small server that a few people reach through Tailscale, a private VPN. Nothing is open to the internet.
This is for a lab. For real logs or a bigger team, see [Run lauger for a team](../docs/server.md).

**People sign in with the user name and password that they already use for Kibana.** There is nothing to
install or change in Elasticsearch. See [who can sign in](#who-can-sign-in) for the exceptions.

It costs about $4 a month for the public address of the VM, which Google's free tier does not cover ($0.005 an
hour, December 2026). The VM, a 30 GB standard disk and 1 GB a month of traffic out are free.

In a test with 500 MB of memory and a quarter of a CPU, 6 people searched 270 simulated indices at once with 95 MB. With
18,000 indices it came close to 500 MB, so use a bigger VM for that. It has not been tried on a real e2-micro.

## 1. Make the VM

If you have one already, it needs Debian 13 or Ubuntu 24.04 on x86/64, and you can go on with step 2. In
[Cloud Shell](https://shell.cloud.google.com), this makes one:

```
gcloud compute instances create lauger --zone us-central1-a --machine-type e2-micro \
  --image-family debian-13 --image-project debian-cloud \
  --boot-disk-size 30GB --boot-disk-type pd-standard --no-service-account --no-scopes
```

On the **Create an instance** page, choose `e2-micro` and a **Standard persistent disk** of up to 30 GB, because other
disks are not free. Leave **Allow HTTP traffic** and **Allow HTTPS traffic** off.

## 2. Install lauger

1. Get `lauger-vm.tar.gz`. To make it yourself, on a computer with Ubuntu 24.04 (also for Debian 13), in the `lauger` folder:

   ```
   cargo build --release
   tar czf lauger-vm.tar.gz --transform 's|.*/|lauger-vm/|' target/release/lauger deploy/lauger.service deploy/gcp-setup.sh deploy/lauger-update*
   ```

   Don't build on the VM, which has too little memory.
2. On the [VM instances](https://console.cloud.google.com/compute/instances) page, select **SSH** next to the VM, and
   then **Upload file** to send it that file from your computer. It arrives in your home folder there.
3. In that same window, run this with the address of Elasticsearch. It is Kibana's address with `.es.` in place of `.kb.`:

   ```
   tar xzf lauger-vm.tar.gz
   sudo ./lauger-vm/gcp-setup.sh https://my-lab.es.us-central1.gcp.cloud.es.io:9243
   ```

4. Open the links it shows, to sign in to Tailscale and to turn on HTTPS. The name of the server, such as
   `lauger.tail1234.ts.net`, then appears in the public list of certificates. The server itself stays private.
5. For [automatic updates](#automatic-updates), it asks for a GitHub token and says how to make one. To do without,
   press Enter and answer `n`.
6. It ends with the address of lauger. Install [Tailscale](https://tailscale.com/download) on your own computer
   to open it. The first visit takes a few seconds longer, while the certificate is made.
7. In Tailscale's [list of machines](https://login.tailscale.com/admin/machines), open the menu of `lauger` and
   select **Disable key expiry**. Otherwise the server drops out of the VPN after 180 days.

Tailscale renews the certificate by itself.

## 3. Let testers in

In the same menu, select **Share** and send each tester a link. They need a free Tailscale account of their own, and
can reach only this server. Inviting them to your own Tailscale network instead lets them reach your other machines
too, unless you change its rules.

Tailscale's free plan is for non-commercial use only. For work, its paid plan is $8 a month for each user (December 2026).

## Who can sign in

| Someone who | Signs in to lauger with |
|---|---|
| types a user name and password in Kibana | the same ones |
| uses **Log in with Elastic Cloud** | an [API key](#an-api-key), because lauger can't use that login |
| has no login | a [new user](#a-new-user), or an API key |

They see the data that they can read in Elasticsearch. If lauger can't see an index, or reports it as not
searched, their role lacks a [privilege](../docs/server.md#access-to-data): `read`, `view_index_metadata` or `monitor`.

Everyone needs a login of their own. People who share one, such as `elastic`, are one person to lauger: they can
change each other's searches, and the audit log can't tell them apart.

### An API key

In Kibana, under **Stack Management > API keys**, select **Create API key**, limit it to the lab's data, and
paste the `encoded` value in lauger. This needs the `manage_own_api_key` privilege. Limits look like this:

```
{
  "lauger": {
    "indices": [
      { "names": ["logs-*"], "privileges": ["read", "view_index_metadata", "monitor"] }
    ]
  }
}
```

One person can make a key for each tester. Limited keys count as separate people in lauger, shown as
`name (API key label)`, so name each key after its tester. Keys without limits all count as the person who made them.

### A new user

For whoever manages users in the lab's Kibana:

1. Under **Stack Management > Roles**, make a role `lauger_analyst` with the index privileges `read`,
   `view_index_metadata` and `monitor` on the lab's data, and nothing else.
2. Under **Stack Management > Users**, make a user with that role for each tester.

lauger needs no user or key of its own.

### Make yourself an admin

[Admins](../docs/server.md#admins) have an Elasticsearch role that you choose. In `/etc/systemd/system/lauger.service.d/tailscale.conf`,
add `--admin-role` and its name after `--sign-in`, and then run `sudo systemctl daemon-reload && sudo systemctl restart lauger`. The
setup keeps the options that you add there.

## Automatic updates

After a change reaches `main` and passes the checks, GitHub builds lauger. The VM asks for a new build every 10 minutes and
installs it once no search is running and nobody has used lauger for 10 minutes. People then have to sign in again.

[Admins](#make-yourself-an-admin) can choose when that happens. On the **Admin** page, under **Updates**, they see what
the updater is doing, turn automatic updates off, limit them to some hours, or select **Check for updates**. If there is a newer build, **Update to build 90** installs it and waits for nobody.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/images/update-dark.svg">
  <img src="../docs/images/update-light.svg" alt="The updater looks for a new build, waits for a quiet moment, makes a backup, starts the build, and checks that it keeps running" width="640">
</picture>

It makes a backup first. If the new build doesn't keep running, the version before comes back, with the database as it
was, and the VM waits for the next build.

| To | Run on the VM |
|---|---|
| See which version runs, when updates happen, the last news and when the token ends | `sudo lauger-update status` |
| Install the newest build now, even if people are using lauger | `sudo lauger-update now` |
| Stop and start updates, whatever admins chose | `sudo lauger-update pause` and `sudo lauger-update resume` |
| Go back to the version before the last update, and pause | `sudo lauger-update back` |
| Enter a new GitHub token | `sudo lauger-update token` |
| See everything it did | `journalctl -u lauger-update` |

The version is also at the bottom of every page in lauger, and under **About lauger** in the menu. A tab that was open during an update
loads the new page by itself, or shows a **Reload** button if someone is writing in it. You can go back for 30 days, or until the next update. If the
update changed the format of the database, notes, templates and settings that people saved after it are set aside, in
the update's folder in `/var/backups/lauger`. Searches stay.

**The token** is a [fine-grained one](https://github.com/settings/personal-access-tokens/new?name=lauger-updates&expires_in=366)
of your own. Give it no repositories and no permissions: every token can read public ones, and this one can change nothing.
Only root on the VM can read it. It ends after a year at most, and updates then stop until you enter a new one. If the VM is ever lost, delete the token on GitHub.

**What an update can change** is only the program `/usr/local/bin/lauger`, which has its own account without other rights. The
updater, the service and its options change only when you run the setup again with a new package. But the program
handles passwords, so whoever can push to `main` must be trusted with them.

**What admins can change** is only when updates happen, and the audit log has it. Where builds come from, and the token, are
out of reach of the page and of lauger itself. So someone who gets into an admin's account can hold back an update or restart
lauger, but not install something else.

**Backups** hold events from the logs. At most two of these stay, for 30 days at most. They are on the same disk, so they
don't replace [a copy elsewhere](../docs/server.md#back-up-and-restore).

A second program on this VM must leave ports 8080 and 9100 to lauger.

## Later

- **Change the address of Elasticsearch, or the setup itself:** run step 2.3 again with the new address or package. Searches,
  the token and options that you added are kept. A package without the program `lauger` leaves the one on the VM as it is.
- **Get the newest setup and updater:** they never update themselves. This needs no package, and stops running searches:

  ```
  curl -fsSL https://github.com/GlennHD/lauger/archive/refs/heads/main.tar.gz | tar xz
  sudo ./lauger-main/deploy/gcp-setup.sh
  ```

- **Look at the log:** `journalctl -u lauger -n 50`. See also [When something breaks](../docs/server.md#when-something-breaks).
- **Back up:** see [Back up and restore](../docs/server.md#back-up-and-restore). Nothing is copied off this VM by itself.
- **New events to search:** [`lab/live/`](../lab/live/README.md) keeps adding made-up ones to the lab, from this same VM.
