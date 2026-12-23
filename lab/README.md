# Lab

A throwaway Elasticsearch for testing lauger, with one small node each for hot,
warm, cold and frozen data. Everything in it is made up. ILM really moves the
indices, so cold ones are mounted from a snapshot and frozen ones only partially.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/images/tiers-dark.svg">
  <img src="../docs/images/tiers-light.svg" alt="An index moves from hot to warm, cold and frozen. In cold its name starts with restored-, and in frozen with partial-" width="640">
</picture>

You need Docker with Compose, 6 GB of free memory, and Python 3.10 or later. The
checks also need `openssl`. Elastic's trial license starts by itself and covers
frozen data and single sign-on for 30 days.

    cargo build --release
    cd lab
    docker compose up -d
    python3 lab.py seed      # about 2 minutes
    python3 check.py         # about 10 minutes
    python3 schemas.py seed  # a minute
    python3 schemas.py check
    python3 team.py          # 2 minutes
    python3 keys.py          # 6 minutes
    docker compose down -v   # deletes everything

`check.py` runs lauger and compares it with what was planted. It covers the plan,
declining frozen data and adding it later, a killed search, real timeouts, a stopped
node, indices that ILM renames during a search, and the web API with users who have
different access, and with admins. `schemas.py` covers field types: IPs stored as text, nested and
flattened objects, aliases, runtime fields, values that are not indexed and more.
`team.py` covers analysts who carry on with each other's searches, investigations, and losing access. `keys.py`
covers scripts with API keys: limited, revoked and expired ones too. These scripts only ever talk to this computer. `again` and `renamed_during_search`
move a few indices for good, so after some runs it needs a new lab.

## Two clusters

`clusters.py` checks searches of another cluster: one that is down, roles that hide data there, and values that
Elasticsearch did not index. It needs any two throwaway clusters that can reach each other, and changes both:

    python3 clusters.py http://127.0.0.1:9210 http://127.0.0.1:9220 127.0.0.1:9320   # a minute

## A large team

`load.py` needs no Docker. It runs a real lauger server for 40 analysts and 4 scripts
at once, on a simulated cluster of 18,000 indices that fails now and then, and shows how
long each page took:

    cargo build --release
    python3 load.py --history 20000    # needs 30 GB of disk and 8 GB of memory

## Fresh events in a shared lab

[`live/`](live/README.md) keeps sending made-up events with planted IOCs to a lab that testers share. It is separate from
the Elasticsearch above, and the only thing here that writes to another computer.

## Single sign-on

This adds Keycloak, and SAML and OpenID Connect realms that use it:

    docker compose -f compose.yaml -f compose.sso.yaml up -d
    python3 lab.py seed      # if this is a new lab
    python3 check.py sso

Elasticsearch reads Keycloak's keys when it starts. If sign-ins fail because of a
signature, Keycloak was made again since: use `down -v` and start over.
To try it in a browser, let `check.py sso` set up the users first. Then run this in
the project folder, with a certificate for `localhost`:

    ELASTIC_URL=http://127.0.0.1:9200 ELASTIC_SSO_USER=lauger-sso ELASTIC_SSO_PASSWORD=lauger-lab \
      target/release/lauger serve --sign-in --port 8443 --tls-cert cert.pem --tls-key key.pem \
      --sso saml:lauger-saml --sso oidc:lauger-oidc

The users are `alice` (reads everything), `bob` (one data stream) and `mallory` (no
role, so refused). The password is `lauger-lab`.
