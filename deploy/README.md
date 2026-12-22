# Run lauger for a team

Pick one of these. All of them run one `lauger serve` with a data folder of its own.

- [AWS](aws.md): one EC2 server behind a load balancer.
- [Kubernetes](kubernetes.yaml): an example with one replica.
- A container, as below.

## Container

Build the image on a machine with internet access:

```
docker build -t lauger:0.1.0 .
docker save lauger:0.1.0 | gzip > lauger-0.1.0.tar.gz     # to carry it elsewhere
docker load < lauger-0.1.0.tar.gz                         # on the server
```

With its own HTTPS certificate:

```
docker run -d --name lauger --restart unless-stopped --stop-timeout 60 \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -e ELASTIC_URL=https://elasticsearch.example.com:9200 \
  -v lauger-data:/data -v /etc/lauger/tls:/tls:ro -p 443:8080 \
  lauger:0.1.0 serve --sign-in --listen 0.0.0.0 --dir /data/searches \
  --tls-cert /tls/cert.pem --tls-key /tls/key.pem
```

The container runs as user 65532, which must be able to read the certificate and key.
If Elasticsearch has a certificate from your own authority, mount that file too and
set `SSL_CERT_FILE` to it. It then replaces the usual list of authorities.

Run the other commands in the same image:

```
docker run --rm -v lauger-data:/data lauger:0.1.0 audit --dir /data/searches
docker exec lauger /usr/local/bin/lauger backup /data/backup --dir /data/searches
docker cp lauger:/data/backup lauger-backup      # to keep it away from the volume
```

## Health checks and monitoring

| Address | Means |
|---|---|
| `/health` | The program runs. |
| `/ready` | Searches can be saved: the folder and the database can be written. It stays 200 when Elasticsearch is down, and says so in the text, so that analysts can still read results. |
| `/metrics` | Counters in Prometheus' text format, only on the `--monitor` address. |

`--monitor 0.0.0.0:9100` serves all three over plain HTTP on a port of their own.
It has no sign-in, so let only your monitoring system reach it. Nothing there names an
IOC, an index, a search or an analyst.

| Counter | Watch for |
|---|---|
| `lauger_disk_free_bytes`, `lauger_disk_low` | A full disk. Below `--min-free` (1024 MB) new searches are refused. |
| `lauger_elasticsearch_unreachable` | 1 while requests get no answer. |
| `lauger_request_errors_total{kind=...}` | `busy` and `timeout` mean the cluster is overloaded. |
| `lauger_requests_total{data=...}`, `lauger_request_seconds_total` | Load on the cluster, frozen data apart from the rest. |
| `lauger_requests_waiting`, `lauger_queue_seconds_total` | Analysts waiting for a turn: `--parallel` may be too low. |
| `lauger_retries_total`, `lauger_retry_wait_seconds_total` | Time lost to trouble. |
| `lauger_active_searches{state=...}` | Searches planning, waiting and searching. |

## Stop, upgrade and carry on

On `docker stop`, `systemctl stop` or Ctrl+C, lauger takes no new work, writes what
running searches have found and exits. After it starts again, analysts sign in, and the
**Searches** page offers to carry on with all of theirs that were cut off, with the same
tiers as before. The same happens after a crash.

To upgrade: back up, stop the server, then start the new version with the same data
folder. Never run two versions on one folder; the second one refuses to start.
