# lauger on AWS

One EC2 server with an encrypted EBS volume, behind an Application Load Balancer.
This guide has not been tried in a real AWS account yet.

## What you need

| Part | Setting |
|---|---|
| EC2 | One Linux server in a private subnet. Start with 4 vCPU and 8 GB. |
| EBS | An encrypted `gp3` volume for `/var/lib/lauger`. Results hold real log data. EFS does not work. |
| ALB | Internal. An HTTPS listener with a certificate from ACM. |
| Target group | HTTP to port 8080. Health check path `/ready`. |
| Security groups | ALB: 443 from your analysts. Server: 8080 from the ALB only, and 9100 from your monitoring only. |
| Network | The server must reach `ELASTIC_URL` over HTTPS. It needs no internet access. |

Don't put it in an Auto Scaling group that can start a second copy: only one server can
use the data.

## Install

lauger is one program. Build it with `cargo build --release`, which needs Rust and a C
compiler, on the server or on a machine with the same Linux release. Or use the
[container](README.md#container). Then, with the program copied to the server:

```
sudo useradd --system --no-create-home lauger
sudo install -m 755 lauger /usr/local/bin/lauger
# Mount the EBS volume on /var/lib/lauger (an /etc/fstab entry), then:
sudo chown lauger:lauger /var/lib/lauger
sudo install -d -m 700 /etc/lauger
echo 'ELASTIC_URL=https://elasticsearch.example.com:9200' | sudo tee /etc/lauger/env
sudo cp deploy/lauger.service /etc/systemd/system/    # edit the address and subnets in it
sudo systemctl daemon-reload
sudo systemctl enable --now lauger
```

`--public-url` is the address analysts type, which must match the certificate.
`--proxy` is where the load balancer's connections come from: its subnets, and no more.
lauger refuses requests from anywhere else, except the health checks.

No Elasticsearch key is stored on the server. Analysts sign in with their own access
(see [Share it with a team](../README.md#share-it-with-a-team), also for single sign-on
and admins).

## Look after it

- **Backups:** run `lauger backup <new folder> --dir /var/lib/lauger/searches` as the
  `lauger` user while the server runs, and copy the folder away. Encrypted EBS snapshots
  work too. A backup is restored with `lauger restore <folder> --dir <empty folder>`.
- **Audit log:** it is in `searches/audit/`. [AUDIT.md](../AUDIT.md) says how to ship it.
- **Monitoring:** see [health checks and monitoring](README.md#health-checks-and-monitoring).
  Raise an alarm on `lauger_disk_low`, on unhealthy targets and on
  `lauger_elasticsearch_unreachable`.
- **Upgrades:** back up, `systemctl stop lauger`, replace the program, `systemctl start lauger`.
