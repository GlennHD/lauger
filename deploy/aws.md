# lauger on AWS

One EC2 server with an encrypted EBS volume, behind an Application Load Balancer. This
adds what is special about AWS to [Run lauger for a team](../docs/server.md). It has not been
tried in a real AWS account yet.

| Part | Setting |
|---|---|
| EC2 | One Linux server in a private subnet. Start with 4 vCPU and 8 GB. |
| EBS | An encrypted `gp3` volume, mounted on `/var/lib/lauger` with an `/etc/fstab` entry. EFS does not work. |
| ALB | Internal. An HTTPS listener with a certificate from ACM. Turn on "preserve host header". |
| Target group | HTTP to port 8080. Health check path `/ready`. |
| Security groups | ALB: 443 from your analysts. Server: 8080 from the ALB only, and 9100 from your monitoring only. |
| Network | The server must reach `ELASTIC_URL` over HTTPS. It needs no internet access. |

1. Create these, and mount the volume.
2. Install lauger [as a Linux service](../docs/server.md#as-a-linux-service). In the service file, `--public-url` is
   the address that analysts type, which must match the certificate. `--proxy` is the load balancer's subnets, and no more.
   Health checks are let through too.
3. Make backups [as usual](../docs/server.md#back-up-and-restore), or take encrypted EBS snapshots.
4. Raise an alarm on unhealthy targets, `lauger_disk_low` and `lauger_elasticsearch_unreachable`.

Don't put it in an Auto Scaling group that can start a second copy: only one server can use the data.
