# go-honeypot

Low-interaction HTTP/HTTPS honeypot. Logs every request, login attempt, TLS
ClientHello (JA3 and JA4) and non-TLS probe on port 443 as JSON lines. Go standard library
only, no third-party dependencies. The image is about 9 MB (`scratch` base,
non-root, read-only, no shell).

Sized for a 2 vCPU / 2 GB / 20 GB VPS: 1 CPU, 256 MB RAM cap, logs capped at about 1.1 GB.

## Deploy

```sh
# on the VPS, in this directory
sudo ss -ltnp '( sport = :80 or sport = :443 )'   # must print nothing
# set HP_SERVER_NAME in docker-compose.yml to the VPS IP or hostname
docker compose up -d --build
docker compose logs -f            # expect: "honeypot up: http=:8080 https=:8443 ..."
curl -s -o /dev/null -w '%{http_code}\n' http://<VPS-IP>/      # 200
```

If you use a host firewall (ufw/nftables), allow 80 and 443. Docker-published ports
skip ufw's INPUT rules, so they are reachable even if ufw doesn't list them.

## Logs

Logs are stored in the `hpdata` volume (`/data/logs/honeypot.jsonl`, rotated to
`.1`…`.10` at 100 MB each).

```sh
L=$(docker volume inspect go-honeypot_hpdata -f '{{.Mountpoint}}')/logs
sudo tail -f $L/honeypot.jsonl | jq -c '{time,event,src_ip,method,uri}'
```

Event types:

| event       | when                                                      |
|-------------|-----------------------------------------------------------|
| `request`   | every HTTP(S) request (headers, body ≤64 KB, parsed form) |
| `tls_hello` | every ClientHello on 443, including failed handshakes      |
| `non_tls`   | bytes sent to 443 that were not TLS (first 4 KB)           |

Useful queries:

```sh
cat $L/honeypot.jsonl* | jq -r 'select(.event=="request")|.src_ip' | sort | uniq -c | sort -rn | head   # top IPs
cat $L/honeypot.jsonl* | jq -r 'select(.event=="request")|.uri'    | sort | uniq -c | sort -rn | head   # top paths
cat $L/honeypot.jsonl* | jq -c 'select(.form)|{time,src_ip,uri,form}'                                   # credentials tried
cat $L/honeypot.jsonl* | jq -r 'select(.event=="tls_hello")|.tls.ja4'  | sort | uniq -c | sort -rn | head # TLS clients
cat $L/honeypot.jsonl* | jq -r 'select(.event=="tls_hello")|"\(.tls.ja4) \(.src_ip)"' | sort -u | awk '{print $1}' | uniq -c | sort -rn | head  # distinct IPs per JA4
cat $L/honeypot.jsonl* | jq -c 'select(.uri=="/.env" or (.uri|tostring|startswith("/.git")))|{time,src_ip,uri}'
```

## Fake pages

- `/`: Apache Ubuntu default page. `Server: Apache/2.4.58 (Ubuntu)` on every response.
- `/wp-login.php`, `/wp-admin`, `/admin`, `/login`, `/phpmyadmin`, `/administrator/`,
  `/manager/html`: login form. POSTs are logged in `form` and answered with "Invalid username or password".
- `/.env`, `/.git/config`, `/.git/HEAD`, `/robots.txt`: bait files.
- Everything else: Apache-style 404.

The credentials in `/.env` are fake (the AWS pair is AWS's documented example key).
If any of them shows up in another log of yours, someone harvested it here.

## Configuration (environment variables)

| var               | default       |                                         |
|-------------------|---------------|-----------------------------------------|
| `HP_SERVER_NAME`  | `localhost`   | CN/SAN of the generated self-signed cert |
| `HP_MAX_LOG_MB`   | `100`         | size per log file                        |
| `HP_MAX_LOG_FILES`| `10`          | rotated files kept                       |
| `HP_MAX_CONNS`    | `512`         | concurrent connections per port; extra ones are dropped |
| `HP_MAX_BODY_KB`  | `64`          | request body bytes logged                |
| `HP_HTTP_ADDR` / `HP_HTTPS_ADDR` / `HP_LOG_DIR` / `HP_CERT_DIR` | `:8080` / `:8443` / `/data/logs` / `/data/certs` | |

The cert is generated once and kept in the volume, so its fingerprint stays the same
across restarts. Delete `/data/certs` in the volume to regenerate it.

## Known limits

- **Client IPs**: requests from outside arrive with their real source IP (Docker's
  default iptables DNAT). Requests you send to `localhost` on the VPS itself show
  the Docker gateway (`172.x.0.1`) because they go through `docker-proxy`. That is
  expected. If outside IPs also show `172.x`, the host uses a non-default setup
  (e.g. rootless Docker). Use `network_mode: host` and set the ports to `:80`/`:443`
  (that also needs `cap_add: [NET_BIND_SERVICE]`).
- **TLS fingerprints**: every `tls_hello` and HTTPS `request` carries `tls.ja3`,
  `tls.ja3n`, `tls.ja4` and `tls.ja4_r`. Prefer **JA4**: it sorts ciphers and
  extensions, so it stays the same when Chrome shuffles extension order (raw JA3
  doesn't), and its readable prefix (`t13d1516h2` = TCP, TLS 1.3, SNI present,
  15 ciphers, 16 extensions, ALPN h2) can be filtered without a lookup table.
  `ja4_r` is the pre-hash string, useful when two hashes differ and you want to see why.
  Only the TLS client fingerprint (JA4) is implemented. It is BSD-3-Clause.
  The rest of JA4+ (JA4H for HTTP, JA4S, JA4T, JA4X, ...) is under the FoxIO
  License 1.1, which forbids monetizing it without an OEM licence.
- **JA4 vs. older Wireshark**: Wireshark 4.2.x gives different values in three edge
  cases where this code follows the current spec and FoxIO's own test baselines:
  GREASE in signature_algorithms (dropped here), a ClientHello with zero extensions
  (`000000000000` here) and a non-alphanumeric first ALPN byte (hex rule). Compare
  against a current tool version.
- **Fingerprintable**: a self-signed cert, static pages and Go's HTTP/2 and TLS
  behaviour can identify this as a honeypot to careful attackers. That is fine for
  collecting automated scans but won't fool a human.
- No IPv6-specific configuration. Docker publishes IPv6 only if the daemon has it enabled.

## Development

```sh
go test -race ./...     # includes a JA3 parser check against crypto/tls's own decode
go build .
```
