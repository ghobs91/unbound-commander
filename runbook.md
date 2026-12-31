# Runbook

Operational procedures for a running local-only or LAN deployment. Commands
assume you are in the repository root.

Set these once per shell:

```bash
DASH=http://127.0.0.1:8080
read -rsp 'Dashboard password: ' DASHBOARD_PASSWORD; echo
export DASHBOARD_PASSWORD
PROJ=$PWD
. ./scripts/dashboard-auth.sh
JAR=$(mktemp)
dashboard_login "$DASH" "$JAR"
api() { curl -sS -b "$JAR" "$@"; }
```

`dashboard_login` posts to `/api/login` and stores the session cookie in
`$JAR`. The helper also reads `.dashboard-password` (mode 600, git-ignored) or
`DASHBOARD_PASSWORD_FILE` if you do not want the password in the environment.

---

## 1. First install

Requirements: Docker with Compose. The default caches are 128 MB message +
256 MB RRset, so a small VM is enough. Both containers run as unprivileged
uid/gid 1000 (`uc`).

```bash
cp .env.example .env
chmod 600 .env
# Linux only: bind mounts must be writable by uid 1000.
# Docker Desktop maps host bind-mount permissions automatically.
sudo chown -R 1000:1000 unbound

# Prebuilt linux/amd64 + linux/arm64 images from GHCR:
docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml pull
docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml up -d
# ...or build locally from the verified tarball instead:
# docker compose up -d --build

docker compose ps
```

Keep `.env` mode `600` and never commit it: it contains `ABUSECH_AUTH_KEY` if
set. The dashboard password is not in `.env`; it is stored as a salted scrypt
hash in `/state/auth.json` inside the `dns-state` volume. The named volume is
initialized from the image with owner `1000:1000`, so a fresh install needs no
extra chown.

The default `.env` publishes both ports on `127.0.0.1`. Expect both services
healthy on loopback:

```
dns-resolver    ... (healthy)   127.0.0.1:53->53/tcp, 127.0.0.1:53->53/udp
dns-dashboard   ... (healthy)   127.0.0.1:8080->8080/tcp
```

Prove the resolver answers and the dashboard is up:

```bash
dig @127.0.0.1 example.com A +short
curl -sS "$DASH/api/health"; echo
```

```
203.0.113.10
{"ok": true, "auth_required": true, "queries": 12, "uptime": "  0d  0h  0m 41s"}
```

Open the dashboard, create the dashboard password on the initial setup form,
and add one list under **Blocking**. Then confirm blocking works:

```bash
dig @127.0.0.1 doubleclick.net A +short   # -> nothing, status NXDOMAIN
```

The first start tails the existing log instead of replaying it; look for
`first run: tailing … from byte N of M` in `docker logs dns-dashboard`.

To use the resolver on this machine, set the OS DNS server to `127.0.0.1` and
confirm nothing else already owns port 53.

## 2. LAN mode

To serve the LAN, set in `.env`:

Create the dashboard password from `http://127.0.0.1:8080` first, then set:

```bash
DNS_BIND=0.0.0.0
# Optional: expose the dashboard to the LAN too.
DASHBOARD_BIND=0.0.0.0
```

```bash
docker compose up -d
```

You can expose only the resolver and leave `DASHBOARD_BIND=127.0.0.1`; manage it
from the host. There is no reason to expose the dashboard to the LAN unless you
want to use it from a phone or another computer.

The dashboard requires the password (or its session cookie) for every
authenticated API call. If no password exists yet, visiting the dashboard shows
the initial setup form; any other API call returns `401` with
`setup_required: true`. Create the password from loopback before exposing
`DASHBOARD_BIND=0.0.0.0`, otherwise the first LAN visitor could create it. Login
failures are delayed per client IP (0.3 s, 1 s, 5 s, 15 s as the count reaches
3/5/7) and the client IP is locked for 15 minutes after 10 failures in 10
minutes. A lockout writes one `login locked` audit entry; `scripts/watchdog.sh`
pages it once. This state is in memory and resets when the dashboard container
restarts. Other client IPs are unaffected. The cookie is `HttpOnly`,
`SameSite=Strict`, and gains `Secure` when the request arrives with
`X-Forwarded-Proto: https` (or an HTTPS `Origin`), so put a TLS reverse proxy
in front if the dashboard crosses an untrusted network. On plain HTTP inside a
trusted LAN the password and session travel in cleartext.

**Router DHCP (whole LAN).** In the router's LAN/DHCP page set the DNS server
handed to clients to this machine's LAN address. Then renew one device's lease
and check from that device: `dig example.com` and `nslookup doubleclick.net`
should show the block.

**Per device.** Set the device's DNS server to this machine's LAN address.

Verify from a *second* machine that the resolver and dashboard are reachable at
the LAN address, not just loopback:

```bash
LAN_IP=<this-host-lan-address>
curl -sS -o /dev/null -w '%{http_code}\n' "http://$LAN_IP:8080/"              # 200
curl -sS -o /dev/null -w '%{http_code}\n' -X POST \
     -H 'Content-Type: application/json' -d '{}' "http://$LAN_IP:8080/api/flush"   # 401
curl -sS -o /dev/null -w '%{http_code}\n' -X POST "http://$LAN_IP:8080/api/flush"  # 415
```

`401` is the authentication check; `415` is the content-type gate that runs
first for a body-less POST. If the first POST prints `200`, stop: auth is not
being enforced and the dashboard is accepting writes from the LAN.

Unbound allows queries from `127/8`, `::1`, `10/8`, `172.16/12`, `192.168/16`,
Docker's host gateways, and the Docker Desktop source ranges explained in
`unbound/etc/unbound.conf`. A guest VLAN on another subnet is refused — add its
range to the `access-control` lines in `unbound/etc/unbound.conf` and restart
the resolver (`docker compose restart unbound`).

## 3. Upgrade, and how to roll back by hand

```bash
./unbound-autoupdate.sh --check     # says what it would do, exits without touching anything
./unbound-autoupdate.sh             # does it
```

These commands assume the self-build path. For a prebuilt-image stack, do not
run the script: update `UNBOUND_VERSION` and `UNBOUND_SHA256` in `.env` and
rerun the prebuilt `pull`/`up` pair from section 1.

The script refuses to upgrade when `unbound-commander-resolver:rollback` is missing or does
not match the pinned release:

```
  REFUSING: unbound-commander-resolver:rollback is missing or does not point at unbound-commander-resolver:<version>
  fix with: docker tag unbound-commander-resolver:<version> unbound-commander-resolver:rollback
```

Manual rollback, if you do not want to trust the script:

```bash
cat .last-upgrade.json              # {"prev":"<old>","next":"<new>","rollback_tag":...}
docker tag unbound-commander-resolver:rollback "unbound-commander-resolver:<old>"   # make the old release current again
sed -i.bak 's/^UNBOUND_VERSION=.*/UNBOUND_VERSION=<old>/' .env
sed -i.bak 's/^UNBOUND_SHA256=.*/UNBOUND_SHA256=<old-sha256>/' .env
docker compose up -d
dig @127.0.0.1 example.com A +short
```

Never edit `.env` with a `>` redirect — that deletes `ABUSECH_AUTH_KEY`,
`DNS_BIND` and every other key. `scripts/test-update-guard.sh` asserts the two
pin lines are rewritten and every other key survives, including on the rollback
path. Run it under `UNBOUND_NOTIFY_LOG=<file>` (the script does this itself) or
it will post a real notification per scenario.

After any upgrade, verify the running services and resolver:

```bash
docker compose ps
dig @127.0.0.1 example.com A +short
curl -sS http://127.0.0.1:8080/api/health; echo
```

### Change the dashboard password

Change it in **Settings** in the dashboard. Saving writes a new salted scrypt
hash to `/state/auth.json` and derives a new session-cookie HMAC, so every
other browser session is signed out immediately. No container restart is
needed, and the requesting client's failed-login count is cleared (restarting
the dashboard clears every IP's lockout). Verify the new password works
without printing it:

```bash
JAR=$(mktemp)
PROJ=$PWD
. ./scripts/dashboard-auth.sh
dashboard_login "$DASH" "$JAR" && echo "login ok"
```

### Reset a forgotten dashboard password

Host access is the recovery path. Remove the hash file; the next visit shows
the initial setup form, and every existing session stops working because the
session HMAC can no longer be derived:

```bash
docker compose exec dashboard rm /state/auth.json
```

### Upgrading a stack created before uid 1000

Releases before the non-root change created `dns-state` owned by root. If the
dashboard logs permission errors for `/state`, chown the volume once while it
is stopped (the volume name is usually `unbound-commander_dns-state`):

```bash
VOL="$(docker volume ls -q --filter name=dns-state | head -1)"
IMAGE="unbound-commander-dashboard:$(grep '^UNBOUND_VERSION=' .env | cut -d= -f2)"
docker compose down
docker run --rm --user 0:0 -v "$VOL":/state "$IMAGE" chown -R 1000:1000 /state
docker compose up -d
```

## 4. Restore state after the volume is gone

`dns-state` is a Docker volume. A `docker volume rm`, a `docker system prune
--volumes`, or a Docker data reset destroys every blocklist. If you have a
backup (by default under `~/Backups/unbound-commander/state-YYYYMMDD.json`):

```bash
docker compose up -d                     # fresh empty volume
api -X POST "$DASH/api/state/import" \
    -H 'Content-Type: application/json' \
    --data-binary @"$HOME/Backups/unbound-commander/state-$(date +%Y%m%d).json"
api "$DASH/api/blocklist" | head -c 400; echo
```

Expect `{"ok": true, "imported": {...}}` and the previous counts back. The import
validates the whole envelope first: one bad domain rejects the entire file with
`400` and leaves the current state untouched, so a corrupt backup cannot half
apply. If the backup is older than the last refresh, refresh the lists
afterwards from **Blocking → Refresh lists now**.

No backup? You are starting from scratch: re-add the lists you want, then
schedule `scripts/backup.sh`.

## 5. Changing blocklists safely

Use the dashboard. Every write goes through the same path: regenerate →
`unbound-checkconf` → reload → probe three independent names through the local
resolver. If fewer than two answer `NOERROR`, the previous generated blocklist
and `.good` copy are restored and unbound is reloaded back to them; the journal
records `verify-revert` and the API reports the failure. A `checkconf`
rejection restores the pre-attempt file without reloading. Only after reload
and the DNS probe both succeed does the previous file become
`blocklist.conf.prev` (the Undo target) and `.good` get replaced with the new
config. `blocklist.conf.good` is therefore always the last configuration that
actually reloaded and answered. The audit panel on **Overview** lists who
changed what.

**Undo the last apply.** The dashboard exposes Undo after a successful apply;
the same operation is `POST /api/blocklist/revert`. It restores
`blocklist.conf.prev` through `checkconf` + reload, keeps the old file if
`checkconf` rejects the restore, and records a `revert` journal/audit entry.
There is one undo slot: another successful apply replaces `.prev`. After an
undo, confirm resolution from the host:

```bash
dig @127.0.0.1 example.com A +short
```

If a change is rejected at boot (for example a list file edited by hand), the
resolver still starts and says so:

```bash
docker logs dns-resolver | tail -6
```

```
entrypoint: REJECTED by unbound-checkconf:
  /etc/unbound/blocklist.conf:3: error: unknown keyword 'this'
entrypoint: moved the rejected blocklist to /etc/unbound/blocklist.conf.bad.<timestamp>
entrypoint: restored /etc/unbound/blocklist.conf.good
entrypoint: config accepted after the blocklist rollback
```

Fix the offending list in the dashboard, then delete the quarantined file:

```bash
docker exec dns-resolver rm -f /etc/unbound/blocklist.conf.bad.*
```

A `FATAL` line instead means `unbound.conf` itself is broken — there is no
fallback for that, by design. Fix the file named in the error; the container
will not start with a half-valid config.

---

## Known traps

- **Another resolver may own port 53 on the host.** If the container is healthy
  but `dig @127.0.0.1 example.com` fails or the log never sees queries, check:

  ```bash
  # Linux
  sudo ss -lunp '( sport = :53 )'
  # macOS
  sudo lsof -nP -i:53
  ```

  On macOS, mDNSResponder or Internet Sharing may hold the port; on Linux,
  `systemd-resolved`'s stub listener usually does. Disable that listener or bind
  the resolver on a non-conflicting port and forward to it at the router.

- **Docker Desktop rewrites the source address of UDP packets** arriving on port
  53 to a `172.64.0.0/13` address. That range is in `access-control` on purpose;
  do not tidy it away, and never pin it to a single `/32`. Docker Desktop is
  also the reason local queries show as "this host" in the dashboard.

- **`harden-referral-path: no`** is deliberate: with it on, cold-cache lookups
  can SERVFAIL.

- **The container healthcheck is deliberately shallow.** `/api/health` proves
  unbound-control answers and a query counter exists; `/api/health?deep=1`
  additionally resolves one name. The Dockerfile uses the shallow form because
  a WAN outage would otherwise mark the container unhealthy — and
  `unbound-autoupdate.sh` treats "unhealthy after cut-over" as a failed upgrade
  and rolls back. The host watchdog (`scripts/watchdog.sh`) is what resolves a
  real name.

- **A rotated log must be reopened.** `mv unbound.log unbound.log.1` without
  `unbound-control log_reopen` keeps Unbound writing to the renamed inode and
  the dashboard stops seeing new queries. `scripts/logrotate.sh` uses
  `log_reopen` plus a read-only `status` call to force the first log write; if
  the new log still does not appear it puts the renamed file back and exits 1.
  It never falls back to a reload, so controls counters and the cache survive.

- **Do not start containers as root or with a root-owned state volume.** Both
  images declare `USER 1000:1000`; the resolver still needs writable host bind
  mounts under `unbound/`, and the dashboard needs `/state`. If you see
  `Permission denied` on `/state`, use the volume chown procedure above.
  Linux bind mounts also need `chown -R 1000:1000 unbound`.

- **Cold cache after a restart is not an outage by itself.** `serve-expired`
  and prefetch help only after answers have been cached. With an empty cache,
  if the host cannot reach the root/TLD servers or DNSSEC validation fails,
  queries return `SERVFAIL` until upstream connectivity returns. Check
  `dig @127.0.0.1 example.com A +short` and the resolver log before changing
  blocklists.

- **The query log and backups are household history.** `unbound/var/unbound.log`
  records queried names and clients; `/state`, the audit log, and backups under
  `~/Backups/unbound-commander/` contain blocklist history. They are not
  encrypted at rest, so restrict host access and protect your backups.

- **The smoke test is read-only.** `scripts/smoke-test.sh` asserts that a
  mutating endpoint is *refused* (401/403/415) rather than calling one, so it is
  safe to run against live analytics.

- **The initial setup form** appears when `/state/auth.json` is missing from
  the `dns-state` volume (a fresh volume, or after the forgotten-password reset
  above). Create the password there; no `.env` token is involved.

- **Login lockouts are per IP and in memory.** Ten failed logins in ten minutes
  lock that IP for 15 minutes; another IP can still authenticate, and a
  dashboard restart clears the counters. Changing the password in **Settings**
  logs out all sessions (the cookie HMAC changes) and clears the requesting
  client's failed-login count; removing `/state/auth.json` also ends existing
  sessions. The audit log keeps one `login locked` entry per lockout and the
  watchdog notifies once per entry.
