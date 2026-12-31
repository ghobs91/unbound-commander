# unbound-commander

Recursive, DNSSEC-validating DNS with Pi-hole-style blocking — run on hardware
you control.

Unbound Commander puts [Unbound](https://nlnetlabs.nl/projects/unbound/about/),
built from its signed release tarball, next to a small dashboard for blocklists,
analytics and cache control. Unbound resolves from the root servers down and
validates DNSSEC itself; the dashboard only manages the block/allow lists and
reads the query log. There is no upstream public resolver in the path, no
account, no cloud service, and no telemetry.

```
this machine / LAN device
         │ DNS :53
         ▼
   dns-resolver (Unbound, recursive from the roots)
         │ query/reply log + unbound-control (mutual TLS)
         ▼
   dns-dashboard (:8080) ── your browser
```

![Unbound Commander dashboard](docs/dashboard.png)

## Two ways to run it

The default is **local-only**: both ports are published on `127.0.0.1`, so only
the machine running Docker can use the resolver and dashboard.

| Mode | Set in `.env` | What can reach it |
| --- | --- | --- |
| **Local-only (default)** | `DNS_BIND=127.0.0.1`, `DASHBOARD_BIND=127.0.0.1` | only this machine |
| **LAN mode** | `DNS_BIND=0.0.0.0`, optionally `DASHBOARD_BIND=0.0.0.0` | your LAN, restricted to private address ranges by Unbound's `access-control` |

You can expose only the resolver (`DNS_BIND=0.0.0.0`) while keeping the
dashboard local (`DASHBOARD_BIND=127.0.0.1`). Never port-forward either port
from the internet; this is a resolver for machines and LANs you control.

## What it does

| Area | Behaviour |
| --- | --- |
| Resolution | recursive from the root and TLD servers; no forward-zone by default; DNSSEC validated |
| Blocking | manual + imported + country TLDs + downloaded lists, minus an allowlist |
| Block mode | `nxdomain` (default), `refuse`, or `null` (sinkhole to 0.0.0.0) |
| List refresh | every 12 h, shrink-guarded: a list that suddenly loses half its domains is refused |
| Config safety | every change runs `unbound-checkconf` and is rolled back if rejected; after applying, the resolver is probed and the previous blocklist is restored if resolution breaks |
| Undo | the last apply is kept beside the generated blocklist and can be undone from the dashboard |
| Boot safety | a rejected blocklist is quarantined and the last good copy starts instead |
| Dashboard auth | password created on first visit or changed in Settings, stored as a salted scrypt hash, HttpOnly session cookie, per-IP exponential login delays and a 15-minute lockout after 10 failures; audit trail gets one lockout line |
| Analytics | query rate, cache hits, DNSSEC, per-client, per-actor, p50/p95/p99 latency |
| State | all blocklists live in the `dns-state` Docker volume, exportable as one JSON file |

Catalog lists can be plain domain lists, hosts files, or Adblock Plus filters
(AdGuard, EasyList, EasyPrivacy). A DNS resolver can only act on hosts, so from
an ABP list only `||host^` rules are imported: path rules, element-hiding rules
and conditional exceptions (`$script`, `$domain=…`) are dropped and counted as
`lines unparsable`. An unconditional `@@||host^` releases that host and its
subdomains for that list. NextDNS's recommended list is a recipe — its three
published hosts files merged, minus the exclusions NextDNS publishes. NextDNS's
URL-shortener/DDNS sanitizers are not reproduced, so it blocks slightly more
than NextDNS does.

## Why not Pi-hole + Unbound?

Pi-hole defaults to forwarding to an upstream resolver; adding Unbound is a
separate recipe. Unbound Commander makes recursive resolution the default and
keeps the safety rails around changing the lists:

- **No upstream resolver** — Unbound asks the root, TLD and authoritative
  servers directly and validates DNSSEC. There is no forward-zone in the default
  config.
- **Built from NLnet Labs' signed release, not a third-party image** — the
  pinned tarball is verified against NLnet Labs' GPG key and published SHA-256
  before it is compiled.
- **Validated changes with rollback** — a rejected blocklist never reaches a
  running resolver; an applied change that breaks resolution is reverted;
  and a bad list left on disk is quarantined at boot in favour of the last good
  copy. The previous generated list can be restored from the dashboard.
- **Provenance and an audit trail** — the dashboard records which list a rule
  came from, refuses suspicious list shrinkage, and logs every change.
- **Local by default** — loopback-only ports until you opt into LAN mode; your
  data stays in one exportable volume; the dashboard makes no third-party
  requests.

It is not a full Pi-hole replacement: it does not provide DHCP, per-client rule
groups, regex blocking, or a local DNS-record editor.

## Quick start (local-only)

```bash
cp .env.example .env
chmod 600 .env
# Linux only: host bind mounts must be writable by uid 1000 (Docker Desktop maps them).
sudo chown -R 1000:1000 unbound
docker compose up -d --build   # compiles Unbound from the signed release tarball
```

Prebuilt multi-arch images can be used instead of compiling locally:

```bash
docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml pull
docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml up -d
```

Both services run as unprivileged uid/gid 1000. Prebuilt images are published
by the GitHub Actions workflow (see **Container images**); the self-build takes
a few minutes on a laptop. On Linux, skipping the `chown` above leaves the
resolver unable to write generated blocklists and keys unless your host user is
also uid 1000; Docker Desktop maps host bind-mount permissions automatically.
The dashboard has no token to configure: on the first visit it asks you to
create a password, and you can change it later under **Settings**. The password
is stored as a salted scrypt hash in the `dns-state` volume, never in `.env`.
If the GHCR pull is denied, authenticate with `docker login ghcr.io` or set
`UC_IMAGE_PREFIX` for your own registry.

Check the resolver from the machine itself:

```bash
dig @127.0.0.1 example.com A +short        # answers
dig @127.0.0.1 doubleclick.net A +short    # empty / NXDOMAIN once a list is on
open http://127.0.0.1:8080                 # dashboard, create/enter the password
```

To use it for this machine, point the OS DNS settings at `127.0.0.1` (and make
sure nothing else owns port 53). No router or LAN changes are needed.

## LAN mode

For one machine on your LAN to serve all your devices:

Create the dashboard password from `http://127.0.0.1:8080` first, then:

```bash
# in .env
DNS_BIND=0.0.0.0
DASHBOARD_BIND=0.0.0.0
```

```bash
docker compose up -d
# Then point your router's DHCP DNS setting (or each device) at this machine's
# LAN address.
```

Before changing the router, confirm a *second* machine can use it:

```bash
# from another device, replacing <this-host> with the machine's LAN address
dig @<this-host> example.com A +short       # must answer
curl -sS -o /dev/null -w '%{http_code}\n' http://<this-host>:8080/   # 200
```

Unbound's `access-control` permits loopback, RFC1918 ranges (`10/8`, `172.16/12`,
`192.168/16`) and the Docker host-gateway addresses. A guest VLAN on another
subnet is refused until you add its range to `unbound/etc/unbound.conf`.
`runbook.md` covers platform traps such as another resolver already owning port
53.

With the dashboard on a trusted LAN it speaks plain HTTP and uses one shared
password. If you put it behind a TLS reverse proxy, set
`X-Forwarded-Proto: https` (or send an HTTPS `Origin`); the session cookie is
then marked `Secure`. The login endpoint delays after failures (0.3 s, 1 s,
5 s, 15 s at the 3rd/5th/7th failure) and locks the client IP for 15 minutes
after 10 failures in 10 minutes; other IPs are unaffected. Changing the
password in **Settings** invalidates every existing session.

`.env` keys:

| Key | Meaning |
| --- | --- |
| `UNBOUND_VERSION` / `UNBOUND_SHA256` | the release to build, pinned and checksum-verified |
| `DNS_BIND` | host address for DNS port 53 (default `127.0.0.1`; LAN: `0.0.0.0`) |
| `DASHBOARD_BIND` | host address for the dashboard port (default `127.0.0.1`) |
| `UC_IMAGE_PREFIX` | optional registry prefix for `docker-compose.prebuilt.yml` (default `ghcr.io/ghobs91/unbound-commander`) |
| `ABUSECH_AUTH_KEY` | optional key for abuse.ch feeds that require one |
| `AUDIT_LOG` | where change audit lines go (default `/state/audit.log`) |

## Container images

`docker-compose.prebuilt.yml` points the services at
`ghcr.io/<owner>/unbound-commander-resolver:<UNBOUND_VERSION>` and
`ghcr.io/<owner>/unbound-commander-dashboard:<UNBOUND_VERSION>`. The default
owner is `ghobs91`; override `UC_IMAGE_PREFIX` in `.env` to pull from a fork or
mirror.

`.github/workflows/images.yml` runs the tests, then builds and pushes
`linux/amd64` and `linux/arm64` images on pushes to `main` and `v*` tags (plus
`:latest`). Both targets are built in one `docker buildx bake` invocation from
`docker-bake.hcl`, so Unbound is compiled once per architecture. The workflow
authenticates to GHCR with `GITHUB_TOKEN`; make both packages public in the
repository's Packages settings if anonymous pulls should work, otherwise run
`docker login ghcr.io` first.

Prebuilt mode is pull-only and does not use `unbound-autoupdate.sh`. To
upgrade, update `UNBOUND_VERSION` (and `UNBOUND_SHA256` from the release) in
`.env` and rerun `pull` + `up`, or use the self-build path.

## Upgrading

```bash
./unbound-autoupdate.sh --check   # what would happen, changes nothing
./unbound-autoupdate.sh           # build, verify, cut over, roll back on failure
```

These commands target the self-build path. A prebuilt-image stack should not
run `unbound-autoupdate.sh`: it builds and tags local images, which would
replace the pulled containers. Update the version pins and rerun the prebuilt
`pull`/`up` commands from **Quick start** instead.

The script keeps `unbound-commander-resolver:rollback` pointing at the running release,
records the upgrade in `.last-upgrade.json`, prints the upstream changelog lines
that mention CVE/security/crash, and only rewrites the two pin lines in `.env`.
If the new release does not become healthy it restores the pins from the
previous release and brings that image back. See `runbook.md` for the manual
path.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/smoke-test.sh [url] [password]` | real HTTP checks of the live dashboard (password falls back to `DASHBOARD_PASSWORD` or `.dashboard-password`) |
| `scripts/watchdog.sh` | every 60 s: real DNS probe from the host, p95/SERVFAIL thresholds, login-lockout alert, one alert per outage |
| `scripts/logrotate.sh` | hourly: rotate, `log_reopen`, gzip, keep 7 days |
| `scripts/backup.sh` | daily 03:30: log in and export state JSON, keep 14 copies |
| `scripts/install-launchd.sh` | install the three host-side jobs on macOS (launchd) |
| `scripts/test-update-guard.sh` | proves an upgrade cannot destroy `.env` (runs the real script; notifications are captured to a file, never posted) |
| `scripts/test-logrotate.sh` | proves rotation uses `log_reopen` and does not reload the resolver |
| `scripts/test-watchdog.sh` | proves the watchdog separates SERVFAIL from silence and pages a login lockout once |

The compose stack works anywhere Docker runs. The host timer installer targets
macOS launchd. On Linux, add these cron entries (adjust the checkout path):

```cron
* * * * * cd /opt/unbound-commander && /bin/bash scripts/watchdog.sh >/dev/null 2>&1
0 * * * * cd /opt/unbound-commander && /bin/bash scripts/logrotate.sh >/dev/null 2>&1
30 3 * * * cd /opt/unbound-commander && /bin/bash scripts/backup.sh >/dev/null 2>&1
```

Alert notifications use `osascript` on macOS and `notify-send` where available;
elsewhere the alerts still go to `alerts.log`.

Host scripts (`watchdog.sh`, `backup.sh`, `smoke-test.sh`) sign in through the
same `/api/login` form endpoint. They read the dashboard password from the
`DASHBOARD_PASSWORD` environment variable, or the first line of
`DASHBOARD_PASSWORD_FILE` (default: `<project>/.dashboard-password`, mode 600,
ignored by git). That file is only for host automation; the dashboard itself
never reads it.

Install the timers on the host, not in a container (macOS):

```bash
./scripts/install-launchd.sh
launchctl list | grep unbound-commander
```

## Tests

```bash
python3 -m unittest discover -s tests -v   # 51 unit tests, no container needed
./scripts/test-update-guard.sh             # 27 assertions, stub docker/curl/dig/osascript
./scripts/test-logrotate.sh                # 12 assertions, stub unbound-control
./scripts/test-watchdog.sh                 # 15 assertions, stub dig/docker/curl/osascript
DASHBOARD_PASSWORD='<dashboard password>' ./scripts/smoke-test.sh http://127.0.0.1:8080
```

`.github/workflows/images.yml` runs the unit and host-script tests on Ubuntu,
then builds the container images.

`test-update-guard.sh` runs the real `unbound-autoupdate.sh`, which notifies
through `osascript`. The harness exports `UNBOUND_NOTIFY_LOG` and stubs
`osascript`, so a test run records its notifications in a file instead of
posting them: each scenario asserts the expected alert was captured and that no
`display notification` reached osascript. Without that gate one test run posted
seven real alerts (upgraded / notes / DOWN / read-only abort).

The unit tests cover parsing, the shrink guard, log rotation detection, reset,
latency percentiles, state export/import, the audit log, post-apply
verification/revert and login throttling. They deliberately do not pretend to
cover anything that needs a real container — that is what `smoke-test.sh` and
`runbook.md` are for. `scripts/smoke-test.sh` is read-only (mutating endpoints
are called only with deliberately invalid auth/CSRF inputs).

## Trust model and what this does not protect against

- **Where queries go.** A device sends DNS to your resolver; the resolver asks
  the root, TLD and authoritative servers directly. There is no upstream
  resolver (Google, Cloudflare, ISP) in that path, but DNS on port 53 is not
  encrypted: your ISP can still observe queries leaving your network, and
  devices on your LAN can observe traffic between themselves and the resolver.
  There is no DoT/DoH server in this project. On untrusted networks, use a
  trusted tunnel or a private network.
- **Layer 2/LAN trust.** The dashboard speaks HTTP and authenticates with a
  single shared password; it is meant for a trusted LAN. Anyone with the
  password can change blocklists. Do not expose port 53 or 8080 to the
  internet, and use a TLS reverse proxy if the dashboard must cross an
  untrusted network. Create the password from loopback before enabling LAN
  exposure so nobody else can claim the first-run setup. Login throttling slows
  online guessing but cannot stop someone who already has the password or can
  observe plain HTTP on the LAN; use TLS or a private tunnel there.
- **A malicious domain list.** Lists are code-like inputs: a list can block
  something you need. The shrink guard and the `unbound-checkconf` gate protect
  against broken files, not against bad judgement in a list you chose.
- **Disk loss.** `dns-state` is a Docker volume: `docker volume rm` or a Docker
  data reset destroys your blocklists. Run `scripts/backup.sh`.
- **Not a full Pi-hole clone.** No DHCP server, per-client policies, regex
  rules, or local DNS records yet.

## Known gaps

- **Prebuilt image publication is CI-driven.** `.github/workflows/images.yml`
  builds and pushes the multi-arch images to GHCR on `main` and `v*` tags.
  Local `--build` remains the fallback before the first workflow run, when the
  packages are private, or when offline. The arm64 image is built under QEMU on
  the CI runner; native Linux/Pi runtime validation is still pending (below).
- **Cold cache and DNSSEC.** `serve-expired` and prefetch are enabled, but after
  a restart the cache is cold. If the network cannot reach the root/TLD servers
  while the cache is empty, validation fails and queries SERVFAIL until
  upstream reachability returns; stale answers are served only from data that
  was previously cached (up to 3600 s, with a 30 s reply TTL).
- **Single shared password.** There are no per-user accounts or roles. Changing
  the password in **Settings** invalidates browser cookies (see `runbook.md`).
- **No DoT/DoH server.** DNS on port 53 is unencrypted; this project does not
  offer encrypted DNS to clients. Put it behind a trusted network or tunnel.
- **Docker Desktop source range.** On macOS, Docker Desktop rewrites forwarded
  UDP source addresses into `172.64.0.0/13`, so that range is in
  `access-control`. On a native Linux host remove that line (and the
  `192.168.65.0/24` host-gateway line if unused) from
  `unbound/etc/unbound.conf`.
- **Single-host host scripts.** `scripts/backup.sh`, `logrotate.sh` and
  `watchdog.sh` are plain shell scripts for the host; the installer only
  automates macOS launchd. Linux uses cron/systemd as shown above.
- **Linux/Raspberry Pi install is not yet verified end-to-end.** The images
  build for the host's architecture, the scripts are POSIX shell, and cron
  lines are shown above, but the reference verification so far was on macOS
  Docker Desktop. On Linux, bind-mount ownership (`chown -R 1000:1000 unbound`)
  is the most likely first snag; a clean-host Pi run is still on the list.

See `SECURITY.md` for the threat model and how to report a vulnerability.

## License

MIT — see [LICENSE](LICENSE). Unbound itself is built at image-build time from
NLnet Labs' signed release under its own license; see [NOTICE](NOTICE) for
third-party components and data sources.
