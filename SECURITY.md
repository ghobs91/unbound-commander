# Security policy

Unbound Commander is a self-hosted recursive DNS resolver and blocklist
dashboard. It is designed for one host or a trusted LAN, not for multi-tenant
or internet-facing use. This document describes the security model, known
limitations, and how to report a problem.

## Reporting a vulnerability

Please report vulnerabilities privately through the **Security → Report a
vulnerability** form (GitHub Security Advisories) on the repository where you
found the code. Do not open a public issue, discussion, or pull request for an
unfixed vulnerability, and do not include working exploit details in public.

Include, where possible:

- the commit/version and deployment mode (local-only or LAN),
- the affected component (resolver, dashboard, host scripts, build pipeline),
- a minimal reproduction and the observed impact,
- relevant logs or screenshots with passwords, session cookies, household query
  names, and real IP addresses removed.

This is a volunteer-run project with no bug bounty. Reports are handled on a
best-effort basis; please allow time for a fix before public disclosure. Good
faith testing against your own deployment, or one you have explicit permission
to test, is welcome. Do not test third-party hosts, DNS servers, or blocklist
providers.

## Supported versions

Only the current `main` branch (or the latest tagged release if one exists) is
supported. There are no long-term backports. Because this is self-hosted
software, you are responsible for rebuilding and redeploying with fixes.

## Security properties

- **Local by default.** `DNS_BIND` and `DASHBOARD_BIND` default to
  `127.0.0.1`. LAN exposure is an explicit `.env` change. Unbound's
  `access-control` additionally refuses clients outside loopback, RFC1918
  ranges, and the Docker host/source ranges documented in
  `unbound/etc/unbound.conf`. Neither port is meant to be forwarded from the
  internet.
- **Dashboard authentication.** The dashboard password is created on first
  visit (initial setup form) or changed in **Settings**, never stored in `.env`.
  It is kept in `/state/auth.json` inside the `dns-state` volume as a salted
  scrypt hash (16-byte random salt, 32-byte output, n=2^14, r=8, p=1) with mode
  `0600`, and verified with a constant-time comparison. Every API call other
  than health, auth status, setup, login, and logout requires an authenticated
  session; before setup they return `401` with `setup_required: true`. The
  session cookie is HMAC-SHA256 derived from the stored salt and hash, so it is
  `HttpOnly` + `SameSite=Strict`, gains `Secure` when the request carries
  `X-Forwarded-Proto: https` or an HTTPS `Origin` (use a TLS reverse proxy in
  that case), and is invalidated immediately when the password changes. Because
  the first visitor can claim an unconfigured dashboard, create the password
  from loopback before exposing `DASHBOARD_BIND=0.0.0.0`; a forgotten password
  requires host access to remove `/state/auth.json`.
- **Online guessing controls.** Failed logins are delayed per client IP
  (0.3 s, 1 s, 5 s, and 15 s at the 3rd/5th/7th failure) and that IP is locked
  for 15 minutes after 10 failures in 10 minutes. Other IPs are unaffected.
  The 10th attempt returns `429` with `Retry-After`; the audit log records one
  `login locked` entry per lockout and the watchdog notifies once. The
  counters and lockout table are in memory and reset on a dashboard restart.
- **Write guards.** Mutating endpoints require authentication and reject
  cross-origin requests and form-style content types. The smoke test asserts
  these refusals without changing state. Password changes require the current
  password.
- **Config validation and rollback.** Every blocklist change is regenerated,
  checked with `unbound-checkconf`, reloaded, then verified by probing three
  independent names through the local resolver. A checkconf rejection restores
  the previous generated file without reloading; a failed probe restores the
  previous blocklist and `.good` copy and reloads back. `blocklist.conf.good`
  is only promoted after a successful reload and probe. The previous file is
  retained for Undo, and a rejected blocklist at boot is quarantined in favour
  of `.good`.
- **Supply chain.** The Debian base image is pinned by digest, not a mutable
  tag. Unbound is compiled locally from NLnet Labs' release tarball after
  verifying its PGP signature against a vendored, pinned NLnet Labs release key
  and its published SHA-256. No third-party Unbound Docker image is used. The
  dashboard uses only the Python standard library.
- **Container hardening.** Both services run as unprivileged uid/gid 1000 with
  `cap_drop: ALL`, `no-new-privileges`, a read-only root filesystem and tmpfs
  for `/tmp`; the resolver binds port 53 via the unprivileged-port sysctl.
  `.env` and any backups should be mode `600`/restricted and are never
  committed.
- **Audit trail.** Mutations, setup, login, and password changes are appended
  as JSON lines to `/state/audit.log` inside the `dns-state` volume and exposed
  through the authenticated audit API.

## Out of scope and known limitations

- **DNS is plaintext.** Port 53 is unencrypted. Your ISP and anyone on the path
  between your network and authoritative servers can observe outbound queries,
  and devices on your LAN can observe traffic between themselves and the
  resolver. There is no DoT/DoH server in this project.
- **The dashboard is plain HTTP by default.** On a trusted LAN the password,
  session cookie, audit data, and query views travel in cleartext. A TLS
  reverse proxy is required across an untrusted network; `Secure` cookie
  handling depends on the proxy setting `X-Forwarded-Proto: https`.
- **Single shared password.** There are no per-user accounts or roles. Anyone
  with the password can read analytics and change blocklists. Online guessing
  is throttled, but a leaked password, a stolen browser cookie, or host access
  is not mitigated.
- **Data at rest is not encrypted.** The query log in `unbound/var/`, the
  `dns-state` volume (including the password hash), the audit log, and backups
  under `~/Backups/unbound-commander/` contain browsing/blocklist history.
  Protect host access, file permissions, and backups accordingly.
- **Untrusted LAN assumption.** The project is not hardened against a hostile
  LAN: a local client can send high query volume, spoof UDP source addresses,
  or exploit upstream resolver behavior. Do not expose it to untrusted
  networks.
- **Blocklists are user-selected input.** A downloaded list is fetched from a
  third party and is not audited by this project. The shrink guard and config
  validation prevent malformed or truncated files, not a list that blocks
  something you need. Upstream list availability and licensing are outside
  this project's control.
- **Unbound and base-image vulnerabilities.** Report bugs in Unbound to NLnet
  Labs and bugs in Debian packages to their respective maintainers; this
  project can only pull fixed releases and rebuild.
- **No formal audit.** This is a small self-hosted project. The tests use
  stubs for container/network behavior; live smoke tests exercise HTTP and DNS
  against a running deployment, but there has been no third-party security
  audit.
