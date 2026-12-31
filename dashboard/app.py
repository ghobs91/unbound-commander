#!/usr/bin/env python3
"""
Unbound DNS resolver dashboard.

Standard library only -- no third-party packages. Talks to the unbound
container over its mutual-TLS control channel using unbound-control, reads the
query log from a shared volume, and exposes a small JSON API plus the UI.

Blocking model
--------------
Four source files are the truth, and one generated file is what unbound reads:

    blocklist.d/manual.txt      domains added by hand through the UI
    blocklist.d/imported.txt    domains from a bulk paste or a fetched list
    blocklist.d/countries.txt   country-code TLDs blocked in whole (.ru, .cn)
    blocklist.d/allowlist.txt   exceptions; these WIN over any block
    blocklist.d/lists/*.txt     one file per installed catalog list
    blocklist.conf              GENERATED -- included by unbound.conf

    effective = (manual OR imported OR countries OR lists) - allowlist

Installed catalog lists are re-downloaded on a schedule by the Refresher
thread (settings.json `refresh_hours`, 0 disables it), so a list that upstream
keeps updating does not silently rot. Nothing is written or reloaded when the
fetched content is identical to what is already on disk.

A regenerated config is validated with unbound-checkconf before unbound is
asked to reload, and rolled back if it is rejected -- a bad rule must never be
left on disk to break the next container start.
"""

import collections
import hashlib
import hmac
import json
import math
import os
import queue
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# unbound-control lives in /usr/sbin in a build from source and in
# /opt/unbound/sbin in the vendored image, so probe rather than assume; the
# environment variable still wins when set explicitly.
UCS = os.environ.get("UNBOUND_CONTROL") or next(
    (p for p in ("/usr/sbin/unbound-control", "/opt/unbound/sbin/unbound-control",
                 "/usr/local/sbin/unbound-control") if os.path.exists(p)),
    "/usr/sbin/unbound-control")
CONF = os.environ.get("CONTROL_CONF", "/app/control.conf")
SERVER = os.environ.get("UNBOUND_SERVER", "dns-resolver")
FIRSTPARTY_F = os.environ.get("FIRSTPARTY_JSON", "/app/firstparty.json")
LOGFILE = os.environ.get("UNBOUND_LOG", "/var/lib/unbound/unbound.log")

# Where the shared unbound config lives *inside this container*. Two layouts are
# in use: an older image mounts it at /opt/unbound/etc/unbound, while an unbound
# built with --sysconfdir=/etc and mounted at /etc/unbound puts it at /etc.
# Detect rather than assume, so one image serves either compose file; every
# path can still be pinned explicitly with an environment variable.
CONF_DIR = os.environ.get("UNBOUND_CONF_DIR") or next(
    (d for d in ("/etc/unbound", "/opt/unbound/etc/unbound") if os.path.isdir(d)),
    "/etc/unbound")
BLOCKDIR = os.environ.get("BLOCKDIR", os.path.join(CONF_DIR, "blocklist.d"))
GENERATED = os.environ.get("BLOCKLIST", os.path.join(CONF_DIR, "blocklist.conf"))
INDEX = os.environ.get("INDEX_HTML", "/app/index.html")
STATIC_DIR = os.environ.get("STATIC_DIR", "/app/static")
PORT = int(os.environ.get("PORT", "8080"))

STATIC_TYPES = {
    ".png": "image/png",
    ".js": "application/javascript",
    ".css": "text/css",
    ".webmanifest": "application/manifest+json",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}

MANUAL_F = os.path.join(BLOCKDIR, "manual.txt")
IMPORTED_F = os.path.join(BLOCKDIR, "imported.txt")
ALLOW_F = os.path.join(BLOCKDIR, "allowlist.txt")
SETTINGS_F = os.path.join(BLOCKDIR, "settings.json")
COUNTRIES_F = os.path.join(BLOCKDIR, "countries.txt")
CCTLD_F = os.environ.get("CCTLD_JSON", "/app/cctlds.json")
if not os.path.exists(CCTLD_F):
    # A copy next to app.py keeps dev runs and partial images working.
    _sibling = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cctlds.json")
    if os.path.exists(_sibling):
        CCTLD_F = _sibling
# Guard rail: the generated blocklist is validated before unbound loads it.
# Sources differ (/opt/... in the vendored image, /usr/sbin in a build from
# source), so probe; an empty value means "skip validation, say so loudly".
CHECKCONF = os.environ.get("UNBOUND_CHECKCONF") or next(
    (p for p in ("/usr/sbin/unbound-checkconf", "/opt/unbound/sbin/unbound-checkconf",
                 "/usr/local/sbin/unbound-checkconf") if os.path.exists(p)), "")
CONF_MAIN = os.environ.get("UNBOUND_CONF", os.path.join(CONF_DIR, "unbound.conf"))
DEFAULT_REFRESH_HOURS = 24
MAX_REFRESH_HOURS = 24 * 14

# How a block is expressed to clients. `always_null` is a true sinkhole
# (0.0.0.0 / ::); `always_nxdomain` matches RPZ's `CNAME .` action.
MODES = {
    "nxdomain": "always_nxdomain",
    "refuse": "always_refuse",
    "null": "always_null",
}
# Per-list ceiling. This is a runaway-feed guard, not a performance limit:
# the catalog's own low-risk feeds are already bigger than the old 200k cap
# (AdGuard's disguised-tracker list is ~297k domains; NoTracking is ~250k
# unique names from 500k lines), so a third of the curated catalog could not
# be installed at all. Measured on 1.26.2: a 500k-zone config passes
# unbound-checkconf in ~1 s and costs ~215 MB resident, well inside the
# resolver's cache budget, so 600k leaves room for feeds to grow.
MAX_IMPORT = 600000
FETCH_LIMIT = 30_000_000

# A refresh that loses this many domains at once is treated as a broken feed,
# not a smaller list. The previous file stays in place until force=true.
SHRINK_MIN = 1000
# A full state export is JSON with every list inline: 20 MB once the largest
# curated list (~297k domains) is installed, so the old 32 MB ceiling left a
# restore with no headroom to grow. 64 MB fits the whole catalog twice over.
MAX_BODY = 64 * 1024 * 1024

# Last config that passed unbound-checkconf. The resolver's entrypoint falls
# back to this copy when blocklist.conf is rejected at container start.
GOOD = GENERATED + ".good"
# Snapshot of the previously accepted blocklist, so the last apply can be
# undone from the UI without editing the host filesystem (R27).
PREV = GENERATED + ".prev"
PREV_MAX_BYTES = 256 * 1024 * 1024

STATE_DIR = os.environ.get("STATE_DIR", "/state")
APPLIES_F = os.path.join(STATE_DIR, "applies.jsonl")
APPLIES_KEEP = 50

# R1: every /api route except health, auth status, login and initial setup
# requires an authenticated session. The password lives in the durable state
# volume as a scrypt hash, not in .env; with no password stored yet the first
# visitor creates one through the onboarding form.
AUTH_F = os.path.join(STATE_DIR, "auth.json")
AUTH_LOCK = threading.RLock()
AUTH_MIN_LEN = 8
AUTH_MAX_LEN = 256
AUTH_SCRYPT_N = 1 << 14
AUTH_SCRYPT_R = 8
AUTH_SCRYPT_P = 1
AUTH_DKLEN = 32
BIND_ADDR = os.environ.get("BIND_ADDR", "0.0.0.0")
AUDIT_F = os.environ.get("AUDIT_LOG") or os.path.join(
    os.environ.get("STATE_DIR", "/state"), "audit.log")
STATE_VERSION = 1

COOKIE_SET = "uc_auth=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800"
COOKIE_CLEAR = "uc_auth=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"


def _auth_load():
    """Return the stored password record, or None when not set up yet."""
    try:
        with open(AUTH_F, "r") as fh:
            rec = json.load(fh)
        if not isinstance(rec, dict):
            return None
        salt = bytes.fromhex(str(rec.get("salt") or ""))
        digest = bytes.fromhex(str(rec.get("hash") or ""))
        if len(salt) < 8 or len(digest) != AUTH_DKLEN:
            return None
        return rec
    except (OSError, ValueError, TypeError):
        return None


def auth_configured():
    return _auth_load() is not None


def _auth_derive(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt,
                          n=AUTH_SCRYPT_N, r=AUTH_SCRYPT_R, p=AUTH_SCRYPT_P,
                          dklen=AUTH_DKLEN)


def _password_problem(password, confirm=None):
    """Return why a proposed password is unacceptable, or None if it is ok."""
    if not isinstance(password, str) or not password:
        return "password is required"
    if len(password) < AUTH_MIN_LEN:
        return "password must be at least %d characters" % AUTH_MIN_LEN
    if len(password) > AUTH_MAX_LEN:
        return "password must be at most %d characters" % AUTH_MAX_LEN
    if not password.strip():
        return "password cannot be only whitespace"
    if confirm is not None and password != confirm:
        return "passwords do not match"
    return None


def auth_set_password(password):
    """Hash and persist a new password. Returns the stored record."""
    salt = os.urandom(16)
    digest = _auth_derive(password, salt)
    now = time.time()
    with AUTH_LOCK:
        previous = _auth_load() or {}
        rec = {
            "version": 1,
            "kdf": "scrypt",
            "n": AUTH_SCRYPT_N,
            "r": AUTH_SCRYPT_R,
            "p": AUTH_SCRYPT_P,
            "salt": salt.hex(),
            "hash": digest.hex(),
            "created": previous.get("created", now),
            "changed": now,
        }
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = AUTH_F + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(rec, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, AUTH_F)
        try:
            os.chmod(AUTH_F, 0o600)
        except OSError:
            pass
        return rec


def auth_password_ok(password):
    """Constant-time password check against the stored scrypt record."""
    if not isinstance(password, str) or not password:
        return False
    rec = _auth_load()
    if not rec:
        return False
    try:
        salt = bytes.fromhex(str(rec.get("salt") or ""))
        expected = bytes.fromhex(str(rec.get("hash") or ""))
        actual = _auth_derive(password, salt)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def auth_session_token(rec=None):
    """Session cookie value derived from the stored hash and salt.

    Changing the password changes both, so every existing browser session is
    invalidated while the new one issued to the changer keeps working.
    """
    rec = rec or _auth_load()
    if not rec:
        return ""
    try:
        key = bytes.fromhex(str(rec["salt"])) + bytes.fromhex(str(rec["hash"]))
    except (KeyError, ValueError, TypeError):
        return ""
    return hmac.new(key, b"unbound-commander-session-v1",
                    hashlib.sha256).hexdigest()

# R20: per-client login throttling. Failures live in memory so a restart is a
# clean slate; a lockout is recorded once in the audit log rather than logging
# every failed guess.
LOGIN_WINDOW_S = 600
LOGIN_LOCKOUT_S = 900
LOGIN_MAX_FAILURES = 10
LOGIN_DELAYS = ((3, 1.0), (5, 5.0), (7, 15.0))
LOGIN_LOCK = threading.Lock()
LOGIN_STATE = {}


def _login_prune_locked(ip, now):
    st = LOGIN_STATE.get(ip)
    if not st:
        return None
    if st.get("until", 0) > now:
        return st
    if st.get("until", 0):
        LOGIN_STATE.pop(ip, None)
        return None
    st["fails"] = [t for t in st["fails"] if now - t < LOGIN_WINDOW_S]
    if not st["fails"]:
        LOGIN_STATE.pop(ip, None)
        return None
    return st


def login_retry_after(ip, now=None):
    """Seconds remaining on an active lockout for ip, or 0."""
    now = time.time() if now is None else now
    with LOGIN_LOCK:
        st = _login_prune_locked(ip, now)
        if st and st.get("until", 0) > now:
            return max(1, int(math.ceil(st["until"] - now)))
        return 0


def record_login_failure(ip, now=None):
    """Record one bad login and return the response policy for it."""
    now = time.time() if now is None else now
    with LOGIN_LOCK:
        st = _login_prune_locked(ip, now)
        if st and st.get("until", 0) > now:
            return {"locked": True, "audit": False,
                    "retry_after": max(1, int(math.ceil(st["until"] - now))),
                    "delay": 0.0, "failures": len(st["fails"]),
                    "until": st["until"]}
        if st is None:
            st = {"fails": [], "until": 0}
            LOGIN_STATE[ip] = st
        st["fails"].append(now)
        count = len(st["fails"])
        if count >= LOGIN_MAX_FAILURES:
            st["until"] = now + LOGIN_LOCKOUT_S
            return {"locked": True, "audit": True,
                    "retry_after": LOGIN_LOCKOUT_S, "delay": 0.0,
                    "failures": count, "until": st["until"]}
        delay = 0.3
        for threshold, secs in LOGIN_DELAYS:
            if count >= threshold:
                delay = secs
        return {"locked": False, "audit": False, "retry_after": 0,
                "delay": delay, "failures": count, "until": 0}


def clear_login_failures(ip):
    with LOGIN_LOCK:
        LOGIN_STATE.pop(ip, None)

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)+[a-zA-Z]{2,63}\.?$"
)
# The unbound image's HEALTHCHECK runs `drill @127.0.0.1 cloudflare.com` inside the
# container every 30s, so unbound logs it as client 127.0.0.1. That is the resolver
# health-checking itself, not client traffic. Left in, it dominated the analytics at
# ~3,000 queries/day for a domain nothing ever connects to.
SELF_PROBE_CLIENT = "127.0.0.1"
SELF_PROBE_NAMES = {"cloudflare.com"}

LOG_LINE_RE = re.compile(r"^\[(\d+)\]\s+\S+\s+(\w+):\s*(.*)$")
QUERY_RE = re.compile(r"^(\S+)\s+(\S+)\.\s+(\S+)\s+(\S+)\s*$")
# log-replies line:
#   reply: <client> <qname> <qtype> <qclass> <rcode> <elapsed> <cached> <size>
REPLY_RE = re.compile(
    r"^\[(\d+)\]\s+\S+\s+reply:\s+(\S+)\s+(\S+)\.\s+(\S+)\s+(\S+)\s+"
    r"(\S+)\s+([0-9.]+)\s+(\d+)\s+(\d+)"
)
# iterator line naming a server unbound actually talked to:
#   info: reply from <zone.> 192.0.2.1#53
DELEG_RE = re.compile(r"reply from <([^>]*)>\s+([0-9a-fA-F:.]+)#(\d+)")
DS_RE = re.compile(r"validated DS (\S+) DS IN")
# A client address field: IPv4 dotted-quad, or something containing colons (v6).
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HEX = set("0123456789abcdefABCDEF:.")


def _looks_like_ip(s):
    """Guard against unbound's iterator lines, which read like query lines.

        info: resolving example.net. A IN      <- 'resolving' is not a client
        query: 192.0.2.10 example.net. A IN
    """
    if IPV4_RE.match(s):
        return True
    return ":" in s and all(c in _HEX for c in s)


DRILL = "/usr/bin/drill" if os.path.exists("/usr/bin/drill") else "drill"

# --------------------------------------------------------------------- control

_ADDR = {"ip": None, "at": 0.0}


def own_ips():
    """Addresses that belong to this dashboard container itself.

    Its own diagnostic lookups (current_answer, PTR, trace) otherwise show up
    in the feed as if they were client traffic.
    """
    ips = {"127.0.0.1", "::1"}
    try:
        ips.add(socket.gethostbyname(socket.gethostname()))
    except OSError:
        pass
    return sorted(ips)


def server_ip():
    """unbound-control's -s flag needs an IP literal, not a hostname."""
    now = time.time()
    if _ADDR["ip"] and now - _ADDR["at"] < 60:
        return _ADDR["ip"]
    try:
        ip = socket.gethostbyname(SERVER)
    except OSError:
        ip = SERVER
    _ADDR["ip"] = ip
    _ADDR["at"] = now
    return ip


def ctl(*args, timeout=25):
    """Run unbound-control. Returns (ok, stdout, stderr)."""
    try:
        p = subprocess.run(
            [UCS, "-c", CONF, "-s", server_ip(), *args],
            capture_output=True, text=True, timeout=timeout,
        )
        return p.returncode == 0, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return False, "", "timed out talking to unbound-control"
    except FileNotFoundError:
        return False, "", "unbound-control binary not found at %s" % UCS
    except Exception as exc:  # noqa: BLE001 - surfaced to the UI
        return False, "", str(exc)


_OPT_CACHE = {}
_OPT_LOCK = threading.Lock()


def resolver_option(name, max_age=300):
    """Read one unbound.conf option through unbound-control, cached briefly.

    Options such as serve-expired cannot be learned from stats: showing the
    configured value proves the running resolver actually has the hardening,
    not merely that the file on disk mentions it. Returns None if the control
    socket or option is unavailable.
    """
    now = time.time()
    with _OPT_LOCK:
        hit = _OPT_CACHE.get(name)
        if hit and now - hit[1] < max_age:
            return hit[0]
    ok, out, _err = ctl("get_option", name)
    val = out.strip() if ok else None
    val = val or None
    with _OPT_LOCK:
        _OPT_CACHE[name] = (val, now)
    return val


def _int(raw, key):
    try:
        return int(float(raw.get(key, 0)))
    except (TypeError, ValueError):
        return 0


def _float(raw, key):
    try:
        return float(raw.get(key, 0))
    except (TypeError, ValueError):
        return 0.0


def stats_raw():
    ok, out, err = ctl("stats_noreset")
    if not ok:
        return None, (err or out or "unbound-control stats failed").strip()
    d = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d, None


def status_raw():
    ok, out, err = ctl("status")
    if not ok:
        return None, (err or out).strip()
    d = {"_raw": out}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d[k.strip()] = v.strip()
    return d, None


# ------------------------------------------------------- blocklist persistence

STORE_LOCK = threading.RLock()


def _read_lines(path):
    try:
        with open(path, "r", errors="replace") as fh:
            return [ln.strip() for ln in fh
                    if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def _write_lines(path, items):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write("\n".join(sorted(set(items))) + ("\n" if items else ""))
    os.replace(tmp, path)


def _read_settings():
    try:
        with open(SETTINGS_F, "r") as fh:
            d = json.load(fh)
            if isinstance(d, dict):
                return d
    except (OSError, ValueError):
        pass
    return {}


def _write_settings(d):
    os.makedirs(BLOCKDIR, exist_ok=True)
    tmp = SETTINGS_F + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(d, fh, indent=2)
    os.replace(tmp, SETTINGS_F)


def current_mode():
    m = _read_settings().get("mode", "nxdomain")
    return m if m in MODES else "nxdomain"


def refresh_hours():
    """How often installed lists are re-downloaded. 0 disables the refresher."""
    try:
        h = float(_read_settings().get("refresh_hours", DEFAULT_REFRESH_HOURS))
    except (TypeError, ValueError):
        h = DEFAULT_REFRESH_HOURS
    return max(0.0, min(h, MAX_REFRESH_HOURS))


def cctld_catalog():
    """code -> {tld, name, risk, note}, from the generated cctlds.json."""
    d = load_json(CCTLD_F, {}) or {}
    c = d.get("cctlds")
    return c if isinstance(c, dict) else {}


def countries():
    """Selected country-code TLDs, restricted to codes IANA actually delegates.

    The restriction is load-bearing: these values are written straight into
    local-zone directives, so an unvetted string here would be a way to inject
    config. Anything not in the catalogue is dropped on read and on write.
    """
    known = cctld_catalog()
    out = []
    for raw in _read_lines(COUNTRIES_F):
        c = raw.strip().lower().strip(".")
        if c in known and c not in out:
            out.append(c)
    return sorted(out)


def write_countries(codes):
    known = set(cctld_catalog())
    clean = sorted({str(c).strip().lower().strip(".") for c in codes} & known)
    _write_lines(COUNTRIES_F, clean)
    return clean


def sources():
    with STORE_LOCK:
        return (_read_lines(MANUAL_F), _read_lines(IMPORTED_F), _read_lines(ALLOW_F))


def regenerate():
    """Rewrite the file unbound includes. Returns (effective_count, mode)."""
    with STORE_LOCK:
        manual, imported, allow = sources()
        cc = countries()
        allowed = set(allow)
        curated = list_domains()
        effective = sorted((set(manual) | set(imported) | curated) - allowed)
        m = current_mode()
        rule = MODES[m]

        body = [
            "# GENERATED by the DNS dashboard -- do not edit by hand.",
            "#   sources : blocklist.d/{manual,imported}.txt + blocklist.d/lists/*.txt",
            "#   minus   : blocklist.d/allowlist.txt",
            "#   mode    : %s  ->  local-zone %s" % (m, rule),
            "#   counts  : %d manual + %d imported + %d curated + %d country"
            " - %d allowed = %d blocked"
            % (len(manual), len(imported), len(curated), len(cc),
               len(allowed), len(effective) + len(cc) - len(set(cc) & set(effective))),
            "",
        ]
        for d in effective:
            body.append('local-zone: "%s" %s' % (d, rule))
        # Country-code TLDs. One rule covers every domain beneath the TLD, and an
        # allowlist entry for a child still wins -- unbound matches the longest
        # local-zone -- so carve-outs keep working under a blocked country.
        if cc:
            body.append("")
            body.append("# Whole country-code TLDs (blocklist.d/countries.txt).")
            effset = set(effective)
            for c in cc:
                if c not in effset:
                    body.append('local-zone: "%s" %s' % (c, rule))
        # Allowlist carve-outs. `transparent` resolves normally, and unbound
        # picks the longest matching local-zone, so these beat a parent block.
        for d in sorted(allowed):
            body.append('local-zone: "%s" transparent' % d)
        body.append("")

        tmp = GENERATED + ".tmp"
        with open(tmp, "w") as fh:
            fh.write("\n".join(body))
        os.replace(tmp, GENERATED)
        return len(set(effective) | set(cc)), m


STATE = {"blocked": set(), "allow": set(), "counts": {}, "loaded": 0.0,
         "lock": threading.Lock()}


def state():
    """Cached blocklist sets + counts, refreshed at most once a minute."""
    with STATE["lock"]:
        if not STATE["loaded"] or time.time() - STATE["loaded"] > 60:
            manual, imported, allow = sources()
            curated = list_domains()
            cc = countries()
            blocked = set(manual) | set(imported) | curated | set(cc)
            allowed = set(allow)
            STATE["blocked"] = blocked
            STATE["allow"] = allowed
            STATE["counts"] = {
                "manual": len(manual),
                "imported": len(imported),
                "curated": len(curated),
                "countries": len(cc),
                "allowed": len(allowed),
                "effective": len(blocked - allowed),
                "mode": current_mode(),
            }
            STATE["loaded"] = time.time()
        return STATE["blocked"], STATE["allow"], dict(STATE["counts"])


def invalidate():
    with STATE["lock"]:
        STATE["loaded"] = 0.0


def _set_effective_state(effective):
    """Keep the cached blocklist count in step after a byte-level revert."""
    with STATE["lock"]:
        if STATE.get("counts"):
            STATE["counts"]["effective"] = effective
            STATE["loaded"] = time.time()
        else:
            STATE["loaded"] = 0.0


# --------------------------------------------------------------- apply cycle


def _atomic_write_bytes(path, data):
    """Write bytes via a same-directory temp file and atomic rename."""
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _effective_from_bytes(data):
    """Count enforced local-zone rules in a generated blocklist (R27)."""
    n = 0
    for line in data.decode("utf-8", "replace").splitlines():
        m = re.match(r'^local-zone:\s+"[^"]+"\s+(\S+)\s*$', line)
        if m and m.group(1) != "transparent":
            n += 1
    return n


def append_apply_row(row):
    """Append one row to state/applies.jsonl, bounded to the last 50 rows."""
    with APPLY_LOCK:
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            lines = []
            try:
                with open(APPLIES_F, "r", errors="replace") as fh:
                    lines = [ln.rstrip("\n") for ln in fh if ln.strip()]
            except OSError:
                pass
            lines.append(json.dumps(row, separators=(",", ":"), default=str))
            lines = lines[-APPLIES_KEEP:]
            tmp = APPLIES_F + ".tmp"
            with open(tmp, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            os.replace(tmp, APPLIES_F)
        except OSError as exc:
            print("warning: could not record apply journal: %s" % exc,
                  flush=True)


def read_applies(limit=APPLIES_KEEP):
    """Oldest-to-newest journal rows; a torn final line is skipped."""
    try:
        with open(APPLIES_F, "r", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return []
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows[-limit:] if limit else rows


def last_apply_row():
    rows = read_applies(1)
    return rows[-1] if rows else None


def check_config():
    """Validate the generated config. Returns (ok, output).

    A bad rule does not take the resolver down -- unbound keeps serving its
    previous config when a reload fails -- but it would be read at the next
    container start, which is why a rejected config is rolled back off disk.
    """
    if not CHECKCONF:
        return True, "no unbound-checkconf in this image; validation skipped"
    try:
        p = subprocess.run([CHECKCONF, CONF_MAIN], capture_output=True,
                           text=True, timeout=60)
    except FileNotFoundError:
        return True, "unbound-checkconf unavailable; validation skipped"
    except Exception as exc:  # noqa: BLE001 - reported, never fatal
        return True, "checkconf could not run: %s" % exc
    return p.returncode == 0, (p.stdout + p.stderr).strip()


APPLY_LOCK = threading.RLock()
# Last scheduled-refresh outcome, for the UI. Never persisted.
REFRESH = {"at": 0.0, "results": [], "error": None, "running": False}


def count_map(effective):
    manual, imported, allow = sources()
    return {"manual": len(manual), "imported": len(imported),
            "countries": len(countries()), "allowed": len(allow),
            "effective": effective}


def _audit_apply_result(res, note, client=None, actor=None):
    try:
        write_audit({
            "ts": time.time(),
            "client": client or "system",
            "actor": actor or "system",
            "action": note or "apply",
            "ok": bool(res.get("ok")),
            "detail": {
                "effective": res.get("effective"),
                "mode": res.get("mode"),
                "reloaded": res.get("reloaded"),
                "reverted": bool(res.get("reverted")),
                "verify": res.get("verify"),
                "error": res.get("error"),
            },
        })
    except Exception as exc:  # noqa: BLE001 - auditing must not break apply
        print("warning: apply audit failed: %s" % exc, flush=True)


def apply_config(note="", audit_client=None, audit_actor=None):
    """Regenerate blocklist.conf, validate, reload, then prove DNS answers.

    A reload that returns "ok" only means unbound accepted the command. It
    does not mean resolution still works (a cold-cache DNSSEC failure can
    return SERVFAIL for every name). After every reload we probe three
    independent names through the local resolver and require a majority; if
    that fails, the previous blocklist and .good copy are restored and unbound
    is reloaded back to them. All of this runs under APPLY_LOCK (R29).
    """
    with APPLY_LOCK:
        try:
            with open(GENERATED, "rb") as fh:
                previous_bytes = fh.read()
        except OSError:
            previous_bytes = None

        count, m = regenerate()
        invalidate()

        try:
            with open(GENERATED, "rb") as fh:
                new_bytes = fh.read()
        except OSError:
            new_bytes = b""

        okc, cout = check_config()
        if not okc:
            # Rejected before reload: restore the pre-attempt file and leave
            # .prev/.good untouched. No probes, no revert journal row.
            if previous_bytes is not None:
                try:
                    _atomic_write_bytes(GENERATED, previous_bytes)
                except OSError:
                    pass
            res = {
                "ok": False, "note": note, "effective": count, "mode": m,
                "reloaded": False, "reload_ms": 0, "counts": count_map(count),
                "error": "unbound-checkconf rejected the config, rolled back: %s"
                         % cout,
                "check_output": cout,
            }
            _audit_apply_result(res, note, audit_client, audit_actor)
            return res

        # The copy is written only after both reload and the DNS probe succeed,
        # so the resolver's entrypoint can always fall back to a config that
        # actually booted and answered queries.
        t0 = time.time()
        ok, out, err = ctl("reload", timeout=300)
        reload_ms = int((time.time() - t0) * 1000)
        if not ok:
            # Keep the existing contract: the file is on disk but the running
            # resolver did not accept the reload. Verification cannot prove
            # anything in this state.
            res = {
                "ok": True, "note": note, "effective": count, "mode": m,
                "counts": count_map(count), "reloaded": False,
                "reload_output": (out or err).strip(),
                "reload_ms": reload_ms,
                "check_output": cout or "valid",
                "error": (out or err).strip() or "unbound-control reload failed",
            }
            _audit_apply_result(res, note, audit_client, audit_actor)
            return res

        # R29: prove the resolver actually resolves through the new config.
        verify = verify_dns()
        verify_result = "timeout" if verify.get("timeout") else verify

        if not verify.get("ok"):
            reverted = False
            revert_error = None
            if previous_bytes is None:
                revert_error = "no previous config was available to restore"
            else:
                cur_len = len(new_bytes)
                # Guard rail from R29: only restore a previous file that is
                # plausibly the same generation, within 10% of the new size.
                if cur_len and abs(len(previous_bytes) - cur_len) <= 0.10 * cur_len:
                    try:
                        _atomic_write_bytes(GENERATED, previous_bytes)
                        _atomic_write_bytes(GOOD, previous_bytes)
                        rok, rout, rerr = ctl("reload", timeout=300)
                        reverted = True
                        if not rok:
                            revert_error = ("restored files but reload back to "
                                            "previous config failed: %s"
                                            % ((rout or rerr).strip() or "reload failed"))
                    except OSError as exc:
                        revert_error = "could not restore previous config: %s" % exc
                else:
                    revert_error = ("previous config size is outside the 10%% "
                                    "restore guard (%d vs %d bytes)"
                                    % (len(previous_bytes), cur_len))
            effective_after = (_effective_from_bytes(previous_bytes)
                               if reverted and previous_bytes else count)
            if reverted:
                _set_effective_state(effective_after)
            error = "post-apply DNS verification failed"
            if verify.get("timeout"):
                error += " (timeout)"
            if reverted:
                error += "; reverted to previous blocklist"
            elif revert_error:
                error += "; NOT reverted: %s" % revert_error
            res = {
                "ok": False, "note": note, "effective": effective_after,
                "counts": count_map(effective_after), "mode": m,
                "reloaded": True, "reloaded_back": bool(reverted and not revert_error),
                "reload_ms": reload_ms, "check_output": cout or "valid",
                "reverted": reverted, "verify": verify_result,
                "error": error,
                "verify_detail": verify,
            }
            if revert_error:
                res["revert_error"] = revert_error
            append_apply_row({
                "ts": time.time(), "action": "verify-revert", "note": note,
                "effective": effective_after,
                "sha256": _sha256_bytes(previous_bytes) if reverted
                          else _sha256_bytes(new_bytes),
                "prev_sha256": _sha256_bytes(new_bytes) if reverted
                               else _sha256_bytes(previous_bytes),
                "reload_ms": reload_ms, "verify": verify_result,
                "reverted": reverted,
                "delta": None,
            })
            _audit_apply_result(res, note, audit_client, audit_actor)
            print("ALERT: %s: %s" % (note or "apply", error), flush=True)
            return res

        # Success. Record the pre-apply file for undo and update the boot
        # fallback only now, after reload and the DNS probe both succeeded.
        _save_good_copy()
        prev_effective = None
        if previous_bytes is not None:
            prev_effective = _effective_from_bytes(previous_bytes)
            if 0 < len(previous_bytes) <= PREV_MAX_BYTES:
                try:
                    _atomic_write_bytes(PREV, previous_bytes)
                except OSError as exc:
                    print("warning: could not save %s: %s" % (PREV, exc),
                          flush=True)

        res = {
            "ok": True, "note": note, "effective": count, "mode": m,
            "counts": count_map(count), "reloaded": True,
            "reload_output": (out or err).strip(),
            "reload_ms": reload_ms,
            "check_output": cout or "valid",
            "verify": verify,
        }
        append_apply_row({
            "ts": time.time(), "action": "apply", "note": note,
            "effective": count,
            "sha256": _sha256_bytes(new_bytes),
            "prev_sha256": _sha256_bytes(previous_bytes),
            "reload_ms": reload_ms, "verify": verify,
            "delta": (count - prev_effective) if prev_effective is not None else None,
        })
        _audit_apply_result(res, note, audit_client, audit_actor)
        return res


def revert_last_config():
    """Restore blocklist.conf.prev through checkconf + reload (R27).

    Returns (http_status, payload). The journal row is written only after the
    restore has been accepted and reloaded. A rejected restore puts the
    pre-revert file back byte-for-byte and performs zero reloads.
    """
    with APPLY_LOCK:
        if not os.path.isfile(PREV):
            return 409, {"ok": False,
                         "error": "no previous blocklist to restore (blocklist.conf.prev is missing)"}
        try:
            with open(PREV, "rb") as fh:
                prev_bytes = fh.read()
        except OSError as exc:
            return 409, {"ok": False, "error": "cannot read blocklist.conf.prev: %s" % exc}
        if not prev_bytes or len(prev_bytes) > PREV_MAX_BYTES:
            return 409, {"ok": False,
                         "error": "blocklist.conf.prev failed the size sanity check (%d bytes)"
                                  % len(prev_bytes)}
        try:
            with open(GENERATED, "rb") as fh:
                current_bytes = fh.read()
        except OSError:
            current_bytes = None

        try:
            _atomic_write_bytes(GENERATED, prev_bytes)
        except OSError as exc:
            return 500, {"ok": False, "error": "could not write restored blocklist: %s" % exc}

        okc, cout = check_config()
        if not okc:
            if current_bytes is not None:
                try:
                    _atomic_write_bytes(GENERATED, current_bytes)
                except OSError as exc:
                    print("warning: could not roll back failed revert: %s" % exc,
                          flush=True)
            return 400, {
                "ok": False, "reverted": False,
                "error": "unbound-checkconf rejected the previous blocklist; "
                         "restore aborted: %s" % cout,
                "check_output": cout,
            }

        t0 = time.time()
        ok, out, err = ctl("reload", timeout=300)
        reload_ms = int((time.time() - t0) * 1000)
        if not ok:
            if current_bytes is not None:
                try:
                    _atomic_write_bytes(GENERATED, current_bytes)
                except OSError:
                    pass
            return 400, {
                "ok": False, "reverted": False,
                "error": "unbound-control reload failed; pre-revert blocklist "
                         "restored: %s" % ((out or err).strip() or "reload failed"),
                "check_output": cout or "valid",
            }

        _save_good_copy()
        effective = _effective_from_bytes(prev_bytes)
        _set_effective_state(effective)
        row = {
            "ts": time.time(), "action": "revert", "note": "undo last apply",
            "effective": effective,
            "sha256": _sha256_bytes(prev_bytes),
            "prev_sha256": _sha256_bytes(current_bytes),
            "reload_ms": reload_ms, "verify": None,
            "delta": None,
        }
        append_apply_row(row)
        return 200, {
            "ok": True, "reverted": True, "effective": effective,
            "counts": count_map(effective), "reloaded": True,
            "reload_ms": reload_ms, "check_output": cout or "valid",
            "sha256": row["sha256"], "prev_sha256": row["prev_sha256"],
            "last_apply": row,
        }


# ------------------------------------------------------- blocklist freshness


def catalog_entry(cid):
    """The catalog's own record for a list id, if any."""
    cat, _ = catalog()
    for g in (cat or {}).get("groups", []):
        for l in g.get("lists", []):
            if l.get("id") == cid:
                return l
    return None


def catalog_urls(entry):
    """Every source URL a catalog entry names.

    Most entries have one `url`. NextDNS's recommended list is a recipe, so it
    carries `sources`: the three hosts files NextDNS publishes and merges.
    """
    srcs = entry.get("sources") if isinstance(entry, dict) else None
    if srcs:
        return [s.get("url") if isinstance(s, dict) else str(s)
                for s in srcs if s]
    url = entry.get("url") if isinstance(entry, dict) else None
    return [url] if url else []


def _excluded(domain, patterns):
    """True when `domain` matches one of a list's exclusions.

    Both "app.link" and "*.gov" cover the host and everything beneath it: an
    exclusion means "never block anything here", and DNS cannot tell a widget
    on one page from the same host used elsewhere.
    """
    for pat in patterns or ():
        p = str(pat).strip().lower().rstrip(".")
        if p.startswith("*."):
            p = p[2:]
        if p and (domain == p or domain.endswith("." + p)):
            return True
    return False


def catalog_domains(entry):
    """Fetch and flatten one catalog entry into domains + provenance.

    A catalog list may need more than one download and may subtract hosts its
    maintainers (or NextDNS, for the recommended list) publish as exclusions.
    Returns (sorted domains, stats) where `excluded` counts domains the entry's
    exclusion patterns removed.
    """
    urls = catalog_urls(entry)
    if not urls:
        raise ValueError("catalog entry has no source URL")
    out = set()
    stats = {"seen": 0, "dropped": 0, "excepted": 0, "excluded": 0, "bytes": 0}
    for url in urls:
        try:
            text = fetch_url(url)
        except Exception as exc:  # noqa: BLE001 - one dead source names itself
            raise ValueError("%s: %s" % (url, exc)) from None
        found, st = parse_domains(text)
        out.update(found)
        for key in ("seen", "dropped", "excepted", "bytes"):
            stats[key] += st.get(key, 0)
    patterns = entry.get("exclusions") or []
    if patterns:
        kept = {d for d in out if not _excluded(d, patterns)}
        stats["excluded"] = len(out) - len(kept)
        out = kept
    return sorted(out), stats


def _refresh_one(cid, installed, force=False):
    """Re-download one installed list. Returns a result; mutates `installed`."""
    entry = installed.setdefault(cid, {})
    # The catalog is authoritative for the source URL, so repairing a feed
    # upstream (abuse.ch moving to authenticated exports, say) takes effect for
    # an already-installed list instead of only on a fresh install.
    entry_cat = catalog_entry(cid) or {}
    urls = catalog_urls(entry_cat) if entry_cat else (
        [entry["url"]] if entry.get("url") else [])
    label = urls[0] if len(urls) == 1 else "%d sources" % len(urls)
    now = time.time()
    res = {"id": cid, "name": entry.get("name", cid), "url": label,
           "sources": urls}

    def fail(msg):
        entry.update(last_attempt=now, last_ok=False, last_error=msg)
        res.update(ok=False, error=msg)
        return res

    if not urls:
        return fail("no source URL recorded; re-add the list")
    try:
        if entry_cat:
            found, pstats = catalog_domains(entry_cat)
        else:
            found, pstats = parse_domains(fetch_url(urls[0]))
    except Exception as exc:  # noqa: BLE001 - reported per list, never fatal
        return fail(str(exc)[:300])
    if not found:
        return fail("no valid domains in the fetched list")
    if len(found) > MAX_IMPORT:
        return fail("%d domains exceeds the %d cap" % (len(found), MAX_IMPORT))

    path = os.path.join(LISTS_DIR, cid + ".txt")
    old = set(_read_lines(path))
    old_count = max(len(old), int(entry.get("count") or 0))

    # A feed that suddenly loses half its domains is far more likely to be
    # broken (404 page, changed format, truncated download) than to have
    # legitimately shrunk. Keep the old file and say so; --force overrides.
    floor = max(SHRINK_MIN, old_count // 2)
    if old_count >= SHRINK_MIN and len(found) < floor and not force:
        msg = ("suspicious shrink %d -> %d domains (%.1f%% removed); kept the "
               "previous list (force to accept)"
               % (old_count, len(found),
                  100.0 * (old_count - len(found)) / old_count))
        entry.update(last_attempt=now, last_ok=False, last_error=msg,
                     last_shrink={"at": now, "old_count": old_count,
                                  "new_count": len(found)})
        res.update(ok=False, error=msg, refused="shrink",
                   old_count=old_count, new_count=len(found))
        return res

    fresh = set(found)
    added, removed = len(fresh - old), len(old - fresh)
    changed = fresh != old
    sha = domain_hash(found)
    previous_sha = entry.get("sha256")
    if changed:
        _write_lines(path, found)
        invalidate_lists()
    entry.update(url=(urls[0] if urls else None), sources=urls,
                 count=len(found), last_attempt=now, last_refresh=now,
                 last_ok=True, last_error=None, last_added=added,
                 last_removed=removed, sha256=sha, bytes=pstats["bytes"],
                 lines_seen=pstats["seen"], lines_dropped=pstats["dropped"],
                 lines_excepted=pstats.get("excepted", 0),
                 excluded=pstats.get("excluded", 0),
                 previous_count=old_count, previous_sha256=previous_sha,
                 last_shrink=None)
    res.update(ok=True, changed=changed, count=len(found), added=added,
               removed=removed, sha256=sha, lines_dropped=pstats["dropped"],
               lines_excepted=pstats.get("excepted", 0),
               excluded=pstats.get("excluded", 0))
    return res


def refresh_installed(ids=None, force=False):
    """Re-download the given (default: all) installed lists.

    Reloads unbound only when at least one list actually changed -- a no-op
    refresh must not flush the resolver's config.
    """
    with STORE_LOCK:
        installed = load_json(LISTS_F, {}) or {}
        targets = [c for c in sorted(installed) if not ids or c in ids]
    results = [_refresh_one(cid, installed, force=force) for cid in targets]

    with STORE_LOCK:
        save_json(LISTS_F, installed)

    changed = sum(1 for r in results if r.get("changed"))
    summary = {"results": results, "checked": len(results), "changed": changed,
               "failed": sum(1 for r in results if not r.get("ok")),
               "at": time.time()}
    if changed:
        res = apply_config("refreshed %d list(s)" % changed)
        res.update(summary)
        return res
    summary["ok"] = True
    summary["reloaded"] = False
    return summary


def list_age_hours(entry):
    """Hours since the last successful download, or None if never refreshed."""
    last = entry.get("last_refresh") or entry.get("installed_at")
    return (time.time() - last) / 3600.0 if last else None


def refresh_due(installed=None):
    """Installed lists whose last successful download is older than the interval."""
    hours = refresh_hours()
    if hours <= 0:
        return []
    if installed is None:
        installed = load_json(LISTS_F, {}) or {}
    due = []
    for cid, entry in installed.items():
        age = list_age_hours(entry)
        if age is None or age >= hours:
            due.append(cid)
    return sorted(due)


class Refresher(threading.Thread):
    """Keeps installed blocklists current by re-downloading them on a schedule.

    Deliberately in-process rather than cron on the host: it then starts and
    stops with the dashboard container, needs no scheduler, and survives a
    reboot with everything else.
    """

    CHECK = 600  # how often to look for due lists (seconds)

    def __init__(self):
        super().__init__(daemon=True)

    def run(self):
        time.sleep(45)  # let the HTTP listener come up first
        while True:
            try:
                due = refresh_due()
                if due:
                    REFRESH["running"] = True
                    res = refresh_installed(due)
                    REFRESH.update(at=time.time(),
                                   results=res.get("results", []), error=None)
                    print("list refresh: %d due, %d changed, %d failed -> %s"
                          % (len(due), res.get("changed", 0), res.get("failed", 0),
                             res.get("reload_output", "")[:120]), flush=True)
            except Exception as exc:  # noqa: BLE001 - this thread must not die
                REFRESH["error"] = str(exc)
                print("list refresh failed: %s" % exc, flush=True)
            finally:
                REFRESH["running"] = False
            time.sleep(self.CHECK)


# --------------------------------------------------------------- list parsing

HOST_PREFIXES = {"0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0"}
# Some upstream lists carry a double-prefix artefact, e.g. the line
# "0.0.0.0 0.0.0.0.ads.example.com" -- the hostname itself starts with a
# sinkhole IP. Strip it so the real domain is recovered instead of blocked
# under a name that can never be queried.
SINKHOLE_PREFIX_RE = re.compile(
    r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1|::|0:0:0:0:0:0:0:0)\."
)
SKIP_NAMES = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters",
}


# Adblock Plus host rules: "||ads.example.com^", optionally followed by a
# path or an option tail ("$third-party"). A rule that names a path, or that
# only applies on chosen sites ("$domain=..."), is not evidence that the host
# serves ads everywhere -- taking its host would block shared infrastructure
# such as cdn.jsdelivr.net globally. Third-party and resource-type modifiers
# are kept: for a DNS filter the host itself is the target.
ABP_HOST_RE = re.compile(r"^\|\|([^\^/$|*\s]+)")
ABP_SITE_SCOPED = ("domain=", "denyallow=")
# Exception rules that unblock a whole host, with no option/path condition.
ABP_UNCONDITIONAL = {"", "^", "^|"}
# AdGuard and EasyList write comments as "!"; hosts and plain-domain lists
# use "#". The first content line therefore says whether the file is written in
# ABP syntax, where anything that is not a host rule is a selector or a script
# filename that merely looks like a domain ("_follow_me-b.png").
def _looks_abp(text):
    for raw in text.splitlines()[:20]:
        line = raw.strip()
        if not line:
            continue
        return line.startswith("!") or line.startswith("[Adblock Plus")
    return False


def _usable_domain(cand):
    """Normalise one candidate to a DNS name, or None if it is not usable."""
    cand = cand.strip().lower().rstrip(".")
    cand = SINKHOLE_PREFIX_RE.sub("", cand)
    if not cand or cand in SKIP_NAMES or "@" in cand or "/" in cand:
        return None
    if not DOMAIN_RE.match(cand + "."):
        return None
    return cand


def _abp_host(body):
    """Host an ABP rule blocks for every site, or None if it is scoped."""
    m = ABP_HOST_RE.match(body)
    if not m:
        return None
    host = _usable_domain(m.group(1))
    if not host:
        return None
    path, _, options = body[m.end():].partition("$")
    if path not in ABP_UNCONDITIONAL:
        return None
    if any(opt in options for opt in ABP_SITE_SCOPED):
        return None
    return host


def parse_domains(text):
    """Accept a plain domain list, a hosts file, or Adblock Plus syntax.

    ABP lists (AdGuard, EasyList, EasyPrivacy) spell blocking as
    "||ads.example.com^". Element-hiding rules, regex rules, path rules and
    site-scoped options ("$domain=...") have no unconditional DNS meaning and
    are counted as dropped; an unconditional "@@||host^" cancels that host
    (and anything beneath it) for this list, because otherwise the list would
    block a domain its maintainers explicitly excepted.

    Returns (sorted domains, stats). The stats are the provenance record:
    `seen` counts candidate lines, `dropped` counts those that looked like an
    entry but were not a usable domain, `excepted` counts blocked domains an
    "@@" rule released. A list that suddenly parses 100,000 lines and yields
    three domains must be visible, not silently trusted.
    """
    out, excepted = set(), set()
    seen = dropped = 0
    abp = _looks_abp(text)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!;[":
            continue
        seen += 1
        if line.startswith("@@"):
            body = line[2:]
            m = ABP_HOST_RE.match(body)
            cand = _usable_domain(m.group(1)) if m else None
            if cand and body[m.end():] in ABP_UNCONDITIONAL:
                excepted.add(cand)
            else:
                dropped += 1
            continue
        for sep in (" #", "\t#"):
            i = line.find(sep)
            if i > 0:
                line = line[:i].strip()
        if not line:
            dropped += 1
            continue
        if line.startswith("||"):
            cand = _abp_host(line)
            if cand:
                out.add(cand)
            else:
                dropped += 1
            continue
        parts = line.split()
        hosts_line = len(parts) >= 2 and parts[0] in HOST_PREFIXES
        if abp and not hosts_line:
            # Selectors and script filenames that look like domains.
            dropped += 1
            continue
        cand = parts[1] if hosts_line else parts[0]
        cand = _usable_domain(cand)
        if cand:
            out.add(cand)
        else:
            dropped += 1
    released = 0
    if excepted:
        kept = {d for d in out if not _match(d, excepted)}
        released = len(out) - len(kept)
        out = kept
    return sorted(out), {"seen": seen, "dropped": dropped,
                         "excepted": released,
                         "bytes": len(text.encode("utf-8", "replace"))}


def domain_hash(domains):
    """Stable fingerprint of a parsed set, independent of line order."""
    h = hashlib.sha256()
    for d in sorted(domains):
        h.update(d.encode())
        h.update(b"\n")
    return h.hexdigest()


def _save_good_copy():
    """Keep the last config that unbound-checkconf accepted."""
    try:
        with open(GENERATED, "rb") as fh:
            data = fh.read()
        tmp = GOOD + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, GOOD)
    except OSError as exc:
        print("warning: could not save %s: %s" % (GOOD, exc), flush=True)


AUTH_KEY_ENV = "ABUSECH_AUTH_KEY"
AUTH_PLACEHOLDER = "${AUTH_KEY}"


def fetch_url(url):
    """GET a list URL, substituting ${AUTH_KEY} from the environment.

    abuse.ch retired anonymous file exports on 2026-10-21. The old
    /downloads/<name>/ paths now answer 410 Gone, and the replacements carry a
    personal Auth-Key as a PATH SEGMENT:

        https://urlhaus-api.abuse.ch/v2/files/exports/<KEY>/<file>

    Sending an `Auth-Key` header instead returns 404, so the path form is the
    only one that works for these export routes.
    """
    if not re.match(r"^https?://", url):
        raise ValueError("only http:// and https:// URLs are supported")
    if AUTH_PLACEHOLDER in url:
        key = (os.environ.get(AUTH_KEY_ENV) or "").strip()
        if not key:
            raise ValueError(
                "%s is required for this feed but is not set. Get a free key at "
                "https://auth.abuse.ch/ then put it in .env as %s=... and "
                "restart the dashboard." % (AUTH_KEY_ENV, AUTH_KEY_ENV))
        url = url.replace(AUTH_PLACEHOLDER, key)
    req = urllib.request.Request(url, headers={"User-Agent": "unbound-dashboard/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read(FETCH_LIMIT + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 410:
            raise ValueError(
                "HTTP 410 Gone: the publisher retired this URL. abuse.ch stopped "
                "anonymous file exports on 2026-10-21; the replacement is "
                "https://urlhaus-api.abuse.ch/v2/files/exports/${AUTH_KEY}/<file>"
            ) from None
        if exc.code in (401, 403):
            raise ValueError(
                "HTTP %d: the feed rejected the auth key -- check %s in .env"
                % (exc.code, AUTH_KEY_ENV)) from None
        if exc.code == 404:
            raise ValueError(
                "HTTP 404: no such export file on that host. For an abuse.ch "
                "feed, copy the exact filename from https://urlhaus.abuse.ch/api/ "
                "while signed in -- filenames are not published outside the portal."
            ) from None
        raise
    if len(data) > FETCH_LIMIT:
        raise ValueError("list exceeds the %d byte limit" % FETCH_LIMIT)
    return data.decode("utf-8", "replace")


# --------------------------------------------------------------------- sampling


class Sampler(threading.Thread):
    """Samples cumulative counters and keeps per-interval deltas."""

    def __init__(self, interval=5, size=240):
        super().__init__(daemon=True)
        self.interval = interval
        self.samples = collections.deque(maxlen=size)
        self.prev = None
        self.lock = threading.Lock()
        self.error = None

    KEYS = ("queries", "hits", "miss", "secure", "bogus", "servfail", "nxdomain")

    def _snapshot(self, raw):
        return {
            "queries": _int(raw, "total.num.queries"),
            "hits": _int(raw, "total.num.cachehits"),
            "miss": _int(raw, "total.num.cachemiss"),
            "secure": _int(raw, "num.answer.secure"),
            "bogus": _int(raw, "num.answer.bogus"),
            "servfail": _int(raw, "num.answer.rcode.SERVFAIL"),
            "nxdomain": _int(raw, "num.answer.rcode.NXDOMAIN"),
        }

    def run(self):
        while True:
            raw, err = stats_raw()
            now = time.time()
            if raw is not None:
                cur = self._snapshot(raw)
                with self.lock:
                    self.error = None
                    if self.prev is not None:
                        dt = max(now - self.prev[0], 0.001)
                        delta = {k: cur[k] - self.prev[1][k] for k in self.KEYS}
                        if delta["queries"] < 0:
                            # unbound-control reload zeroed the counters mid-interval.
                            # The queries in this interval are exactly what has
                            # accumulated since the reset, so take the current values;
                            # a negative delta draws a spike below zero on the chart.
                            delta = {k: max(cur[k], 0) for k in self.KEYS}
                        self.samples.append(
                            {"t": now, "dt": round(dt, 2),
                             **{"%s_d" % k: v for k, v in delta.items()}}
                        )
                    self.prev = (now, cur)
            else:
                with self.lock:
                    self.error = err
            time.sleep(self.interval)

    def series(self):
        with self.lock:
            return list(self.samples)


# ------------------------------------------------------------- durable state

STATS_F = os.path.join(STATE_DIR, "stats.json")
SERVICES_F = os.path.join(STATE_DIR, "services.json")
LISTS_F = os.path.join(STATE_DIR, "lists.json")
CATALOG_F = os.environ.get("CATALOG", "/app/catalog.json")
ACTORS_F = os.environ.get("ACTORS", "/app/actors.json")
LISTS_DIR = os.path.join(BLOCKDIR, "lists")

SERVICES_URL = ("https://raw.githubusercontent.com/disconnectme/"
                "disconnect-tracking-protection/master/services.json")
# Disconnect lists some domains under several categories (a tracking pixel can
# sit in both Email and Advertising). Prefer the more descriptive one so
# doubleclick.net is reported as Advertising, not Email.
CAT_PRIORITY = ["Advertising", "Analytics", "FingerprintingInvasive",
                "FingerprintingGeneral", "Social", "Content", "Anti-fraud",
                "EmailAggressive", "Email", "ConsentManagers"]


def load_json(path, default):
    try:
        with open(path, "r") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(obj, fh)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- audit (R11)

AUDIT_LOCK = threading.Lock()
AUDIT_MAX = 4 * 1024 * 1024      # trim the audit log above this...
AUDIT_TRIM = 1024 * 1024         # ...to its last megabyte


def write_audit(entry):
    """Append one JSON line. This file is never rewritten or truncated."""
    try:
        parent = os.path.dirname(AUDIT_F)
        if parent:
            os.makedirs(parent, exist_ok=True)
        line = json.dumps(entry, separators=(",", ":"), default=str)
        with AUDIT_LOCK:
            try:
                # Failed logins are unauthenticated. R20 collapses a brute-force
                # window into one lockout line, but keep the same bound on the
                # file so even unthrottled paths cannot fill the volume.
                if os.path.getsize(AUDIT_F) > AUDIT_MAX:
                    with open(AUDIT_F, "rb") as fh:
                        fh.seek(-AUDIT_TRIM, os.SEEK_END)
                        tail = fh.read(AUDIT_TRIM)
                    tail = tail[tail.find(b"\n") + 1:]
                    tmp = AUDIT_F + ".tmp"
                    with open(tmp, "wb") as fh:
                        fh.write(tail)
                    os.replace(tmp, AUDIT_F)
            except OSError:
                pass
            with open(AUDIT_F, "a") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
    except OSError as exc:
        print("warning: audit write failed: %s" % exc, flush=True)


def read_audit(limit=50):
    """Newest-first slice of the audit log, bounded to the last 512 KB."""
    limit = max(1, min(int(limit), 1000))
    try:
        size = os.path.getsize(AUDIT_F)
        with open(AUDIT_F, "rb") as fh:
            fh.seek(max(0, size - 512_000))
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for ln in data.splitlines()[-(limit * 2):]:
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out[-limit:][::-1]


# ----------------------------------------------------------- state export (R6)

LIST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")


def export_state():
    """Everything needed to rebuild the dashboard after the volume is lost."""
    manual, imported, allow = sources()
    lists = {}
    try:
        names = sorted(os.listdir(LISTS_DIR))
    except OSError:
        names = []
    for name in names:
        if name.endswith(".txt") and not name.startswith("."):
            lists[name[:-4]] = _read_lines(os.path.join(LISTS_DIR, name))
    return {
        "version": STATE_VERSION,
        "exported_at": time.time(),
        "stats": load_json(STATS_F, {}) or {},
        "lists": load_json(LISTS_F, {}) or {},
        "settings": _read_settings(),
        "files": {"manual": manual, "imported": imported, "allow": allow,
                  "countries": countries(), "lists": lists},
    }


def _valid_domains(values):
    if not isinstance(values, list):
        return None, "expected a list of domains"
    out = set()
    for v in values:
        d = str(v).strip().lower().rstrip(".")
        if not d or not DOMAIN_RE.match(d + "."):
            return None, "invalid domain %r" % (v,)
        out.add(d)
    return sorted(out), None


def import_state(env):
    """Validate the whole envelope before writing anything.

    Returns (True, result) or (False, error). A single malformed domain rejects
    the import with no file touched -- a half-restored blocklist is worse than
    a refused restore.
    """
    if not isinstance(env, dict):
        return False, "expected a JSON object"
    try:
        version = int(env.get("version") or 0)
    except (TypeError, ValueError):
        version = 0
    if version != STATE_VERSION:
        return False, "unsupported state version %r (expected %d)" % (
            env.get("version"), STATE_VERSION)
    files = env.get("files")
    if not isinstance(files, dict):
        return False, "missing files object"

    clean = {}
    for key in ("manual", "imported", "allow"):
        doms, err = _valid_domains(files.get(key) or [])
        if err:
            return False, "%s: %s" % (key, err)
        clean[key] = doms
    # Countries are bare ccTLDs ("il"), not domains, so they validate against
    # the delegated-TLD catalog instead of DOMAIN_RE.
    ccs = files.get("countries") or []
    if not isinstance(ccs, list):
        return False, "countries: expected a list of ccTLDs"
    known_cc = set(cctld_catalog())
    clean["countries"] = []
    for c in ccs:
        c = str(c).strip().lower().strip(".")
        if c not in known_cc:
            return False, "countries: %r is not a delegated country-code TLD" % c
        if c not in clean["countries"]:
            clean["countries"].append(c)
    clean["countries"].sort()

    lists_in = files.get("lists") or {}
    if not isinstance(lists_in, dict):
        return False, "files.lists must be an object"
    clean_lists = {}
    for cid, doms in lists_in.items():
        cid = str(cid)
        if not LIST_ID_RE.match(cid):
            return False, "invalid list id %r" % cid
        parsed, err = _valid_domains(doms)
        if err:
            return False, "list %s: %s" % (cid, err)
        if len(parsed) > MAX_IMPORT:
            return False, "list %s exceeds the %d domain cap" % (cid, MAX_IMPORT)
        clean_lists[cid] = parsed

    meta_in = env.get("lists") or {}
    if not isinstance(meta_in, dict):
        return False, "lists must be an object"
    meta = {}
    for cid, doms in clean_lists.items():
        m = meta_in.get(cid) if isinstance(meta_in.get(cid), dict) else {}
        url = str(m.get("url") or "")
        if url and not re.match(r"^https?://", url, re.I):
            url = ""
        keep = {k: m.get(k) for k in (
            "name", "installed_at", "last_refresh", "last_ok", "last_error",
            "last_added", "last_removed", "bytes", "lines_seen",
            "lines_dropped") if m.get(k) is not None}
        keep.update(url=url, count=len(doms), sha256=domain_hash(doms))
        if not keep.get("name"):
            keep["name"] = cid
        meta[cid] = keep

    settings = _read_settings()
    s_in = env.get("settings") if isinstance(env.get("settings"), dict) else {}
    if s_in.get("mode") in MODES:
        settings["mode"] = s_in["mode"]
    if "refresh_hours" in s_in:
        try:
            hours = float(s_in["refresh_hours"])
        except (TypeError, ValueError):
            return False, "settings.refresh_hours must be a number"
        if not 0 <= hours <= MAX_REFRESH_HOURS:
            return False, "settings.refresh_hours must be 0-%d" % MAX_REFRESH_HOURS
        settings["refresh_hours"] = hours

    # Everything validated. From here on the write is the restore -- and because
    # validation cannot prove that unbound will accept the resulting config, the
    # previous bytes of every source are kept so a rejection can be undone.
    paths = [MANUAL_F, IMPORTED_F, ALLOW_F, COUNTRIES_F, LISTS_F]
    try:
        paths += [os.path.join(LISTS_DIR, n)
                  for n in os.listdir(LISTS_DIR) if n.endswith(".txt")]
    except OSError:
        pass
    previous = {}
    for path in paths:
        try:
            with open(path, "rb") as fh:
                previous[path] = fh.read()
        except OSError:
            previous[path] = None
    with STORE_LOCK:
        _write_lines(MANUAL_F, clean["manual"])
        _write_lines(IMPORTED_F, clean["imported"])
        _write_lines(ALLOW_F, clean["allow"])
        _write_lines(COUNTRIES_F, clean["countries"])
        os.makedirs(LISTS_DIR, exist_ok=True)
        try:
            existing = {n[:-4] for n in os.listdir(LISTS_DIR) if n.endswith(".txt")}
        except OSError:
            existing = set()
        for cid in existing - set(clean_lists):
            try:
                os.remove(os.path.join(LISTS_DIR, cid + ".txt"))
            except OSError:
                pass
        for cid, doms in clean_lists.items():
            _write_lines(os.path.join(LISTS_DIR, cid + ".txt"), doms)
        save_json(LISTS_F, meta)
        _write_settings(settings)
        invalidate_lists()

    res = apply_config("state import")
    if not res.get("ok"):
        # unbound-checkconf refused the regenerated blocklist. apply_config has
        # already put blocklist.conf back; do the same for the sources, or the
        # UI would show a blocklist the running resolver is not using.
        with STORE_LOCK:
            for path, blob in previous.items():
                try:
                    if blob is None:
                        os.remove(path)
                        continue
                    tmp = path + ".tmp"
                    with open(tmp, "wb") as fh:
                        fh.write(blob)
                    os.replace(tmp, path)
                except OSError:
                    pass
            try:
                dropped = {n for n in os.listdir(LISTS_DIR) if n.endswith(".txt")}
            except OSError:
                dropped = set()
            for name in dropped:
                path = os.path.join(LISTS_DIR, name)
                if path not in previous:
                    try:
                        os.remove(path)
                    except OSError:
                        pass
            invalidate_lists()
        regenerate()
        return False, "unbound rejected the imported blocklist (%s); nothing was changed" % (
            res.get("error") or "checkconf failed")
    STATS.restore_stats(env.get("stats"))
    res["imported"] = {
        "manual": len(clean["manual"]), "imported": len(clean["imported"]),
        "allow": len(clean["allow"]), "countries": len(clean["countries"]),
        "lists": len(clean_lists),
        "domains": sum(len(v) for v in clean_lists.values()),
    }
    return True, res


# --------------------------------------------------------------- DNS probe (R5)

DNS_VERIFY_NAMES = ("example.com", "www.apple.com", "www.cloudflare.com")
_RCODE_NAMES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def dns_probe_result(name="example.com", timeout=4):
    """Resolve one fixed name over UDP via the local resolver.

    Returns a structured result: {ok, rcode, detail, ms}. Unlike the old
    tuple, this distinguishes a DNS error (SERVFAIL/REFUSED/NXDOMAIN) from
    silence (NO_REPLY timeout), which both produce empty `dig +short` output.
    """
    t0 = time.time()
    sock = None
    try:
        tid = int.from_bytes(os.urandom(2), "big")
        labels = [x for x in name.rstrip(".").split(".") if x]
        query = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
        for label in labels:
            raw = label.encode("idna")
            query += bytes([len(raw)]) + raw
        query += b"\x00" + struct.pack(">HH", 1, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(query, (server_ip(), 53))
        data, _ = sock.recvfrom(4096)
        ms = int((time.time() - t0) * 1000)
        if len(data) < 12:
            return {"ok": False, "rcode": "SHORT", "detail": "short DNS reply",
                    "ms": ms}
        rid, flags = struct.unpack(">HH", data[:4])
        _qd, an, _ns, _ar = struct.unpack(">HHHH", data[4:12])
        if rid != tid:
            return {"ok": False, "rcode": "MISMATCH",
                    "detail": "mismatched transaction id", "ms": ms}
        rcode = flags & 0x0F
        if rcode:
            return {"ok": False, "rcode": _RCODE_NAMES.get(rcode, "RCODE_%d" % rcode),
                    "detail": "rcode %d" % rcode, "ms": ms}
        if an < 1:
            return {"ok": False, "rcode": "NOERROR",
                    "detail": "no answer records", "ms": ms}
        return {"ok": True, "rcode": "NOERROR",
                "detail": "%d answer(s)" % an, "ms": ms}
    except socket.timeout:
        return {"ok": False, "rcode": "NO_REPLY", "detail": "timed out",
                "ms": int((time.time() - t0) * 1000)}
    except Exception as exc:  # noqa: BLE001 - health must answer, never raise
        return {"ok": False, "rcode": "ERROR", "detail": str(exc),
                "ms": int((time.time() - t0) * 1000)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def dns_probe(name="example.com", timeout=4):
    """Backward-compatible (ok, detail) wrapper used by /api/health?deep=1."""
    r = dns_probe_result(name, timeout)
    return r["ok"], r["detail"]


def verify_dns(names=None, attempts=2, timeout=3.0, budget=8.0, probe=None):
    """Probe the local resolver; pass if a majority answer NOERROR.

    Probes run in daemon threads so a hung socket or a test stub that sleeps
    past the timeout cannot exceed the overall budget. Each probe gets its
    own timeout (3 s by default); at most two attempts run, and total wall
    time is capped at 8 s. Returns a dict with ok, timeout, probes and at.
    """
    names = tuple(names or DNS_VERIFY_NAMES)
    fn = probe or dns_probe_result
    start = time.monotonic()
    deadline = start + max(0.1, budget)
    final = {}
    attempts_used = 0

    for _attempt in range(max(1, attempts)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempts_used += 1
        per = max(0.1, min(timeout, remaining))
        q = queue.Queue()

        def worker(nm):
            t0 = time.time()
            try:
                r = fn(nm, per)
                if not isinstance(r, dict):
                    r = {"ok": False, "rcode": "ERROR",
                         "detail": "probe returned %r" % (r,)}
            except Exception as exc:  # noqa: BLE001
                r = {"ok": False, "rcode": "ERROR", "detail": str(exc)}
            r = dict(r)
            r["name"] = nm
            r.setdefault("ms", int((time.time() - t0) * 1000))
            r.setdefault("rcode", "NOERROR" if r.get("ok") else "ERROR")
            if r.get("rcode") != "NOERROR":
                r["ok"] = False
            q.put(r)

        for nm in names:
            t = threading.Thread(target=worker, args=(nm,), daemon=True)
            t.start()

        got = {}
        collect_until = min(deadline, time.monotonic() + per + 0.2)
        while len(got) < len(names):
            wait = collect_until - time.monotonic()
            if wait <= 0:
                break
            try:
                r = q.get(timeout=wait)
            except queue.Empty:
                break
            got[r["name"]] = r

        attempt_probes = []
        for nm in names:
            r = got.get(nm)
            if r is None:
                r = {"name": nm, "ok": False, "rcode": "NO_REPLY",
                     "ms": int(per * 1000)}
            attempt_probes.append({
                "name": nm, "rcode": r.get("rcode", "ERROR"),
                "ms": int(r.get("ms") or 0),
                "_ok": bool(r.get("ok")),
            })
        for r in attempt_probes:
            final[r["name"]] = r
        if sum(1 for r in attempt_probes if r["_ok"]) >= 2:
            break

    probes = [{"name": r["name"], "rcode": r["rcode"], "ms": r["ms"]}
              for r in (final[nm] for nm in names if nm in final)]
    ok_count = sum(1 for r in final.values() if r["_ok"])
    timed_out = bool(probes) and all(p["rcode"] == "NO_REPLY" for p in probes)
    return {
        "ok": ok_count >= 2,
        "timeout": timed_out,
        "probes": probes,
        "attempts": attempts_used,
        "at": time.time(),
        "ms": int((time.monotonic() - start) * 1000),
    }


# ------------------------------------------------------- company attribution

_ATTRIB = {"map": {}, "at": 0.0, "src": None}
_ATTRIB_LOCK = threading.Lock()


def services_map():
    """domain -> (domain, company, category), from Disconnect's public dataset.

    This is the taxonomy Firefox's tracking protection uses, so the company
    names are real and maintained rather than invented here. Coverage is
    partial by design: it targets tracking/advertising services, so the long
    tail of a general ad blocklist will not match.
    """
    with _ATTRIB_LOCK:
        if _ATTRIB["map"] and time.time() - _ATTRIB["at"] < 86400:
            return _ATTRIB["map"]
    data = load_json(SERVICES_F, None)
    if not isinstance(data, dict):
        try:
            data = json.loads(fetch_url(SERVICES_URL))
            save_json(SERVICES_F, data)
        except Exception:  # noqa: BLE001 - offline is fine, just no names
            data = load_json(SERVICES_F, None)
    m = {}
    prio = {c: i for i, c in enumerate(CAT_PRIORITY)}
    if isinstance(data, dict):
        for cat, items in (data.get("categories") or {}).items():
            for entry in items:
                for company, hp in (entry or {}).items():
                    for _home, doms in (hp or {}).items():
                        for dom in doms:
                            dom = (dom or "").lower().strip()
                            if not dom:
                                continue
                            prev = m.get(dom)
                            if prev is None or prio.get(cat, 99) < prio.get(prev[2], 99):
                                m[dom] = (dom, company, cat)
    # Hand-curated supplement for owners Disconnect does not cover at all.
    # Disconnect catalogues THIRD-PARTY web trackers and contains no Apple
    # entries whatsoever, so first-party OS telemetry (iadsdk.apple.com,
    # metrics.icloud.com) came out "unattributed". Applied last so these
    # explicit entries win; see firstparty.json for the inclusion rules.
    sup = load_json(FIRSTPARTY_F, None)
    if isinstance(sup, dict):
        for company, bycat in (sup.get("companies") or {}).items():
            for cat, doms in (bycat or {}).items():
                for dom in doms or ():
                    dom = (dom or "").lower().strip()
                    if dom:
                        m[dom] = (dom, company, cat)
    with _ATTRIB_LOCK:
        _ATTRIB["map"] = m
        _ATTRIB["at"] = time.time()
        _ATTRIB["src"] = bool(m)
    return m


def attribute(name):
    """Longest-suffix match of a queried name against the company map."""
    m = _ATTRIB["map"]
    if not m:
        return None
    parts = name.lower().split(".")
    for i in range(len(parts) - 1):
        hit = m.get(".".join(parts[i:]))
        if hit:
            return {"company": hit[1], "category": hit[2]}
    return None


# ---------------------------------------------------------------- actor layer

def load_actors():
    data = load_json(ACTORS_F, {}) or {}
    actors = data.get("actors") or []
    idx = {}
    for a in actors:
        for d in a.get("domains") or []:
            dom = (d.get("domain") or "").lower().strip()
            if dom:
                idx[dom] = {
                    "id": a.get("id"), "name": a.get("name"),
                    "country": a.get("country"), "kind": a.get("kind"),
                    "severity": a.get("severity"), "summary": a.get("summary"),
                    "sources": a.get("sources") or [],
                    "role": d.get("role"), "shared_platform": d.get("shared_platform"),
                }
    return {"actors": actors, "index": idx, "updated": data.get("updated")}


def actor_for(name):
    """Exact or parent-zone match against documented-actor infrastructure."""
    idx = ACTORS["index"]
    if not idx:
        return None
    parts = name.lower().split(".")
    for i in range(len(parts) - 1):
        hit = idx.get(".".join(parts[i:]))
        if hit:
            return hit
    return None


ACTORS = load_actors()


# ------------------------------------------------------------- query analytics

def _bump(counter, key, n=1):
    counter[key] = counter.get(key, 0) + n


class Stats(threading.Thread):
    """Tails unbound's log forever and keeps durable aggregate counters.

    Per-domain blocked counts are not available from unbound's own statistics,
    so they are derived here from the reply/query lines in the log.
    """

    PERSIST_EVERY = 30
    MAX_KEYS = 40000
    MAX_READ = 2_000_000
    # Percentiles are computed over the live reply stream, not from unbound's
    # average: an average hides the tail that makes a resolver feel slow.
    LAT_WINDOW = 300
    LAT_MAX = 100000

    def __init__(self):
        super().__init__(daemon=True)
        self.lock = threading.Lock()
        self.offset = 0
        self.ino = None
        # Fingerprint of the first bytes of the log. An append-only log never
        # changes them, so a different value means the file was truncated or
        # replaced even when it has already grown past our old offset.
        self.head = ""
        self.dirty = False
        # Set when the log cannot be read at all; surfaced in analytics() and
        # summary() so "frozen" never looks like "quiet".
        self.log_error = None
        # (timestamp, milliseconds, rcode) for the last LAT_WINDOW seconds.
        # Bounded so a query flood cannot grow this without limit.
        self.recent = collections.deque(maxlen=self.LAT_MAX)
        # Set between a "Restart of unbound" line and the "start of service" that
        # follows it: that pair is unbound-control reload (counters reset, process
        # kept running). A "start of service" with no marker before it is a real
        # process start, and is the boundary the cumulative count resets at.
        self.saw_restart = False
        self.data = {
            "since": None, "queries": 0, "blocked": 0, "validated": 0,
            "bogus": 0, "domains": {}, "blocked_domains": {}, "clients": {},
            "qtypes": {}, "rcodes": {}, "hourly": {}, "actors": {},
            "boot": None, "boot_queries": 0, "replies": 0, "servfail": 0,
            "rotations": 0, "reset_at": None,
        }

    def load(self):
        saved = load_json(STATS_F, None)
        if not isinstance(saved, dict):
            return
        with self.lock:
            for k in self.data:
                if k in saved and isinstance(saved[k], type(self.data[k])):
                    self.data[k] = saved[k]
                elif k in saved and self.data[k] is None:
                    self.data[k] = saved[k]
            self.offset = int(saved.get("_offset") or 0)
            self.ino = saved.get("_ino")
            self.head = self._head_sig()
            self.data["since"] = saved.get("since")

    def start_at_tail(self, tail=262144):
        """Position the tailer at the end of the current file (fresh install)."""
        try:
            st = os.stat(LOGFILE)
        except OSError:
            return
        self.offset = max(0, st.st_size - tail)
        self.ino = st.st_ino
        self.head = self._head_sig()
        print("first run: tailing %s from byte %d of %d"
              % (LOGFILE, self.offset, st.st_size), flush=True)

    def _head_sig(self):
        # Fingerprint of the FIRST LINE, not a byte prefix: in an append-only log
        # the first line is immutable, while any fixed-length prefix changes as
        # soon as the file grows past that length (a false rotation).
        try:
            with open(LOGFILE, "rb") as fh:
                return hashlib.sha256(fh.readline()).hexdigest()
        except OSError:
            return ""

    def read_new(self):
        try:
            st = os.stat(LOGFILE)
        except OSError as exc:
            # A missing log is not "no new queries" -- it means analytics has
            # stopped. Record it once, and keep reporting it from analytics()
            # and summary() so the UI can show a warning instead of quietly
            # presenting stale totals as live numbers.
            if self.log_error is None:
                self.log_error = "cannot read %s: %s" % (
                    LOGFILE, exc.strerror or exc)
                print("warning: %s -- analytics is NOT advancing" % self.log_error,
                      flush=True)
            return []
        if self.log_error:
            print("log readable again: analytics resumed", flush=True)
            self.log_error = None
        size = st.st_size
        sig = self._head_sig()
        # Rotation: shorter than our offset, a different inode (mv + new file),
        # or a rewritten head (truncate in place). Seeking to the END of the new
        # file would drop lines written before we noticed, so read it from the
        # start -- it cannot contain lines we already counted. R9.
        rotated = size < self.offset or (
            self.ino is not None and st.st_ino != self.ino) or (
            self.head and sig != self.head)
        self.ino = st.st_ino
        # An empty replacement file hashes to sha256("") -- remembering that as
        # the head would make the first line written afterwards look like a
        # second rotation (double count, duplicate log line). Keep "" instead,
        # which disables the head comparison until real content exists.
        self.head = sig if size else ""
        if rotated:
            # A replaced or truncated file contains only lines we have never
            # counted, so read it from the start: seeking to its end would drop
            # up to a second of queries. Never true for a healthy file, which
            # is why a rotation cannot replay history into the counters. R9.
            self.offset = 0
            with self.lock:
                self.data["rotations"] += 1
                self.dirty = True
            print("query log rotated; reading the new file from the start",
                  flush=True)
        if size == self.offset:
            return []
        try:
            # Binary mode: self.offset is compared against st_size and re-seeked
            # by hand, and a text-mode tell() is only guaranteed to round-trip
            # through the same TextIOWrapper. Bytes keep the arithmetic exact.
            with open(LOGFILE, "rb") as fh:
                fh.seek(self.offset)
                data = fh.read(self.MAX_READ)
                self.offset = fh.tell()
        except OSError:
            return []
        if data and not data.endswith(b"\n"):
            cut = data.rfind(b"\n")
            if cut >= 0:
                self.offset -= (len(data) - cut - 1)
                data = data[: cut + 1]
        return data.decode("utf-8", "replace").splitlines()

    def tick(self):
        lines = self.read_new()
        if not lines:
            return
        blocked, allow, _ = state()
        with self.lock:
            d = self.data
            if d["since"] is None:
                d["since"] = time.time()
            for ln in lines:
                m = LOG_LINE_RE.match(ln)
                if not m:
                    continue
                ts, level, msg = int(m.group(1)), m.group(2).lower(), m.group(3)
                if level == "query":
                    q = QUERY_RE.match(msg)
                    if not q or not _looks_like_ip(q.group(1)):
                        continue
                    client = q.group(1)
                    name = q.group(2).lower()
                    if client == SELF_PROBE_CLIENT and name in SELF_PROBE_NAMES:
                        continue          # the resolver health-checking itself
                    d["queries"] += 1
                    d["boot_queries"] += 1
                    _bump(d["domains"], name)
                    _bump(d["clients"], client)
                    _bump(d["qtypes"], q.group(3).upper())
                    hour = time.strftime("%Y-%m-%dT%H:00", time.localtime(ts))
                    _bump(d["hourly"], hour)
                    if is_blocked(name, blocked, allow):
                        d["blocked"] += 1
                        _bump(d["blocked_domains"], name)
                        a = actor_for(name)
                        if a:
                            _bump(d["actors"], a["name"])
                    continue
                if level == "reply":
                    r = REPLY_RE.match(ln)
                    if r:
                        rc = r.group(6).upper()
                        _bump(d["rcodes"], rc)
                        # Exclude the resolver health-checking itself; its
                        # sub-millisecond replies would flatter every percentile.
                        if r.group(2) != SELF_PROBE_CLIENT:
                            d["replies"] += 1
                            if rc == "SERVFAIL":
                                d["servfail"] += 1
                            try:
                                ms = float(r.group(7)) * 1000.0
                            except ValueError:
                                ms = 0.0
                            self.recent.append((int(r.group(1)), ms, rc))
                    continue
                if "Restart of unbound" in msg:
                    self.saw_restart = True
                    continue
                if msg.startswith("start of service"):
                    if self.saw_restart:
                        self.saw_restart = False     # reload: uptime did not reset
                    else:
                        d["boot"] = ts               # real process start
                        d["boot_queries"] = 0
                        self.dirty = True
                    continue
                low = msg.lower()
                if msg.startswith("validation success "):
                    d["validated"] += 1
                elif "bogus" in low:
                    d["bogus"] += 1
            for key in ("domains", "blocked_domains", "clients"):
                if len(d[key]) > self.MAX_KEYS:
                    top = sorted(d[key].items(), key=lambda kv: -kv[1])[: self.MAX_KEYS // 2]
                    d[key] = dict(top)
            self.dirty = True
        cut = time.time() - self.LAT_WINDOW
        while self.recent and self.recent[0][0] < cut:
            self.recent.popleft()

    def run(self):
        self.load()
        if not self.offset:
            # No saved position: start at the END of the log. Seeking to 0 would
            # re-ingest the whole file at MAX_READ per second -- on a 600 MB log
            # that is minutes of replay, and every replayed reply would be
            # counted twice. The counters themselves live in stats.json.
            self.start_at_tail()
        if self.data.get("boot") is None:
            self.seed_boot()
        last = 0.0
        while True:
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - a tailer must never die
                pass
            now = time.time()
            if self.dirty and now - last >= self.PERSIST_EVERY:
                self.persist()
                last = now
            time.sleep(1.0)

    def persist(self):
        with self.lock:
            snap = dict(self.data)
            snap["_offset"] = self.offset
            snap["_ino"] = self.ino
            self.dirty = False
        save_json(STATS_F, snap)

    def _merge_saved(self, saved):
        """Copy known keys with matching shapes; never invent a counter."""
        for k in self.data:
            if k not in saved:
                continue
            if isinstance(saved[k], type(self.data[k])):
                self.data[k] = saved[k]
            elif self.data[k] is None and saved[k] is not None:
                self.data[k] = saved[k]

    def restore_stats(self, saved):
        """Restore counters from a state export without replaying the log.

        The imported `_offset` belongs to a different log file (and a different
        container), so it is deliberately discarded and replaced by the current
        end of log. Otherwise the first tick after a restore would re-ingest
        months of history or seek off the end of the file.
        """
        if not isinstance(saved, dict):
            return False
        try:
            size = os.path.getsize(LOGFILE)
        except OSError:
            size = 0
        with self.lock:
            self._merge_saved(saved)
            self.offset = size
            self.dirty = True
        self.persist()
        return True

    # -- queries since this unbound process started -------------------------
    #
    # `total.num.queries` from unbound-control cannot answer "since the server
    # started": unbound-control reload zeroes every stats counter while the
    # process keeps running, so the figure silently means "since the last
    # reload". The log can answer it -- it carries every query line and survives
    # reloads -- so the cumulative count is kept here, reset at each real
    # process start.

    CHUNK = 8 << 20
    TS_RE = re.compile(rb"^\[(\d+)\]")

    @classmethod
    def _line_ts(cls, line):
        m = cls.TS_RE.match(line)
        return int(m.group(1)) if m else None

    def _count_queries_since(self, boot):
        """Count `query:` log lines at or after `boot`, walking the file backwards.

        Newest chunk first, so the scan stops as soon as it passes the boundary.
        `bytes.count` does the bulk in C; only the one chunk that straddles the
        boot timestamp is parsed line by line. Includes the resolver's own
        healthcheck probe, which the live counter filters -- a small one-off
        over-count that the next restart clears.
        """
        try:
            size = os.path.getsize(LOGFILE)
        except OSError:
            return 0
        total = 0
        pos = size
        with open(LOGFILE, "rb") as fh:
            while pos > 0:
                step = min(self.CHUNK, pos)
                pos -= step
                fh.seek(pos)
                data = fh.read(step)
                if pos > 0:                       # first line may be partial
                    cut = data.find(b"\n")
                    data = data[cut + 1:] if cut >= 0 else b""
                if not data:
                    continue
                oldest = self._line_ts(data.split(b"\n", 1)[0])
                tail = data.rstrip(b"\n")
                newest = self._line_ts(tail[tail.rfind(b"\n") + 1:])
                if oldest is not None and oldest < boot:
                    return total + sum(
                        1 for ln in data.split(b"\n")
                        if b" query: " in ln and (self._line_ts(ln) or 0) >= boot
                    )
                total += data.count(b" query: ")
        return total

    def seed_boot(self):
        """Learn the current process start once and back-fill its query count.

        The tailer starts reading at the end of the log, so it never sees the
        "start of service" line of an already-running resolver and would report
        zero until the next restart. `time.up` supplies the start epoch; the log
        supplies the count since then.
        """
        raw, _ = stats_raw()
        up = _float(raw, "time.up") if raw else 0.0
        if up <= 0:
            return
        boot = int(time.time() - up)
        count = self._count_queries_since(boot)
        with self.lock:
            self.data["boot"] = boot
            self.data["boot_queries"] = count
            self.dirty = True
        self.persist()

    def cumulative(self):
        """(queries since the unbound process started, that start's epoch).

        Returns (None, None) until the start epoch is known, so callers can fall
        back to the stats counter instead of showing a fabricated zero.
        """
        with self.lock:
            if self.data.get("boot") is None:
                return None, None
            return int(self.data.get("boot_queries") or 0), self.data["boot"]

    def reset(self):
        """Zero the analytics, then continue from the current end of the log.

        Setting the offset back to 0 (the old behaviour) made the next tick
        re-read the whole retained log, so "reset" briefly showed every query
        ever logged and then kept counting from there. R13.
        """
        try:
            size = os.path.getsize(LOGFILE)
        except OSError:
            size = 0
        boot = self.data.get("boot")
        since_boot = self._count_queries_since(boot) if boot else 0
        now = time.time()
        with self.lock:
            for k in self.data:
                self.data[k] = {} if isinstance(self.data[k], dict) else (
                    0 if isinstance(self.data[k], int) else None)
            # `boot` is a timestamp, not a counter: keep "queries since server
            # start" meaningful across an analytics reset.
            self.data["boot"] = boot
            self.data["boot_queries"] = since_boot
            self.data["reset_at"] = now
            self.offset = size
            self.dirty = True
        self.recent.clear()
        self.persist()

    def latency_window(self, seconds=None):
        """Exact p50/p95/p99 and SERVFAIL share over the recent reply stream."""
        seconds = self.LAT_WINDOW if seconds is None else seconds
        cut = time.time() - seconds
        with self.lock:
            rows = [r for r in self.recent if r[0] >= cut]
        n = len(rows)
        if not n:
            return {"n": 0, "p50": None, "p95": None, "p99": None,
                    "servfail_rate": None}
        vals = sorted(r[1] for r in rows)

        def pct(p):
            # nearest-rank; exact data, so no bucket-midpoint guesswork
            i = max(0, min(n - 1, math.ceil(p / 100.0 * n) - 1))
            return round(vals[i], 1)

        sf = sum(1 for r in rows if r[2] == "SERVFAIL")
        return {"n": n, "p50": pct(50), "p95": pct(95), "p99": pct(99),
                "servfail_rate": round(100.0 * sf / n, 2)}

    def analytics(self, limit=15):
        with self.lock:
            d = json.loads(json.dumps(self.data))
        top_blocked = sorted(d["blocked_domains"].items(), key=lambda kv: -kv[1])[:limit]
        blocked_rows = []
        for dom, n in top_blocked:
            act = actor_for(dom)
            blocked_rows.append({
                "domain": dom, "count": n,
                "owner": attribute(dom),
                "actor": {"name": act["name"], "country": act["country"],
                          "severity": act["severity"]} if act else None,
            })
        companies, cats = collections.Counter(), collections.Counter()
        unknown = 0
        for dom, n in d["blocked_domains"].items():
            a = attribute(dom)
            if a:
                companies[a["company"]] += n
                cats[a["category"]] += n
            else:
                unknown += n
        top_companies = [{"company": comp, "count": n}
                         for comp, n in companies.most_common(limit)]
        lat = self.latency_window()
        return {
            "since": d["since"], "queries": d["queries"], "blocked": d["blocked"],
            "validated": d["validated"], "bogus": d["bogus"],
            "replies": d["replies"], "servfail": d["servfail"],
            "servfail_rate": lat["servfail_rate"],
            "latency": {"p50": lat["p50"], "p95": lat["p95"],
                        "p99": lat["p99"], "n": lat["n"]},
            "rotations": d.get("rotations", 0), "reset_at": d.get("reset_at"),
            # Empty string when the log is readable; the UI turns this into a
            # persistent warning banner so a frozen tail is never invisible.
            "log_error": self.log_error or "",
            "block_rate": round(100.0 * d["blocked"] / d["queries"], 1) if d["queries"] else 0.0,
            "top_blocked": blocked_rows,
            "top_allowed": [{"domain": k, "count": v, "owner": attribute(k)}
                            for k, v in
                            sorted(d["domains"].items(), key=lambda kv: -kv[1])[:limit]],
            "top_companies": top_companies,
            "categories": [{"category": k, "count": v} for k, v in cats.most_common()],
            "unattributed": unknown,
            "attributed": sum(companies.values()),
            "top_clients": [{"client": k, "count": v} for k, v in
                            sorted(d["clients"].items(), key=lambda kv: -kv[1])[:limit]],
            "qtypes": [{"type": k, "count": v} for k, v in
                       sorted(d["qtypes"].items(), key=lambda kv: -kv[1])],
            "rcodes": [{"rcode": k, "count": v} for k, v in
                       sorted(d["rcodes"].items(), key=lambda kv: -kv[1])],
            "hourly": [{"hour": k, "count": v} for k, v in sorted(d["hourly"].items())[-48:]],
            "actors_hit": [{"name": k, "count": v} for k, v in
                           sorted(d["actors"].items(), key=lambda kv: -kv[1])],
            "hash": hashlib.sha256(
                ("%s|%s|%s" % (d["queries"], d["blocked"],
                               len(d["blocked_domains"]))).encode()).hexdigest()[:12],
        }


STATS = Stats()


def catalog():
    cat = load_json(CATALOG_F, {}) or {}
    installed = load_json(LISTS_F, {}) or {}
    for group in cat.get("groups", []):
        for lst in group.get("lists", []):
            meta = installed.get(lst["id"]) or {}
            lst["installed"] = bool(meta)
            lst["installed_at"] = meta.get("installed_at")
            lst["count"] = meta.get("count", 0)
    return cat, installed


# ------------------------------------------------- merged view of the lists

# The union below is what the resolver actually enforces -- 900k+ names with the
# whole catalog installed -- and the UI polls /api/blocklist every 30 s. Reading
# and re-merging every installed file on each poll cost ~300 ms per open tab,
# so the merged set is kept and rebuilt only when a list file's identity
# changes. The per-list files stay the truth: this cache is derived, never
# written to disk, and never consulted for provenance (refresh, shrink guard,
# uninstall all work off the individual files).
COMBINED = {"signature": None, "domains": frozenset(),
            "lock": threading.Lock()}


def lists_signature():
    """Identity of the installed list files: (name, size, mtime_ns) each.

    Size and mtime, not just names: a refresh rewrites a file in place and the
    merged set must follow. None (directory unreadable) forces a rebuild rather
    than trusting whatever was cached.
    """
    try:
        entries = []
        with os.scandir(LISTS_DIR) as it:
            for e in it:
                if not e.name.endswith(".txt") or e.name.startswith("."):
                    continue
                try:
                    st = e.stat()
                except OSError:
                    continue
                entries.append((e.name, st.st_size, st.st_mtime_ns))
        return tuple(sorted(entries))
    except OSError:
        return None


def invalidate_lists():
    """Drop the merged set. Writers call this explicitly: the signature check
    would catch a rewrite anyway, but mtimes are coarse on host-shared mounts.
    """
    with COMBINED["lock"]:
        COMBINED["signature"] = None


def list_domains():
    """Every domain from every installed catalog list file, merged once."""
    sig = lists_signature()
    with COMBINED["lock"]:
        if sig is not None and sig == COMBINED["signature"]:
            return COMBINED["domains"]
    out = set()
    try:
        for fn in os.listdir(LISTS_DIR):
            if fn.endswith(".txt") and not fn.startswith("."):
                out.update(_read_lines(os.path.join(LISTS_DIR, fn)))
    except OSError:
        pass
    merged = frozenset(out)
    with COMBINED["lock"]:
        COMBINED["signature"] = sig
        COMBINED["domains"] = merged
    return merged


# -------------------------------------------------------------------- log tail


def read_log_since(offset, limit=400):
    try:
        size = os.path.getsize(LOGFILE)
    except OSError:
        return 0, []
    if size < offset or offset == 0:
        offset = max(0, size - 32768) if size > 32768 else 0
    try:
        with open(LOGFILE, "r", errors="replace") as fh:
            fh.seek(offset)
            data = fh.read(262144)
            new_offset = fh.tell()
    except OSError:
        return offset, []
    if data and not data.endswith("\n"):
        cut = data.rfind("\n")
        if cut >= 0:
            new_offset = offset + cut + 1
            data = data[: cut + 1]
    lines = [ln for ln in data.splitlines() if ln.strip()]
    return new_offset, lines[-limit:]


def _match(name, aset):
    """Exact match, or any parent zone. O(labels) set lookups."""
    if name in aset:
        return True
    parts = name.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in aset:
            return True
    return False


def is_blocked(name, blocked, allow):
    if _match(name, allow):
        return False
    return _match(name, blocked)


def classify(line, blocked, allow):
    m = LOG_LINE_RE.match(line)
    if not m:
        return None
    ts, level, msg = m.group(1), m.group(2), m.group(3)
    entry = {"t": int(ts), "level": level, "text": msg}

    q = QUERY_RE.match(msg)
    if q and _looks_like_ip(q.group(1)):
        client, name, qtype = q.group(1), q.group(2).lower(), q.group(3)
        entry.update(
            kind="blocked" if is_blocked(name, blocked, allow) else "query",
            client=client, name=name, qtype=qtype,
        )
        return entry

    low = msg.lower()
    if "validation success" in low or "sec_status_secure" in low:
        entry["kind"] = "validated"
    elif "bogus" in low or "validation failure" in low or "sec_status_bogus" in low:
        entry["kind"] = "bogus"
    elif level == "error":
        entry["kind"] = "error"
    elif level == "warning":
        entry["kind"] = "warning"
    elif level == "notice":
        entry["kind"] = "notice"
    else:
        # Plain iterator/validator chatter (the bulk of verbosity 2). Not
        # useful in a query feed, and it would flush the queries out of it.
        return None
    return entry


# -------------------------------------------------------------------- journey

PTR_CACHE, PTR_LOCK = {}, threading.Lock()
TRACE_CACHE, TRACE_LOCK = {}, threading.Lock()


def scan_tail(max_bytes=3_000_000):
    """Tail of the query log, cheap enough to read on a click."""
    try:
        size = os.path.getsize(LOGFILE)
    except OSError:
        return []
    start = max(0, size - max_bytes)
    try:
        with open(LOGFILE, "r", errors="replace") as fh:
            fh.seek(start)
            if start:
                fh.readline()          # drop the partial first line
            return fh.read().splitlines()
    except OSError:
        return []


def drill_out(args, timeout=12):
    try:
        p = subprocess.run([DRILL, *args], capture_output=True, text=True,
                           timeout=timeout)
        return p.stdout or ""
    except Exception:  # noqa: BLE001
        return ""


def ptr_name(ip):
    """Reverse-map a server IP so the diagram reads as names, not numbers."""
    with PTR_LOCK:
        hit = PTR_CACHE.get(ip)
        if hit and time.time() - hit[0] < 86400:
            return hit[1]
    name = None
    for line in drill_out(["-x", ip, "@" + server_ip()], timeout=8).splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[-2] == "PTR":
            name = parts[-1].rstrip(".")
            break
    with PTR_LOCK:
        PTR_CACHE[ip] = (time.time(), name)
    return name


def current_answer(name, qtype):
    out = drill_out(["@" + server_ip(), name, qtype], timeout=12)
    m = re.search(r"rcode:\s*(\w+)", out)
    rcode = m.group(1) if m else None
    records, in_ans = [], False
    for line in out.splitlines():
        if line.startswith(";; ANSWER SECTION"):
            in_ans = True
            continue
        if in_ans and line.startswith(";;"):
            break
        if in_ans and line.strip():
            parts = line.split()
            if len(parts) >= 5:
                records.append(" ".join(parts[3:]))
    return {"rcode": rcode, "records": records[:10]}


def live_trace(name):
    """Walk the real delegation hierarchy: root -> TLD -> authoritative."""
    with TRACE_LOCK:
        hit = TRACE_CACHE.get(name)
        if hit and time.time() - hit[0] < 900:
            return hit[1]
    tiers = {}
    for line in drill_out(["-T", name], timeout=25).splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[3] == "NS":
            tiers.setdefault(parts[0].rstrip(".") or ".", set()).add(parts[4].rstrip("."))
    with TRACE_LOCK:
        TRACE_CACHE[name] = (time.time(), tiers)
    return tiers


def _depth(zone):
    return 0 if zone in (".", "") else len([p for p in zone.split(".") if p])


def _kind(zone):
    d = _depth(zone)
    return "root" if d == 0 else ("tld" if d == 1 else "authoritative")


def _is_ancestor(zone, name):
    """True if `zone` is the name itself or one of its parents."""
    z = (zone or "").rstrip(".")
    return z == "" or name == z or name.endswith("." + z)


def journey(client, name, qtype, ts):
    """Reconstruct what happened to one query, from the log unbound wrote."""
    name = (name or "").lower().rstrip(".")
    qtype = (qtype or "A").upper()
    lines = scan_tail()
    if not lines:
        return {"ok": False, "error": "query log not readable yet"}

    # -- the reply line for this exact query: it carries rcode, elapsed, cache
    reply = None
    for ln in lines:
        m = REPLY_RE.match(ln)
        if not m:
            continue
        rt = int(m.group(1))
        if abs(rt - ts) > 60:
            continue
        if (m.group(2) != client or m.group(3).lower() != name
                or m.group(4).upper() != qtype):
            continue
        cand = {"t": rt, "rcode": m.group(6), "elapsed": float(m.group(7)),
                "cached": m.group(8) == "1", "size": int(m.group(9))}
        if reply is None or abs(rt - ts) < abs(reply["t"] - ts):
            reply = cand

    # -- iterator detail in the window that produced it
    if reply:
        lo = reply["t"] - max(reply["elapsed"], 0.5) - 1.5
        hi = reply["t"] + 0.5
    else:
        lo, hi = ts - 2, ts + 4

    servers, ds_chain, validated = {}, set(), False
    for ln in lines:
        m = LOG_LINE_RE.match(ln)
        if not m:
            continue
        if not (lo <= int(m.group(1)) <= hi):
            continue
        msg = m.group(3)
        d = DELEG_RE.search(msg)
        if d:
            servers.setdefault(d.group(1).rstrip(".") or ".", set()).add(d.group(2))
        # Only count DNSSEC evidence that belongs to *this* name's ancestry --
        # unrelated queries sharing the time window must not leak in.
        ds = DS_RE.match(msg)
        if ds and _is_ancestor(ds.group(1), name):
            ds_chain.add(ds.group(1).lower().rstrip("."))
        if msg.startswith("validation success "):
            rest = msg[len("validation success "):].split()
            if rest and _is_ancestor(rest[0], name):
                validated = True

    blocked, allow, _ = state()
    is_blk = is_blocked(name, blocked, allow)

    path, source = [], "recorded from the query log"
    # Order matters: a cache hit or a local block means no upstream lookup
    # happened, so any iterator lines sharing the window belong to other work.
    if is_blk:
        source = "blocked locally - no upstream query was made"
    elif reply and reply["cached"]:
        source = "answered from cache - no upstream query was made"
    elif servers:
        for zone in sorted(servers, key=lambda z: (_depth(z), z)):
            ips = sorted(servers[zone])
            path.append({
                "zone": zone, "kind": _kind(zone), "total": len(ips),
                "on_path": _is_ancestor(zone, name),
                "servers": [{"ip": ip, "name": ptr_name(ip)} for ip in ips[:4]],
            })
    else:
        tiers = live_trace(name)
        source = "live trace (no upstream lookups recorded for this query)"
        for zone in sorted(tiers, key=lambda z: (_depth(z), z)):
            path.append({
                "zone": zone, "kind": _kind(zone), "total": len(tiers[zone]),
                "on_path": _is_ancestor(zone, name),
                "servers": [{"ip": None, "name": n}
                            for n in sorted(tiers[zone])[:4]],
            })

    return {
        "ok": True,
        "query": {"t": ts, "client": client, "name": name, "qtype": qtype},
        "blocked": is_blk,
        "reply": reply,
        "cache": ("hit" if (reply and reply["cached"])
                  else "miss" if reply else "unknown"),
        # A locally blocked name never reached a validator, so it has no verdict.
        "dnssec": {"validated": validated and not is_blk,
                   "chain": [] if is_blk else sorted(ds_chain)},
        "path": path,
        "path_source": source,
        "answer": current_answer(name, qtype),
    }


SERIES = Sampler()


# ---------------------------------------------------------------------- server


class Handler(BaseHTTPRequestHandler):
    server_version = "unbound-dashboard"
    protocol_version = "HTTP/1.1"

    # ---------------------------------------------------------- helpers

    def _send(self, code, body, ctype="application/json", cookies=None,
              headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self._status_code = code
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for cookie in cookies or ():
            self.send_header("Set-Cookie", cookie)
        for key, value in (headers or {}).items():
            self.send_header(key, str(value))
        self.end_headers()
        self.wfile.write(body)

    def _fail(self, msg, code=502, headers=None):
        self._send(code, {"ok": False, "error": msg}, headers=headers)

    # ------------------------------------------------------------- auth

    def _client(self):
        return self.client_address[0] if self.client_address else "?"

    def _cookie_value(self):
        # Derived from the stored password hash, so no secret sits in a cookie
        # and rotating the password invalidates every existing session.
        return auth_session_token()

    def _request_is_https(self):
        """True when a trusted reverse proxy or the browser says HTTPS.

        The dashboard itself speaks plain HTTP; behind a TLS terminator the
        proxy should send X-Forwarded-Proto: https. The Origin header covers
        a proxy that does not set it, because _check_write_request already
        requires any browser-supplied Origin to match Host.
        """
        proto = (self.headers.get("X-Forwarded-Proto") or "")
        if proto.split(",")[0].strip().lower() == "https":
            return True
        origin = (self.headers.get("Origin") or "").strip().lower()
        return origin.startswith("https://")

    def _cookie_set(self):
        cookie = COOKIE_SET % self._cookie_value()
        return cookie + ("; Secure" if self._request_is_https() else "")

    def _cookie_clear(self):
        return COOKIE_CLEAR + ("; Secure" if self._request_is_https() else "")

    def _request_authed(self):
        """True when the request carries a valid session cookie."""
        expected = self._cookie_value()
        if not expected:
            return False
        for part in (self.headers.get("Cookie") or "").split(";"):
            key, _, val = part.strip().partition("=")
            if key == "uc_auth" and val and hmac.compare_digest(
                    val, expected):
                return True
        return False

    def _deny_unauthenticated(self):
        self._send(401, {"ok": False, "auth_required": True,
                         "setup_required": not auth_configured(),
                         "error": "authentication required"},
                   cookies=[COOKIE_CLEAR])

    def _check_write_request(self):
        """CSRF defence for every state-changing POST (R1).

        A cookie is attached by the browser to cross-site form posts, so being
        authenticated is not enough: the body must also parse as our JSON
        content type, and a browser-supplied Origin must match Host.
        """
        ctype = (self.headers.get("Content-Type") or "").split(";")[0]
        if ctype.strip().lower() != "application/json":
            self._fail("Content-Type must be application/json", 415)
            return False
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            try:
                parts = urllib.parse.urlsplit(origin)
            except ValueError:
                parts = None
            host = (self.headers.get("Host") or "").strip().lower()
            if (not parts or parts.scheme not in ("http", "https")
                    or parts.netloc.strip().lower() != host):
                self._fail("cross-origin request refused", 403)
                return False
        return True

    def _audit(self, action, detail=None, ok=True):
        write_audit({"ts": time.time(), "client": self._client(),
                     "actor": "dashboard",
                     "action": action, "ok": bool(ok),
                     "detail": detail or {}})

    def log_message(self, *_args):
        pass  # keep the dashboard's own stdout quiet

    def _validate(self, domain):
        d = str(domain or "").strip().lower().rstrip(".")
        if not d or not DOMAIN_RE.match(d + "."):
            return None
        return d

    def _apply(self, note=""):
        """Regenerate blocklist.conf from sources, then reload unbound."""
        # apply_config records the single audit line itself, including the
        # verify/revert outcome, so the route does not write a second one.
        return apply_config(note, audit_client=self._client(),
                            audit_actor="dashboard")

    def _blocklist_state(self):
        # Served from the same cached view the rest of the process uses: the
        # effective count is a set difference over 900k+ names when the whole
        # catalog is installed, and this endpoint is polled every 30 s.
        _, allowed, counts = state()
        return {
            "ok": True,
            "mode": current_mode(),
            "modes": sorted(MODES),
            # Only manual.txt is read here: reading all three sources re-parsed
            # the bulk imported list (~1.5 MB with 73k entries) on every poll,
            # and the counts come from the cache anyway.
            "manual": sorted(_read_lines(MANUAL_F)),
            "allow": sorted(allowed),
            "countries": countries(),
            "countries_count": counts["countries"],
            "imported_count": counts["imported"],
            "lists_count": counts["curated"],
            # Catalog lists are part of the effective set the resolver actually
            # enforces; leaving them out here made this endpoint disagree with
            # the generated blocklist by the size of every installed list.
            "effective": counts["effective"],
            "refresh_hours": refresh_hours(),
            "last_apply": last_apply_row(),
            "can_revert": os.path.isfile(PREV),
        }

    # ------------------------------------------------------------- GET

    def do_GET(self):
        path, _, query = self.path.partition("?")
        params = {}
        for part in query.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = v

        if path == "/":
            try:
                with open(INDEX, "rb") as fh:
                    self._send(200, fh.read(), "text/html; charset=utf-8")
            except OSError:
                self._send(500, "index.html missing", "text/plain")
            return

        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            if not rel or ".." in rel or rel.startswith("/"):
                self._fail("bad path", 400)
                return
            full = os.path.join(STATIC_DIR, rel)
            ext = os.path.splitext(rel)[1].lower()
            try:
                with open(full, "rb") as fh:
                    self._send(200, fh.read(),
                               STATIC_TYPES.get(ext, "application/octet-stream"))
            except OSError:
                self._fail("not found: %s" % rel, 404)
            return

        if path == "/api/auth/status":
            configured = auth_configured()
            self._send(200, {
                "ok": True,
                "configured": configured,
                "authenticated": configured and self._request_authed(),
                "auth_required": True,
            })
            return

        if path.startswith("/api/") and path != "/api/health" \
                and not self._request_authed():
            self._deny_unauthenticated()
            return

        if path == "/api/health":
            # A real probe: the control socket must answer, and stats must show
            # a query counter. /api/health used to return ok:true unconditionally,
            # which is why the container reported healthy with DNS broken (R5).
            raw, err = stats_raw()
            running = bool(raw) and "total.num.queries" in raw
            body = {"ok": running, "auth_required": True,
                    "configured": auth_configured()}
            if running:
                body["queries"] = _int(raw, "total.num.queries")
                body["uptime"] = _int(raw, "time.up")
            else:
                body["reason"] = err or "unbound-control did not answer stats"
            if running and params.get("deep") in ("1", "true", "yes"):
                dok, detail = dns_probe()
                body["deep"] = {"ok": dok, "detail": detail}
                body["ok"] = dok
            self._send(200 if body["ok"] else 503, body)
            return

        if path == "/api/summary":
            self._send(200, self.summary())
            return

        if path == "/api/log":
            offset = int(params.get("offset", 0) or 0)
            blocked, allow, _ = state()
            new_offset, lines = read_log_since(offset)
            entries = [e for e in (classify(ln, blocked, allow) for ln in lines) if e]
            self._send(200, {"ok": True, "offset": new_offset, "entries": entries})
            return

        if path == "/api/journey":
            try:
                ts = int(params.get("t", 0) or 0)
            except ValueError:
                ts = 0
            self._send(200, journey(params.get("client", ""),
                                    params.get("name", ""),
                                    params.get("qtype", "A"), ts))
            return

        if path == "/api/blocklist":
            self._send(200, self._blocklist_state())
            return

        if path == "/api/blocklist/search":
            needle = (params.get("q", "") or "").strip().lower()
            _, imported, _ = sources()
            hits = [d for d in imported if needle in d][:200] if needle else []
            self._send(200, {"ok": True, "q": needle, "hits": hits,
                             "count": len(hits)})
            return

        if path == "/api/analytics":
            try:
                lim = int(params.get("limit", 15) or 15)
            except ValueError:
                lim = 15
            if not _ATTRIB["map"]:
                services_map()
            self._send(200, {"ok": True,
                             **STATS.analytics(max(5, min(lim, 100)))})
            return

        if path == "/api/catalog":
            cat, installed = catalog()
            hours = refresh_hours()
            now = time.time()
            for group in cat.get("groups", []):
                for lst in group.get("lists", []):
                    meta = installed.get(lst["id"]) or {}
                    last = meta.get("last_refresh") or meta.get("installed_at")
                    age = (now - last) / 3600.0 if last else None
                    lst["last_refresh"] = last
                    lst["age_h"] = round(age, 1) if age is not None else None
                    lst["stale"] = bool(hours and lst["installed"]
                                        and (age is None or age >= hours))
                    lst["last_error"] = meta.get("last_error")
                    lst["added"] = meta.get("last_added")
                    lst["removed"] = meta.get("last_removed")
                    # Provenance: what was actually fetched, and what was
                    # discarded while parsing it (R2).
                    lst["sha256"] = meta.get("sha256")
                    lst["bytes_fetched"] = meta.get("bytes")
                    lst["lines_seen"] = meta.get("lines_seen")
                    lst["lines_dropped"] = meta.get("lines_dropped")
                    lst["lines_excepted"] = meta.get("lines_excepted")
                    lst["excluded"] = meta.get("excluded")
                    lst["previous_count"] = meta.get("previous_count")
                    lst["previous_sha256"] = meta.get("previous_sha256")
                    lst["shrink"] = meta.get("last_shrink")
            self._send(200, {"ok": True, "catalog": cat,
                             "installed": sorted(installed),
                             "sources": installed,
                             "refresh_hours": hours,
                             "refresh": dict(REFRESH),
                             "now": now})
            return

        if path == "/api/countries":
            known = cctld_catalog()
            chosen = set(countries())
            items = [{"code": c, "name": v.get("name") or c.upper(),
                      "risk": v.get("risk", "low"), "note": v.get("note", ""),
                      "blocked": c in chosen}
                     for c, v in sorted(known.items())]
            self._send(200, {"ok": True, "countries": items,
                             "selected": sorted(chosen),
                             "catalog_size": len(items),
                             "generated_at": (load_json(CCTLD_F, {}) or {}).get("generated_at")})
            return

        if path == "/api/actors":
            self._send(200, {"ok": True, "updated": ACTORS["updated"],
                             "actors": ACTORS["actors"],
                             "hits": STATS.analytics()["actors_hit"]})
            return

        if path == "/api/cache":
            self._send(200, self.cache(int(params.get("limit", 150) or 150)))
            return

        if path == "/api/audit":
            try:
                lim = int(params.get("limit", 50) or 50)
            except ValueError:
                lim = 50
            self._send(200, {"ok": True, "entries": read_audit(lim)})
            return

        if path == "/api/state/export":
            self._send(200, export_state())
            return

        self._fail("unknown endpoint: %s" % path, 404)

    # ------------------------------------------------------------ POST

    def do_POST(self):
        path, _, _query = self.path.partition("?")
        # Headers first, body never before the caller is known to be allowed:
        # an anonymous POST with a bogus Content-Length must not be able to
        # park a thread in read() or make us buffer gigabytes. R1.
        if not self._check_write_request():
            return
        public_posts = ("/api/login", "/api/logout", "/api/auth/setup")
        if path not in public_posts and not self._request_authed():
            self._deny_unauthenticated()
            return
        declare = (self.headers.get("Content-Length") or "0").strip()
        if not declare.isdigit():
            self._fail("bad Content-Length", 400)
            return
        length = int(declare)
        if length > MAX_BODY:
            self._fail("body too large (limit %d bytes)" % MAX_BODY, 413)
            return
        try:
            payload = json.loads(self.rfile.read(length).decode() or "{}")
        except ValueError:
            payload = {}

        if path == "/api/auth/setup":
            with AUTH_LOCK:
                if _auth_load() is not None:
                    self._fail("a dashboard password is already configured", 409)
                    return
                password = payload.get("password")
                problem = _password_problem(password, payload.get("confirm"))
                if problem:
                    self._fail(problem, 400)
                    return
                rec = auth_set_password(password)
            clear_login_failures(self._client())
            self._audit("password set")
            self._send(200, {"ok": True, "auth_required": True,
                             "configured": True, "changed": rec.get("changed")},
                       cookies=[self._cookie_set()])
            return

        if path == "/api/login":
            if not auth_configured():
                self._send(409, {"ok": False, "setup_required": True,
                                 "error": "create a dashboard password first"})
                return
            supplied = payload.get("password")
            supplied = supplied if isinstance(supplied, str) else ""
            ip = self._client()
            retry = login_retry_after(ip)
            if retry:
                self._fail("too many failed logins; try again later", 429,
                           headers={"Retry-After": str(retry)})
                return
            if not supplied or not auth_password_ok(supplied):
                res = record_login_failure(ip)
                if res["locked"]:
                    if res["audit"]:
                        self._audit("login locked", {
                            "failures": res["failures"],
                            "until": res["until"],
                            "window_s": LOGIN_WINDOW_S,
                            "lockout_s": LOGIN_LOCKOUT_S}, ok=False)
                    self._fail("too many failed logins; try again later", 429,
                               headers={"Retry-After": str(res["retry_after"])})
                    return
                if res["delay"]:
                    time.sleep(res["delay"])
                self._fail("invalid password", 401)
                return
            clear_login_failures(ip)
            self._audit("login", {"result": "ok"})
            self._send(200, {"ok": True, "auth_required": True,
                             "configured": True},
                       cookies=[self._cookie_set()])
            return

        if path == "/api/logout":
            self._send(200, {"ok": True, "auth_required": True},
                       cookies=[self._cookie_clear()])
            return

        if path == "/api/auth/password":
            current = payload.get("current")
            password = payload.get("password")
            if not auth_password_ok(current if isinstance(current, str) else ""):
                self._audit("password change", {"result": "wrong current password"},
                            ok=False)
                self._fail("current password is incorrect", 403)
                return
            problem = _password_problem(password, payload.get("confirm"))
            if problem:
                self._fail(problem, 400)
                return
            rec = auth_set_password(password)
            clear_login_failures(self._client())
            self._audit("password changed")
            self._send(200, {"ok": True, "auth_required": True,
                             "configured": True, "changed": rec.get("changed")},
                       cookies=[self._cookie_set()])
            return

        if path == "/api/state/import":
            ok, res = import_state(payload)
            self._audit("state import", res if not ok else res.get("imported"),
                        ok=ok)
            if not ok:
                self._fail(res, 400)
                return
            self._send(200, res)
            return

        if path == "/api/flush":
            ok, out, err = ctl("flush_zone", ".")
            self._audit("flush cache", {"output": (out or err).strip()}, ok=ok)
            self._send(200, {"ok": ok, "output": (out or err).strip()})
            return

        if path == "/api/reload":
            ok, out, err = ctl("reload")
            self._audit("reload unbound", {"output": (out or err).strip()}, ok=ok)
            self._send(200, {"ok": ok, "output": (out or err).strip()})
            return

        # ---- undo last apply --------------------------------------------
        if path == "/api/blocklist/revert":
            code, res = revert_last_config()
            self._audit("revert", {
                "ok": res.get("ok"), "effective": res.get("effective"),
                "sha256": res.get("sha256"), "error": res.get("error")},
                ok=bool(res.get("ok")))
            if code == 200:
                self._send(200, res)
            else:
                self._fail(res.get("error") or "revert failed", code)
            return

        # ---- manual blocklist -------------------------------------------
        if path == "/api/blocklist":
            action = payload.get("action")
            with STORE_LOCK:
                manual = _read_lines(MANUAL_F)
                if action == "add":
                    d = self._validate(payload.get("domain"))
                    if not d:
                        self._fail("not a valid domain: %r" % payload.get("domain"), 400)
                        return
                    if d not in manual:
                        manual.append(d)
                elif action == "remove":
                    d = self._validate(payload.get("domain"))
                    manual = [x for x in manual if x != d]
                elif action == "clear":
                    manual = []
                else:
                    self._fail("unknown action %r" % action, 400)
                    return
                _write_lines(MANUAL_F, manual)
            self._send(200, self._apply())
            return

        # ---- allowlist ---------------------------------------------------
        if path == "/api/blocklist/allow":
            action = payload.get("action")
            with STORE_LOCK:
                allow = _read_lines(ALLOW_F)
                if action == "add":
                    d = self._validate(payload.get("domain"))
                    if not d:
                        self._fail("not a valid domain: %r" % payload.get("domain"), 400)
                        return
                    if d not in allow:
                        allow.append(d)
                elif action == "remove":
                    d = self._validate(payload.get("domain"))
                    allow = [x for x in allow if x != d]
                elif action == "clear":
                    allow = []
                else:
                    self._fail("unknown action %r" % action, 400)
                    return
                _write_lines(ALLOW_F, allow)
            self._send(200, self._apply())
            return

        # ---- whole country-code TLDs -------------------------------------
        if path == "/api/countries":
            known = cctld_catalog()
            code = str(payload.get("code", "")).strip().lower().strip(".")
            action = str(payload.get("action", "add")).strip()
            if action not in ("add", "remove", "clear"):
                self._fail("action must be add, remove or clear", 400)
                return
            if code and code not in known:
                self._fail("%r is not a delegated country-code TLD" % code, 400)
                return
            if action != "clear" and not code:
                self._fail("code is required", 400)
                return
            with STORE_LOCK:
                cur = countries()
                if action == "clear":
                    cur = []
                elif action == "add" and code not in cur:
                    cur.append(code)
                elif action == "remove":
                    cur = [c for c in cur if c != code]
                chosen = write_countries(cur)
            res = self._apply("country TLDs: %s" % (", ".join(chosen) or "none"))
            res["selected"] = chosen
            self._send(200, res)
            return

        # ---- download installed lists again ------------------------------
        if path == "/api/catalog/refresh":
            cid = str(payload.get("id", "")).strip()
            installed = load_json(LISTS_F, {}) or {}
            if not installed:
                self._fail("no catalog lists are installed", 400)
                return
            if cid and cid not in installed:
                self._fail("unknown installed list %r" % cid, 400)
                return
            res = refresh_installed([cid] if cid else None,
                                    force=bool(payload.get("force")))
            REFRESH.update(at=time.time(), results=res.get("results", []),
                           error=None)
            self._audit("refresh catalog lists", {
                "id": cid or "all", "changed": res.get("changed"),
                "failed": res.get("failed")}, ok=not res.get("failed"))
            self._send(200, res)
            return

        # ---- refresh schedule --------------------------------------------
        if path == "/api/settings":
            if "refresh_hours" in payload:
                try:
                    h = float(payload["refresh_hours"])
                except (TypeError, ValueError):
                    self._fail("refresh_hours must be a number", 400)
                    return
                if not 0 <= h <= MAX_REFRESH_HOURS:
                    self._fail("refresh_hours must be 0-%d" % MAX_REFRESH_HOURS, 400)
                    return
                with STORE_LOCK:
                    s = _read_settings()
                    s["refresh_hours"] = h
                    _write_settings(s)
            self._audit("refresh schedule", {"refresh_hours": refresh_hours()})
            self._send(200, {"ok": True, "refresh_hours": refresh_hours(),
                             "due": refresh_due()})
            return

        # ---- blocking mode ----------------------------------------------
        if path == "/api/blocklist/mode":
            m = str(payload.get("mode", "")).strip()
            if m not in MODES:
                self._fail("mode must be one of %s" % ", ".join(sorted(MODES)), 400)
                return
            with STORE_LOCK:
                s = _read_settings()
                s["mode"] = m
                _write_settings(s)
            self._send(200, self._apply("mode=%s" % m))
            return

        # ---- bulk import --------------------------------------------------
        if path == "/api/blocklist/import":
            text = payload.get("text") or ""
            url = (payload.get("url") or "").strip()
            replace = bool(payload.get("replace"))
            try:
                if url:
                    text = fetch_url(url)
            except Exception as exc:  # noqa: BLE001 - reported to the UI
                self._fail("could not fetch %s: %s" % (url, exc), 400)
                return

            found, pstats = parse_domains(text)
            if not found:
                self._fail("no valid domains found in the supplied list", 400)
                return
            if len(found) > MAX_IMPORT:
                self._fail("%d domains exceeds the %d cap" % (len(found), MAX_IMPORT), 400)
                return

            with STORE_LOCK:
                existing = [] if replace else _read_lines(IMPORTED_F)
                if replace and len(existing) >= SHRINK_MIN:
                    floor = max(SHRINK_MIN, len(existing) // 2)
                    if len(found) < floor and not payload.get("force"):
                        self._fail(
                            "suspicious shrink: %d -> %d domains (%.1f%% removed); "
                            "nothing was changed. Re-send with \"force\": true "
                            "to accept." % (len(existing), len(found),
                                            100.0 * (1 - len(found) / len(existing))),
                            409)
                        return
                merged = sorted(set(existing) | set(found))
                _write_lines(IMPORTED_F, merged)
                added = len(merged) - len(set(existing))
            res = self._apply("imported %d new" % added)
            res["parsed"] = len(found)
            res["added"] = added
            res["dropped"] = pstats["dropped"]
            res["source"] = url or "pasted text"
            self._send(200, res)
            return

        # ---- clear imported -------------------------------------------------
        if path == "/api/blocklist/imported":
            if payload.get("action") != "clear":
                self._fail("only action=clear is supported", 400)
                return
            with STORE_LOCK:
                _write_lines(IMPORTED_F, [])
            self._send(200, self._apply("imported list cleared"))
            return

        # ---- curated catalog -------------------------------------------
        if path == "/api/catalog/install":
            cid = str(payload.get("id", "")).strip()
            cat, installed = catalog()
            entry = None
            for g in cat.get("groups", []):
                for l in g.get("lists", []):
                    if l.get("id") == cid:
                        entry = l
            if not entry:
                self._fail("unknown list id %r" % cid, 400)
                return
            try:
                found, pstats = catalog_domains(entry)
            except Exception as exc:  # noqa: BLE001 - reported to the UI
                self._fail("could not fetch %s: %s" % (entry["name"], exc), 400)
                return
            if not found:
                self._fail("no domains found in %s" % entry["name"], 400)
                return
            if len(found) > MAX_IMPORT:
                self._fail("%d domains exceeds the %d cap"
                           % (len(found), MAX_IMPORT), 400)
                return
            _write_lines(os.path.join(LISTS_DIR, cid + ".txt"), found)
            invalidate_lists()
            installed[cid] = {"installed_at": time.time(), "count": len(found),
                              "name": entry["name"],
                              "url": entry.get("url") or "",
                              "sources": catalog_urls(entry),
                              "sha256": domain_hash(found),
                              "bytes": pstats["bytes"],
                              "lines_seen": pstats["seen"],
                              "lines_dropped": pstats["dropped"],
                              "lines_excepted": pstats.get("excepted", 0),
                              "excluded": pstats.get("excluded", 0)}
            save_json(LISTS_F, installed)
            res = self._apply("installed %s" % entry["name"])
            res["parsed"] = len(found)
            res["dropped"] = pstats["dropped"]
            res["excluded"] = pstats.get("excluded", 0)
            self._send(200, res)
            return

        if path == "/api/catalog/remove":
            cid = str(payload.get("id", "")).strip()
            installed = load_json(LISTS_F, {}) or {}
            dropped = installed.pop(cid, None) or {}
            save_json(LISTS_F, installed)
            try:
                os.remove(os.path.join(LISTS_DIR, cid + ".txt"))
            except OSError:
                pass
            invalidate_lists()
            res = self._apply("removed %s" % dropped.get("name", cid))
            res["removed"] = bool(dropped)
            self._send(200, res)
            return

        if path == "/api/stats/reset":
            before = dict(STATS.data)
            STATS.reset()
            self._audit("reset analytics", {
                "queries_before": before.get("queries"),
                "blocked_before": before.get("blocked")})
            self._send(200, {"ok": True, "output": "analytics counters reset",
                             "reset_at": STATS.data.get("reset_at")})
            return

        self._fail("unknown endpoint: %s" % path, 404)

    # -------------------------------------------------------- endpoints

    def summary(self):
        raw, err = stats_raw()
        st, st_err = status_raw()
        _, _, counts = state()

        if raw is None:
            return {"ok": False, "error": err, "status": st, "blocklist": counts,
                    "auth_required": True, "configured": auth_configured()}
        if st is None:
            return {"ok": False, "error": st_err, "status": None,
                    "blocklist": counts, "auth_required": True,
                    "configured": auth_configured()}

        q = _int(raw, "total.num.queries")
        hits = _int(raw, "total.num.cachehits")
        miss = _int(raw, "total.num.cachemiss")
        rec = _int(raw, "total.num.recursivereplies")
        cum_q, cum_since = STATS.cumulative()

        rcodes = {}
        for k, v in raw.items():
            if k.startswith("num.answer.rcode."):
                rcodes[k.rsplit(".", 1)[1]] = int(float(v or 0))

        qtypes = {}
        for k, v in raw.items():
            if k.startswith("num.query.type."):
                qtypes[k.rsplit(".", 1)[1]] = int(float(v or 0))

        series = SERIES.series()
        recent = series[-12:]
        qps = [round(s["queries_d"] / s["dt"], 2) for s in recent]
        cur_qps = qps[-1] if qps else 0.0

        return {
            "ok": True,
            "ts": time.time(),
            "status": {
                "version": st.get("version"),
                "verbosity": st.get("verbosity"),
                "threads": st.get("threads"),
                "uptime": st.get("uptime"),
                "modules": st.get("modules"),
                "running": "is running" in (st.get("_raw") or ""),
            },
            "totals": {
                "queries": q,
                # Queries answered since the unbound process started. Differs from
                # "queries" whenever a config reload has reset the stats counters.
                "queries_cumulative": cum_q,
                "cumulative_since": cum_since,
                "cachehits": hits,
                "cachemiss": miss,
                "recursions": rec,
                "hit_rate": round(100.0 * hits / q, 1) if q else 0.0,
                "secure": _int(raw, "num.answer.secure"),
                "bogus": _int(raw, "num.answer.bogus"),
                "rrset_bogus": _int(raw, "num.rrset.bogus"),
                "blocked_domains": counts.get("effective", 0),
                "prefetch": _int(raw, "total.num.prefetch"),
                "expired_served": _int(raw, "total.num.expired"),
                "tcp": _int(raw, "num.query.tcp"),
                "ip_ratelimited": _int(raw, "total.num.queries_ip_ratelimited"),
                "recursion_avg": round(_float(raw, "total.recursion.time.avg") * 1000, 1),
                "recursion_median": round(_float(raw, "total.recursion.time.median") * 1000, 1),
                "uptime": _float(raw, "time.up"),
                "mem_rrset": _int(raw, "mem.cache.rrset"),
                "mem_msg": _int(raw, "mem.cache.message"),
                "mem_total": _int(raw, "mem.total.sbrk"),
            },
            "blocklist": counts,
            "last_apply": last_apply_row(),
            "self_ips": own_ips(),
            "qps": cur_qps,
            "series": qps,
            "series_t": [s["t"] for s in recent],
            "rcodes": rcodes,
            "qtypes": qtypes,
            "sampler_error": SERIES.error,
            "auth_required": True,
            "configured": auth_configured(),
            # p95/p99 and the rolling SERVFAIL share come from the reply stream,
            # not from unbound's cumulative averages.
            "latency": STATS.latency_window(),
            # Live resolver configuration, not a parse of the config file:
            # get_option proves the running process has these enabled.
            "resilience": {
                "serve_expired": resolver_option("serve-expired") == "yes",
                "serve_expired_ttl": resolver_option("serve-expired-ttl"),
                "prefetch": resolver_option("prefetch") == "yes",
                "prefetch_key": resolver_option("prefetch-key") == "yes",
            },
            "log_error": STATS.log_error or "",
        }

    def cache(self, limit):
        limit = max(1, min(limit, 1000))
        try:
            p = subprocess.Popen(
                [UCS, "-c", CONF, "-s", server_ip(), "dump_cache"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}
        lines = []
        try:
            for line in p.stdout:
                s = line.rstrip()
                if s in ("START_RRSET_CACHE", "END_RRSET_CACHE",
                         "START_MSG_CACHE", "END_MSG_CACHE", "EOF") or not s.strip():
                    continue
                lines.append(s)
                if len(lines) >= limit:
                    break
        finally:
            p.stdout.close()
            p.kill()
            p.wait()
        return {"ok": True, "lines": lines, "shown": len(lines), "limit": limit}


def main():
    try:
        os.makedirs(BLOCKDIR, exist_ok=True)
        if not os.path.exists(GENERATED):
            regenerate()
    except OSError as exc:
        print("warning: could not prepare blocklist files: %s" % exc, flush=True)
    SERIES.start()
    STATS.start()
    Refresher().start()
    # Warm the company-attribution map in the background: it is a network
    # fetch on first run, and must not delay the HTTP listener.
    threading.Thread(target=services_map, daemon=True).start()
    bind = BIND_ADDR
    if not auth_configured():
        print("dashboard password is not set yet -- open the dashboard to "
              "complete initial setup", flush=True)
    httpd = ThreadingHTTPServer((bind, PORT), Handler)
    httpd.daemon_threads = True
    print("unbound dashboard listening on %s:%d (control target %s)" % (bind, PORT, SERVER), flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
