#!/bin/bash
# Host-side watchdog. The container's own HEALTHCHECK can only prove that
# unbound-control answers; it cannot see the path a client actually uses.
# This probes DNS from the host and, separately, reads the latency/SERVFAIL
# figures the dashboard derives from the live reply stream.
#
# Three independently operated names are probed every tick. Healthy means at
# least two answered NOERROR with a record. A resolver that replies SERVFAIL or
# REFUSED to some names is reported as FAILING, not DOWN; DOWN is reserved for
# no reply at all from every probe, or every probe REFUSED. This stops one dead
# name (example.com has failed alone for hours) from paging as a network outage,
# and stops an empty `dig +short` from conflating SERVFAIL with a timeout.
#
# Alerting is debounced: one notification per outage, one per threshold breach
# per hour, plus a recovery notice. Run it from launchd/cron every 60 seconds.
set -uo pipefail

PROJ="$(cd "$(dirname "$0")/.." && pwd)"
STATE="$PROJ/.watchdog.state"
LAST_PROBE="$PROJ/.watchdog.last_probe"
ALERTS="$PROJ/alerts.log"
RESOLVER=dns-resolver
DNS_ADDR="${DNS_ADDR:-127.0.0.1}"
DASH="${DASHBOARD_URL:-http://127.0.0.1:8080}"
PROBE_NAMES="example.com www.apple.com www.cloudflare.com"

export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

now() { date '+%Y-%m-%d %H:%M:%S'; }
log() { printf '%s  %s\n' "$(now)" "$*" >>"$ALERTS"; printf '  %s\n' "$*" >&2; }
notify() {
    if command -v osascript >/dev/null 2>&1; then
        osascript -e "display notification \"$2\" with title \"$1\"" >/dev/null 2>&1 || true
    elif command -v notify-send >/dev/null 2>&1; then
        notify-send "$1" "$2" >/dev/null 2>&1 || true
    fi
}

env_value() {  # env_value KEY
    [ -f "$PROJ/.env" ] && grep -E "^$1=" "$PROJ/.env" | tail -1 | cut -d= -f2-
}

# probe_name <name>:
#   sets PROBE_RCODE (NOERROR/SERVFAIL/REFUSED/..., or NO_REPLY)
#   sets PROBE_ANSWERED to 1 only when NOERROR returned an answer record.
#   sets PROBE_RAW to the first <=200 bytes of dig output for diagnostics.
probe_name() {
    local name="$1" out rc
    out="$(dig +noall +comments +answer @"$DNS_ADDR" "$name" A \
               +time=3 +tries=1 2>&1)"
    rc=$?
    PROBE_RCODE="$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)"
    if [ -z "$PROBE_RCODE" ]; then
        if [ "$rc" -ne 0 ]; then
            PROBE_RCODE="NO_REPLY"
        else
            PROBE_RCODE="NO_REPLY"
        fi
    fi
    # With +noall +comments +answer, answer records are the only non-`;` lines.
    if [ "$PROBE_RCODE" = "NOERROR" ] && \
       printf '%s\n' "$out" | grep -qE '^[^;[:space:]].*[[:space:]]A[[:space:]]'; then
        PROBE_ANSWERED=1
    else
        PROBE_ANSWERED=0
    fi
    PROBE_RAW="$(printf '%s' "$out" | tr '\n' ' ' | cut -c 1-200)"
}

# Probe all names once. Sets:
#   P_OK      names answered NOERROR with a record
#   P_REPLIED names that returned any DNS status (including SERVFAIL)
#   P_REFUSED names that returned REFUSED
#   P_SUMMARY "name=status ..."
#   P_DETAIL  machine-readable summary for the alert and last_probe file
run_probes() {
    local n
    P_OK=0
    P_REPLIED=0
    P_REFUSED=0
    P_SUMMARY=""
    P_DETAIL=""
    for n in $PROBE_NAMES; do
        probe_name "$n"
        [ "$PROBE_ANSWERED" = "1" ] && P_OK=$((P_OK + 1))
        [ "$PROBE_RCODE" != "NO_REPLY" ] && P_REPLIED=$((P_REPLIED + 1))
        [ "$PROBE_RCODE" = "REFUSED" ] && P_REFUSED=$((P_REFUSED + 1))
        P_SUMMARY="${P_SUMMARY}${P_SUMMARY:+ }$n=$PROBE_RCODE"
        P_DETAIL="${P_DETAIL}${P_DETAIL:+ }$n=$PROBE_RCODE(${PROBE_ANSWERED})"
    done
}

# classify: sets PROBE_STATE to healthy|failing|down and PROBE_DETAIL
classify_probes() {
    if [ "$P_OK" -ge 2 ]; then
        PROBE_STATE="healthy"
    elif [ "$P_REPLIED" -eq 0 ]; then
        PROBE_STATE="down"
    elif [ "$P_REFUSED" -eq 3 ]; then
        PROBE_STATE="down"
    else
        PROBE_STATE="failing"
    fi
}

container_health() {
    docker inspect -f '{{.State.Health.Status}}' "$RESOLVER" 2>/dev/null
}

# ---------------------------------------------------------------- liveness
read -r fails alerted failing < <(cat "$STATE" 2>/dev/null || echo "0 0 0")
fails="${fails:-0}"; alerted="${alerted:-0}"; failing="${failing:-0}"

run_probes
classify_probes
health="$(container_health)"

if [ "$PROBE_STATE" = "healthy" ]; then
    if [ "${alerted:-0}" = "1" ]; then
        log "RECOVERED: DNS answers again ($P_SUMMARY; container health: ${health:-unknown})"
        notify "Unbound recovered" "DNS answers again"
    fi
    if [ "$P_OK" -lt 3 ]; then
        # A healthy majority still means the resolver works, but one name
        # failing is worth one visible line (and one notification) per episode.
        if [ "${failing:-0}" != "1" ]; then
            log "FAILING: $P_OK/3 probes healthy ($P_SUMMARY; container health: ${health:-unknown})"
            notify "Unbound DNS degraded" "$P_OK/3 probes healthy: $P_SUMMARY"
            printf '%s\n' "$P_DETAIL" >"$LAST_PROBE" 2>/dev/null || true
        fi
        printf '0 0 1\n' >"$STATE"
    else
        if [ "${failing:-0}" = "1" ]; then
            log "RECOVERED: all probes answer again ($P_SUMMARY)"
        fi
        printf '0 0 0\n' >"$STATE"
    fi
elif [ "$PROBE_STATE" = "failing" ]; then
    # At least one name replied with a DNS error (SERVFAIL, REFUSED, NXDOMAIN)
    # or too few names answered. Report it once per episode, but do not call it
    # DOWN: the resolver is receiving queries and answering some of them.
    printf '%s %s 1\n' "$fails" "${alerted:-0}" >"$STATE"
    if [ "${failing:-0}" != "1" ]; then
        log "FAILING: resolver answered $P_SUMMARY without a healthy majority (container health: ${health:-unknown})"
        notify "Unbound DNS failing" "$P_OK/3 probes healthy: $P_SUMMARY"
    fi
    printf '%s\n' "$P_DETAIL" >"$LAST_PROBE" 2>/dev/null || true
else
    # Down: no probe got any reply, or every probe was REFUSED.
    printf '%s\n' "$P_DETAIL" >"$LAST_PROBE" 2>/dev/null || true
    if [ "${health:-}" = "healthy" ] && [ "${alerted:-0}" = "0" ]; then
        # Container says healthy but the host cannot use DNS: the published
        # port, the Docker network, or the resolver itself is broken.
        fails=$((fails + 1))
        if [ "$fails" -ge 2 ]; then
            log "DOWN: no answer from 3 probes ($P_SUMMARY; container reports healthy)"
            notify "Unbound DNS down" "container healthy, host cannot resolve"
            printf '%s 1 0\n' "$fails" >"$STATE"
        else
            printf '%s 0 0\n' "$fails" >"$STATE"
        fi
    else
        fails=$((fails + 1))
        if [ "$fails" -ge 2 ] && [ "${alerted:-0}" != "1" ]; then
            health="$(container_health)"
            log "DOWN: no answer from 3 probes ($P_SUMMARY; container health: ${health:-unknown})"
            notify "Unbound DNS down" "no answer from 3 probes; health: ${health:-unknown}"
            printf '%s 1 0\n' "$fails" >"$STATE"
        else
            printf '%s %s 0\n' "$fails" "${alerted:-0}" >"$STATE"
        fi
    fi
fi

# ------------------------------------------------------------- thresholds
TOKEN="$(env_value DASHBOARD_TOKEN)"
# bash 3.2 (macOS /bin/bash) treats an EMPTY array expansion as an unset
# variable under `set -u`, which killed this script in loopback-only mode.
auth="Authorization: Bearer $TOKEN"
summary="$(curl -fsS --max-time 6 ${TOKEN:+-H "$auth"} "$DASH/api/summary" 2>/dev/null)"
[ -n "$summary" ] || exit 0

p95="$(printf '%s' "$summary" | python3 -c \
    'import json,sys; d=json.load(sys.stdin); print((d.get("latency") or {}).get("p95") or "")' 2>/dev/null)"
sf="$(printf '%s' "$summary" | python3 -c \
    'import json,sys; d=json.load(sys.stdin); print((d.get("latency") or {}).get("servfail_rate") or "")' 2>/dev/null)"
n="$(printf '%s' "$summary" | python3 -c \
    'import json,sys; d=json.load(sys.stdin); print((d.get("latency") or {}).get("n") or 0)' 2>/dev/null)"

THRESH="$PROJ/.watchdog.threshold"
last="$(cat "$THRESH" 2>/dev/null || echo 0)"
if [ "${n:-0}" -ge 30 ] 2>/dev/null; then
    breach=""
    awk -v v="$p95" 'BEGIN{exit !(v+0 > 1500)}' 2>/dev/null && breach="p95 ${p95}ms > 1500ms"
    awk -v v="$sf" 'BEGIN{exit !(v+0 > 5)}' 2>/dev/null && \
        breach="${breach:+$breach; }SERVFAIL ${sf}% > 5%"
    if [ -n "$breach" ] && [ $(( $(date +%s) - last )) -ge 3600 ]; then
        log "SLOW/FAILING: $breach (over $n replies)"
        notify "Unbound slow" "$breach"
        date +%s >"$THRESH"
    fi
fi

# R20: surface dashboard login lockouts. One notification per lockout event:
# the audit timestamp is stored so repeated ticks do not page again.
audit_json="$(curl -fsS --max-time 6 ${TOKEN:+-H "$auth"} "$DASH/api/audit?limit=20" 2>/dev/null)"
if [ -n "$audit_json" ]; then
    latest="$(printf '%s' "$audit_json" | python3 -c '
import json, sys, time
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
now = time.time()
hits = []
for e in d.get("entries") or []:
    try:
        ts = float(e.get("ts") or 0)
    except (TypeError, ValueError):
        continue
    if e.get("action") == "login locked" and now - ts <= 3600:
        hits.append(ts)
if hits:
    print("%.6f" % max(hits))
' 2>/dev/null)"
    if [ -n "$latest" ]; then
        marker="$PROJ/.watchdog.login_alert"
        seen="$(cat "$marker" 2>/dev/null || echo 0)"
        if [ "$latest" != "$seen" ]; then
            log "LOGIN LOCKOUT: dashboard login locked after repeated failures (audit ts $latest)"
            notify "Dashboard login lockout" "Repeated failed dashboard logins; see the audit log"
            printf '%s\n' "$latest" >"$marker"
        fi
    fi
fi
