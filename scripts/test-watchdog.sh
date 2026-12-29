#!/bin/bash
# Prove the host watchdog distinguishes SERVFAIL from silence and does not
# page DOWN for a single bad name. Runs the real script in a scratch PROJ with
# dig/docker/curl/osascript stubbed; no network, no live container.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJ="$(cd "$HERE/.." && pwd)"
SRC="$PROJ/scripts/watchdog.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0
ok()  { pass=$((pass+1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  FAIL  %s\n' "$1"; }

mkdir -p "$TMP/bin"
cat >"$TMP/bin/docker" <<'SH'
#!/bin/bash
echo "${STUB_HEALTH:-healthy}"
SH
cat >"$TMP/bin/curl" <<'SH'
#!/bin/bash
case "$*" in
  *"/api/summary"*) [ -n "${STUB_SUMMARY:-}" ] && { printf '%s' "$STUB_SUMMARY"; exit 0; } ;;
  *"/api/audit"*) [ -n "${STUB_AUDIT:-}" ] && { printf '%s' "$STUB_AUDIT"; exit 0; } ;;
esac
exit 1
SH
cat >"$TMP/bin/dig" <<'SH'
#!/bin/bash
name=""
for a in "$@"; do
    case "$a" in
      example.com|www.apple.com|www.cloudflare.com) name="$a" ;;
    esac
done
[ -n "$name" ] && [ -f "$STUB_DIG_DIR/$name" ] && cat "$STUB_DIG_DIR/$name"
exit 0
SH
cat >"$TMP/bin/osascript" <<'SH'
#!/bin/bash
echo "osascript $*" >>"$STUB_NOTIFY"
SH
chmod +x "$TMP/bin/"*

setup() {
    rm -rf "$1"; mkdir -p "$1/scripts" "$1/dig"
    cp "$SRC" "$1/scripts/watchdog.sh"
    chmod +x "$1/scripts/watchdog.sh"
    : >"$1/notify.txt"
}
answer() {  # answer <case-dir> <name> <status>
    printf ';; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n;; ANSWER SECTION:\n%s 60 IN A 93.184.216.34\n' \
      "$3" "$2" >"$1/dig/$2"
}
status() { printf ';; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n' "$3" >"$1/dig/$2"; }
timeout_() { : >"$1/dig/$2"; }

run() {
    STUB_DIG_DIR="$1/dig" STUB_NOTIFY="$1/notify.txt" STUB_HEALTH=healthy \
      STUB_SUMMARY="${STUB_SUMMARY:-}" STUB_AUDIT="${STUB_AUDIT:-}" \
      PATH="$TMP/bin:$PATH" "$1/scripts/watchdog.sh" >"$1/out" 2>&1
}

echo "scenario 1: one SERVFAIL with two NOERROR is visible, not DOWN"
setup "$TMP/s1"
status "$TMP/s1" example.com SERVFAIL
answer "$TMP/s1" www.apple.com NOERROR
answer "$TMP/s1" www.cloudflare.com NOERROR
run "$TMP/s1"; run "$TMP/s1"
grep -q 'FAILING' "$TMP/s1/alerts.log" && ok "logged FAILING" || bad "logged FAILING"
[ "$(grep -c 'FAILING' "$TMP/s1/alerts.log")" -eq 1 ] && ok "FAILING logged once" || bad "FAILING logged once"
grep -q 'DOWN' "$TMP/s1/alerts.log" && bad "no DOWN" || ok "no DOWN"
[ "$(cat "$TMP/s1/.watchdog.state")" = "0 0 1" ] && ok "state 0 0 1" || bad "state: $(cat "$TMP/s1/.watchdog.state")"

echo "scenario 2: all three silent for two ticks -> one DOWN, then recovery"
setup "$TMP/s2"
timeout_ "$TMP/s2" example.com
timeout_ "$TMP/s2" www.apple.com
timeout_ "$TMP/s2" www.cloudflare.com
run "$TMP/s2"; run "$TMP/s2"
[ "$(grep -c 'DOWN:' "$TMP/s2/alerts.log")" -eq 1 ] && ok "one DOWN line" || bad "one DOWN line: $(cat "$TMP/s2/alerts.log")"
[ "$(grep -c 'osascript' "$TMP/s2/notify.txt")" -eq 1 ] && ok "one notification" || bad "one notification"
grep -q 'no answer from 3 probes' "$TMP/s2/alerts.log" && ok "names the probe failure" || bad "names the probe failure"
answer "$TMP/s2" example.com NOERROR
answer "$TMP/s2" www.apple.com NOERROR
answer "$TMP/s2" www.cloudflare.com NOERROR
run "$TMP/s2"
grep -q 'RECOVERED' "$TMP/s2/alerts.log" && ok "logged RECOVERED" || bad "logged RECOVERED"
[ "$(cat "$TMP/s2/.watchdog.state")" = "0 0 0" ] && ok "state reset" || bad "state reset"

echo "scenario 3: all three REFUSED -> DOWN"
setup "$TMP/s3"
status "$TMP/s3" example.com REFUSED
status "$TMP/s3" www.apple.com REFUSED
status "$TMP/s3" www.cloudflare.com REFUSED
run "$TMP/s3"; run "$TMP/s3"
grep -q 'DOWN: no answer from 3 probes' "$TMP/s3/alerts.log" && ok "REFUSED is DOWN" || bad "REFUSED is DOWN"
grep -q 'dig .* fails' "$TMP/s3/alerts.log" && bad "no misleading 'dig fails' text" || ok "no misleading 'dig fails' text"

echo "scenario 4: all SERVFAIL -> FAILING, never DOWN"
setup "$TMP/s4"
for n in example.com www.apple.com www.cloudflare.com; do status "$TMP/s4" "$n" SERVFAIL; done
run "$TMP/s4"; run "$TMP/s4"
grep -q 'FAILING' "$TMP/s4/alerts.log" && ok "logged FAILING" || bad "logged FAILING"
grep -q 'DOWN' "$TMP/s4/alerts.log" && bad "no DOWN" || ok "no DOWN"

echo "scenario 5: login locked audit line pages once within the hour"
setup "$TMP/s5"
for n in example.com www.apple.com www.cloudflare.com; do answer "$TMP/s5" "$n" NOERROR; done
now=$(date +%s)
export STUB_SUMMARY='{"latency":{"n":3,"p95":12,"servfail_rate":0}}'
export STUB_AUDIT="{\"entries\":[{\"ts\":$now,\"action\":\"login locked\",\"client\":\"203.0.113.5\",\"detail\":{\"failures\":10}}]}"
run "$TMP/s5"; run "$TMP/s5"
[ "$(grep -c 'LOGIN LOCKOUT' "$TMP/s5/alerts.log")" -eq 1 ] && ok "lockout logged once" || bad "lockout logged once: $(cat "$TMP/s5/alerts.log")"
[ "$(grep -c 'lockout' "$TMP/s5/notify.txt")" -eq 1 ] && ok "lockout notified once" || bad "lockout notified once: $(cat "$TMP/s5/notify.txt")"
unset STUB_SUMMARY STUB_AUDIT

echo "passed=$pass failed=$fail"
exit "$fail"
