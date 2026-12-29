#!/bin/bash
# Real HTTP checks against a running dashboard. Unit tests cannot prove the auth
# gate, the CSRF rules or the CLI-style POST contract; this can.
#
#   scripts/smoke-test.sh [base-url] [token]
#
# With no token it still checks the unauthenticated paths, and reports the
# authenticated ones as skipped. Exit code is the number of failures (capped).
set -uo pipefail

BASE="${1:-http://127.0.0.1:8080}"
BODY="$(mktemp -t uc-smoke-body)"
trap 'rm -f "$BODY" "${jar:-}"' EXIT
TOKEN="${2:-${DASHBOARD_TOKEN:-}}"
pass=0
fail=0
skip=0

say()  { printf '%-58s %s\n' "$1" "$2"; }
ok()   { pass=$((pass+1)); say "$1" "PASS"; }
bad()  { fail=$((fail+1)); say "$1" "FAIL ($2)"; }
skipit(){ skip=$((skip+1)); say "$1" "SKIP ($2)"; }

code() {  # code <method> <path> [curl args...]
    local method="$1" path="$2"; shift 2
    curl -sS -o "$BODY" -w '%{http_code}' -X "$method" \
        --max-time 8 "$BASE$path" "$@" 2>/dev/null
}

body() { cat "$BODY" 2>/dev/null; }
# Read the file, not a pipe: grep -q exits at the first match, which would make
# the writer fail with SIGPIPE and (under pipefail) report a false failure.
has() { grep -qi -- "$1" "$BODY" 2>/dev/null; }

# ---------------------------------------------------------------- liveness
c="$(code GET /api/health)"
if [ "$c" = "200" ] && has '"ok": *true'; then
    ok "GET /api/health"
else
    bad "GET /api/health" "code=$c body=$(body | head -c 120)"
fi

c="$(code GET /api/health?deep=1)"
if [ "$c" = "200" ] && has '"deep"'; then
    ok "GET /api/health?deep=1 (resolves a name)"
else
    bad "GET /api/health?deep=1" "code=$c body=$(body | head -c 160)"
fi

c="$(code GET /)"
if [ "$c" = "200" ] && has '<html'; then
    ok "GET / (shell is served)"
else
    bad "GET /" "code=$c"
fi

# ------------------------------------------------- auth / CSRF (no cookie)
c="$(code POST /api/reload -H 'Content-Type: application/json' -d '{}')"
if [ -n "$TOKEN" ]; then
    [ "$c" = "401" ] && ok "unauthenticated POST refused" \
        || bad "unauthenticated POST refused" "expected 401, got $c"
else
    [ "$c" = "200" ] && ok "loopback-mode POST accepted (no token configured)" \
        || bad "loopback-mode POST" "expected 200, got $c"
fi

c="$(code POST /api/reload -H 'Content-Type: application/x-www-form-urlencoded' -d 'a=1')"
[ "$c" = "415" ] && ok "wrong Content-Type refused (CSRF)" \
    || bad "wrong Content-Type refused" "expected 415, got $c"

c="$(code POST /api/reload -H 'Content-Type: application/json' \
        -H 'Origin: https://evil.example' -d '{}')"
[ "$c" = "403" ] && ok "cross-origin POST refused (CSRF)" \
    || bad "cross-origin POST refused" "expected 403, got $c"

# The undo endpoint is destructive, so without a token we never call it in a
# way that could pass authentication. With a token, all three refusals must
# leave the blocklist byte-for-byte unchanged (enforced by the server + tests).
if [ -n "$TOKEN" ]; then
    c="$(code POST /api/blocklist/revert -H 'Content-Type: application/json' -d '{}')"
    [ "$c" = "401" ] && ok "unauthenticated revert refused" \
        || bad "unauthenticated revert refused" "expected 401, got $c"

    c="$(code POST /api/blocklist/revert -H "Authorization: Bearer $TOKEN" \
            -H 'Origin: https://evil.example' -H 'Content-Type: application/json' -d '{}')"
    [ "$c" = "403" ] && ok "cross-origin revert refused" \
        || bad "cross-origin revert refused" "expected 403, got $c"

    c="$(code POST /api/blocklist/revert -H "Authorization: Bearer $TOKEN" \
            -H 'Content-Type: application/x-www-form-urlencoded' -d 'a=1')"
    [ "$c" = "415" ] && ok "wrong-Content-Type revert refused" \
        || bad "wrong-Content-Type revert refused" "expected 415, got $c"
fi

if [ -z "$TOKEN" ]; then
    skipit "authenticated session checks" "no token"
    echo "passed=$pass failed=$fail skipped=$skip"
    exit "$fail"
fi

# --------------------------------------------------------- logged-in session
c="$(code POST /api/login -H 'Content-Type: application/json' \
        -d "{\"token\":\"$TOKEN\"}")"
if [ "$c" = "200" ]; then
    ok "POST /api/login"
else
    bad "POST /api/login" "code=$c body=$(body | head -c 120)"
fi
jar="$(mktemp -t uc-smoke-jar)"
rm -f "$jar"
curl -sS -c "$jar" -o /dev/null -X POST "$BASE/api/login" \
    -H 'Content-Type: application/json' -d "{\"token\":\"$TOKEN\"}" || true
cookie="$(awk '/uc_auth/ {print $7}' "$jar" 2>/dev/null | tail -1)"
if [ -n "${cookie:-}" ]; then
    ok "login sets an HttpOnly cookie"
else
    bad "login sets an HttpOnly cookie" "no uc_auth in jar"
fi
if grep -qi 'HttpOnly' "$jar" 2>/dev/null; then
    ok "cookie is HttpOnly"
else
    bad "cookie is HttpOnly" "cookie jar did not record the flag"
fi

# Benign assertion: a POST without the cookie must be refused. Never use a
# destructive endpoint (stats/reset) here -- this script runs against live data.
c="$(code POST /api/reload -H 'Content-Type: application/json' -d '{}')"
[ "$c" = "401" ] && ok "cookie rejected without the jar (401)" \
    || bad "no-cookie POST" "expected 401, got $c"

c="$(code GET /api/summary -H "Cookie: uc_auth=$cookie")"
if [ "$c" = "200" ] && has '"totals"'; then
    ok "GET /api/summary with cookie"
else
    bad "GET /api/summary with cookie" "code=$c"
fi

c="$(code GET /api/summary -H "Authorization: Bearer $TOKEN")"
[ "$c" = "200" ] && ok "GET /api/summary with Bearer" \
    || bad "GET /api/summary with Bearer" "code=$c"

c="$(code GET /api/analytics -H "Authorization: Bearer $TOKEN")"
if [ "$c" = "200" ] && has '"latency"'; then
    ok "GET /api/analytics exposes latency"
else
    bad "GET /api/analytics latency" "code=$c body=$(body | head -c 120)"
fi

c="$(code GET /api/summary -H "Authorization: Bearer $TOKEN")"
if [ "$c" = "200" ] && has '"serve_expired": *true' \
   && has '"prefetch": *true' && has '"prefetch_key": *true' \
   && has '"serve_expired_ttl": *"3600"'; then
    ok "running resolver reports stale-serve + prefetch config"
else
    bad "resolver resilience options" "code=$c body=$(body | head -c 240)"
fi

c="$(code GET /api/blocklist -H "Authorization: Bearer $TOKEN")"
if [ "$c" = "200" ] && has '"can_revert"' && has '"last_apply"'; then
    ok "GET /api/blocklist exposes last apply + undo state"
else
    bad "blocklist last apply state" "code=$c body=$(body | head -c 160)"
fi

c="$(code POST /api/login -H 'Content-Type: application/json' -d '{"token":"wrong"}')"
[ "$c" = "401" ] && ok "wrong token refused" \
    || bad "wrong token refused" "expected 401, got $c"

c="$(code GET /api/audit -H "Authorization: Bearer $TOKEN")"
if [ "$c" = "200" ] && has '"entries"'; then
    ok "GET /api/audit"
else
    bad "GET /api/audit" "code=$c"
fi

c="$(code GET /api/state/export -H "Authorization: Bearer $TOKEN")"
if [ "$c" = "200" ] && has '"version": *1'; then
    ok "GET /api/state/export"
else
    bad "GET /api/state/export" "code=$c body=$(body | head -c 120)"
fi

echo "passed=$pass failed=$fail skipped=$skip"
exit "$fail"
