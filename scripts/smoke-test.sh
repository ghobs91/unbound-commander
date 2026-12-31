#!/bin/bash
# Real HTTP checks against a running dashboard. Unit tests cannot prove the
# setup/login flow, the auth gate, the CSRF rules or the CLI-style POST
# contract; this can.
#
#   scripts/smoke-test.sh [base-url] [password]
#
# The password may also come from DASHBOARD_PASSWORD or the first line of
# $DASHBOARD_PASSWORD_FILE (default: <project>/.dashboard-password). With no
# password it still checks the unauthenticated paths and reports the
# authenticated ones as skipped. If the dashboard has no password configured
# yet, a password is created through the same /api/auth/setup endpoint the
# onboarding form uses.
#
# Exit code is the number of failures (capped by the shell).
set -uo pipefail

PROJ="$(cd "$(dirname "$0")/.." && pwd)"
. "$PROJ/scripts/dashboard-auth.sh"

BASE="${1:-http://127.0.0.1:8080}"
if [ "${2+x}" = "x" ]; then
    PASSWORD="$2"
else
    PASSWORD="$(dashboard_password || true)"
fi
BODY="$(mktemp "${TMPDIR:-/tmp}/uc-smoke-body.XXXXXX")"
jar="$(mktemp "${TMPDIR:-/tmp}/uc-smoke-jar.XXXXXX")"
trap 'rm -f "$BODY" "${jar:-}"' EXIT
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
json_str() { printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }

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

c="$(code GET /api/auth/status)"
if [ "$c" = "200" ] && has '"configured"' && has '"auth_required": *true'; then
    ok "GET /api/auth/status exposes setup state"
else
    bad "GET /api/auth/status" "code=$c body=$(body | head -c 160)"
fi
configured=0
has '"configured": *true' && configured=1

# ------------------------------------------------- auth / CSRF (no cookie)
c="$(code GET /api/summary)"
[ "$c" = "401" ] && ok "unauthenticated GET refused" \
    || bad "unauthenticated GET refused" "expected 401, got $c"

c="$(code POST /api/reload -H 'Content-Type: application/json' -d '{}')"
[ "$c" = "401" ] && ok "unauthenticated POST refused" \
    || bad "unauthenticated POST refused" "expected 401, got $c"

c="$(code POST /api/reload -H 'Content-Type: application/x-www-form-urlencoded' -d 'a=1')"
[ "$c" = "415" ] && ok "wrong Content-Type refused (CSRF)" \
    || bad "wrong Content-Type refused" "expected 415, got $c"

c="$(code POST /api/reload -H 'Content-Type: application/json' \
        -H 'Origin: https://evil.example' -d '{}')"
[ "$c" = "403" ] && ok "cross-origin POST refused (CSRF)" \
    || bad "cross-origin POST refused" "expected 403, got $c"

# The undo endpoint is destructive, so without a session we never call it.
if [ -z "$PASSWORD" ]; then
    skipit "setup / login / authenticated checks" "no password supplied"
    echo "passed=$pass failed=$fail skipped=$skip"
    exit "$fail"
fi

pw_json="$(json_str "$PASSWORD")"

if [ "$configured" = "0" ]; then
    c="$(code POST /api/auth/setup -H 'Content-Type: application/json' \
            -d '{"password":"short","confirm":"short"}')"
    [ "$c" = "400" ] && ok "setup rejects a short password" \
        || bad "setup rejects a short password" "expected 400, got $c"

    other_json="$(json_str "${PASSWORD}-mismatch")"
    c="$(code POST /api/auth/setup -H 'Content-Type: application/json' \
            -d "{\"password\":$pw_json,\"confirm\":$other_json}")"
    [ "$c" = "400" ] && ok "setup rejects mismatched confirmation" \
        || bad "setup rejects mismatched confirmation" "expected 400, got $c"

    c="$(code POST /api/auth/setup -H 'Content-Type: application/json' -c "$jar" \
            -d "{\"password\":$pw_json,\"confirm\":$pw_json}")"
    if [ "$c" = "200" ] && has '"ok": *true'; then
        ok "POST /api/auth/setup creates the password"
    else
        bad "POST /api/auth/setup" "code=$c body=$(body | head -c 160)"
        echo "passed=$pass failed=$fail skipped=$skip"
        exit "$fail"
    fi

    c="$(code POST /api/auth/setup -H 'Content-Type: application/json' \
            -d "{\"password\":$pw_json,\"confirm\":$pw_json}")"
    [ "$c" = "409" ] && ok "setup is refused once a password exists" \
        || bad "setup after configuration refused" "expected 409, got $c"
else
    c="$(code POST /api/login -H 'Content-Type: application/json' \
            -d '{"password":"definitely-not-the-password"}')"
    [ "$c" = "401" ] && ok "wrong password refused" \
        || bad "wrong password refused" "expected 401, got $c"

    c="$(code POST /api/login -H 'Content-Type: application/json' -c "$jar" \
            -d "{\"password\":$pw_json}")"
    if [ "$c" = "200" ] && has '"ok": *true'; then
        ok "POST /api/login"
    else
        bad "POST /api/login" "code=$c body=$(body | head -c 160)"
        echo "passed=$pass failed=$fail skipped=$skip"
        exit "$fail"
    fi
fi

cookie="$(awk '/uc_auth/ {print $7}' "$jar" 2>/dev/null | tail -1)"
if [ -n "${cookie:-}" ]; then
    ok "login sets the uc_auth cookie"
else
    bad "login sets the uc_auth cookie" "no uc_auth in jar"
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

c="$(code GET /api/summary -b "$jar")"
if [ "$c" = "200" ] && has '"totals"'; then
    ok "GET /api/summary with cookie"
else
    bad "GET /api/summary with cookie" "code=$c"
fi

# The old .env token path must be gone: a Bearer header alone is not accepted.
c="$(code GET /api/summary -H 'Authorization: Bearer not-a-real-session')"
[ "$c" = "401" ] && ok "Bearer header no longer authenticates" \
    || bad "Bearer header no longer authenticates" "expected 401, got $c"

c="$(code GET /api/analytics -b "$jar")"
if [ "$c" = "200" ] && has '"latency"'; then
    ok "GET /api/analytics exposes latency"
else
    bad "GET /api/analytics latency" "code=$c body=$(body | head -c 120)"
fi

c="$(code GET /api/summary -b "$jar")"
if [ "$c" = "200" ] && has '"serve_expired": *true' \
   && has '"prefetch": *true' && has '"prefetch_key": *true' \
   && has '"serve_expired_ttl": *"3600"'; then
    ok "running resolver reports stale-serve + prefetch config"
else
    bad "resolver resilience options" "code=$c body=$(body | head -c 240)"
fi

c="$(code GET /api/blocklist -b "$jar")"
if [ "$c" = "200" ] && has '"can_revert"' && has '"last_apply"'; then
    ok "GET /api/blocklist exposes last apply + undo state"
else
    bad "blocklist last apply state" "code=$c body=$(body | head -c 160)"
fi

# Safe password-change rejections: wrong current password and an invalid new
# password must not change the configured password.
c="$(code POST /api/auth/password -b "$jar" -H 'Content-Type: application/json' \
        -d '{"current":"wrong-password","password":"valid-length-pw","confirm":"valid-length-pw"}')"
[ "$c" = "403" ] && ok "password change requires current password" \
    || bad "password change current-password check" "expected 403, got $c"

c="$(code POST /api/auth/password -b "$jar" -H 'Content-Type: application/json' \
        -d "{\"current\":$pw_json,\"password\":\"short\",\"confirm\":\"short\"}")"
[ "$c" = "400" ] && ok "password change validates new password" \
    || bad "password change new-password validation" "expected 400, got $c"

# The undo endpoint is destructive. With a session, all three refusals must
# leave the blocklist byte-for-byte unchanged (enforced by the server + tests).
c="$(code POST /api/blocklist/revert -H 'Content-Type: application/json' -d '{}')"
[ "$c" = "401" ] && ok "unauthenticated revert refused" \
    || bad "unauthenticated revert refused" "expected 401, got $c"

c="$(code POST /api/blocklist/revert -b "$jar" \
        -H 'Origin: https://evil.example' -H 'Content-Type: application/json' -d '{}')"
[ "$c" = "403" ] && ok "cross-origin revert refused" \
    || bad "cross-origin revert refused" "expected 403, got $c"

c="$(code POST /api/blocklist/revert -b "$jar" \
        -H 'Content-Type: application/x-www-form-urlencoded' -d 'a=1')"
[ "$c" = "415" ] && ok "wrong-Content-Type revert refused" \
    || bad "wrong-Content-Type revert refused" "expected 415, got $c"

c="$(code GET /api/audit -b "$jar")"
if [ "$c" = "200" ] && has '"entries"'; then
    ok "GET /api/audit"
else
    bad "GET /api/audit" "code=$c"
fi

c="$(code GET /api/state/export -b "$jar")"
if [ "$c" = "200" ] && has '"version": *1'; then
    ok "GET /api/state/export"
else
    bad "GET /api/state/export" "code=$c body=$(body | head -c 120)"
fi

c="$(code POST /api/logout -b "$jar" -c "$jar" -H 'Content-Type: application/json' -d '{}')"
if [ "$c" = "200" ] && has '"ok": *true'; then
    ok "POST /api/logout"
else
    bad "POST /api/logout" "code=$c body=$(body | head -c 120)"
fi

c="$(code GET /api/summary -b "$jar")"
[ "$c" = "401" ] && ok "logout clears the session cookie" \
    || bad "GET after logout" "expected 401, got $c"

echo "passed=$pass failed=$fail skipped=$skip"
exit "$fail"
