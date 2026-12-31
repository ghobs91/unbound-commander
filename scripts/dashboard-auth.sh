#!/bin/bash
# Shared helper for host scripts that need to query the dashboard.
#
# The dashboard no longer accepts a token from .env: users sign in through the
# form with a password stored as a salted scrypt hash in /state/auth.json.
# Host automation therefore logs in through the same POST /api/login endpoint
# and uses a short-lived cookie jar.
#
# Password lookup order:
#   1. DASHBOARD_PASSWORD environment variable
#   2. DASHBOARD_PASSWORD_FILE (default: <project>/.dashboard-password, mode 600)
#
# Neither file is read by the dashboard container; it is only for host-side
# scripts. Keep it readable by your user and nobody else: chmod 600.

PROJ="${PROJ:-$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)}"

dashboard_password() {
    if [ -n "${DASHBOARD_PASSWORD:-}" ]; then
        printf '%s' "$DASHBOARD_PASSWORD"
        return 0
    fi
    local file="${DASHBOARD_PASSWORD_FILE:-$PROJ/.dashboard-password}"
    if [ -r "$file" ]; then
        head -n 1 "$file" | tr -d '\r\n'
        return 0
    fi
    return 1
}

# dashboard_login <base-url> <cookie-jar>
# Returns 0 when the dashboard issued a session cookie into <cookie-jar>.
dashboard_login() {
    local base="$1" jar="$2" pw payload
    pw="$(dashboard_password)" || return 1
    [ -n "$pw" ] || return 1
    payload="$(printf '%s' "$pw" | python3 -c \
        'import json,sys; print(json.dumps({"password": sys.stdin.read()}))')"
    printf '%s' "$payload" | curl -fsS --max-time 10 -c "$jar" \
        -H 'Content-Type: application/json' --data-binary @- \
        "$base/api/login" >/dev/null 2>&1 || return 1
    return 0
}
