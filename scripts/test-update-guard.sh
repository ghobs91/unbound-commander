#!/bin/bash
# Prove the upgrade script cannot destroy .env.
#
# The script used to rewrite .env with two printf lines, which deleted every
# other key -- ABUSECH_AUTH_KEY included. This runs the real script against a
# copy of itself with docker/curl/dig stubbed, and asserts what actually lands
# on disk in three scenarios: successful upgrade, failed upgrade + rollback,
# and a read-only .env. No container is touched.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PROJ="$(cd "$HERE/.." && pwd)"
SRC="$PROJ/unbound-autoupdate.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
chk() {  # chk <label> <condition...>
    local label="$1"; shift
    if "$@"; then pass=$((pass+1)); printf '  ok    %s\n' "$label"
    else fail=$((fail+1)); printf '  FAIL  %s\n' "$label"; fi
}
has()   { grep -qx -- "$2" "$1"; }
hasnt() { ! grep -q -- "$2" "$1"; }

# ---------------------------------------------------------------- stubs
mkdir -p "$TMP/bin"
cat >"$TMP/bin/docker" <<'SH'
#!/bin/bash
echo "docker $*" >>"$STUB_CALLS"
case "$1" in
  image)  # image inspect [-f fmt] <tag>
      shift; [ "$1" = "inspect" ] && shift
      fmt=""; [ "$1" = "-f" ] && { fmt="$2"; shift 2; }
      tag="$1"
      case "$fmt" in
        *Id*) echo "sha256:${tag##*:}0000" ;;
        *) : ;;
      esac
      exit 0 ;;
  tag) exit 0 ;;
  compose)
      # health of the "new" container is controlled by STUB_HEALTH
      [ "$2" = "up" ] && exit 0
      exit 0 ;;
  run) exit 0 ;;
  inspect)
      echo "${STUB_HEALTH:-healthy}"; exit 0 ;;
  images)
      printf 'unbound-commander-resolver:1.0.0\nunbound-commander-resolver:1.0.1\nunbound-commander-resolver:0.9.0\n'; exit 0 ;;
  rmi|volume|ps) exit 0 ;;
esac
exit 0
SH
cat >"$TMP/bin/curl" <<'SH'
#!/bin/bash
url=""; prev=""
for a in "$@"; do prev="$url"; url="$a"; done
case "$url" in
  */downloads/unbound/) printf '<a href="unbound-1.0.0.tar.gz">x</a><a href="unbound-1.0.1.tar.gz">y</a>\n'; exit 0 ;;
  *.sha256) echo "abc123  unbound.tar.gz"; exit 0 ;;
  *.asc) echo "signature"; exit 0 ;;
  *Changelog) echo "CVE-2026-0001: something; other change"; exit 0 ;;
esac
exit 0
SH
cat >"$TMP/bin/dig" <<'SH'
#!/bin/bash
[ "${STUB_DNS:-ok}" = "ok" ] && echo "93.184.216.34"
exit 0
SH
# notify() must never reach this: the run sets UNBOUND_NOTIFY_LOG, and the
# assertion at the end of each scenario proves osascript was not spawned.
cat >"$TMP/bin/osascript" <<'SH'
#!/bin/bash
echo "osascript $*" >>"$STUB_CALLS"
SH
chmod +x "$TMP/bin/"*

setup() {  # setup <dir> <health> <dns>
    rm -rf "$1"; mkdir -p "$1/bin" "$1/unbound/etc" "$1/unbound/var"
    cp "$SRC" "$1/unbound-autoupdate.sh"
    chmod +x "$1/unbound-autoupdate.sh"
    cat >"$1/Dockerfile" <<'D'
ARG UNBOUND_VERSION=0.0.0
ARG UNBOUND_SHA256=deadbeef
D
    printf '%s\n' \
      '# pins advanced by unbound-autoupdate.sh -- do not truncate' \
      'UNBOUND_VERSION=1.0.0' \
      'UNBOUND_SHA256=aaa111' \
      '# abuse.ch key, must survive an upgrade' \
      'ABUSECH_AUTH_KEY=secret-value-42' \
      'UC_IMAGE_PREFIX=ghcr.io/example/uc' >"$1/.env"
    export STUB_CALLS="$1/calls.txt"; : >"$STUB_CALLS"
    export NOTIFY_LOG="$1/notifications.txt"; : >"$NOTIFY_LOG"
}

run_script() {  # run_script <dir> <health> [args...]
    local dir="$1" health="$2"; shift 2
    STUB_HEALTH="$health" STUB_CALLS="$dir/calls.txt" UNBOUND_NOTIFY_LOG="$dir/notifications.txt" \
        PATH="$TMP/bin:$PATH" \
        AUTOUPDATE_WAIT_TRIES=2 AUTOUPDATE_WAIT_SLEEP=0 AUTOUPDATE_DIG_TRIES=1 \
        "$dir/unbound-autoupdate.sh" "$@" >/dev/null 2>&1
}

# notify_sent <dir> <title> -- a notification was recorded, with that title
notify_sent() { grep -qF -- "$2"$'\t' "$1/notifications.txt"; }
no_real_notifications() { ! grep -q 'display notification' "$1/calls.txt"; }

echo "scenario 1: successful upgrade"
setup "$TMP/ok" healthy
run_script "$TMP/ok" healthy --force
chk "new version pinned"        has "$TMP/ok/.env" "UNBOUND_VERSION=1.0.1"
chk "new sha256 pinned"         has "$TMP/ok/.env" "UNBOUND_SHA256=abc123"
chk "ABUSECH_AUTH_KEY kept"     has "$TMP/ok/.env" "ABUSECH_AUTH_KEY=secret-value-42"
chk "UC_IMAGE_PREFIX kept"      has "$TMP/ok/.env" "UC_IMAGE_PREFIX=ghcr.io/example/uc"
chk "comment kept"              has "$TMP/ok/.env" "# pins advanced by unbound-autoupdate.sh -- do not truncate"
chk "key comment kept"          has "$TMP/ok/.env" "# abuse.ch key, must survive an upgrade"
chk "exactly one version line"  test "$(grep -c '^UNBOUND_VERSION=' "$TMP/ok/.env")" = 1
chk "no .tmp left behind"       test ! -e "$TMP/ok/.env.tmp"
chk "backup written"            test -n "$(ls "$TMP/ok"/.env.bak.* 2>/dev/null)"
chk "upgrade record written"    grep -q '"next":"1.0.1"' "$TMP/ok/.last-upgrade.json"
chk "rollback tag created"      grep -q 'tag unbound-commander-resolver:1.0.0 unbound-commander-resolver:rollback' "$STUB_CALLS"
chk "upgrade notified"          notify_sent "$TMP/ok" "Unbound upgraded"
chk "release notes notified"    notify_sent "$TMP/ok" "Unbound 1.0.1 notes"
chk "no real notification sent" no_real_notifications "$TMP/ok"

echo "scenario 2: new version never gets healthy -> rollback"
setup "$TMP/bad" unhealthy
run_script "$TMP/bad" unhealthy --force
chk "pin restored"              has "$TMP/bad/.env" "UNBOUND_VERSION=1.0.0"
chk "sha restored"              has "$TMP/bad/.env" "UNBOUND_SHA256=aaa111"
chk "ABUSECH_AUTH_KEY survived" has "$TMP/bad/.env" "ABUSECH_AUTH_KEY=secret-value-42"
chk "UC_IMAGE_PREFIX survived"  has "$TMP/bad/.env" "UC_IMAGE_PREFIX=ghcr.io/example/uc"
chk "comment survived"          has "$TMP/bad/.env" "# pins advanced by unbound-autoupdate.sh -- do not truncate"
chk "DOWN notified"             notify_sent "$TMP/bad" "Unbound DOWN"
chk "no real notification sent" no_real_notifications "$TMP/bad"

echo "scenario 3: read-only .env aborts before touching containers"
setup "$TMP/ro" healthy
chmod 444 "$TMP/ro/.env"
run_script "$TMP/ro" healthy --force
chk ".env unchanged"            has "$TMP/ro/.env" "UNBOUND_VERSION=1.0.0"
chk "no compose up attempted"   hasnt "$STUB_CALLS" "compose up"
chk "no build attempted"        hasnt "$STUB_CALLS" "compose build"
chk "read-only abort notified"  notify_sent "$TMP/ro" "Unbound autoupdate"
chk "no real notification sent" no_real_notifications "$TMP/ro"

echo "scenario 4: previous image missing and no --no-keep"
setup "$TMP/miss" healthy
cat >"$TMP/bin2docker" <<'SH'
SH
run_script "$TMP/miss" healthy --force
# stub always reports the image, so this only asserts the guard exists in source
chk "guard present in source"   grep -q 'rollback image .* is missing' "$SRC"

printf '\npassed=%d failed=%d\n' "$pass" "$fail"
exit "$fail"
