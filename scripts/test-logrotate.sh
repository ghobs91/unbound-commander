#!/bin/bash
# Prove log rotation never reloads the resolver and never loses the live log.
# Runs the real scripts/logrotate.sh against a scratch PROJ with docker stubbed.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJ="$(cd "$HERE/.." && pwd)"
SRC="$PROJ/scripts/logrotate.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0
ok()  { pass=$((pass+1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  FAIL  %s\n' "$1"; }

mkdir -p "$TMP/bin"
cat >"$TMP/bin/docker" <<'SH'
#!/bin/bash
echo "$*" >>"$STUB_CALLS"
case "$*" in
  *log_reopen*)
      exit 0 ;;
  *status*)
      if [ "${STUB_REOPEN:-ok}" = "ok" ]; then
          : >"$STUB_LOG"
      fi
      exit 0 ;;
esac
exit 0
SH
chmod +x "$TMP/bin/docker"

setup() {
    rm -rf "$1"; mkdir -p "$1/scripts" "$1/unbound/var"
    cp "$SRC" "$1/scripts/logrotate.sh"
    chmod +x "$1/scripts/logrotate.sh"
    printf 'old log line\n' >"$1/unbound/var/unbound.log"
    : >"$1/calls.txt"
}

run() {
    STUB_CALLS="$1/calls.txt" STUB_LOG="$1/unbound/var/unbound.log" STUB_REOPEN="$2" \
      PATH="$TMP/bin:$PATH" "$1/scripts/logrotate.sh" >"$1/out" 2>&1
}

echo "scenario 1: log_reopen + status recreates the file"
setup "$TMP/ok"
if run "$TMP/ok" ok; then ok "exits 0"; else bad "exits 0: $(cat "$TMP/ok/out")"; fi
grep -q 'unbound reopened' "$TMP/ok/out" && ok "reports reopened" || bad "reports reopened"
ls "$TMP/ok"/unbound/var/unbound.log.*.gz >/dev/null 2>&1 && ok "rotated file compressed" || bad "rotated file compressed"
[ -f "$TMP/ok/unbound/var/unbound.log" ] && ok "new live log exists" || bad "new live log exists"
grep -q 'log_reopen' "$TMP/ok/calls.txt" && ok "called log_reopen" || bad "called log_reopen"
grep -q ' status' "$TMP/ok/calls.txt" && ok "forced a log write via status" || bad "forced status"
grep -qE 'reload' "$TMP/ok/calls.txt" && bad "never called reload" || ok "never called reload"

echo "scenario 2: reopen does not recreate the file"
setup "$TMP/bad"
cp "$TMP/bad/unbound/var/unbound.log" "$TMP/bad/original"
run "$TMP/bad" broken; rc=$?
[ "$rc" -ne 0 ] && ok "exits non-zero" || bad "exits non-zero (got 0)"
cmp -s "$TMP/bad/unbound/var/unbound.log" "$TMP/bad/original" && ok "restored original log" || bad "restored original log"
grep -q 'reload' "$TMP/bad/calls.txt" && bad "never called reload" || ok "never called reload"
ls "$TMP/bad"/unbound/var/unbound.log.*.gz >/dev/null 2>&1 && bad "did not compress" || ok "did not compress"
grep -q 'undoing the rename' "$TMP/bad/out" && ok "explains the undo" || bad "explains the undo"

echo "passed=$pass failed=$fail"
exit "$fail"
