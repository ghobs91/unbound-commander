#!/bin/bash
#
# Keep this resolver on the latest NLnet Labs stable release of Unbound.
#
# Why this exists: to avoid depending on a third-party Docker image we compile
# Unbound ourselves from NLnet Labs' signed tarball -- which means WE own the
# job of noticing new releases and rebuilding. This does that job.
#
# Safety model. It never swaps in a build it has not validated, and it always
# keeps a way back:
#
#   1. discover the latest stable release from nlnetlabs.nl
#   2. require a published .sha256 AND .asc, so it is a real signed release
#   3. BUILD the new version under its own image tag; running containers are
#      left completely untouched
#   4. run the NEW binary's unbound-checkconf against the LIVE config
#   5. keep the previous image tagged `unbound-commander-resolver:rollback`, record the
#      pair in .last-upgrade.json, and surface any security lines from the
#      release notes
#   6. only then repoint .env and recreate, waiting for the container to report
#      healthy AND for a real DNS answer from the new resolver
#   7. if either check fails, restore the previous pin, recreate, and say so
#
# .env is edited line-by-line: UNBOUND_VERSION and UNBOUND_SHA256 are replaced
# in place and every other key (ABUSECH_AUTH_KEY, DASHBOARD_TOKEN, ...) is kept.
# A read-only .env aborts before any container is touched.
#
# Usage:
#   unbound-autoupdate.sh            check, and upgrade if a newer release exists
#   unbound-autoupdate.sh --check    report what would happen; build nothing
#   unbound-autoupdate.sh --force    rebuild even if already on the latest
#   unbound-autoupdate.sh --no-keep  upgrade without requiring a rollback image
#
set -uo pipefail

PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJ" || exit 1

ENV_FILE="$PROJ/.env"
LOG="$PROJ/unbound-autoupdate.log"
LOCKDIR="$PROJ/.autoupdate.lock"
BASE="https://nlnetlabs.nl/downloads/unbound"
RESOLVER="dns-resolver"
ROLLBACK_TAG="unbound-commander-resolver:rollback"
UPGRADE_JSON="$PROJ/.last-upgrade.json"

# launchd hands us a minimal PATH; be explicit so docker/dig/curl are found.
export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

CHECK_ONLY=0
NEED_TAG=0
FORCE=0
NO_KEEP=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --force) FORCE=1 ;;
    --no-keep) NO_KEEP=1 ;;
    -h|--help) sed -n '2,38p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

log()    { printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG"; printf '  %s\n' "$*" >&2; }
# UNBOUND_NOTIFY_LOG diverts every notification into a file instead of the
# Notification Center (one "title<TAB>body" line each). The test harness runs
# this script for real, so without the gate each test run fired 7 real
# notifications at the user (upgraded/notes/DOWN/read-only abort), which is
# exactly what a passing test must never do.
notify() {
  if [ -n "${UNBOUND_NOTIFY_LOG:-}" ]; then
    printf '%s\t%s\n' "$1" "$2" >>"$UNBOUND_NOTIFY_LOG" 2>/dev/null
    return 0
  fi
  osascript -e "display notification \"$2\" with title \"$1\"" >/dev/null 2>&1 || true
}
fail()   { log "FAILED: $*"; notify "Unbound autoupdate" "$*"; exit 1; }

# One run at a time -- a slow compile overlapping the next scheduled tick would
# otherwise let two runs race on .env and the image tags.
# A SIGKILL, a reboot or a launchd kill between mkdir and the trap would leave
# the directory behind and silently disable every future run, so the lock holds
# a PID and a timestamp and is taken over when its owner is gone or it is stale.
LOCK_PID_FILE="$LOCKDIR/pid"
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  held="$(cat "$LOCK_PID_FILE" 2>/dev/null)"
  age=$(( $(date +%s) - $(stat -f %m "$LOCKDIR" 2>/dev/null || echo 0) ))
  if [ -n "$held" ] && kill -0 "$held" 2>/dev/null; then
    log "another run holds the lock ($LOCKDIR, pid $held); exiting"
    exit 0
  fi
  if [ "$age" -lt 3600 ]; then
    log "another run holds the lock ($LOCKDIR, pid ${held:-unknown}, ${age}s old); exiting"
    exit 0
  fi
  log "lock $LOCKDIR is stale (${age}s old, pid ${held:-unknown}); taking it over"
  rmdir "$LOCKDIR" 2>/dev/null || rm -rf "$LOCKDIR"
  mkdir "$LOCKDIR" 2>/dev/null || fail "cannot take over stale lock $LOCKDIR"
fi
printf '%s\n' "$$" >"$LOCK_PID_FILE" 2>/dev/null || true
trap 'rmdir "$LOCKDIR" 2>/dev/null || rm -rf "$LOCKDIR"' EXIT

pin() {  # pin <KEY> -- from .env, falling back to the Dockerfile default
  local v
  v="$(grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2-)"
  [ -n "$v" ] || v="$(grep -oE "$1=[^ ]+" "$PROJ/Dockerfile" | head -1 | cut -d= -f2)"
  printf '%s' "$v"
}

write_pins() {  # write_pins <version> <sha256> -- preserve every other line
  local v="$1" sha="$2" tmp="$ENV_FILE.tmp" line
  local seen_v=0 seen_s=0 others_before others_after
  # Never create .env from scratch: doing so silently drops DASHBOARD_TOKEN and
  # ABUSECH_AUTH_KEY, which would bring the dashboard back in loopback mode.
  [ -f "$ENV_FILE" ] || { log "refusing to write: $ENV_FILE does not exist"; return 1; }
  [ -w "$ENV_FILE" ] || return 1
  [ -w "$PROJ" ] || return 1
  local mode
  mode="$(stat -f %Lp "$ENV_FILE" 2>/dev/null || echo 644)"
  others_before="$(grep -vcE '^(UNBOUND_VERSION|UNBOUND_SHA256)=' "$ENV_FILE" 2>/dev/null)"
  : > "$tmp" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      UNBOUND_VERSION=*) printf 'UNBOUND_VERSION=%s\n' "$v" >>"$tmp"; seen_v=1 ;;
      UNBOUND_SHA256=*)  printf 'UNBOUND_SHA256=%s\n' "$sha"  >>"$tmp"; seen_s=1 ;;
      *) printf '%s\n' "$line" >>"$tmp" ;;
    esac
  done < "$ENV_FILE"
  [ "$seen_v" -eq 1 ] || printf 'UNBOUND_VERSION=%s\n' "$v" >>"$tmp"
  [ "$seen_s" -eq 1 ] || printf 'UNBOUND_SHA256=%s\n' "$sha" >>"$tmp"
  others_after="$(grep -vcE '^(UNBOUND_VERSION|UNBOUND_SHA256)=' "$tmp" 2>/dev/null)"
  if [ "$others_before" != "$others_after" ] \
     || ! grep -qx "UNBOUND_VERSION=$v" "$tmp" \
     || ! grep -qx "UNBOUND_SHA256=$sha" "$tmp"; then
    log "refusing to write $ENV_FILE: verification of the new content failed"
    rm -f "$tmp"
    return 1
  fi
  cp -p "$ENV_FILE" "$ENV_FILE.bak.$v" 2>/dev/null || true
  # `mv` installs a file created under the current umask, so restore the mode of
  # the file it replaces (a hardened 0600 secrets file must stay 0600).
  chmod "$mode" "$tmp" 2>/dev/null || true
  mv "$tmp" "$ENV_FILE" || return 1
  # Keep the three most recent pin backups and nothing else.
  ls -1t "$ENV_FILE".bak.* 2>/dev/null | tail -n +4 | while IFS= read -r old; do
    rm -f "$old"
  done
  return 0
}

prev_version="$(pin UNBOUND_VERSION)"
prev_sha="$(pin UNBOUND_SHA256)"
[ -n "$prev_version" ] || fail "no UNBOUND_VERSION pinned in .env or Dockerfile"
prev_image="unbound-commander-resolver:${prev_version}"
log "current pin: ${prev_version}"

# Refuse early -- before building anything -- if .env cannot be updated safely.
if [ -e "$ENV_FILE" ] && [ ! -w "$ENV_FILE" ]; then
  fail "$ENV_FILE is read-only; refusing to continue (no container was touched)"
fi
[ -w "$PROJ" ] || fail "$PROJ is not writable; cannot update .env (no container was touched)"

# R8: a rollback needs the previous image. Without it an upgrade is a one-way
# door, so refuse unless the operator explicitly accepts that (--no-keep).
if ! docker image inspect "$prev_image" >/dev/null 2>&1; then
  [ "$NO_KEEP" -eq 1 ] || fail "rollback image $prev_image is missing; refusing to upgrade without a way back (use --no-keep to accept the risk)"
fi
rollback_id="$(docker image inspect -f '{{.Id}}' "$ROLLBACK_TAG" 2>/dev/null || true)"
prev_id="$(docker image inspect -f '{{.Id}}' "$prev_image" 2>/dev/null || true)"
if [ -z "$rollback_id" ] || [ "$rollback_id" != "$prev_id" ]; then
  if [ "$CHECK_ONLY" -eq 1 ]; then
    log "REFUSING: $ROLLBACK_TAG is missing or does not point at $prev_image"
    log "fix with: docker tag $prev_image $ROLLBACK_TAG"
    exit 1
  fi
  NEED_TAG=1   # deferred until after --check exits: --check must mutate nothing
fi

# --- 1. what does NLnet Labs have? ------------------------------------------
listing="$(curl -fsS --max-time 45 "$BASE/" 2>/dev/null)" || {
  log "cannot reach $BASE -- leaving everything exactly as it is"; exit 0; }
[ -n "$listing" ] || { log "empty listing from $BASE -- leaving as is"; exit 0; }

latest="$(printf '%s' "$listing" \
  | grep -oE 'unbound-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz' \
  | sed -e 's|^unbound-||' -e 's|\.tar\.gz$||' \
  | sort -Vu | tail -1)"

[ -n "$latest" ] || { log "cannot parse a version out of the listing -- leaving as is"; exit 0; }
log "latest release: ${latest}"

if [ "$latest" = "$prev_version" ] && [ "$FORCE" -eq 0 ]; then
  log "already current (${prev_version})"
  exit 0
fi

# --- 2. it must be a real, signed release -----------------------------------
sha="$(curl -fsS --max-time 45 "$BASE/unbound-${latest}.tar.gz.sha256" 2>/dev/null | awk '{print $1}')"
[ -n "$sha" ] || fail "no published sha256 for ${latest}; refusing to build it"
curl -fsS -o /dev/null --max-time 45 "$BASE/unbound-${latest}.tar.gz.asc" 2>/dev/null \
  || fail "no PGP signature for ${latest}; refusing to build it"
log "release artefacts present: sha256=${sha}"

if [ "$CHECK_ONLY" -eq 1 ]; then
  log "--check: would upgrade ${prev_version} -> ${latest} (built and validated first)"
  [ "${NEED_TAG:-0}" -eq 1 ] && log "--check: run without --check to refresh $ROLLBACK_TAG first"
  exit 0
fi

if [ "${NEED_TAG:-0}" -eq 1 ]; then
  docker tag "$prev_image" "$ROLLBACK_TAG" >>"$LOG" 2>&1 \
    || fail "cannot tag $prev_image as $ROLLBACK_TAG; nothing was changed"
  log "rollback tag refreshed -> $prev_image"
fi

# Release notes are surfaced, never used as a gate: a CVE mention is a reason to
# read them, not a reason to skip a security fix.
notes="$(curl -fsS --max-time 20 \
  "https://raw.githubusercontent.com/NLnetLabs/unbound/release-${latest}/doc/Changelog" \
  2>/dev/null | head -400)"
if [ -n "$notes" ]; then
  hits="$(printf '%s\n' "$notes" | grep -iE 'CVE-|security|crash|remote' | head -6)"
  if [ -n "$hits" ]; then
    log "release notes mention security-relevant changes:"
    printf '%s\n' "$hits" | while IFS= read -r h; do log "  $h"; done
    notify "Unbound ${latest} notes" "$(printf '%s' "$hits" | head -1)"
  else
    log "release notes fetched: no security keywords"
  fi
else
  log "release notes unavailable for ${latest} (continuing)"
fi

# --- 3. build the new version under its own tag; nothing is disturbed -------
new_tag="unbound-commander-resolver:${latest}"
log "building ${new_tag} (PGP signature checked inside the build)"
if ! UNBOUND_VERSION="$latest" UNBOUND_SHA256="$sha" \
       docker compose build --pull >>"$LOG" 2>&1; then
  log "BUILD FAILED -- nothing was changed; still running ${prev_version}"
  notify "Unbound build failed" "${latest} failed to build; still on ${prev_version}"
  exit 1
fi
log "built ${new_tag}"

# --- 4. does the NEW binary accept the LIVE config? -------------------------
# This is the check that catches a breaking config change before it can take
# DNS down: a release that rejects our unbound.conf is never cut over.
log "validating ${latest} against the live config"
if ! docker run --rm \
       -v "$PROJ/unbound/etc:/etc/unbound:ro" \
       -v "$PROJ/unbound/var:/var/lib/unbound" \
       --entrypoint /usr/sbin/unbound-checkconf \
       "$new_tag" /etc/unbound/unbound.conf >>"$LOG" 2>&1; then
  log "the new binary REJECTS the live config -- not switching"
  notify "Unbound upgrade blocked" "${latest} rejects your config; still on ${prev_version}"
  exit 1
fi
log "config accepted by ${latest}"

# --- 5. cut over ------------------------------------------------------------
log "cutting over ${prev_version} -> ${latest}"
# Record the pair before touching containers, so an interrupted run still
# documents what it was doing.
cat > "$UPGRADE_JSON" <<JSON
{"prev":"$prev_version","prev_sha":"$prev_sha","next":"$latest","next_sha":"$sha","rollback_tag":"$ROLLBACK_TAG","prev_image_id":"$prev_id","at":"$(date -u '+%Y-%m-%dT%H:%M:%SZ')"}
JSON
if ! write_pins "$latest" "$sha"; then
  fail "could not rewrite $ENV_FILE; NOT switching (still on ${prev_version})"
fi
UNBOUND_VERSION="$latest" UNBOUND_SHA256="$sha" \
  docker compose up -d >>"$LOG" 2>&1

healthy_at() {  # wait for the resolver to report healthy, then prove it answers
  local i tries="${AUTOUPDATE_WAIT_TRIES:-45}" pause="${AUTOUPDATE_WAIT_SLEEP:-4}"
  for i in $(seq 1 "$tries"); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$RESOLVER" 2>/dev/null)" = "healthy" ] \
      && break
    sleep "$pause"
  done
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$RESOLVER" 2>/dev/null)" = "healthy" ] \
    || return 1
  # End-to-end: the healthcheck only proves the control channel answers.
  local ans
  for i in $(seq 1 "${AUTOUPDATE_DIG_TRIES:-10}"); do
    ans="$(dig +short @127.0.0.1 example.com A +time=3 +tries=1 2>/dev/null | head -1)"
    [ -n "$ans" ] && return 0
    sleep "${AUTOUPDATE_WAIT_SLEEP:-3}"
  done
  return 1
}

if healthy_at; then
  log "UPGRADED to ${latest}: healthy and answering queries"
  notify "Unbound upgraded" "${prev_version} -> ${latest}"
  # R8: keep exactly the two versions still referenced (previous + current) and
  # the rollback tag; drop older builds so the disk does not fill with them.
  docker images --format '{{.Repository}}:{{.Tag}}' \
    | grep -E '^unbound-commander-resolver:' | while IFS= read -r tag; do
      case "$tag" in
        "$new_tag"|"$prev_image"|"$ROLLBACK_TAG") ;;
        *) log "pruning old image $tag"; docker rmi "$tag" >>"$LOG" 2>&1 || true ;;
      esac
    done
  exit 0
fi

# --- 6. roll back -----------------------------------------------------------
log "the new container did not come up healthy -- ROLLING BACK to ${prev_version}"
if ! write_pins "$prev_version" "$prev_sha"; then
  log "CRITICAL: could not restore the pin in $ENV_FILE; .env.backup files exist"
  notify "Unbound DOWN" "cannot restore pin; manual attention needed"
  exit 1
fi
UNBOUND_VERSION="$prev_version" UNBOUND_SHA256="$prev_sha" \
  docker compose up -d >>"$LOG" 2>&1

if healthy_at; then
  log "rolled back to ${prev_version}; DNS restored"
  notify "Unbound rolled back" "${latest} failed; restored ${prev_version}"
else
  log "ROLLBACK ALSO UNHEALTHY -- manual attention needed"
  notify "Unbound DOWN" "both ${latest} and ${prev_version} are unhealthy"
fi
exit 1
