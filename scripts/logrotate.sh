#!/bin/sh
# Rotate the resolver's query log.
#
# unbound holds its log file open, so `mv` alone leaves it writing to the
# renamed inode: the log keeps growing as unbound.log.1 and the new
# unbound.log stays empty. `unbound-control log_reopen` makes unbound close and
# reopen the path, which is what actually switches it to the new file.
#
# unbound creates the new file on its next log write, not when log_reopen
# returns. A quiet minute used to make this script fall back to a full reload,
# which flushes the cache and resets every control counter. Instead, after
# log_reopen we ask the control socket for `status`: that is a cheap,
# read-only command and unbound writes `control cmd: status` to the freshly
# reopened log. If the file still does not appear, the rename is undone and
# the rotation is skipped -- the resolver is never reloaded.
#
# The dashboard's tailer detects the rotation (inode change / rewritten first
# line) and continues from the start of the new file, so no query is counted
# twice and none written before it noticed are lost.
set -eu

PROJ="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$PROJ/unbound/var/unbound.log"
KEEP_DAYS=7
RESOLVER=dns-resolver

export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

if [ ! -f "$LOG" ]; then
    echo "no log at $LOG; nothing to rotate"
    exit 0
fi

stamp="$(date -u '+%Y%m%dT%H%M%SZ')"
rotated="$LOG.$stamp"
# Two rotations in the same second would otherwise overwrite each other.
n=1
while [ -e "$rotated" ] || [ -e "$rotated.gz" ]; do
    n=$((n + 1))
    rotated="$LOG.$stamp.$n"
done

# 1. Rename. unbound keeps writing to the old inode until step 2.
mv "$LOG" "$rotated"

# 2. Tell unbound to reopen the path. The narrow command is preferred over a
#    reload because a reload resets the counters the dashboard reports.
reopened=0
if docker exec "$RESOLVER" /usr/sbin/unbound-control \
        -c /etc/unbound-control.conf log_reopen >/dev/null 2>&1; then
    # `log_reopen` answers "ok" before the file exists. Force one log write
    # through the control channel; status is read-only and does not disturb
    # the cache or counters.
    docker exec "$RESOLVER" /usr/sbin/unbound-control \
        -c /etc/unbound-control.conf status >/dev/null 2>&1 || true
    # Poll for the reopened path instead of trusting the command's exit code:
    # an unverified reopen is how analytics froze with no error anywhere.
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -f "$LOG" ] && { reopened=1; break; }
        sleep 1
    done
    if [ "$reopened" -eq 1 ]; then
        echo "unbound reopened $LOG"
    else
        echo "log_reopen said ok but $LOG did not reappear" >&2
    fi
fi

if [ "$reopened" -eq 0 ]; then
    # Do NOT reload and do NOT compress: unbound still holds this inode open
    # and keeps appending to it. Gzipping in place would leave it writing into
    # a .gz path while the dashboard's tailer sees no unbound.log at all. Put
    # the name back and stop; the next hourly run tries again.
    echo "ERROR: cannot make unbound reopen its log; undoing the rename" >&2
    mv -f "$rotated" "$LOG" || true
    if command -v osascript >/dev/null 2>&1; then
        osascript -e 'display notification "log rotation aborted, resolver did not reopen its log" with title "Unbound DNS"' >/dev/null 2>&1 || true
    fi
    exit 1
fi

# 3. Compress and prune. Compression after the reopen, so it never delays it.
gzip -f "$rotated" 2>/dev/null || true
find "$(dirname "$LOG")" -maxdepth 1 -name 'unbound.log.*.gz' \
    -type f -mtime +"$KEEP_DAYS" -print -delete

echo "rotated to $rotated.gz; keeping $KEEP_DAYS days"
