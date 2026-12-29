#!/bin/sh
# Container entrypoint for the resolver.
#
# Runs as uid/gid 1000 inside the container, with `cap_drop: ALL`, a read-only
# root filesystem and no-new-privileges applied by compose. Unbound is told not
# to drop privileges (`username: ""`) because it is already unprivileged; the
# only writable paths are the two bind mounts and /tmp.
set -eu

VAR=/var/lib/unbound
mkdir -p "$VAR"

# 1. Root trust anchor. unbound-anchor fetches the current root KSK and writes
#    it; on later runs it is refreshed if the anchor has rolled over. It is
#    allowed to fail (offline start) because an existing root.key still works.
/usr/sbin/unbound-anchor -a "$VAR/root.key" 2>&1 || \
    echo "unbound-anchor failed; continuing with the existing root.key if present"

# 2. Mutual-TLS certificates for the control channel, on first run only.
#    unbound-control-setup derives them from the control key it generates.
if [ ! -f "$VAR/unbound_server.pem" ] || [ ! -f "$VAR/unbound_control.pem" ]; then
    /usr/sbin/unbound-control-setup -d "$VAR" 2>&1 || \
        echo "unbound-control-setup failed; the dashboard will be unable to control unbound"
fi

# 3. Preflight the config before exec'ing unbound (R3).
#    The generated blocklist is the one file a UI action can break, and without
#    this check a single bad line means a resolver that crash-loops on every
#    restart: the container never comes back, so the UI that would fix the file
#    is unreachable. The last config accepted by unbound-checkconf is kept as
#    blocklist.conf.good, so a rejected blocklist is quarantined rather than
#    fatal.
CONF=/etc/unbound/unbound.conf
BLOCK=/etc/unbound/blocklist.conf

if /usr/sbin/unbound-checkconf "$CONF" >/tmp/checkconf.out 2>&1; then
    echo "config accepted by unbound-checkconf"
else
    echo "REJECTED by unbound-checkconf:"
    sed 's/^/  /' /tmp/checkconf.out
    # Decide by re-running the check with the generated blocklist emptied, not
    # by grepping the error text: unbound-checkconf often blames the including
    # file or reports line numbers without the path, and a string match would
    # then turn a fixable blocklist into a crash loop. If the config passes
    # without the blocklist, the blocklist is the fault. If it still fails, the
    # fault is unbound.conf itself: starting anyway would crash-loop on every
    # restart and hide the real error, so fail loudly and touch nothing.
    if [ ! -f "$BLOCK" ]; then
        echo "FATAL: $CONF is invalid and $BLOCK does not exist; refusing to start"
        exit 1
    fi
    bad="$BLOCK.bad.$(date -u '+%Y%m%dT%H%M%SZ')"
    mv "$BLOCK" "$bad"
    : > "$BLOCK"
    if ! /usr/sbin/unbound-checkconf "$CONF" >/tmp/checkconf2.out 2>&1; then
        mv -f "$bad" "$BLOCK"
        echo "REJECTED again without the blocklist:"
        sed 's/^/  /' /tmp/checkconf2.out
        echo "FATAL: $CONF is invalid and the error is not in the blocklist; refusing to start"
        exit 1
    fi
    if [ -f "$BLOCK.good" ]; then
        cp "$BLOCK.good" "$BLOCK"
        echo "quarantined the rejected blocklist as $bad; restored $BLOCK.good"
    else
        : > "$BLOCK"
        echo "quarantined the rejected blocklist as $bad; no .good copy, started with an empty list"
    fi
    if /usr/sbin/unbound-checkconf "$CONF" >/tmp/checkconf.out 2>&1; then
        echo "config accepted after the blocklist rollback"
    else
        echo "STILL REJECTED after the blocklist rollback:"
        sed 's/^/  /' /tmp/checkconf.out
        exit 1
    fi
fi

# 4. Foreground, so the container's lifecycle is unbound's lifecycle.
exec /usr/sbin/unbound -d -c "$CONF"
