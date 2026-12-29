#!/bin/bash
# Snapshot the dashboard's state (blocklist sources, catalog metadata, settings,
# analytics) to a dated file on the host. The live state is a Docker named
# volume, so without this a `docker volume rm` (or a Docker Desktop data reset)
# silently loses every list and every blocklist entry.
#
# The export endpoint is the only writer-aware path: it returns a validated
# envelope that `POST /api/state/import` restores through the normal
# checkconf-gated apply.
set -euo pipefail

PROJ="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${BACKUP_DIR:-$HOME/Backups/unbound-commander}"
KEEP="${KEEP:-14}"
DASH="${DASHBOARD_URL:-http://127.0.0.1:8080}"

export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

TOKEN=""
if [ -f "$PROJ/.env" ]; then
    TOKEN="$(grep -E '^DASHBOARD_TOKEN=' "$PROJ/.env" | tail -1 | cut -d= -f2-)"
fi
# No array: bash 3.2 aborts on an empty "${auth[@]}" under `set -u`.

mkdir -p "$DEST"
stamp="$(date '+%Y%m%d')"
out="$DEST/state-$stamp.json"
tmp="$out.part"

if ! curl -fsS --max-time 60 ${TOKEN:+-H "Authorization: Bearer $TOKEN"} \
        "$DASH/api/state/export" -o "$tmp"; then
    rm -f "$tmp"
    echo "export failed: is the dashboard reachable at $DASH?" >&2
    exit 1
fi

python3 - "$tmp" <<'PY'
import json, sys
with open(sys.argv[1]) as fh:
    d = json.load(fh)
assert d.get("version") == 1, "unexpected state version"
files = d.get("files") or {}
need = ("manual", "imported", "allow", "countries", "lists")
missing = [k for k in need if k not in files]
assert not missing, "missing sections: %s" % missing
print("validated: manual=%d imported=%d allow=%d countries=%d lists=%d"
      % (len(files["manual"]), len(files["imported"]), len(files["allow"]),
         len(files["countries"]), len(files["lists"])))
PY

mv "$tmp" "$out"
echo "wrote $out ($(wc -c <"$out" | tr -d ' ') bytes)"

ls -1t "$DEST"/state-*.json 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
done
