#!/bin/bash
# Install (or reinstall) the three host-side launchd jobs.
#
#   watchdog    every 60s   host DNS probe + latency/SERVFAIL thresholds
#   logrotate   hourly      rotate the query log, gzip, keep 7 days
#   backup      daily 03:30 export dashboard state to ~/Backups
#
# Paths are absolute in the generated plists, because launchd does not expand
# environment variables or shell startup files.
set -euo pipefail

PROJ="$(cd "$(dirname "$0")/.." && pwd)"
AGENTS="$HOME/Library/LaunchAgents"
UID_NUM="$(id -u)"

mkdir -p "$AGENTS"

# launchd output belongs in ~/Library/Logs, not in the source tree.
LOGDIR="$HOME/Library/Logs/unbound-commander"
mkdir -p "$LOGDIR"

write_job() {  # write_job <label> <script> <extra-plist-xml>
    local label="$1" script="$2" extra="${3:-}"
    local plist="$AGENTS/$label.plist"
    cat >"$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$label</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>$PROJ/scripts/$script</string>
    </array>
    <key>WorkingDirectory</key><string>$PROJ</string>
    <key>StandardErrorPath</key><string>$LOGDIR/$label.err.log</string>
    <key>StandardOutPath</key><string>$LOGDIR/$label.out.log</string>
    <key>RunAtLoad</key><true/>
$extra
</dict>
</plist>
PLIST
    launchctl bootout "gui/$UID_NUM/$label" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$UID_NUM" "$plist"
    echo "loaded $label -> $plist"
}

write_job "com.unbound-commander.watchdog" "watchdog.sh" \
'    <key>StartInterval</key><integer>60</integer>'

write_job "com.unbound-commander.logrotate" "logrotate.sh" \
'    <key>StartInterval</key><integer>3600</integer>'

write_job "com.unbound-commander.backup" "backup.sh" \
'    <key>StartCalendarInterval</key>
    <dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>30</integer></dict>'

echo
echo "installed. Check with: launchctl list | grep unbound-commander"
echo "uninstall with: launchctl bootout gui/$UID_NUM/com.unbound-commander.watchdog (etc.)"
