#!/bin/zsh
# Schedules the monitor to run every day at 09:00 (macOS launchd).
# Install:   ./install_schedule.sh
# Remove:    ./install_schedule.sh remove
# If the Mac is asleep at 09:00 the run happens on wake; if it is switched off, that day is skipped.
DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="local.visibility-monitor"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
PY="$(command -v python3)"
esc() { print -r -- "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null && sleep 2
if [[ "$1" == "remove" ]]; then rm -f "$PLIST"; echo "Schedule removed."; exit 0; fi
if [[ -z "$PY" ]]; then echo "python3 was not found. Install Python 3 first."; exit 1; fi
mkdir -p "$HOME/Library/LaunchAgents" "$DIR/reports"
: > "$DIR/reports/monitor.log"   # start a fresh log on each install
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>$(esc "$PY")</string><string>$(esc "$DIR/app.py")</string><string>--monitor</string></array>
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict>
<key>StandardOutPath</key><string>$(esc "$DIR/reports/monitor.log")</string>
<key>StandardErrorPath</key><string>$(esc "$DIR/reports/monitor.log")</string>
</dict></plist>
PL
if launchctl bootstrap "gui/$(id -u)" "$PLIST"; then
  echo "Scheduled: every day at 09:00. Reports appear in $DIR/reports"
  echo "Note: if Python is upgraded or moved, run this installer again."
else
  echo "Could not schedule. Try again in a few seconds."; exit 1
fi
