#!/usr/bin/env bash
# install-activity-linux.sh  (Block 13.7)
# Installs (or removes) the benign baseline-activity cron on a Linux lab host (LNX01).
# Run as root via SSM AWS-RunShellScript.
#   install:  install-activity-linux.sh /path/to/linux-activity.sh
#   remove:   install-activity-linux.sh --remove
# On install it generates an ed25519 key (once) for the host->SIEM01 SSH and prints the public
# key as  PUBKEY:ssh-ed25519 ...  so the operator can authorize it on SIEM01 (companion step).
set -euo pipefail
DIR=/opt/cylon-activity
CRON=/etc/cron.d/cylon-activity

if [ "${1:-}" = "--remove" ]; then
    rm -f "$CRON"
    rm -rf "$DIR"
    echo "removed linux activity"
    exit 0
fi

SRC="${1:?usage: install-activity-linux.sh /path/to/linux-activity.sh}"
mkdir -p "$DIR"
install -m 0755 "$SRC" "$DIR/linux-activity.sh"

if [ ! -f "$DIR/id_lab" ]; then
    ssh-keygen -t ed25519 -N '' -f "$DIR/id_lab" -C 'cylon-lab-activity' >/dev/null
fi
chmod 600 "$DIR/id_lab"

cat > "$CRON" <<'CRONEOF'
SHELL=/bin/bash
PATH=/usr/bin:/bin:/usr/sbin:/sbin
# Block 13.7 benign baseline activity; the script self-gates to weekday 08:00-18:00.
*/20 * * * * root /opt/cylon-activity/linux-activity.sh >/dev/null 2>&1
CRONEOF
chmod 0644 "$CRON"

echo "PUBKEY:$(cat "$DIR/id_lab.pub")"
echo "installed linux activity (cron every 20 min, business-hours gated)"
