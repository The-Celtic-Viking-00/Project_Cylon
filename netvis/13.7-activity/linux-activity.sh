#!/usr/bin/env bash
# linux-activity.sh  (Block 13.7 - benign baseline activity on a Linux lab host)
# Invoked by cron; self-gates to weekday business hours in the host's local time, so a host that
# lab-down has stopped is dormant and a host lab-up starts begins acting. Lab only; targets are
# lab hosts by IP (no dependence on the Linux resolver knowing lab.local). All best-effort.
set -u

dow=$(date +%u)                       # 1=Mon .. 7=Sun
hour=$((10#$(date +%H)))              # base-10 (avoid octal for 08/09)
[ "$dow" -ge 6 ] && exit 0            # weekend
[ "$hour" -lt 8 ]  && exit 0          # before 08:00
[ "$hour" -ge 18 ] && exit 0          # 18:00 or later
sleep $(( RANDOM % 60 ))              # jitter

WEB=http://10.0.4.10/                 # WEB01 intranet
VULN=http://10.0.5.10/                # VULN01 web port (may be filtered - attempt is the point)
SIEM=10.0.2.50                        # SIEM01
KEY=/opt/cylon-activity/id_lab

# 1) light intranet web browsing
for _ in 1 2 3; do
    curl -s -m 8 -o /dev/null "$WEB" || true
    sleep $(( RANDOM % 5 ))
done

# 2) a reach at the vulnerable-zone web port (likely blocked by the zone firewall; the
#    connection attempt is still representative background noise)
curl -s -m 5 -o /dev/null "$VULN" || true

# 3) an admin SSH between hosts (key-based, benign command)
if [ -f "$KEY" ]; then
    ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=6 \
        -i "$KEY" ubuntu@"$SIEM" 'uptime' >/dev/null 2>&1 || true
fi

exit 0
