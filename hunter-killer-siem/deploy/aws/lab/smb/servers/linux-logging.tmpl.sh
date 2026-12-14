#!/bin/bash
# Phase 13.4: Cylon logging on a new Ubuntu host (WEB01, VULN01), same as LNX01: rsyslog relay to CYLON01:514,
# auditd (execve + identity watches) to syslog local6, cylon-fwlog iptables LOG rules. Backups *.bak-<UTC>.
set -euo pipefail
T=$(date -u +%Y%m%dT%H%M%SZ)
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq auditd audispd-plugins rsyslog iptables >/dev/null
put(){ [ -f "$2" ] && cp -p "$2" "$2.bak-$T"; echo "$1" | base64 -d > "$2"; chmod "$3" "$2"; }
put __90__ /etc/rsyslog.d/90-cylon.conf 0644
put __40__ /etc/rsyslog.d/40-cylon-audit.conf 0644
put __RULES__ /etc/audit/rules.d/lab-exec.rules 0640
put __FWSH__ /usr/local/sbin/cylon-fwlog.sh 0755
put __FWSVC__ /etc/systemd/system/cylon-fwlog.service 0644
sc=/etc/audit/plugins.d/syslog.conf; cp -p $sc $sc.bak-$T
sed -i -e 's/^active = .*/active = yes/' -e 's/^args = .*/args = LOG_INFO LOG_LOCAL6/' $sc
augenrules --load >/dev/null || true
systemctl restart auditd || service auditd restart
systemctl daemon-reload; systemctl enable --now cylon-fwlog
rsyslogd -N1 2>&1 | tail -1
systemctl restart rsyslog
logger -t cylon-setup "Cylon logging installed on $(hostname) at $T"
echo "done $(hostname) $T"; auditctl -l | wc -l; systemctl is-active rsyslog auditd cylon-fwlog
