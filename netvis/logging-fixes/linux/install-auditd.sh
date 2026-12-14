#!/bin/bash
# Cylon: auditd on SIEM01 and CYLON01, same rules and syslog plugin as ATK01/LNX01/KALI01 (2026-12-13).
# Usage: install-auditd.sh <b64 of lab-exec.rules> <b64 of 40-cylon-audit.conf for this host>
set -euo pipefail
TS=$(date -u +%Y%m%dT%H%M%SZ)
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null 2>&1 || true
apt-get install -y -q auditd audispd-plugins >/dev/null
echo "$1" | base64 -d > /etc/audit/rules.d/lab-exec.rules
chmod 0640 /etc/audit/rules.d/lab-exec.rules
P=/etc/audit/plugins.d/syslog.conf
cp -a $P $P.bak-$TS
sed -i -E 's/^active *=.*/active = yes/; s/^args *=.*/args = LOG_INFO LOG_LOCAL6/' $P
grep -q '^args' $P || echo 'args = LOG_INFO LOG_LOCAL6' >> $P
R=/etc/rsyslog.d/40-cylon-audit.conf
[ -f $R ] && cp -a $R $R.bak-$TS
echo "$2" | base64 -d > $R
rsyslogd -N1 2>&1 | tail -2
augenrules --load >/dev/null
systemctl enable auditd >/dev/null 2>&1 || true
service auditd restart  # systemctl refuses a manual auditd restart (RefuseManualStop)
systemctl restart rsyslog
sleep 3
echo "ts=$TS host=$(hostname)"; dpkg -l auditd audispd-plugins | grep ^ii | awk '{print $2, $3}'
auditctl -l; auditctl -s | grep -E 'enabled|lost|backlog '
grep -E '^(active|args)' $P
systemctl is-active auditd rsyslog
