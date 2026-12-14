#!/bin/bash
# Suricata IDS (host sensor) for a Cylon lab VM: ET Open rules, eve.json shipped to Cylon over syslog
# (tag suricata-eve, stats left out) and read by the local Wazuh agent (Suricata alerts -> WAZUH).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
TS=$(date -u +%Y%m%dT%H%M%SZ)
IF=$(ip route show default | awk '{print $5; exit}')
apt-get update -q >/dev/null 2>&1 || true  # a broken third-party repo (Wazuh 4.9: 403) must not stop the install
apt-get install -y -q suricata jq >/dev/null
Y=/etc/suricata/suricata.yaml; cp -p $Y $Y.bak-$TS
suricata-update -q >/dev/null 2>&1 || suricata-update
python3 - "$Y" "$IF" <<'PY'
import re, sys
p, iface = sys.argv[1], sys.argv[2]
s = open(p).read()
s = re.sub(r'(?m)^(\s*- interface: )eth0\b', r'\g<1>' + iface, s)
s = re.sub(r'(?m)^default-rule-path: .*$', 'default-rule-path: /var/lib/suricata/rules', s)
s = re.sub(r'(?m)^rule-files:\n(?:\s+- .*\n|\s*#.*\n)+', 'rule-files:\n  - suricata.rules\n', s, count=1)
s = re.sub(r'(?m)^(\s*community-id: )false', r'\1true', s)
s = re.sub(r'(?m)^(\s*profile: )medium', r'\1low', s)
# the lab's corp subnet is home; the attacker subnet 10.0.1.0/24 counts as external, so ET SCAN rules fire
s = re.sub(r'(?m)^(\s*HOME_NET: )"\[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\]"', r'\1"[10.0.2.0/24]"', s)
open(p, 'w').write(s)
PY
[ -f /etc/default/suricata ] && sed -i "s/^IFACE=.*/IFACE=$IF/" /etc/default/suricata
suricata -T -c $Y >/tmp/suricata-test.log 2>&1 || { tail -20 /tmp/suricata-test.log; exit 1; }
systemctl enable -q suricata; systemctl restart suricata
sleep 20; chmod 0755 /var/log/suricata; chmod 0644 /var/log/suricata/eve.json
grep -q 'create 644' /etc/logrotate.d/suricata 2>/dev/null || sed -i 's/^\(\s*\)create\b.*/\1create 644 root root/' /etc/logrotate.d/suricata 2>/dev/null || true
# rsyslog: big messages, and eve.json straight to Cylon
grep -q '^global(maxMessageSize' /etc/rsyslog.conf || { cp -p /etc/rsyslog.conf /etc/rsyslog.conf.bak-$TS; sed -i '1i global(maxMessageSize="64k")' /etc/rsyslog.conf; }
LOADIMFILE='module(load="imfile")'
grep -rqs 'load="imfile"' /etc/rsyslog.conf /etc/rsyslog.d/ && LOADIMFILE=''
cat > /etc/rsyslog.d/41-cylon-suricata.conf <<RS
# Suricata eve.json to Cylon (CYLON01, 10.0.2.60:514), one JSON event per message; stats events left out.
$LOADIMFILE
input(type="imfile" File="/var/log/suricata/eve.json" Tag="suricata-eve" Severity="info" Facility="local5" ruleset="cylon_suricata")
ruleset(name="cylon_suricata") {
  if (\$msg contains "\"event_type\":\"stats\"") then stop
  action(type="omfwd" target="10.0.2.60" port="514" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format"
         queue.type="LinkedList" queue.filename="cylon_suricata" queue.maxDiskSpace="200m" queue.saveOnShutdown="on"
         action.resumeRetryCount="-1" action.resumeInterval="10")
}
RS
rsyslogd -N1 2>&1 | grep -i error && exit 1 || true
systemctl restart rsyslog
# Wazuh agent: read eve.json (Wazuh's Suricata rules raise IDS alerts)
O=/var/ossec/etc/ossec.conf
if [ -f /var/ossec/bin/wazuh-agentd ] && ! grep -q '/var/log/suricata/eve.json' $O; then
  cp -p $O $O.bak-$TS
  printf '<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/suricata/eve.json</location>\n  </localfile>\n</ossec_config>\n' >> $O
  systemctl restart wazuh-agent
fi
echo "host=$(hostname) iface=$IF suricata=$(systemctl is-active suricata) rules=$(grep -c '^alert' /var/lib/suricata/rules/suricata.rules) memavail_mb=$(free -m | awk '/Mem:/{print $7}') rss_mb=$(ps -C Suricata-Main,suricata -o rss= | awk '{s+=$1} END{print int(s/1024)}') eve_lines=$(wc -l < /var/log/suricata/eve.json)"
jq -c 'select(.event_type!="stats") | .event_type' /var/log/suricata/eve.json | sort | uniq -c | head
