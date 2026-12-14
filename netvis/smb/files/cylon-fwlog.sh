#!/bin/sh
# Cylon connection logging: logs (never blocks) each NEW inbound and outbound connection, so the kernel
# writes a firewall LOG line that rsyslog forwards to Cylon (NIX_SYSTEM, kernel_firewall). Rate-capped.
# Loopback and this host's own syslog stream to Cylon (10.0.2.60:514) are left out.
# Undo: sh /usr/local/sbin/cylon-fwlog.sh stop   (or: systemctl disable --now cylon-fwlog)
set -u
IPT=$(command -v iptables || echo /usr/sbin/iptables)
rules() {
  $IPT $1 INPUT  -m conntrack --ctstate NEW ! -i lo -m limit --limit 20/second --limit-burst 100 -j LOG --log-prefix "[CYLON-FW NEW IN] " --log-level 6
  $IPT $1 OUTPUT -m conntrack --ctstate NEW ! -o lo ! -d 10.0.2.60/32 -m limit --limit 20/second --limit-burst 100 -j LOG --log-prefix "[CYLON-FW NEW OUT] " --log-level 6
  $IPT $1 INPUT  -m conntrack --ctstate INVALID ! -i lo -m limit --limit 5/second -j LOG --log-prefix "[CYLON-FW INVALID] " --log-level 6
}
# remove any earlier copy first, so start is safe to run twice
while $IPT -C INPUT -m conntrack --ctstate NEW ! -i lo -m limit --limit 20/second --limit-burst 100 -j LOG --log-prefix "[CYLON-FW NEW IN] " --log-level 6 2>/dev/null; do rules -D 2>/dev/null; done
[ "${1:-start}" = stop ] && exit 0
rules -I
