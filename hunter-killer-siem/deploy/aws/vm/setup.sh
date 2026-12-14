#!/bin/bash
# Cylon VM setup (CYLON01-SIEM, Ubuntu 24.04 arm64). Safe to run again. Run as root from this
# folder (vm/). The code comes from a `git archive` tarball in S3 that the VM's role can read:
#   git archive --format=tar.gz -o cylon.tar.gz HEAD; upload it; set CYLON_TARBALL to its s3:// URL.
set -euxo pipefail
CYLON_TARBALL=${CYLON_TARBALL:?set CYLON_TARBALL to the s3:// URL of a git archive of this repo}
AWS_REGION=${AWS_REGION:-us-east-2}
export DEBIAN_FRONTEND=noninteractive
KIT=$(cd "$(dirname "$0")" && pwd)
apt-get update -q
apt-get install -y -q python3.12-venv rsyslog unzip curl
if ! command -v aws >/dev/null; then
  curl -sSL https://awscli.amazonaws.com/awscli-exe-linux-aarch64.zip -o /tmp/awscli.zip
  rm -rf /tmp/aws && unzip -q /tmp/awscli.zip -d /tmp && /tmp/aws/install --update
fi
id cylon >/dev/null 2>&1 || useradd --system --home-dir /opt/cylon --shell /usr/sbin/nologin cylon
usermod -aG cylon syslog
install -d -o cylon -g cylon -m 0750 /var/lib/cylon /var/lib/cylon/{archive,rejected,backups,db,mirror,state,geoip}
install -d -o cylon -g cylon -m 0750 /var/lib/cylon/inbox /var/lib/cylon/inbox/{NIX_SYSTEM,AWS_CLOUDTRAIL,AWS_VPC_FLOW,AWS_ROUTE_53,WINEVTLOG,WINDOWS_FIREWALL,SURICATA_EVE,BRO_JSON,VELOCIRAPTOR,AUDITD,WAZUH,GUARDDUTY}
install -d -o syslog -g cylon -m 0750 /var/lib/cylon/staging
install -d -o syslog -g cylon -m 2770 /var/lib/cylon/staging/WINEVTLOG /var/lib/cylon/staging/WINDOWS_FIREWALL
# the code
install -d -o root -g root -m 0755 /opt/cylon
rm -rf /opt/cylon/app.new && mkdir /opt/cylon/app.new
aws s3 cp --only-show-errors "$CYLON_TARBALL" /tmp/cylon.tar.gz --region "$AWS_REGION"
tar -xzf /tmp/cylon.tar.gz -C /opt/cylon/app.new
rm -rf /opt/cylon/app && mv /opt/cylon/app.new /opt/cylon/app
[ -x /opt/cylon/venv/bin/python ] || python3.12 -m venv /opt/cylon/venv
/opt/cylon/venv/bin/pip install -q --upgrade pip
/opt/cylon/venv/bin/pip install -q -e /opt/cylon/app
chown -R root:root /opt/cylon
# GeoIP (DB-IP Lite, CC BY 4.0), monthly helper from the repo
if [ ! -s /var/lib/cylon/geoip/dbip-city-lite.mmdb ]; then
  sudo -u cylon /opt/cylon/venv/bin/python /opt/cylon/app/scripts/get_geoip.py --dest /var/lib/cylon/geoip || echo "GeoIP download failed; continuing without it"
fi
install -d -m 0755 /etc/cylon
install -m 0644 "$KIT/cylon.env" /etc/cylon/cylon.env
if [ -s /var/lib/cylon/geoip/dbip-city-lite.mmdb ]; then
  echo "HK_GEOIP_DB=/var/lib/cylon/geoip/dbip-city-lite.mmdb" >> /etc/cylon/cylon.env
  echo "HK_ASN_DB=/var/lib/cylon/geoip/dbip-asn-lite.mmdb" >> /etc/cylon/cylon.env
fi
chmod 0644 /etc/cylon/cylon.env
install -m 0755 "$KIT/feeder.sh" /opt/cylon/feeder.sh
install -m 0644 "$KIT/cylon.service" "$KIT/cylon-feeder.service" "$KIT/cylon-feeder.timer" /etc/systemd/system/
# rsyslog: big messages (Windows events) must be allowed before any input loads
grep -q 'maxMessageSize="64k"' /etc/rsyslog.conf || sed -i '1i global(maxMessageSize="64k")' /etc/rsyslog.conf
install -m 0644 "$KIT/10-cylon.conf" /etc/rsyslog.d/10-cylon.conf
if [ -f /etc/apparmor.d/usr.sbin.rsyslogd ]; then
  install -d /etc/apparmor.d/local
  grep -q cylon /etc/apparmor.d/local/usr.sbin.rsyslogd 2>/dev/null || grep -v '^#' "$KIT/apparmor-local-usr.sbin.rsyslogd" >> /etc/apparmor.d/local/usr.sbin.rsyslogd
  apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd || true
fi
rsyslogd -N1
systemctl daemon-reload
systemctl enable --now cylon.service
systemctl restart rsyslog
systemctl enable --now cylon-feeder.timer
sleep 15
systemctl is-active cylon rsyslog cylon-feeder.timer
curl -s -o /dev/null -w 'health %{http_code}\n' http://127.0.0.1:8000/health
ss -lntup | grep -E ':(514|5514|5515|8000)\b'
