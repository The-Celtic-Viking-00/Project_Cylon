#!/bin/bash
# Phase 13.4 VULN01 (vulnerable zone): Docker with known-CVE images from vulhub. Lab only: no public IP, Vuln-SG,
# and the subnet's internet route is removed after the pulls. Container output goes to syslog (tag docker-<name>),
# which 90-cylon.conf forwards to Cylon.
#   httpd-cve-2021-41773  vulhub/httpd:2.4.49   port 8081  path traversal / RCE (CVE-2021-41773)
#   solr-log4shell        vulhub/solr:8.11.0    port 8983  Log4Shell (CVE-2021-44228)
#   jenkins-old           vulhub/jenkins:2.441  port 8082  arbitrary file read (CVE-2024-23897)
#   tomcat-manager        vulhub/tomcat:8.0     port 8083  manager app with default credentials tomcat/tomcat
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq docker.io >/dev/null
install -d /etc/docker /opt/vuln
cat > /etc/docker/daemon.json <<'J'
{ "log-driver": "syslog", "log-opts": { "syslog-address": "unixgram:///dev/log", "tag": "docker-{{.Name}}", "syslog-facility": "local4" } }
J
systemctl restart docker
cat > /opt/vuln/tomcat-users.xml <<'X'
<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users><role rolename="manager-gui"/><role rolename="manager-script"/>
<user username="tomcat" password="tomcat" roles="manager-gui,manager-script"/></tomcat-users>
X
for i in vulhub/httpd:2.4.49 vulhub/solr:8.11.0 vulhub/jenkins:2.441 vulhub/tomcat:8.0; do docker pull -q $i; done
run(){ docker rm -f $1 >/dev/null 2>&1 || true; shift; docker run -d --restart unless-stopped "$@" >/dev/null; }
run httpd-cve-2021-41773 --name httpd-cve-2021-41773 -p 8081:80 vulhub/httpd:2.4.49
run solr-log4shell --name solr-log4shell -p 8983:8983 vulhub/solr:8.11.0
run jenkins-old --name jenkins-old -p 8082:8080 vulhub/jenkins:2.441
run tomcat-manager --name tomcat-manager -p 8083:8080 -v /opt/vuln/tomcat-users.xml:/usr/local/tomcat/conf/tomcat-users.xml:ro vulhub/tomcat:8.0
sleep 20; docker ps --format '{{.Names}} {{.Status}} {{.Ports}}'
