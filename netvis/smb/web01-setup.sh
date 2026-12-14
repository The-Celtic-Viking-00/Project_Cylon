#!/bin/bash
# Phase 13.4 WEB01 (DMZ): nginx intranet for the made-up company Fabrikam, plus one small app (a staff directory
# search, Python stdlib, behind nginx at /directory/). Access and error logs go to Cylon through rsyslog imfile
# (program nginx-access / nginx-error). All content is fictional.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq nginx python3 >/dev/null
install -d -m 0755 /var/www/intranet /opt/fabrikam-directory
cat > /var/www/intranet/index.html <<'HTML'
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Fabrikam Intranet</title></head><body>
<h1>Fabrikam intranet</h1><p>Fictional company for the Cylon lab. Nothing here is real.</p>
<ul><li><a href="/directory/">Staff directory</a></li><li><a href="/policies.html">IT policies</a></li>
<li>File shares: P: (Public) and S: (your department) on FS01</li><li>Helpdesk: ext. 0142 (555-0142)</li></ul>
</body></html>
HTML
cat > /var/www/intranet/policies.html <<'HTML'
<!DOCTYPE html><html><head><meta charset="utf-8"><title>IT policies</title></head><body>
<h1>IT policies (Fabrikam, fictional)</h1><p>Lock your screen. Report phishing to the helpdesk. Passwords: 14 characters.</p>
</body></html>
HTML
cat > /opt/fabrikam-directory/app.py <<'PY'
# Fabrikam staff directory (fictional data). Searches by name; the query is matched as plain text.
import html, json, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
STAFF = [("Carol Lee","IT Manager","IT","555-0110"),("Melissa Sanchez","Systems Administrator","IT","555-0111"),
         ("David Campbell","Chief Financial Officer","Executive","555-0102"),("Nancy White","HR Manager","HR","555-0120"),
         ("Joseph Clark","Sales Director","Sales","555-0130"),("Helen Novak","Engineering Manager","Engineering","555-0150"),
         ("Gary Fischer","Operations Manager","Operations","555-0160"),("Emily Rivera","Marketing Manager","Marketing","555-0170")]
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query).get("q", [""])[0].lower()
        rows = [s for s in STAFF if q in s[0].lower()] if q else STAFF
        if u.path.endswith("/api"):
            body = json.dumps([dict(zip(("name","title","dept","phone"), r)) for r in rows]).encode(); ct = "application/json"
        else:
            body = ("<h1>Staff directory (fictional)</h1><form><input name=q value=\"%s\"><button>Search</button></form><ul>%s</ul>"
                    % (html.escape(q), "".join("<li>%s, %s, %s, %s</li>" % tuple(map(html.escape, r)) for r in rows))).encode(); ct = "text/html"
        self.send_response(200); self.send_header("Content-Type", ct); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(("127.0.0.1", 8081), H).serve_forever()
PY
cat > /etc/systemd/system/fabrikam-directory.service <<'UNIT'
[Unit]
Description=Fabrikam staff directory (lab app)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/fabrikam-directory/app.py
DynamicUser=yes
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/nginx/sites-available/intranet <<'NG'
server {
    listen 80 default_server;
    server_name intranet.lab.local web01.lab.local _;
    root /var/www/intranet;
    location /directory/ { proxy_pass http://127.0.0.1:8081/; proxy_set_header X-Forwarded-For $remote_addr; }
}
NG
rm -f /etc/nginx/sites-enabled/default; ln -sf /etc/nginx/sites-available/intranet /etc/nginx/sites-enabled/intranet
cat > /etc/rsyslog.d/45-cylon-nginx.conf <<'RS'
module(load="imfile")
input(type="imfile" File="/var/log/nginx/access.log" Tag="nginx-access" Facility="local5" Severity="info")
input(type="imfile" File="/var/log/nginx/error.log" Tag="nginx-error" Facility="local5" Severity="err")
RS
systemctl daemon-reload; systemctl enable --now fabrikam-directory; nginx -t; systemctl restart nginx rsyslog
curl -s -o /dev/null -w 'intranet %{http_code}\n' http://127.0.0.1/; curl -s -o /dev/null -w 'directory %{http_code}\n' 'http://127.0.0.1/directory/?q=lee'
