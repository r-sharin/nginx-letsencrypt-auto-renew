#!/bin/sh
set -eu
cd /tmp
cat >mock.mjs <<'EOF'
# MOCK
EOF
node /tmp/mock.mjs &
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
  -keyout tls.key -out tls.crt 2>/dev/null
cat > pebble.json <<'EOF'
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000","certificate":"/tmp/tls.crt","privateKey":"/tmp/tls.key","httpPort":80,"tlsPort":443,"retryAfter":{"authz":1,"order":1}}}
EOF
PEBBLE_AUTHZREUSE=0 PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 /tmp/pebble -dnsserver 127.0.0.1:8053 -config pebble.json > ca.log 2>&1 &
export NODE_EXTRA_CA_CERTS=/tmp/tls.crt ACME_DIRECTORY_URL=https://127.0.0.1:14000/dir ACME_AGREE_TOS=true
export BEGET_LOGIN=tester
echo private-api-value > /tmp/secret
mkdir -p /config/conf.d
cat >/config/conf.d/site.conf <<'EOF'
server {
 listen 443 ssl;
 server_name example.test *.example.test;
 location / {return 200 "DNS OK";}
}
EOF
cat >/config/nginx-auto-ssl.yaml <<'EOF'
dns_providers:
  beget:
    login: ${BEGET_LOGIN}
    password_file: /tmp/secret
    propagation_interval: 2s
groups:
  wildcard:
    ssl: letsencrypt
    challenge: dns-01
    dns_provider: beget
    domains: [example.test, "*.example.test"]
EOF
start() {
  node --import /tmp/mock.mjs /opt/nginx-auto-ssl/dist/index.js start >>server.log 2>&1 &
  app=$!
  for i in $(seq 1 15); do
    if nginx-auto-ssl health >/dev/null 2>&1; then return; fi
    kill -0 "$app"
    sleep 1
  done
  exit 1
}
stop() { kill -QUIT "$app"; wait "$app"; }
wait_for() {
  for i in $(seq 1 24); do
    nginx-auto-ssl status --json > status.json
    if node -e 'process.exit(require("./status.json").some(x=>x.group===process.argv[1] && x.status===process.argv[2])?0:1)' "$1" "$2"; then return; fi
    sleep 1
  done
  exit 1
}
trap 'cat server.log status.json zone.json; tail -30 ca.log' EXIT
if node --import /tmp/mock.mjs /opt/nginx-auto-ssl/dist/index.js check-beget example.test >check.log 2>&1; then exit 1; fi
grep -q METHOD_FAILED check.log
test ! -e created
start
wait_for wildcard waiting_dns
grep -q '"dns_provider": "beget"' status.json
if grep -q 'listen 80;' /run/nginx-auto-ssl/nginx.conf; then exit 1; fi
cat >>/config/conf.d/site.conf <<'EOF'
server {
 #@@ ssl letsencrypt
 listen 443 ssl;
 server_name one.test;
 location / {return 200 "HTTP OK";}
}
EOF
timeout 10 nginx-auto-ssl reload
wait_for one.test valid
wait_for wildcard waiting_dns
test "$(cat writes)" = 3
test "$(cat created)" = 42
node --import /tmp/mock.mjs /opt/nginx-auto-ssl/dist/index.js check-beget '*.example.test' | grep -q 'OK'
sha256sum /var/lib/nginx-auto-ssl/_environments/custom-*/_state/orders/wildcard.json >order.sha256
stop
start
wait_for wildcard waiting_dns
sha256sum -c order.sha256
test "$(cat writes)" = 3
touch visible
wait_for wildcard valid
for name in example.test foo.example.test; do
 openssl s_client -connect 127.0.0.1:443 -servername "$name" </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName > san
 grep -Fq 'DNS:*.example.test' san
 grep -Fq 'DNS:example.test' san
done
test "$(cat writes)" = "$(printf '3\n1')"
grep -q 'keep-me' zone.json
sed -i '/challenge: dns-01/a\    http: redirect' /config/nginx-auto-ssl.yaml
nginx-auto-ssl reload
node --input-type=module <<'EOF'
import assert from 'node:assert/strict';
import { get } from 'node:http';
for (const host of ['foo.example.test','foo.bar.example.test']) {
  const response = await new Promise((resolve,reject) =>
    get('http://127.0.0.1/path', {headers:{Host:host}},resolve).on('error',reject));
  assert.equal(response.statusCode,host.startsWith('foo.bar.')?404:308);
  if(response.statusCode===308) assert.equal(response.headers.location,'https://foo.example.test/path');
  response.resume();
}
EOF
nginx-auto-ssl renew wildcard --force
wait_for wildcard waiting_dns
wait_for wildcard valid
test "$(cat writes)" = "$(printf '3\n1\n3\n1')"
if grep -r -q 'private-api-value' /var/lib/nginx-auto-ssl server.log status.json; then exit 1; fi
stop
trap - EXIT
echo 'Beget DNS-01, automatic subdomain, two TXT values, concurrent HTTP-01, restart, wildcard SAN and cleanup OK'
