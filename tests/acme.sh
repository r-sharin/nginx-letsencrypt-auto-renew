#!/bin/sh
# Run only in the disposable test container with loopback networking.
set -eu
cd /tmp
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
  -keyout tls.key -out tls.crt 2>/dev/null
cat > pebble.json <<'EOF'
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000","certificate":"/tmp/tls.crt","privateKey":"/tmp/tls.key","httpPort":80,"tlsPort":443,"retryAfter":{"authz":1,"order":1},"profiles":{"default":{"description":"test only","validityPeriod":120}}}}
EOF
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 /tmp/pebble -config pebble.json > ca.log 2>&1 &
export NODE_EXTRA_CA_CERTS=/tmp/tls.crt ACME_DIRECTORY_URL=https://127.0.0.1:14000/dir ACME_AGREE_TOS=true
mkdir -p /config/conf.d
cat >/config/conf.d/site.conf <<'EOF'
server {
 listen 80;
 server_name one.test two.test;
 location / {return 200 "ACME OK";}
}
server {
 listen 8443 ssl;
 server_name manual.test;
 ssl_certificate /tmp/tls.crt;
 ssl_certificate_key /tmp/tls.key;
}
EOF
cat >/config/nginx-auto-ssl.yaml <<'EOF'
groups:
  web:
    ssl: letsencrypt
    http: redirect
    https: generate
    domains: [one.test, two.test]
EOF
start() {
  "$@" start >>/tmp/server.log 2>&1 &
  app=$!
  for i in $(seq 1 20); do
    if nginx-auto-ssl health >/dev/null 2>&1; then return; fi
    kill -0 "$app"
    sleep 1
  done
  exit 1
}
stop() { kill -QUIT "$app"; wait "$app"; }
serial() {
 openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -serial
}
trap 'cat server.log; tail -15 ca.log' EXIT
if [ -n "${UPGRADE_FROM:-}" ]; then
  test "$(node /opt/previous/dist/index.js --version)" = "nginx-auto-ssl $UPGRADE_FROM"
  start node /opt/previous/dist/index.js
else
  start nginx-auto-ssl
fi
for i in $(seq 1 24); do
 if nginx-auto-ssl status --json | grep -q '"source": "letsencrypt"'; then break; fi
 sleep 1
done
nginx-auto-ssl status --json | grep -q '"source": "letsencrypt"'
first=$(serial one.test)
test "$first" = "$(serial two.test)"
test "$(wget --no-check-certificate -qO- https://one.test/)" = 'ACME OK'
grep -q 'renewalInfo' ca.log
stop
sha256sum /var/lib/nginx-auto-ssl/_acme/custom-*/account.* >account.sha256
start nginx-auto-ssl
sha256sum -c account.sha256
test "$first" = "$(serial one.test)"
test "$(grep -c 'Issued certificate serial' ca.log)" = 1
# Reject the reload after issuance. Restart must reuse the pending order result.
le=$(echo /var/lib/nginx-auto-ssl/_environments/custom-*/_groups/web/letsencrypt)
previous=$(readlink "$le/current")
mv tls.key saved.key
if nginx-auto-ssl renew web --force; then exit 1; fi
test "$(serial one.test)" = "$first"
test "$(readlink "$le/current")" = "$previous"
pending=$(readlink "$le/pending")
test "$pending" != "$previous"
stop
mv saved.key tls.key
start nginx-auto-ssl
test "$(readlink "$le/current")" = "$pending"
test ! -L "$le/pending"
test "$(grep -c 'Issued certificate serial' ca.log)" = 2
restored=$(serial one.test)
test "$first" != "$restored"
nginx-auto-ssl renew web --force
for i in $(seq 1 10); do
 if [ "$(serial one.test)" != "$restored" ]; then break; fi
 sleep 0.2
done
second=$(serial one.test)
test "$restored" != "$second"
sed -i '/ssl: letsencrypt/a\    renew: 99.99%' /config/nginx-auto-ssl.yaml
nginx-auto-ssl reload
sleep 3
test "$(serial one.test)" = "$second"
for i in $(seq 1 32); do
 if [ "$(serial one.test)" != "$second" ]; then break; fi
 sleep 1
done
test "$(serial one.test)" != "$second"
test "$(serial one.test)" = "$(serial two.test)"
sed -i 's/one.test, two.test/one.test/;s/renew: 99.99%/renew: 10%/' /config/nginx-auto-ssl.yaml
sed -i 's/one.test two.test/one.test/' /config/conf.d/site.conf
nginx-auto-ssl reload
for i in $(seq 1 16); do
 names=$(openssl s_client -connect 127.0.0.1:443 -servername one.test </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName)
 if ! echo "$names" | grep -q two.test; then break; fi
 sleep 1
done
echo "$names" | grep -q one.test
if echo "$names" | grep -q two.test; then exit 1; fi
nginx-auto-ssl health
nginx-auto-ssl status --json
sha256sum -c account.sha256
stop
trap - EXIT
echo 'ACME SAN issuance, ARI, persisted restart, manual and scheduled renewal, SAN reduction OK'
