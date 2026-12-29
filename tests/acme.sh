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
 nginx-auto-ssl start > /tmp/server.log 2>&1 &
 app=$!
 sleep 1
}
stop() { kill -QUIT "$app"; wait "$app"; }
serial() {
 openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -serial
}
trap 'cat server.log; tail -15 ca.log' EXIT
start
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
start
test "$first" = "$(serial one.test)"
test "$(grep -c 'Issued certificate serial' ca.log)" = 1
nginx-auto-ssl renew web --force
second=$(serial one.test)
test "$first" != "$second"
sed -i '/ssl: letsencrypt/a\    renew: 90%' /config/nginx-auto-ssl.yaml
for i in $(seq 1 32); do
 if [ "$(serial one.test)" != "$second" ]; then break; fi
 sleep 1
done
test "$(serial one.test)" != "$second"
test "$(serial one.test)" = "$(serial two.test)"
sed -i 's/one.test, two.test/one.test/;s/renew: 90%/renew: 10%/' /config/nginx-auto-ssl.yaml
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
stop
trap - EXIT
echo 'ACME SAN issuance, ARI, persisted restart, manual and scheduled renewal, SAN reduction OK'
