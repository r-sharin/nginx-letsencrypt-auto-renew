#!/bin/sh
set -eu
mkdir -p /config/conf.d /config/stream.d /certificates/external
cd /tmp
cat >/config/conf.d/sites.conf <<'EOF'
server {
    #@@ ssl self-signed
    #@@ http redirect
    #@@ https generate
    listen 80;
    server_name first.test second.test;
    location / {return 200 "hello";}
}
server {
    listen 443 ssl;
    server_name third.test;
    return 200;
}
EOF
echo 'groups: {external: {ssl: external, domains: [third.test]}}' > /config/nginx-auto-ssl.yaml
echo 'server { listen 9000 udp reuseport; proxy_pass 127.0.0.1:9001; }' >/config/stream.d/test.conf
generate() {
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -subj /CN=third.test -addext subjectAltName=DNS:third.test -days 10 \
  -keyout /certificates/external/privkey.pem -out /certificates/external/fullchain.pem 2>/dev/null
}
serial() {
 openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -serial
}
generate
nginx-auto-ssl start >app.log 2>&1 &
app=$!
trap 'cat app.log' EXIT
for i in $(seq 1 45); do
 if [ -S /run/nginx-auto-ssl/control.sock ]; then break; fi
 kill -0 "$app" || exit 1
 sleep 1
done
nginx-auto-ssl health
nginx-auto-ssl test
test "$(serial first.test)" != "$(serial second.test)"
old=$(serial third.test)
generate
nginx-auto-ssl import external
test "$old" != "$(serial third.test)"
new=$(serial third.test)
echo BAD > /certificates/external/privkey.pem
if nginx-auto-ssl import external; then exit 1; fi
test "$new" = "$(serial third.test)"
echo 'invalid_directive;' >/config/conf.d/broken.conf
if nginx-auto-ssl reload; then exit 1; fi
nginx-auto-ssl health
test "$new" = "$(serial third.test)"
echo 'server { listen 8081; return 200 "watcher"; }' >/config/conf.d/broken.conf
for i in $(seq 1 12); do
 if wget -qO- http://127.0.0.1:8081/ 2>/dev/null | grep -q watcher; then break; fi
 sleep 1
done
test "$(wget -qO- http://127.0.0.1:8081/)" = watcher
node -e 'require("http").get("http://127.0.0.1/a?b=1",{agent:false,headers:{Host:"first.test"}},r=>{r.resume(); if(r.statusCode!==308||r.headers.location!=="https://first.test/a?b=1")process.exit(1)})'
nginx-auto-ssl status --json
kill -QUIT "$app"
wait "$app"
echo invalid_directive\; > /config/conf.d/broken.conf
nginx-auto-ssl start >>app.log 2>&1 &
app=$!
for i in $(seq 1 45); do
 if nginx-auto-ssl health 2>/dev/null; then break; fi
 kill -0 "$app" || exit 1
 sleep 1
done
test "$(wget -qO- http://127.0.0.1:8081/)" = watcher
grep -q 'Restored last known good' app.log
kill -QUIT "$app"
wait "$app"
trap - EXIT
echo 'SNI, import, rollback, hot reload, redirects, shutdown OK'
