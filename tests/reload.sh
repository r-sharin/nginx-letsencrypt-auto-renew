#!/bin/sh
# Run in an isolated disposable container, with no mounted state.
set -eu
cd /tmp
mkdir -p /config/conf.d /certificates/web
log=/tmp/reload.log
group=/var/lib/nginx-auto-ssl/_groups/web
backup=/var/lib/nginx-auto-ssl/_config/last-known-good
trap 'cat "$log"' EXIT
start() {
  nginx-auto-ssl start >>"$log" 2>&1 &
  app=$!
  for i in $(seq 1 45); do
    if nginx-auto-ssl health >/dev/null 2>&1; then return; fi
    kill -0 "$app"
    sleep 1
  done
  exit 1
}
stop() { kill -QUIT "$app"; wait "$app"; }
chain() {
  openssl s_client -connect 127.0.0.1:443 -servername "$1" -showcerts </dev/null 2>/dev/null
}
serial() { chain "$1" | openssl x509 -noout -serial; }
issue() {
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
    -subj "/CN=$1" -keyout "$2/privkey.pem" -out site.csr 2>/dev/null
  echo "subjectAltName=DNS:$1" >san.conf
  openssl x509 -req -in site.csr -CA ca.pem -CAkey ca.key -days 10 \
    -extfile san.conf -out "$2/fullchain.pem"
}
site() {
  echo "groups: {web: {ssl: external, domains: [$1]}}" >/config/nginx-auto-ssl.yaml
  echo "server {listen 443 ssl; server_name $1; return 200;}" >/config/conf.d/web.conf
  issue "$1" /certificates/web
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -subj /CN=Issuer -days 90 -addext basicConstraints=critical,CA:TRUE \
  -keyout ca.key -out ca.pem 2>/dev/null
site old.test
mkdir /tmp/manual
issue manual.test /tmp/manual
cat >/config/conf.d/manual.conf <<'EOF'
server {
  listen 443 ssl;
  server_name manual.test;
  ssl_certificate /tmp/manual/fullchain.pem;
  ssl_certificate_key /tmp/manual/privkey.pem;
}
EOF
start
old=$(serial old.test)
test "$(chain old.test | grep -c 'BEGIN CERTIFICATE')" = 1
cat ca.pem >>/certificates/web/fullchain.pem
nginx-auto-ssl import web --force
test "$(chain old.test | grep -c 'BEGIN CERTIFICATE')" = 2
test "$(serial old.test)" = "$old"
target=$(readlink "$group/external/current")
nginx-auto-ssl import web
test "$(readlink "$group/external/current")" = "$target"

# Rotate a manual pair outside the standard configuration and import roots.
issue manual.test /tmp/manual
expected=$(openssl x509 -in /tmp/manual/fullchain.pem -noout -serial)
for i in $(seq 1 20); do
  if [ "$(serial manual.test)" = "$expected" ]; then break; fi
  sleep 1
done
test "$(serial manual.test)" = "$expected"

# A rejected import or reload must not change the stored source, even on restart.
echo 'invalid_directive;' >/config/conf.d/broken.conf
site new.test
if nginx-auto-ssl import web --force; then exit 1; fi
if nginx-auto-ssl reload; then exit 1; fi
test "$(readlink "$group/external/current")" = "$target"
test "$(serial old.test)" = "$old"
test "$(ls -1 "$group/external/versions" | wc -l)" -eq 2
stop
start
grep -q 'Restored last known good' "$log"
test "$(serial old.test)" = "$old"
test "$(readlink "$group/external/current")" = "$target"
stop

# nginx -t accepts a port which the master cannot bind during reload.
echo '{}' >/config/nginx-auto-ssl.yaml
echo 'events {} stream {server {listen 9100; proxy_pass 127.0.0.1:9200;}}' >/config/nginx.conf
start
nginx-auto-ssl reload
node -e 'require("net").createServer().listen(9101,"0.0.0.0",()=>require("fs").writeFileSync("ready",""))' &
blocker=$!
for i in $(seq 1 15); do
  if [ -f ready ]; then break; fi
  sleep 1
done
test -f ready
sed -i 's/9100/9101/' /config/nginx.conf
if nginx-auto-ssl reload; then exit 1; fi
nginx-auto-ssl health
grep -q 'listen 9100;' "$backup/nginx.conf"
grep -q '9100' "$backup/sources.json"
stop
kill "$blocker"
trap - EXIT
echo 'Chain update, manual PEM watcher, rejected SAN change, restart and stream reload OK'
