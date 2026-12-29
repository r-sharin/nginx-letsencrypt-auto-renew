#!/bin/sh
# Disposable container, no network or mounted data.
set -eu
cd /tmp
mkdir -p /config/conf.d /var/lib/nginx-auto-ssl/_state
node -e 'const until=Date.now()+3600000; require("fs").writeFileSync("/var/lib/nginx-auto-ssl/_state/retries.json",JSON.stringify({old:{attempts:1,next_attempt:until,not_before:until,last_error:"maintenance",limit:{scope:"account"}}}))'
cat >/config/conf.d/sites.conf <<'EOF'
server {
  #@@ ssl auto
  #@@ group shared
  #@@ https generate
  #@@ http redirect
  listen 80 default_server;
  server_name one.test two.test;
  location / {return 200 "site";}
}
server {
  #@@ ssl letsencrypt
  #@@ http redirect
  listen [::1]:443 ssl;
  server_name v6.test;
  location / {return 200 "v6";}
}
server {
  #@@ ssl auto
  listen 80;
  server_name basic.test;
  auth_basic "Private";
  auth_basic_user_file /tmp/users;
  location / {root /tmp;}
}
server {
  #@@ ssl letsencrypt
  listen 80;
  server_name acl.test;
  allow 192.0.2.1;
  deny all;
  location / {root /tmp;}
}
server {
  #@@ ssl auto
  listen 80;
  server_name subrequest.test;
  auth_request /private;
  location = /private { internal; return 403; }
  location / {root /tmp;}
}
EOF
echo protected >/tmp/site
nginx-auto-ssl start >app.log 2>&1 &
app=$!
trap 'cat app.log' EXIT
for i in $(seq 1 40); do
  if nginx-auto-ssl health >/dev/null 2>&1; then break; fi
  kill -0 "$app"
  sleep 1
done
nginx-auto-ssl health
echo token >/run/nginx-auto-ssl/webroot/.well-known/acme-challenge/demo
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import {get} from 'node:http';
function request(name,path,host='127.0.0.1') {
  return new Promise((resolve,reject)=>{
    get({host,path,headers:{Host:name},agent:false},res=>{
      let body='';
      res.on('data',data=>body+=data).on('end',()=>resolve({code:res.statusCode,location:res.headers.location,body}));
    }).on('error',reject);
  });
}
const prefix='/.well-known/acme-challenge/';
for(const [name,code] of [['basic.test',401],['acl.test',403],['subrequest.test',403]]){
  assert.equal((await request(name,'/site')).code,code,name);
  assert.equal((await request(name,prefix+'demo')).body,'token\n',name);
  assert.equal((await request(name,prefix+'missing')).code,404,name);
}
for (const name of ['one.test','two.test','v6.test']){
  const address=name==='v6.test'?'::1':'127.0.0.1';
  const reply=await request(name,'/path?q=1',address);
  assert.equal(reply.code,308);
  assert.equal(reply.location,'https://'+name+'/path?q=1');
  assert.equal((await request(name,prefix+'demo',address)).body,'token\n');
  const unknown=await request('unknown.test','/',address);
  assert.equal(unknown.code,404);
  assert.equal(unknown.location,undefined);
}
JS
nginx-auto-ssl status --json >status.json
node -e 'const a=require("./status.json"); if(a.length!==5 || !a.every(x=>x.status==="retrying" && x.wait_reason==="retry_after_account" && x.retry_after && x.last_error==="maintenance")) process.exit(1)'
if nginx-auto-ssl renew shared --force; then exit 1; fi
if nginx-auto-ssl renew missing; then exit 1; fi
nginx-auto-ssl test
kill -QUIT "$app"
wait "$app"
# A stalled control socket must not leave the CLI waiting forever.
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { once } from 'node:events';
import { rmSync } from 'node:fs';
const socket='/run/nginx-auto-ssl/control.sock';
rmSync(socket,{force:true});
const server=createServer(()=>{});
server.listen(socket);
await once(server,'listening');
try {
  await assert.rejects(promisify(execFile)('nginx-auto-ssl',['status'],{timeout:20000}),
    err=>err.code===1 && /timed out/.test(err.stderr));
} finally {
  server.close();
}
JS
trap - EXIT
echo 'Protected sites, HTTP-01, IPv6, redirect aliases, unknown host and control API OK'
