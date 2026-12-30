import { request } from 'node:http';
import { socketPath } from './storage.js';
import { existsSync, readFileSync } from 'node:fs';

const args = process.argv.slice(2);
async function main() {
  const [command = 'start'] = args;
  if (command === 'version' || command === '--version') {
    console.log(
      'nginx-auto-ssl ' +
        JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version,
    );
    return;
  }
  if (command === 'start') {
    const { start } = await import('./application.js');
    await start();
    return;
  }
  if (command === 'check-beget') {
    if (!args[1] || args.length > 3) throw Error('Usage: nginx-auto-ssl check-beget DOMAIN [PROVIDER]');
    const { Config } = await import('./config.js');
    const { checkBeget } = await import('./beget.js');
    const yaml = '/config/nginx-auto-ssl.yaml';
    const config = new Config(existsSync(yaml) ? readFileSync(yaml, 'utf8') : '');
    const provider = config.getProvider(args[2] ?? 'beget');
    if (!provider) throw Error('Unknown DNS provider');
    console.log(await checkBeget(provider, args[1]));
    return;
  }
  if (!['health', 'status', 'test', 'reload', 'import', 'renew'].includes(command)) {
    console.log(
      'nginx-auto-ssl status [--json] | test | reload | health | import GROUP [--force] | renew [GROUP] [--force] | check-beget DOMAIN [PROVIDER] | version',
    );
    if (!['help', '--help'].includes(command)) process.exitCode = 1;
    return;
  }
  const req = request({ socketPath, path: '/', method: 'POST' }, (res) => {
    let body = '';
    res
      .setEncoding('utf8')
      .on('data', (chunk) => (body += chunk))
      .on('end', () => {
        if (res.statusCode !== 200) {
          console.error(body);
          process.exitCode = 1;
          return;
        }
        if (command === 'status' && !args.includes('--json')) console.table(JSON.parse(body));
        else console.log(body);
      });
  });
  const seconds = command === 'renew' ? 900 : ['health', 'status'].includes(command) ? 5 : 60;
  const timer = setTimeout(() => {
    req.destroy(
      Error(
        command + ' timed out after ' + seconds + 's. Check status and logs for ongoing operations.',
      ),
    );
  }, seconds * 1000);
  req.once('close', () => clearTimeout(timer));
  req.on('error', (e) => {
    console.error(e.message);
    process.exitCode = 1;
  });
  req.end(JSON.stringify(args));
}
main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
