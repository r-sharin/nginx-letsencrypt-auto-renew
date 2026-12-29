import { request } from 'node:http';
import { socketPath } from './storage.js';
import { readFileSync } from 'node:fs';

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
  if (!['health', 'status', 'test', 'reload', 'import', 'renew'].includes(command)) {
    console.log(
      'nginx-auto-ssl status [--json] | test | reload | health | import GROUP [--force] | renew [GROUP] [--force] | version',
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
