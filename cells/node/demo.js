// Node.js on NOVA (ADR-0022): exercises what Claude Code relies on — the event loop
// (timers, promises), the thread pool (async file reads, zlib), crypto (OpenSSL inside
// node), and plain JavaScript. Prints only what's the same on every correct system.
'use strict';
const fs = require('fs'), path = require('path'), zlib = require('zlib'), crypto = require('crypto'), https = require('https');
const me = fs.readFileSync(__filename, 'utf8');
console.log('node', process.version.split('.')[0], 'jitless:', process.execArgv.includes('--jitless'));
console.log('sha256 of "nova":', crypto.createHash('sha256').update('nova').digest('hex'));
console.log('this script:', me.split('\n').length, 'lines, sha256', crypto.createHash('sha256').update(me).digest('hex').slice(0, 16));
let primes = 0;
for (let n = 2; n < 20000; n++) { let p = true; for (let d = 2; d * d <= n; d++) if (n % d === 0) { p = false; break; } if (p) primes++; }
console.log('primes below 20000:', primes);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const t0 = Date.now();
  await sleep(50);
  console.log('setTimeout 50 ms:', Date.now() - t0 >= 45 ? 'waited' : 'too early');
  const again = await fs.promises.readFile(__filename, 'utf8'); // the libuv thread pool
  console.log('async read (thread pool):', again === me ? 'same bytes' : 'DIFFERENT');
  const packed = await new Promise((ok, no) => zlib.deflate(Buffer.from(me.repeat(20)), (e, b) => (e ? no(e) : ok(b))));
  const unpacked = zlib.inflateSync(packed).toString();
  console.log('zlib round trip:', unpacked === me.repeat(20) ? 'intact' : 'BROKEN', '(' + (packed.length < me.length * 2 ? 'compressed well' : 'poorly') + ')');
  const results = await Promise.all([1, 2, 3].map(async (k) => { await sleep(10 * k); return k * k; }));
  console.log('Promise.all:', JSON.stringify(results));
  // HTTPS the way Claude Code talks to its API: TLS (node's own OpenSSL), certificate and
  // name verified, over a socket NOVA allows only to the host its manifest names.
  const host = process.env.NOVA_TEST_HOST || '10.0.2.2';
  const ca = fs.readFileSync(path.join(__dirname, 'test-ca.pem'));
  const body = await new Promise((ok, no) => {
    https.get({ host, port: 18766, path: '/hello.txt', ca, servername: 'nova-test.local', checkServerIdentity: (h, c) => require('tls').checkServerIdentity('nova-test.local', c) }, (res) => {
      let b = '';
      res.on('data', (d) => (b += d));
      res.on('end', () => ok(res.statusCode + ' ' + res.socket.getProtocol() + ' ' + JSON.stringify(b)));
    }).on('error', no);
  });
  console.log('https:', body);
  const refused = await new Promise((ok) => {
    https.get({ host, port: 18766, path: '/hello.txt', servername: 'nova-test.local' }, () => ok('ACCEPTED')).on('error', (e) => ok(e.code));
  });
  console.log('https without trusting the test CA:', refused);
  console.log('done.');
})();
