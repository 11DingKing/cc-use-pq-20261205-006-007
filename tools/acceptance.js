import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exchange } from '../lib/channel/client.js';
import { certificateFingerprint } from '../lib/control/trust.js';
import { createRelay } from '../lib/relay.js';
import { seal } from '../lib/sealed/capsule.js';
import { localCertificates } from './local-certificates.js';

const root = mkdtempSync(join(tmpdir(), 'clinic-relay-acceptance-'));
const db = join(root, 'relay.sqlite');
const certs = localCertificates(root, { extended: true });
const keys = generateKeyPairSync('x25519');
const openingKey = join(root, 'opening.key');
writeFileSync(openingKey, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const operation = () => randomBytes(16).toString('hex');
const report = Buffer.from('synthetic report bytes for relay acceptance');
const outfile = join(root, 'received.bin');
const journal = join(root, 'local.sqlite');
let child;
let address;

function configure(work) {
  const handle = createRelay({ database: db });
  try {
    return work(handle.admin);
  } finally {
    handle.close();
  }
}

function addPeers() {
  return configure((admin) => {
    admin.enrol({ operator: 'lab', institution: 'lab-center', role: 'sender',
      fingerprint: certificateFingerprint(certs.sender.cert) });
    admin.enrol({ operator: 'board', institution: 'review-center', role: 'recipient',
      fingerprint: certificateFingerprint(certs.receiver.cert) });    return admin.create({ route: 'panel-transfer', sender: 'lab', recipient: 'board', purpose: 'review',
      sealingKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      maxLifetimeMs: 120_000, enabled: true,
      sizeProtection: { buckets: 4, required: true, enabled: true } });
  });
}

function tlsArgs(files) {
  return ['--cert', files.cert, '--key', files.key, '--ca', files.ca];
}

async function start(port) {
  child = spawn(process.execPath, ['bin/relay.js', 'serve', '--database', db, '--port', String(port),
    ...tlsArgs(certs.server.paths)], { stdio: ['ignore', 'pipe', 'inherit'] });
  const starting = child;
  address = await new Promise((resolve, reject) => {
    let text = '';
    const timeout = setTimeout(() => reject(new Error('Relay did not start in 5 seconds')), 5000);
    starting.once('error', reject);
    starting.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Relay stopped during startup (${code})`));
    });
    starting.stdout.on('data', (chunk) => {
      text += chunk;
      const endpoint = /"address": "(https:\/\/127\.0\.0\.1:[0-9]+)"/.exec(text)?.[1];
      if (endpoint) {
        clearTimeout(timeout);
        resolve(endpoint);
      }
    });
  });
}

async function stop() {
  if (!child || child.exitCode !== null || child.signalCode !== null) {
    return;
  }
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const [code, signal] = await exited;
  assert.equal(signal, null);
  assert.equal(code, 0);
}

async function call(peer, method, path, data, expected = 200) {
  const outcome = await exchange(address, certs[peer], method, '/v1' + path, data);
  assert.equal(outcome.status, expected, JSON.stringify(outcome.value));
  return outcome.value;
}

async function receive(delivery, destination = outfile) {
  const cli = spawn(process.execPath, ['bin/relay.js', 'collect', '--address', address, '--delivery',
    String(delivery), '--opening-key', openingKey, '--journal', journal, '--out', destination,
    ...tlsArgs(certs.receiver.paths)], { stdio: ['ignore', 'pipe', 'inherit'] });
  let output = '';
  cli.stdout.on('data', (chunk) => { output += chunk; });
  const [code] = await once(cli, 'close');
  assert.equal(code, 0);
  return JSON.parse(output);
}

try {
  const route = addPeers();
  await start(0);
  await assert.rejects(exchange(address, certs.foreign, 'GET', '/v1/routes'));
  await call('unregistered', 'GET', '/routes', undefined, 403);
  const payload = seal(report, route, { request: operation(), expires: Date.now() + 70_000 });
  const offered = await call('sender', 'POST', '/deliveries', payload, 201);
  assert.equal(offered.observableSize, '4 KiB');
  assert.equal(typeof offered.observableSize, 'string');
  const replay = await call('sender', 'POST', '/deliveries', payload);
  assert.equal(replay.delivery, offered.delivery);
  const port = new URL(address).port;
  await stop();
  await start(port);
  const result = await receive(offered.delivery);
  assert.equal(result.receipt.result, 'accepted');
  assert.deepEqual(readFileSync(outfile), report);
  assert.deepEqual(await receive(offered.delivery), result);

  // Three different plaintext lengths inside one band expose a single band
  // label and one assembled envelope size; the exact lengths never appear.
  const variants = [Buffer.alloc(7, 7), Buffer.alloc(1000, 8), Buffer.alloc(4092, 9)];
  const observed = [];
  for (const [index, bytes] of variants.entries()) {
    const sealed = seal(bytes, route, { request: operation(), expires: Date.now() + 70_000 });
    const row = await call('sender', 'POST', '/deliveries', sealed, 201);
    const receipt = await receive(row.delivery, join(root, `variant-${index}.bin`));
    assert.equal(receipt.receipt.result, 'accepted');
    observed.push({ length: bytes.length, row });
  }
  assert.deepEqual(new Set(observed.map((entry) => entry.row.observableSize)), new Set(['4 KiB']));
  const bodies = observed.map((entry) => Buffer.byteLength(JSON.stringify(entry.row)));
  assert.deepEqual(new Set(bodies).size, 1);

  // A file right at the band boundary needs the next band, and the assistant
  // explains that it must wait for a channel able to carry it.
  const boundary = Buffer.alloc(4093, 10);
  const boundarySeal = seal(boundary, route, { request: operation(), expires: Date.now() + 70_000 });
  const boundaryRow = await call('sender', 'POST', '/deliveries', boundarySeal, 201);
  assert.equal(boundaryRow.observableSize, '16 KiB');
  const boundaryAssessment = await call('sender', 'GET',
    `/routes/${route.route}/assess?length=${boundary.length}`);
  assert.equal(JSON.stringify(boundaryAssessment).includes(String(boundary.length)), false);

  const assessment = await call('sender', 'GET',
    `/routes/${route.route}/assess?length=${variants[0].length}`);
  assert.equal(assessment.decision, 'send-now');
  assert.equal(JSON.stringify(assessment).includes(String(variants[0].length)), false);

  const waiting = await call('sender', 'POST', '/deliveries',
    seal(report, route, { request: operation(), expires: Date.now() + 70_000 }), 201);
  const path = `/deliveries/${waiting.delivery}`;
  const pending = await call('receiver', 'POST', path + '/claim', { claim: operation() });
  configure((admin) => admin.revise({ route: route.route, expectedRevision: 1, purpose: route.purpose,
    sealingKey: route.sealingKey, maxLifetimeMs: 120_000, enabled: false,
    sizeProtection: route.sizeProtection }));
  const denied = await call('receiver', 'GET', path + '/content?lease=' + pending.lease, undefined, 409);
  assert.equal(denied.error, 'delivery_unavailable');
  assert.equal((await call('sender', 'GET', path)).status, 'superseded');
  assert.equal((await call('sender', 'GET', `/deliveries/${offered.delivery}`)).status, 'acknowledged');
  const checked = [offered.delivery, boundaryRow.delivery, waiting.delivery,
    ...observed.map((entry) => entry.row.delivery)];
  const history = configure((admin) => checked.map((id) => admin.reconcile(id)));
  assert.ok(history.every((record) => record.consistent));
  console.log(JSON.stringify({
    receipt: result.receipt.result, confirmedAfterRestart: true,
    renewedCollectionDenied: denied.error, priorReceiptPreserved: true,
    observableBands: [...new Set(observed.map((entry) => entry.row.observableSize))],
    assembledEnvelopeBytes: [...new Set(bodies)],
    checkedDeliveries: history.map((line) => line.delivery.delivery),
  }, null, 2));
} finally {
  await stop();
  rmSync(root, { recursive: true, force: true });
}
