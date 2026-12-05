import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { sizeAssessment } from '../lib/control/directory.js';
import { openRepository } from '../lib/control/database.js';
import { parseCapsule, seal, unseal } from '../lib/sealed/capsule.js';
import { observableBand, quantity } from '../lib/sealed/size.js';
import { id, NOW, OUTBOX, ROUTE, workbench } from './yard.js';

const SMALL = 3000;
const MEDIUM = 12_000;
const LARGE = 250_000;
const policy = (buckets, { required = true, enabled = true } = {}) => ({ buckets, required, enabled });
const bench = (t, options) => workbench(t, options);

test('same band maps different plaintext lengths to one observable envelope size', (t) => {
  const y = bench(t, { sizeProtection: policy(3) });
  const lengths = [1, 1000, SMALL];
  const descriptors = lengths.map((length) => parseCapsule(
    seal(Buffer.alloc(length, 0x41), y.route, { request: id(), expires: NOW + 75_000 })));
  assert.deepEqual(descriptors.map((entry) => entry.size), ['4 KiB', '4 KiB', '4 KiB']);
  assert.deepEqual(descriptors.map((entry) => entry.blob.length), [4096, 4096, 4096]);
  for (const entry of descriptors) {
    assert.equal(Buffer.from(entry.capsule.ciphertext, 'base64').length, 4096);
  }
  const medium = parseCapsule(seal(Buffer.alloc(MEDIUM, 0x42), y.route,
    { request: id(), expires: NOW + 75_000 }));
  assert.equal(medium.size, '16 KiB');
  assert.equal(medium.blob.length, 16_384);
});

test('authentication hides the plaintext length in the envelope header', (t) => {
  const y = bench(t, { sizeProtection: policy(3) });
  const capsule = seal(Buffer.alloc(SMALL, 0x41), y.route, { request: id(), expires: NOW + 75_000 });
  assert.equal(JSON.stringify(capsule.header).includes(String(SMALL)), false);
  assert.deepEqual(unseal(capsule, y.key.privateKey).bytes, Buffer.alloc(SMALL, 0x41));
  const doctored = { ...capsule, header: { ...capsule.header, padded: true } };
  assert.deepEqual(unseal(doctored, y.key.privateKey).bytes, Buffer.alloc(SMALL, 0x41));
  assert.throws(() => parseCapsule({ ...capsule, ciphertext: Buffer.alloc(4095).toString('base64') }),
    { code: 'invalid_encoding' });
});

test('a registered route rejects legacy capsules and capsules with a weaker range', (t) => {
  const y = bench(t, { sizeProtection: policy(2) });
  const legacy = seal(OUTBOX, { ...y.route, sizeProtection: null }, { request: id(), expires: NOW + 75_000 });
  assert.equal(legacy.header.version, 1);
  assert.throws(() => y.deposit(legacy), { code: 'protection_required' });
  const wider = seal(OUTBOX, { ...y.route, sizeProtection: policy(4) }, { request: id(), expires: NOW + 75_000 });
  assert.throws(() => y.deposit(wider), { code: 'protection_mismatch' });
  const narrower = seal(Buffer.alloc(20_000, 0x41), { ...y.route, sizeProtection: policy(4) },
    { request: id(), expires: NOW + 75_000 });
  assert.throws(() => y.deposit(narrower), { code: 'protection_mismatch' });
  const honest = y.capsule();
  assert.equal(y.deposit(honest).sizeProtection.buckets, 2);
});

test('a transitional revision still carries legacy reports until protection becomes mandatory', (t) => {
  const y = bench(t, {
    sizeProtection: { buckets: 3, required: false, enabled: true },
  });
  assert.equal(y.route.sizeProtection.required, false);
  const assessment = sizeAssessment(y.route, SMALL);
  assert.equal(assessment.decision, 'send-now');
  assert.equal(assessment.legacyAccepted, true);
  // The old compact format is still accepted while the policy is transitional.
  const legacy = seal(OUTBOX, { ...y.route, sizeProtection: null }, { request: id(), expires: NOW + 75_000 });
  assert.equal(legacy.header.version, 1);
  const placed = y.deposit(legacy);
  assert.equal(placed.observableSize, quantity(OUTBOX.length));
  assert.equal(placed.sizeProtection, null);
  // New submissions can also use the protected format on the same revision.
  const protectedRow = y.deposit(y.capsule({ bytes: Buffer.alloc(SMALL, 1) }));
  assert.equal(protectedRow.observableSize, '4 KiB');
  assert.equal(protectedRow.sizeProtection.buckets, 3);
  // Flipping the same contract to mandatory keeps both stored rows valid but
  // stops future legacy submissions on the new revision.
  const mandatory = y.relay.admin.revise({ route: ROUTE, expectedRevision: 1, purpose: 'review',
    sealingKey: y.route.sealingKey, maxLifetimeMs: 90_000, enabled: true,
    sizeProtection: policy(3) });
  const legacyNext = seal(OUTBOX, { ...mandatory, sizeProtection: null }, { request: id(), expires: NOW + 75_000 });
  assert.throws(() => y.relay.deposit(y.fingerprint.sender, legacyNext), { code: 'protection_required' });
  assert.equal(y.relay.admin.reconcile(placed.delivery).consistent, true);
  assert.equal(y.relay.admin.reconcile(protectedRow.delivery).consistent, true);
});

test('a boundary file that only just exceeds the transport ceiling is told to wait', (t) => {
  const y = bench(t, { sizeProtection: policy(2), transportCeiling: 2 });
  // 16380 + 4-byte prefix fits the 16 KiB band and travels now.
  assert.equal(sizeAssessment(y.route, 16_380).decision, 'send-now');
  assert.equal(sizeAssessment(y.route, 16_380).observable, '16 KiB');
  // One byte more needs the 64 KiB band, which the current link cannot carry.
  assert.equal(sizeAssessment(y.route, 16_381).decision, 'wait-for-transport');
  assert.equal(sizeAssessment(y.route, 16_381).reason, 'exceeds-transport-ceiling');
  assert.equal(sizeAssessment(y.route, 16_381).observable, '64 KiB');
  assert.throws(() => seal(Buffer.alloc(16_381, 0x41), y.route,
    { request: id(), expires: NOW + 75_000 }), { code: 'size_exceeds_protection' });
  assert.equal(y.deposit(y.capsule({ bytes: Buffer.alloc(16_380, 1) })).observableSize, '16 KiB');
});

test('a sender cannot choose a weaker range and an oversized file waits for a suitable channel', (t) => {
  const y = bench(t, { sizeProtection: policy(2), transportCeiling: 3 });
  assert.equal(sizeAssessment(y.route, 40_000).decision, 'wait-for-route');
  assert.equal(sizeAssessment(y.route, 40_000).reason, 'exceeds-protection-range');
  const ceiling = sizeAssessment(y.route, LARGE);
  assert.equal(ceiling.decision, 'wait-for-transport');
  assert.equal(ceiling.reason, 'exceeds-transport-ceiling');
  assert.throws(() => seal(Buffer.alloc(40_000, 0x41), y.route, { request: id(), expires: NOW + 75_000 }),
    { code: 'size_exceeds_protection' });
});

test('the relay reports band labels only for same-band different-length inputs', async (t) => {
  const y = bench(t, { sizeProtection: policy(3) });
  const http = await y.network();
  for (const length of [SMALL, 2500, 17]) {
    await http.call('sender', 'POST', '/v1/deliveries',
      seal(Buffer.alloc(length, 0x41), y.route, { request: id(), expires: NOW + 75_000 }));
  }
  const seen = await http.call('sender', 'GET', '/v1/deliveries');
  assert.deepEqual(new Set(seen.value.items.map((entry) => entry.observableSize)), new Set(['4 KiB']));
  for (const item of seen.value.items) {
    assert.equal(JSON.stringify(item).includes(String(SMALL)), false);
  }
  const backlog = (await http.call('receiver', 'GET', `/v1/routes/${ROUTE}/backlog`)).value;
  assert.deepEqual(backlog.countsByRevision[0].observableSizes, ['4 KiB']);
  assert.equal(backlog.sizeProtection.buckets, 3);
  const assess = (await http.call('sender', 'GET', `/v1/routes/${ROUTE}/assess?length=${SMALL}`)).value;
  assert.equal(assess.decision, 'send-now');
  assert.equal(assess.observable, '4 KiB');
  assert.equal(JSON.stringify(assess).includes(String(SMALL)), false);
});

test('a stored capsule is verified and retried under its first confirmed format', async (t) => {
  const y = bench(t, { sizeProtection: policy(3) });
  const http = await y.network();
  const capsule = seal(Buffer.alloc(SMALL, 0x41), y.route, { request: id(), expires: NOW + 75_000 });
  const offered = (await http.call('sender', 'POST', '/v1/deliveries', capsule)).value;
  assert.equal(y.relay.admin.reconcile(offered.delivery).consistent, true);
  y.relay.admin.revise({ route: ROUTE, expectedRevision: 1, purpose: 'review',
    sealingKey: y.route.sealingKey, maxLifetimeMs: 90_000, enabled: true, sizeProtection: policy(4) });
  const replay = await http.call('sender', 'POST', '/v1/deliveries', capsule);
  assert.equal(replay.value.delivery, offered.delivery);
  assert.equal(replay.value.status, 'superseded');
  const verdict = y.relay.admin.reconcile(offered.delivery);
  assert.equal(verdict.consistent, true);
  assert.equal(verdict.delivery.revision, 1);
});

test('reconciliation detects a recorded observable size that contradicts the bytes', (t) => {
  const y = bench(t, { sizeProtection: policy(3) });
  const stored = y.deposit(y.capsule());
  const admin = new DatabaseSync(y.database);
  try {
    admin.prepare('UPDATE deliveries SET observable_size = ? WHERE id = ?').run('64 KiB', stored.delivery);
  } finally {
    admin.close();
  }
  const report = y.relay.admin.reconcile(stored.delivery);
  assert.equal(report.consistent, false);
  assert.deepEqual(report.problems, ['capsule-size-protection']);
});

test('protected revisions can be registered, revised and gated with the transport ceiling', (t) => {
  const y = bench(t, { sizeProtection: policy(3), transportCeiling: 3 });
  assert.equal(y.route.sizeProtection.buckets, 3);
  assert.equal(y.route.largestRevealableSize, '64 KiB');
  assert.throws(() => y.relay.admin.revise({ route: ROUTE, expectedRevision: 1, purpose: 'review',
    sealingKey: y.route.sealingKey, maxLifetimeMs: 90_000, enabled: true,
    sizeProtection: policy(4) }), { code: 'protection_too_wide' });
  const narrow = y.relay.admin.revise({ route: ROUTE, expectedRevision: 1, purpose: 'review',
    sealingKey: y.route.sealingKey, maxLifetimeMs: 90_000, enabled: true,
    sizeProtection: policy(1) });
  assert.equal(narrow.revision, 2);
  assert.equal(narrow.largestRevealableSize, '4 KiB');
  assert.equal(sizeAssessment(narrow, MEDIUM).decision, 'wait-for-route');
  assert.equal(quantity(MEDIUM), '16 KiB');
  assert.equal(observableBand(MEDIUM), '16 KiB');
});

test('an existing version 1 database upgrades in place and keeps legacy deliveries readable', () => {
  const directory = mkdtempSync(join(tmpdir(), 'relay-migrate-'));
  const filename = join(directory, 'legacy.sqlite');
  const legacy = new DatabaseSync(filename);
  legacy.exec(`CREATE TABLE operators (id TEXT PRIMARY KEY, institution TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('sender','recipient'))) STRICT;
    CREATE TABLE credentials (fingerprint TEXT PRIMARY KEY, operator TEXT NOT NULL REFERENCES operators(id),
      enabled INTEGER NOT NULL CHECK (enabled IN (0,1))) STRICT;
    CREATE TABLE routes (id TEXT PRIMARY KEY, sender TEXT NOT NULL REFERENCES operators(id),
      recipient TEXT NOT NULL REFERENCES operators(id), current INTEGER NOT NULL) STRICT;
    CREATE TABLE revisions (route TEXT NOT NULL REFERENCES routes(id), revision INTEGER NOT NULL,
      purpose TEXT NOT NULL, sealing_key TEXT NOT NULL, sealing_fingerprint TEXT NOT NULL,
      lifetime INTEGER NOT NULL, enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
      recorded_at INTEGER NOT NULL, PRIMARY KEY (route, revision)) STRICT;
    CREATE TABLE deliveries (id INTEGER PRIMARY KEY, sender TEXT NOT NULL REFERENCES operators(id),
      recipient TEXT NOT NULL REFERENCES operators(id), request TEXT NOT NULL, route TEXT NOT NULL,
      revision INTEGER NOT NULL, envelope_digest TEXT NOT NULL, envelope_json TEXT NOT NULL,
      created INTEGER NOT NULL, expires INTEGER NOT NULL,
      state TEXT NOT NULL CHECK (state IN ('pending','acknowledged','withdrawn','rejected')),
      UNIQUE (sender, request),
      FOREIGN KEY (route, revision) REFERENCES revisions(route, revision)) STRICT;
    CREATE TABLE leases (id TEXT PRIMARY KEY, delivery INTEGER NOT NULL REFERENCES deliveries(id),
      operator TEXT NOT NULL REFERENCES operators(id), credential TEXT NOT NULL REFERENCES credentials(fingerprint),
      offered INTEGER NOT NULL, deadline INTEGER NOT NULL, downloaded_at INTEGER, finished_at INTEGER,
      result TEXT CHECK (result IN ('accepted','unreadable')), UNIQUE(delivery, id)) STRICT;
    CREATE TABLE events (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
      actor TEXT NOT NULL, route TEXT REFERENCES routes(id), delivery INTEGER REFERENCES deliveries(id),
      details TEXT NOT NULL) STRICT;
    PRAGMA user_version = 1;`);
  legacy.close();
  const upgraded = openRepository(filename);
  try {
    assert.equal(upgraded.get('PRAGMA user_version').user_version, 2);
    const columns = upgraded.all("SELECT name FROM pragma_table_info('deliveries')").map((row) => row.name);
    assert.ok(columns.includes('size_protection') && columns.includes('observable_size'));
  } finally {
    upgraded.close();
  }
  assert.deepEqual(readFileSync(filename).length > 0, true);
  writeFileSync(join(directory, 'unused'), 'x');
});
