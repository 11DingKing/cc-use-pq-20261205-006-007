import { currentRoute } from '../control/directory.js';
import { choice, exact, expect, MAX_BLOB } from '../format.js';
import { record } from './history.js';
import { findDelivery, metadata } from './mailbox.js';

// A capsule may only claim the exact protection contract registered for the
// route revision it is addressed to. There is deliberately no way to ask for
// a wider range per file, and a registered, protected route refuses legacy
// capsules so an older format cannot bypass the contract.
function checkProtection(route, parsed) {
  const header = parsed.capsule.header;
  const policy = route.size_protection === null ? null : JSON.parse(route.size_protection);
  if (header.version === 1) {
    // A legacy capsule is only admissible on a route that never registered a
    // policy, or on a transitional revision that registered one but has not
    // yet made it mandatory. A mandatory route refuses the old format, so it
    // cannot be used to sidestep the contract.
    expect(!policy || !policy.required, 'protection_required',
      'This route accepts only capsules inside its registered size protection', 409);
    return { policy: null, observable: parsed.size };
  }
  expect(policy, 'protection_unregistered',
    'Capsule declares size protection that this route revision has not registered', 409);
  expect(header.protection, 'protection_unregistered',
    'A protected route requires a declared size policy', 409);
  expect(header.protection.buckets === policy.buckets &&
    header.protection.required === policy.required &&
    header.protection.enabled === policy.enabled, 'protection_mismatch',
    'Capsule size protection does not match the registered route contract', 409);
  expect(header.padded && policy.enabled, 'protection_conflict',
    'Protected route is not enabled for padded capsules', 409);
  return { policy, observable: parsed.size };
}

export function acceptDeposit(q, actor, parsed, now) {
  const header = parsed.capsule.header;
  const existing = q.get('SELECT * FROM deliveries WHERE sender = ? AND request = ?', actor.id, header.request);
  if (existing) {
    expect(existing.envelope_digest === parsed.digest, 'request_reused',
      'Request identity already records a different capsule', 409);
    return { created: false, delivery: metadata(q, existing, now) };
  }
  const route = currentRoute(q, header.route);
  expect(route?.sender === actor.id, 'route_missing', 'Route is not registered for this credential', 404);
  expect(route.enabled && route.revision === header.revision, 'route_changed',
    'Route is no longer accepting this revision', 409);
  expect(route.purpose === header.purpose && route.sealing_fingerprint === header.recipientKey,
    'route_mismatch', 'Capsule purpose or recipient key does not match the route', 409);
  expect(header.expires > now && header.expires - now <= route.lifetime,
    'expiry_not_allowed', 'Capsule end time exceeds the route policy', 409);
  expect(parsed.blob.length <= MAX_BLOB, 'invalid_file_size',
    'Sealed payload exceeds the transport ceiling');
  const protection = checkProtection(route, parsed);
  const row = q.get(`
    INSERT INTO deliveries(sender, recipient, request, route, revision, envelope_digest, envelope_json,
      created, expires, state, size_protection, observable_size)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?) RETURNING *`,
  actor.id, route.recipient, header.request, header.route, header.revision,
  parsed.digest, parsed.canonical, now, header.expires,
  protection.policy && JSON.stringify(protection.policy), protection.observable);
  record(q, now, 'deposited', actor.id, {
    route: row.route, delivery: row.id, details: {
      envelopeDigest: parsed.digest, revision: row.revision, observableSize: protection.observable,
    },
  });
  return { created: true, delivery: metadata(q, row, now) };
}

export function withdraw(q, actor, deliveryId, value, now) {
  exact(value, ['reason'], 'withdrawal');
  const reason = choice(value.reason, 'reason', ['superseded-copy', 'wrong-context', 'sender-request']);
  const row = findDelivery(q, actor, deliveryId);
  if (row.state === 'withdrawn') {
    const event = q.get("SELECT details FROM events WHERE delivery = ? AND kind = 'withdrawn'", row.id);
    expect(JSON.parse(event.details).reason === reason, 'withdrawal_conflict',
      'Delivery has already been withdrawn for a different reason', 409);
    return metadata(q, row, now);
  }
  expect(row.state === 'pending', 'delivery_final', 'Delivery already has a terminal receipt', 409);
  const updated = q.get(`UPDATE deliveries SET state = 'withdrawn' WHERE id = ? RETURNING *`, row.id);
  record(q, now, 'withdrawn', actor.id, { route: row.route, delivery: row.id, details: { reason } });
  return metadata(q, updated, now);
}
