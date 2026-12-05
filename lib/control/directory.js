import { choice, expect, MAX_BLOB, MAX_REVISION, number, slug } from '../format.js';
import { MAX_LIFETIME, MIN_LIFETIME, PURPOSES, sealingKey } from '../sealed/capsule.js';
import { bandOf, MAX_PROTECTED, observableBand, RANGE_LABELS, sizePolicy } from '../sealed/size.js';
import { record } from '../exchange/history.js';
import { getOperator } from './trust.js';

export function currentRoute(q, id) {
  return q.get(`
    SELECT r.id, r.sender, r.recipient, v.* FROM routes r
      JOIN revisions v ON v.route = r.id AND v.revision = r.current
    WHERE r.id = ?`, id);
}

function registeredSizeProtection(row) {
  return row.size_protection == null ? null : JSON.parse(row.size_protection);
}

export function routeDescription(row, ceilingCount = RANGE_LABELS.length) {
  const sizeProtection = registeredSizeProtection(row);
  return {
    route: row.id, revision: row.revision, sender: row.sender, recipient: row.recipient,
    purpose: row.purpose, sealingKey: row.sealing_key, sealingFingerprint: row.sealing_fingerprint,
    maxLifetimeMs: row.lifetime, enabled: Boolean(row.enabled), sizeProtection,
    largestRevealableSize: sizeProtection ? RANGE_LABELS[sizeProtection.buckets - 1] : null,
    transportCeiling: RANGE_LABELS[Math.min(ceilingCount, RANGE_LABELS.length) - 1],
  };
}

function protectionSettings(raw, ceiling) {
  if (raw === undefined) {
    return null;
  }
  const policy = sizePolicy(raw);
  expect(policy, 'invalid_protection', 'sizeProtection must contain buckets, required and enabled');
  expect(number(policy.buckets, 'buckets', 1, RANGE_LABELS.length) <= ceiling, 'protection_too_wide',
    `sizeProtection cannot exceed the ${RANGE_LABELS[ceiling - 1]} transport ceiling`);
  return policy;
}

function routeSettings(input, creation, ceiling) {
  const shared = ['purpose', 'sealingKey', 'maxLifetimeMs', 'enabled'];
  const base = creation ? [...shared, 'route', 'sender', 'recipient'] : [...shared, 'route', 'expectedRevision'];
  const keys = input && typeof input === 'object' && !Array.isArray(input) ? Object.keys(input) : [];
  expect(input && typeof input === 'object' && !Array.isArray(input) &&
    keys.every((key) => [...base, 'sizeProtection'].includes(key)) &&
    base.every((key) => Object.hasOwn(input, key)), 'invalid_shape',
  `${creation ? 'route creation' : 'route revision'} must contain exactly ` +
    `${base.join(', ')}${creation ? '' : ' and may add sizeProtection'}`);
  expect(typeof input.enabled === 'boolean', 'invalid_enabled', 'enabled must be a boolean');
  return {
    route: slug(input.route, 'route'),
    purpose: choice(input.purpose, 'purpose', PURPOSES),
    key: input.sealingKey,
    fingerprint: sealingKey(input.sealingKey).fingerprint,
    maxLifetime: number(input.maxLifetimeMs, 'maxLifetimeMs', MIN_LIFETIME, MAX_LIFETIME),
    enabled: input.enabled ? 1 : 0,
    sizeProtection: protectionSettings(input.sizeProtection, ceiling),
  };
}

function writeRevision(q, settings, revision, now) {
  q.run(`
    INSERT INTO revisions(route, revision, purpose, sealing_key, sealing_fingerprint, lifetime, enabled,
      size_protection, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, settings.route, revision,
  settings.purpose, settings.key, settings.fingerprint, settings.maxLifetime, settings.enabled,
  settings.sizeProtection && JSON.stringify(settings.sizeProtection), now);
  record(q, now, 'route-revision', 'local-admin', { route: settings.route, details: {
    revision, purpose: settings.purpose, sealingFingerprint: settings.fingerprint,
    maxLifetimeMs: settings.maxLifetime, enabled: Boolean(settings.enabled),
    sizeProtection: settings.sizeProtection,
    largestRevealableSize: settings.sizeProtection
      ? RANGE_LABELS[settings.sizeProtection.buckets - 1] : null,
  } });
}

export function createRoute(q, input, now, ceiling) {
  const settings = routeSettings(input, true, ceiling);
  const sender = getOperator(q, slug(input.sender, 'sender'), 'sender');
  const recipient = getOperator(q, slug(input.recipient, 'recipient'), 'recipient');
  expect(sender.institution !== recipient.institution, 'same_institution', 'Route must connect institutions');
  expect(!currentRoute(q, settings.route), 'route_exists', 'Route already exists', 409);
  q.run('INSERT INTO routes VALUES (?, ?, ?, 1)', settings.route, sender.id, recipient.id);
  writeRevision(q, settings, 1, now);
  return routeDescription(currentRoute(q, settings.route), ceiling);
}

export function reviseRoute(q, input, now, ceiling) {
  const settings = routeSettings(input, false, ceiling);
  const previous = currentRoute(q, settings.route);
  expect(previous, 'route_missing', 'Route is not registered', 404);
  const expected = number(input.expectedRevision, 'expectedRevision', 1, MAX_REVISION);
  expect(previous.revision === expected, 'revision_conflict', 'Route revision changed', 409);
  expect(expected < MAX_REVISION, 'revision_limit', 'Route revision exhausted', 409);
  const revision = expected + 1;
  writeRevision(q, settings, revision, now);
  q.run('UPDATE routes SET current = ? WHERE id = ?', revision, settings.route);
  return routeDescription(currentRoute(q, settings.route), ceiling);
}

export function describeRoute(q, actor, id, ceilingCount = RANGE_LABELS.length) {
  const route = currentRoute(q, id);
  expect(route && [route.sender, route.recipient].includes(actor.id),
    'route_missing', 'Route is not registered for this credential', 404);
  return routeDescription(route, ceilingCount);
}

export function listedRoutes(q, actor, after, limit, ceilingCount = RANGE_LABELS.length) {
  const rows = q.all(`
    SELECT r.id, r.sender, r.recipient, v.* FROM routes r
      JOIN revisions v ON v.route = r.id AND v.revision = r.current
    WHERE r.id > ? AND (r.sender = ? OR r.recipient = ?)
    ORDER BY r.id LIMIT ?`, after, actor.id, actor.id, limit + 1);
  const items = rows.slice(0, limit).map((row) => routeDescription(row, ceilingCount));
  return { items, next: items.at(-1)?.route ?? after, more: rows.length > limit };
}

// Preflight judgement shared by the relay and the sender tool. It answers
// which capsule can travel now and which must wait for a suitable revision
// or transport, without ever echoing the exact input length.
export function sizeAssessment(route, length) {
  const policy = route.sizeProtection;
  const ceilingLimit = route.transportCeiling ?? RANGE_LABELS.at(-1);
  const observable = observableBand(length);
  if (!policy && length >= 1 && length <= MAX_BLOB) {
    return {
      required: null, usable: null, decision: 'send-now', reason: 'legacy-capsule',
      observable, largestRevealableSize: null, transportCeiling: ceilingLimit,
      legacyAccepted: true,
    };
  }
  if (!policy) {
    return {
      required: null, usable: null, decision: 'wait-for-transport', reason: 'exceeds-transport-ceiling',
      observable, largestRevealableSize: null, transportCeiling: ceilingLimit,
      legacyAccepted: false,
    };
  }
  const limit = RANGE_LABELS[policy.buckets - 1];
  const band = bandOf(length);
  const ceilingIndex = RANGE_LABELS.indexOf(ceilingLimit);
  // The envelope must fit both the report ceiling and whichever band the
  // transport can carry. A file above the ceiling has to wait for a channel
  // that can move a larger assembled capsule.
  if (length > MAX_PROTECTED || band > ceilingIndex) {
    return {
      required: policy, usable: null, decision: 'wait-for-transport', reason: 'exceeds-transport-ceiling',
      observable, largestRevealableSize: limit, transportCeiling: ceilingLimit,
      legacyAccepted: !policy.required,
    };
  }
  const enabled = policy.enabled ? policy : null;
  const fits = band < policy.buckets;
  return {
    required: policy, usable: enabled,
    decision: fits && enabled ? 'send-now' : 'wait-for-route',
    reason: fits ? (enabled ? 'within-protection' : 'protection-not-enabled') : 'exceeds-protection-range',
    // A protected capsule occupies the smallest registered band holding it,
    // so this is exactly the label an observer would see on the wire.
    observable,
    largestRevealableSize: limit, transportCeiling: ceilingLimit,
    legacyAccepted: !policy.required,
  };
}
