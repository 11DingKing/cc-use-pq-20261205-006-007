import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';
import {
  bytes, choice, digest, exact, expect, MAX_BLOB, MAX_REVISION, MAX_TIME,
  number, operationId, slug,
} from '../format.js';
import {
  bandOf, LENGTH_PREFIX, MAX_PROTECTED, quantity, RANGES, RANGE_LABELS, sizePolicy,
} from './size.js';

const DOMAIN = 'clinic-relay.capsule.v1';
const SPKI_LENGTH = 44;
export const PURPOSES = ['review', 'verification'];
export const MIN_LIFETIME = 60_000;
export const MAX_LIFETIME = 7 * 86400_000;
const LEGACY_FIELDS = ['version', 'route', 'revision', 'request', 'purpose', 'recipientKey', 'expires'];
const SIZED_FIELDS = [...LEGACY_FIELDS, 'padded', 'protection'];
const LENGTH_BYTES = LENGTH_PREFIX;

export function sha(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function sealingKey(encoded) {
  const der = bytes(encoded, 'sealing key', SPKI_LENGTH);
  let key;
  try {
    key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch {
    expect(false, 'invalid_key', 'Sealing key must be X25519 SPKI DER');
  }
  expect(key.asymmetricKeyType === 'x25519' && key.export({ type: 'spki', format: 'der' }).equals(der),
    'invalid_key', 'Sealing key must be canonical X25519 SPKI DER');
  return { key, fingerprint: sha(der) };
}

export function checkedHeader(raw) {
  const version = raw?.version;
  expect(version === 1 || version === 2, 'invalid_version', 'Capsule version must be 1 or 2');
  const fields = version === 1 ? LEGACY_FIELDS : SIZED_FIELDS;
  exact(raw, fields, 'capsule header');
  const checked = {
    version,
    route: slug(raw.route, 'route'),
    revision: number(raw.revision, 'revision', 1, MAX_REVISION),
    request: operationId(raw.request, 'request'),
    purpose: choice(raw.purpose, 'purpose', PURPOSES),
    recipientKey: digest(raw.recipientKey, 'recipientKey'),
    expires: number(raw.expires, 'expires', 1, MAX_TIME),
  };
  if (version === 2) {
    expect(typeof raw.padded === 'boolean', 'invalid_padded', 'padded must be a boolean');
    expect(raw.protection === null || sizePolicy(raw.protection),
      'invalid_protection', 'protection must be a registered size policy');
    checked.padded = raw.padded;
    checked.protection = raw.protection;
    expect(!raw.padded || (raw.protection !== null && raw.protection.enabled),
      'protection_conflict', 'Padded capsules require an approved size policy');
  }
  return checked;
}

function associatedData(header) {
  return Buffer.from(JSON.stringify([DOMAIN, ...Object.keys(header).sort().map((key) => [key, header[key]])]));
}

function payloadBytes(length) {
  const declared = Buffer.alloc(LENGTH_BYTES);
  declared.writeUInt32BE(length);
  return declared;
}

export function parseCapsule(raw) {
  exact(raw, ['header', 'ephemeral', 'nonce', 'tag', 'ciphertext'], 'capsule');
  const header = checkedHeader(raw.header);
  const padded = header.version === 2 && header.padded;
  // A padded payload must fill exactly one registered band. Which band is
  // bound to the route is checked at deposit, not here, so a capsule that
  // names a weaker policy is rejected with a policy error rather than a
  // generic frame error.
  const blob = padded
    ? bytes(raw.ciphertext, 'ciphertext', Math.min(...RANGES), Math.max(...RANGES))
    : bytes(raw.ciphertext, 'ciphertext', 1, MAX_BLOB);
  if (padded) {
    expect(RANGES.includes(blob.length), 'invalid_encoding',
      'ciphertext must fill one registered size band');
  }
  const nonce = bytes(raw.nonce, 'nonce', 12);
  const tag = bytes(raw.tag, 'tag', 16);
  const ephemeral = sealingKey(raw.ephemeral);
  const capsule = {
    header,
    ephemeral: raw.ephemeral,
    nonce: raw.nonce,
    tag: raw.tag,
    ciphertext: raw.ciphertext,
  };
  const canonical = JSON.stringify(capsule);
  const size = quantity(header.version === 1 || padded ? blob.length : blob.length - LENGTH_BYTES);  return {
    capsule, canonical, digest: sha(canonical), nonce, tag, blob, ephemeral: ephemeral.key, size,
  };
}

function kdf(privateKey, publicKey, nonce) {
  return hkdfSync('sha256', diffieHellman({ privateKey, publicKey }), nonce, DOMAIN, 32);
}

function encode(key) {
  return key.export({ type: 'spki', format: 'der' }).toString('base64');
}

export function seal(plaintext, route, { request, expires }) {
  expect(Buffer.isBuffer(plaintext) && plaintext.length > 0 && plaintext.length <= MAX_BLOB,
    'invalid_file_size', 'Opaque payload must contain 1 to 262144 bytes');
  const recipient = sealingKey(route.sealingKey);
  expect(recipient.fingerprint === route.sealingFingerprint, 'key_mismatch',
    'Route fingerprint does not match its public key');
  const protection = route.sizeProtection ?? null;
  const version = protection ? 2 : 1;
  const header = checkedHeader({
    version, route: route.route, revision: route.revision, request,
    purpose: route.purpose, recipientKey: recipient.fingerprint, expires,
    ...(version === 2 ? { padded: true, protection } : {}),
  });
  if (version === 2) {
    expect(protection.enabled, 'protection_disabled',
      'Route size protection is not enabled for new submissions', 409);
    expect(plaintext.length <= MAX_PROTECTED, 'size_exceeds_protection',
      'Payload exceeds the transport ceiling for protected capsules', 413);
    expect(bandOf(plaintext.length) < protection.buckets, 'size_exceeds_protection',
      `Payload of ${plaintext.length} bytes exceeds the protected range of ` +
      `${RANGE_LABELS[protection.buckets - 1]}`, 413);
  }
  // Files are placed in the smallest registered band that holds them, counting
  // the declared length prefix. The route only decides which bands are allowed
  // at the top. The band an observer sees is therefore a function of the
  // policy and a range, never of the exact input length.
  const room = version === 1 ? plaintext.length : RANGES[bandOf(plaintext.length)];
  const nonce = randomBytes(12);
  const ephemeral = generateKeyPairSync('x25519');
  const cipher = createCipheriv('aes-256-gcm', kdf(ephemeral.privateKey, recipient.key, nonce), nonce);
  cipher.setAAD(associatedData(header));
  // This file is held unchanged for retries; a fresh seal is a new capsule.
  const body = version === 1
    ? Buffer.concat([cipher.update(plaintext), cipher.final()])
    : Buffer.concat([cipher.update(payloadBytes(plaintext.length)), cipher.update(plaintext),
      cipher.update(Buffer.alloc(room - LENGTH_BYTES - plaintext.length)), cipher.final()]);
  return {
    header,
    ephemeral: encode(ephemeral.publicKey),
    nonce: nonce.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: body.toString('base64'),
  };
}

function paddedPayload(header, blob) {
  expect(header.protection !== null, 'invalid_protection',
    'Padded payload must declare a registered size policy', 422);
  expect(RANGES.includes(blob.length), 'invalid_payload',
    'Sealed payload is outside its declared protection range', 422);
  // The band must lie inside the route's registered contract; deposit checks
  // the full policy equality, this only bounds the decodable frame.
  expect(RANGES.indexOf(blob.length) + 1 <= header.protection.buckets, 'invalid_payload',
    'Sealed payload is outside its declared protection range', 422);
  const length = blob.readUInt32BE(0);
  expect(length >= 1 && length <= MAX_BLOB && length <= blob.length - LENGTH_BYTES,
    'invalid_payload', 'Sealed payload length is outside its declared protection range', 422);
  return blob.subarray(LENGTH_BYTES, LENGTH_BYTES + length);
}

export function unseal(raw, privateKey) {
  const parsed = parseCapsule(raw);
  expect(privateKey?.type === 'private' && privateKey.asymmetricKeyType === 'x25519',
    'invalid_key', 'Opening key must be a private X25519 key');
  expect(sealingKey(encode(createPublicKey(privateKey))).fingerprint === parsed.capsule.header.recipientKey,
    'key_mismatch', 'Sealed payload was made for a different key', 409);
  let plaintext;
  try {
    const decipher = createDecipheriv('aes-256-gcm',
      kdf(privateKey, parsed.ephemeral, parsed.nonce), parsed.nonce);
    decipher.setAAD(associatedData(parsed.capsule.header));
    decipher.setAuthTag(parsed.tag);
    plaintext = Buffer.concat([decipher.update(parsed.blob), decipher.final()]);
  } catch {
    expect(false, 'unable_to_open', 'Capsule authentication failed', 422);
  }
  // The plaintext is inspected only after authentication succeeded.
  const bytes = parsed.capsule.header.padded
    ? paddedPayload(parsed.capsule.header, plaintext)
    : plaintext;
  return { bytes, digest: parsed.digest };
}
