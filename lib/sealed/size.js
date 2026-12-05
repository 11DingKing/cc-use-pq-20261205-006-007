// Size protection turns plaintext length into one of a small set of observable
// ranges, or bands. A protected payload occupies the smallest band that can
// hold both a four-byte declared length and the plaintext. Padding then fills
// the whole band, so an observer of the envelope sees exactly a band limit,
// never the original length. The same rule maps a report to its band label.

export const RANGES = [4096, 16384, 65536, 256 * 1024];
export const RANGE_LABELS = ['4 KiB', '16 KiB', '64 KiB', '256 KiB'];
export const POLICY_FIELDS = ['buckets', 'required', 'enabled'];
// A protected envelope carries a four-byte declared length ahead of the
// plaintext, so a payload of n bytes needs a band holding n + 4 bytes.
export const LENGTH_PREFIX = 4;
export const MAX_PROTECTED = RANGES.at(-1) - LENGTH_PREFIX;

// A policy object travels inside capsules and route descriptions, so only
// the exact registered shape is accepted.
export function sizePolicy(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== POLICY_FIELDS.length ||
      !POLICY_FIELDS.every((key) => Object.hasOwn(value, key))) {
    return undefined;
  }
  if (!Number.isSafeInteger(value.buckets) || Object.is(value.buckets, -0) ||
      value.buckets < 1 || value.buckets > RANGES.length ||
      typeof value.required !== 'boolean' || typeof value.enabled !== 'boolean') {
    return undefined;
  }
  return { buckets: value.buckets, required: value.required, enabled: value.enabled };
}

export function bucketOf(length) {
  if (!Number.isSafeInteger(length) || length < 1) {
    return undefined;
  }
  return RANGES.findIndex((limit) => length <= limit);
}

// Band index for a protected payload, counting the declared length prefix.
export function bandOf(payloadLength) {
  if (!Number.isSafeInteger(payloadLength) || payloadLength < 1 ||
      payloadLength > MAX_PROTECTED) {
    return undefined;
  }
  return RANGES.findIndex((limit) => payloadLength + LENGTH_PREFIX <= limit);
}

// Observed envelope lengths are always a whole band, so this maps a band
// limit to its stable label. Payload lengths use observableBand below.
export function quantity(length) {
  const index = bucketOf(length);
  return index < 0 ? 'greater than ' + RANGE_LABELS.at(-1) : RANGE_LABELS[index];
}

export function observableBand(payloadLength) {
  const index = bandOf(payloadLength);
  return index === undefined || index < 0 ? 'greater than ' + RANGE_LABELS.at(-1) : RANGE_LABELS[index];
}
