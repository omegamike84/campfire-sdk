/**
 * Phase 16.5 — Signal-Grade 1:1 DM Privacy (`cf_pad_v1`, `deniable_dm_v1`).
 *
 * Runtime-agnostic, zero `node:*` imports and zero `Buffer` references.
 * Byte-for-byte compatible with `campfire-sdk/vectors/pqc_privacy_v1_vectors.json`.
 *
 * Apache-2.0 License.
 */

import { constantTimeEqual } from "./bytes.ts";

export const CF_PAD_MAGIC = new Uint8Array([0x43, 0x46, 0x50, 0x31]); // ASCII "CFP1"
export const CF_PAD_HEADER_LEN = 8; // 4B magic + 4B big-endian uint32 payload_len
export const CF_PAD_VERSION = 1;

export const MESSAGE_PAD_BUCKETS: readonly number[] = Object.freeze([
  256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65520,
]);
export const MAX_MESSAGE_PAD_PLAINTEXT = 65520 - CF_PAD_HEADER_LEN; // 65512 B (<= 65536 w/ 16B GCM tag)

export const ATTACHMENT_SMALL_BUCKETS: readonly number[] = Object.freeze([4096, 16384, 65536]);
export const ATTACHMENT_BLOCK_SIZE = 65536;

export const CAPABILITY_DENIABLE_DM = "deniable_dm_v1";
export const CAPABILITY_CF_PAD = "cf_pad_v1";
export const CAPABILITY_DM_DELETE_ON_DELIVERY = "dm_delete_on_delivery";

export type DmRetentionMode = "archive" | "disappearing" | "delete_on_delivery";
export const VALID_DM_RETENTION_MODES: ReadonlySet<string> = new Set([
  "archive",
  "disappearing",
  "delete_on_delivery",
]);

export function hasCfPadMagic(data: Uint8Array): boolean {
  if (data.byteLength < CF_PAD_MAGIC.byteLength) return false;
  return (
    data[0] === CF_PAD_MAGIC[0] &&
    data[1] === CF_PAD_MAGIC[1] &&
    data[2] === CF_PAD_MAGIC[2] &&
    data[3] === CF_PAD_MAGIC[3]
  );
}

export function selectMessagePadBucket(payloadLen: number): number {
  if (!Number.isInteger(payloadLen) || payloadLen < 0) {
    throw new RangeError(`payloadLen must be a non-negative integer, got ${payloadLen}`);
  }
  const needed = CF_PAD_HEADER_LEN + payloadLen;
  for (const bucket of MESSAGE_PAD_BUCKETS) {
    if (needed <= bucket) return bucket;
  }
  throw new RangeError(
    `Message payload (${payloadLen} B) exceeds cf_pad_v1 max plaintext (${MAX_MESSAGE_PAD_PLAINTEXT} B)`,
  );
}

export function padMessagePayload(raw: Uint8Array): Uint8Array {
  const bucket = selectMessagePadBucket(raw.byteLength);
  const out = new Uint8Array(bucket); // zero-initialized
  out.set(CF_PAD_MAGIC, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(4, raw.byteLength, false); // big-endian
  out.set(raw, CF_PAD_HEADER_LEN);
  return out;
}

export function unpadMessagePayload(data: Uint8Array): Uint8Array {
  if (!hasCfPadMagic(data)) {
    return data;
  }
  if (data.byteLength < CF_PAD_HEADER_LEN) {
    throw new Error("Truncated cf_pad_v1 message header");
  }
  if (!MESSAGE_PAD_BUCKETS.includes(data.byteLength)) {
    throw new Error(`Invalid cf_pad_v1 message bucket size: ${data.byteLength}`);
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const payloadLen = view.getUint32(4, false);
  if (CF_PAD_HEADER_LEN + payloadLen > data.byteLength) {
    throw new Error(`cf_pad_v1 message payload_len (${payloadLen}) exceeds bucket (${data.byteLength})`);
  }
  const expectedBucket = selectMessagePadBucket(payloadLen);
  if (data.byteLength !== expectedBucket) {
    throw new Error(
      `Non-minimal cf_pad_v1 message bucket: got ${data.byteLength}, expected ${expectedBucket} for payload_len ${payloadLen}`,
    );
  }
  // Check every trailing byte is 0x00 without short-circuiting.
  let padOr = 0;
  for (let i = CF_PAD_HEADER_LEN + payloadLen; i < data.byteLength; i++) {
    padOr |= data[i];
  }
  if (padOr !== 0) {
    throw new Error("Non-zero padding byte detected in cf_pad_v1 message");
  }
  return data.subarray(CF_PAD_HEADER_LEN, CF_PAD_HEADER_LEN + payloadLen);
}

export function selectAttachmentPadBucket(
  payloadLen: number,
  maxPlaintextBytes?: number | null,
): number {
  if (!Number.isInteger(payloadLen) || payloadLen < 0) {
    throw new RangeError(`payloadLen must be a non-negative integer, got ${payloadLen}`);
  }
  const needed = CF_PAD_HEADER_LEN + payloadLen;
  if (maxPlaintextBytes !== undefined && maxPlaintextBytes !== null) {
    if (!Number.isInteger(maxPlaintextBytes) || maxPlaintextBytes < CF_PAD_HEADER_LEN) {
      throw new RangeError(`Invalid maxPlaintextBytes: ${maxPlaintextBytes}`);
    }
    if (needed > maxPlaintextBytes) {
      throw new RangeError(
        `Attachment payload (${payloadLen} B + ${CF_PAD_HEADER_LEN} B header) exceeds maxPlaintextBytes (${maxPlaintextBytes})`,
      );
    }
  }
  let bucket: number | null = null;
  for (const small of ATTACHMENT_SMALL_BUCKETS) {
    if (needed <= small) {
      bucket = small;
      break;
    }
  }
  if (bucket === null) {
    const blocks = Math.ceil(needed / ATTACHMENT_BLOCK_SIZE);
    bucket = blocks * ATTACHMENT_BLOCK_SIZE;
  }
  if (maxPlaintextBytes !== undefined && maxPlaintextBytes !== null && bucket > maxPlaintextBytes) {
    bucket = maxPlaintextBytes;
  }
  return bucket;
}

export function padAttachmentPayload(
  raw: Uint8Array,
  maxPlaintextBytes?: number | null,
): Uint8Array {
  const bucket = selectAttachmentPadBucket(raw.byteLength, maxPlaintextBytes);
  const out = new Uint8Array(bucket); // zero-initialized
  out.set(CF_PAD_MAGIC, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(4, raw.byteLength, false);
  out.set(raw, CF_PAD_HEADER_LEN);
  return out;
}

export function unpadAttachmentPayload(
  data: Uint8Array,
  maxPlaintextBytes?: number | null,
): Uint8Array {
  if (data.byteLength < CF_PAD_HEADER_LEN) {
    throw new Error("Truncated cf_pad_v1 attachment header");
  }
  if (!constantTimeEqual(data.subarray(0, CF_PAD_MAGIC.byteLength), CF_PAD_MAGIC)) {
    throw new Error("Invalid cf_pad_v1 attachment magic");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const payloadLen = view.getUint32(4, false);
  if (CF_PAD_HEADER_LEN + payloadLen > data.byteLength) {
    throw new Error(
      `cf_pad_v1 attachment payload_len (${payloadLen}) exceeds frame (${data.byteLength})`,
    );
  }
  const expectedBucket = selectAttachmentPadBucket(payloadLen, maxPlaintextBytes);
  if (data.byteLength !== expectedBucket) {
    throw new Error(
      `Non-minimal cf_pad_v1 attachment bucket: got ${data.byteLength}, expected ${expectedBucket} for payload_len ${payloadLen}`,
    );
  }
  let padOr = 0;
  for (let i = CF_PAD_HEADER_LEN + payloadLen; i < data.byteLength; i++) {
    padOr |= data[i];
  }
  if (padOr !== 0) {
    throw new Error("Non-zero padding byte detected in cf_pad_v1 attachment");
  }
  return data.subarray(CF_PAD_HEADER_LEN, CF_PAD_HEADER_LEN + payloadLen);
}
