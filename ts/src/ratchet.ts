/**
 * Phase 14.5 Post-Quantum Ratchets for Campfire (TypeScript / Node 24+ WebCrypto).
 *
 * Implements the locked Phase 14.5 normative specification matching
 * `vectors/pqc_ratchet_v1_vectors.json` byte-for-byte:
 *
 * - `SenderChainRatchet` (PQ-Megolm): per-sender symmetric `HKDF-SHA384` hash
 *   ratchet with bounded skipped-key cache (`MAX_SKIPPED_CHAIN_KEYS = 256`) and
 *   immediate `.fill(0)` zeroization.
 * - `PqxdhPrekeyManager`: signed `X25519 + ML-KEM-768` prekey bundles
 *   (`Ed25519 + ML-DSA-65` under `PREKEY_SIG_DOMAIN`), upload payload builder,
 *   and offline-capable `PQXDH` initiate/respond with and without OPKs.
 * - `SpqrDoubleRatchet`: Sparse Post-Quantum Double Ratchet for 1:1 DMs with
 *   symmetric `HKDF-SHA384` chain stepping, turn-by-turn `X25519` DH ratcheting,
 *   automatic sparse `ML-KEM-768` PQ ratcheting every `SPQR_KEM_INTERVAL = 16`
 *   turns, and manual `rekeyPq()`.
 *
 * Uses WebCrypto (`globalThis.crypto.subtle`) for `HKDF-SHA384`, `X25519`, and
 * `AES-256-GCM`, and delegates `ML-KEM-768` / hybrid signatures to `crypto.ts`
 * (or a caller-supplied `PqRatchetProvider`).
 *
 * Apache-2.0 License.
 */

import { b64Decode, b64Encode, concatBytes, hexDecode, hexEncode, utf8Encode, zeroBytes } from "./bytes.ts";
import {
  AES256GCM_NONCE_LEN,
  HYBRID_SIG_LEN,
  HYBRID_SIG_PUB_LEN,
  MLKEM768_CT_LEN,
  MLKEM768_PRIV_LEN,
  MLKEM768_PUB_LEN,
  MLKEM768_SEED_LEN,
  MLKEM768_SS_LEN,
  X25519_PRIV_LEN,
  X25519_PUB_LEN,
  X25519_SS_LEN,
  mlkem768Decapsulate,
  mlkem768Encapsulate,
  mlkem768Keygen,
  sigSign,
  sigVerify,
} from "./crypto.ts";

// ---------------------------------------------------------------------------
// Locked Phase 14.5 Normative Constants
// ---------------------------------------------------------------------------

export const SENDER_CHAIN_INIT_PREFIX = utf8Encode("campfire-sender-chain-v1|");
export const MSG_RATCHET_STEP_INFO = utf8Encode("campfire-msg-ratchet-v1");
export const MSG_RATCHET_AAD_PREFIX = utf8Encode("campfire-msg-ratchet-aad-v1|");
export const MAX_SKIPPED_CHAIN_KEYS = 256;

export const PREKEY_SIG_DOMAIN = utf8Encode("campfire-prekey-sig-v1|");
export const PQXDH_SALT = utf8Encode("campfire-pqxdh-v1");

export const SPQR_DH_RATCHET_INFO = utf8Encode("campfire-dm-dh-ratchet-v1");
export const SPQR_PQ_RATCHET_INFO = utf8Encode("campfire-dm-pq-ratchet-v1");
export const SPQR_CHAIN_STEP_INFO = utf8Encode("campfire-dm-chain-v1");
export const SPQR_KEM_INTERVAL = 16;
export const SPQR_AAD_PREFIX = utf8Encode("campfire-dm-ratchet-aad-v1|");

const KEY_LEN = 32;
const ZERO_X25519 = new Uint8Array(X25519_SS_LEN);
const X25519_PKCS8_PREFIX = hexDecode("302e020100300506032b656e04220420");

// ---------------------------------------------------------------------------
// Pluggable PQ Provider (defaults to Node 24 native ML-KEM-768 / Ed25519+ML-DSA-65)
// ---------------------------------------------------------------------------

export interface PqRatchetProvider {
  mlkemKeygen(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }>;
  mlkemEncapsulate(publicKey: Uint8Array): Promise<{ ciphertext: Uint8Array; sharedSecret: Uint8Array }>;
  mlkemDecapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>;
  hybridSign(ikSigPriv: Uint8Array, payload: Uint8Array, domainPrefix: Uint8Array): Promise<Uint8Array>;
  hybridVerify(
    ikSigPub: Uint8Array,
    payload: Uint8Array,
    signature: Uint8Array,
    domainPrefix: Uint8Array,
  ): Promise<boolean>;
}

export const defaultPqRatchetProvider: PqRatchetProvider = {
  async mlkemKeygen() {
    return mlkem768Keygen();
  },
  async mlkemEncapsulate(publicKey) {
    return mlkem768Encapsulate(publicKey);
  },
  async mlkemDecapsulate(privateKey, ciphertext) {
    return mlkem768Decapsulate(privateKey, ciphertext);
  },
  async hybridSign(ikSigPriv, payload, domainPrefix) {
    return new Uint8Array(sigSign(ikSigPriv, payload, domainPrefix));
  },
  async hybridVerify(ikSigPub, payload, signature, domainPrefix) {
    return sigVerify(ikSigPub, payload, signature, domainPrefix);
  },
};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class RatchetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RatchetError";
  }
}

export class SkippedKeyLimitError extends RatchetError {
  constructor(message: string) {
    super(message);
    this.name = "SkippedKeyLimitError";
  }
}

export class ReplayOrExpiredKeyError extends RatchetError {
  constructor(message: string) {
    super(message);
    this.name = "ReplayOrExpiredKeyError";
  }
}

class SpqrAeadAuthError extends RatchetError {
  constructor(message: string) {
    super(message);
    this.name = "SpqrAeadAuthError";
  }
}

// ---------------------------------------------------------------------------
// Internal Validation & WebCrypto Helpers
// ---------------------------------------------------------------------------

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

function strictInt(value: unknown, name: string, minValue = 0): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < minValue) {
    throw new RatchetError(`${name} must be an integer >= ${minValue}, got ${String(value)}`);
  }
  return value;
}

function normId(value: string, name: string, allowEmpty = false): string {
  if (typeof value !== "string") {
    throw new RatchetError(`${name} must be a string`);
  }
  if (value.includes("|")) {
    throw new RatchetError(`${name} must not contain '|'`);
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new RatchetError(`${name} must not contain control characters`);
    }
  }
  const norm = value.trim().toLowerCase();
  if (!allowEmpty && !norm) {
    throw new RatchetError(`${name} must be non-empty`);
  }
  return norm;
}

function requireLen(data: Uint8Array, expected: number, name: string): Uint8Array {
  if (!(data instanceof Uint8Array) || data.byteLength !== expected) {
    throw new RatchetError(`${name} must be ${expected} bytes, got ${data?.byteLength}`);
  }
  return data;
}

function decodeExactB64(value: unknown, expectedLen: number, name: string): Uint8Array {
  if (typeof value !== "string") {
    throw new RatchetError(`${name} must be a base64 string`);
  }
  const out = b64Decode(value);
  if (out.byteLength !== expectedLen) {
    throw new RatchetError(`${name} must decode to ${expectedLen} bytes, got ${out.byteLength}`);
  }
  return out;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i++) acc |= bytes[i];
  return acc === 0;
}

function cloneBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
}

function requireMlkemPriv(priv: Uint8Array, name: string): Uint8Array {
  if (priv.byteLength !== MLKEM768_PRIV_LEN && priv.byteLength !== MLKEM768_SEED_LEN) {
    throw new RatchetError(
      `${name} must be ${MLKEM768_PRIV_LEN} B (expanded) or ${MLKEM768_SEED_LEN} B (seed), got ${priv.byteLength}`,
    );
  }
  return priv;
}

export async function hkdfSha384WebCrypto(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  if (ikm.byteLength === 0) {
    throw new RatchetError("HKDF IKM must be non-empty");
  }
  if (length <= 0 || length > 255 * 48) {
    throw new RatchetError(`Invalid HKDF-SHA384 output length: ${length}`);
  }
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey("raw", toArrayBuffer(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-384",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(info),
    },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

async function aeadEncryptWebCrypto(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const cryptoKey = await subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
    cryptoKey,
    toArrayBuffer(plaintext),
  );
  return new Uint8Array(ct);
}

async function aeadDecryptWebCrypto(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const cryptoKey = await subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  try {
    const pt = await subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(nonce), additionalData: toArrayBuffer(aad) },
      cryptoKey,
      toArrayBuffer(ciphertext),
    );
    return new Uint8Array(pt);
  } catch {
    throw new RatchetError("AEAD authentication failed");
  }
}

export async function x25519KeygenWebCrypto(): Promise<{
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}> {
  const subtle = globalThis.crypto.subtle;
  const kp = (await subtle.generateKey({ name: "X25519" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  const privateKey = cloneBytes(pkcs8.subarray(pkcs8.byteLength - X25519_PRIV_LEN));
  zeroBytes(pkcs8);
  return { publicKey, privateKey };
}

export async function x25519DhWebCrypto(
  privBytes: Uint8Array,
  peerPubBytes: Uint8Array,
): Promise<Uint8Array> {
  requireLen(privBytes, X25519_PRIV_LEN, "x25519_priv");
  requireLen(peerPubBytes, X25519_PUB_LEN, "x25519_pub");
  const subtle = globalThis.crypto.subtle;
  const pkcs8 = concatBytes(X25519_PKCS8_PREFIX, privBytes);
  let privKey: CryptoKey;
  let pubKey: CryptoKey;
  try {
    privKey = await subtle.importKey("pkcs8", toArrayBuffer(pkcs8), { name: "X25519" }, false, [
      "deriveBits",
    ]);
    pubKey = await subtle.importKey("raw", toArrayBuffer(peerPubBytes), { name: "X25519" }, false, []);
  } finally {
    zeroBytes(pkcs8);
  }
  const bits = new Uint8Array(
    await subtle.deriveBits({ name: "X25519", public: pubKey }, privKey, 256),
  );
  if (isAllZero(bits) || bits.byteLength !== ZERO_X25519.byteLength) {
    zeroBytes(bits);
    throw new RatchetError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)");
  }
  return bits;
}

// ---------------------------------------------------------------------------
// Normative Primitive Derivations (Cross-Language Vector Entrypoints)
// ---------------------------------------------------------------------------

export async function deriveSenderChainKey0(
  cek: Uint8Array,
  channelId: string,
  epoch: number,
  senderDeviceId: string,
): Promise<Uint8Array> {
  requireLen(cek, KEY_LEN, "cek");
  const ep = strictInt(epoch, "epoch", 1);
  const ch = normId(channelId, "channel_id");
  const dev = normId(senderDeviceId, "sender_device_id");
  const info = concatBytes(SENDER_CHAIN_INIT_PREFIX, utf8Encode(`${ch}|${ep}|${dev}`));
  return hkdfSha384WebCrypto(cek, new Uint8Array(0), info, KEY_LEN);
}

export async function stepSenderChainKey(
  chainKey: Uint8Array,
): Promise<{ nextChainKey: Uint8Array; messageKey: Uint8Array }> {
  requireLen(chainKey, KEY_LEN, "chain_key");
  const okm = await hkdfSha384WebCrypto(chainKey, new Uint8Array(0), MSG_RATCHET_STEP_INFO, 64);
  try {
    return {
      nextChainKey: cloneBytes(okm.subarray(0, 32)),
      messageKey: cloneBytes(okm.subarray(32, 64)),
    };
  } finally {
    zeroBytes(okm);
  }
}

export function buildMsgRatchetAad(
  channelId: string,
  objUuid: string,
  authorId: string,
  epoch: number,
  senderDeviceId: string,
  chainIndex: number,
  replyToId?: string | null,
): Uint8Array {
  const ep = strictInt(epoch, "epoch", 1);
  const idx = strictInt(chainIndex, "chain_index", 0);
  const ch = normId(channelId, "channel_id");
  const obj = normId(objUuid, "obj_uuid");
  const auth = normId(authorId, "author_id");
  const dev = normId(senderDeviceId, "sender_device_id");
  const rep = replyToId ? normId(replyToId, "reply_to_id", true) : "";
  return concatBytes(
    MSG_RATCHET_AAD_PREFIX,
    utf8Encode(`${ch}|${obj}|${auth}|${ep}|${dev}|${idx}|${rep}`),
  );
}

export function buildPrekeySigPayload(
  deviceId: string,
  signedPrekeyId: number,
  spkX25519Pub: Uint8Array,
  spkMlkemPub: Uint8Array,
): Uint8Array {
  const dev = normId(deviceId, "device_id");
  const spkId = strictInt(signedPrekeyId, "signed_prekey_id", 1);
  requireLen(spkX25519Pub, X25519_PUB_LEN, "spk_x25519_pub");
  requireLen(spkMlkemPub, MLKEM768_PUB_LEN, "spk_mlkem_pub");
  return concatBytes(utf8Encode(`${dev}|${spkId}|`), spkX25519Pub, spkMlkemPub);
}

export async function derivePqxdhSk(params: {
  dhEkSpk: Uint8Array;
  dhIkSpk: Uint8Array;
  kemSsSpk: Uint8Array;
  dmId: string;
  initDeviceId: string;
  respDeviceId: string;
  dhEkOpk?: Uint8Array | null;
  kemSsOpk?: Uint8Array | null;
}): Promise<Uint8Array> {
  requireLen(params.dhEkSpk, X25519_SS_LEN, "dh_ek_spk");
  requireLen(params.dhIkSpk, X25519_SS_LEN, "dh_ik_spk");
  requireLen(params.kemSsSpk, MLKEM768_SS_LEN, "kem_ss_spk");
  if (isAllZero(params.dhEkSpk) || isAllZero(params.dhIkSpk)) {
    throw new RatchetError("Rejected all-zero X25519 shared secret in PQXDH");
  }
  const hasOpkDh = params.dhEkOpk !== undefined && params.dhEkOpk !== null;
  const hasOpkKem = params.kemSsOpk !== undefined && params.kemSsOpk !== null;
  if (hasOpkDh !== hasOpkKem) {
    throw new RatchetError("dhEkOpk and kemSsOpk must both be provided or both omitted");
  }
  let ikm: Uint8Array;
  if (hasOpkDh && hasOpkKem) {
    requireLen(params.dhEkOpk!, X25519_SS_LEN, "dh_ek_opk");
    if (isAllZero(params.dhEkOpk!)) {
      throw new RatchetError("Rejected all-zero X25519 OPK shared secret in PQXDH");
    }
    requireLen(params.kemSsOpk!, MLKEM768_SS_LEN, "kem_ss_opk");
    ikm = concatBytes(params.dhEkSpk, params.dhIkSpk, params.kemSsSpk, params.dhEkOpk!, params.kemSsOpk!);
  } else {
    ikm = concatBytes(params.dhEkSpk, params.dhIkSpk, params.kemSsSpk);
  }
  const info = utf8Encode(
    `${normId(params.dmId, "dm_id")}|${normId(params.initDeviceId, "init_device_id")}|${normId(params.respDeviceId, "resp_device_id")}`,
  );
  try {
    return await hkdfSha384WebCrypto(ikm, PQXDH_SALT, info, KEY_LEN);
  } finally {
    zeroBytes(ikm);
  }
}

export async function stepSpqrDhRatchet(
  rootKey: Uint8Array,
  x25519Dh: Uint8Array,
): Promise<{ nextRootKey: Uint8Array; newChainKey: Uint8Array }> {
  requireLen(rootKey, KEY_LEN, "root_key");
  requireLen(x25519Dh, X25519_SS_LEN, "x25519_dh");
  if (isAllZero(x25519Dh)) {
    throw new RatchetError("Rejected all-zero X25519 shared secret in SPQR DH ratchet");
  }
  const ikm = concatBytes(rootKey, x25519Dh);
  let okm: Uint8Array | null = null;
  try {
    okm = await hkdfSha384WebCrypto(ikm, new Uint8Array(0), SPQR_DH_RATCHET_INFO, 64);
    return {
      nextRootKey: cloneBytes(okm.subarray(0, 32)),
      newChainKey: cloneBytes(okm.subarray(32, 64)),
    };
  } finally {
    zeroBytes(ikm);
    zeroBytes(okm);
  }
}

export async function stepSpqrPqRatchet(
  rootKey: Uint8Array,
  kemSs: Uint8Array,
): Promise<{ nextRootKey: Uint8Array; newChainKey: Uint8Array }> {
  requireLen(rootKey, KEY_LEN, "root_key");
  requireLen(kemSs, MLKEM768_SS_LEN, "kem_ss");
  const ikm = concatBytes(rootKey, kemSs);
  let okm: Uint8Array | null = null;
  try {
    okm = await hkdfSha384WebCrypto(ikm, new Uint8Array(0), SPQR_PQ_RATCHET_INFO, 64);
    return {
      nextRootKey: cloneBytes(okm.subarray(0, 32)),
      newChainKey: cloneBytes(okm.subarray(32, 64)),
    };
  } finally {
    zeroBytes(ikm);
    zeroBytes(okm);
  }
}

export async function stepSpqrChain(
  chainKey: Uint8Array,
): Promise<{ nextChainKey: Uint8Array; messageKey: Uint8Array }> {
  requireLen(chainKey, KEY_LEN, "chain_key");
  const okm = await hkdfSha384WebCrypto(chainKey, new Uint8Array(0), SPQR_CHAIN_STEP_INFO, 64);
  try {
    return {
      nextChainKey: cloneBytes(okm.subarray(0, 32)),
      messageKey: cloneBytes(okm.subarray(32, 64)),
    };
  } finally {
    zeroBytes(okm);
  }
}

// ---------------------------------------------------------------------------
// 1. SenderChainRatchet (PQ-Megolm)
// ---------------------------------------------------------------------------

export interface RatchetedMessage {
  channelId: string;
  epoch: number;
  senderDeviceId: string;
  chainIndex: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  aad: Uint8Array;
}

export class SenderChainRatchet {
  private chainKey: Uint8Array;
  readonly channelId: string;
  readonly epoch: number;
  readonly senderDeviceId: string;
  nextIndex: number;
  private readonly skippedKeys: Map<number, Uint8Array> = new Map();
  private wiped = false;

  constructor(
    chainKey: Uint8Array,
    channelId: string,
    epoch: number,
    senderDeviceId: string,
    options?: { nextIndex?: number; skippedKeys?: Map<number, Uint8Array> | Record<string, Uint8Array> },
  ) {
    this.chainKey = cloneBytes(requireLen(chainKey, KEY_LEN, "chain_key"));
    this.channelId = normId(channelId, "channel_id");
    this.epoch = strictInt(epoch, "epoch", 1);
    this.senderDeviceId = normId(senderDeviceId, "sender_device_id");
    this.nextIndex = strictInt(options?.nextIndex ?? 0, "next_index", 0);
    if (options?.skippedKeys) {
      const entries =
        options.skippedKeys instanceof Map
          ? [...options.skippedKeys.entries()]
          : Object.entries(options.skippedKeys).map(([k, v]) => [Number.parseInt(k, 10), v] as [number, Uint8Array]);
      if (entries.length > MAX_SKIPPED_CHAIN_KEYS) {
        zeroBytes(this.chainKey);
        throw new SkippedKeyLimitError(
          `skippedKeys count ${entries.length} exceeds MAX_SKIPPED_CHAIN_KEYS (${MAX_SKIPPED_CHAIN_KEYS})`,
        );
      }
      for (const [idx, keyBytes] of entries) {
        const normIdx = strictInt(idx, "skipped_key_index", 0);
        if (normIdx >= this.nextIndex) {
          this.wipe();
          throw new RatchetError(`skipped_key index ${normIdx} must be < nextIndex (${this.nextIndex})`);
        }
        this.skippedKeys.set(normIdx, cloneBytes(requireLen(keyBytes, KEY_LEN, "skipped_message_key")));
      }
    }
  }

  static async fromCek(
    cek: Uint8Array,
    channelId: string,
    epoch: number,
    senderDeviceId: string,
  ): Promise<SenderChainRatchet> {
    const ck0 = await deriveSenderChainKey0(cek, channelId, epoch, senderDeviceId);
    try {
      return new SenderChainRatchet(ck0, channelId, epoch, senderDeviceId, { nextIndex: 0 });
    } finally {
      zeroBytes(ck0);
    }
  }

  static fromChainKey(
    chainKey: Uint8Array,
    channelId: string,
    epoch: number,
    senderDeviceId: string,
    nextIndex = 0,
  ): SenderChainRatchet {
    return new SenderChainRatchet(chainKey, channelId, epoch, senderDeviceId, { nextIndex });
  }

  private ensureAlive(): void {
    if (this.wiped) {
      throw new RatchetError("SenderChainRatchet has been wiped");
    }
  }

  get skippedKeyCount(): number {
    return this.skippedKeys.size;
  }

  chainKeySnapshot(): Uint8Array {
    this.ensureAlive();
    return cloneBytes(this.chainKey);
  }

  async encryptNext(
    objUuid: string,
    authorId: string,
    plaintext: Uint8Array,
    options?: { replyToId?: string | null; nonce?: Uint8Array },
  ): Promise<RatchetedMessage> {
    this.ensureAlive();
    const idx = this.nextIndex;
    const aad = buildMsgRatchetAad(
      this.channelId,
      objUuid,
      authorId,
      this.epoch,
      this.senderDeviceId,
      idx,
      options?.replyToId ?? null,
    );
    const nonce = options?.nonce
      ? cloneBytes(requireLen(options.nonce, AES256GCM_NONCE_LEN, "nonce"))
      : globalThis.crypto.getRandomValues(new Uint8Array(AES256GCM_NONCE_LEN));
    const { nextChainKey, messageKey } = await stepSenderChainKey(this.chainKey);
    try {
      const ciphertext = await aeadEncryptWebCrypto(messageKey, nonce, plaintext, aad);
      zeroBytes(this.chainKey);
      this.chainKey = nextChainKey;
      this.nextIndex = idx + 1;
      return {
        channelId: this.channelId,
        epoch: this.epoch,
        senderDeviceId: this.senderDeviceId,
        chainIndex: idx,
        nonce,
        ciphertext,
        aad,
      };
    } catch (err) {
      zeroBytes(nextChainKey);
      throw err;
    } finally {
      zeroBytes(messageKey);
    }
  }

  async decryptAt(
    chainIndex: number,
    objUuid: string,
    authorId: string,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    options?: { replyToId?: string | null },
  ): Promise<Uint8Array> {
    this.ensureAlive();
    const idx = strictInt(chainIndex, "chain_index", 0);
    requireLen(nonce, AES256GCM_NONCE_LEN, "nonce");
    const aad = buildMsgRatchetAad(
      this.channelId,
      objUuid,
      authorId,
      this.epoch,
      this.senderDeviceId,
      idx,
      options?.replyToId ?? null,
    );

    const cached = this.skippedKeys.get(idx);
    if (cached) {
      const plaintext = await aeadDecryptWebCrypto(cached, nonce, ciphertext, aad);
      this.skippedKeys.delete(idx);
      zeroBytes(cached);
      return plaintext;
    }

    if (idx < this.nextIndex) {
      throw new ReplayOrExpiredKeyError(
        `Chain index ${idx} is behind current nextIndex ${this.nextIndex} and not cached`,
      );
    }

    const skipCount = idx - this.nextIndex;
    if (skipCount > MAX_SKIPPED_CHAIN_KEYS) {
      throw new SkippedKeyLimitError(
        `Cannot skip ${skipCount} keys (max ${MAX_SKIPPED_CHAIN_KEYS})`,
      );
    }

    let tempCk = cloneBytes(this.chainKey);
    const tempSkipped = new Map<number, Uint8Array>();
    let targetMk: Uint8Array | null = null;
    try {
      for (let cursor = this.nextIndex; cursor <= idx; cursor++) {
        const step = await stepSenderChainKey(tempCk);
        zeroBytes(tempCk);
        tempCk = step.nextChainKey;
        if (cursor < idx) {
          tempSkipped.set(cursor, step.messageKey);
        } else {
          targetMk = step.messageKey;
        }
      }
      const plaintext = await aeadDecryptWebCrypto(targetMk!, nonce, ciphertext, aad);
      zeroBytes(this.chainKey);
      this.chainKey = cloneBytes(tempCk);
      this.nextIndex = idx + 1;
      for (const [sIdx, sKey] of tempSkipped.entries()) {
        this.skippedKeys.set(sIdx, sKey);
      }
      tempSkipped.clear();
      while (this.skippedKeys.size > MAX_SKIPPED_CHAIN_KEYS) {
        let oldest = Infinity;
        for (const k of this.skippedKeys.keys()) {
          if (k < oldest) oldest = k;
        }
        const evicted = this.skippedKeys.get(oldest);
        this.skippedKeys.delete(oldest);
        zeroBytes(evicted);
      }
      return plaintext;
    } finally {
      zeroBytes(targetMk);
      zeroBytes(tempCk);
      for (const v of tempSkipped.values()) zeroBytes(v);
      tempSkipped.clear();
    }
  }

  exportState(): Record<string, any> {
    this.ensureAlive();
    const skipped: Record<string, string> = {};
    const keys = [...this.skippedKeys.keys()].sort((a, b) => a - b);
    for (const k of keys) {
      skipped[String(k)] = b64Encode(this.skippedKeys.get(k)!);
    }
    return {
      channel_id: this.channelId,
      epoch: this.epoch,
      sender_device_id: this.senderDeviceId,
      next_index: this.nextIndex,
      chain_key: b64Encode(this.chainKey),
      skipped_keys: skipped,
    };
  }

  static importState(state: Record<string, any>): SenderChainRatchet {
    const rawSkipped = (state.skipped_keys ?? {}) as Record<string, string>;
    const skipped = new Map<number, Uint8Array>();
    for (const [k, v] of Object.entries(rawSkipped)) {
      skipped.set(Number.parseInt(k, 10), decodeExactB64(v, KEY_LEN, `skipped_keys[${k}]`));
    }
    return new SenderChainRatchet(
      decodeExactB64(state.chain_key, KEY_LEN, "chain_key"),
      String(state.channel_id),
      Number(state.epoch),
      String(state.sender_device_id),
      { nextIndex: Number(state.next_index), skippedKeys: skipped },
    );
  }

  wipe(): void {
    zeroBytes(this.chainKey);
    for (const v of this.skippedKeys.values()) zeroBytes(v);
    this.skippedKeys.clear();
    this.wiped = true;
  }
}

// ---------------------------------------------------------------------------
// 2. PqxdhPrekeyManager
// ---------------------------------------------------------------------------

export interface OneTimePrekeyRecord {
  opkId: number;
  x25519Pub: Uint8Array;
  x25519Priv: Uint8Array;
  mlkemPub: Uint8Array;
  mlkemPriv: Uint8Array;
}

export interface PqxdhBundle {
  deviceId: string;
  signedPrekeyId: number;
  spkX25519Pub: Uint8Array;
  spkX25519Priv: Uint8Array;
  spkMlkemPub: Uint8Array;
  spkMlkemPriv: Uint8Array;
  signedPrekeySig: Uint8Array;
  oneTimePrekeys: Map<number, OneTimePrekeyRecord>;
}

export interface PqxdhInitHeader {
  dmId: string;
  initDeviceId: string;
  respDeviceId: string;
  signedPrekeyId: number;
  oneTimePrekeyId: number | null;
  ekX25519Pub: Uint8Array;
  kemCtSpk: Uint8Array;
  kemCtOpk: Uint8Array | null;
  ikX25519Pub?: Uint8Array | null;
}

const X25519_BASEPOINT = (() => {
  const b = new Uint8Array(32);
  b[0] = 9;
  return b;
})();

export function pqxdhInitHeaderToDict(header: PqxdhInitHeader): Record<string, any> {
  const out: Record<string, any> = {
    dm_id: header.dmId,
    init_device_id: header.initDeviceId,
    resp_device_id: header.respDeviceId,
    signed_prekey_id: header.signedPrekeyId,
    one_time_prekey_id: header.oneTimePrekeyId,
    ek_x25519_pub: b64Encode(header.ekX25519Pub),
    kem_ct_spk: b64Encode(header.kemCtSpk),
  };
  if (header.kemCtOpk) {
    out.kem_ct_opk = b64Encode(header.kemCtOpk);
  }
  if (header.ikX25519Pub) {
    out.ik_x25519_pub = b64Encode(header.ikX25519Pub);
  }
  return out;
}

export function pqxdhInitHeaderFromDict(data: Record<string, any>): PqxdhInitHeader {
  if (!data || typeof data !== "object") {
    throw new RatchetError("pqxdh_init must be an object");
  }
  const pickB64 = (a: string, b: string, required: boolean): string | null => {
    const hasA = data[a] !== undefined && data[a] !== null;
    const hasB = data[b] !== undefined && data[b] !== null;
    if (hasA && hasB && String(data[a]) !== String(data[b])) {
      throw new RatchetError(`Conflicting pqxdh_init fields '${a}' and '${b}'`);
    }
    const v = hasA ? data[a] : hasB ? data[b] : null;
    if (v === null || v === undefined || String(v).trim() === "") {
      if (required) throw new RatchetError(`Missing pqxdh_init field '${a}'`);
      return null;
    }
    return String(v).trim();
  };
  const hasOpkA = data.one_time_prekey_id !== undefined && data.one_time_prekey_id !== null;
  const hasOpkB = data.opk_id !== undefined && data.opk_id !== null;
  if (hasOpkA && hasOpkB && Number(data.one_time_prekey_id) !== Number(data.opk_id)) {
    throw new RatchetError("Conflicting pqxdh_init fields 'one_time_prekey_id' and 'opk_id'");
  }
  const opkRaw = hasOpkA ? data.one_time_prekey_id : hasOpkB ? data.opk_id : null;
  const oneTimePrekeyId =
    opkRaw === null || opkRaw === undefined
      ? null
      : strictInt(Number(opkRaw), "one_time_prekey_id", 1);
  const ekB64 = pickB64("ek_x25519_pub", "ek_x25519_pub_b64", true)!;
  const spkCtB64 = pickB64("kem_ct_spk", "spk_kem_ct_b64", true)!;
  const opkCtB64 = pickB64("kem_ct_opk", "opk_kem_ct_b64", false);
  const ikB64 = pickB64("ik_x25519_pub", "ik_x25519_pub_b64", false);
  return {
    dmId: normId(String(data.dm_id), "dm_id"),
    initDeviceId: normId(String(data.init_device_id), "init_device_id"),
    respDeviceId: normId(String(data.resp_device_id), "resp_device_id"),
    signedPrekeyId: strictInt(Number(data.signed_prekey_id), "signed_prekey_id", 1),
    oneTimePrekeyId,
    ekX25519Pub: decodeExactB64(ekB64, X25519_PUB_LEN, "ek_x25519_pub"),
    kemCtSpk: decodeExactB64(spkCtB64, MLKEM768_CT_LEN, "kem_ct_spk"),
    kemCtOpk: opkCtB64 ? decodeExactB64(opkCtB64, MLKEM768_CT_LEN, "kem_ct_opk") : null,
    ikX25519Pub: ikB64 ? decodeExactB64(ikB64, X25519_PUB_LEN, "ik_x25519_pub") : null,
  };
}

export interface PqxdhInitResult {
  sharedSecret: Uint8Array;
  header: PqxdhInitHeader;
}

export class PqxdhPrekeyManager {
  private bundle: PqxdhBundle | null = null;
  private readonly pq: PqRatchetProvider;

  constructor(bundle?: PqxdhBundle | null, pqProvider?: PqRatchetProvider) {
    this.bundle = bundle ?? null;
    this.pq = pqProvider ?? defaultPqRatchetProvider;
  }

  get currentBundle(): PqxdhBundle | null {
    return this.bundle;
  }

  static async generateBundle(
    deviceId: string,
    ikSigPriv: Uint8Array,
    options?: {
      signedPrekeyId?: number;
      opkCount?: number;
      startOpkId?: number;
      pqProvider?: PqRatchetProvider;
    },
  ): Promise<PqxdhBundle> {
    const pq = options?.pqProvider ?? defaultPqRatchetProvider;
    const normDev = normId(deviceId, "device_id");
    const spkId = strictInt(options?.signedPrekeyId ?? 1, "signed_prekey_id", 1);
    const count = strictInt(options?.opkCount ?? 10, "opk_count", 0);
    const startId = strictInt(options?.startOpkId ?? 1, "start_opk_id", 0);

    const spkX = await x25519KeygenWebCrypto();
    const spkMl = await pq.mlkemKeygen();
    const payload = buildPrekeySigPayload(normDev, spkId, spkX.publicKey, spkMl.publicKey);
    const spkSig = await pq.hybridSign(ikSigPriv, payload, PREKEY_SIG_DOMAIN);

    const oneTimePrekeys = new Map<number, OneTimePrekeyRecord>();
    for (let i = 0; i < count; i++) {
      const opkId = startId + i;
      const ox = await x25519KeygenWebCrypto();
      const oml = await pq.mlkemKeygen();
      oneTimePrekeys.set(opkId, {
        opkId,
        x25519Pub: ox.publicKey,
        x25519Priv: ox.privateKey,
        mlkemPub: oml.publicKey,
        mlkemPriv: oml.privateKey,
      });
    }

    return {
      deviceId: normDev,
      signedPrekeyId: spkId,
      spkX25519Pub: spkX.publicKey,
      spkX25519Priv: spkX.privateKey,
      spkMlkemPub: spkMl.publicKey,
      spkMlkemPriv: spkMl.privateKey,
      signedPrekeySig: spkSig,
      oneTimePrekeys,
    };
  }

  async createAndStoreBundle(
    deviceId: string,
    ikSigPriv: Uint8Array,
    options?: { signedPrekeyId?: number; opkCount?: number; startOpkId?: number },
  ): Promise<PqxdhBundle> {
    this.wipe();
    this.bundle = await PqxdhPrekeyManager.generateBundle(deviceId, ikSigPriv, {
      ...options,
      pqProvider: this.pq,
    });
    return this.bundle;
  }

  buildUploadPayload(bundle?: PqxdhBundle | null, maxOpks?: number): Record<string, any> {
    const target = bundle ?? this.bundle;
    if (!target) {
      throw new RatchetError("No PqxdhBundle available to build upload payload");
    }
    let opks = [...target.oneTimePrekeys.values()];
    if (maxOpks !== undefined) {
      opks = opks.slice(0, strictInt(maxOpks, "max_opks", 0));
    }
    return {
      device_id: target.deviceId,
      signed_prekey_id: target.signedPrekeyId,
      spk_x25519_pub_b64: b64Encode(target.spkX25519Pub),
      spk_mlkem_pub_b64: b64Encode(target.spkMlkemPub),
      spk_sig_b64: b64Encode(target.signedPrekeySig),
      one_time_prekeys: opks.map((opk) => ({
        opk_id: opk.opkId,
        opk_x25519_pub_b64: b64Encode(opk.x25519Pub),
        opk_mlkem_pub_b64: b64Encode(opk.mlkemPub),
      })),
    };
  }

  static async verifyRemoteBundle(
    remoteBundle: Record<string, any>,
    respIkSigPub: Uint8Array,
    pqProvider: PqRatchetProvider = defaultPqRatchetProvider,
  ): Promise<{
    respDeviceId: string;
    spkId: number;
    spkX25519Pub: Uint8Array;
    spkMlkemPub: Uint8Array;
    opk: { opkId: number; x25519Pub: Uint8Array; mlkemPub: Uint8Array } | null;
  }> {
    if (respIkSigPub.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new RatchetError(`respIkSigPub must be ${HYBRID_SIG_PUB_LEN} bytes`);
    }
    const respDeviceId = normId(String(remoteBundle.device_id), "device_id");
    const spkId = strictInt(remoteBundle.signed_prekey_id, "signed_prekey_id", 1);
    const spkX25519Pub = decodeExactB64(
      remoteBundle.spk_x25519_pub_b64,
      X25519_PUB_LEN,
      "spk_x25519_pub_b64",
    );
    const spkMlkemPub = decodeExactB64(
      remoteBundle.spk_mlkem_pub_b64,
      MLKEM768_PUB_LEN,
      "spk_mlkem_pub_b64",
    );
    const spkSig = decodeExactB64(
      remoteBundle.spk_sig_b64,
      HYBRID_SIG_LEN,
      "spk_sig_b64",
    );
    const payload = buildPrekeySigPayload(respDeviceId, spkId, spkX25519Pub, spkMlkemPub);
    const ok = await pqProvider.hybridVerify(respIkSigPub, payload, spkSig, PREKEY_SIG_DOMAIN);
    if (!ok) {
      throw new RatchetError(`Invalid spk_sig_b64 for device ${respDeviceId}`);
    }
    let opk: { opkId: number; x25519Pub: Uint8Array; mlkemPub: Uint8Array } | null = null;
    const rawOpk =
      remoteBundle.one_time_prekey ??
      (Array.isArray(remoteBundle.one_time_prekeys) ? remoteBundle.one_time_prekeys[0] : null);
    if (rawOpk && typeof rawOpk === "object") {
      opk = {
        opkId: strictInt(rawOpk.opk_id, "opk_id", 0),
        x25519Pub: decodeExactB64(
          rawOpk.opk_x25519_pub_b64,
          X25519_PUB_LEN,
          "opk_x25519_pub_b64",
        ),
        mlkemPub: decodeExactB64(
          rawOpk.opk_mlkem_pub_b64,
          MLKEM768_PUB_LEN,
          "opk_mlkem_pub_b64",
        ),
      };
    }
    return { respDeviceId, spkId, spkX25519Pub, spkMlkemPub, opk };
  }

  static async initiate(params: {
    dmId: string;
    initDeviceId: string;
    initIkX25519Priv: Uint8Array;
    remoteBundle: Record<string, any>;
    respIkSigPub: Uint8Array;
    useOpk?: boolean;
    pqProvider?: PqRatchetProvider;
  }): Promise<PqxdhInitResult> {
    const pq = params.pqProvider ?? defaultPqRatchetProvider;
    const verified = await PqxdhPrekeyManager.verifyRemoteBundle(
      params.remoteBundle,
      params.respIkSigPub,
      pq,
    );
    const dmId = normId(params.dmId, "dm_id");
    const initDeviceId = normId(params.initDeviceId, "init_device_id");
    const ek = await x25519KeygenWebCrypto();
    let dhEkSpk: Uint8Array | null = null;
    let dhIkSpk: Uint8Array | null = null;
    let kemSsSpk: Uint8Array | null = null;
    let dhEkOpk: Uint8Array | null = null;
    let kemSsOpk: Uint8Array | null = null;
    try {
      dhEkSpk = await x25519DhWebCrypto(ek.privateKey, verified.spkX25519Pub);
      dhIkSpk = await x25519DhWebCrypto(params.initIkX25519Priv, verified.spkX25519Pub);
      const spkEnc = await pq.mlkemEncapsulate(verified.spkMlkemPub);
      kemSsSpk = spkEnc.sharedSecret;

      let oneTimePrekeyId: number | null = null;
      let kemCtOpk: Uint8Array | null = null;
      if ((params.useOpk ?? true) && verified.opk) {
        oneTimePrekeyId = verified.opk.opkId;
        dhEkOpk = await x25519DhWebCrypto(ek.privateKey, verified.opk.x25519Pub);
        const opkEnc = await pq.mlkemEncapsulate(verified.opk.mlkemPub);
        kemCtOpk = opkEnc.ciphertext;
        kemSsOpk = opkEnc.sharedSecret;
      }

      const sharedSecret = await derivePqxdhSk({
        dhEkSpk,
        dhIkSpk,
        kemSsSpk,
        dmId,
        initDeviceId,
        respDeviceId: verified.respDeviceId,
        dhEkOpk,
        kemSsOpk,
      });
      const ikX25519Pub = await x25519DhWebCrypto(params.initIkX25519Priv, X25519_BASEPOINT);
      return {
        sharedSecret,
        header: {
          dmId,
          initDeviceId,
          respDeviceId: verified.respDeviceId,
          signedPrekeyId: verified.spkId,
          oneTimePrekeyId,
          ekX25519Pub: ek.publicKey,
          kemCtSpk: spkEnc.ciphertext,
          kemCtOpk,
          ikX25519Pub,
        },
      };
    } finally {
      zeroBytes(ek.privateKey);
      zeroBytes(dhEkSpk);
      zeroBytes(dhIkSpk);
      zeroBytes(kemSsSpk);
      zeroBytes(dhEkOpk);
      zeroBytes(kemSsOpk);
    }
  }

  async respond(params: {
    header: PqxdhInitHeader;
    initIkX25519Pub?: Uint8Array | null;
    bundle?: PqxdhBundle | null;
  }): Promise<Uint8Array> {
    const target = params.bundle ?? this.bundle;
    if (!target) {
      throw new RatchetError("No PqxdhBundle available to respond to PQXDH");
    }
    const { header } = params;
    const initIkPub = params.initIkX25519Pub ?? header.ikX25519Pub ?? null;
    if (!initIkPub) {
      throw new RatchetError("Missing initIkX25519Pub in PQXDH respond()");
    }
    if (header.respDeviceId !== target.deviceId) {
      throw new RatchetError(
        `Header respDeviceId ${header.respDeviceId} does not match bundle ${target.deviceId}`,
      );
    }
    if (header.signedPrekeyId !== target.signedPrekeyId) {
      throw new RatchetError(
        `Unknown signedPrekeyId ${header.signedPrekeyId} (expected ${target.signedPrekeyId})`,
      );
    }
    let opkRecord: OneTimePrekeyRecord | null = null;
    if (header.oneTimePrekeyId !== null) {
      if (!header.kemCtOpk) {
        throw new RatchetError("Header includes oneTimePrekeyId without kemCtOpk");
      }
      opkRecord = target.oneTimePrekeys.get(header.oneTimePrekeyId) ?? null;
      if (!opkRecord) {
        throw new ReplayOrExpiredKeyError(
          `One-time prekey ${header.oneTimePrekeyId} missing or already consumed`,
        );
      }
      target.oneTimePrekeys.delete(header.oneTimePrekeyId);
    } else if (header.kemCtOpk) {
      throw new RatchetError("Header includes kemCtOpk without oneTimePrekeyId");
    }

    let dhEkSpk: Uint8Array | null = null;
    let dhIkSpk: Uint8Array | null = null;
    let kemSsSpk: Uint8Array | null = null;
    let dhEkOpk: Uint8Array | null = null;
    let kemSsOpk: Uint8Array | null = null;
    try {
      dhEkSpk = await x25519DhWebCrypto(target.spkX25519Priv, header.ekX25519Pub);
      dhIkSpk = await x25519DhWebCrypto(target.spkX25519Priv, initIkPub);
      kemSsSpk = await this.pq.mlkemDecapsulate(target.spkMlkemPriv, header.kemCtSpk);
      if (opkRecord && header.kemCtOpk) {
        dhEkOpk = await x25519DhWebCrypto(opkRecord.x25519Priv, header.ekX25519Pub);
        kemSsOpk = await this.pq.mlkemDecapsulate(opkRecord.mlkemPriv, header.kemCtOpk);
      }
      return await derivePqxdhSk({
        dhEkSpk,
        dhIkSpk,
        kemSsSpk,
        dmId: header.dmId,
        initDeviceId: header.initDeviceId,
        respDeviceId: header.respDeviceId,
        dhEkOpk,
        kemSsOpk,
      });
    } finally {
      zeroBytes(dhEkSpk);
      zeroBytes(dhIkSpk);
      zeroBytes(kemSsSpk);
      zeroBytes(dhEkOpk);
      zeroBytes(kemSsOpk);
      if (opkRecord) {
        zeroBytes(opkRecord.x25519Priv);
        zeroBytes(opkRecord.mlkemPriv);
      }
    }
  }

  wipe(): void {
    if (this.bundle) {
      zeroBytes(this.bundle.spkX25519Priv);
      zeroBytes(this.bundle.spkMlkemPriv);
      for (const opk of this.bundle.oneTimePrekeys.values()) {
        zeroBytes(opk.x25519Priv);
        zeroBytes(opk.mlkemPriv);
      }
      this.bundle.oneTimePrekeys.clear();
      this.bundle = null;
    }
  }
}

// ---------------------------------------------------------------------------
// 3. SpqrDoubleRatchet
// ---------------------------------------------------------------------------

export interface SpqrHeader {
  dhPub: Uint8Array;
  prevChainLen: number;
  msgIndex: number;
  dhTurn: number;
  pqEpoch: number;
  pqPub?: Uint8Array | null;
  pqCt?: Uint8Array | null;
}

export interface SpqrCiphertext {
  header: SpqrHeader;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  aad: Uint8Array;
}

async function buildSpqrAad(dmId: string, header: SpqrHeader): Promise<Uint8Array> {
  const extraInput = concatBytes(
    header.pqCt ?? new Uint8Array(0),
    header.pqPub ?? new Uint8Array(0),
  );
  const digest = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-384", toArrayBuffer(extraInput)),
  );
  return concatBytes(
    SPQR_AAD_PREFIX,
    utf8Encode(
      `${dmId}|${hexEncode(header.dhPub)}|${header.prevChainLen}|${header.msgIndex}|${header.dhTurn}|${header.pqEpoch}|${hexEncode(digest)}`,
    ),
  );
}

function spqrCacheKey(dhPub: Uint8Array, pqEpoch: number, msgIndex: number): string {
  return `${hexEncode(dhPub)}:${pqEpoch}:${msgIndex}`;
}

export class SpqrDoubleRatchet {
  readonly dmId: string;
  private rootKey: Uint8Array;
  private localDhPriv: Uint8Array;
  private _localDhPub: Uint8Array;
  private localPqPriv: Uint8Array;
  private _localPqPub: Uint8Array;
  private prevLocalPqPriv: Uint8Array | null;
  private remoteDhPub: Uint8Array | null;
  private remotePqPub: Uint8Array | null;
  private sendChainKey: Uint8Array | null;
  private recvChainKey: Uint8Array | null;
  sendN: number;
  recvN: number;
  prevChainLen: number;
  dhTurn: number;
  turnsSincePq: number;
  pqEpoch: number;
  remotePqEpoch: number;
  readonly kemInterval: number;
  private pendingPqRekey = false;
  private wiped = false;
  private readonly skippedKeys: Map<string, Uint8Array> = new Map();
  private readonly pq: PqRatchetProvider;

  constructor(params: {
    dmId: string;
    rootKey: Uint8Array;
    localDhPriv: Uint8Array;
    localDhPub: Uint8Array;
    localPqPriv: Uint8Array;
    localPqPub: Uint8Array;
    prevLocalPqPriv?: Uint8Array | null;
    remoteDhPub?: Uint8Array | null;
    remotePqPub?: Uint8Array | null;
    sendChainKey?: Uint8Array | null;
    recvChainKey?: Uint8Array | null;
    sendN?: number;
    recvN?: number;
    prevChainLen?: number;
    dhTurn?: number;
    turnsSincePq?: number;
    pqEpoch?: number;
    remotePqEpoch?: number;
    kemInterval?: number;
    skippedKeys?: Map<string, Uint8Array>;
    pqProvider?: PqRatchetProvider;
  }) {
    this.dmId = normId(params.dmId, "dm_id");
    this.rootKey = cloneBytes(requireLen(params.rootKey, KEY_LEN, "root_key"));
    this.localDhPriv = cloneBytes(requireLen(params.localDhPriv, X25519_PRIV_LEN, "local_dh_priv"));
    this._localDhPub = cloneBytes(requireLen(params.localDhPub, X25519_PUB_LEN, "local_dh_pub"));
    this.localPqPriv = cloneBytes(requireMlkemPriv(params.localPqPriv, "local_pq_priv"));
    this._localPqPub = cloneBytes(requireLen(params.localPqPub, MLKEM768_PUB_LEN, "local_pq_pub"));
    this.prevLocalPqPriv = params.prevLocalPqPriv
      ? cloneBytes(requireMlkemPriv(params.prevLocalPqPriv, "prev_local_pq_priv"))
      : null;
    this.remoteDhPub = params.remoteDhPub
      ? cloneBytes(requireLen(params.remoteDhPub, X25519_PUB_LEN, "remote_dh_pub"))
      : null;
    this.remotePqPub = params.remotePqPub
      ? cloneBytes(requireLen(params.remotePqPub, MLKEM768_PUB_LEN, "remote_pq_pub"))
      : null;
    this.sendChainKey = params.sendChainKey
      ? cloneBytes(requireLen(params.sendChainKey, KEY_LEN, "send_chain_key"))
      : null;
    this.recvChainKey = params.recvChainKey
      ? cloneBytes(requireLen(params.recvChainKey, KEY_LEN, "recv_chain_key"))
      : null;
    this.sendN = strictInt(params.sendN ?? 0, "send_n", 0);
    this.recvN = strictInt(params.recvN ?? 0, "recv_n", 0);
    this.prevChainLen = strictInt(params.prevChainLen ?? 0, "prev_chain_len", 0);
    this.dhTurn = strictInt(params.dhTurn ?? 0, "dh_turn", 0);
    this.turnsSincePq = strictInt(params.turnsSincePq ?? 0, "turns_since_pq", 0);
    this.pqEpoch = strictInt(params.pqEpoch ?? 0, "pq_epoch", 0);
    this.remotePqEpoch = strictInt(params.remotePqEpoch ?? 0, "remote_pq_epoch", 0);
    this.kemInterval = strictInt(params.kemInterval ?? SPQR_KEM_INTERVAL, "kem_interval", 1);
    this.pq = params.pqProvider ?? defaultPqRatchetProvider;
    if (params.skippedKeys) {
      if (params.skippedKeys.size > MAX_SKIPPED_CHAIN_KEYS) {
        this.wipe();
        throw new SkippedKeyLimitError(
          `skippedKeys count ${params.skippedKeys.size} exceeds MAX_SKIPPED_CHAIN_KEYS`,
        );
      }
      for (const [k, v] of params.skippedKeys.entries()) {
        this.skippedKeys.set(k, cloneBytes(requireLen(v, KEY_LEN, "skipped_key")));
      }
    }
  }

  static async initAlice(params: {
    dmId: string;
    sharedSecret: Uint8Array;
    remoteDhPub: Uint8Array;
    remotePqPub: Uint8Array;
    kemInterval?: number;
    pqProvider?: PqRatchetProvider;
  }): Promise<SpqrDoubleRatchet> {
    const pq = params.pqProvider ?? defaultPqRatchetProvider;
    const dh = await x25519KeygenWebCrypto();
    const pqKp = await pq.mlkemKeygen();
    let dhSs: Uint8Array | null = null;
    try {
      dhSs = await x25519DhWebCrypto(dh.privateKey, params.remoteDhPub);
      const { nextRootKey, newChainKey } = await stepSpqrDhRatchet(params.sharedSecret, dhSs);
      return new SpqrDoubleRatchet({
        dmId: params.dmId,
        rootKey: nextRootKey,
        localDhPriv: dh.privateKey,
        localDhPub: dh.publicKey,
        localPqPriv: pqKp.privateKey,
        localPqPub: pqKp.publicKey,
        remoteDhPub: params.remoteDhPub,
        remotePqPub: params.remotePqPub,
        sendChainKey: newChainKey,
        recvChainKey: null,
        kemInterval: params.kemInterval,
        pqProvider: pq,
      });
    } finally {
      zeroBytes(dhSs);
      zeroBytes(dh.privateKey);
      zeroBytes(pqKp.privateKey);
    }
  }

  static initBob(params: {
    dmId: string;
    sharedSecret: Uint8Array;
    localDhPriv: Uint8Array;
    localDhPub: Uint8Array;
    localPqPriv: Uint8Array;
    localPqPub: Uint8Array;
    kemInterval?: number;
    pqProvider?: PqRatchetProvider;
  }): SpqrDoubleRatchet {
    return new SpqrDoubleRatchet({
      dmId: params.dmId,
      rootKey: params.sharedSecret,
      localDhPriv: params.localDhPriv,
      localDhPub: params.localDhPub,
      localPqPriv: params.localPqPriv,
      localPqPub: params.localPqPub,
      kemInterval: params.kemInterval,
      pqProvider: params.pqProvider,
    });
  }

  private ensureAlive(): void {
    if (this.wiped) {
      throw new RatchetError("SpqrDoubleRatchet has been wiped");
    }
  }

  get localDhPub(): Uint8Array {
    return cloneBytes(this._localDhPub);
  }

  get localPqPub(): Uint8Array {
    return cloneBytes(this._localPqPub);
  }

  get skippedKeyCount(): number {
    return this.skippedKeys.size;
  }

  rekeyPq(): void {
    this.ensureAlive();
    if (!this.remotePqPub) {
      throw new RatchetError("Cannot execute PQ rekey before receiving remote ML-KEM-768 public key");
    }
    this.pendingPqRekey = true;
  }

  async encrypt(plaintext: Uint8Array, options?: { nonce?: Uint8Array }): Promise<SpqrCiphertext> {
    this.ensureAlive();
    if (!this.sendChainKey) {
      throw new RatchetError("Send chain is not initialized; receive the peer's message first");
    }
    const shouldPqRatchet =
      this.remotePqPub !== null && (this.pendingPqRekey || this.turnsSincePq >= this.kemInterval);
    let workingRk = cloneBytes(this.rootKey);
    let workingCk = cloneBytes(this.sendChainKey);
    let pqCt: Uint8Array | null = null;
    let newPqEpoch = this.pqEpoch;
    let newSendN = this.sendN;
    let newPqPub = this._localPqPub;
    let newPqPriv: Uint8Array | null = null;
    let kemSs: Uint8Array | null = null;
    let msgKey: Uint8Array | null = null;
    let nextSendCk: Uint8Array | null = null;
    try {
      if (shouldPqRatchet) {
        const enc = await this.pq.mlkemEncapsulate(this.remotePqPub!);
        pqCt = enc.ciphertext;
        kemSs = enc.sharedSecret;
        const pqStep = await stepSpqrPqRatchet(workingRk, kemSs);
        zeroBytes(workingRk);
        zeroBytes(workingCk);
        workingRk = pqStep.nextRootKey;
        workingCk = pqStep.newChainKey;
        const freshPq = await this.pq.mlkemKeygen();
        newPqPub = freshPq.publicKey;
        newPqPriv = freshPq.privateKey;
        newPqEpoch = this.pqEpoch + 1;
        newSendN = 0;
      }
      const step = await stepSpqrChain(workingCk);
      nextSendCk = step.nextChainKey;
      msgKey = step.messageKey;
      const header: SpqrHeader = {
        dhPub: cloneBytes(this._localDhPub),
        prevChainLen: this.prevChainLen,
        msgIndex: newSendN,
        dhTurn: this.dhTurn,
        pqEpoch: newPqEpoch,
        pqPub: cloneBytes(newPqPub),
        pqCt,
      };
      const aad = await buildSpqrAad(this.dmId, header);
      const nonce = options?.nonce
        ? cloneBytes(requireLen(options.nonce, AES256GCM_NONCE_LEN, "nonce"))
        : globalThis.crypto.getRandomValues(new Uint8Array(AES256GCM_NONCE_LEN));
      const ciphertext = await aeadEncryptWebCrypto(msgKey, nonce, plaintext, aad);

      zeroBytes(this.rootKey);
      this.rootKey = cloneBytes(workingRk);
      zeroBytes(this.sendChainKey);
      this.sendChainKey = cloneBytes(nextSendCk);
      this.sendN = newSendN + 1;
      if (shouldPqRatchet && newPqPriv) {
        // Retain 1 previous localPqPriv so in-flight pqCt frames encapsulated
        // to the old pqPub do not fail closed prematurely.
        zeroBytes(this.prevLocalPqPriv);
        this.prevLocalPqPriv = this.localPqPriv;
        this.localPqPriv = cloneBytes(newPqPriv);
        this._localPqPub = newPqPub;
        this.pqEpoch = newPqEpoch;
        this.turnsSincePq = 0;
        this.pendingPqRekey = false;
      }
      return { header, nonce, ciphertext, aad };
    } finally {
      zeroBytes(workingRk);
      zeroBytes(workingCk);
      zeroBytes(kemSs);
      zeroBytes(msgKey);
      zeroBytes(nextSendCk);
      zeroBytes(newPqPriv);
    }
  }

  private async skipChain(
    dhPub: Uint8Array,
    pqEpoch: number,
    chainKey: Uint8Array,
    startN: number,
    untilN: number,
    dest: Map<string, Uint8Array>,
  ): Promise<Uint8Array> {
    if (untilN < startN) return chainKey;
    if (untilN - startN > MAX_SKIPPED_CHAIN_KEYS) {
      throw new SkippedKeyLimitError(
        `Cannot skip ${untilN - startN} SPQR keys (max ${MAX_SKIPPED_CHAIN_KEYS})`,
      );
    }
    let ck = chainKey;
    for (let cursor = startN; cursor < untilN; cursor++) {
      const step = await stepSpqrChain(ck);
      zeroBytes(ck);
      ck = step.nextChainKey;
      dest.set(spqrCacheKey(dhPub, pqEpoch, cursor), step.messageKey);
    }
    return ck;
  }

  async decrypt(frame: SpqrCiphertext): Promise<Uint8Array> {
    this.ensureAlive();
    const { header } = frame;
    requireLen(frame.nonce, AES256GCM_NONCE_LEN, "nonce");
    requireLen(header.dhPub, X25519_PUB_LEN, "header.dhPub");
    const aad = await buildSpqrAad(this.dmId, header);

    const cacheKey = spqrCacheKey(header.dhPub, header.pqEpoch, header.msgIndex);
    const cached = this.skippedKeys.get(cacheKey);
    if (cached) {
      const plaintext = await aeadDecryptWebCrypto(cached, frame.nonce, frame.ciphertext, aad);
      this.skippedKeys.delete(cacheKey);
      zeroBytes(cached);
      return plaintext;
    }

    // Try current localPqPriv first; if a peer's in-flight pqCt was
    // encapsulated to our immediately previous pqPub, retry once with
    // prevLocalPqPriv without mutating live state on failure.
    const candidates: Array<{ pqPriv: Uint8Array; usedPrev: boolean }> = [
      { pqPriv: this.localPqPriv, usedPrev: false },
    ];
    if (header.pqCt && this.prevLocalPqPriv) {
      candidates.push({ pqPriv: this.prevLocalPqPriv, usedPrev: true });
    }
    let lastAeadErr: RatchetError | null = null;
    for (const candidate of candidates) {
      try {
        return await this.decryptAttempt(frame, aad, candidate.pqPriv, candidate.usedPrev);
      } catch (err) {
        if (err instanceof SpqrAeadAuthError) {
          lastAeadErr = new RatchetError(err.message);
          continue;
        }
        throw err;
      }
    }
    throw lastAeadErr!;
  }

  private async decryptAttempt(
    frame: SpqrCiphertext,
    aad: Uint8Array,
    pqPriv: Uint8Array,
    usedPrev: boolean,
  ): Promise<Uint8Array> {
    const { header } = frame;
    let rkTmp = cloneBytes(this.rootKey);
    let recvCkTmp: Uint8Array | null = this.recvChainKey ? cloneBytes(this.recvChainKey) : null;
    let sendCkTmp: Uint8Array | null = this.sendChainKey ? cloneBytes(this.sendChainKey) : null;
    let localDhPrivTmp = cloneBytes(this.localDhPriv);
    let localDhPubTmp = this._localDhPub;
    let remoteDhPubTmp = this.remoteDhPub;
    let remotePqPubTmp = this.remotePqPub;
    let recvNTmp = this.recvN;
    let sendNTmp = this.sendN;
    let prevLenTmp = this.prevChainLen;
    let dhTurnTmp = this.dhTurn;
    let turnsSincePqTmp = this.turnsSincePq;
    let remotePqEpochTmp = this.remotePqEpoch;
    const tempSkipped = new Map<string, Uint8Array>();
    let dhSs1: Uint8Array | null = null;
    let dhSs2: Uint8Array | null = null;
    let kemSs: Uint8Array | null = null;
    let mk: Uint8Array | null = null;
    let didPqRecv = false;
    try {
      const dhChanged =
        remoteDhPubTmp === null || hexEncode(header.dhPub) !== hexEncode(remoteDhPubTmp);
      if (dhChanged) {
        if (recvCkTmp && remoteDhPubTmp) {
          recvCkTmp = await this.skipChain(
            remoteDhPubTmp,
            remotePqEpochTmp,
            recvCkTmp,
            recvNTmp,
            header.prevChainLen,
            tempSkipped,
          );
        }
        prevLenTmp = sendNTmp;
        sendNTmp = 0;
        recvNTmp = 0;
        remoteDhPubTmp = cloneBytes(header.dhPub);

        dhSs1 = await x25519DhWebCrypto(localDhPrivTmp, remoteDhPubTmp);
        const step1 = await stepSpqrDhRatchet(rkTmp, dhSs1);
        zeroBytes(rkTmp);
        rkTmp = step1.nextRootKey;
        zeroBytes(recvCkTmp);
        recvCkTmp = step1.newChainKey;
      }

      if (header.pqCt) {
        if (header.pqEpoch <= remotePqEpochTmp) {
          throw new ReplayOrExpiredKeyError(
            `Replayed or stale PQ epoch ${header.pqEpoch} (current ${remotePqEpochTmp})`,
          );
        }
        kemSs = await this.pq.mlkemDecapsulate(pqPriv, header.pqCt);
        const pqStep = await stepSpqrPqRatchet(rkTmp, kemSs);
        zeroBytes(rkTmp);
        rkTmp = pqStep.nextRootKey;
        zeroBytes(recvCkTmp);
        recvCkTmp = pqStep.newChainKey;
        recvNTmp = 0;
        remotePqEpochTmp = header.pqEpoch;
        turnsSincePqTmp = 0;
        didPqRecv = true;
      }

      if (dhChanged) {
        const freshDh = await x25519KeygenWebCrypto();
        zeroBytes(localDhPrivTmp);
        localDhPrivTmp = freshDh.privateKey;
        localDhPubTmp = freshDh.publicKey;
        dhSs2 = await x25519DhWebCrypto(localDhPrivTmp, remoteDhPubTmp!);
        const step2 = await stepSpqrDhRatchet(rkTmp, dhSs2);
        zeroBytes(rkTmp);
        rkTmp = step2.nextRootKey;
        zeroBytes(sendCkTmp);
        sendCkTmp = step2.newChainKey;
        dhTurnTmp += 1;
        turnsSincePqTmp = didPqRecv ? 0 : turnsSincePqTmp + 1;
      }

      if (header.pqPub) {
        remotePqPubTmp = cloneBytes(requireLen(header.pqPub, MLKEM768_PUB_LEN, "header.pqPub"));
      }
      if (!recvCkTmp) {
        throw new RatchetError("Receive chain is not initialized");
      }
      if (header.msgIndex < recvNTmp) {
        throw new ReplayOrExpiredKeyError(
          `SPQR message index ${header.msgIndex} behind recvN ${recvNTmp} and not cached`,
        );
      }

      recvCkTmp = await this.skipChain(
        remoteDhPubTmp!,
        remotePqEpochTmp,
        recvCkTmp,
        recvNTmp,
        header.msgIndex,
        tempSkipped,
      );
      const finalStep = await stepSpqrChain(recvCkTmp);
      zeroBytes(recvCkTmp);
      recvCkTmp = finalStep.nextChainKey;
      mk = finalStep.messageKey;
      let plaintext: Uint8Array;
      try {
        plaintext = await aeadDecryptWebCrypto(mk, frame.nonce, frame.ciphertext, aad);
      } catch (err) {
        throw new SpqrAeadAuthError(
          err instanceof Error ? err.message : "AEAD authentication failed",
        );
      }

      zeroBytes(this.rootKey);
      this.rootKey = cloneBytes(rkTmp);
      zeroBytes(this.recvChainKey);
      this.recvChainKey = cloneBytes(recvCkTmp);
      if (sendCkTmp) {
        zeroBytes(this.sendChainKey);
        this.sendChainKey = cloneBytes(sendCkTmp);
      }
      zeroBytes(this.localDhPriv);
      this.localDhPriv = cloneBytes(localDhPrivTmp);
      this._localDhPub = localDhPubTmp;
      this.remoteDhPub = remoteDhPubTmp;
      this.remotePqPub = remotePqPubTmp;
      this.recvN = header.msgIndex + 1;
      this.sendN = sendNTmp;
      this.prevChainLen = prevLenTmp;
      this.dhTurn = dhTurnTmp;
      this.turnsSincePq = turnsSincePqTmp;
      this.remotePqEpoch = remotePqEpochTmp;
      if (didPqRecv) {
        this.pendingPqRekey = false;
      }
      // Wipe the retained previous PQ private key once the peer confirms
      // our current pqPub (either by encapsulating to it or by completing
      // a DH turn authenticated under our post-rekey rootKey).
      if (!usedPrev && this.prevLocalPqPriv && (didPqRecv || dhChanged)) {
        zeroBytes(this.prevLocalPqPriv);
        this.prevLocalPqPriv = null;
      }
      for (const [k, v] of tempSkipped.entries()) {
        this.skippedKeys.set(k, v);
      }
      tempSkipped.clear();
      while (this.skippedKeys.size > MAX_SKIPPED_CHAIN_KEYS) {
        const firstKey = this.skippedKeys.keys().next().value;
        if (firstKey === undefined) break;
        const evicted = this.skippedKeys.get(firstKey);
        this.skippedKeys.delete(firstKey);
        zeroBytes(evicted);
      }
      return plaintext;
    } finally {
      zeroBytes(rkTmp);
      zeroBytes(recvCkTmp);
      zeroBytes(sendCkTmp);
      zeroBytes(localDhPrivTmp);
      zeroBytes(dhSs1);
      zeroBytes(dhSs2);
      zeroBytes(kemSs);
      zeroBytes(mk);
      for (const v of tempSkipped.values()) zeroBytes(v);
      tempSkipped.clear();
    }
  }

  exportState(): Record<string, any> {
    this.ensureAlive();
    const skipped = [...this.skippedKeys.entries()].map(([k, v]) => ({
      cache_key: k,
      key: b64Encode(v),
    }));
    return {
      dm_id: this.dmId,
      root_key: b64Encode(this.rootKey),
      local_dh_priv: b64Encode(this.localDhPriv),
      local_dh_pub: b64Encode(this._localDhPub),
      local_pq_priv: b64Encode(this.localPqPriv),
      local_pq_pub: b64Encode(this._localPqPub),
      prev_local_pq_priv: this.prevLocalPqPriv ? b64Encode(this.prevLocalPqPriv) : null,
      remote_dh_pub: this.remoteDhPub ? b64Encode(this.remoteDhPub) : null,
      remote_pq_pub: this.remotePqPub ? b64Encode(this.remotePqPub) : null,
      send_chain_key: this.sendChainKey ? b64Encode(this.sendChainKey) : null,
      recv_chain_key: this.recvChainKey ? b64Encode(this.recvChainKey) : null,
      send_n: this.sendN,
      recv_n: this.recvN,
      prev_chain_len: this.prevChainLen,
      dh_turn: this.dhTurn,
      turns_since_pq: this.turnsSincePq,
      pq_epoch: this.pqEpoch,
      remote_pq_epoch: this.remotePqEpoch,
      kem_interval: this.kemInterval,
      skipped_keys: skipped,
    };
  }

  static importState(state: Record<string, any>, pqProvider?: PqRatchetProvider): SpqrDoubleRatchet {
    const skipped = new Map<string, Uint8Array>();
    for (const item of state.skipped_keys ?? []) {
      skipped.set(String(item.cache_key), decodeExactB64(item.key, KEY_LEN, "skipped_key.key"));
    }
    const localPqPrivRaw = b64Decode(String(state.local_pq_priv));
    requireMlkemPriv(localPqPrivRaw, "local_pq_priv");
    let prevLocalPqPriv: Uint8Array | null = null;
    if (state.prev_local_pq_priv) {
      prevLocalPqPriv = b64Decode(String(state.prev_local_pq_priv));
      requireMlkemPriv(prevLocalPqPriv, "prev_local_pq_priv");
    }
    return new SpqrDoubleRatchet({
      dmId: String(state.dm_id),
      rootKey: decodeExactB64(state.root_key, KEY_LEN, "root_key"),
      localDhPriv: decodeExactB64(state.local_dh_priv, X25519_PRIV_LEN, "local_dh_priv"),
      localDhPub: decodeExactB64(state.local_dh_pub, X25519_PUB_LEN, "local_dh_pub"),
      localPqPriv: localPqPrivRaw,
      localPqPub: decodeExactB64(state.local_pq_pub, MLKEM768_PUB_LEN, "local_pq_pub"),
      prevLocalPqPriv,
      remoteDhPub: state.remote_dh_pub
        ? decodeExactB64(state.remote_dh_pub, X25519_PUB_LEN, "remote_dh_pub")
        : null,
      remotePqPub: state.remote_pq_pub
        ? decodeExactB64(state.remote_pq_pub, MLKEM768_PUB_LEN, "remote_pq_pub")
        : null,
      sendChainKey: state.send_chain_key
        ? decodeExactB64(state.send_chain_key, KEY_LEN, "send_chain_key")
        : null,
      recvChainKey: state.recv_chain_key
        ? decodeExactB64(state.recv_chain_key, KEY_LEN, "recv_chain_key")
        : null,
      sendN: Number(state.send_n),
      recvN: Number(state.recv_n),
      prevChainLen: Number(state.prev_chain_len),
      dhTurn: Number(state.dh_turn),
      turnsSincePq: Number(state.turns_since_pq),
      pqEpoch: Number(state.pq_epoch),
      remotePqEpoch: Number(state.remote_pq_epoch),
      kemInterval: Number(state.kem_interval),
      skippedKeys: skipped,
      pqProvider,
    });
  }

  wipe(): void {
    zeroBytes(this.rootKey);
    zeroBytes(this.localDhPriv);
    zeroBytes(this.localPqPriv);
    zeroBytes(this.prevLocalPqPriv);
    this.prevLocalPqPriv = null;
    zeroBytes(this.sendChainKey);
    zeroBytes(this.recvChainKey);
    for (const v of this.skippedKeys.values()) zeroBytes(v);
    this.skippedKeys.clear();
    this.wiped = true;
  }
}
