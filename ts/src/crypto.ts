/**
 * CampfireCrypto v1 — Post-Quantum Hybrid Cryptographic Primitives (TypeScript / Node 24+).
 *
 * Implements `pqc_suite_version = "mlkem768-mldsa65-aes256gcm-v1"` with ZERO
 * runtime npm dependencies using Node 24+ native OpenSSL (`ml-kem-768`, `ml-dsa-65`,
 * `x25519`, `ed25519`, `encapsulate`, `decapsulate`, `aes-256-gcm`, `createHmac`,
 * `argon2Sync`).
 *
 * Key format note (Node 24.22 / OpenSSL 4.1):
 * - Public keys (`dk_kem_pub` = 1216 B, `ik_sig_pub` = 1984 B), KEM ciphertexts
 *   (1120 B), and signatures (3373 B) match the raw CampfireCrypto v1 wire format
 *   byte-for-byte.
 * - Private key import supports BOTH expanded FIPS keys (`2400 B` ML-KEM-768 /
 *   `4032 B` ML-DSA-65, as in `pqc_v1_vectors.json`) AND compact FIPS seeds
 *   (`64 B` ML-KEM-768 / `32 B` ML-DSA-65, which Node 24's `raw-seed` exports
 *   for newly generated keys).
 *
 * Apache-2.0 License.
 */

import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";

// ---------------------------------------------------------------------------
// Wire-Format Constants
// ---------------------------------------------------------------------------

export const PQC_SUITE_VERSION = "mlkem768-mldsa65-aes256gcm-v1";

export const X25519_PUB_LEN = 32;
export const X25519_PRIV_LEN = 32;
export const X25519_SS_LEN = 32;

export const MLKEM768_PUB_LEN = 1184;
export const MLKEM768_PRIV_LEN = 2400;
export const MLKEM768_SEED_LEN = 64;
export const MLKEM768_CT_LEN = 1088;
export const MLKEM768_SS_LEN = 32;

export const HYBRID_KEM_PUB_LEN = X25519_PUB_LEN + MLKEM768_PUB_LEN; // 1216 B
export const HYBRID_KEM_PRIV_LEN = X25519_PRIV_LEN + MLKEM768_PRIV_LEN; // 2432 B
export const HYBRID_KEM_SEED_PRIV_LEN = X25519_PRIV_LEN + MLKEM768_SEED_LEN; // 96 B
export const HYBRID_KEM_CT_LEN = X25519_PUB_LEN + MLKEM768_CT_LEN; // 1120 B
export const HYBRID_KEM_SS_LEN = 32;

export const ED25519_PUB_LEN = 32;
export const ED25519_PRIV_LEN = 32;
export const ED25519_SIG_LEN = 64;

export const MLDSA65_PUB_LEN = 1952;
export const MLDSA65_PRIV_LEN = 4032;
export const MLDSA65_SEED_LEN = 32;
export const MLDSA65_SIG_LEN = 3309;

export const HYBRID_SIG_PUB_LEN = ED25519_PUB_LEN + MLDSA65_PUB_LEN; // 1984 B
export const HYBRID_SIG_PRIV_LEN = ED25519_PRIV_LEN + MLDSA65_PRIV_LEN; // 4064 B
export const HYBRID_SIG_SEED_PRIV_LEN = ED25519_PRIV_LEN + MLDSA65_SEED_LEN; // 64 B
export const HYBRID_SIG_LEN = ED25519_SIG_LEN + MLDSA65_SIG_LEN; // 3373 B

export const AES256GCM_KEY_LEN = 32;
export const AES256GCM_NONCE_LEN = 12;
export const AES256GCM_TAG_LEN = 16;
export const FINGERPRINT_SHA384_LEN = 48;

export const ARGON2_MEMORY_KIB = 65536;
export const ARGON2_TIME_COST = 3;
export const ARGON2_PARALLELISM = 4;
export const ARGON2_MIN_MEMORY_KIB = 65536;
export const ARGON2_MAX_MEMORY_KIB = 1_048_576;
export const ARGON2_MIN_TIME_COST = 3;
export const ARGON2_MAX_TIME_COST = 20;
export const ARGON2_MIN_PARALLELISM = 1;
export const ARGON2_MAX_PARALLELISM = 16;
export const ARGON2_HASH_LEN = 32;
export const ARGON2_SALT_LEN = 16;

// Domain Separation Labels
export const KEM_HKDF_SALT = Buffer.from("campfire-hybrid-kem-v1", "utf8");
export const OBJ_KEY_INFO_PREFIX = Buffer.from("campfire-obj-key-v1:", "utf8");
export const MSG_AAD_PREFIX = Buffer.from("campfire-msg-aad-v1|", "utf8");
export const MSG_SIG_DOMAIN = Buffer.from("campfire-msg-sig-v1|", "utf8");
export const MSG_EDIT_AAD_PREFIX = Buffer.from("campfire-msg-edit-aad-v1|", "utf8");
export const MSG_EDIT_SIG_DOMAIN = Buffer.from("campfire-msg-edit-sig-v1|", "utf8");
export const DEVICE_SELF_SIG_DOMAIN = Buffer.from("campfire-device-sig-v1|", "utf8");
export const POLL_QUESTION_AAD_PREFIX = Buffer.from("campfire-poll-q-aad-v1|", "utf8");
export const POLL_OPTION_AAD_PREFIX = Buffer.from("campfire-poll-opt-aad-v1|", "utf8");
export const POLL_SIG_DOMAIN = Buffer.from("campfire-poll-sig-v1|", "utf8");
export const SPARK_NOTE_AAD_PREFIX = Buffer.from("campfire-spark-note-v1|", "utf8");
export const SPARK_SIG_DOMAIN = Buffer.from("campfire-spark-sig-v1|", "utf8");
export const TRACE_META_AAD_PREFIX = Buffer.from("campfire-trace-meta-v1|", "utf8");
export const TRACE_BLOB_AAD_PREFIX = Buffer.from("campfire-trace-blob-v1|", "utf8");
export const TRACE_SIG_DOMAIN = Buffer.from("campfire-trace-sig-v1|", "utf8");
export const TRACE_META_MIN_CIPHERTEXT_LEN = AES256GCM_TAG_LEN;
export const TRACE_META_MAX_CIPHERTEXT_LEN = 4096;
export const TRACE_AUDIO_MAX_DURATION_MS = 15000;
export const EMOJI_BLOB_AAD_PREFIX = Buffer.from("campfire-emoji-blob-aad-v1|", "utf8");
export const EMOJI_FEK_AAD_PREFIX = Buffer.from("campfire-emoji-fek-aad-v1|", "utf8");
export const EMOJI_SIG_DOMAIN = Buffer.from("campfire-emoji-sig-v1|", "utf8");
export const MEK_INFO_PREFIX = Buffer.from("campfire-livekit-e2ee-v1|", "utf8");
export const BOOTH_KEY_AAD_PREFIX = Buffer.from("campfire-booth-key-v1|", "utf8");
export const BOOTH_KEY_SIG_DOMAIN = Buffer.from("campfire-booth-key-sig-v1|", "utf8");
export const BOOTH_MEK_INFO_PREFIX = Buffer.from("campfire-booth-mek-v1|", "utf8");
export const CARTRIDGE_PACK_SIG_DOMAIN = Buffer.from("campfire-cartridge-pack-sig-v1|", "utf8");
export const TABLE_STATE_AAD_PREFIX = Buffer.from("campfire-table-state-v1|", "utf8");
export const TABLE_STATE_SIG_DOMAIN = Buffer.from("campfire-table-sig-v1|", "utf8");
export const TABLE_SLICE_AAD_PREFIX = Buffer.from("campfire-table-slice-v1|", "utf8");
export const TABLE_SLICE_SIG_DOMAIN = Buffer.from("campfire-table-slice-sig-v1|", "utf8");
export const RNG_COMMIT_PREFIX = Buffer.from("campfire-table-rng-commit-v1|", "utf8");
export const RNG_SEED_PREFIX = Buffer.from("campfire-table-rng-seed-v1|", "utf8");
export const PARTY_WHISPER_AAD_PREFIX = Buffer.from("campfire-party-whisper-v1|", "utf8");
export const PARTY_WHISPER_SIG_DOMAIN = Buffer.from("campfire-party-whisper-sig-v1|", "utf8");
export const VISIT_KEY_AAD_PREFIX = Buffer.from("campfire-visit-key-v1|", "utf8");
export const VISIT_KEY_SIG_DOMAIN = Buffer.from("campfire-visit-key-sig-v1|", "utf8");
export const COMMUNITY_ROOT_DOMAIN = Buffer.from("campfire-community-root-v1|", "utf8");
export const COMMUNITY_MIGRATION_SIG_DOMAIN = Buffer.from(
  "campfire-community-migration-v1|",
  "utf8",
);
export const COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN = Buffer.from(
  "campfire-community-quorum-update-v1|",
  "utf8",
);
export const REPLICATION_LOG_SIG_DOMAIN = Buffer.from("campfire-replication-log-v1|", "utf8");
export const REPLICATION_LOG_GENESIS_PREV_HASH = "0".repeat(96);
export const MAX_COMMUNITY_STEWARDS = 16;
export const ALLOWED_REPLICATION_ENTRY_TYPES: ReadonlySet<string> = new Set([
  "channel_state",
  "identity_key",
  "cek_envelope",
  "message_ciphertext",
  "message_tombstone",
  "blob_manifest",
  "poll_ciphertext",
  "trace_ciphertext",
]);
export const TABLE_MIN_SEAT_INDEX = 0;
export const TABLE_MAX_SEAT_INDEX = 7;
export const TABLE_RNG_SALT_LEN = 32;
export const TABLE_RNG_SEED_LEN = 32;
export const TABLE_RNG_COMMIT_LEN = 48;
export const TABLE_RNG_ROUND_SEED_LEN = 48;
export const AUTH_SECRET_INFO = Buffer.from("campfire-auth-v1", "utf8");
export const VAULT_KEY_INFO = Buffer.from("campfire-vault-v1", "utf8");
export const VAULT_AAD_PASSWORD = Buffer.from("campfire-vault-wrap-v1|password", "utf8");
export const VAULT_AAD_RECOVERY = Buffer.from("campfire-vault-wrap-v1|recovery", "utf8");
export const DEVICE_LABEL_AAD_PREFIX = Buffer.from("campfire-device-label-v1|", "utf8");
export const BOT_DEVICE_LABEL_KEY_INFO = Buffer.from("campfire-bot-device-label-key-v1", "utf8");
export const RECOVERY_AUTH_INFO = Buffer.from("campfire-recovery-auth-v1", "utf8");
export const RECOVERY_VAULT_INFO = Buffer.from("campfire-recovery-vault-v1", "utf8");
export const RECOVERY_RESET_SIG_DOMAIN = Buffer.from("campfire-recovery-reset-v1|", "utf8");
export const RECOVERY_RESET_SIG_DOMAIN_V2 = Buffer.from("campfire-recovery-reset-v2|", "utf8");
export const CEK_ENVELOPE_AAD_PREFIX = Buffer.from("campfire-cek-env-aad-v1|", "utf8");
export const CEK_ENVELOPE_SIG_DOMAIN = Buffer.from("campfire-cek-env-sig-v1|", "utf8");
import type { ServerCard, VerifiedServerCard } from "./models.ts";
import {
  ATTACHMENT_BLOCK_SIZE,
  ATTACHMENT_SMALL_BUCKETS,
  CAPABILITY_CF_PAD,
  CAPABILITY_DENIABLE_DM,
  CAPABILITY_DM_DELETE_ON_DELIVERY,
  CF_PAD_HEADER_LEN,
  CF_PAD_MAGIC,
  CF_PAD_VERSION,
  MAX_MESSAGE_PAD_PLAINTEXT,
  MESSAGE_PAD_BUCKETS,
  hasCfPadMagic,
  padAttachmentPayload,
  padMessagePayload,
  selectAttachmentPadBucket,
  selectMessagePadBucket,
  unpadAttachmentPayload,
  unpadMessagePayload,
} from "./privacy.ts";
export {
  ATTACHMENT_BLOCK_SIZE,
  ATTACHMENT_SMALL_BUCKETS,
  CAPABILITY_CF_PAD,
  CAPABILITY_DENIABLE_DM,
  CAPABILITY_DM_DELETE_ON_DELIVERY,
  CF_PAD_HEADER_LEN,
  CF_PAD_MAGIC,
  CF_PAD_VERSION,
  MAX_MESSAGE_PAD_PLAINTEXT,
  MESSAGE_PAD_BUCKETS,
  hasCfPadMagic,
  padAttachmentPayload,
  padMessagePayload,
  selectAttachmentPadBucket,
  selectMessagePadBucket,
  unpadAttachmentPayload,
  unpadMessagePayload,
};

export const FED_S2S_SIG_DOMAIN = Buffer.from("campfire-fed-s2s-v1|", "utf8");
export const GUEST_PASSPORT_SIG_DOMAIN = Buffer.from("campfire-guest-passport-v1|", "utf8");
export const SERVER_CARD_SIG_DOMAIN = Buffer.from("campfire-server-card-v1|", "utf8");
export const FEDERATED_DM_NAMESPACE_UUID = "6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f";

// Phase 9.8: Attachment Encryption & campfire-p2p-file-v1
export const FILE_AAD_PREFIX = Buffer.from("campfire-file-v1|", "utf8");
export const PREVIEW_AAD_PREFIX = Buffer.from("campfire-file-preview-v1|", "utf8");
export const P2P_SIG_DOMAIN = Buffer.from("campfire-p2p-sig-v1|", "utf8");
export const P2P_SIGNAL_INFO_PREFIX = Buffer.from("campfire-p2p-signal-v1|", "utf8");
export const P2P_SIGNAL_AAD_PREFIX = Buffer.from("campfire-p2p-signal-v1|", "utf8");
export const P2P_CHUNK_MAGIC = Buffer.from("CFP2", "ascii");
export const P2P_CHUNK_AAD_PREFIX = Buffer.from("campfire-p2p-chunk-v1|", "utf8");
export const P2P_FLAG_DATA = 0;
export const P2P_FLAG_FINAL = 1;
export const P2P_CHUNK_HEADER_LEN = 13; // 4B magic + 1B flags + 8B big-endian uint64
export const P2P_DEFAULT_CHUNK_SIZE = 65536;
export const P2P_MIN_CIPHERTEXT_LEN = AES256GCM_TAG_LEN;
export const P2P_MAX_CIPHERTEXT_LEN = 32 * 1024;
export const P2P_VALID_SIGNAL_TYPES = new Set([
  "offer",
  "accept",
  "decline",
  "cancel",
  "sdp_offer",
  "sdp_answer",
  "ice_candidate",
]);

export const S2S_MAX_CLOCK_SKEW_SECONDS = 300;
export const PASSPORT_PREFIX = "cfp1";
export const PASSPORT_MAX_TTL_SECONDS = 300;
export const PASSPORT_ALG = "Ed25519+ML-DSA-65";
export const PASSPORT_TYP = "cf-passport+jwt";

export const SERVER_CARD_SCHEMA_VERSION = 1;
export const SERVER_CARD_MAX_TTL_SECONDS = 86400;
export const SERVER_CARD_MAX_CLOCK_SKEW_SECONDS = 300;
export const SERVER_CARD_MAX_COMMUNITY_NAME_LEN = 120;
export const SERVER_CARD_MAX_DESCRIPTION_LEN = 500;
export const SERVER_CARD_MAX_TAGS = 12;
export const SERVER_CARD_MAX_ROOMS = 32;
export const SERVER_CARD_MAX_PORTALS = 64;
export const SERVER_CARD_MAX_PUBLIC_LINK_LEN = 512;
export const DISCOVERY_MAX_HOP_DISTANCE = 2;

export const S2S_HEADER_ORIGIN = "X-Campfire-Origin-Domain";
export const S2S_HEADER_TARGET = "X-Campfire-Target-Domain";
export const S2S_HEADER_TIMESTAMP = "X-Campfire-Timestamp";
export const S2S_HEADER_NONCE = "X-Campfire-Nonce";
export const S2S_HEADER_KEY_ID = "X-Campfire-Key-Id";
export const S2S_HEADER_SIGNATURE = "X-Campfire-Signature";

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

// ASN.1 DER SPKI / PKCS#8 Headers verified against Node 24.22.3 / OpenSSL 4.1.1
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const MLKEM768_SPKI_PREFIX = Buffer.from("308204b2300b0609608648016503040402038204a100", "hex");
const MLKEM768_PKCS8_EXPANDED_PREFIX = Buffer.from(
  "30820978020100300b06096086480165030404020482096404820960",
  "hex",
);
const MLKEM768_PKCS8_SEED_PREFIX = Buffer.from(
  "3054020100300b060960864801650304040204428040",
  "hex",
);

const MLDSA65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const MLDSA65_PKCS8_EXPANDED_PREFIX = Buffer.from(
  "30820fd8020100300b060960864801650304031204820fc404820fc0",
  "hex",
);
const MLDSA65_PKCS8_SEED_PREFIX = Buffer.from(
  "3034020100300b060960864801650304031204228020",
  "hex",
);

const ZERO_X25519_BYTES = Buffer.alloc(X25519_SS_LEN, 0);
const PIPE_BYTE = Buffer.from("|", "utf8");

export class CampfireCryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CampfireCryptoError";
  }
}

export class DecryptionError extends CampfireCryptoError {
  constructor(message: string) {
    super(message);
    this.name = "DecryptionError";
  }
}

export interface HybridKemKeypair {
  publicKey: Buffer; // 1216 B
  privateKey: Buffer; // 2432 B (expanded) or 96 B (x25519_priv || mlkem768_seed)
}

export interface HybridSigKeypair {
  publicKey: Buffer; // 1984 B
  privateKey: Buffer; // 4064 B (expanded) or 64 B (ed25519_priv || mldsa65_seed)
}

export interface PasswordDerivedKeys {
  master: Buffer;
  authSecret: Buffer;
  vaultKey: Buffer;
}

export interface RecoveryDerivedKeys {
  master: Buffer;
  recoveryAuthSecret: Buffer;
  recoveryVaultKey: Buffer;
}

export interface EncryptedMessage {
  nonce: Buffer;
  ciphertext: Buffer;
  aad: Buffer;
}

export interface WrappedCekEnvelope {
  kemCiphertext: Buffer;
  wrappedCek: Buffer;
  senderSig: Buffer;
  aad: Buffer;
}

export interface WrappedBoothKeyEnvelope {
  kemCiphertext: Buffer; // 1120 B
  wrappedBoothKey: Buffer; // 12 B nonce || 32 B booth_secret || 16 B tag (60 B)
  senderSig: Buffer; // 3373 B
  aad: Buffer;
}

// ---------------------------------------------------------------------------
// Helpers: Base64, HKDF-SHA384 (no 1024-byte info cap!), HMAC-SHA384
// ---------------------------------------------------------------------------

export function b64Encode(data: Uint8Array): string {
  return Buffer.from(data).toString("base64");
}

export function b64Decode(value: string): Buffer {
  return Buffer.from(value, "base64");
}

export function b64urlEncode(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

export function b64urlDecode(value: string): Buffer {
  if (!value || !B64URL_RE.test(value)) {
    throw new CampfireCryptoError("Invalid base64url encoding");
  }
  return Buffer.from(value, "base64url");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return nodeCrypto.timingSafeEqual(bufA, bufB);
}

export function hkdfSha384(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length = 32,
): Buffer {
  if (ikm.length === 0) {
    throw new Error("HKDF IKM must be non-empty");
  }
  if (length <= 0 || length > 255 * 48) {
    throw new Error(`Invalid HKDF-SHA384 output length: ${length}`);
  }
  // RFC 5869 §2.2: empty salt equals HashLen (48) zero bytes.
  const actualSalt = salt.length === 0 ? Buffer.alloc(48, 0) : salt;
  const prk = nodeCrypto.createHmac("sha384", actualSalt).update(ikm).digest();
  const blocks = Math.ceil(length / 48);
  const okm = Buffer.alloc(blocks * 48);
  let prev: Buffer = Buffer.alloc(0);
  for (let i = 1; i <= blocks; i++) {
    prev = nodeCrypto
      .createHmac("sha384", prk)
      .update(prev)
      .update(info)
      .update(Buffer.from([i]))
      .digest();
    prev.copy(okm, (i - 1) * 48);
  }
  return okm.subarray(0, length);
}

export function hmacSha384(key: Uint8Array, message: Uint8Array): Buffer {
  return nodeCrypto.createHmac("sha384", key).update(message).digest();
}

function toUtf8NoPipe(value: string | Uint8Array, fieldName: string): Buffer {
  const buf = typeof value === "string" ? Buffer.from(value, "utf8") : Buffer.from(value);
  if (buf.includes(0x7c)) {
    throw new Error(`AAD field '${fieldName}' must not contain '|'`);
  }
  return buf;
}

function loadMlkemPrivateKey(mlPriv: Uint8Array): nodeCrypto.KeyObject {
  if (mlPriv.length === MLKEM768_PRIV_LEN) {
    const der = Buffer.concat([MLKEM768_PKCS8_EXPANDED_PREFIX, mlPriv]);
    return nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }
  if (mlPriv.length === MLKEM768_SEED_LEN) {
    const der = Buffer.concat([MLKEM768_PKCS8_SEED_PREFIX, mlPriv]);
    return nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }
  throw new Error(
    `ML-KEM-768 private key must be ${MLKEM768_PRIV_LEN} B (expanded) or ${MLKEM768_SEED_LEN} B (seed), got ${mlPriv.length}`,
  );
}

function loadMldsaPrivateKey(mlPriv: Uint8Array): nodeCrypto.KeyObject {
  if (mlPriv.length === MLDSA65_PRIV_LEN) {
    const der = Buffer.concat([MLDSA65_PKCS8_EXPANDED_PREFIX, mlPriv]);
    return nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }
  if (mlPriv.length === MLDSA65_SEED_LEN) {
    const der = Buffer.concat([MLDSA65_PKCS8_SEED_PREFIX, mlPriv]);
    return nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }
  throw new Error(
    `ML-DSA-65 private key must be ${MLDSA65_PRIV_LEN} B (expanded) or ${MLDSA65_SEED_LEN} B (seed), got ${mlPriv.length}`,
  );
}

function loadX25519PrivateKey(xPriv: Uint8Array): nodeCrypto.KeyObject {
  if (xPriv.length !== X25519_PRIV_LEN) {
    throw new Error(`X25519 private key must be ${X25519_PRIV_LEN} B, got ${xPriv.length}`);
  }
  return nodeCrypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, xPriv]),
    format: "der",
    type: "pkcs8",
  });
}

function loadX25519PublicKey(xPub: Uint8Array): nodeCrypto.KeyObject {
  if (xPub.length !== X25519_PUB_LEN) {
    throw new Error(`X25519 public key must be ${X25519_PUB_LEN} B, got ${xPub.length}`);
  }
  return nodeCrypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, xPub]),
    format: "der",
    type: "spki",
  });
}

function loadEd25519PrivateKey(edPriv: Uint8Array): nodeCrypto.KeyObject {
  if (edPriv.length !== ED25519_PRIV_LEN) {
    throw new Error(`Ed25519 private key must be ${ED25519_PRIV_LEN} B, got ${edPriv.length}`);
  }
  return nodeCrypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, edPriv]),
    format: "der",
    type: "pkcs8",
  });
}

function loadEd25519PublicKey(edPub: Uint8Array): nodeCrypto.KeyObject {
  if (edPub.length !== ED25519_PUB_LEN) {
    throw new Error(`Ed25519 public key must be ${ED25519_PUB_LEN} B, got ${edPub.length}`);
  }
  return nodeCrypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, edPub]),
    format: "der",
    type: "spki",
  });
}

// ---------------------------------------------------------------------------
// 1. Hybrid KEM: X25519 + ML-KEM-768
// ---------------------------------------------------------------------------

function generatePqKeyPair(algorithm: "ml-kem-768" | "ml-dsa-65") {
  try {
    return nodeCrypto.generateKeyPairSync(algorithm);
  } catch (err) {
    if ((err as { code?: string })?.code === "ERR_INVALID_ARG_VALUE") {
      throw new Error(
        `Node.js runtime does not support ${algorithm} (OpenSSL ${process.versions.openssl ?? "unknown"}). Campfire SDK requires Node.js >=24.7.0 linked against OpenSSL >=3.5.`,
      );
    }
    throw err;
  }
}

export function kemKeygen(): HybridKemKeypair {
  const xKp = nodeCrypto.generateKeyPairSync("x25519");
  const mlKp = generatePqKeyPair("ml-kem-768");
  const xPub = xKp.publicKey.export({ format: "raw-public" });
  const xPriv = xKp.privateKey.export({ format: "raw-private" });
  const mlPub = mlKp.publicKey.export({ format: "raw-public" });
  // Node 24 OpenSSL 4.1 exports the 64-byte FIPS 203 seed via `raw-seed`
  const mlPriv = mlKp.privateKey.export({ format: "raw-seed" });
  return {
    publicKey: Buffer.concat([xPub, mlPub]),
    privateKey: Buffer.concat([xPriv, mlPriv]),
  };
}

export function kemPublicFromPrivate(dkKemPriv: Uint8Array): Buffer {
  const xKey = loadX25519PrivateKey(dkKemPriv.subarray(0, X25519_PRIV_LEN));
  const mlKey = loadMlkemPrivateKey(dkKemPriv.subarray(X25519_PRIV_LEN));
  const xPub = nodeCrypto.createPublicKey(xKey).export({ format: "raw-public" });
  const mlPub = nodeCrypto.createPublicKey(mlKey).export({ format: "raw-public" });
  return Buffer.concat([xPub, mlPub]);
}

export function kemEncapsulate(dkKemPub: Uint8Array): {
  kemCiphertext: Buffer;
  sharedSecret: Buffer;
} {
  if (dkKemPub.length !== HYBRID_KEM_PUB_LEN) {
    throw new Error(`dk_kem_pub must be ${HYBRID_KEM_PUB_LEN} B, got ${dkKemPub.length}`);
  }
  const xPeerPub = loadX25519PublicKey(dkKemPub.subarray(0, X25519_PUB_LEN));
  const mlPeerPub = nodeCrypto.createPublicKey({
    key: Buffer.concat([MLKEM768_SPKI_PREFIX, dkKemPub.subarray(X25519_PUB_LEN)]),
    format: "der",
    type: "spki",
  });

  const xEphem = nodeCrypto.generateKeyPairSync("x25519");
  const xEphemPub = xEphem.publicKey.export({ format: "raw-public" });
  const xSs = nodeCrypto.diffieHellman({ privateKey: xEphem.privateKey, publicKey: xPeerPub });
  if (xSs.equals(ZERO_X25519_BYTES)) {
    throw new Error("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)");
  }

  const { ciphertext: mlCt, sharedKey: mlSs } = nodeCrypto.encapsulate(mlPeerPub);
  const kemCiphertext = Buffer.concat([xEphemPub, mlCt]);
  const sharedSecret = hkdfSha384(
    Buffer.concat([xSs, mlSs]),
    KEM_HKDF_SALT,
    Buffer.concat([kemCiphertext, dkKemPub]),
    HYBRID_KEM_SS_LEN,
  );
  return { kemCiphertext, sharedSecret };
}

export function kemDecapsulate(
  dkKemPriv: Uint8Array,
  kemCiphertext: Uint8Array,
  dkKemPub?: Uint8Array,
): Buffer {
  if (kemCiphertext.length !== HYBRID_KEM_CT_LEN) {
    throw new Error(`kem_ciphertext must be ${HYBRID_KEM_CT_LEN} B, got ${kemCiphertext.length}`);
  }
  const pub = dkKemPub ? Buffer.from(dkKemPub) : kemPublicFromPrivate(dkKemPriv);
  if (pub.length !== HYBRID_KEM_PUB_LEN) {
    throw new Error(`dk_kem_pub must be ${HYBRID_KEM_PUB_LEN} B, got ${pub.length}`);
  }
  const xPriv = loadX25519PrivateKey(dkKemPriv.subarray(0, X25519_PRIV_LEN));
  const mlPriv = loadMlkemPrivateKey(dkKemPriv.subarray(X25519_PRIV_LEN));
  const xEphemPub = loadX25519PublicKey(kemCiphertext.subarray(0, X25519_PUB_LEN));
  const mlCt = kemCiphertext.subarray(X25519_PUB_LEN);

  const xSs = nodeCrypto.diffieHellman({ privateKey: xPriv, publicKey: xEphemPub });
  if (xSs.equals(ZERO_X25519_BYTES)) {
    throw new Error("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)");
  }
  const mlSs = nodeCrypto.decapsulate(mlPriv, mlCt);
  return hkdfSha384(
    Buffer.concat([xSs, mlSs]),
    KEM_HKDF_SALT,
    Buffer.concat([kemCiphertext, pub]),
    HYBRID_KEM_SS_LEN,
  );
}

// ---------------------------------------------------------------------------
// 2. Hybrid Signatures: Ed25519 + ML-DSA-65
// ---------------------------------------------------------------------------

export function sigKeygen(): HybridSigKeypair {
  const edKp = nodeCrypto.generateKeyPairSync("ed25519");
  const mlKp = generatePqKeyPair("ml-dsa-65");
  const edPub = edKp.publicKey.export({ format: "raw-public" });
  const edPriv = edKp.privateKey.export({ format: "raw-private" });
  const mlPub = mlKp.publicKey.export({ format: "raw-public" });
  // Node 24 OpenSSL 4.1 exports the 32-byte FIPS 204 seed via `raw-seed`
  const mlPriv = mlKp.privateKey.export({ format: "raw-seed" });
  return {
    publicKey: Buffer.concat([edPub, mlPub]),
    privateKey: Buffer.concat([edPriv, mlPriv]),
  };
}

export function sigPublicFromPrivate(ikSigPriv: Uint8Array): Buffer {
  const edKey = loadEd25519PrivateKey(ikSigPriv.subarray(0, ED25519_PRIV_LEN));
  const mlKey = loadMldsaPrivateKey(ikSigPriv.subarray(ED25519_PRIV_LEN));
  const edPub = nodeCrypto.createPublicKey(edKey).export({ format: "raw-public" });
  const mlPub = nodeCrypto.createPublicKey(mlKey).export({ format: "raw-public" });
  return Buffer.concat([edPub, mlPub]);
}

export function sigSign(
  ikSigPriv: Uint8Array,
  message: Uint8Array,
  domainPrefix: Uint8Array = MSG_SIG_DOMAIN,
): Buffer {
  const signingInput = Buffer.concat([domainPrefix, message]);
  const edKey = loadEd25519PrivateKey(ikSigPriv.subarray(0, ED25519_PRIV_LEN));
  const mlKey = loadMldsaPrivateKey(ikSigPriv.subarray(ED25519_PRIV_LEN));
  const edSig = nodeCrypto.sign(null, signingInput, edKey);
  const mlSig = nodeCrypto.sign(null, signingInput, mlKey);
  return Buffer.concat([edSig, mlSig]);
}

export function sigVerify(
  ikSigPub: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  domainPrefix: Uint8Array = MSG_SIG_DOMAIN,
): boolean {
  if (ikSigPub.length !== HYBRID_SIG_PUB_LEN || signature.length !== HYBRID_SIG_LEN) {
    return false;
  }
  const signingInput = Buffer.concat([domainPrefix, message]);
  let edOk = false;
  try {
    const edPub = loadEd25519PublicKey(ikSigPub.subarray(0, ED25519_PUB_LEN));
    edOk = nodeCrypto.verify(null, signingInput, edPub, signature.subarray(0, ED25519_SIG_LEN));
  } catch {
    edOk = false;
  }
  let mlOk = false;
  try {
    const mlPub = nodeCrypto.createPublicKey({
      key: Buffer.concat([MLDSA65_SPKI_PREFIX, ikSigPub.subarray(ED25519_PUB_LEN)]),
      format: "der",
      type: "spki",
    });
    mlOk = nodeCrypto.verify(null, signingInput, mlPub, signature.subarray(ED25519_SIG_LEN));
  } catch {
    mlOk = false;
  }
  return edOk && mlOk;
}

export function sigFingerprintSha384(ikSigPub: Uint8Array): Buffer {
  if (ikSigPub.length !== HYBRID_SIG_PUB_LEN) {
    throw new Error(`ik_sig_pub must be ${HYBRID_SIG_PUB_LEN} B, got ${ikSigPub.length}`);
  }
  return nodeCrypto.createHash("sha384").update(ikSigPub).digest();
}

// ---------------------------------------------------------------------------
// 3. Canonical AADs, Device/Message/Edit/CEK Signatures & AES-256-GCM
// ---------------------------------------------------------------------------

export function buildDeviceSelfSigMessage(
  deviceId: string,
  ikSigPub: Uint8Array,
  dkKemPub: Uint8Array,
): Buffer {
  const did = toUtf8NoPipe(deviceId.toLowerCase(), "device_id");
  if (did.length === 0) throw new Error("device_id must be non-empty");
  if (ikSigPub.length !== HYBRID_SIG_PUB_LEN) {
    throw new Error(`ik_sig_pub must be ${HYBRID_SIG_PUB_LEN} B`);
  }
  if (dkKemPub.length !== HYBRID_KEM_PUB_LEN) {
    throw new Error(`dk_kem_pub must be ${HYBRID_KEM_PUB_LEN} B`);
  }
  return Buffer.concat([did, PIPE_BYTE, ikSigPub, PIPE_BYTE, dkKemPub]);
}

export function signDeviceSelfSig(
  ikSigPriv: Uint8Array,
  deviceId: string,
  ikSigPub: Uint8Array,
  dkKemPub: Uint8Array,
): Buffer {
  return sigSign(ikSigPriv, buildDeviceSelfSigMessage(deviceId, ikSigPub, dkKemPub), DEVICE_SELF_SIG_DOMAIN);
}

export function verifyDeviceSelfSig(
  deviceId: string,
  ikSigPub: Uint8Array,
  dkKemPub: Uint8Array,
  deviceSelfSig: Uint8Array,
): boolean {
  try {
    return sigVerify(
      ikSigPub,
      buildDeviceSelfSigMessage(deviceId, ikSigPub, dkKemPub),
      deviceSelfSig,
      DEVICE_SELF_SIG_DOMAIN,
    );
  } catch {
    return false;
  }
}

export function deriveObjectKey(cek: Uint8Array, nonce: Uint8Array, objUuid: string): Buffer {
  if (cek.length !== AES256GCM_KEY_LEN) throw new Error(`CEK must be ${AES256GCM_KEY_LEN} B`);
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`Nonce must be ${AES256GCM_NONCE_LEN} B`);
  }
  if (!objUuid) throw new Error("obj_uuid must be non-empty");
  return hkdfSha384(
    cek,
    nonce,
    Buffer.concat([OBJ_KEY_INFO_PREFIX, Buffer.from(objUuid, "utf8")]),
    AES256GCM_KEY_LEN,
  );
}

export function buildMessageAad(
  channelId: string,
  objUuid: string,
  authorId: string,
  epoch: number,
  replyToId?: string | null,
): Buffer {
  if (epoch < 1) throw new Error(`epoch must be >= 1, got ${epoch}`);
  const ch = toUtf8NoPipe(channelId, "channel_id");
  const obj = toUtf8NoPipe(objUuid, "obj_uuid");
  const auth = toUtf8NoPipe(authorId, "author_id");
  if (!ch.length || !obj.length || !auth.length) {
    throw new Error("channel_id, obj_uuid, and author_id must be non-empty");
  }
  const rep = replyToId ? toUtf8NoPipe(replyToId, "reply_to_id") : Buffer.alloc(0);
  return Buffer.concat([
    MSG_AAD_PREFIX,
    ch,
    PIPE_BYTE,
    obj,
    PIPE_BYTE,
    auth,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
    PIPE_BYTE,
    rep,
  ]);
}

export function buildMessageEditAad(
  channelId: string,
  messageId: string,
  authorId: string,
  epoch: number,
): Buffer {
  if (epoch < 1) throw new Error(`epoch must be >= 1, got ${epoch}`);
  const ch = toUtf8NoPipe(channelId, "channel_id");
  const mid = toUtf8NoPipe(messageId, "message_id");
  const auth = toUtf8NoPipe(authorId, "author_id");
  if (!ch.length || !mid.length || !auth.length) {
    throw new Error("channel_id, message_id, and author_id must be non-empty");
  }
  return Buffer.concat([
    MSG_EDIT_AAD_PREFIX,
    ch,
    PIPE_BYTE,
    mid,
    PIPE_BYTE,
    auth,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
  ]);
}

export function buildDeviceLabelAad(deviceId: string): Buffer {
  const did = toUtf8NoPipe(deviceId.toLowerCase(), "device_id");
  if (!did.length) {
    throw new Error("device_id must be non-empty");
  }
  return Buffer.concat([DEVICE_LABEL_AAD_PREFIX, did]);
}

export function deriveBotDeviceLabelKey(dkKemPriv: Uint8Array): Buffer {
  return hkdfSha384(dkKemPriv, Buffer.alloc(0), BOT_DEVICE_LABEL_KEY_INFO, AES256GCM_KEY_LEN);
}

export const VaultManager = {
  VAULT_AAD_PASSWORD,
  VAULT_AAD_RECOVERY,
  DEVICE_LABEL_AAD_PREFIX,
  buildDeviceLabelAad,

  wrapVault(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, nonce?: Uint8Array): Buffer {
    const actualNonce = nonce ? Buffer.from(nonce) : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
    return Buffer.concat([actualNonce, aeadEncrypt(key, actualNonce, plaintext, aad)]);
  },

  unwrapVault(
    key: Uint8Array,
    blob: Uint8Array,
    aad: Uint8Array,
    allowLegacyEmptyAad = true,
  ): Buffer {
    if (blob.length < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
      throw new DecryptionError("Vault blob shorter than nonce + GCM tag");
    }
    const nonce = blob.subarray(0, AES256GCM_NONCE_LEN);
    const ct = blob.subarray(AES256GCM_NONCE_LEN);
    try {
      return aeadDecrypt(key, nonce, ct, aad);
    } catch (err) {
      if (allowLegacyEmptyAad && aad.length > 0 && err instanceof DecryptionError) {
        return aeadDecrypt(key, nonce, ct, Buffer.alloc(0));
      }
      throw err;
    }
  },

  encryptDeviceLabel(
    key: Uint8Array,
    deviceId: string,
    label: string,
    nonce?: Uint8Array,
  ): Buffer {
    const actualNonce = nonce ? Buffer.from(nonce) : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
    const aad = buildDeviceLabelAad(deviceId);
    return Buffer.concat([
      actualNonce,
      aeadEncrypt(key, actualNonce, Buffer.from(label, "utf8"), aad),
    ]);
  },

  decryptDeviceLabel(
    key: Uint8Array,
    deviceId: string,
    blob: Uint8Array,
    allowLegacyEmptyAad = true,
  ): string {
    if (blob.length < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
      throw new DecryptionError("Device label blob shorter than nonce + GCM tag");
    }
    const nonce = blob.subarray(0, AES256GCM_NONCE_LEN);
    const ct = blob.subarray(AES256GCM_NONCE_LEN);
    const aad = buildDeviceLabelAad(deviceId);
    let plain: Buffer;
    try {
      plain = aeadDecrypt(key, nonce, ct, aad);
    } catch (err) {
      if (allowLegacyEmptyAad && aad.length > 0 && err instanceof DecryptionError) {
        plain = aeadDecrypt(key, nonce, ct, Buffer.alloc(0));
      } else {
        throw err;
      }
    }
    return plain.toString("utf8");
  },
} as const;

export function buildCekEnvelopeAad(
  channelId: string,
  epoch: number,
  senderDeviceId: string,
  recipientDeviceId: string,
): Buffer {
  if (epoch < 1) throw new Error(`epoch must be >= 1, got ${epoch}`);
  const ch = toUtf8NoPipe(channelId, "channel_id");
  const sender = toUtf8NoPipe(senderDeviceId, "sender_device_id");
  const recipient = toUtf8NoPipe(recipientDeviceId, "recipient_device_id");
  if (!ch.length || !sender.length || !recipient.length) {
    throw new Error("channel_id, sender_device_id, and recipient_device_id must be non-empty");
  }
  return Buffer.concat([
    CEK_ENVELOPE_AAD_PREFIX,
    ch,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
    PIPE_BYTE,
    sender,
    PIPE_BYTE,
    recipient,
  ]);
}

export function buildRecoveryResetMessage(
  challengeId: string,
  challengeNonceB64: string,
  newAuthSaltB64: string,
  newAuthSecretB64: string,
): Buffer {
  const ch = toUtf8NoPipe(challengeId, "challenge_id");
  const nonce = toUtf8NoPipe(challengeNonceB64, "challenge_nonce_b64");
  const salt = toUtf8NoPipe(newAuthSaltB64, "new_auth_salt_b64");
  const secret = toUtf8NoPipe(newAuthSecretB64, "new_auth_secret_b64");
  if (!ch.length || !nonce.length || !salt.length || !secret.length) {
    throw new Error("Recovery reset message fields must be non-empty");
  }
  return Buffer.concat([ch, PIPE_BYTE, nonce, PIPE_BYTE, salt, PIPE_BYTE, secret]);
}

export function aeadEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = Buffer.alloc(0),
): Buffer {
  if (key.length !== AES256GCM_KEY_LEN) throw new Error(`AES key must be ${AES256GCM_KEY_LEN} B`);
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`AES nonce must be ${AES256GCM_NONCE_LEN} B`);
  }
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, nonce);
  if (aad.length > 0) cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([encrypted, tag]);
}

export function aeadDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array = Buffer.alloc(0),
): Buffer {
  if (key.length !== AES256GCM_KEY_LEN) throw new Error(`AES key must be ${AES256GCM_KEY_LEN} B`);
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`AES nonce must be ${AES256GCM_NONCE_LEN} B`);
  }
  if (ciphertext.length < AES256GCM_TAG_LEN) {
    throw new DecryptionError("Ciphertext shorter than 16-byte GCM tag");
  }
  const body = ciphertext.subarray(0, ciphertext.length - AES256GCM_TAG_LEN);
  const tag = ciphertext.subarray(ciphertext.length - AES256GCM_TAG_LEN);
  try {
    const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, nonce);
    if (aad.length > 0) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new DecryptionError("AES-256-GCM authentication failed");
  }
}

export function encryptMessage(params: {
  cek: Uint8Array;
  channelId: string;
  objUuid: string;
  authorId: string;
  epoch: number;
  plaintext: Uint8Array;
  replyToId?: string | null;
  nonce?: Uint8Array;
  pad?: boolean;
}): EncryptedMessage {
  const actualNonce = params.nonce
    ? Buffer.from(params.nonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  const kObj = deriveObjectKey(params.cek, actualNonce, params.objUuid);
  const aad = buildMessageAad(
    params.channelId,
    params.objUuid,
    params.authorId,
    params.epoch,
    params.replyToId,
  );
  const ptBytes = params.pad ? padMessagePayload(params.plaintext) : params.plaintext;
  const ciphertext = aeadEncrypt(kObj, actualNonce, ptBytes, aad);
  return { nonce: actualNonce, ciphertext, aad };
}

export function decryptMessage(params: {
  cek: Uint8Array;
  channelId: string;
  objUuid: string;
  authorId: string;
  epoch: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  replyToId?: string | null;
}): Buffer {
  const kObj = deriveObjectKey(params.cek, params.nonce, params.objUuid);
  const aad = buildMessageAad(
    params.channelId,
    params.objUuid,
    params.authorId,
    params.epoch,
    params.replyToId,
  );
  return Buffer.from(unpadMessagePayload(aeadDecrypt(kObj, params.nonce, params.ciphertext, aad)));
}

export function signMessage(
  ikSigPriv: Uint8Array,
  aad: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
): Buffer {
  return sigSign(ikSigPriv, Buffer.concat([aad, PIPE_BYTE, nonce, ciphertext]), MSG_SIG_DOMAIN);
}

export function verifyMessageSig(
  ikSigPub: Uint8Array,
  aad: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  senderSig: Uint8Array,
): boolean {
  return sigVerify(
    ikSigPub,
    Buffer.concat([aad, PIPE_BYTE, nonce, ciphertext]),
    senderSig,
    MSG_SIG_DOMAIN,
  );
}

export function encryptMessageEdit(params: {
  cek: Uint8Array;
  channelId: string;
  messageId: string;
  authorId: string;
  epoch: number;
  plaintext: Uint8Array;
  nonce?: Uint8Array;
  pad?: boolean;
}): EncryptedMessage {
  const actualNonce = params.nonce
    ? Buffer.from(params.nonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  const kObj = deriveObjectKey(params.cek, actualNonce, params.messageId);
  const aad = buildMessageEditAad(
    params.channelId,
    params.messageId,
    params.authorId,
    params.epoch,
  );
  const ptBytes = params.pad ? padMessagePayload(params.plaintext) : params.plaintext;
  const ciphertext = aeadEncrypt(kObj, actualNonce, ptBytes, aad);
  return { nonce: actualNonce, ciphertext, aad };
}

export function signMessageEdit(
  ikSigPriv: Uint8Array,
  aad: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
): Buffer {
  return sigSign(
    ikSigPriv,
    Buffer.concat([aad, PIPE_BYTE, nonce, ciphertext]),
    MSG_EDIT_SIG_DOMAIN,
  );
}

export function wrapCekEnvelope(params: {
  cek: Uint8Array;
  channelId: string;
  epoch: number;
  senderDeviceId: string;
  recipientDeviceId: string;
  recipientDkKemPub: Uint8Array;
  senderIkSigPriv: Uint8Array;
  wrapNonce?: Uint8Array;
}): WrappedCekEnvelope {
  if (params.cek.length !== AES256GCM_KEY_LEN) {
    throw new Error(`CEK must be ${AES256GCM_KEY_LEN} B`);
  }
  const { kemCiphertext, sharedSecret } = kemEncapsulate(params.recipientDkKemPub);
  const aad = buildCekEnvelopeAad(
    params.channelId,
    params.epoch,
    params.senderDeviceId,
    params.recipientDeviceId,
  );
  const nonce = params.wrapNonce
    ? Buffer.from(params.wrapNonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  const wrappedCek = Buffer.concat([nonce, aeadEncrypt(sharedSecret, nonce, params.cek, aad)]);
  const sigPayload = Buffer.concat([aad, PIPE_BYTE, kemCiphertext, wrappedCek]);
  const senderSig = sigSign(params.senderIkSigPriv, sigPayload, CEK_ENVELOPE_SIG_DOMAIN);
  return { kemCiphertext, wrappedCek, senderSig, aad };
}

export function unwrapCekEnvelope(params: {
  channelId: string;
  epoch: number;
  senderDeviceId: string;
  recipientDeviceId: string;
  recipientDkKemPriv: Uint8Array;
  senderIkSigPub: Uint8Array;
  kemCiphertext: Uint8Array;
  wrappedCek: Uint8Array;
  senderSig: Uint8Array;
  recipientDkKemPub?: Uint8Array;
}): Buffer {
  if (params.wrappedCek.length < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
    throw new DecryptionError("wrapped_cek shorter than nonce + GCM tag");
  }
  const aad = buildCekEnvelopeAad(
    params.channelId,
    params.epoch,
    params.senderDeviceId,
    params.recipientDeviceId,
  );
  const sigPayload = Buffer.concat([aad, PIPE_BYTE, params.kemCiphertext, params.wrappedCek]);
  if (!sigVerify(params.senderIkSigPub, sigPayload, params.senderSig, CEK_ENVELOPE_SIG_DOMAIN)) {
    throw new DecryptionError("CEK envelope hybrid signature verification failed");
  }
  const ss = kemDecapsulate(
    params.recipientDkKemPriv,
    params.kemCiphertext,
    params.recipientDkKemPub,
  );
  const nonce = params.wrappedCek.subarray(0, AES256GCM_NONCE_LEN);
  const ct = params.wrappedCek.subarray(AES256GCM_NONCE_LEN);
  const cek = aeadDecrypt(ss, nonce, ct, aad);
  if (cek.length !== AES256GCM_KEY_LEN) {
    throw new DecryptionError(`Unexpected unwrapped CEK length: ${cek.length}`);
  }
  return cek;
}

// ---------------------------------------------------------------------------
// 4. Media Epoch Key (MEK)
// ---------------------------------------------------------------------------

export function deriveMek(cek: Uint8Array, channelId: string, epoch: number): Buffer {
  if (cek.length !== AES256GCM_KEY_LEN) throw new Error(`CEK must be ${AES256GCM_KEY_LEN} B`);
  if (epoch < 1) throw new Error(`epoch must be >= 1, got ${epoch}`);
  const ch = toUtf8NoPipe(channelId, "channel_id");
  if (!ch.length) throw new Error("channel_id must be non-empty");
  return hkdfSha384(
    cek,
    Buffer.alloc(0),
    Buffer.concat([MEK_INFO_PREFIX, ch, PIPE_BYTE, Buffer.from(String(epoch), "ascii")]),
    AES256GCM_KEY_LEN,
  );
}

// ---------------------------------------------------------------------------
// 4b. Phase 11 Wave 1: Spatial Booth Sub-Key Exchange & MEK_booth Derivation
// ---------------------------------------------------------------------------

function normBoothUuid(value: string | Uint8Array, fieldName: string): string {
  const raw = toUtf8NoPipe(value, fieldName);
  const norm = raw.toString("utf8").trim().toLowerCase();
  if (!norm) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return norm;
}

function normBoothId(value: string | Uint8Array, fieldName = "booth_id"): string {
  const raw = toUtf8NoPipe(value, fieldName);
  const norm = raw.toString("utf8").trim();
  if (!norm) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return norm;
}

export function buildBoothKeyAad(
  channelId: string | Uint8Array,
  boothId: string | Uint8Array,
  boothEpoch: number,
  senderDeviceId: string | Uint8Array,
  recipientDeviceId: string | Uint8Array,
): Buffer {
  if (!Number.isInteger(boothEpoch) || boothEpoch < 1) {
    throw new Error(`booth_epoch must be an integer >= 1, got ${String(boothEpoch)}`);
  }
  const cid = normBoothUuid(channelId, "channel_id");
  const bid = normBoothId(boothId, "booth_id");
  const senderDev = normBoothUuid(senderDeviceId, "sender_device_id");
  const recipDev = normBoothUuid(recipientDeviceId, "recipient_device_id");
  return Buffer.concat([
    BOOTH_KEY_AAD_PREFIX,
    Buffer.from(`${cid}|${bid}|${boothEpoch}|${senderDev}|${recipDev}`, "utf8"),
  ]);
}

export function deriveBoothMek(
  boothSecret: Uint8Array,
  channelId: string | Uint8Array,
  boothId: string | Uint8Array,
  boothEpoch: number,
): Buffer {
  if (boothSecret.length !== AES256GCM_KEY_LEN) {
    throw new Error(`booth_secret must be ${AES256GCM_KEY_LEN} B, got ${boothSecret.length}`);
  }
  if (!Number.isInteger(boothEpoch) || boothEpoch < 1) {
    throw new Error(`booth_epoch must be an integer >= 1, got ${String(boothEpoch)}`);
  }
  const cid = normBoothUuid(channelId, "channel_id");
  const bid = normBoothId(boothId, "booth_id");
  const info = Buffer.concat([
    BOOTH_MEK_INFO_PREFIX,
    Buffer.from(`${cid}|${bid}|${boothEpoch}`, "utf8"),
  ]);
  return hkdfSha384(boothSecret, Buffer.alloc(0), info, AES256GCM_KEY_LEN);
}

export function wrapBoothKey(params: {
  boothSecret: Uint8Array;
  channelId: string | Uint8Array;
  boothId: string | Uint8Array;
  boothEpoch: number;
  senderDeviceId: string | Uint8Array;
  recipientDeviceId: string | Uint8Array;
  recipientDkKemPub: Uint8Array;
  senderIkSigPriv: Uint8Array;
  wrapNonce?: Uint8Array;
}): WrappedBoothKeyEnvelope {
  if (params.boothSecret.length !== AES256GCM_KEY_LEN) {
    throw new Error(
      `booth_secret must be ${AES256GCM_KEY_LEN} B, got ${params.boothSecret.length}`,
    );
  }
  const aad = buildBoothKeyAad(
    params.channelId,
    params.boothId,
    params.boothEpoch,
    params.senderDeviceId,
    params.recipientDeviceId,
  );
  const { kemCiphertext, sharedSecret } = kemEncapsulate(params.recipientDkKemPub);
  try {
    const nonce = params.wrapNonce
      ? Buffer.from(params.wrapNonce)
      : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
    const wrappedBoothKey = Buffer.concat([
      nonce,
      aeadEncrypt(sharedSecret, nonce, params.boothSecret, aad),
    ]);
    const sigPayload = Buffer.concat([aad, PIPE_BYTE, kemCiphertext, wrappedBoothKey]);
    const senderSig = sigSign(params.senderIkSigPriv, sigPayload, BOOTH_KEY_SIG_DOMAIN);
    return { kemCiphertext, wrappedBoothKey, senderSig, aad };
  } finally {
    sharedSecret.fill(0);
  }
}

export function unwrapBoothKey(params: {
  channelId: string | Uint8Array;
  boothId: string | Uint8Array;
  boothEpoch: number;
  senderDeviceId: string | Uint8Array;
  recipientDeviceId: string | Uint8Array;
  recipientDkKemPriv: Uint8Array;
  senderIkSigPub: Uint8Array;
  kemCiphertext: Uint8Array;
  wrappedBoothKey: Uint8Array;
  senderSig: Uint8Array;
  recipientDkKemPub?: Uint8Array;
}): Buffer {
  if (params.wrappedBoothKey.length < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
    throw new DecryptionError("wrapped_booth_key shorter than nonce + GCM tag");
  }
  const aad = buildBoothKeyAad(
    params.channelId,
    params.boothId,
    params.boothEpoch,
    params.senderDeviceId,
    params.recipientDeviceId,
  );
  const sigPayload = Buffer.concat([
    aad,
    PIPE_BYTE,
    params.kemCiphertext,
    params.wrappedBoothKey,
  ]);
  if (!sigVerify(params.senderIkSigPub, sigPayload, params.senderSig, BOOTH_KEY_SIG_DOMAIN)) {
    throw new DecryptionError("Booth key envelope hybrid signature verification failed");
  }
  const ss = kemDecapsulate(
    params.recipientDkKemPriv,
    params.kemCiphertext,
    params.recipientDkKemPub,
  );
  let boothSecret: Buffer | undefined;
  let returning = false;
  try {
    const nonce = params.wrappedBoothKey.subarray(0, AES256GCM_NONCE_LEN);
    const ct = params.wrappedBoothKey.subarray(AES256GCM_NONCE_LEN);
    boothSecret = aeadDecrypt(ss, nonce, ct, aad);
    if (boothSecret.length !== AES256GCM_KEY_LEN) {
      throw new DecryptionError(`Unexpected unwrapped booth_secret length: ${boothSecret.length}`);
    }
    returning = true;
    return boothSecret;
  } finally {
    ss.fill(0);
    if (!returning && boothSecret) {
      boothSecret.fill(0);
    }
  }
}

// ---------------------------------------------------------------------------
// 5. Password & Recovery KDF (Argon2id + HKDF-SHA384)
// ---------------------------------------------------------------------------

function validateArgon2Params(
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): { memoryKib: number; timeCost: number; parallelism: number } {
  const memoryKib = params?.memoryKib ?? ARGON2_MEMORY_KIB;
  const timeCost = params?.timeCost ?? ARGON2_TIME_COST;
  const parallelism = params?.parallelism ?? ARGON2_PARALLELISM;
  if (salt.length !== ARGON2_SALT_LEN) {
    throw new Error(`Argon2id salt must be ${ARGON2_SALT_LEN} B, got ${salt.length}`);
  }
  if (memoryKib < ARGON2_MIN_MEMORY_KIB || memoryKib > ARGON2_MAX_MEMORY_KIB) {
    throw new Error(`Argon2id memory_kib out of bounds: ${memoryKib}`);
  }
  if (timeCost < ARGON2_MIN_TIME_COST || timeCost > ARGON2_MAX_TIME_COST) {
    throw new Error(`Argon2id time_cost out of bounds: ${timeCost}`);
  }
  if (parallelism < ARGON2_MIN_PARALLELISM || parallelism > ARGON2_MAX_PARALLELISM) {
    throw new Error(`Argon2id parallelism out of bounds: ${parallelism}`);
  }
  return { memoryKib, timeCost, parallelism };
}

function deriveArgon2idMaster(
  secretBytes: Uint8Array,
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): Buffer {
  const { memoryKib, timeCost, parallelism } = validateArgon2Params(salt, params);
  return nodeCrypto.argon2Sync("argon2id", {
    message: secretBytes,
    nonce: salt,
    memory: memoryKib,
    passes: timeCost,
    parallelism,
    tagLength: ARGON2_HASH_LEN,
  });
}

function deriveArgon2idMasterAsync(
  secretBytes: Uint8Array,
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): Promise<Buffer> {
  const { memoryKib, timeCost, parallelism } = validateArgon2Params(salt, params);
  return new Promise<Buffer>((resolve, reject) => {
    nodeCrypto.argon2(
      "argon2id",
      {
        message: secretBytes,
        nonce: salt,
        memory: memoryKib,
        passes: timeCost,
        parallelism,
        tagLength: ARGON2_HASH_LEN,
      },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(derivedKey);
      },
    );
  });
}

export function derivePasswordKeys(
  passwordBytes: Uint8Array,
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): PasswordDerivedKeys {
  const master = deriveArgon2idMaster(passwordBytes, salt, params);
  return {
    master,
    authSecret: hkdfSha384(master, Buffer.alloc(0), AUTH_SECRET_INFO, ARGON2_HASH_LEN),
    vaultKey: hkdfSha384(master, Buffer.alloc(0), VAULT_KEY_INFO, ARGON2_HASH_LEN),
  };
}

export function deriveRecoveryKeys(
  recoveryKeyBytes: Uint8Array,
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): RecoveryDerivedKeys {
  const master = deriveArgon2idMaster(recoveryKeyBytes, salt, params);
  return {
    master,
    recoveryAuthSecret: hkdfSha384(master, Buffer.alloc(0), RECOVERY_AUTH_INFO, ARGON2_HASH_LEN),
    recoveryVaultKey: hkdfSha384(master, Buffer.alloc(0), RECOVERY_VAULT_INFO, ARGON2_HASH_LEN),
  };
}

export async function derivePasswordKeysAsync(
  passwordBytes: Uint8Array,
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): Promise<PasswordDerivedKeys> {
  const master = await deriveArgon2idMasterAsync(passwordBytes, salt, params);
  return {
    master,
    authSecret: hkdfSha384(master, Buffer.alloc(0), AUTH_SECRET_INFO, ARGON2_HASH_LEN),
    vaultKey: hkdfSha384(master, Buffer.alloc(0), VAULT_KEY_INFO, ARGON2_HASH_LEN),
  };
}

export async function deriveRecoveryKeysAsync(
  recoveryKeyBytes: Uint8Array,
  salt: Uint8Array,
  params?: { memoryKib?: number; timeCost?: number; parallelism?: number },
): Promise<RecoveryDerivedKeys> {
  const master = await deriveArgon2idMasterAsync(recoveryKeyBytes, salt, params);
  return {
    master,
    recoveryAuthSecret: hkdfSha384(master, Buffer.alloc(0), RECOVERY_AUTH_INFO, ARGON2_HASH_LEN),
    recoveryVaultKey: hkdfSha384(master, Buffer.alloc(0), RECOVERY_VAULT_INFO, ARGON2_HASH_LEN),
  };
}

// ---------------------------------------------------------------------------
// 6. Cross-Language Test Vector Verification
// ---------------------------------------------------------------------------

export function verifyPqcVectors(source: string | Record<string, any>): Record<string, boolean> {
  const vectors =
    typeof source === "string"
      ? (JSON.parse(readFileSync(source, "utf8")) as Record<string, any>)
      : source;
  if (vectors.pqc_suite_version !== PQC_SUITE_VERSION) {
    throw new CampfireCryptoError(`Unexpected pqc_suite_version: ${vectors.pqc_suite_version}`);
  }
  const results: Record<string, boolean> = {};

  const hk = vectors.hybrid_kem;
  const dkPub = Buffer.from(hk.dk_kem_pub_hex, "hex");
  const dkPriv = Buffer.from(hk.dk_kem_priv_hex, "hex");
  const kemCt = Buffer.from(hk.kem_ciphertext_hex, "hex");
  results.hybrid_kem_pub_from_priv = kemPublicFromPrivate(dkPriv).equals(dkPub);
  results.hybrid_kem_decapsulate =
    kemDecapsulate(dkPriv, kemCt, dkPub).toString("hex") === hk.shared_secret_hex;

  const hs = vectors.hybrid_sig;
  const ikPub = Buffer.from(hs.ik_sig_pub_hex, "hex");
  const ikPriv = Buffer.from(hs.ik_sig_priv_hex, "hex");
  const msg = Buffer.from(hs.message_hex, "hex");
  const sig = Buffer.from(hs.signature_hex, "hex");
  const domain = Buffer.from(hs.domain_prefix_utf8, "utf8");
  results.hybrid_sig_pub_from_priv = sigPublicFromPrivate(ikPriv).equals(ikPub);
  results.hybrid_sig_verify = sigVerify(ikPub, msg, sig, domain);
  results.hybrid_sig_fingerprint =
    sigFingerprintSha384(ikPub).toString("hex") === hs.fingerprint_sha384_hex;

  const am = vectors.aead_message;
  const cek = Buffer.from(am.cek_hex, "hex");
  for (const name of ["root_message", "reply_message"] as const) {
    const c = am[name];
    const nonce = Buffer.from(c.nonce_hex, "hex");
    const pt = Buffer.from(c.plaintext_hex, "hex");
    const expectedCt = Buffer.from(c.ciphertext_with_tag_hex, "hex");
    const kObj = deriveObjectKey(cek, nonce, c.obj_uuid);
    const enc = encryptMessage({
      cek,
      channelId: c.channel_id,
      objUuid: c.obj_uuid,
      authorId: c.author_id,
      epoch: c.epoch,
      plaintext: pt,
      replyToId: c.reply_to_id,
      nonce,
    });
    const dec = decryptMessage({
      cek,
      channelId: c.channel_id,
      objUuid: c.obj_uuid,
      authorId: c.author_id,
      epoch: c.epoch,
      nonce,
      ciphertext: expectedCt,
      replyToId: c.reply_to_id,
    });
    results[`aead_${name}`] =
      kObj.toString("hex") === c.k_obj_hex &&
      enc.aad.toString("hex") === c.aad_hex &&
      enc.ciphertext.equals(expectedCt) &&
      dec.equals(pt);
  }

  const mekVec = vectors.mek;
  const mekCek = Buffer.from(mekVec.cek_hex, "hex");
  for (const c of mekVec.cases) {
    results[`mek_epoch_${c.epoch}`] =
      deriveMek(mekCek, mekVec.channel_id, c.epoch).toString("hex") === c.mek_hex;
  }

  const pk = vectors.password_kdf;
  const pw = derivePasswordKeys(
    Buffer.from(pk.password_utf8, "utf8"),
    Buffer.from(pk.salt_hex, "hex"),
    {
      memoryKib: pk.argon2id_params.memory_kib,
      timeCost: pk.argon2id_params.time_cost,
      parallelism: pk.argon2id_params.parallelism,
    },
  );
  results.password_kdf =
    pw.master.toString("hex") === pk.master_hex &&
    pw.authSecret.toString("hex") === pk.auth_secret_hex &&
    pw.vaultKey.toString("hex") === pk.vault_key_hex;

  const rk = vectors.recovery_kdf;
  const rec = deriveRecoveryKeys(
    Buffer.from(rk.recovery_key_utf8, "utf8"),
    Buffer.from(rk.salt_hex, "hex"),
    {
      memoryKib: rk.argon2id_params.memory_kib,
      timeCost: rk.argon2id_params.time_cost,
      parallelism: rk.argon2id_params.parallelism,
    },
  );
  const rs = rk.reset_challenge_sample;
  const resetMsg = buildRecoveryResetMessage(
    rs.challenge_id,
    rs.challenge_nonce_b64,
    rs.new_auth_salt_b64,
    rs.new_auth_secret_b64,
  );
  results.recovery_kdf =
    rec.master.toString("hex") === rk.master_hex &&
    rec.recoveryAuthSecret.toString("hex") === rk.recovery_auth_secret_hex &&
    rec.recoveryVaultKey.toString("hex") === rk.recovery_vault_key_hex &&
    resetMsg.toString("utf8") === rs.message_utf8;

  const ce = vectors.cek_envelope;
  const ceAad = buildCekEnvelopeAad(
    ce.channel_id,
    ce.epoch,
    ce.sender_device_id,
    ce.recipient_device_id,
  );
  const unwrapped = unwrapCekEnvelope({
    channelId: ce.channel_id,
    epoch: ce.epoch,
    senderDeviceId: ce.sender_device_id,
    recipientDeviceId: ce.recipient_device_id,
    recipientDkKemPriv: dkPriv,
    senderIkSigPub: ikPub,
    kemCiphertext: Buffer.from(ce.kem_ciphertext_hex, "hex"),
    wrappedCek: Buffer.from(ce.wrapped_cek_hex, "hex"),
    senderSig: Buffer.from(ce.sender_sig_hex, "hex"),
    recipientDkKemPub: dkPub,
  });
  results.cek_envelope =
    ceAad.toString("hex") === ce.aad_hex && unwrapped.toString("hex") === ce.cek_hex;

  return results;
}

// ---------------------------------------------------------------------------
// 7. Phase 8 Federation: Deterministic DM IDs, S2S Signatures & Guest Passports
// ---------------------------------------------------------------------------

function uuid5(namespaceUuid: string, name: string): string {
  const nsHex = namespaceUuid.replaceAll("-", "");
  if (nsHex.length !== 32 || !/^[0-9a-fA-F]{32}$/.test(nsHex)) {
    throw new Error(`Invalid namespace UUID: ${namespaceUuid}`);
  }
  const nsBytes = Buffer.from(nsHex, "hex");
  const hash = nodeCrypto
    .createHash("sha1")
    .update(nsBytes)
    .update(Buffer.from(name, "utf8"))
    .digest();
  const bytes = Buffer.from(hash.subarray(0, 16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x50; // version 5
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // RFC 4122 variant
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Compute the deterministic cross-server 1:1 DM UUID matching both servers.
 */
export function deriveFederatedDmId(handleA: string, handleB: string): string {
  const normA = handleA.trim().toLowerCase();
  const normB = handleB.trim().toLowerCase();
  if (!normA || !normB) {
    throw new Error("Handles must be non-empty");
  }
  const [hLow, hHigh] = normA <= normB ? [normA, normB] : [normB, normA];
  return uuid5(FEDERATED_DM_NAMESPACE_UUID, `campfire-fed-dm-v1|${hLow}|${hHigh}`);
}

/**
 * Build canonical signing bytes for S2S requests per PROTOCOL.md v0.10.
 */
export function buildS2sCanonicalMessage(params: {
  method: string;
  pathWithQuery: string;
  originDomain: string;
  targetDomain: string;
  timestamp: number | string;
  nonce: string;
  rawBody: Uint8Array;
}): Buffer {
  const bodyHash = nodeCrypto.createHash("sha384").update(params.rawBody).digest("hex");
  const canonical =
    `${params.method.toUpperCase()}|${params.pathWithQuery}|` +
    `${params.originDomain.trim().toLowerCase()}|${params.targetDomain.trim().toLowerCase()}|` +
    `${params.timestamp}|${params.nonce}|${bodyHash}`;
  return Buffer.from(canonical, "utf8");
}

/**
 * Verify a hybrid Ed25519+ML-DSA-65 S2S signature with `FED_S2S_SIG_DOMAIN`.
 */
export function verifyS2sSignature(
  serverSigPub: Uint8Array,
  canonicalMessage: Uint8Array,
  signature: Uint8Array,
): boolean {
  return sigVerify(serverSigPub, canonicalMessage, signature, FED_S2S_SIG_DOMAIN);
}

export interface GuestPassportPayload {
  iss: string;
  aud: string;
  sub: string;
  username: string;
  handle: string;
  display_name: string;
  device_id: string;
  ik_sig_pub: string;
  dk_kem_pub: string;
  device_self_sig: string;
  fingerprint_sha384: string;
  iat: number;
  exp: number;
  jti: string;
  channel_id?: string;
  [key: string]: unknown;
}

/**
 * Parse and strictly verify a compact PQ Guest Passport `cfp1.<hdr>.<pld>.<sig>`.
 */
export function verifyGuestPassport(
  token: string,
  peerSigPublicKey: Uint8Array,
  options: {
    expectedAud?: string;
    expectedKid?: string;
    nowTs?: number;
  } = {},
): GuestPassportPayload {
  const parts = token.trim().split(".");
  if (parts.length !== 4 || parts[0] !== PASSPORT_PREFIX) {
    throw new CampfireCryptoError("Malformed guest passport format");
  }
  const [, hdrB64, pldB64, sigB64] = parts as [string, string, string, string];

  let header: unknown;
  let payload: unknown;
  let sigBytes: Buffer;
  try {
    header = JSON.parse(b64urlDecode(hdrB64).toString("utf8"));
    payload = JSON.parse(b64urlDecode(pldB64).toString("utf8"));
    sigBytes = b64urlDecode(sigB64);
  } catch (err) {
    if (err instanceof CampfireCryptoError) throw err;
    throw new CampfireCryptoError("Malformed guest passport encoding");
  }

  if (
    !header ||
    typeof header !== "object" ||
    Array.isArray(header) ||
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new CampfireCryptoError("Invalid guest passport JSON structure");
  }
  const hdrObj = header as Record<string, unknown>;
  const pldObj = payload as Record<string, unknown>;

  if (hdrObj.alg !== PASSPORT_ALG || hdrObj.typ !== PASSPORT_TYP) {
    throw new CampfireCryptoError("Unsupported guest passport algorithm or type");
  }
  if (peerSigPublicKey.length !== HYBRID_SIG_PUB_LEN) {
    throw new CampfireCryptoError("Invalid peer server signing public key length");
  }

  const actualFp = sigFingerprintSha384(peerSigPublicKey).toString("hex").toLowerCase();
  if (options.expectedKid !== undefined && !timingSafeHexEqual(options.expectedKid, actualFp)) {
    throw new CampfireCryptoError("Peer key fingerprint mismatch");
  }
  const kid = typeof hdrObj.kid === "string" ? hdrObj.kid.toLowerCase() : "";
  if (!kid || !timingSafeHexEqual(kid, actualFp)) {
    throw new CampfireCryptoError("Guest passport kid mismatch");
  }
  if (sigBytes.length !== HYBRID_SIG_LEN) {
    throw new CampfireCryptoError("Invalid guest passport signature length");
  }

  const signingInput = Buffer.from(`${hdrB64}.${pldB64}`, "ascii");
  if (!sigVerify(peerSigPublicKey, signingInput, sigBytes, GUEST_PASSPORT_SIG_DOMAIN)) {
    throw new CampfireCryptoError("Invalid guest passport hybrid signature");
  }

  if (options.expectedAud !== undefined) {
    const aud = typeof pldObj.aud === "string" ? pldObj.aud.trim().toLowerCase() : "";
    if (aud !== options.expectedAud.trim().toLowerCase()) {
      throw new CampfireCryptoError("Guest passport audience mismatch");
    }
  }

  const iat = pldObj.iat;
  const exp = pldObj.exp;
  if (
    typeof iat !== "number" ||
    !Number.isInteger(iat) ||
    typeof exp !== "number" ||
    !Number.isInteger(exp)
  ) {
    throw new CampfireCryptoError("Guest passport missing valid integer iat/exp");
  }
  if (exp <= iat || exp - iat > PASSPORT_MAX_TTL_SECONDS) {
    throw new CampfireCryptoError("Guest passport TTL exceeds maximum 300 seconds");
  }

  const refNow = options.nowTs !== undefined ? Math.trunc(options.nowTs) : Math.floor(Date.now() / 1000);
  if (iat > refNow + S2S_MAX_CLOCK_SKEW_SECONDS || exp <= refNow) {
    throw new CampfireCryptoError("Guest passport is expired or not yet valid");
  }

  if (typeof pldObj.jti !== "string" || !pldObj.jti.trim()) {
    throw new CampfireCryptoError("Guest passport missing jti");
  }

  return pldObj as GuestPassportPayload;
}

// ---------------------------------------------------------------------------
// 8. Phase 9 Discovery: Canonical JSON & PQ-Signed Server Card Verification
// ---------------------------------------------------------------------------

const CARD_DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CARD_TAG_RE = /^[a-z0-9-]{1,24}$/;
const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;
const CANONICAL_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const UTC_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|\+00:00)$/;
const CARD_ALLOWED_ROOM_TYPES = new Set(["text", "video", "campfire"]);
const CARD_ALLOWED_FED_ACCESS = new Set([
  "federated_public",
  "federated_allowlist",
  "peered_only",
  "open_guests",
]);
const CARD_REQUIRED_ROOM_KEYS = [
  "channel_id",
  "name",
  "type",
  "scene_id",
  "theme_tag",
  "federation_access",
  "occupant_count",
  "max_occupants",
];
const CARD_LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

function compareUnicodeCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ca = a.codePointAt(i)!;
    const cb = b.codePointAt(j)!;
    if (ca !== cb) return ca < cb ? -1 : 1;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  if (i < a.length) return 1;
  if (j < b.length) return -1;
  return 0;
}

function encodeCanonicalJsonString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20 || code >= 0x7f) {
      // Lowercase \uXXXX including ASCII control chars (0x00-0x1f, DEL 0x7f)
      // and UTF-16 surrogate pairs for astral chars/emoji.
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += value[i];
    }
  }
  out += '"';
  return out;
}

function serializeCanonicalJsonValue(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CampfireCryptoError("Non-finite numbers are not allowed in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return encodeCanonicalJsonString(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? "null" : serializeCanonicalJsonValue(item),
    );
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUnicodeCodePoints);
    const pairs = keys.map(
      (k) => `${encodeCanonicalJsonString(k)}:${serializeCanonicalJsonValue(obj[k])}`,
    );
    return `{${pairs.join(",")}}`;
  }
  throw new CampfireCryptoError(`Unsupported type in canonical JSON: ${typeof value}`);
}

/**
 * Serialize a JSON value to canonical compact ASCII JSON with sorted keys.
 * Matches Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
 */
export function canonicalJsonCompact(obj: unknown): string {
  return serializeCanonicalJsonValue(obj);
}

function cardHasControlOrWs(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || /\s/.test(value[i]!)) {
      return true;
    }
  }
  return false;
}

function cardNormalizeHost(raw: string): string {
  let cleaned = raw.trim().toLowerCase();
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  return cleaned.replace(/\.+$/, "");
}

export function parseCardUtcIso(raw: unknown, fieldName: string): Date {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new CampfireCryptoError(`${fieldName} must be a non-empty ISO-8601 UTC string`);
  }
  const text = raw.trim();
  const match = UTC_ISO_RE.exec(text);
  if (!match) {
    throw new CampfireCryptoError(
      `${fieldName} must be UTC ISO-8601 (ending in Z or +00:00)`,
    );
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracStr = match[7] ?? "";
  const ms = fracStr ? Math.floor(Number(`0.${fracStr}`) * 1000) : 0;

  const parsed = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day ||
    parsed.getUTCHours() !== hour ||
    parsed.getUTCMinutes() !== minute ||
    parsed.getUTCSeconds() !== second
  ) {
    throw new CampfireCryptoError(`${fieldName} is not a valid calendar timestamp`);
  }
  return parsed;
}

function decodeB64Exact(raw: unknown, fieldName: string, exactLen: number): Buffer {
  if (typeof raw !== "string") {
    throw new CampfireCryptoError(`${fieldName} must be a non-empty base64 string`);
  }
  const cleaned = raw.trim();
  if (!cleaned || !CANONICAL_B64_RE.test(cleaned)) {
    throw new CampfireCryptoError(`${fieldName} is not valid base64`);
  }
  const decoded = Buffer.from(cleaned, "base64");
  if (decoded.length !== exactLen) {
    throw new CampfireCryptoError(`${fieldName} must decode to exactly ${exactLen} bytes`);
  }
  return decoded;
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return nodeCrypto.timingSafeEqual(bufA, bufB);
}

function validateCardTags(tags: unknown): void {
  if (!Array.isArray(tags)) {
    throw new CampfireCryptoError("tags must be a list of strings");
  }
  if (tags.length > SERVER_CARD_MAX_TAGS) {
    throw new CampfireCryptoError(`tags may contain at most ${SERVER_CARD_MAX_TAGS} entries`);
  }
  for (const tag of tags) {
    if (typeof tag !== "string" || !CARD_TAG_RE.test(tag)) {
      throw new CampfireCryptoError(`invalid tag ${String(tag)}; must match ^[a-z0-9-]{1,24}$`);
    }
  }
}

function validateCardPublicLink(rawLink: unknown): void {
  if (rawLink === null) return;
  if (typeof rawLink !== "string") {
    throw new CampfireCryptoError("public_link must be a string or null");
  }
  if (!rawLink) return;
  if (rawLink.length > SERVER_CARD_MAX_PUBLIC_LINK_LEN) {
    throw new CampfireCryptoError(
      `public_link exceeds ${SERVER_CARD_MAX_PUBLIC_LINK_LEN} characters`,
    );
  }
  if (cardHasControlOrWs(rawLink)) {
    throw new CampfireCryptoError("public_link must not contain whitespace or control chars");
  }
  if (rawLink.includes("#")) {
    throw new CampfireCryptoError("public_link must not contain fragments (#)");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawLink);
  } catch {
    throw new CampfireCryptoError("public_link is malformed");
  }
  if (parsed.protocol !== "https:") {
    throw new CampfireCryptoError("public_link must use https://");
  }
  if (parsed.username || parsed.password || rawLink.split("/")[2]?.includes("@")) {
    throw new CampfireCryptoError("public_link must not contain userinfo credentials");
  }
  if (!parsed.hostname) {
    throw new CampfireCryptoError("public_link must include a hostname");
  }
}

function validateCardListedRooms(rawRooms: unknown): void {
  if (!Array.isArray(rawRooms)) {
    throw new CampfireCryptoError("listed_rooms must be a list");
  }
  if (rawRooms.length > SERVER_CARD_MAX_ROOMS) {
    throw new CampfireCryptoError(`listed_rooms exceeds max ${SERVER_CARD_MAX_ROOMS}`);
  }
  for (const room of rawRooms) {
    if (!room || typeof room !== "object" || Array.isArray(room)) {
      throw new CampfireCryptoError("each listed_rooms entry must be an object");
    }
    const r = room as Record<string, unknown>;
    for (const key of CARD_REQUIRED_ROOM_KEYS) {
      if (!(key in r)) {
        throw new CampfireCryptoError("listed_rooms entry is missing required fields");
      }
    }
    if (typeof r.channel_id !== "string" || !r.channel_id) {
      throw new CampfireCryptoError("listed_rooms.channel_id must be a non-empty string");
    }
    if (typeof r.name !== "string" || r.name.length < 1 || r.name.length > 100) {
      throw new CampfireCryptoError("listed_rooms.name must be 1..100 chars");
    }
    if (typeof r.type !== "string" || !CARD_ALLOWED_ROOM_TYPES.has(r.type)) {
      throw new CampfireCryptoError("listed_rooms.type must be text, video, or campfire");
    }
    if (r.scene_id !== null && typeof r.scene_id !== "string") {
      throw new CampfireCryptoError("listed_rooms.scene_id must be a string or null");
    }
    if (r.theme_tag !== null && typeof r.theme_tag !== "string") {
      throw new CampfireCryptoError("listed_rooms.theme_tag must be a string or null");
    }
    if (
      typeof r.federation_access !== "string" ||
      !CARD_ALLOWED_FED_ACCESS.has(r.federation_access)
    ) {
      throw new CampfireCryptoError(
        "listed_rooms.federation_access must be federated_public, federated_allowlist, peered_only, or open_guests",
      );
    }
    if (
      typeof r.occupant_count !== "number" ||
      !Number.isInteger(r.occupant_count) ||
      r.occupant_count < 0
    ) {
      throw new CampfireCryptoError("listed_rooms.occupant_count must be a non-negative int");
    }
    if (
      typeof r.max_occupants !== "number" ||
      !Number.isInteger(r.max_occupants) ||
      r.max_occupants < 2 ||
      r.max_occupants > 16
    ) {
      throw new CampfireCryptoError("listed_rooms.max_occupants must be in 2..16");
    }
  }
}

function validateCardLinkedPortals(rawPortals: unknown): void {
  if (!Array.isArray(rawPortals)) {
    throw new CampfireCryptoError("linked_portals must be a list");
  }
  if (rawPortals.length > SERVER_CARD_MAX_PORTALS) {
    throw new CampfireCryptoError(`linked_portals exceeds max ${SERVER_CARD_MAX_PORTALS}`);
  }
  for (const entry of rawPortals) {
    if (typeof entry !== "string" || entry !== entry.toLowerCase() || !CARD_DOMAIN_RE.test(entry)) {
      throw new CampfireCryptoError(`invalid linked_portals domain: ${String(entry)}`);
    }
  }
}

export interface VerifyServerCardOptions {
  expectedDomain?: string;
  expectedFingerprint?: string;
  allowLoopbackHttp?: boolean;
  allowlistHosts?: string[];
  now?: Date | number;
}

/**
 * Strictly verify a PQ-signed Server Card envelope per PROTOCOL.md v0.11.
 */
export function verifyServerCardEnvelope(
  envelope: unknown,
  options: VerifyServerCardOptions = {},
): VerifiedServerCard {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new CampfireCryptoError("Server card envelope must be a JSON object");
  }
  const env = envelope as Record<string, unknown>;
  const card = env.card;
  const sigB64 = env.signature;
  if (!card || typeof card !== "object" || Array.isArray(card)) {
    throw new CampfireCryptoError("Server card envelope missing 'card' object");
  }
  if (typeof sigB64 !== "string" || !sigB64.trim()) {
    throw new CampfireCryptoError("Server card envelope missing 'signature' string");
  }
  const cardObj = card as Record<string, unknown>;

  if (cardObj.schema_version !== SERVER_CARD_SCHEMA_VERSION) {
    throw new CampfireCryptoError("Unsupported server card schema_version");
  }

  const domain = cardObj.domain;
  if (typeof domain !== "string" || domain !== domain.toLowerCase() || !CARD_DOMAIN_RE.test(domain)) {
    throw new CampfireCryptoError("Invalid server card domain");
  }
  if (
    options.expectedDomain !== undefined &&
    domain !== options.expectedDomain.trim().toLowerCase()
  ) {
    throw new CampfireCryptoError(
      `Server card domain mismatch: got ${domain}, expected ${options.expectedDomain}`,
    );
  }

  const apiBaseUrl = cardObj.api_base_url;
  if (typeof apiBaseUrl !== "string" || !apiBaseUrl.trim()) {
    throw new CampfireCryptoError("Server card missing api_base_url");
  }
  const cleanedApi = apiBaseUrl.trim();
  if (cardHasControlOrWs(cleanedApi)) {
    throw new CampfireCryptoError("api_base_url must not contain whitespace or control chars");
  }
  if (cleanedApi.includes("#")) {
    throw new CampfireCryptoError("api_base_url must not contain fragments");
  }
  let parsedApi: URL;
  try {
    parsedApi = new URL(cleanedApi);
  } catch {
    throw new CampfireCryptoError("api_base_url is malformed");
  }
  const authority = cleanedApi.split("/")[2] ?? "";
  if (parsedApi.username || parsedApi.password || authority.includes("@")) {
    throw new CampfireCryptoError("api_base_url must not contain userinfo credentials");
  }
  const baseHost = cardNormalizeHost(parsedApi.hostname);
  if (!baseHost || (baseHost !== domain && !baseHost.endsWith(`.${domain}`))) {
    throw new CampfireCryptoError(
      `api_base_url host ${baseHost} does not match domain ${domain}`,
    );
  }
  const allowSet = new Set(
    (options.allowlistHosts ?? []).filter((h) => h && h.trim()).map(cardNormalizeHost),
  );
  if (parsedApi.protocol === "http:") {
    const isAllowedLoopback =
      Boolean(options.allowLoopbackHttp) && CARD_LOOPBACK_HOSTS.has(baseHost);
    if (!isAllowedLoopback && !allowSet.has(baseHost)) {
      throw new CampfireCryptoError(
        `Insecure api_base_url scheme http: for host ${baseHost}; https:// is required`,
      );
    }
  } else if (parsedApi.protocol !== "https:") {
    throw new CampfireCryptoError(
      `Unsupported api_base_url scheme ${parsedApi.protocol}; https:// is required`,
    );
  }

  const communityName = cardObj.community_name;
  if (
    typeof communityName !== "string" ||
    communityName.length < 1 ||
    communityName.length > SERVER_CARD_MAX_COMMUNITY_NAME_LEN
  ) {
    throw new CampfireCryptoError(
      `community_name must be 1..${SERVER_CARD_MAX_COMMUNITY_NAME_LEN} chars`,
    );
  }

  const description = cardObj.description;
  if (typeof description !== "string" || description.length > SERVER_CARD_MAX_DESCRIPTION_LEN) {
    throw new CampfireCryptoError(
      `description must be 0..${SERVER_CARD_MAX_DESCRIPTION_LEN} chars`,
    );
  }

  validateCardTags(cardObj.tags);
  validateCardPublicLink(cardObj.public_link);

  if (typeof cardObj.require_invite !== "boolean") {
    throw new CampfireCryptoError("require_invite must be a boolean");
  }

  validateCardListedRooms(cardObj.listed_rooms);
  validateCardLinkedPortals(cardObj.linked_portals);

  const pubBytes = decodeB64Exact(
    cardObj.server_sig_public_key,
    "server_sig_public_key",
    HYBRID_SIG_PUB_LEN,
  );
  const fpHex = cardObj.server_sig_fingerprint_sha384;
  if (typeof fpHex !== "string" || !HEX_SHA384_LOWER_RE.test(fpHex)) {
    throw new CampfireCryptoError(
      "server_sig_fingerprint_sha384 must be 96 lowercase hex chars",
    );
  }
  const actualFp = sigFingerprintSha384(pubBytes).toString("hex").toLowerCase();
  if (!constantTimeHexEqual(actualFp, fpHex)) {
    throw new CampfireCryptoError("server_sig_fingerprint_sha384 does not match public key");
  }
  if (
    options.expectedFingerprint !== undefined &&
    !constantTimeHexEqual(actualFp, options.expectedFingerprint.trim().toLowerCase())
  ) {
    throw new CampfireCryptoError("Server card signing key does not match expected fingerprint");
  }

  const issuedAt = parseCardUtcIso(cardObj.issued_at, "issued_at");
  const expiresAt = parseCardUtcIso(cardObj.expires_at, "expires_at");
  const refNowMs =
    options.now === undefined
      ? Date.now()
      : options.now instanceof Date
        ? options.now.getTime()
        : options.now * 1000;

  const ttlSeconds = (expiresAt.getTime() - issuedAt.getTime()) / 1000;
  if (ttlSeconds <= 0 || ttlSeconds > SERVER_CARD_MAX_TTL_SECONDS) {
    throw new CampfireCryptoError(
      `Server card TTL must be in (0, ${SERVER_CARD_MAX_TTL_SECONDS}] seconds`,
    );
  }
  if (issuedAt.getTime() > refNowMs + SERVER_CARD_MAX_CLOCK_SKEW_SECONDS * 1000) {
    throw new CampfireCryptoError("Server card issued_at is too far in the future");
  }
  if (expiresAt.getTime() <= refNowMs) {
    throw new CampfireCryptoError("Server card has expired");
  }

  const sigBytes = decodeB64Exact(sigB64, "signature", HYBRID_SIG_LEN);
  const canonicalBytes = Buffer.from(canonicalJsonCompact(cardObj), "utf8");
  if (!sigVerify(pubBytes, canonicalBytes, sigBytes, SERVER_CARD_SIG_DOMAIN)) {
    throw new CampfireCryptoError("Invalid hybrid Ed25519+ML-DSA-65 server card signature");
  }

  return {
    domain,
    card: cardObj as unknown as ServerCard,
    signature: sigB64.trim(),
    fingerprint_sha384: actualFp,
    issued_at: issuedAt,
    expires_at: expiresAt,
    raw_card: { ...cardObj },
    signature_verified: true,
  };
}

// ---------------------------------------------------------------------------
// 9. Phase 9.8: Attachment Encryption & campfire-p2p-file-v1
// ---------------------------------------------------------------------------

function zeroBuffer(buf: Uint8Array): void {
  buf.fill(0);
}

export interface EncryptedAttachment {
  ciphertext: Buffer;
  fileKey: Buffer;
  nonce: Buffer;
  sha384: string;
  aad: Buffer;
  padV?: number;
}

export interface EncryptedP2pSignal {
  nonce: Buffer;
  ciphertext: Buffer;
  senderSig: Buffer;
  aad: Buffer;
}

export interface EncryptedSparkNote {
  nonce: Buffer;
  ciphertext: Buffer;
  senderSig: Buffer;
  aad: Buffer;
}

function normSparkId(value: string | Uint8Array, fieldName: string): string {
  const buf = toUtf8NoPipe(value, fieldName);
  const norm = buf.toString("utf8").toLowerCase();
  if (!norm) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return norm;
}

export function buildSparkNoteAad(
  channelId: string | Uint8Array,
  sparkId: string | Uint8Array,
  userId: string | Uint8Array,
  epoch: number,
): Buffer {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be an integer >= 1, got ${String(epoch)}`);
  }
  const ch = Buffer.from(normSparkId(channelId, "channel_id"), "utf8");
  const sid = Buffer.from(normSparkId(sparkId, "spark_id"), "utf8");
  const uid = Buffer.from(normSparkId(userId, "user_id"), "utf8");
  return Buffer.concat([
    SPARK_NOTE_AAD_PREFIX,
    ch,
    PIPE_BYTE,
    sid,
    PIPE_BYTE,
    uid,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
  ]);
}

export function encryptSparkNote(params: {
  cek: Uint8Array;
  channelId: string | Uint8Array;
  sparkId: string | Uint8Array;
  userId: string | Uint8Array;
  epoch: number;
  noteText: string;
  senderIkSigPriv: Uint8Array;
  nonce?: Uint8Array;
}): EncryptedSparkNote {
  if (typeof params.noteText !== "string") {
    throw new TypeError(`noteText must be string, got ${typeof params.noteText}`);
  }
  const nonce = params.nonce
    ? Buffer.from(params.nonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`nonce must be ${AES256GCM_NONCE_LEN} bytes, got ${nonce.length}`);
  }
  const normSid = normSparkId(params.sparkId, "spark_id");
  const aad = buildSparkNoteAad(params.channelId, normSid, params.userId, params.epoch);
  const plaintext = Buffer.from(JSON.stringify({ v: 1, note: params.noteText }), "utf8");
  const kObj = deriveObjectKey(params.cek, nonce, normSid);
  const ciphertext = aeadEncrypt(kObj, nonce, plaintext, aad);
  const senderSig = sigSign(
    params.senderIkSigPriv,
    Buffer.concat([aad, PIPE_BYTE, nonce, ciphertext]),
    SPARK_SIG_DOMAIN,
  );
  return { nonce, ciphertext, senderSig, aad };
}

export function decryptSparkNote(params: {
  cek: Uint8Array;
  channelId: string | Uint8Array;
  sparkId: string | Uint8Array;
  userId: string | Uint8Array;
  epoch: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  senderSig: Uint8Array;
  senderIkSigPub: Uint8Array;
}): string {
  if (params.nonce.length !== AES256GCM_NONCE_LEN) {
    throw new DecryptionError(
      `spark note nonce must be ${AES256GCM_NONCE_LEN} bytes, got ${params.nonce.length}`,
    );
  }
  if (params.ciphertext.length < AES256GCM_TAG_LEN) {
    throw new DecryptionError("spark note ciphertext shorter than 16-byte GCM tag");
  }
  if (params.senderSig.length !== HYBRID_SIG_LEN) {
    throw new DecryptionError(
      `spark note senderSig must be ${HYBRID_SIG_LEN} bytes, got ${params.senderSig.length}`,
    );
  }
  if (params.senderIkSigPub.length !== HYBRID_SIG_PUB_LEN) {
    throw new DecryptionError(
      `senderIkSigPub must be ${HYBRID_SIG_PUB_LEN} bytes, got ${params.senderIkSigPub.length}`,
    );
  }
  let normSid: string;
  let aad: Buffer;
  try {
    normSid = normSparkId(params.sparkId, "spark_id");
    aad = buildSparkNoteAad(params.channelId, normSid, params.userId, params.epoch);
  } catch (err) {
    throw new DecryptionError(err instanceof Error ? err.message : String(err));
  }
  if (
    !sigVerify(
      params.senderIkSigPub,
      Buffer.concat([aad, PIPE_BYTE, params.nonce, params.ciphertext]),
      params.senderSig,
      SPARK_SIG_DOMAIN,
    )
  ) {
    throw new DecryptionError("Invalid hybrid sender_sig over spark note");
  }
  const kObj = deriveObjectKey(params.cek, params.nonce, normSid);
  const plaintext = aeadDecrypt(kObj, params.nonce, params.ciphertext, aad);
  let parsed: unknown;
  try {
    parsed = JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new DecryptionError("spark note plaintext is not valid UTF-8 JSON");
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    (parsed as Record<string, unknown>).v !== 1 ||
    typeof (parsed as Record<string, unknown>).note !== "string"
  ) {
    throw new DecryptionError("spark note payload must be a v=1 JSON object with string 'note'");
  }
  return (parsed as { v: number; note: string }).note;
}

export interface EncryptedTrace {
  metaNonce: Buffer; // 12 B
  metaCiphertext: Buffer; // 16..4096 B
  senderSig: Buffer; // 3373 B
  metaAad: Buffer;
  expectedBlobBytes: number;
  blobNonce: Buffer | null; // 12 B when rawMedia provided
  blobCiphertext: Buffer | null; // rawMedia.length + 16 B when rawMedia provided
  blobAad: Buffer | null;
  fek: Buffer | null; // 32 B when rawMedia provided
  blobSha384: string | null; // 96 lowercase hex chars when rawMedia provided
}

function normTraceId(value: string | Uint8Array, fieldName: string): string {
  const raw = toUtf8NoPipe(value, fieldName);
  const norm = raw.toString("utf8").trim().toLowerCase();
  if (!norm) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return norm;
}

function normTraceSurfaceId(value: string | Uint8Array, fieldName = "surface_id"): string {
  const raw = toUtf8NoPipe(value, fieldName);
  const norm = raw.toString("utf8").trim();
  if (!norm) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return norm;
}

function validateTraceDurationMs(value: unknown, decryptError: boolean): number {
  const fail = (msg: string): never => {
    throw decryptError ? new DecryptionError(msg) : new Error(msg);
  };
  if (typeof value !== "number" || !Number.isInteger(value)) {
    fail(`duration_ms must be an integer, got ${String(value)}`);
  }
  const n = value as number;
  if (n < 0 || n > TRACE_AUDIO_MAX_DURATION_MS) {
    fail(`duration_ms must be in 0..${TRACE_AUDIO_MAX_DURATION_MS}, got ${n}`);
  }
  return n;
}

export function buildTraceMetaAad(
  channelId: string | Uint8Array,
  traceId: string | Uint8Array,
  surfaceId: string | Uint8Array,
  authorId: string | Uint8Array,
  epoch: number,
): Buffer {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be an integer >= 1, got ${String(epoch)}`);
  }
  const ch = Buffer.from(normTraceId(channelId, "channel_id"), "utf8");
  const tid = Buffer.from(normTraceId(traceId, "trace_id"), "utf8");
  const sid = Buffer.from(normTraceSurfaceId(surfaceId, "surface_id"), "utf8");
  const aid = Buffer.from(normTraceId(authorId, "author_id"), "utf8");
  return Buffer.concat([
    TRACE_META_AAD_PREFIX,
    ch,
    PIPE_BYTE,
    tid,
    PIPE_BYTE,
    sid,
    PIPE_BYTE,
    aid,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
  ]);
}

export function buildTraceBlobAad(
  channelId: string | Uint8Array,
  traceId: string | Uint8Array,
  surfaceId: string | Uint8Array,
): Buffer {
  const ch = Buffer.from(normTraceId(channelId, "channel_id"), "utf8");
  const tid = Buffer.from(normTraceId(traceId, "trace_id"), "utf8");
  const sid = Buffer.from(normTraceSurfaceId(surfaceId, "surface_id"), "utf8");
  return Buffer.concat([TRACE_BLOB_AAD_PREFIX, ch, PIPE_BYTE, tid, PIPE_BYTE, sid]);
}

export function encryptTrace(params: {
  cek: Uint8Array;
  channelId: string | Uint8Array;
  traceId: string | Uint8Array;
  surfaceId: string | Uint8Array;
  authorId: string | Uint8Array;
  epoch: number;
  meta: Record<string, unknown>;
  senderIkSigPriv: Uint8Array;
  rawMedia?: Uint8Array | null;
  metaNonce?: Uint8Array;
  blobNonce?: Uint8Array;
  fek?: Uint8Array;
}): EncryptedTrace {
  if (params.cek.length !== AES256GCM_KEY_LEN) {
    throw new Error(`cek must be ${AES256GCM_KEY_LEN} bytes, got ${params.cek.length}`);
  }
  if (!params.meta || typeof params.meta !== "object" || Array.isArray(params.meta)) {
    throw new TypeError("meta must be a plain object");
  }
  const metaObj: Record<string, unknown> = { ...params.meta };
  if (metaObj.duration_ms !== undefined && metaObj.duration_ms !== null) {
    validateTraceDurationMs(metaObj.duration_ms, false);
  }

  const normTid = normTraceId(params.traceId, "trace_id");
  const metaAad = buildTraceMetaAad(
    params.channelId,
    normTid,
    params.surfaceId,
    params.authorId,
    params.epoch,
  );

  let outBlobNonce: Buffer | null = null;
  let outBlobCt: Buffer | null = null;
  let outBlobAad: Buffer | null = null;
  let outFek: Buffer | null = null;
  let outBlobSha384: string | null = null;
  let expectedBlobBytes = 0;

  if (params.rawMedia !== undefined && params.rawMedia !== null) {
    if (!(params.rawMedia instanceof Uint8Array)) {
      throw new TypeError("rawMedia must be a Uint8Array");
    }
    const mediaBytes = Buffer.from(
      params.rawMedia.buffer,
      params.rawMedia.byteOffset,
      params.rawMedia.byteLength,
    );
    outFek = params.fek ? Buffer.from(params.fek) : nodeCrypto.randomBytes(AES256GCM_KEY_LEN);
    outBlobNonce = params.blobNonce
      ? Buffer.from(params.blobNonce)
      : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
    if (outFek.length !== AES256GCM_KEY_LEN) {
      throw new Error(`fek must be ${AES256GCM_KEY_LEN} bytes, got ${outFek.length}`);
    }
    if (outBlobNonce.length !== AES256GCM_NONCE_LEN) {
      throw new Error(
        `blobNonce must be ${AES256GCM_NONCE_LEN} bytes, got ${outBlobNonce.length}`,
      );
    }
    outBlobAad = buildTraceBlobAad(params.channelId, normTid, params.surfaceId);
    outBlobCt = aeadEncrypt(outFek, outBlobNonce, mediaBytes, outBlobAad);
    outBlobSha384 = nodeCrypto.createHash("sha384").update(mediaBytes).digest("hex");
    expectedBlobBytes = outBlobCt.length;
    metaObj.fek_b64 = b64Encode(outFek);
    metaObj.blob_nonce_b64 = b64Encode(outBlobNonce);
    metaObj.blob_sha384 = outBlobSha384;
    metaObj.blob_bytes = expectedBlobBytes;
  }

  const metaNonce = params.metaNonce
    ? Buffer.from(params.metaNonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  if (metaNonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`metaNonce must be ${AES256GCM_NONCE_LEN} bytes, got ${metaNonce.length}`);
  }
  const metaPlaintext = Buffer.from(JSON.stringify(metaObj), "utf8");
  const metaKey = deriveObjectKey(params.cek, metaNonce, normTid);
  const metaCiphertext = aeadEncrypt(metaKey, metaNonce, metaPlaintext, metaAad);
  if (
    metaCiphertext.length < TRACE_META_MIN_CIPHERTEXT_LEN ||
    metaCiphertext.length > TRACE_META_MAX_CIPHERTEXT_LEN
  ) {
    throw new Error(
      `trace metaCiphertext must be ${TRACE_META_MIN_CIPHERTEXT_LEN}..${TRACE_META_MAX_CIPHERTEXT_LEN} bytes, got ${metaCiphertext.length}`,
    );
  }
  const sigInput = Buffer.concat([
    metaAad,
    PIPE_BYTE,
    metaNonce,
    metaCiphertext,
    PIPE_BYTE,
    Buffer.from(String(expectedBlobBytes), "ascii"),
  ]);
  const senderSig = sigSign(params.senderIkSigPriv, sigInput, TRACE_SIG_DOMAIN);
  return {
    metaNonce,
    metaCiphertext,
    senderSig,
    metaAad,
    expectedBlobBytes,
    blobNonce: outBlobNonce,
    blobCiphertext: outBlobCt,
    blobAad: outBlobAad,
    fek: outFek,
    blobSha384: outBlobSha384,
  };
}

export function decryptTraceMeta(params: {
  cek: Uint8Array;
  channelId: string | Uint8Array;
  traceId: string | Uint8Array;
  surfaceId: string | Uint8Array;
  authorId: string | Uint8Array;
  epoch: number;
  metaNonce: Uint8Array;
  metaCiphertext: Uint8Array;
  senderSig: Uint8Array;
  expectedBlobBytes: number;
  senderIkSigPub: Uint8Array;
}): Record<string, unknown> {
  if (params.cek.length !== AES256GCM_KEY_LEN) {
    throw new DecryptionError(`cek must be ${AES256GCM_KEY_LEN} bytes, got ${params.cek.length}`);
  }
  if (params.metaNonce.length !== AES256GCM_NONCE_LEN) {
    throw new DecryptionError(
      `trace metaNonce must be ${AES256GCM_NONCE_LEN} bytes, got ${params.metaNonce.length}`,
    );
  }
  if (
    params.metaCiphertext.length < TRACE_META_MIN_CIPHERTEXT_LEN ||
    params.metaCiphertext.length > TRACE_META_MAX_CIPHERTEXT_LEN
  ) {
    throw new DecryptionError(
      `trace metaCiphertext must be ${TRACE_META_MIN_CIPHERTEXT_LEN}..${TRACE_META_MAX_CIPHERTEXT_LEN} bytes, got ${params.metaCiphertext.length}`,
    );
  }
  if (params.senderSig.length !== HYBRID_SIG_LEN) {
    throw new DecryptionError(
      `trace senderSig must be ${HYBRID_SIG_LEN} bytes, got ${params.senderSig.length}`,
    );
  }
  if (params.senderIkSigPub.length !== HYBRID_SIG_PUB_LEN) {
    throw new DecryptionError(
      `senderIkSigPub must be ${HYBRID_SIG_PUB_LEN} bytes, got ${params.senderIkSigPub.length}`,
    );
  }
  if (!Number.isInteger(params.expectedBlobBytes) || params.expectedBlobBytes < 0) {
    throw new DecryptionError(
      `expectedBlobBytes must be a non-negative integer, got ${String(params.expectedBlobBytes)}`,
    );
  }
  let normTid: string;
  let metaAad: Buffer;
  try {
    normTid = normTraceId(params.traceId, "trace_id");
    metaAad = buildTraceMetaAad(
      params.channelId,
      normTid,
      params.surfaceId,
      params.authorId,
      params.epoch,
    );
  } catch (err) {
    throw new DecryptionError(err instanceof Error ? err.message : String(err));
  }
  const sigInput = Buffer.concat([
    metaAad,
    PIPE_BYTE,
    params.metaNonce,
    params.metaCiphertext,
    PIPE_BYTE,
    Buffer.from(String(params.expectedBlobBytes), "ascii"),
  ]);
  if (!sigVerify(params.senderIkSigPub, sigInput, params.senderSig, TRACE_SIG_DOMAIN)) {
    throw new DecryptionError("Invalid hybrid sender_sig over trace metadata");
  }
  const metaKey = deriveObjectKey(params.cek, params.metaNonce, normTid);
  const plaintext = aeadDecrypt(metaKey, params.metaNonce, params.metaCiphertext, metaAad);
  let parsed: unknown;
  try {
    parsed = JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new DecryptionError("trace metadata plaintext is not valid UTF-8 JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DecryptionError("trace metadata payload must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.duration_ms !== undefined && obj.duration_ms !== null) {
    validateTraceDurationMs(obj.duration_ms, true);
  }
  if (obj.blob_bytes !== undefined && obj.blob_bytes !== null) {
    if (typeof obj.blob_bytes !== "number" || !Number.isInteger(obj.blob_bytes)) {
      throw new DecryptionError("trace metadata blob_bytes must be an integer");
    }
    if (obj.blob_bytes !== params.expectedBlobBytes) {
      throw new DecryptionError(
        `trace metadata blob_bytes (${obj.blob_bytes}) does not match expectedBlobBytes (${params.expectedBlobBytes})`,
      );
    }
  }
  return obj;
}

export function decryptTraceBlob(params: {
  channelId: string | Uint8Array;
  traceId: string | Uint8Array;
  surfaceId: string | Uint8Array;
  fek: Uint8Array;
  blobNonce: Uint8Array;
  blobCiphertext: Uint8Array;
  expectedSha384: string;
  expectedBlobBytes?: number;
  durationMs?: number;
}): Buffer {
  if (params.fek.length !== AES256GCM_KEY_LEN) {
    throw new DecryptionError(`fek must be ${AES256GCM_KEY_LEN} bytes, got ${params.fek.length}`);
  }
  if (params.blobNonce.length !== AES256GCM_NONCE_LEN) {
    throw new DecryptionError(
      `blobNonce must be ${AES256GCM_NONCE_LEN} bytes, got ${params.blobNonce.length}`,
    );
  }
  if (params.blobCiphertext.length < AES256GCM_TAG_LEN) {
    throw new DecryptionError("trace blobCiphertext shorter than 16-byte GCM tag");
  }
  if (params.expectedBlobBytes !== undefined) {
    if (!Number.isInteger(params.expectedBlobBytes) || params.expectedBlobBytes < 0) {
      throw new DecryptionError(
        `expectedBlobBytes must be a non-negative integer, got ${String(params.expectedBlobBytes)}`,
      );
    }
    if (params.blobCiphertext.length !== params.expectedBlobBytes) {
      throw new DecryptionError(
        `trace blobCiphertext size (${params.blobCiphertext.length}) does not match expectedBlobBytes (${params.expectedBlobBytes})`,
      );
    }
  }
  if (params.durationMs !== undefined) {
    validateTraceDurationMs(params.durationMs, true);
  }
  if (typeof params.expectedSha384 !== "string") {
    throw new DecryptionError("expectedSha384 must be a 96-char hex string");
  }
  const exp = params.expectedSha384.trim().toLowerCase();
  if (!HEX_SHA384_LOWER_RE.test(exp)) {
    throw new DecryptionError("expectedSha384 must be 96 hex chars");
  }
  let blobAad: Buffer;
  try {
    blobAad = buildTraceBlobAad(params.channelId, params.traceId, params.surfaceId);
  } catch (err) {
    throw new DecryptionError(err instanceof Error ? err.message : String(err));
  }
  const plaintext = aeadDecrypt(params.fek, params.blobNonce, params.blobCiphertext, blobAad);
  const actual = nodeCrypto.createHash("sha384").update(plaintext).digest("hex");
  if (!timingSafeHexEqual(actual, exp)) {
    throw new DecryptionError("Trace blob SHA-384 integrity check failed");
  }
  return plaintext;
}

export function buildEmojiBlobAad(
  emojiId: string | Uint8Array,
  shortcode: string | Uint8Array,
  epoch: number,
): Buffer {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be >= 1, got ${epoch}`);
  }
  const eid = toUtf8NoPipe(emojiId, "emoji_id");
  const sc = toUtf8NoPipe(shortcode, "shortcode");
  if (!eid.length || !sc.length) {
    throw new Error("emoji_id and shortcode must be non-empty");
  }
  return Buffer.concat([
    EMOJI_BLOB_AAD_PREFIX,
    eid,
    PIPE_BYTE,
    sc,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
  ]);
}

export function buildEmojiFekAad(
  emojiId: string | Uint8Array,
  shortcode: string | Uint8Array,
  senderDeviceId: string | Uint8Array,
  epoch: number,
): Buffer {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be >= 1, got ${epoch}`);
  }
  const eid = toUtf8NoPipe(emojiId, "emoji_id");
  const sc = toUtf8NoPipe(shortcode, "shortcode");
  const sdid = toUtf8NoPipe(senderDeviceId, "sender_device_id");
  if (!eid.length || !sc.length || !sdid.length) {
    throw new Error("emoji_id, shortcode, and sender_device_id must be non-empty");
  }
  return Buffer.concat([
    EMOJI_FEK_AAD_PREFIX,
    eid,
    PIPE_BYTE,
    sc,
    PIPE_BYTE,
    sdid,
    PIPE_BYTE,
    Buffer.from(String(epoch), "ascii"),
  ]);
}

export function buildEmojiSigPayload(
  emojiId: string | Uint8Array,
  shortcode: string | Uint8Array,
  senderDeviceId: string | Uint8Array,
  epoch: number,
  nonce: Uint8Array,
  wrappedFek: Uint8Array,
  blobSha384: Uint8Array,
): Buffer {
  if (blobSha384.length !== 48) {
    throw new Error(`blobSha384 must be 48 bytes, got ${blobSha384.length}`);
  }
  const fekAad = buildEmojiFekAad(emojiId, shortcode, senderDeviceId, epoch);
  return Buffer.concat([fekAad, PIPE_BYTE, nonce, wrappedFek, PIPE_BYTE, blobSha384]);
}

export function decryptCustomEmoji(params: {
  emojiKey: Uint8Array;
  emojiId: string;
  shortcode: string;
  senderDeviceId: string;
  epoch: number;
  fekNonce: Uint8Array;
  wrappedFek: Uint8Array;
  senderSig: Uint8Array;
  blobBytes: Uint8Array;
  senderIkSigPub: Uint8Array;
}): Buffer {
  if (params.emojiKey.length !== AES256GCM_KEY_LEN) {
    throw new Error(`emojiKey must be ${AES256GCM_KEY_LEN} bytes`);
  }
  if (params.senderIkSigPub.length !== HYBRID_SIG_PUB_LEN) {
    throw new Error(`senderIkSigPub must be ${HYBRID_SIG_PUB_LEN} bytes`);
  }
  if (params.fekNonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`fekNonce must be ${AES256GCM_NONCE_LEN} bytes`);
  }
  if (params.blobBytes.length <= AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
    throw new DecryptionError("Custom emoji blob truncated");
  }
  const normSc = params.shortcode.trim().toLowerCase();
  const blobSha384 = nodeCrypto.createHash("sha384").update(params.blobBytes).digest();
  const sigPayload = buildEmojiSigPayload(
    params.emojiId,
    normSc,
    params.senderDeviceId,
    params.epoch,
    params.fekNonce,
    params.wrappedFek,
    blobSha384,
  );
  if (!sigVerify(params.senderIkSigPub, sigPayload, params.senderSig, EMOJI_SIG_DOMAIN)) {
    throw new DecryptionError("Invalid Hybrid PQ signature on custom emoji envelope");
  }
  const fekAad = buildEmojiFekAad(params.emojiId, normSc, params.senderDeviceId, params.epoch);
  const fek = aeadDecrypt(params.emojiKey, params.fekNonce, params.wrappedFek, fekAad);
  const blobAad = buildEmojiBlobAad(params.emojiId, normSc, params.epoch);
  const blobNonce = params.blobBytes.subarray(0, AES256GCM_NONCE_LEN);
  const blobCt = params.blobBytes.subarray(AES256GCM_NONCE_LEN);
  return aeadDecrypt(fek, blobNonce, blobCt, blobAad);
}

export function buildAttachmentAad(
  channelId: string | Uint8Array,
  attachmentId: string | Uint8Array,
  isPreview = false,
): Buffer {
  const cid = Buffer.from(toUtf8NoPipe(channelId, "channel_id").toString("utf8").toLowerCase(), "utf8");
  const aid = Buffer.from(toUtf8NoPipe(attachmentId, "attachment_id").toString("utf8").toLowerCase(), "utf8");
  if (cid.length === 0 || aid.length === 0) {
    throw new Error("channel_id and attachment_id must be non-empty");
  }
  const prefix = isPreview ? PREVIEW_AAD_PREFIX : FILE_AAD_PREFIX;
  return Buffer.concat([prefix, cid, Buffer.from("|", "ascii"), aid]);
}

export function encryptAttachmentBlob(params: {
  plaintext: Uint8Array;
  channelId: string | Uint8Array;
  attachmentId: string | Uint8Array;
  fileKey?: Uint8Array;
  nonce?: Uint8Array;
  isPreview?: boolean;
  pad?: boolean;
  maxPlaintextBytes?: number | null;
}): EncryptedAttachment {
  const key = params.fileKey
    ? Buffer.from(params.fileKey)
    : nodeCrypto.randomBytes(AES256GCM_KEY_LEN);
  const nonce = params.nonce
    ? Buffer.from(params.nonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  if (key.length !== AES256GCM_KEY_LEN) {
    throw new Error(`fileKey must be ${AES256GCM_KEY_LEN} bytes, got ${key.length}`);
  }
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`nonce must be ${AES256GCM_NONCE_LEN} bytes, got ${nonce.length}`);
  }
  const aad = buildAttachmentAad(params.channelId, params.attachmentId, params.isPreview ?? false);
  const sha384 = nodeCrypto.createHash("sha384").update(params.plaintext).digest("hex");
  const toEncrypt = params.pad
    ? padAttachmentPayload(params.plaintext, params.maxPlaintextBytes)
    : params.plaintext;
  const ciphertext = aeadEncrypt(key, nonce, toEncrypt, aad);
  return { ciphertext, fileKey: key, nonce, sha384, aad, padV: params.pad ? CF_PAD_VERSION : 0 };
}

export function decryptAttachmentBlob(params: {
  ciphertext: Uint8Array;
  channelId: string | Uint8Array;
  attachmentId: string | Uint8Array;
  fileKey: Uint8Array;
  nonce: Uint8Array;
  expectedSha384?: string | null;
  isPreview?: boolean;
  padV?: number;
  maxPlaintextBytes?: number | null;
}): Buffer {
  if (params.ciphertext.length < AES256GCM_TAG_LEN) {
    throw new DecryptionError("Encrypted attachment shorter than 16-byte GCM tag");
  }
  if (params.fileKey.length !== AES256GCM_KEY_LEN) {
    throw new DecryptionError(`fileKey must be ${AES256GCM_KEY_LEN} bytes`);
  }
  if (params.nonce.length !== AES256GCM_NONCE_LEN) {
    throw new DecryptionError(`nonce must be ${AES256GCM_NONCE_LEN} bytes`);
  }
  const padV = params.padV ?? 0;
  if (padV !== 0 && padV !== CF_PAD_VERSION) {
    throw new DecryptionError(`Unsupported attachment padV: ${String(padV)}`);
  }
  const aad = buildAttachmentAad(params.channelId, params.attachmentId, params.isPreview ?? false);
  const decrypted = aeadDecrypt(params.fileKey, params.nonce, params.ciphertext, aad);
  const plaintext =
    padV === CF_PAD_VERSION
      ? Buffer.from(unpadAttachmentPayload(decrypted, params.maxPlaintextBytes))
      : decrypted;
  if (params.expectedSha384 !== undefined && params.expectedSha384 !== null) {
    const exp = params.expectedSha384.trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(exp)) {
      throw new DecryptionError("expectedSha384 must be 96 hex chars");
    }
    const actual = nodeCrypto.createHash("sha384").update(plaintext).digest("hex");
    if (!timingSafeHexEqual(actual, exp)) {
      throw new DecryptionError("Attachment SHA-384 integrity check failed");
    }
  }
  return plaintext;
}

export function deriveP2pSignalKey(
  cek: Uint8Array,
  dmId: string | Uint8Array,
  epoch: number,
): Buffer {
  if (cek.length !== AES256GCM_KEY_LEN) {
    throw new Error(`CEK must be ${AES256GCM_KEY_LEN} bytes, got ${cek.length}`);
  }
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be >= 1, got ${epoch}`);
  }
  const dm = toUtf8NoPipe(dmId, "dm_id").toString("utf8").toLowerCase();
  if (!dm) throw new Error("dm_id must be non-empty");
  return hkdfSha384(
    cek,
    Buffer.alloc(0),
    Buffer.concat([P2P_SIGNAL_INFO_PREFIX, Buffer.from(`${dm}|${epoch}`, "utf8")]),
    AES256GCM_KEY_LEN,
  );
}

export function buildP2pSignalAad(
  dmId: string | Uint8Array,
  transferId: string | Uint8Array,
  senderUserId: string | Uint8Array,
  epoch: number,
): Buffer {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be >= 1, got ${epoch}`);
  }
  const dm = toUtf8NoPipe(dmId, "dm_id").toString("utf8").toLowerCase();
  const tx = toUtf8NoPipe(transferId, "transfer_id").toString("utf8").toLowerCase();
  const sender = toUtf8NoPipe(senderUserId, "sender_user_id").toString("utf8").toLowerCase();
  if (!dm || !tx || !sender) {
    throw new Error("dm_id, transfer_id, and sender_user_id must be non-empty");
  }
  return Buffer.concat([
    P2P_SIGNAL_AAD_PREFIX,
    Buffer.from(`${dm}|${tx}|${sender}|${epoch}`, "utf8"),
  ]);
}

export function encryptP2pSignal(params: {
  cek: Uint8Array;
  dmId: string | Uint8Array;
  transferId: string | Uint8Array;
  senderUserId: string | Uint8Array;
  epoch: number;
  plaintext: Uint8Array;
  senderIkSigPriv: Uint8Array;
  nonce?: Uint8Array;
}): EncryptedP2pSignal {
  const nonce = params.nonce
    ? Buffer.from(params.nonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`nonce must be ${AES256GCM_NONCE_LEN} bytes, got ${nonce.length}`);
  }
  const maxPtLen = P2P_MAX_CIPHERTEXT_LEN - AES256GCM_TAG_LEN;
  if (params.plaintext.length > maxPtLen) {
    throw new Error(
      `P2P signal plaintext exceeds maximum ${maxPtLen} bytes, got ${params.plaintext.length}`,
    );
  }
  const sigKey = deriveP2pSignalKey(params.cek, params.dmId, params.epoch);
  const aad = buildP2pSignalAad(params.dmId, params.transferId, params.senderUserId, params.epoch);
  const ciphertext = aeadEncrypt(sigKey, nonce, params.plaintext, aad);
  const signedPayload = Buffer.concat([aad, Buffer.from("|", "ascii"), nonce, ciphertext]);
  const senderSig = sigSign(params.senderIkSigPriv, signedPayload, P2P_SIG_DOMAIN);
  return { nonce, ciphertext, senderSig, aad };
}

export function decryptP2pSignal(params: {
  cek: Uint8Array;
  dmId: string | Uint8Array;
  transferId: string | Uint8Array;
  senderUserId: string | Uint8Array;
  epoch: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  senderSig: Uint8Array;
  senderIkSigPub: Uint8Array;
}): Buffer {
  if (params.nonce.length !== AES256GCM_NONCE_LEN) {
    throw new DecryptionError(`P2P signal nonce must be ${AES256GCM_NONCE_LEN} bytes`);
  }
  if (
    params.ciphertext.length < P2P_MIN_CIPHERTEXT_LEN ||
    params.ciphertext.length > P2P_MAX_CIPHERTEXT_LEN
  ) {
    throw new DecryptionError("P2P signal ciphertext length out of bounds");
  }
  if (params.senderSig.length !== HYBRID_SIG_LEN) {
    throw new DecryptionError(`P2P signal senderSig must be ${HYBRID_SIG_LEN} bytes`);
  }
  let aad: Buffer;
  try {
    aad = buildP2pSignalAad(params.dmId, params.transferId, params.senderUserId, params.epoch);
  } catch (err) {
    throw new DecryptionError(err instanceof Error ? err.message : String(err));
  }
  const signedPayload = Buffer.concat([
    aad,
    Buffer.from("|", "ascii"),
    params.nonce,
    params.ciphertext,
  ]);
  if (!sigVerify(params.senderIkSigPub, signedPayload, params.senderSig, P2P_SIG_DOMAIN)) {
    throw new DecryptionError("Invalid hybrid sender_sig over P2P signal");
  }
  const sigKey = deriveP2pSignalKey(params.cek, params.dmId, params.epoch);
  return aeadDecrypt(sigKey, params.nonce, params.ciphertext, aad);
}

export function buildP2pChunkAad(
  transferId: string | Uint8Array,
  flags: number,
  chunkIndex: number | bigint,
): Buffer {
  if (flags !== P2P_FLAG_DATA && flags !== P2P_FLAG_FINAL) {
    throw new Error(`Invalid P2P chunk flags: ${flags}`);
  }
  const idx = typeof chunkIndex === "bigint" ? chunkIndex : BigInt(chunkIndex);
  if (typeof chunkIndex === "number" && (!Number.isInteger(chunkIndex) || chunkIndex < 0)) {
    throw new Error(`Invalid P2P chunk_index: ${chunkIndex}`);
  }
  if (idx < 0n || idx > 0xffffffffffffffffn) {
    throw new Error(`Invalid P2P chunk_index: ${idx.toString()}`);
  }
  const tx = toUtf8NoPipe(transferId, "transfer_id").toString("utf8").toLowerCase();
  if (!tx) throw new Error("transfer_id must be non-empty");
  return Buffer.concat([
    P2P_CHUNK_AAD_PREFIX,
    Buffer.from(`${tx}|${flags}|${idx.toString()}`, "utf8"),
  ]);
}

export function encryptP2pChunk(params: {
  fileKey: Uint8Array;
  transferId: string | Uint8Array;
  chunkIndex: number | bigint;
  plaintextChunk: Uint8Array;
  isFinal?: boolean;
  nonce?: Uint8Array;
}): Buffer {
  if (params.fileKey.length !== AES256GCM_KEY_LEN) {
    throw new Error(`fileKey must be ${AES256GCM_KEY_LEN} bytes, got ${params.fileKey.length}`);
  }
  const nonce = params.nonce
    ? Buffer.from(params.nonce)
    : nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
  if (nonce.length !== AES256GCM_NONCE_LEN) {
    throw new Error(`nonce must be ${AES256GCM_NONCE_LEN} bytes, got ${nonce.length}`);
  }
  const flags = params.isFinal ? P2P_FLAG_FINAL : P2P_FLAG_DATA;
  const idx = typeof params.chunkIndex === "bigint" ? params.chunkIndex : BigInt(params.chunkIndex);
  const aad = buildP2pChunkAad(params.transferId, flags, idx);
  const header = Buffer.alloc(P2P_CHUNK_HEADER_LEN);
  P2P_CHUNK_MAGIC.copy(header, 0);
  header.writeUInt8(flags, 4);
  header.writeBigUInt64BE(idx, 5);
  const ct = aeadEncrypt(params.fileKey, nonce, params.plaintextChunk, aad);
  return Buffer.concat([header, nonce, ct]);
}

export function decryptP2pChunk(params: {
  fileKey: Uint8Array;
  transferId: string | Uint8Array;
  frame: Uint8Array;
  expectedIndex?: number | bigint;
}): { flags: number; chunkIndex: bigint; plaintext: Buffer } {
  if (params.fileKey.length !== AES256GCM_KEY_LEN) {
    throw new DecryptionError(`fileKey must be ${AES256GCM_KEY_LEN} bytes`);
  }
  const minLen = P2P_CHUNK_HEADER_LEN + AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN;
  if (params.frame.length < minLen) {
    throw new DecryptionError("CFP2 chunk frame truncated");
  }
  const buf = Buffer.from(params.frame.buffer, params.frame.byteOffset, params.frame.byteLength);
  if (!buf.subarray(0, 4).equals(P2P_CHUNK_MAGIC)) {
    throw new DecryptionError("Invalid CFP2 chunk magic");
  }
  const flags = buf.readUInt8(4);
  if (flags !== P2P_FLAG_DATA && flags !== P2P_FLAG_FINAL) {
    throw new DecryptionError(`Invalid CFP2 chunk flags: ${flags}`);
  }
  const chunkIndex = buf.readBigUInt64BE(5);
  if (params.expectedIndex !== undefined) {
    const exp = BigInt(params.expectedIndex);
    if (chunkIndex !== exp) {
      throw new DecryptionError(
        `Out-of-order CFP2 chunk_index: expected ${exp.toString()}, got ${chunkIndex.toString()}`,
      );
    }
  }
  const ivEnd = P2P_CHUNK_HEADER_LEN + AES256GCM_NONCE_LEN;
  const nonce = buf.subarray(P2P_CHUNK_HEADER_LEN, ivEnd);
  const ciphertext = buf.subarray(ivEnd);
  let aad: Buffer;
  try {
    aad = buildP2pChunkAad(params.transferId, flags, chunkIndex);
  } catch (err) {
    throw new DecryptionError(err instanceof Error ? err.message : String(err));
  }
  const plaintext = aeadDecrypt(params.fileKey, nonce, ciphertext, aad);
  return { flags, chunkIndex, plaintext };
}

export class P2pFileTransferSender {
  readonly transferId: string;
  readonly sizeBytes: number;
  readonly chunkSize: number;
  private key: Buffer;
  nextIndex = 0n;
  bytesSent = 0;
  private hasher: nodeCrypto.Hash;
  private done = false;
  private digestHex: string | null = null;

  constructor(params: {
    transferId: string;
    fileKey: Uint8Array;
    sizeBytes: number;
    chunkSize?: number;
  }) {
    if (params.fileKey.length !== AES256GCM_KEY_LEN) {
      throw new Error(`fileKey must be ${AES256GCM_KEY_LEN} bytes, got ${params.fileKey.length}`);
    }
    if (!Number.isInteger(params.sizeBytes) || params.sizeBytes < 0) {
      throw new Error(`sizeBytes must be >= 0, got ${params.sizeBytes}`);
    }
    const chunkSize = params.chunkSize ?? P2P_DEFAULT_CHUNK_SIZE;
    if (!Number.isInteger(chunkSize) || chunkSize < 1) {
      throw new Error(`chunkSize must be >= 1, got ${chunkSize}`);
    }
    toUtf8NoPipe(params.transferId, "transfer_id");
    this.transferId = params.transferId.toLowerCase();
    this.sizeBytes = params.sizeBytes;
    this.chunkSize = chunkSize;
    this.key = Buffer.from(params.fileKey);
    this.hasher = nodeCrypto.createHash("sha384");
  }

  get isDone(): boolean {
    return this.done;
  }

  get sha384Hex(): string | null {
    return this.digestHex;
  }

  encryptNextChunk(
    plaintextChunk: Uint8Array,
    options: { isFinal?: boolean; nonce?: Uint8Array } = {},
  ): Buffer {
    if (this.done) {
      throw new CampfireCryptoError("P2P file transfer sender is already finalized or cancelled");
    }
    const newTotal = this.bytesSent + plaintextChunk.length;
    if (newTotal > this.sizeBytes) {
      this.cancel();
      throw new CampfireCryptoError("P2P chunk exceeds declared sizeBytes");
    }
    const isFinal = options.isFinal ?? newTotal === this.sizeBytes;
    if (isFinal && newTotal !== this.sizeBytes) {
      this.cancel();
      throw new CampfireCryptoError("Final P2P chunk does not reach declared sizeBytes");
    }
    let frame: Buffer;
    try {
      frame = encryptP2pChunk({
        fileKey: this.key,
        transferId: this.transferId,
        chunkIndex: this.nextIndex,
        plaintextChunk,
        isFinal,
        nonce: options.nonce,
      });
    } catch (err) {
      this.cancel();
      throw err;
    }
    this.hasher.update(plaintextChunk);
    this.bytesSent = newTotal;
    this.nextIndex += 1n;
    if (isFinal) {
      this.digestHex = this.hasher.digest("hex");
      this.done = true;
      zeroBuffer(this.key);
    }
    return frame;
  }

  encryptAllChunks(data: Uint8Array): Buffer[] {
    if (data.length !== this.sizeBytes) {
      this.cancel();
      throw new CampfireCryptoError(
        `Data length (${data.length}) does not match sizeBytes (${this.sizeBytes})`,
      );
    }
    if (this.sizeBytes === 0) {
      return [this.encryptNextChunk(Buffer.alloc(0), { isFinal: true })];
    }
    const frames: Buffer[] = [];
    let offset = 0;
    while (offset < data.length) {
      const end = Math.min(offset + this.chunkSize, data.length);
      const chunk = data.subarray(offset, end);
      offset = end;
      frames.push(this.encryptNextChunk(chunk, { isFinal: offset === data.length }));
    }
    return frames;
  }

  cancel(): void {
    this.done = true;
    zeroBuffer(this.key);
  }
}

export class P2pFileTransferReceiver {
  readonly transferId: string;
  readonly sizeBytes: number;
  readonly expectedSha384: string;
  private key: Buffer;
  expectedIndex = 0n;
  bytesReceived = 0;
  private hasher: nodeCrypto.Hash;
  private done = false;
  private failed = false;

  constructor(params: {
    transferId: string;
    fileKey: Uint8Array;
    sizeBytes: number;
    expectedSha384: string;
  }) {
    if (params.fileKey.length !== AES256GCM_KEY_LEN) {
      throw new Error(`fileKey must be ${AES256GCM_KEY_LEN} bytes, got ${params.fileKey.length}`);
    }
    if (!Number.isInteger(params.sizeBytes) || params.sizeBytes < 0) {
      throw new Error(`sizeBytes must be >= 0, got ${params.sizeBytes}`);
    }
    if (!HEX_SHA384_LOWER_RE.test(params.expectedSha384)) {
      throw new Error("expectedSha384 must be 96 lowercase hex chars");
    }
    toUtf8NoPipe(params.transferId, "transfer_id");
    this.transferId = params.transferId.toLowerCase();
    this.sizeBytes = params.sizeBytes;
    this.expectedSha384 = params.expectedSha384;
    this.key = Buffer.from(params.fileKey);
    this.hasher = nodeCrypto.createHash("sha384");
  }

  get isDone(): boolean {
    return this.done;
  }

  get isFailed(): boolean {
    return this.failed;
  }

  receiveChunk(frame: Uint8Array): { plaintext: Buffer; isFinal: boolean } {
    if (this.done || this.failed) {
      throw new DecryptionError("P2P file transfer receiver is closed");
    }
    try {
      const { flags, plaintext } = decryptP2pChunk({
        fileKey: this.key,
        transferId: this.transferId,
        frame,
        expectedIndex: this.expectedIndex,
      });
      const newTotal = this.bytesReceived + plaintext.length;
      if (newTotal > this.sizeBytes) {
        throw new DecryptionError("Cumulative P2P decrypted bytes exceed declared sizeBytes");
      }
      this.hasher.update(plaintext);
      this.bytesReceived = newTotal;
      this.expectedIndex += 1n;
      const isFinal = flags === P2P_FLAG_FINAL;
      if (isFinal) {
        if (this.bytesReceived !== this.sizeBytes) {
          throw new DecryptionError("Final P2P chunk byte count does not match sizeBytes");
        }
        const actualSha = this.hasher.digest("hex");
        if (!timingSafeHexEqual(actualSha, this.expectedSha384)) {
          throw new DecryptionError("P2P file transfer SHA-384 verification failed");
        }
        this.done = true;
        zeroBuffer(this.key);
      }
      return { plaintext, isFinal };
    } catch (err) {
      this.cancel();
      throw err;
    }
  }

  cancel(): void {
    this.failed = true;
    zeroBuffer(this.key);
  }
}

export function verifyP2pFileVectors(
  source: string | Record<string, any>,
): Record<string, boolean> {
  const vectors =
    typeof source === "string"
      ? (JSON.parse(readFileSync(source, "utf8")) as Record<string, any>)
      : source;
  if (vectors.protocol !== "campfire-p2p-file-v1") {
    throw new CampfireCryptoError(`Unexpected P2P vector protocol: ${vectors.protocol}`);
  }
  const results: Record<string, boolean> = {};

  const sigVec = vectors.signal;
  const cek = Buffer.from(sigVec.cek_hex, "hex");
  const expectedSigKey = Buffer.from(sigVec.signal_key_hex, "hex");
  results.p2p_signal_key = deriveP2pSignalKey(cek, sigVec.dm_id, sigVec.epoch).equals(
    expectedSigKey,
  );

  const expectedAad = Buffer.from(sigVec.aad_hex, "hex");
  results.p2p_signal_aad = buildP2pSignalAad(
    sigVec.dm_id,
    sigVec.transfer_id,
    sigVec.sender_user_id,
    sigVec.epoch,
  ).equals(expectedAad);

  const ikPub = Buffer.from(sigVec.sender_ik_sig_pub_hex, "hex");
  const ikPriv = Buffer.from(sigVec.sender_ik_sig_priv_hex, "hex");
  const nonce = Buffer.from(sigVec.nonce_hex, "hex");
  const pt = Buffer.from(sigVec.plaintext_hex, "hex");
  const expectedCt = Buffer.from(sigVec.ciphertext_with_tag_hex, "hex");
  const expectedSig = Buffer.from(sigVec.sender_sig_hex, "hex");

  const enc = encryptP2pSignal({
    cek,
    dmId: sigVec.dm_id,
    transferId: sigVec.transfer_id,
    senderUserId: sigVec.sender_user_id,
    epoch: sigVec.epoch,
    plaintext: pt,
    senderIkSigPriv: ikPriv,
    nonce,
  });
  results.p2p_signal_encrypt =
    enc.aad.equals(expectedAad) &&
    enc.ciphertext.equals(expectedCt) &&
    enc.senderSig.length === HYBRID_SIG_LEN;
  results.p2p_signal_sig_verify = sigVerify(
    ikPub,
    Buffer.concat([expectedAad, Buffer.from("|", "ascii"), nonce, expectedCt]),
    expectedSig,
    P2P_SIG_DOMAIN,
  );
  results.p2p_signal_decrypt = decryptP2pSignal({
    cek,
    dmId: sigVec.dm_id,
    transferId: sigVec.transfer_id,
    senderUserId: sigVec.sender_user_id,
    epoch: sigVec.epoch,
    nonce,
    ciphertext: expectedCt,
    senderSig: expectedSig,
    senderIkSigPub: ikPub,
  }).equals(pt);

  const xfer = vectors.chunk_transfer;
  const fileKey = Buffer.from(xfer.file_key_hex, "hex");
  const expectedSha = String(xfer.expected_sha384_hex);
  const receiver = new P2pFileTransferReceiver({
    transferId: xfer.transfer_id,
    fileKey,
    sizeBytes: Number(xfer.size_bytes),
    expectedSha384: expectedSha,
  });
  const parts: Buffer[] = [];
  let chunksOk = true;
  for (const ch of xfer.chunks) {
    const chNonce = Buffer.from(ch.nonce_hex, "hex");
    const chPt = Buffer.from(ch.plaintext_hex, "hex");
    const chAad = Buffer.from(ch.aad_hex, "hex");
    const chFrame = Buffer.from(ch.frame_hex, "hex");
    const isFinal = Number(ch.flags) === P2P_FLAG_FINAL;
    const actualChAad = buildP2pChunkAad(xfer.transfer_id, Number(ch.flags), Number(ch.chunk_index));
    const builtFrame = encryptP2pChunk({
      fileKey,
      transferId: xfer.transfer_id,
      chunkIndex: Number(ch.chunk_index),
      plaintextChunk: chPt,
      isFinal,
      nonce: chNonce,
    });
    if (!actualChAad.equals(chAad) || !builtFrame.equals(chFrame)) {
      chunksOk = false;
      break;
    }
    const dec = receiver.receiveChunk(chFrame);
    if (!dec.plaintext.equals(chPt) || dec.isFinal !== isFinal) {
      chunksOk = false;
      break;
    }
    parts.push(dec.plaintext);
  }
  const reassembled = Buffer.concat(parts);
  const actualSha = nodeCrypto.createHash("sha384").update(reassembled).digest("hex");
  results.p2p_chunk_transfer =
    chunksOk &&
    receiver.isDone &&
    reassembled.length === Number(xfer.size_bytes) &&
    actualSha === expectedSha;

  if (vectors.attachment) {
    const att = vectors.attachment;
    const attKey = Buffer.from(att.file_key_hex, "hex");
    const attNonce = Buffer.from(att.nonce_hex, "hex");
    const attPt = Buffer.from(att.plaintext_hex, "hex");
    const attAad = Buffer.from(att.aad_hex, "hex");
    const attCt = Buffer.from(att.ciphertext_with_tag_hex, "hex");
    const attEnc = encryptAttachmentBlob({
      plaintext: attPt,
      channelId: att.channel_id,
      attachmentId: att.attachment_id,
      fileKey: attKey,
      nonce: attNonce,
      isPreview: Boolean(att.is_preview),
    });
    const attDec = decryptAttachmentBlob({
      ciphertext: attCt,
      channelId: att.channel_id,
      attachmentId: att.attachment_id,
      fileKey: attKey,
      nonce: attNonce,
      expectedSha384: att.expected_sha384_hex,
      isPreview: Boolean(att.is_preview),
    });
    results.p2p_attachment_blob =
      attEnc.aad.equals(attAad) &&
      attEnc.ciphertext.equals(attCt) &&
      attEnc.sha384 === att.expected_sha384_hex &&
      attDec.equals(attPt);
  }

  return results;
}

// ---------------------------------------------------------------------------
// Phase 13: Tabletop OS (.cfcart) PQ Domain Labels, AADs & Commit-Reveal RNG
// ---------------------------------------------------------------------------

const TABLE_CONTROL_CHAR_RE = /[\x00-\x1f\x7f-\x9f]/;
const TABLE_HEX_SHA384_RE = /^[0-9a-fA-F]{96}$/;

function normTableField(
  value: string | Uint8Array,
  fieldName: string,
  lowercase = false,
): string {
  const raw = typeof value === "string" ? value : Buffer.from(value).toString("utf8");
  if (raw.includes("|")) {
    throw new Error(`${fieldName} must not contain '|'`);
  }
  if (TABLE_CONTROL_CHAR_RE.test(raw)) {
    throw new Error(`${fieldName} must not contain control characters`);
  }
  const trimmed = raw.trim();
  const norm = lowercase ? trimmed.toLowerCase() : trimmed;
  if (!norm) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return norm;
}

function normTableSha384(value: string, fieldName: string): string {
  if (typeof value !== "string") {
    throw new Error(`${fieldName} must be a 96-character hex SHA-384 string`);
  }
  if (value.includes("|") || TABLE_CONTROL_CHAR_RE.test(value)) {
    throw new Error(`${fieldName} must not contain '|' or control characters`);
  }
  const norm = value.trim();
  if (!TABLE_HEX_SHA384_RE.test(norm)) {
    throw new Error(`${fieldName} must be exactly 96 hex characters`);
  }
  return norm.toLowerCase();
}

function validateSeatIndex(seatIndex: number): number {
  if (
    !Number.isInteger(seatIndex) ||
    seatIndex < TABLE_MIN_SEAT_INDEX ||
    seatIndex > TABLE_MAX_SEAT_INDEX
  ) {
    throw new RangeError(
      `seatIndex must be an integer in [${TABLE_MIN_SEAT_INDEX}, ${TABLE_MAX_SEAT_INDEX}], got ${String(seatIndex)}`,
    );
  }
  return seatIndex;
}

function normRoundId(roundId: number | string | Uint8Array): string {
  if (typeof roundId === "number") {
    if (!Number.isInteger(roundId) || roundId < 0) {
      throw new RangeError(`roundId must be an integer >= 0, got ${String(roundId)}`);
    }
    return String(roundId);
  }
  return normTableField(roundId, "roundId");
}

/**
 * Build canonical `.cfcart` package signature payload bytes.
 *
 * Format:
 * `campfire-cartridge-pack-sig-v1|<cartridge_id>|<version>|<wasm_sha384>|<manifest_sha384>`
 *
 * Note: the returned buffer already includes `CARTRIDGE_PACK_SIG_DOMAIN`.
 * Pass `new Uint8Array(0)` as `domainPrefix` when calling `sigSign` / `sigVerify`.
 */
export function buildCartridgePackSigPayload(
  cartridgeId: string | Uint8Array,
  version: string | Uint8Array,
  wasmSha384: string,
  manifestSha384: string,
): Buffer {
  const cid = normTableField(cartridgeId, "cartridgeId");
  const ver = normTableField(version, "version");
  const wSha = normTableSha384(wasmSha384, "wasmSha384");
  const mSha = normTableSha384(manifestSha384, "manifestSha384");
  return Buffer.concat([
    CARTRIDGE_PACK_SIG_DOMAIN,
    Buffer.from(`${cid}|${ver}|${wSha}|${mSha}`, "utf8"),
  ]);
}

/**
 * Build canonical AES-256-GCM AAD for a tabletop state delta envelope.
 * Preserves exact `tableId` case and lowercases UUID fields.
 */
export function buildTableStateAad(
  channelId: string | Uint8Array,
  tableId: string | Uint8Array,
  cartridgeId: string | Uint8Array,
  tableEpoch: number,
  seq: number,
  senderDeviceId: string | Uint8Array,
): Buffer {
  if (!Number.isInteger(tableEpoch) || tableEpoch < 1) {
    throw new RangeError(`tableEpoch must be an integer >= 1, got ${String(tableEpoch)}`);
  }
  if (!Number.isInteger(seq) || seq < 0) {
    throw new RangeError(`seq must be an integer >= 0, got ${String(seq)}`);
  }
  const cid = normTableField(channelId, "channelId", true);
  const tid = normTableField(tableId, "tableId", false);
  const cartId = normTableField(cartridgeId, "cartridgeId", false);
  const senderDev = normTableField(senderDeviceId, "senderDeviceId", true);
  return Buffer.concat([
    TABLE_STATE_AAD_PREFIX,
    Buffer.from(`${cid}|${tid}|${cartId}|${tableEpoch}|${seq}|${senderDev}`, "utf8"),
  ]);
}

/**
 * Build canonical AES-256-GCM AAD for a per-seat private tabletop slice envelope.
 * Preserves exact `tableId` case and lowercases UUID fields.
 */
export function buildTableSliceAad(
  channelId: string | Uint8Array,
  tableId: string | Uint8Array,
  tableEpoch: number,
  seatIndex: number,
  senderDeviceId: string | Uint8Array,
  recipientDeviceId: string | Uint8Array,
): Buffer {
  if (!Number.isInteger(tableEpoch) || tableEpoch < 1) {
    throw new RangeError(`tableEpoch must be an integer >= 1, got ${String(tableEpoch)}`);
  }
  const seat = validateSeatIndex(seatIndex);
  const cid = normTableField(channelId, "channelId", true);
  const tid = normTableField(tableId, "tableId", false);
  const senderDev = normTableField(senderDeviceId, "senderDeviceId", true);
  const recipDev = normTableField(recipientDeviceId, "recipientDeviceId", true);
  return Buffer.concat([
    TABLE_SLICE_AAD_PREFIX,
    Buffer.from(`${cid}|${tid}|${tableEpoch}|${seat}|${senderDev}|${recipDev}`, "utf8"),
  ]);
}

/**
 * Compute a 48-byte HMAC-SHA384 commit-reveal commitment for a seat's RNG seed.
 */
export function computeRngCommit(
  channelId: string | Uint8Array,
  tableId: string | Uint8Array,
  roundId: number | string | Uint8Array,
  seatIndex: number,
  salt32b: Uint8Array,
  seed32b: Uint8Array,
): Buffer {
  const cid = normTableField(channelId, "channelId", true);
  const tid = normTableField(tableId, "tableId", false);
  const rid = normRoundId(roundId);
  const seat = validateSeatIndex(seatIndex);
  if (salt32b.length !== TABLE_RNG_SALT_LEN) {
    throw new Error(`salt32b must be ${TABLE_RNG_SALT_LEN} bytes, got ${salt32b.length}`);
  }
  if (seed32b.length !== TABLE_RNG_SEED_LEN) {
    throw new Error(`seed32b must be ${TABLE_RNG_SEED_LEN} bytes, got ${seed32b.length}`);
  }
  const msg = Buffer.concat([
    RNG_COMMIT_PREFIX,
    Buffer.from(`${cid}|${tid}|${rid}|${seat}|`, "utf8"),
    Buffer.from(seed32b),
  ]);
  return nodeCrypto.createHmac("sha384", salt32b).update(msg).digest();
}

/**
 * Constant-time verification of a 48-byte HMAC-SHA384 RNG seed commitment.
 */
export function verifyRngCommit(
  channelId: string | Uint8Array,
  tableId: string | Uint8Array,
  roundId: number | string | Uint8Array,
  seatIndex: number,
  salt32b: Uint8Array,
  seed32b: Uint8Array,
  expectedCommit: Uint8Array,
): boolean {
  if (expectedCommit.length !== TABLE_RNG_COMMIT_LEN) {
    return false;
  }
  try {
    const actual = computeRngCommit(channelId, tableId, roundId, seatIndex, salt32b, seed32b);
    return nodeCrypto.timingSafeEqual(actual, expectedCommit);
  } catch {
    return false;
  }
}

export type SeatSeedsInput =
  | ReadonlyMap<number, Uint8Array>
  | ReadonlyArray<readonly [number, Uint8Array]>
  | Record<number, Uint8Array>;

/**
 * Derive a 48-byte round seed via HMAC-SHA384 over seats sorted ascending by `seatIndex`.
 */
export function deriveRngRoundSeed(
  channelId: string | Uint8Array,
  tableId: string | Uint8Array,
  roundId: number | string | Uint8Array,
  seatSeeds: SeatSeedsInput,
): Buffer {
  const cid = normTableField(channelId, "channelId", true);
  const tid = normTableField(tableId, "tableId", false);
  const rid = normRoundId(roundId);

  let entries: Array<[number, Uint8Array]>;
  if (seatSeeds instanceof Map) {
    entries = Array.from(seatSeeds.entries());
  } else if (Array.isArray(seatSeeds)) {
    entries = seatSeeds.map(([s, b]) => [s, b]);
  } else {
    entries = Object.entries(seatSeeds).map(([k, v]) => {
      if (!/^\d+$/.test(k)) {
        throw new Error(`Invalid seat_index key: ${k}`);
      }
      return [Number(k), v];
    });
  }
  if (entries.length === 0) {
    throw new Error("seatSeeds must not be empty");
  }
  const seen = new Map<number, Buffer>();
  for (const [seatIdx, seedBytes] of entries) {
    const seat = validateSeatIndex(seatIdx);
    if (seen.has(seat)) {
      throw new Error(`Duplicate seatIndex in seatSeeds: ${seat}`);
    }
    if (seedBytes.length !== TABLE_RNG_SEED_LEN) {
      throw new Error(`seed for seat ${seat} must be ${TABLE_RNG_SEED_LEN} bytes`);
    }
    seen.set(seat, Buffer.from(seedBytes));
  }
  const sortedSeats = Array.from(seen.keys()).sort((a, b) => a - b);
  const key = Buffer.concat([RNG_SEED_PREFIX, Buffer.from(`${cid}|${tid}|${rid}`, "utf8")]);
  const msg = Buffer.concat(
    sortedSeats.map((s) => Buffer.concat([Buffer.from([s]), seen.get(s)!])),
  );
  return nodeCrypto.createHmac("sha384", key).update(msg).digest();
}

/**
 * Derive an unsigned 32-bit integer from the first 4 big-endian bytes of
 * `SHA-384(roundSeed || u32_be(index))`.
 */
export function deriveRngU32(roundSeed: Uint8Array, index: number): number {
  if (roundSeed.length !== TABLE_RNG_ROUND_SEED_LEN) {
    throw new Error(`roundSeed must be ${TABLE_RNG_ROUND_SEED_LEN} bytes, got ${roundSeed.length}`);
  }
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new RangeError(`index must be an integer in [0, 2^32-1], got ${String(index)}`);
  }
  const idxBuf = Buffer.allocUnsafe(4);
  idxBuf.writeUInt32BE(index, 0);
  const digest = nodeCrypto.createHash("sha384").update(roundSeed).update(idxBuf).digest();
  return digest.readUInt32BE(0);
}

// ---------------------------------------------------------------------------
// Phase 14: Diegetic Federation, Party Whispers, Visit Keys & Contact Cards
// ---------------------------------------------------------------------------

const CONTACT_CARD_LOCAL_RE = /^[a-z0-9._-]{1,64}$/;
const CONTACT_CARD_INTRO_RE = /^[A-Za-z0-9_-]{8,256}$/;
const CONTACT_CARD_URI_RE = /^campfire:\/\/contact\/([^/?#\s]+)\?([^#\s]+)$/;
const CONTACT_CARD_MAX_URI_LEN = 512;

export interface ParsedContactCardUri {
  handle: string;
  fp_sha384: string;
  intro_token: string;
}

function normContactHandle(handle: string): string {
  if (typeof handle !== "string") {
    throw new Error("handle must be a string");
  }
  if (TABLE_CONTROL_CHAR_RE.test(handle) || /[ /?#&=%|]/.test(handle)) {
    throw new Error(`Invalid contact card handle: ${JSON.stringify(handle)}`);
  }
  const norm = handle.trim().toLowerCase();
  const parts = norm.split("@");
  if (parts.length !== 2) {
    throw new Error(`Contact card handle must be 'user@domain', got ${JSON.stringify(handle)}`);
  }
  const [local, domain] = parts;
  if (!CONTACT_CARD_LOCAL_RE.test(local)) {
    throw new Error(`Invalid contact card username in handle: ${JSON.stringify(handle)}`);
  }
  if (!CARD_DOMAIN_RE.test(domain)) {
    throw new Error(`Invalid contact card domain in handle: ${JSON.stringify(handle)}`);
  }
  return `${local}@${domain}`;
}

function validateContactIntroToken(introToken: string): string {
  if (typeof introToken !== "string" || !CONTACT_CARD_INTRO_RE.test(introToken)) {
    throw new Error(
      "introToken must be an 8..256 character URL-safe token matching [A-Za-z0-9_-]",
    );
  }
  return introToken;
}

/**
 * Build canonical AES-256-GCM AAD for a wrapped Party Whisper key envelope.
 *
 * Format:
 * `campfire-party-whisper-v1|<channel_id>|<party_id>|<party_epoch>|<sender_device_id>|<recipient_device_id>`
 */
export function buildPartyWhisperAad(
  channelId: string | Uint8Array,
  partyId: string | Uint8Array,
  partyEpoch: number,
  senderDeviceId: string | Uint8Array,
  recipientDeviceId: string | Uint8Array,
): Buffer {
  if (!Number.isInteger(partyEpoch) || partyEpoch < 1) {
    throw new RangeError(`partyEpoch must be an integer >= 1, got ${String(partyEpoch)}`);
  }
  const cid = normTableField(channelId, "channelId", true);
  const pid = normTableField(partyId, "partyId", true);
  const senderDev = normTableField(senderDeviceId, "senderDeviceId", true);
  const recipDev = normTableField(recipientDeviceId, "recipientDeviceId", true);
  return Buffer.concat([
    PARTY_WHISPER_AAD_PREFIX,
    Buffer.from(`${cid}|${pid}|${partyEpoch}|${senderDev}|${recipDev}`, "utf8"),
  ]);
}

/**
 * Build canonical AES-256-GCM AAD for a wrapped ephemeral portal `CEK_visit` envelope.
 *
 * Format:
 * `campfire-visit-key-v1|<channel_id>|<visit_epoch>|<sender_device_id>|<recipient_device_id>`
 */
export function buildVisitKeyAad(
  channelId: string | Uint8Array,
  visitEpoch: number,
  senderDeviceId: string | Uint8Array,
  recipientDeviceId: string | Uint8Array,
): Buffer {
  if (!Number.isInteger(visitEpoch) || visitEpoch < 1) {
    throw new RangeError(`visitEpoch must be an integer >= 1, got ${String(visitEpoch)}`);
  }
  const cid = normTableField(channelId, "channelId", true);
  const senderDev = normTableField(senderDeviceId, "senderDeviceId", true);
  const recipDev = normTableField(recipientDeviceId, "recipientDeviceId", true);
  return Buffer.concat([
    VISIT_KEY_AAD_PREFIX,
    Buffer.from(`${cid}|${visitEpoch}|${senderDev}|${recipDev}`, "utf8"),
  ]);
}

/**
 * Build a canonical `campfire://contact/<handle>?fp=<96-hex>&intro=<urlsafe-token>` URI.
 */
export function buildContactCardUri(
  handle: string,
  fpSha384: string,
  introToken: string,
): string {
  const normHandle = normContactHandle(handle);
  const normFp = normTableSha384(fpSha384, "fpSha384");
  const normIntro = validateContactIntroToken(introToken);
  return `campfire://contact/${normHandle}?fp=${normFp}&intro=${normIntro}`;
}

/**
 * Strictly parse and validate a `campfire://contact/<handle>?fp=<96-hex>&intro=<token>` URI.
 */
export function parseContactCardUri(uri: string): ParsedContactCardUri {
  if (typeof uri !== "string") {
    throw new Error("Contact card URI must be a string");
  }
  if (uri.length > CONTACT_CARD_MAX_URI_LEN) {
    throw new Error(`Contact card URI exceeds max length of ${CONTACT_CARD_MAX_URI_LEN}`);
  }
  if (TABLE_CONTROL_CHAR_RE.test(uri)) {
    throw new Error("Contact card URI must not contain control characters");
  }
  if (uri !== uri.trim()) {
    throw new Error("Contact card URI must not have leading or trailing whitespace");
  }
  const match = CONTACT_CARD_URI_RE.exec(uri);
  if (!match) {
    throw new Error(
      "Invalid contact card URI; expected campfire://contact/<handle>?fp=<96-hex>&intro=<token>",
    );
  }
  const [, rawHandle, rawQuery] = match;
  const normHandle = normContactHandle(rawHandle);
  const params = new Map<string, string>();
  for (const segment of rawQuery.split("&")) {
    const eqIdx = segment.indexOf("=");
    if (!segment || eqIdx <= 0) {
      throw new Error("Invalid query parameter in contact card URI");
    }
    const key = segment.slice(0, eqIdx);
    const val = segment.slice(eqIdx + 1);
    if (val.includes("=")) {
      throw new Error("Invalid query parameter syntax in contact card URI");
    }
    if (key !== "fp" && key !== "intro") {
      throw new Error(`Unexpected query parameter in contact card URI: ${JSON.stringify(key)}`);
    }
    if (params.has(key)) {
      throw new Error(`Duplicate query parameter in contact card URI: ${JSON.stringify(key)}`);
    }
    params.set(key, val);
  }
  if (!params.has("fp") || !params.has("intro") || params.size !== 2) {
    throw new Error("Contact card URI must include both 'fp' and 'intro' query parameters");
  }
  const normFp = normTableSha384(params.get("fp")!, "fp");
  const normIntro = validateContactIntroToken(params.get("intro")!);
  return {
    handle: normHandle,
    fp_sha384: normFp,
    intro_token: normIntro,
  };
}

// ---------------------------------------------------------------------------
// Phase 14.5: Raw ML-KEM-768 Helpers (for PQXDH & SPQR Double Ratchet)
// ---------------------------------------------------------------------------

/** Generate a raw ML-KEM-768 keypair (1184 B public key, 64 B compact seed private key). */
export function mlkem768Keygen(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const mlKp = generatePqKeyPair("ml-kem-768");
  const publicKey = new Uint8Array(mlKp.publicKey.export({ format: "raw-public" }));
  const privateKey = new Uint8Array(mlKp.privateKey.export({ format: "raw-seed" }));
  return { publicKey, privateKey };
}

/** Derive the 1184 B ML-KEM-768 public key from a 2400 B expanded or 64 B seed private key. */
export function mlkem768PublicFromPrivate(mlPriv: Uint8Array): Uint8Array {
  const keyObj = loadMlkemPrivateKey(mlPriv);
  return new Uint8Array(nodeCrypto.createPublicKey(keyObj).export({ format: "raw-public" }));
}

/** Encapsulate a 32 B shared secret to a 1184 B ML-KEM-768 public key. */
export function mlkem768Encapsulate(mlPub: Uint8Array): {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
} {
  if (mlPub.byteLength !== MLKEM768_PUB_LEN) {
    throw new Error(`ML-KEM-768 public key must be ${MLKEM768_PUB_LEN} B, got ${mlPub.byteLength}`);
  }
  const pubKeyObj = nodeCrypto.createPublicKey({
    key: Buffer.concat([MLKEM768_SPKI_PREFIX, mlPub]),
    format: "der",
    type: "spki",
  });
  const { ciphertext, sharedKey } = nodeCrypto.encapsulate(pubKeyObj);
  return {
    ciphertext: new Uint8Array(ciphertext),
    sharedSecret: new Uint8Array(sharedKey),
  };
}

/** Decapsulate a 1088 B ML-KEM-768 ciphertext using a 2400 B expanded or 64 B seed private key. */
export function mlkem768Decapsulate(mlPriv: Uint8Array, mlCt: Uint8Array): Uint8Array {
  if (mlCt.byteLength !== MLKEM768_CT_LEN) {
    throw new Error(`ML-KEM-768 ciphertext must be ${MLKEM768_CT_LEN} B, got ${mlCt.byteLength}`);
  }
  const privKeyObj = loadMlkemPrivateKey(mlPriv);
  return new Uint8Array(nodeCrypto.decapsulate(privKeyObj, mlCt));
}

// ---------------------------------------------------------------------------
// Phase 15: Immortal Communities, Migration Certs, Quorum Updates & Rep Log
// ---------------------------------------------------------------------------

const MIGRATION_CERT_PAYLOAD_KEYS = [
  "community_id",
  "issued_at",
  "monotonic_seq",
  "new_api_base_url",
  "new_domain",
  "new_server_sig_fp",
  "new_server_sig_pub",
  "old_domain",
  "reason",
  "threshold",
] as const;
const MIGRATION_CERT_PAYLOAD_KEY_SET: ReadonlySet<string> = new Set(MIGRATION_CERT_PAYLOAD_KEYS);

const QUORUM_UPDATE_PAYLOAD_KEYS = [
  "community_id",
  "issued_at",
  "new_stewards",
  "new_threshold",
  "quorum_seq",
] as const;
const QUORUM_UPDATE_PAYLOAD_KEY_SET: ReadonlySet<string> = new Set(QUORUM_UPDATE_PAYLOAD_KEYS);

const HEX_SHA384_ANY_RE = /^[0-9a-fA-F]{96}$/;
const MAX_MIGRATION_REASON_LEN = 256;
const MAX_STEWARD_LABEL_LEN = 120;

function validateIssuedAtP15(value: unknown): number | string {
  if (isStrictIntP15(value)) {
    if (value <= 0) {
      throw new CampfireCryptoError("issued_at must be a positive integer");
    }
    return value;
  }
  if (typeof value === "string") {
    if (!value || value !== value.trim()) {
      throw new CampfireCryptoError(
        "issued_at ISO-8601 string must be non-empty without surrounding whitespace",
      );
    }
    parseCardUtcIso(value, "issued_at");
    return value;
  }
  throw new CampfireCryptoError(
    `issued_at must be a positive integer or valid UTC ISO-8601 string, got ${String(value)}`,
  );
}

export interface MigrationCertPayload {
  community_id: string;
  issued_at: number | string;
  monotonic_seq: number;
  new_api_base_url: string;
  new_domain: string;
  new_server_sig_fp: string;
  new_server_sig_pub: string;
  old_domain: string;
  reason: string;
  threshold: number;
}

export interface QuorumSignature {
  steward_fp: string;
  signature: string;
}

export interface DomainMigrationCertificate extends MigrationCertPayload {
  quorum_sigs: QuorumSignature[];
}

export interface VerifiedMigrationCert extends MigrationCertPayload {
  valid: true;
  valid_signers: string[];
}

export interface StewardPubEntry {
  label: string;
  steward_sig_fp: string;
  steward_sig_pub: string;
}

export interface QuorumUpdatePayload {
  community_id: string;
  issued_at: number | string;
  new_stewards: StewardPubEntry[];
  new_threshold: number;
  quorum_seq: number;
}

export interface QuorumUpdateEnvelope extends QuorumUpdatePayload {
  quorum_sigs: QuorumSignature[];
}

export interface VerifiedQuorumUpdate extends QuorumUpdatePayload {
  valid: true;
  valid_signers: string[];
}

export interface ReplicationLogEntryInput {
  seq: number;
  prev_entry_hash: string;
  entry_type: string;
  entity_id: string;
  payload_json: unknown;
  entry_hash: string;
  server_sig: string;
  [key: string]: unknown;
}

export interface VerifiedReplicationChain {
  valid: true;
  count: number;
  last_seq: number | null;
  last_entry_hash: string;
}

export type ActiveStewardsInput =
  | Record<string, Uint8Array | string>
  | ReadonlyArray<Uint8Array | { steward_sig_fp?: string; steward_sig_pub: Uint8Array | string }>;

function serializeCanonicalJsonUtf8Value(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CampfireCryptoError("Non-finite numbers are not allowed in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? "null" : serializeCanonicalJsonUtf8Value(item),
    );
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUnicodeCodePoints);
    const pairs = keys.map(
      (k) => `${JSON.stringify(k)}:${serializeCanonicalJsonUtf8Value(obj[k])}`,
    );
    return `{${pairs.join(",")}}`;
  }
  throw new CampfireCryptoError(`Unsupported type in canonical JSON: ${typeof value}`);
}

/**
 * Serialize `obj` to canonical compact UTF-8 JSON with sorted keys.
 * Matches Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
 */
export function canonicalJsonUtf8(obj: unknown): Buffer {
  return Buffer.from(serializeCanonicalJsonUtf8Value(obj), "utf8");
}

function sha384HexBytes(data: Uint8Array): string {
  return nodeCrypto.createHash("sha384").update(data).digest("hex");
}

function isStrictIntP15(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function hasExactKeys(obj: Record<string, unknown>, expected: ReadonlySet<string>): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expected.size) return false;
  for (const k of keys) {
    if (!expected.has(k)) return false;
  }
  return true;
}

function normStewardFp(
  entry: Uint8Array | string | { steward_sig_fp?: unknown; steward_sig_pub?: unknown },
): string {
  if (entry instanceof Uint8Array) {
    if (entry.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new CampfireCryptoError(
        `Steward public key must be ${HYBRID_SIG_PUB_LEN} bytes, got ${entry.byteLength}`,
      );
    }
    return sha384HexBytes(entry);
  }
  if (typeof entry === "string") {
    if (HEX_SHA384_ANY_RE.test(entry)) {
      return entry.toLowerCase();
    }
    let raw: Buffer;
    try {
      raw = b64Decode(entry);
    } catch (err) {
      throw new CampfireCryptoError(
        `Steward entry must be 96-hex SHA-384 fingerprint or base64 pubkey: ${String(err)}`,
      );
    }
    if (raw.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new CampfireCryptoError(
        `Steward public key must be ${HYBRID_SIG_PUB_LEN} bytes, got ${raw.byteLength}`,
      );
    }
    return sha384HexBytes(raw);
  }
  if (entry && typeof entry === "object") {
    let computedFp: string | null = null;
    if (entry.steward_sig_pub !== undefined && entry.steward_sig_pub !== null) {
      const pubBytes =
        entry.steward_sig_pub instanceof Uint8Array
          ? entry.steward_sig_pub
          : b64Decode(String(entry.steward_sig_pub));
      if (pubBytes.byteLength !== HYBRID_SIG_PUB_LEN) {
        throw new CampfireCryptoError(
          `Steward public key must be ${HYBRID_SIG_PUB_LEN} bytes, got ${pubBytes.byteLength}`,
        );
      }
      computedFp = sha384HexBytes(pubBytes);
    }
    if (entry.steward_sig_fp !== undefined && entry.steward_sig_fp !== null) {
      if (typeof entry.steward_sig_fp !== "string" || !HEX_SHA384_ANY_RE.test(entry.steward_sig_fp)) {
        throw new CampfireCryptoError(`Invalid steward_sig_fp: ${String(entry.steward_sig_fp)}`);
      }
      const normFp = entry.steward_sig_fp.toLowerCase();
      if (computedFp !== null && normFp !== computedFp) {
        throw new CampfireCryptoError("steward_sig_fp does not match steward_sig_pub");
      }
      return normFp;
    }
    if (computedFp !== null) return computedFp;
    throw new CampfireCryptoError("Steward entry missing steward_sig_fp / steward_sig_pub");
  }
  throw new CampfireCryptoError(`Unsupported steward entry type: ${typeof entry}`);
}

function decodeStewardPubkeyMap(stewards: ActiveStewardsInput): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  if (Array.isArray(stewards)) {
    for (const item of stewards) {
      let pub: Uint8Array;
      let fp: string;
      if (item instanceof Uint8Array) {
        if (item.byteLength !== HYBRID_SIG_PUB_LEN) {
          throw new CampfireCryptoError(
            `Steward public key must be ${HYBRID_SIG_PUB_LEN} bytes, got ${item.byteLength}`,
          );
        }
        pub = item;
        fp = sha384HexBytes(pub);
      } else if (item && typeof item === "object") {
        if (item.steward_sig_pub === undefined || item.steward_sig_pub === null) {
          throw new CampfireCryptoError("Steward object missing steward_sig_pub");
        }
        pub =
          item.steward_sig_pub instanceof Uint8Array
            ? item.steward_sig_pub
            : b64Decode(String(item.steward_sig_pub));
        if (pub.byteLength !== HYBRID_SIG_PUB_LEN) {
          throw new CampfireCryptoError(
            `Steward public key must be ${HYBRID_SIG_PUB_LEN} bytes, got ${pub.byteLength}`,
          );
        }
        const actualFp = sha384HexBytes(pub);
        if (item.steward_sig_fp !== undefined && item.steward_sig_fp !== null) {
          if (typeof item.steward_sig_fp !== "string" || !HEX_SHA384_ANY_RE.test(item.steward_sig_fp)) {
            throw new CampfireCryptoError(`Invalid steward_sig_fp: ${String(item.steward_sig_fp)}`);
          }
          if (item.steward_sig_fp.toLowerCase() !== actualFp) {
            throw new CampfireCryptoError("steward_sig_fp does not match steward_sig_pub");
          }
        }
        fp = actualFp;
      } else {
        throw new CampfireCryptoError("Active steward entry must be Uint8Array or object");
      }
      if (out.has(fp)) {
        throw new CampfireCryptoError(`Duplicate steward fingerprint: ${fp}`);
      }
      out.set(fp, pub);
    }
    return out;
  }
  for (const [rawFp, rawPub] of Object.entries(stewards)) {
    if (!HEX_SHA384_ANY_RE.test(rawFp)) {
      throw new CampfireCryptoError(`Invalid steward fingerprint key: ${rawFp}`);
    }
    const fp = rawFp.toLowerCase();
    if (out.has(fp)) {
      throw new CampfireCryptoError(`Duplicate steward fingerprint: ${fp}`);
    }
    const pub = rawPub instanceof Uint8Array ? rawPub : b64Decode(String(rawPub));
    if (pub.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new CampfireCryptoError(
        `Steward public key must be ${HYBRID_SIG_PUB_LEN} bytes, got ${pub.byteLength}`,
      );
    }
    const actualFp = sha384HexBytes(pub);
    if (actualFp !== fp) {
      throw new CampfireCryptoError(
        `Steward fingerprint mismatch for ${fp}: pub hashes to ${actualFp}`,
      );
    }
    out.set(fp, pub);
  }
  return out;
}

function validateMigrationDomain(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value !== value.toLowerCase() || !CARD_DOMAIN_RE.test(value)) {
    throw new CampfireCryptoError(`Invalid lowercase domain for ${fieldName}: ${String(value)}`);
  }
  return value;
}

export interface MigrationUrlOptions {
  allowLoopbackHttp?: boolean;
  allowlistHttpHosts?: ReadonlyArray<string>;
}

function validateMigrationApiBaseUrl(value: unknown, options: MigrationUrlOptions = {}): string {
  if (typeof value !== "string" || !value) {
    throw new CampfireCryptoError("new_api_base_url must be a non-empty string");
  }
  if (value !== value.trim() || cardHasControlOrWs(value)) {
    throw new CampfireCryptoError(
      "new_api_base_url must not contain leading/trailing whitespace or control chars",
    );
  }
  if (value.includes("?") || value.includes("#")) {
    throw new CampfireCryptoError("new_api_base_url must not contain query or fragment");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch (err) {
    throw new CampfireCryptoError(`Invalid new_api_base_url: ${String(err)}`);
  }
  if (parsed.username !== "" || parsed.password !== "" || value.includes("@")) {
    throw new CampfireCryptoError("new_api_base_url must not contain userinfo");
  }
  const host = cardNormalizeHost(parsed.hostname);
  if (!host) {
    throw new CampfireCryptoError("new_api_base_url must include a hostname");
  }
  const allowHttp = new Set(
    (options.allowlistHttpHosts ?? []).map((h) => h.trim().toLowerCase().replace(/\.+$/, "")).filter(Boolean),
  );
  if (parsed.protocol === "https:") {
    // OK
  } else if (parsed.protocol === "http:") {
    if (!((options.allowLoopbackHttp && CARD_LOOPBACK_HOSTS.has(host)) || allowHttp.has(host))) {
      throw new CampfireCryptoError(
        `new_api_base_url must use https:// (got http:// for host ${host})`,
      );
    }
  } else {
    throw new CampfireCryptoError(
      `new_api_base_url scheme must be https (got ${parsed.protocol})`,
    );
  }
  return value;
}

/**
 * Compute the deterministic 96-hex SHA-384 `community_id` for a Steward quorum.
 */
export function computeCommunityId(
  threshold: number,
  stewardSigPubsOrFps: ReadonlyArray<
    Uint8Array | string | { steward_sig_fp?: unknown; steward_sig_pub?: unknown }
  >,
): string {
  if (!isStrictIntP15(threshold)) {
    throw new CampfireCryptoError("threshold must be an integer");
  }
  const count = stewardSigPubsOrFps.length;
  if (threshold < 1 || threshold > count || count > MAX_COMMUNITY_STEWARDS) {
    throw new CampfireCryptoError(
      `Must satisfy 1 <= threshold <= len(stewards) <= ${MAX_COMMUNITY_STEWARDS}, got threshold=${threshold}, count=${count}`,
    );
  }
  const seen = new Set<string>();
  const fps: string[] = [];
  for (const entry of stewardSigPubsOrFps) {
    const fp = normStewardFp(entry);
    if (seen.has(fp)) {
      throw new CampfireCryptoError(`Duplicate steward fingerprint: ${fp}`);
    }
    seen.add(fp);
    fps.push(fp);
  }
  fps.sort();
  return sha384HexBytes(
    Buffer.concat([
      COMMUNITY_ROOT_DOMAIN,
      canonicalJsonUtf8({ steward_fingerprints: fps, threshold }),
    ]),
  );
}

export interface BuildMigrationCertPayloadInput extends MigrationUrlOptions {
  community_id: string;
  old_domain: string;
  new_domain: string;
  new_api_base_url: string;
  new_server_sig_pub: Uint8Array | string;
  new_server_sig_fp?: string;
  monotonic_seq: number;
  threshold: number;
  issued_at: number | string;
  reason?: string;
}

export function buildMigrationCertPayload(
  input: BuildMigrationCertPayloadInput,
): MigrationCertPayload {
  if (typeof input.community_id !== "string" || !HEX_SHA384_LOWER_RE.test(input.community_id)) {
    throw new CampfireCryptoError("community_id must be a lowercase 96-hex SHA-384 digest");
  }
  const oldDom = validateMigrationDomain(input.old_domain, "old_domain");
  const newDom = validateMigrationDomain(input.new_domain, "new_domain");
  const apiUrl = validateMigrationApiBaseUrl(input.new_api_base_url, {
    allowLoopbackHttp: input.allowLoopbackHttp,
    allowlistHttpHosts: input.allowlistHttpHosts,
  });
  const pubBytes =
    input.new_server_sig_pub instanceof Uint8Array
      ? input.new_server_sig_pub
      : b64Decode(String(input.new_server_sig_pub));
  if (pubBytes.byteLength !== HYBRID_SIG_PUB_LEN) {
    throw new CampfireCryptoError(
      `new_server_sig_pub must be ${HYBRID_SIG_PUB_LEN} bytes, got ${pubBytes.byteLength}`,
    );
  }
  const computedFp = sha384HexBytes(pubBytes);
  if (input.new_server_sig_fp !== undefined) {
    if (
      typeof input.new_server_sig_fp !== "string" ||
      !HEX_SHA384_LOWER_RE.test(input.new_server_sig_fp)
    ) {
      throw new CampfireCryptoError("new_server_sig_fp must be lowercase 96-hex SHA-384");
    }
    if (input.new_server_sig_fp !== computedFp) {
      throw new CampfireCryptoError("new_server_sig_fp does not match new_server_sig_pub");
    }
  }
  if (!isStrictIntP15(input.monotonic_seq) || input.monotonic_seq < 1) {
    throw new CampfireCryptoError("monotonic_seq must be an integer >= 1");
  }
  if (!isStrictIntP15(input.threshold) || input.threshold < 1 || input.threshold > MAX_COMMUNITY_STEWARDS) {
    throw new CampfireCryptoError(
      `threshold must be an integer in [1, ${MAX_COMMUNITY_STEWARDS}]`,
    );
  }
  const issuedAtVal = validateIssuedAtP15(input.issued_at);
  const reason = input.reason ?? "";
  if (typeof reason !== "string" || reason.length > MAX_MIGRATION_REASON_LEN) {
    throw new CampfireCryptoError(
      `reason must be a string with length <= ${MAX_MIGRATION_REASON_LEN}`,
    );
  }
  return {
    community_id: input.community_id,
    issued_at: issuedAtVal,
    monotonic_seq: input.monotonic_seq,
    new_api_base_url: apiUrl,
    new_domain: newDom,
    new_server_sig_fp: computedFp,
    new_server_sig_pub: b64Encode(pubBytes),
    old_domain: oldDom,
    reason,
    threshold: input.threshold,
  };
}

function extractMigrationPayload(obj: Record<string, unknown>): MigrationCertPayload {
  const keys = Object.keys(obj);
  const allExpected = new Set<string>([...MIGRATION_CERT_PAYLOAD_KEYS, "quorum_sigs"]);
  for (const k of keys) {
    if (!allExpected.has(k)) {
      throw new CampfireCryptoError(`Unexpected migration cert payload key: ${k}`);
    }
  }
  for (const k of MIGRATION_CERT_PAYLOAD_KEYS) {
    if (!(k in obj)) {
      throw new CampfireCryptoError(`Missing migration cert payload key: ${k}`);
    }
  }
  return {
    community_id: obj.community_id as string,
    issued_at: obj.issued_at as number,
    monotonic_seq: obj.monotonic_seq as number,
    new_api_base_url: obj.new_api_base_url as string,
    new_domain: obj.new_domain as string,
    new_server_sig_fp: obj.new_server_sig_fp as string,
    new_server_sig_pub: obj.new_server_sig_pub as string,
    old_domain: obj.old_domain as string,
    reason: obj.reason as string,
    threshold: obj.threshold as number,
  };
}

export function signMigrationCert(
  payload: MigrationCertPayload | DomainMigrationCertificate,
  stewardSigPriv: Uint8Array,
): QuorumSignature {
  const cleanPayload = extractMigrationPayload(payload as unknown as Record<string, unknown>);
  const pub = sigPublicFromPrivate(stewardSigPriv);
  const fp = sha384HexBytes(pub);
  const sig = sigSign(
    stewardSigPriv,
    canonicalJsonUtf8(cleanPayload),
    COMMUNITY_MIGRATION_SIG_DOMAIN,
  );
  return { steward_fp: fp, signature: b64Encode(sig) };
}

function verifyQuorumSigs(
  domainPrefix: Uint8Array,
  message: Uint8Array,
  quorumSigs: unknown,
  stewardPubMap: Map<string, Uint8Array>,
  requiredThreshold: number,
  label: string,
): string[] {
  if (!Array.isArray(quorumSigs) || quorumSigs.length === 0) {
    throw new CampfireCryptoError(`${label} quorum_sigs must be a non-empty array`);
  }
  if (quorumSigs.length > MAX_COMMUNITY_STEWARDS) {
    throw new CampfireCryptoError(
      `${label} quorum_sigs exceeds max stewards (${MAX_COMMUNITY_STEWARDS})`,
    );
  }
  const seenFps = new Set<string>();
  const validFps: string[] = [];
  const expectedKeys = new Set(["steward_fp", "signature"]);
  for (const item of quorumSigs) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new CampfireCryptoError(`${label} quorum_sigs entries must be objects`);
    }
    const rec = item as Record<string, unknown>;
    if (!hasExactKeys(rec, expectedKeys)) {
      throw new CampfireCryptoError(
        `${label} quorum_sigs entry must have exact keys steward_fp and signature`,
      );
    }
    const fp = rec.steward_fp;
    const sigB64 = rec.signature;
    if (typeof fp !== "string" || !HEX_SHA384_LOWER_RE.test(fp)) {
      throw new CampfireCryptoError(`${label} invalid steward_fp: ${String(fp)}`);
    }
    if (seenFps.has(fp)) {
      throw new CampfireCryptoError(`${label} duplicate steward_fp in quorum_sigs: ${fp}`);
    }
    seenFps.add(fp);
    const pub = stewardPubMap.get(fp);
    if (!pub) {
      throw new CampfireCryptoError(`${label} unknown steward_fp in quorum_sigs: ${fp}`);
    }
    if (typeof sigB64 !== "string" || !sigB64.trim()) {
      throw new CampfireCryptoError(`${label} missing signature for steward ${fp}`);
    }
    let sigBytes: Buffer;
    try {
      sigBytes = b64Decode(sigB64);
    } catch {
      throw new CampfireCryptoError(`${label} invalid base64 signature for steward ${fp}`);
    }
    if (sigBytes.byteLength !== HYBRID_SIG_LEN) {
      throw new CampfireCryptoError(
        `${label} signature for ${fp} must be ${HYBRID_SIG_LEN} bytes, got ${sigBytes.byteLength}`,
      );
    }
    if (!sigVerify(pub, message, sigBytes, domainPrefix)) {
      throw new CampfireCryptoError(
        `${label} invalid Hybrid Ed25519+ML-DSA-65 signature from steward ${fp}`,
      );
    }
    validFps.push(fp);
  }
  if (validFps.length < requiredThreshold) {
    throw new CampfireCryptoError(
      `${label} insufficient quorum signatures: got ${validFps.length}, need ${requiredThreshold}`,
    );
  }
  return validFps.sort();
}

export interface VerifyMigrationCertOptions extends MigrationUrlOptions {
  expectedThreshold?: number;
  prevSeq?: number;
  expectedCommunityId?: string;
  expectedOldDomain?: string;
}

export function verifyMigrationCert(
  cert: unknown,
  activeStewards: ActiveStewardsInput,
  options: VerifyMigrationCertOptions = {},
): VerifiedMigrationCert {
  if (!cert || typeof cert !== "object" || Array.isArray(cert)) {
    throw new CampfireCryptoError("Migration certificate must be an object");
  }
  const rec = cert as Record<string, unknown>;
  const fullKeySet = new Set<string>([...MIGRATION_CERT_PAYLOAD_KEYS, "quorum_sigs"]);
  if (!hasExactKeys(rec, fullKeySet)) {
    throw new CampfireCryptoError("Invalid migration cert keys");
  }
  const stewardMap = decodeStewardPubkeyMap(activeStewards);
  const threshold = rec.threshold;
  if (!isStrictIntP15(threshold)) {
    throw new CampfireCryptoError("threshold must be an integer");
  }
  if (options.expectedThreshold !== undefined && threshold !== options.expectedThreshold) {
    throw new CampfireCryptoError(
      `Migration cert threshold mismatch: got ${threshold}, expected ${options.expectedThreshold}`,
    );
  }
  const computedCid = computeCommunityId(threshold, [...stewardMap.keys()]);
  if (rec.community_id !== computedCid) {
    throw new CampfireCryptoError(
      `Migration cert community_id mismatch: got ${String(rec.community_id)}, expected ${computedCid}`,
    );
  }
  if (
    options.expectedCommunityId !== undefined &&
    rec.community_id !== options.expectedCommunityId.toLowerCase()
  ) {
    throw new CampfireCryptoError("Migration cert community_id does not match expected root");
  }
  const payload = buildMigrationCertPayload({
    community_id: rec.community_id as string,
    old_domain: rec.old_domain as string,
    new_domain: rec.new_domain as string,
    new_api_base_url: rec.new_api_base_url as string,
    new_server_sig_pub: rec.new_server_sig_pub as string,
    new_server_sig_fp: rec.new_server_sig_fp as string,
    monotonic_seq: rec.monotonic_seq as number,
    threshold,
    issued_at: rec.issued_at as number,
    reason: rec.reason as string,
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowlistHttpHosts: options.allowlistHttpHosts,
  });
  if (
    options.expectedOldDomain !== undefined &&
    payload.old_domain !== options.expectedOldDomain.toLowerCase()
  ) {
    throw new CampfireCryptoError(
      `Migration cert old_domain mismatch: got ${payload.old_domain}, expected ${options.expectedOldDomain.toLowerCase()}`,
    );
  }
  if (options.prevSeq !== undefined) {
    if (!isStrictIntP15(options.prevSeq) || options.prevSeq < 0) {
      throw new CampfireCryptoError("prevSeq must be an integer >= 0");
    }
    if (payload.monotonic_seq <= options.prevSeq) {
      throw new CampfireCryptoError(
        `Migration cert monotonic_seq must be > ${options.prevSeq}, got ${payload.monotonic_seq}`,
      );
    }
  }
  const validSigners = verifyQuorumSigs(
    COMMUNITY_MIGRATION_SIG_DOMAIN,
    canonicalJsonUtf8(payload),
    rec.quorum_sigs,
    stewardMap,
    threshold,
    "Migration cert",
  );
  return {
    ...payload,
    valid: true,
    valid_signers: validSigners,
  };
}

export interface BuildQuorumUpdatePayloadInput {
  community_id: string;
  quorum_seq: number;
  new_threshold: number;
  new_stewards: ReadonlyArray<{
    label?: string;
    steward_sig_fp?: string;
    steward_sig_pub: Uint8Array | string;
  }>;
  issued_at: number | string;
}

export function buildQuorumUpdatePayload(
  input: BuildQuorumUpdatePayloadInput,
): QuorumUpdatePayload {
  if (typeof input.community_id !== "string" || !HEX_SHA384_LOWER_RE.test(input.community_id)) {
    throw new CampfireCryptoError("community_id must be a lowercase 96-hex SHA-384 digest");
  }
  if (!isStrictIntP15(input.quorum_seq) || input.quorum_seq < 1) {
    throw new CampfireCryptoError("quorum_seq must be an integer >= 1");
  }
  const issuedAtVal = validateIssuedAtP15(input.issued_at);
  if (!isStrictIntP15(input.new_threshold)) {
    throw new CampfireCryptoError("new_threshold must be an integer");
  }
  if (!Array.isArray(input.new_stewards)) {
    throw new CampfireCryptoError("new_stewards must be an array");
  }
  if (
    input.new_threshold < 1 ||
    input.new_threshold > input.new_stewards.length ||
    input.new_stewards.length > MAX_COMMUNITY_STEWARDS
  ) {
    throw new CampfireCryptoError(
      `Must satisfy 1 <= new_threshold <= len(new_stewards) <= ${MAX_COMMUNITY_STEWARDS}`,
    );
  }
  const normalized: StewardPubEntry[] = [];
  const seenFps = new Set<string>();
  for (const item of input.new_stewards) {
    if (!item || typeof item !== "object") {
      throw new CampfireCryptoError("Each entry in new_stewards must be an object");
    }
    const label = item.label ?? "";
    if (typeof label !== "string" || label.length > MAX_STEWARD_LABEL_LEN) {
      throw new CampfireCryptoError(
        `steward label must be a string with length <= ${MAX_STEWARD_LABEL_LEN}`,
      );
    }
    if (item.steward_sig_pub === undefined || item.steward_sig_pub === null) {
      throw new CampfireCryptoError("new_stewards entry missing steward_sig_pub");
    }
    const pubBytes =
      item.steward_sig_pub instanceof Uint8Array
        ? item.steward_sig_pub
        : b64Decode(String(item.steward_sig_pub));
    if (pubBytes.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new CampfireCryptoError(
        `steward_sig_pub must be ${HYBRID_SIG_PUB_LEN} bytes, got ${pubBytes.byteLength}`,
      );
    }
    const computedFp = sha384HexBytes(pubBytes);
    if (item.steward_sig_fp !== undefined) {
      if (
        typeof item.steward_sig_fp !== "string" ||
        !HEX_SHA384_ANY_RE.test(item.steward_sig_fp)
      ) {
        throw new CampfireCryptoError(`Invalid steward_sig_fp: ${String(item.steward_sig_fp)}`);
      }
      if (item.steward_sig_fp.toLowerCase() !== computedFp) {
        throw new CampfireCryptoError("steward_sig_fp does not match steward_sig_pub");
      }
    }
    if (seenFps.has(computedFp)) {
      throw new CampfireCryptoError(`Duplicate steward_sig_fp in new_stewards: ${computedFp}`);
    }
    seenFps.add(computedFp);
    normalized.push({
      label,
      steward_sig_fp: computedFp,
      steward_sig_pub: b64Encode(pubBytes),
    });
  }
  normalized.sort((a, b) => (a.steward_sig_fp < b.steward_sig_fp ? -1 : a.steward_sig_fp > b.steward_sig_fp ? 1 : 0));
  return {
    community_id: input.community_id,
    issued_at: issuedAtVal,
    new_stewards: normalized,
    new_threshold: input.new_threshold,
    quorum_seq: input.quorum_seq,
  };
}

function extractQuorumUpdatePayload(obj: Record<string, unknown>): QuorumUpdatePayload {
  const keys = Object.keys(obj);
  const allExpected = new Set<string>([...QUORUM_UPDATE_PAYLOAD_KEYS, "quorum_sigs"]);
  for (const k of keys) {
    if (!allExpected.has(k)) {
      throw new CampfireCryptoError(`Unexpected quorum update payload key: ${k}`);
    }
  }
  for (const k of QUORUM_UPDATE_PAYLOAD_KEYS) {
    if (!(k in obj)) {
      throw new CampfireCryptoError(`Missing quorum update payload key: ${k}`);
    }
  }
  return {
    community_id: obj.community_id as string,
    issued_at: obj.issued_at as number,
    new_stewards: obj.new_stewards as StewardPubEntry[],
    new_threshold: obj.new_threshold as number,
    quorum_seq: obj.quorum_seq as number,
  };
}

export function signQuorumUpdate(
  payload: QuorumUpdatePayload | QuorumUpdateEnvelope,
  stewardSigPriv: Uint8Array,
): QuorumSignature {
  const cleanPayload = extractQuorumUpdatePayload(payload as unknown as Record<string, unknown>);
  const pub = sigPublicFromPrivate(stewardSigPriv);
  const fp = sha384HexBytes(pub);
  const sig = sigSign(
    stewardSigPriv,
    canonicalJsonUtf8(cleanPayload),
    COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
  );
  return { steward_fp: fp, signature: b64Encode(sig) };
}

export interface VerifyQuorumUpdateOptions {
  prevQuorumSeq?: number;
  expectedCommunityId?: string;
}

export function verifyQuorumUpdate(
  update: unknown,
  currentStewards: ActiveStewardsInput,
  oldThreshold: number,
  options: VerifyQuorumUpdateOptions = {},
): VerifiedQuorumUpdate {
  if (!update || typeof update !== "object" || Array.isArray(update)) {
    throw new CampfireCryptoError("Quorum update must be an object");
  }
  const rec = update as Record<string, unknown>;
  const fullKeySet = new Set<string>([...QUORUM_UPDATE_PAYLOAD_KEYS, "quorum_sigs"]);
  if (!hasExactKeys(rec, fullKeySet)) {
    throw new CampfireCryptoError("Invalid quorum update keys");
  }
  const stewardMap = decodeStewardPubkeyMap(currentStewards);
  const computedCid = computeCommunityId(oldThreshold, [...stewardMap.keys()]);
  if (rec.community_id !== computedCid) {
    throw new CampfireCryptoError("Quorum update community_id mismatch");
  }
  if (
    options.expectedCommunityId !== undefined &&
    rec.community_id !== options.expectedCommunityId.toLowerCase()
  ) {
    throw new CampfireCryptoError("Quorum update community_id does not match expected root");
  }
  const rawNewStewards = rec.new_stewards;
  if (!Array.isArray(rawNewStewards)) {
    throw new CampfireCryptoError("new_stewards must be an array");
  }
  const stewardEntryKeys = new Set(["label", "steward_sig_fp", "steward_sig_pub"]);
  const fpsOrder: string[] = [];
  for (const item of rawNewStewards) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new CampfireCryptoError("Each new_stewards entry must be an object");
    }
    const itemRec = item as Record<string, unknown>;
    if (!hasExactKeys(itemRec, stewardEntryKeys)) {
      throw new CampfireCryptoError(
        "Each new_stewards entry must have exact keys label, steward_sig_fp, steward_sig_pub",
      );
    }
    if (
      typeof itemRec.steward_sig_fp !== "string" ||
      !HEX_SHA384_LOWER_RE.test(itemRec.steward_sig_fp)
    ) {
      throw new CampfireCryptoError("new_stewards steward_sig_fp must be lowercase 96-hex");
    }
    fpsOrder.push(itemRec.steward_sig_fp);
  }
  const sortedOrder = [...fpsOrder].sort();
  if (fpsOrder.some((fp, idx) => fp !== sortedOrder[idx])) {
    throw new CampfireCryptoError("new_stewards must be sorted ascending by steward_sig_fp");
  }
  const payload = buildQuorumUpdatePayload({
    community_id: rec.community_id as string,
    quorum_seq: rec.quorum_seq as number,
    new_threshold: rec.new_threshold as number,
    new_stewards: rawNewStewards as StewardPubEntry[],
    issued_at: rec.issued_at as number,
  });
  if (options.prevQuorumSeq !== undefined) {
    if (!isStrictIntP15(options.prevQuorumSeq) || options.prevQuorumSeq < 0) {
      throw new CampfireCryptoError("prevQuorumSeq must be an integer >= 0");
    }
    if (payload.quorum_seq <= options.prevQuorumSeq) {
      throw new CampfireCryptoError(
        `quorum_seq must be > ${options.prevQuorumSeq}, got ${payload.quorum_seq}`,
      );
    }
  }
  const validSigners = verifyQuorumSigs(
    COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
    canonicalJsonUtf8(payload),
    rec.quorum_sigs,
    stewardMap,
    oldThreshold,
    "Quorum update",
  );
  return {
    ...payload,
    valid: true,
    valid_signers: validSigners,
  };
}

export function computeReplicationEntryHash(
  prevEntryHash: string,
  seq: number,
  entryType: string,
  entityId: string,
  payloadJson: unknown,
): string {
  if (typeof prevEntryHash !== "string" || !HEX_SHA384_LOWER_RE.test(prevEntryHash)) {
    throw new CampfireCryptoError("prev_entry_hash must be a lowercase 96-hex SHA-384 string");
  }
  if (!isStrictIntP15(seq) || seq < 1) {
    throw new CampfireCryptoError("seq must be an integer >= 1");
  }
  if (typeof entryType !== "string" || !ALLOWED_REPLICATION_ENTRY_TYPES.has(entryType)) {
    throw new CampfireCryptoError(`Unsupported replication entry_type: ${String(entryType)}`);
  }
  if (typeof entityId !== "string" || !entityId) {
    throw new CampfireCryptoError("entity_id must be a non-empty string");
  }
  if (entityId.includes("|")) {
    throw new CampfireCryptoError("entity_id must not contain '|'");
  }
  const prefix = Buffer.from(`${prevEntryHash}|${seq}|${entryType}|${entityId}|`, "utf8");
  return sha384HexBytes(Buffer.concat([prefix, canonicalJsonUtf8(payloadJson)]));
}

export function signReplicationEntry(entryHash: string, serverSigPriv: Uint8Array): string {
  if (typeof entryHash !== "string" || !HEX_SHA384_LOWER_RE.test(entryHash)) {
    throw new CampfireCryptoError("entry_hash must be a lowercase 96-hex SHA-384 string");
  }
  return b64Encode(
    sigSign(serverSigPriv, Buffer.from(entryHash, "ascii"), REPLICATION_LOG_SIG_DOMAIN),
  );
}

export interface VerifyReplicationLogOptions {
  expectedPrevHash?: string;
  expectedStartSeq?: number;
}

export function verifyReplicationLogChain(
  entries: ReadonlyArray<ReplicationLogEntryInput>,
  serverSigPub: Uint8Array | string,
  options: VerifyReplicationLogOptions = {},
): VerifiedReplicationChain {
  const expectedPrevHash = options.expectedPrevHash ?? REPLICATION_LOG_GENESIS_PREV_HASH;
  if (typeof expectedPrevHash !== "string" || !HEX_SHA384_LOWER_RE.test(expectedPrevHash)) {
    throw new CampfireCryptoError("expectedPrevHash must be lowercase 96-hex SHA-384");
  }
  const pubBytes =
    serverSigPub instanceof Uint8Array ? serverSigPub : b64Decode(String(serverSigPub));
  if (pubBytes.byteLength !== HYBRID_SIG_PUB_LEN) {
    throw new CampfireCryptoError(
      `server_sig_pub must be ${HYBRID_SIG_PUB_LEN} bytes, got ${pubBytes.byteLength}`,
    );
  }
  if (entries.length === 0) {
    return {
      valid: true,
      count: 0,
      last_seq: null,
      last_entry_hash: expectedPrevHash,
    };
  }
  let prevHash = expectedPrevHash;
  let expectedSeq: number | undefined = options.expectedStartSeq;
  if (expectedSeq === undefined && expectedPrevHash === REPLICATION_LOG_GENESIS_PREV_HASH) {
    expectedSeq = 1;
  }
  let lastSeq = 0;
  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx];
    if (!entry || typeof entry !== "object") {
      throw new CampfireCryptoError(`Replication entry at index ${idx} must be an object`);
    }
    const seq = entry.seq;
    if (!isStrictIntP15(seq) || seq < 1) {
      throw new CampfireCryptoError(`Replication entry ${idx} has invalid seq: ${String(seq)}`);
    }
    if (expectedSeq !== undefined && seq !== expectedSeq) {
      throw new CampfireCryptoError(
        `Replication entry ${idx} seq discontinuity: got ${seq}, expected ${expectedSeq}`,
      );
    }
    if (entry.prev_entry_hash !== prevHash) {
      throw new CampfireCryptoError(
        `Replication entry seq=${seq} prev_entry_hash mismatch: got ${String(entry.prev_entry_hash)}, expected ${prevHash}`,
      );
    }
    if (!("payload_json" in entry)) {
      throw new CampfireCryptoError(`Replication entry seq=${seq} missing payload_json`);
    }
    const recomputed = computeReplicationEntryHash(
      entry.prev_entry_hash,
      seq,
      String(entry.entry_type),
      String(entry.entity_id),
      entry.payload_json,
    );
    if (typeof entry.entry_hash !== "string" || entry.entry_hash !== recomputed) {
      throw new CampfireCryptoError(
        `Replication entry seq=${seq} entry_hash mismatch: got ${String(entry.entry_hash)}, expected ${recomputed}`,
      );
    }
    if (typeof entry.server_sig !== "string" || !entry.server_sig.trim()) {
      throw new CampfireCryptoError(`Replication entry seq=${seq} missing server_sig`);
    }
    let sigBytes: Buffer;
    try {
      sigBytes = b64Decode(entry.server_sig);
    } catch {
      throw new CampfireCryptoError(
        `Replication entry seq=${seq} has invalid base64 server_sig`,
      );
    }
    if (sigBytes.byteLength !== HYBRID_SIG_LEN) {
      throw new CampfireCryptoError(
        `Replication entry seq=${seq} server_sig must be ${HYBRID_SIG_LEN} bytes`,
      );
    }
    if (!sigVerify(pubBytes, Buffer.from(entry.entry_hash, "ascii"), sigBytes, REPLICATION_LOG_SIG_DOMAIN)) {
      throw new CampfireCryptoError(
        `Replication entry seq=${seq} failed Hybrid Ed25519+ML-DSA-65 signature check`,
      );
    }
    prevHash = entry.entry_hash;
    expectedSeq = seq + 1;
    lastSeq = seq;
  }
  return {
    valid: true,
    count: entries.length,
    last_seq: lastSeq,
    last_entry_hash: prevHash,
  };
}
