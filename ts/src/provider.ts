/**
 * Pluggable runtime adapters for @campfire/sdk portable/browser/Tauri clients.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Apache-2.0 License.
 */

import { b64Decode, constantTimeEqual, hexEncode, utf8Encode } from "./bytes.ts";
import type { DeviceKey, ServerInfo } from "./models.ts";

export const PQC_SUITE_VERSION = "mlkem768-mldsa65-aes256gcm-v1";
export const HYBRID_SIG_PUB_LEN = 1984;
export const HYBRID_KEM_PUB_LEN = 1216;
export const HYBRID_SIG_LEN = 3373;
export const AES256GCM_NONCE_LEN = 12;
export const AES256GCM_TAG_LEN = 16;
export const ARGON2_MEMORY_KIB = 65536;
export const ARGON2_TIME_COST = 3;
export const ARGON2_PARALLELISM = 4;
export const ARGON2_SALT_LEN = 16;

export const VAULT_AAD_PASSWORD = utf8Encode("campfire-vault-wrap-v1|password");
export const VAULT_AAD_RECOVERY = utf8Encode("campfire-vault-wrap-v1|recovery");

export interface PortableSigKeypair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface PortableKemKeypair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface PortablePasswordKeys {
  master: Uint8Array;
  authSecret: Uint8Array;
  vaultKey: Uint8Array;
}

export interface PortableRecoveryKeys {
  master: Uint8Array;
  recoveryAuthSecret: Uint8Array;
  recoveryVaultKey: Uint8Array;
}

export interface PortableEncryptedMessage {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  aad: Uint8Array;
}

export interface PortableWrappedCekEnvelope {
  kemCiphertext: Uint8Array;
  wrappedCek: Uint8Array;
  senderSig: Uint8Array;
  aad: Uint8Array;
}

export interface PortableEncryptedAttachment {
  fileKey: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  sha384Hex: string;
  padV?: number;
}

export interface PortableEncryptedP2pSignal {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  senderSig: Uint8Array;
  aad: Uint8Array;
}

export interface KdfParams {
  memoryKib?: number;
  timeCost?: number;
  parallelism?: number;
}

export const CFKH_MAGIC = new Uint8Array([0x43, 0x46, 0x4b, 0x48, 0x76, 0x31, 0x00, 0x00]); // "CFKHv1\0\0"
export const CFKH_HANDLE_LEN = 24;

export function isOpaqueKeyHandle(bytes: Uint8Array | null | undefined): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== CFKH_HANDLE_LEN) return false;
  for (let i = 0; i < CFKH_MAGIC.byteLength; i += 1) {
    if (bytes[i] !== CFKH_MAGIC[i]) return false;
  }
  return true;
}

export interface CampfireCryptoProvider {
  randomBytes(length: number): Promise<Uint8Array>;
  randomCek?(): Promise<Uint8Array>;
  sha256?(data: Uint8Array): Promise<Uint8Array>;
  sha384(data: Uint8Array): Promise<Uint8Array>;
  hkdfSha384?(
    ikm: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    length: number,
  ): Promise<Uint8Array>;
  releaseKeyHandle?(handle: Uint8Array): Promise<void>;

  aeadEncrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad?: Uint8Array,
  ): Promise<Uint8Array>;
  aeadDecrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    aad?: Uint8Array,
  ): Promise<Uint8Array>;

  sigKeygen(): Promise<PortableSigKeypair>;
  sigPublicFromPrivate(ikSigPriv: Uint8Array): Promise<Uint8Array>;
  kemKeygen(): Promise<PortableKemKeypair>;
  kemPublicFromPrivate(dkKemPriv: Uint8Array): Promise<Uint8Array>;
  kemEncapsulate(dkKemPub: Uint8Array): Promise<{
    ciphertext: Uint8Array;
    sharedSecret: Uint8Array;
  }>;
  kemDecapsulate(
    dkKemPriv: Uint8Array,
    kemCiphertext: Uint8Array,
    dkKemPub?: Uint8Array,
  ): Promise<Uint8Array>;

  hybridSign(ikSigPriv: Uint8Array, domain: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  hybridVerify(
    ikSigPub: Uint8Array,
    domain: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
  sigFingerprintSha384(ikSigPub: Uint8Array): Promise<Uint8Array>;

  derivePasswordKeys(
    password: Uint8Array,
    salt: Uint8Array,
    params?: KdfParams,
  ): Promise<PortablePasswordKeys>;
  deriveRecoveryKeys(
    recoveryKey: Uint8Array,
    salt: Uint8Array,
    params?: KdfParams,
  ): Promise<PortableRecoveryKeys>;

  signDeviceSelfSig(
    ikSigPriv: Uint8Array,
    deviceId: string,
    ikSigPub: Uint8Array,
    dkKemPub: Uint8Array,
  ): Promise<Uint8Array>;
  verifyDeviceSelfSig(
    ikSigPub: Uint8Array,
    deviceId: string,
    dkKemPub: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;

  wrapCekEnvelope(params: {
    channelId: string;
    epoch: number;
    senderDeviceId: string;
    senderIkSigPriv: Uint8Array;
    recipientDeviceId: string;
    recipientDkKemPub: Uint8Array;
    cek: Uint8Array;
  }): Promise<PortableWrappedCekEnvelope>;

  unwrapCekEnvelope(params: {
    channelId: string;
    epoch: number;
    senderDeviceId: string;
    senderIkSigPub: Uint8Array;
    recipientDeviceId: string;
    recipientDkKemPriv: Uint8Array;
    kemCiphertext: Uint8Array;
    wrappedCek: Uint8Array;
    senderSig: Uint8Array;
  }): Promise<Uint8Array>;

  encryptMessage(params: {
    cek: Uint8Array;
    channelId: string;
    objUuid: string;
    authorId: string;
    epoch: number;
    plaintext: Uint8Array;
    replyToId?: string | null;
    nonce?: Uint8Array;
  }): Promise<PortableEncryptedMessage>;

  decryptMessage(params: {
    cek: Uint8Array;
    channelId: string;
    objUuid: string;
    authorId: string;
    epoch: number;
    nonce: Uint8Array;
    ciphertext: Uint8Array;
    replyToId?: string | null;
  }): Promise<Uint8Array>;

  signMessage(
    ikSigPriv: Uint8Array,
    aad: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
  ): Promise<Uint8Array>;

  verifyMessageSignature(
    ikSigPub: Uint8Array,
    aad: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;

  batchVerifyMessageSignatures?(
    items: Array<{
      ikSigPub: Uint8Array;
      aad: Uint8Array;
      nonce: Uint8Array;
      ciphertext: Uint8Array;
      signature: Uint8Array;
    }>,
  ): Promise<boolean[]>;

  batchDecryptMessages?(
    items: Array<{
      cek: Uint8Array;
      channelId: string;
      objUuid: string;
      authorId: string;
      epoch: number;
      nonce: Uint8Array;
      ciphertext: Uint8Array;
      replyToId?: string | null;
    }>,
  ): Promise<Array<{ ok: true; plaintext: Uint8Array } | { ok: false; error: string }>>;

  deriveMek(cek: Uint8Array, channelId: string, epoch: number): Promise<Uint8Array>;

  encryptAttachmentBlob(params: {
    plaintext: Uint8Array;
    channelId: string;
    attachmentId: string;
    isPreview?: boolean;
    fileKey?: Uint8Array;
    nonce?: Uint8Array;
    pad?: boolean;
    maxPlaintextBytes?: number;
  }): Promise<PortableEncryptedAttachment>;

  decryptAttachmentBlob(params: {
    ciphertext: Uint8Array;
    channelId: string;
    attachmentId: string;
    fileKey: Uint8Array;
    nonce: Uint8Array;
    isPreview?: boolean;
    expectedSha384Hex?: string;
    padV?: number;
    maxPlaintextBytes?: number;
  }): Promise<Uint8Array>;

  encryptP2pSignal(params: {
    cek: Uint8Array;
    dmId: string;
    transferId: string;
    senderUserId: string;
    epoch: number;
    plaintext: Uint8Array;
    senderIkSigPriv: Uint8Array;
    nonce?: Uint8Array;
  }): Promise<PortableEncryptedP2pSignal>;

  decryptP2pSignal(params: {
    cek: Uint8Array;
    dmId: string;
    transferId: string;
    senderUserId: string;
    epoch: number;
    nonce: Uint8Array;
    ciphertext: Uint8Array;
    senderSig: Uint8Array;
    senderIkSigPub: Uint8Array;
  }): Promise<Uint8Array>;

  wrapVault(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  unwrapVault(key: Uint8Array, blob: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  encryptDeviceLabel(key: Uint8Array, deviceId: string, label: string): Promise<Uint8Array>;
  decryptDeviceLabel(key: Uint8Array, deviceId: string, blob: Uint8Array): Promise<string>;

  encodeP2pChunk(params: {
    transferId: string;
    fileKey: Uint8Array;
    chunkIndex: number;
    plaintext: Uint8Array;
    isFinal: boolean;
    nonce?: Uint8Array;
  }): Promise<Uint8Array>;

  decodeP2pChunk(params: {
    transferId: string;
    fileKey: Uint8Array;
    expectedChunkIndex: number;
    frame: Uint8Array;
  }): Promise<{ plaintext: Uint8Array; isFinal: boolean }>;
}

export class CampfireClientError extends Error {
  status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "CampfireClientError";
    if (status !== undefined) this.status = status;
  }
}

export class MfaRequiredError extends CampfireClientError {
  readonly mfaRequired = true;
  override readonly status = 401;

  constructor(message = "Multi-factor authentication code required") {
    super(message, 401);
    this.name = "MfaRequiredError";
  }
}

export class TofuKeyMismatchError extends CampfireClientError {
  constructor(message: string) {
    super(message);
    this.name = "TofuKeyMismatchError";
  }
}

export class MissingChannelKeyError extends CampfireClientError {
  constructor(message: string) {
    super(message);
    this.name = "MissingChannelKeyError";
  }
}

/** Exact aliases so `instanceof` passes for both canonical and portable error names. */
export const PortableClientError = CampfireClientError;
export type PortableClientError = CampfireClientError;
export const PortableMfaRequiredError = MfaRequiredError;
export type PortableMfaRequiredError = MfaRequiredError;
export const PortableTofuMismatchError = TofuKeyMismatchError;
export type PortableTofuMismatchError = TofuKeyMismatchError;
export const PortableMissingKeyError = MissingChannelKeyError;
export type PortableMissingKeyError = MissingChannelKeyError;

export interface PinStorage {
  load(): Promise<Record<string, string>> | Record<string, string>;
  save(pins: Record<string, string>): Promise<void> | void;
  /** Optional monotonically increasing version counter to detect external mutations. */
  version?(): number;
}

export class MemoryPinStorage implements PinStorage {
  private data: Record<string, string> = {};

  load(): Record<string, string> {
    return { ...this.data };
  }

  save(pins: Record<string, string>): void {
    this.data = { ...pins };
  }
}

const LEGACY_SERVER_PIN_KEY = "server:identity";

export function normalizeServerPinKey(baseUrl?: string | null): string {
  const cleaned = String(baseUrl ?? "").trim().replace(/\/+$/, "").toLowerCase();
  return cleaned ? `server:${cleaned}` : LEGACY_SERVER_PIN_KEY;
}

export class PortableTofuPinStore {
  private readonly storage: PinStorage;
  private readonly crypto: CampfireCryptoProvider;
  private pins: Record<string, string> = {};
  private loaded = false;
  private loadedVersion: number | undefined = undefined;
  private batchDepth = 0;
  private dirty = false;

  constructor(cryptoProvider: CampfireCryptoProvider, storage?: PinStorage) {
    this.crypto = cryptoProvider;
    this.storage = storage ?? new MemoryPinStorage();
  }

  /** Mark cached pins stale so the next operation reloads from backing `PinStorage`. */
  markDirty(): void {
    this.loaded = false;
    this.loadedVersion = undefined;
  }

  /** Replace cached pins directly from a trusted live pin map. */
  syncFrom(pins: Record<string, string>): void {
    this.pins = { ...pins };
    this.loaded = true;
    this.loadedVersion = this.storage.version?.();
  }

  private async persistPins(): Promise<void> {
    const res = this.storage.save({ ...this.pins });
    if (res && typeof (res as Promise<void>).then === "function") {
      await res;
    } else {
      this.loadedVersion = this.storage.version?.();
    }
  }

  async ensureLoaded(): Promise<void> {
    const currentVersion = this.storage.version?.();
    if (this.loaded && (currentVersion === undefined || currentVersion === this.loadedVersion)) {
      return;
    }
    if (this.batchDepth > 0 && this.dirty) {
      return;
    }
    const loaded = await this.storage.load();
    this.pins = { ...(loaded ?? {}) };
    this.loaded = true;
    this.loadedVersion = currentVersion;
  }

  async runInBatchAsync<T>(fn: () => Promise<T>): Promise<T> {
    await this.ensureLoaded();
    this.batchDepth += 1;
    try {
      return await fn();
    } finally {
      this.batchDepth -= 1;
      if (this.batchDepth === 0 && this.dirty) {
        this.dirty = false;
        await this.persistPins();
      }
    }
  }

  async get(keyId: string): Promise<string | undefined> {
    await this.ensureLoaded();
    return this.pins[keyId];
  }

  async forgetPin(keyId: string): Promise<boolean> {
    await this.ensureLoaded();
    const existed = keyId in this.pins;
    if (existed) {
      delete this.pins[keyId];
      if (this.batchDepth > 0) {
        this.dirty = true;
      } else {
        await this.persistPins();
      }
    }
    return existed;
  }

  async repinKey(keyId: string, fingerprintSha384: string): Promise<void> {
    await this.ensureLoaded();
    this.pins[keyId] = fingerprintSha384.trim().toLowerCase();
    if (this.batchDepth > 0) {
      this.dirty = true;
    } else {
      await this.persistPins();
    }
  }

  async verifyAndPin(keyId: string, fingerprintSha384: string): Promise<void> {
    await this.ensureLoaded();
    const norm = fingerprintSha384.trim().toLowerCase();
    const existing = this.pins[keyId];
    if (existing !== undefined) {
      if (!constantTimeEqual(utf8Encode(existing), utf8Encode(norm))) {
        throw new PortableTofuMismatchError(
          `TOFU key mismatch for ${keyId}: expected ${existing.slice(0, 16)}..., got ${norm.slice(0, 16)}...`,
        );
      }
      return;
    }
    this.pins[keyId] = norm;
    if (this.batchDepth > 0) {
      this.dirty = true;
    } else {
      await this.persistPins();
    }
  }

  async verifyDeviceKey(device: DeviceKey): Promise<void> {
    if (device.ik_sig_pub.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new PortableTofuMismatchError(
        `Invalid ik_sig_pub length for ${device.device_id}: ${device.ik_sig_pub.byteLength}`,
      );
    }
    if (device.dk_kem_pub.byteLength !== HYBRID_KEM_PUB_LEN) {
      throw new PortableTofuMismatchError(
        `Invalid dk_kem_pub length for ${device.device_id}: ${device.dk_kem_pub.byteLength}`,
      );
    }
    const computedFp = hexEncode(await this.crypto.sigFingerprintSha384(device.ik_sig_pub));
    if (
      !constantTimeEqual(
        utf8Encode(computedFp),
        utf8Encode(device.fingerprint_sha384.trim().toLowerCase()),
      )
    ) {
      throw new PortableTofuMismatchError(
        `SHA-384 fingerprint mismatch for device ${device.device_id}`,
      );
    }
    const ok = await this.crypto.verifyDeviceSelfSig(
      device.ik_sig_pub,
      device.device_id,
      device.dk_kem_pub,
      device.device_self_sig,
    );
    if (!ok) {
      throw new PortableTofuMismatchError(
        `Invalid device_self_sig for device ${device.device_id}`,
      );
    }
    await this.verifyAndPin(`device:${device.device_id.toLowerCase()}`, computedFp);
  }

  async verifyServerInfo(info: ServerInfo, baseUrl?: string | null): Promise<void> {
    await this.ensureLoaded();
    if (info.pqc_suite_version !== PQC_SUITE_VERSION) {
      throw new CampfireClientError(`Unsupported pqc_suite_version: ${info.pqc_suite_version}`);
    }
    let rawPub: Uint8Array;
    try {
      rawPub = b64Decode(info.server_sig_public_key);
    } catch {
      throw new TofuKeyMismatchError("Invalid base64 encoding for server_sig_public_key");
    }
    if (rawPub.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new TofuKeyMismatchError(
        `Invalid server_sig_public_key length: expected ${HYBRID_SIG_PUB_LEN}, got ${rawPub.byteLength}`,
      );
    }
    const computedFp = hexEncode(await this.crypto.sigFingerprintSha384(rawPub));
    const claimedFp = info.server_sig_fingerprint_sha384.trim().toLowerCase();
    if (!constantTimeEqual(utf8Encode(computedFp), utf8Encode(claimedFp))) {
      throw new TofuKeyMismatchError("Server SHA-384 fingerprint mismatch");
    }
    const keyId = normalizeServerPinKey(baseUrl);
    if (
      keyId !== LEGACY_SERVER_PIN_KEY &&
      !(keyId in this.pins) &&
      LEGACY_SERVER_PIN_KEY in this.pins
    ) {
      const legacy = this.pins[LEGACY_SERVER_PIN_KEY]!;
      if (!constantTimeEqual(utf8Encode(legacy.trim().toLowerCase()), utf8Encode(computedFp))) {
        throw new TofuKeyMismatchError(
          `TOFU fingerprint mismatch for ${LEGACY_SERVER_PIN_KEY}: pinned=${legacy.slice(0, 12)}... got=${computedFp.slice(0, 12)}...`,
        );
      }
      delete this.pins[LEGACY_SERVER_PIN_KEY];
      this.pins[keyId] = computedFp;
      if (this.batchDepth > 0) {
        this.dirty = true;
      } else {
        await this.persistPins();
      }
      return;
    }
    await this.verifyAndPin(keyId, computedFp);
  }
}

export interface WsLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open" | "message" | "close" | "error", listener: (ev: any) => void): void;
}

export type WsFactory = (url: string) => WsLike;

export const WS_STATE_OPEN = 1;
