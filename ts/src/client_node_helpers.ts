/**
 * Zero-dependency Campfire REST & WebSocket client (Node 24+ native fetch/WebSocket).
 *
 * Security invariants:
 * - Verifies `device_self_sig`, SHA-384 fingerprint, and TOFU pins BEFORE wrapping CEKs.
 * - Rejects query-string tokens on WebSocket URLs (`first-frame {"type":"auth","token":"..."}` only).
 * - Never logs tokens, passwords, private keys, or message plaintext.
 *
 * Apache-2.0 License.
 */

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

import * as crypto from "./crypto.ts";
import {
  buildEmbedEnvelope,
  buildTextEnvelope,
  buildToyEventEnvelope,
  encodeEnvelope,
  parseActivityStatus,
  parseBardState,
  parseBoothKeyEnvelope,
  parseBoothState,
  parseChannelTracesResponse,
  parseCoWatchState,
  parseHearthSpark,
  parseHearthStatus,
  parseHearthTrace,
  parseMediaSyncSnapshot,
  parseMessageEnvelope,
  parseBridgeBadge,
  parseNotificationPreferences,
  parsePartyState,
  parsePartyWhisperEnvelope,
  parsePortalBinding,
  parsePushSubscription,
  parseContactCard,
  parseTablePrivateSlice,
  parseTableSession,
  parseTableSliceEnvelopeItem,
  parseTableStateEnvelope,
  parseUploadTableSlicesResponse,
  parseVisitKeyEnvelope,
  resolveArchivedOrigin,
  resolveBridgedAuthor,
  validateBridgedAuthor,
  validatePortalId,
  MAX_TABLE_SLICES_PER_BATCH,
  VALID_ACTIVITY_VISIBILITIES,
  VALID_BARD_SOURCE_KINDS,
  VALID_BARD_TRANSPORT_ACTIONS,
  VALID_COWATCH_HANDOFF_ACTIONS,
  VALID_COWATCH_TRANSPORT_ACTIONS,
  VALID_FEDERATION_ACCESS_VALUES,
  VALID_POSTURES,
  VALID_PRESENCE_STATES,
  VALID_PUSH_TRANSPORTS,
  VALID_REACHABILITY_TIERS,
  VALID_TABLE_ENVELOPE_KINDS,
  VALID_TABLE_SEAT_ACTIONS,
  VALID_TRACE_KINDS,
  type ActivityStatus,
  type ActivityVisibility,
  type ArchivedOrigin,
  type ArchiveSource,
  type AvatarResult,
  type BardSourceKind,
  type BardState,
  type BardTransportAction,
  type BoothKeyEnvelope,
  type BoothState,
  type BridgeBadge,
  type BridgedAuthor,
  type Channel,
  type ChannelTracesResponse,
  type ContactCard,
  type CoWatchHandoffAction,
  type CoWatchState,
  type CoWatchTransportAction,
  type CreateChannelOptions,
  type CustomEmoji,
  type CommandSpec,
  type DecryptedMessage,
  type DeviceKey,
  type DirectoryCardEntry,
  type DirectoryResponse,
  type DmCallAcceptResult,
  type DmCallActionResult,
  type DmCallJoinResult,
  type DmCallState,
  type DmCallType,
  type DmParticipant,
  type DmThread,
  type Embed,
  type FederatedCallJoinInfo,
  type FederationAccess,
  type FederationPeer,
  type FriendEntry,
  type GuestChannelEnterResponse,
  type GuestChannelLeaveResponse,
  type GuestExchangeResponse,
  type GuestPassportResponse,
  type HearthSpark,
  type HearthStatus,
  type HearthTrace,
  type IceServerConfig,
  type ImportBatchResponse,
  type ImportMessageItem,
  type ListMessagesOptions,
  type LitChannel,
  type MediaSyncSnapshot,
  type MessageEnvelope,
  type MessageHistoryPage,
  type NexusDirectoryResponse,
  type NexusEdge,
  type NotificationPreferences,
  type PartyState,
  type PartyWhisperEnvelope,
  type PortalBinding,
  type PresencePosture,
  type PresenceStatus,
  type PushSubscription,
  type PushTransport,
  type ReachabilityTier,
  type ReadState,
  type ServerCard,
  type ServerInfo,
  type TableEnvelopeKind,
  type TablePrivateSlice,
  type TableSeatAction,
  type TableSession,
  type VisitKeyEnvelope,
  type TableSliceEnvelopeItem,
  type TableStateEnvelope,
  type ToyEvent,
  type TraceKind,
  type UndecryptableMessageEntry,
  type UndecryptableMessageReason,
  type UpdateChannelOptions,
  type UploadTableSlicesResponse,
  type UserDirectoryEntry,
  type UserDirectoryPage,
  type VerifiedServerCard,
  type WellKnownServerInfo,
} from "./models.ts";
import {
  CampfireClientError,
  MfaRequiredError,
  MissingChannelKeyError,
  PortableClientError,
  PortableMfaRequiredError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  PortableTofuPinStore,
  TofuKeyMismatchError,
  type CampfireCryptoProvider,
  type PinStorage,
} from "./provider.ts";
import {
  CampfirePortableClient,
  CEK_ENVELOPE_UPLOAD_BATCH_SIZE,
  DEFAULT_MAX_CEK_CACHE_SIZE,
  DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
  DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
  MAX_ATTACHMENT_DOWNLOAD_BYTES,
  MAX_ATTACHMENT_PREVIEW_BYTES,
  MAX_CHANNEL_KEYS_RESPONSE_BYTES,
  MAX_CUSTOM_ROOM_BLOB_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_JUKEBOX_BLOB_BYTES,
  MAX_SERVER_ICON_BYTES,
  MAX_TRACE_BLOB_BYTES,
  MAX_WS_FRAME_BYTES,
  UPLOAD_MAX_RETRIES,
  type CacheEvictionStats,
} from "./portable_client.ts";
import {
  MAX_RETRY_AFTER_SECONDS,
  RETRY_BACKOFF_BASE_SECONDS,
  lruGet,
  lruSet,
  normalizeHostname,
  parseRetryAfterMs,
  validateNexusRelayUrl,
  validatePositiveInt,
  validateWellKnownInfo,
} from "./portable_transport.ts";

export {
  CampfireClientError,
  MfaRequiredError,
  MissingChannelKeyError,
  PortableClientError,
  PortableMfaRequiredError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  TofuKeyMismatchError,
  CEK_ENVELOPE_UPLOAD_BATCH_SIZE,
  DEFAULT_MAX_CEK_CACHE_SIZE,
  DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
  DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
  MAX_ATTACHMENT_DOWNLOAD_BYTES,
  MAX_ATTACHMENT_PREVIEW_BYTES,
  MAX_CHANNEL_KEYS_RESPONSE_BYTES,
  MAX_CUSTOM_ROOM_BLOB_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_JUKEBOX_BLOB_BYTES,
  MAX_RETRY_AFTER_SECONDS,
  MAX_SERVER_ICON_BYTES,
  MAX_TRACE_BLOB_BYTES,
  MAX_WS_FRAME_BYTES,
  RETRY_BACKOFF_BASE_SECONDS,
  UPLOAD_MAX_RETRIES,
  type CacheEvictionStats,
};

const FORBIDDEN_WS_QUERY_PARAMS = new Set(["token", "access_token", "jwt", "auth"]);
const LEGACY_SERVER_PIN_KEY = "server:identity";


export function normalizeServerPinKey(baseUrl?: string): string {
  if (!baseUrl) return LEGACY_SERVER_PIN_KEY;
  const cleaned = baseUrl.trim().replace(/\/+$/, "").toLowerCase();
  if (!cleaned) return LEGACY_SERVER_PIN_KEY;
  return `server:${cleaned}`;
}

export async function readResponseBytesCapped(
  resp: Response,
  maxBytes = MAX_HTTP_RESPONSE_BYTES,
): Promise<Buffer> {
  const rawLen = resp.headers.get("content-length");
  if (rawLen !== null) {
    const declared = Number(rawLen.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      if (resp.body) {
        await resp.body.cancel().catch(() => {});
      }
      throw new CampfireClientError(
        `HTTP response exceeds maximum allowed size of ${maxBytes} bytes`,
      );
    }
  }
  if (resp.body) {
    const reader = resp.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new CampfireClientError(
              `HTTP response exceeds maximum allowed size of ${maxBytes} bytes`,
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, total);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new CampfireClientError(
      `HTTP response exceeds maximum allowed size of ${maxBytes} bytes`,
    );
  }
  return buf;
}

export async function readResponseTextCapped(
  resp: Response,
  maxBytes = MAX_HTTP_RESPONSE_BYTES,
): Promise<string> {
  return (await readResponseBytesCapped(resp, maxBytes)).toString("utf8");
}

/** Create a `CampfireCryptoProvider` backed by Node 24+ native OpenSSL (`./crypto.ts`). */
export function createNodeCryptoProvider(): CampfireCryptoProvider {
  return {
    async randomBytes(length) {
      return new Uint8Array(randomBytes(length));
    },
    async sha256(data) {
      return new Uint8Array(createHash("sha256").update(data).digest());
    },
    async sha384(data) {
      return new Uint8Array(createHash("sha384").update(data).digest());
    },
    async aeadEncrypt(key, nonce, plaintext, aad) {
      return crypto.aeadEncrypt(key, nonce, plaintext, aad ?? new Uint8Array(0));
    },
    async aeadDecrypt(key, nonce, ciphertext, aad) {
      return crypto.aeadDecrypt(key, nonce, ciphertext, aad ?? new Uint8Array(0));
    },
    async sigKeygen() {
      return crypto.sigKeygen();
    },
    async sigPublicFromPrivate(ikSigPriv) {
      return crypto.sigPublicFromPrivate(ikSigPriv);
    },
    async kemKeygen() {
      return crypto.kemKeygen();
    },
    async kemPublicFromPrivate(dkKemPriv) {
      return crypto.kemPublicFromPrivate(dkKemPriv);
    },
    async kemEncapsulate(dkKemPub) {
      const res = crypto.kemEncapsulate(dkKemPub);
      return { ciphertext: res.ciphertext, sharedSecret: res.sharedSecret };
    },
    async kemDecapsulate(dkKemPriv, kemCiphertext, dkKemPub) {
      return crypto.kemDecapsulate(dkKemPriv, kemCiphertext, dkKemPub);
    },
    async hybridSign(ikSigPriv, domain, message) {
      return crypto.sigSign(ikSigPriv, message, domain);
    },
    async hybridVerify(ikSigPub, domain, message, signature) {
      return crypto.sigVerify(ikSigPub, message, signature, domain);
    },
    async sigFingerprintSha384(ikSigPub) {
      return crypto.sigFingerprintSha384(ikSigPub);
    },
    async derivePasswordKeys(password, salt, params) {
      return crypto.derivePasswordKeysAsync(password, salt, {
        memoryKib: params?.memoryKib,
        timeCost: params?.timeCost,
        parallelism: params?.parallelism,
      });
    },
    async deriveRecoveryKeys(recoveryKey, salt, params) {
      return crypto.deriveRecoveryKeysAsync(recoveryKey, salt, {
        memoryKib: params?.memoryKib,
        timeCost: params?.timeCost,
        parallelism: params?.parallelism,
      });
    },
    async signDeviceSelfSig(ikSigPriv, deviceId, ikSigPub, dkKemPub) {
      return crypto.signDeviceSelfSig(ikSigPriv, deviceId, ikSigPub, dkKemPub);
    },
    async verifyDeviceSelfSig(ikSigPub, deviceId, dkKemPub, signature) {
      return crypto.verifyDeviceSelfSig(deviceId, ikSigPub, dkKemPub, signature);
    },
    async wrapCekEnvelope(params) {
      return crypto.wrapCekEnvelope(params);
    },
    async unwrapCekEnvelope(params) {
      return crypto.unwrapCekEnvelope(params);
    },
    async encryptMessage(params) {
      return crypto.encryptMessage({
        cek: params.cek,
        channelId: params.channelId,
        objUuid: params.objUuid,
        authorId: params.authorId,
        epoch: params.epoch,
        plaintext: params.plaintext,
        replyToId: params.replyToId ?? null,
        nonce: params.nonce,
      });
    },
    async decryptMessage(params) {
      return crypto.decryptMessage({
        cek: params.cek,
        channelId: params.channelId,
        objUuid: params.objUuid,
        authorId: params.authorId,
        epoch: params.epoch,
        nonce: params.nonce,
        ciphertext: params.ciphertext,
        replyToId: params.replyToId ?? null,
      });
    },
    async signMessage(ikSigPriv, aad, nonce, ciphertext) {
      return crypto.signMessage(ikSigPriv, aad, nonce, ciphertext);
    },
    async verifyMessageSignature(ikSigPub, aad, nonce, ciphertext, signature) {
      return crypto.verifyMessageSig(ikSigPub, aad, nonce, ciphertext, signature);
    },
    async deriveMek(cek, channelId, epoch) {
      return crypto.deriveMek(cek, channelId, epoch);
    },
    async encryptAttachmentBlob(params) {
      const res = crypto.encryptAttachmentBlob({
        plaintext: params.plaintext,
        channelId: params.channelId,
        attachmentId: params.attachmentId,
        isPreview: params.isPreview,
        fileKey: params.fileKey,
        nonce: params.nonce,
        pad: params.pad,
        maxPlaintextBytes: params.maxPlaintextBytes,
      });
      return {
        fileKey: res.fileKey,
        nonce: res.nonce,
        ciphertext: res.ciphertext,
        sha384Hex: res.sha384,
        padV: res.padV,
      };
    },
    async decryptAttachmentBlob(params) {
      return crypto.decryptAttachmentBlob({
        ciphertext: params.ciphertext,
        channelId: params.channelId,
        attachmentId: params.attachmentId,
        fileKey: params.fileKey,
        nonce: params.nonce,
        isPreview: params.isPreview,
        expectedSha384: params.expectedSha384Hex,
        padV: params.padV,
        maxPlaintextBytes: params.maxPlaintextBytes,
      });
    },
    async encryptP2pSignal(params) {
      return crypto.encryptP2pSignal(params);
    },
    async decryptP2pSignal(params) {
      return crypto.decryptP2pSignal(params);
    },
    async wrapVault(key, plaintext, aad) {
      return crypto.VaultManager.wrapVault(key, plaintext, aad);
    },
    async unwrapVault(key, blob, aad) {
      return crypto.VaultManager.unwrapVault(key, blob, aad);
    },
    async encryptDeviceLabel(key, deviceId, label) {
      return crypto.VaultManager.encryptDeviceLabel(key, deviceId, label);
    },
    async decryptDeviceLabel(key, deviceId, blob) {
      return crypto.VaultManager.decryptDeviceLabel(key, deviceId, blob);
    },
    async encodeP2pChunk(params) {
      return crypto.encryptP2pChunk({
        fileKey: params.fileKey,
        transferId: params.transferId,
        chunkIndex: params.chunkIndex,
        plaintextChunk: params.plaintext,
        isFinal: params.isFinal,
        nonce: params.nonce,
      });
    },
    async decodeP2pChunk(params) {
      const res = crypto.decryptP2pChunk({
        fileKey: params.fileKey,
        transferId: params.transferId,
        frame: params.frame,
        expectedIndex: params.expectedChunkIndex,
      });
      return {
        plaintext: res.plaintext,
        isFinal: res.flags === crypto.P2P_FLAG_FINAL,
      };
    },
  };
}

export function validateWsUrl(wsUrl: string): string {
  const parsed = new URL(wsUrl);
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error(`WebSocket URL must use ws:// or wss://, got ${parsed.protocol}`);
  }
  for (const key of parsed.searchParams.keys()) {
    if (FORBIDDEN_WS_QUERY_PARAMS.has(key.toLowerCase())) {
      throw new Error(
        `Query-string token '${key}' is forbidden on WebSocket URLs; use first-frame auth only`,
      );
    }
  }
  return wsUrl;
}

export function httpToWsUrl(baseUrl: string): string {
  const parsed = new URL(baseUrl);
  const scheme = parsed.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${parsed.host}/api/v1/ws`;
}

export class TofuPinStore {
  private readonly path: string | null;
  private readonly pins: Record<string, string> = {};
  private batchDepth = 0;
  private dirty = false;
  private version = 0;

  constructor(path?: string | null) {
    this.path = path ?? null;
    if (this.path && existsSync(this.path)) {
      const loaded = JSON.parse(readFileSync(this.path, "utf8")) as Record<string, string>;
      for (const [k, v] of Object.entries(loaded)) {
        this.pins[k] = String(v);
      }
    }
  }

  async loadAsync(): Promise<void> {
    if (!this.path) return;
    let raw: string;
    try {
      raw = await readFile(this.path, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      throw err;
    }
    const loaded = JSON.parse(raw) as Record<string, string>;
    for (const [k, v] of Object.entries(loaded)) {
      this.pins[k] = String(v);
    }
    this.version += 1;
  }

  async saveAsync(): Promise<void> {
    this.dirty = false;
    if (!this.path) return;
    await mkdir(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    await writeFile(tmp, JSON.stringify(this.pins, null, 2), { encoding: "utf8", mode: 0o600 });
    try {
      await chmod(tmp, 0o600);
    } catch {
      // ignore on non-POSIX filesystems
    }
    await rename(tmp, this.path);
  }

  runInBatch<T>(fn: () => T): T {
    this.batchDepth += 1;
    try {
      return fn();
    } finally {
      this.batchDepth -= 1;
      if (this.batchDepth === 0 && this.dirty) {
        this.save();
      }
    }
  }

  async runInBatchAsync<T>(fn: () => Promise<T>): Promise<T> {
    this.batchDepth += 1;
    try {
      return await fn();
    } finally {
      this.batchDepth -= 1;
      if (this.batchDepth === 0 && this.dirty) {
        await this.saveAsync();
      }
    }
  }

  get(keyId: string): string | undefined {
    return this.pins[keyId];
  }

  verifyAndPin(keyId: string, fingerprintSha384: string): void {
    const normalized = fingerprintSha384.toLowerCase();
    const existing = this.pins[keyId];
    if (!existing) {
      this.pins[keyId] = normalized;
      this.version += 1;
      this.dirty = true;
      if (this.batchDepth === 0) {
        this.save();
      }
      return;
    }
    if (existing !== normalized) {
      throw new TofuKeyMismatchError(
        `TOFU fingerprint mismatch for ${keyId}: pinned=${existing.slice(0, 12)}... got=${normalized.slice(0, 12)}...`,
      );
    }
  }

  verifyDeviceKey(device: DeviceKey): void {
    const computed = crypto.sigFingerprintSha384(device.ik_sig_pub).toString("hex");
    if (computed !== device.fingerprint_sha384.toLowerCase()) {
      throw new TofuKeyMismatchError(
        `Device ${device.device_id} fingerprint does not match ik_sig_pub`,
      );
    }
    if (
      !crypto.verifyDeviceSelfSig(
        device.device_id,
        device.ik_sig_pub,
        device.dk_kem_pub,
        device.device_self_sig,
      )
    ) {
      throw new TofuKeyMismatchError(
        `Device ${device.device_id} failed hybrid Ed25519+ML-DSA-65 device_self_sig`,
      );
    }
    this.verifyAndPin(`device:${device.device_id.toLowerCase()}`, computed);
  }

  /**
   * Verify server signature key, SHA-384 fingerprint, and scoped TOFU pin.
   * Pins are scoped by `server:<normalized_base_url>` when `baseUrl` is provided.
   * If only a legacy unscoped `server:identity` pin exists, it is verified and
   * migrated to the scoped key on match.
   */
  verifyServerInfo(info: ServerInfo, baseUrl?: string): void {
    if (info.pqc_suite_version !== crypto.PQC_SUITE_VERSION) {
      throw new CampfireClientError(`Unsupported pqc_suite_version: ${info.pqc_suite_version}`);
    }
    const raw = crypto.b64Decode(info.server_sig_public_key);
    const computed = crypto.sigFingerprintSha384(raw).toString("hex");
    if (computed !== info.server_sig_fingerprint_sha384.toLowerCase()) {
      throw new TofuKeyMismatchError("Server fingerprint mismatch");
    }
    const pinKey = normalizeServerPinKey(baseUrl);
    if (
      pinKey !== LEGACY_SERVER_PIN_KEY &&
      !(pinKey in this.pins) &&
      LEGACY_SERVER_PIN_KEY in this.pins
    ) {
      const legacy = this.pins[LEGACY_SERVER_PIN_KEY]!;
      if (legacy !== computed) {
        throw new TofuKeyMismatchError(
          `TOFU fingerprint mismatch for ${LEGACY_SERVER_PIN_KEY}: pinned=${legacy.slice(0, 12)}... got=${computed.slice(0, 12)}...`,
        );
      }
      delete this.pins[LEGACY_SERVER_PIN_KEY];
      this.pins[pinKey] = computed;
      this.version += 1;
      this.dirty = true;
      if (this.batchDepth === 0) {
        this.save();
      }
      return;
    }
    this.verifyAndPin(pinKey, computed);
  }

  forgetPin(keyId: string): boolean {
    const existed = keyId in this.pins;
    if (existed) {
      delete this.pins[keyId];
      this.version += 1;
      this.dirty = true;
      if (this.batchDepth === 0) {
        this.save();
      }
    }
    return existed;
  }

  repinKey(keyId: string, fingerprintSha384: string): void {
    this.pins[keyId] = fingerprintSha384.trim().toLowerCase();
    this.version += 1;
    this.dirty = true;
    if (this.batchDepth === 0) {
      this.save();
    }
  }

  /** Monotonically increasing counter bumped on every pin mutation. */
  getVersion(): number {
    return this.version;
  }

  /** Expose a `PinStorage` adapter backed directly by this store's pin map. */
  toPortablePinStorage(): PinStorage {
    return {
      load: () => ({ ...this.pins }),
      save: (nextPins) => {
        for (const k of Object.keys(this.pins)) {
          if (!(k in nextPins)) delete this.pins[k];
        }
        for (const [k, v] of Object.entries(nextPins)) {
          this.pins[k] = String(v);
        }
        this.version += 1;
        this.dirty = true;
        if (this.batchDepth === 0) {
          this.save();
        }
      },
      version: () => this.version,
    };
  }

  private save(): void {
    this.dirty = false;
    if (!this.path) return;
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.pins, null, 2), "utf8");
    try {
      chmodSync(tmp, 0o600);
    } catch {
      // ignore on non-POSIX filesystems
    }
    renameSync(tmp, this.path);
  }
}

export interface BotKeyBundle {
  sigKeypair: crypto.HybridSigKeypair;
  kemKeypair: crypto.HybridKemKeypair;
  deviceId?: string;
}

export function loadOrGenerateBotKeys(path: string, deviceId?: string): BotKeyBundle {
  if (existsSync(path)) {
    const data = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
    const sigPriv = crypto.b64Decode(String(data.ik_sig_priv_b64));
    const kemPriv = crypto.b64Decode(String(data.dk_kem_priv_b64));
    const storedDev = typeof data.device_id === "string" ? data.device_id : undefined;
    return {
      sigKeypair: {
        publicKey: crypto.sigPublicFromPrivate(sigPriv),
        privateKey: sigPriv,
      },
      kemKeypair: {
        publicKey: crypto.kemPublicFromPrivate(kemPriv),
        privateKey: kemPriv,
      },
      deviceId: deviceId ?? storedDev,
    };
  }
  const sigKeypair = crypto.sigKeygen();
  const kemKeypair = crypto.kemKeygen();
  const payload: Record<string, string> = {
    pqc_suite_version: crypto.PQC_SUITE_VERSION,
    ik_sig_pub_b64: crypto.b64Encode(sigKeypair.publicKey),
    ik_sig_priv_b64: crypto.b64Encode(sigKeypair.privateKey),
    dk_kem_pub_b64: crypto.b64Encode(kemKeypair.publicKey),
    dk_kem_priv_b64: crypto.b64Encode(kemKeypair.privateKey),
  };
  if (deviceId) payload.device_id = deviceId;
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, JSON.stringify(payload, null, 2), { encoding: "utf8", mode: 0o600 });
  try {
    chmodSync(tmp, 0o600);
  } catch {
    // ignore on non-POSIX filesystems
  }
  renameSync(tmp, path);
  return { sigKeypair, kemKeypair, deviceId };
}

export async function loadOrCreateDeviceIdentityAsync(
  path: string,
  deviceId?: string,
): Promise<BotKeyBundle> {
  try {
    const raw = await readFile(path, "utf8");
    const data = JSON.parse(raw) as Record<string, unknown>;
    const sigPriv = crypto.b64Decode(String(data.ik_sig_priv_b64));
    const kemPriv = crypto.b64Decode(String(data.dk_kem_priv_b64));
    const storedDev = typeof data.device_id === "string" ? data.device_id : undefined;
    return {
      sigKeypair: {
        publicKey: crypto.sigPublicFromPrivate(sigPriv),
        privateKey: sigPriv,
      },
      kemKeypair: {
        publicKey: crypto.kemPublicFromPrivate(kemPriv),
        privateKey: kemPriv,
      },
      deviceId: deviceId ?? storedDev,
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  const sigKeypair = crypto.sigKeygen();
  const kemKeypair = crypto.kemKeygen();
  const payload: Record<string, string> = {
    pqc_suite_version: crypto.PQC_SUITE_VERSION,
    ik_sig_pub_b64: crypto.b64Encode(sigKeypair.publicKey),
    ik_sig_priv_b64: crypto.b64Encode(sigKeypair.privateKey),
    dk_kem_pub_b64: crypto.b64Encode(kemKeypair.publicKey),
    dk_kem_priv_b64: crypto.b64Encode(kemKeypair.privateKey),
  };
  if (deviceId) payload.device_id = deviceId;
  await mkdir(dirname(path), { recursive: true });
  const tmp = `${path}.tmp`;
  await writeFile(tmp, JSON.stringify(payload, null, 2), { encoding: "utf8", mode: 0o600 });
  try {
    await chmod(tmp, 0o600);
  } catch {
    // ignore on non-POSIX filesystems
  }
  await rename(tmp, path);
  return { sigKeypair, kemKeypair, deviceId };
}

export interface CampfireClientOptions {
  botToken?: string;
  accessToken?: string;
  refreshToken?: string;
  deviceId?: string;
  userId?: string;
  sigKeypair?: crypto.HybridSigKeypair;
  kemKeypair?: crypto.HybridKemKeypair;
  tofuStore?: TofuPinStore;
  fetchImpl?: typeof fetch;
  channelKeyRefreshCooldownMs?: number;
  maxDeviceKeyCacheSize?: number;
  maxCekCacheSize?: number;
  maxChannelFetchTsCacheSize?: number;
}

