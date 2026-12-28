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
import type { CampfireCryptoProvider } from "./provider.ts";

const FORBIDDEN_WS_QUERY_PARAMS = new Set(["token", "access_token", "jwt", "auth"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
const LEGACY_SERVER_PIN_KEY = "server:identity";

export const CEK_ENVELOPE_UPLOAD_BATCH_SIZE = 200;
export const MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB (2_097_152 bytes)
export const MAX_CHANNEL_KEYS_RESPONSE_BYTES = 16 * 1024 * 1024; // 16 MiB for large PQ key dirs
export const MAX_ATTACHMENT_DOWNLOAD_BYTES = 60 * 1024 * 1024; // 60 MiB cap for encrypted attachments
export const MAX_ATTACHMENT_PREVIEW_BYTES = 4 * 1024 * 1024; // 4 MiB cap for encrypted previews
export const MAX_TRACE_BLOB_BYTES = 8 * 1024 * 1024; // 8 MiB cap for encrypted Hearth Trace blobs
export const MAX_WS_FRAME_BYTES = 256 * 1024; // 256 KiB (262_144 bytes)
export const MAX_RETRY_AFTER_SECONDS = 30;
export const RETRY_BACKOFF_BASE_SECONDS = 0.5;
export const UPLOAD_MAX_RETRIES = 4;
export const DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE = 4096;
export const DEFAULT_MAX_CEK_CACHE_SIZE = 2048;
export const DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE = 2048;

const GLOBAL_CEK_ROTATION_REASONS = new Set([
  "device_revoked",
  "ban",
  "member_deleted",
  "identity_reset",
]);

function validatePositiveInt(name: string, value: number): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer >= 1, got ${String(value)}`);
  }
  return value;
}

function normOptStr(value: unknown): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function lruGet<K, V>(map: Map<K, V>, key: K): V | undefined {
  if (!map.has(key)) return undefined;
  const value = map.get(key)!;
  map.delete(key);
  map.set(key, value);
  return value;
}

function lruSet<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

export interface CacheEvictionStats {
  devicesEvicted: number;
  ceksEvicted: number;
  cooldownsCleared: number;
}

function parseRetryAfterMs(headerValue: string | null, attempt: number): number {
  if (headerValue !== null) {
    const raw = headerValue.trim();
    if (raw.length > 0) {
      const parsed = Number(raw);
      if (Number.isFinite(parsed) && parsed >= 0) {
        return Math.min(MAX_RETRY_AFTER_SECONDS, parsed) * 1000;
      }
    }
  }
  return Math.min(MAX_RETRY_AFTER_SECONDS, RETRY_BACKOFF_BASE_SECONDS * 2 ** attempt) * 1000;
}

function normalizeServerPinKey(baseUrl?: string): string {
  if (!baseUrl) return LEGACY_SERVER_PIN_KEY;
  const cleaned = baseUrl.trim().replace(/\/+$/, "").toLowerCase();
  if (!cleaned) return LEGACY_SERVER_PIN_KEY;
  return `server:${cleaned}`;
}

async function readResponseBytesCapped(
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

async function readResponseTextCapped(
  resp: Response,
  maxBytes = MAX_HTTP_RESPONSE_BYTES,
): Promise<string> {
  return (await readResponseBytesCapped(resp, maxBytes)).toString("utf8");
}

function normalizeHostname(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
}

function validateNexusRelayUrl(relayUrl: string): string {
  const cleaned = relayUrl.trim().replace(/\/+$/, "");
  if (!cleaned) {
    throw new CampfireClientError("Nexus relayUrl must not be empty");
  }
  for (let i = 0; i < cleaned.length; i++) {
    const code = cleaned.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || /\s/.test(cleaned[i]!)) {
      throw new CampfireClientError("Nexus relayUrl must not contain whitespace or control chars");
    }
  }
  if (cleaned.includes("#")) {
    throw new CampfireClientError("Nexus relayUrl must not contain fragments");
  }
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new CampfireClientError(`Invalid Nexus relayUrl: ${relayUrl}`);
  }
  const authority = cleaned.split("/")[2] ?? "";
  if (parsed.username || parsed.password || authority.includes("@")) {
    throw new CampfireClientError("Nexus relayUrl must not contain userinfo credentials");
  }
  const host = normalizeHostname(parsed.hostname);
  if (!host) {
    throw new CampfireClientError(`Nexus relayUrl missing hostname: ${relayUrl}`);
  }
  if (parsed.protocol === "http:") {
    if (!LOOPBACK_HOSTS.has(host)) {
      throw new CampfireClientError(
        `Insecure Nexus relayUrl scheme http: for host ${host}; https:// is required outside localhost/loopback`,
      );
    }
  } else if (parsed.protocol !== "https:") {
    throw new CampfireClientError(
      `Unsupported Nexus relayUrl scheme ${parsed.protocol}; https:// is required`,
    );
  }
  return cleaned;
}

function validateWellKnownInfo(
  data: WellKnownServerInfo,
  queriedUrl: string,
  requireFederationEnabled = false,
): WellKnownServerInfo {
  const rawDomain = String(data.domain);
  const domainNorm = normalizeHostname(rawDomain);
  const apiBaseUrl = String(data.api_base_url).trim();
  const federationEnabled = Boolean(data.federation_enabled);

  let parsedApi: URL;
  try {
    parsedApi = new URL(apiBaseUrl);
  } catch {
    throw new CampfireClientError(`Invalid well-known api_base_url: ${JSON.stringify(apiBaseUrl)}`);
  }

  const apiScheme = parsedApi.protocol.toLowerCase();
  const apiHost = normalizeHostname(parsedApi.hostname);
  if (!apiHost) {
    throw new CampfireClientError(
      `Invalid well-known api_base_url (missing hostname): ${JSON.stringify(apiBaseUrl)}`,
    );
  }
  if (apiScheme === "http:") {
    if (!LOOPBACK_HOSTS.has(apiHost)) {
      throw new CampfireClientError(
        `Insecure well-known api_base_url scheme '${apiScheme}' for host '${apiHost}'; https:// is required outside localhost/loopback`,
      );
    }
  } else if (apiScheme !== "https:") {
    throw new CampfireClientError(
      `Unsupported well-known api_base_url scheme '${apiScheme}'; https:// is required`,
    );
  }

  let targetHost = "";
  try {
    targetHost = normalizeHostname(new URL(queriedUrl).hostname);
  } catch {
    targetHost = "";
  }
  if (targetHost && apiHost !== targetHost) {
    throw new CampfireClientError(
      `Well-known api_base_url host '${apiHost}' does not match queried domain '${targetHost}'`,
    );
  }
  if (domainNorm && targetHost && domainNorm !== targetHost) {
    throw new CampfireClientError(
      `Well-known domain '${rawDomain}' does not match queried domain '${targetHost}'`,
    );
  }
  if (requireFederationEnabled && !federationEnabled) {
    throw new CampfireClientError(`Federation is disabled on '${targetHost || domainNorm}'`);
  }

  return {
    domain: rawDomain,
    api_base_url: apiBaseUrl,
    api_version: String(data.api_version),
    pqc_suite_version: String(data.pqc_suite_version),
    server_sig_fingerprint_sha384: String(data.server_sig_fingerprint_sha384),
    federation_enabled: federationEnabled,
  };
}

export class CampfireClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CampfireClientError";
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

export class MfaRequiredError extends CampfireClientError {
  readonly mfaRequired = true;
  readonly status = 401;

  constructor(message = "Multi-factor authentication code required") {
    super(message);
    this.name = "MfaRequiredError";
  }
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
    async kemDecapsulate(dkKemPriv, kemCiphertext) {
      return crypto.kemDecapsulate(dkKemPriv, kemCiphertext);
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

function httpToWsUrl(baseUrl: string): string {
  const parsed = new URL(baseUrl);
  const scheme = parsed.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${parsed.host}/api/v1/ws`;
}

export class TofuPinStore {
  private readonly path: string | null;
  private readonly pins: Record<string, string> = {};
  private batchDepth = 0;
  private dirty = false;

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
      this.dirty = true;
      if (this.batchDepth === 0) {
        this.save();
      }
    }
    return existed;
  }

  repinKey(keyId: string, fingerprintSha384: string): void {
    this.pins[keyId] = fingerprintSha384.trim().toLowerCase();
    this.dirty = true;
    if (this.batchDepth === 0) {
      this.save();
    }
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

export class CampfireClient {
  readonly baseUrl: string;
  readonly tofu: TofuPinStore;
  private readonly botToken: string | undefined;
  private accessToken: string | undefined;
  private refreshToken: string | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly maxDeviceKeyCacheSize: number;
  private readonly maxCekCacheSize: number;
  private readonly maxChannelFetchTsCacheSize: number;
  private readonly cekCache = new Map<string, Buffer>();
  private readonly deviceKeyCache = new Map<string, DeviceKey>();
  private readonly dmRatchets = new Map<string, any>();
  private readonly treekemStates = new Map<string, any>();
  private pinnedCommunityRoot: {
    community_id: string;
    quorum_threshold: number;
    stewards: Record<string, Buffer>;
    monotonic_seq: number;
  } | null = null;
  private readonly channelKeyRefreshCooldownMs: number;
  private readonly channelKeyFetchTs = new Map<string, number>();
  private readonly channelKeyFetchInflight = new Map<string, Promise<DeviceKey[]>>();
  private cacheEvictionGen = 0;
  private activeWs: WebSocket | null = null;

  deviceId: string;
  userId: string | undefined;
  sigKeypair: crypto.HybridSigKeypair | undefined;
  kemKeypair: crypto.HybridKemKeypair | undefined;

  constructor(baseUrl: string, options: CampfireClientOptions = {}) {
    this.maxDeviceKeyCacheSize = validatePositiveInt(
      "maxDeviceKeyCacheSize",
      options.maxDeviceKeyCacheSize ?? DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
    );
    this.maxCekCacheSize = validatePositiveInt(
      "maxCekCacheSize",
      options.maxCekCacheSize ?? DEFAULT_MAX_CEK_CACHE_SIZE,
    );
    this.maxChannelFetchTsCacheSize = validatePositiveInt(
      "maxChannelFetchTsCacheSize",
      options.maxChannelFetchTsCacheSize ?? DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
    );
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.botToken = options.botToken;
    this.accessToken = options.accessToken ?? options.botToken;
    this.refreshToken = options.refreshToken;
    this.deviceId = options.deviceId ?? randomUUID();
    this.userId = options.userId;
    this.sigKeypair = options.sigKeypair;
    this.kemKeypair = options.kemKeypair;
    this.tofu = options.tofuStore ?? new TofuPinStore();
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.channelKeyRefreshCooldownMs = options.channelKeyRefreshCooldownMs ?? 15_000;
  }

  get isBotToken(): boolean {
    return Boolean(this.botToken?.startsWith("cfb_"));
  }

  private cacheDeviceKey(dk: DeviceKey): void {
    lruSet(this.deviceKeyCache, dk.device_id.toLowerCase(), dk, this.maxDeviceKeyCacheSize);
  }

  private getCachedDeviceKey(deviceId: string): DeviceKey | undefined {
    return lruGet(this.deviceKeyCache, deviceId.toLowerCase());
  }

  setChannelCek(channelId: string, epoch: number, cek: Uint8Array): void {
    if (cek.length !== crypto.AES256GCM_KEY_LEN) {
      throw new Error(`CEK must be ${crypto.AES256GCM_KEY_LEN} B`);
    }
    validatePositiveInt("epoch", epoch);
    // Do not zero evicted Buffers in-place: callers may still hold a returned Buffer reference.
    lruSet(
      this.cekCache,
      `${channelId.toLowerCase()}:${epoch}`,
      Buffer.from(cek),
      this.maxCekCacheSize,
    );
  }

  getChannelCek(channelId: string, epoch: number): Buffer | undefined {
    return lruGet(this.cekCache, `${channelId.toLowerCase()}:${epoch}`);
  }

  getLatestChannelCek(channelId: string): { epoch: number; cek: Buffer } | undefined {
    const prefix = `${channelId.toLowerCase()}:`;
    let bestEpoch = 0;
    let bestKey: string | undefined;
    let bestCek: Buffer | undefined;
    for (const [k, v] of this.cekCache.entries()) {
      if (!k.startsWith(prefix)) continue;
      const ep = Number(k.slice(prefix.length));
      if (ep > bestEpoch) {
        bestEpoch = ep;
        bestKey = k;
        bestCek = v;
      }
    }
    if (bestKey === undefined || bestCek === undefined) return undefined;
    this.cekCache.delete(bestKey);
    this.cekCache.set(bestKey, bestCek);
    return { epoch: bestEpoch, cek: bestCek };
  }

  /** Evict a single cached device key (never modifies `this.tofu`). */
  evictDeviceKey(deviceId: string): boolean {
    const key = deviceId.trim().toLowerCase();
    if (!key) return false;
    this.cacheEvictionGen += 1;
    return this.deviceKeyCache.delete(key);
  }

  /** Evict all cached device keys for `userId`, optionally keeping one device. */
  evictUserDeviceKeys(userId: string, keepDeviceId?: string | null): number {
    const uid = userId.trim().toLowerCase();
    if (!uid) return 0;
    this.cacheEvictionGen += 1;
    const keep = keepDeviceId ? keepDeviceId.trim().toLowerCase() : "";
    const toRemove: string[] = [];
    for (const [key, dk] of this.deviceKeyCache.entries()) {
      if (dk.user_id.trim().toLowerCase() === uid && (!keep || key !== keep)) {
        toRemove.push(key);
      }
    }
    for (const key of toRemove) {
      this.deviceKeyCache.delete(key);
    }
    return toRemove.length;
  }

  /** Evict all cached device keys whose `home_domain` matches `domain`. */
  evictPeerDomainDeviceKeys(domain: string): number {
    const target = domain.trim().toLowerCase();
    if (!target) return 0;
    this.cacheEvictionGen += 1;
    const toRemove: string[] = [];
    for (const [key, dk] of this.deviceKeyCache.entries()) {
      if (dk.home_domain !== null && dk.home_domain !== undefined) {
        if (dk.home_domain.trim().toLowerCase() === target) {
          toRemove.push(key);
        }
      }
    }
    for (const key of toRemove) {
      this.deviceKeyCache.delete(key);
    }
    return toRemove.length;
  }

  /** Evict all cached CEK epochs for `channelId`. */
  evictChannelCeks(channelId: string): number {
    const cid = channelId.trim().toLowerCase();
    if (!cid) return 0;
    const prefix = `${cid}:`;
    const toRemove: string[] = [];
    for (const key of this.cekCache.keys()) {
      if (key.startsWith(prefix)) toRemove.push(key);
    }
    for (const key of toRemove) {
      this.cekCache.delete(key);
    }
    return toRemove.length;
  }

  /** Evict every cached CEK across all channels. */
  evictAllCeks(): number {
    const count = this.cekCache.size;
    this.cekCache.clear();
    return count;
  }

  /** Clear rate-limit cooldown for one channel or all channels. */
  clearChannelKeyFetchCooldown(channelId?: string | null): number {
    if (channelId === undefined || channelId === null) {
      const count = this.channelKeyFetchTs.size;
      this.channelKeyFetchTs.clear();
      return count;
    }
    const cid = channelId.trim().toLowerCase();
    if (!cid) return 0;
    return this.channelKeyFetchTs.delete(cid) ? 1 : 0;
  }

  /** Idempotently evict stale keys/CEKs/cooldowns in response to server WS events. */
  handleWsCacheEvent(event: Record<string, any>): CacheEvictionStats {
    let devicesEvicted = 0;
    let ceksEvicted = 0;
    let cooldownsCleared = 0;
    if (!event || typeof event !== "object") {
      return { devicesEvicted, ceksEvicted, cooldownsCleared };
    }
    const eventType = event.type;
    const payload = event.payload;
    if (typeof eventType !== "string" || !payload || typeof payload !== "object") {
      return { devicesEvicted, ceksEvicted, cooldownsCleared };
    }

    const selfDev = normOptStr(this.deviceId);
    const selfUser = normOptStr(this.userId);
    const startGen = this.cacheEvictionGen;
    let bumpGen = false;

    if (eventType === "cek_rotation_required") {
      bumpGen = true;
      const channelId = normOptStr(payload.channel_id);
      const reason = normOptStr(payload.reason);
      const exclUser = normOptStr(payload.excluded_user_id);
      const exclDev = normOptStr(payload.excluded_device_id);

      if (exclDev) {
        if (this.evictDeviceKey(exclDev)) devicesEvicted += 1;
      } else if (exclUser) {
        devicesEvicted += this.evictUserDeviceKeys(exclUser);
      }

      // Never wipe channel CEKs for other members (in-flight current_epoch messages need them).
      const isSelfDevice = Boolean(exclDev && selfDev && exclDev === selfDev);
      const isSelfUser = Boolean(exclUser && selfUser && exclUser === selfUser);
      if (isSelfDevice || (isSelfUser && !exclDev)) {
        if (GLOBAL_CEK_ROTATION_REASONS.has(reason)) {
          ceksEvicted += this.evictAllCeks();
        } else if (reason === "bot_removed") {
          if (isSelfDevice || !channelId) {
            ceksEvicted += this.evictAllCeks();
          } else {
            ceksEvicted += this.evictChannelCeks(channelId);
          }
        } else if (channelId) {
          ceksEvicted += this.evictChannelCeks(channelId);
        }
      }

      if (GLOBAL_CEK_ROTATION_REASONS.has(reason)) {
        cooldownsCleared += this.clearChannelKeyFetchCooldown();
      } else if (channelId) {
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
      } else if (reason === "bot_removed") {
        cooldownsCleared += this.clearChannelKeyFetchCooldown();
      }
    } else if (eventType === "channel_deleted" || eventType === "dm_removed") {
      const channelId = normOptStr(payload.channel_id);
      if (channelId) {
        ceksEvicted += this.evictChannelCeks(channelId);
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
      }
    } else if (eventType === "member_kicked") {
      const channelId = normOptStr(payload.channel_id);
      const targetUserId = normOptStr(payload.target_user_id);
      const banned = Boolean(payload.banned);
      if (channelId) {
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
      }
      if (banned) {
        bumpGen = true;
        if (targetUserId) {
          devicesEvicted += this.evictUserDeviceKeys(targetUserId);
        }
        cooldownsCleared += this.clearChannelKeyFetchCooldown();
      }
      if (targetUserId && selfUser && targetUserId === selfUser) {
        if (banned) {
          ceksEvicted += this.evictAllCeks();
        } else if (channelId) {
          ceksEvicted += this.evictChannelCeks(channelId);
        }
      }
    } else if (eventType === "member_updated") {
      const userId = normOptStr(payload.user_id);
      const channelId = normOptStr(payload.channel_id);
      const action = normOptStr(payload.action);
      const status = normOptStr(payload.status);
      const isBanned = Boolean(payload.is_banned);
      const isSelf = Boolean(userId && selfUser && userId === selfUser);
      if (
        isBanned ||
        action === "ban" ||
        status === "banned" ||
        status === "deleted" ||
        status === "disabled" ||
        status === "suspended"
      ) {
        bumpGen = true;
        if (userId) {
          devicesEvicted += this.evictUserDeviceKeys(userId);
        }
        cooldownsCleared += this.clearChannelKeyFetchCooldown();
        if (isSelf) {
          ceksEvicted += this.evictAllCeks();
        }
      } else if (action === "removed" && channelId) {
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
        if (isSelf) {
          ceksEvicted += this.evictChannelCeks(channelId);
        }
      }
    } else if (eventType === "member_identity_changed") {
      bumpGen = true;
      const userId = normOptStr(payload.user_id);
      const newDeviceId = normOptStr(payload.device_id);
      let keepDev: string | null = null;
      if (userId && selfUser && userId === selfUser && newDeviceId && newDeviceId === selfDev) {
        keepDev = selfDev;
      }
      if (userId) {
        devicesEvicted += this.evictUserDeviceKeys(userId, keepDev);
      }
      cooldownsCleared += this.clearChannelKeyFetchCooldown();
    } else if (eventType === "guest_left") {
      const channelId = normOptStr(payload.channel_id);
      const userId = normOptStr(payload.user_id);
      if (userId) {
        bumpGen = true;
        devicesEvicted += this.evictUserDeviceKeys(userId);
      }
      if (channelId) {
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
      }
      if (userId && selfUser && userId === selfUser && channelId) {
        ceksEvicted += this.evictChannelCeks(channelId);
      }
    } else if (eventType === "peer_suspended") {
      bumpGen = true;
      const channelId = normOptStr(payload.channel_id);
      const peerDomain = normOptStr(payload.peer_domain);
      if (peerDomain) {
        devicesEvicted += this.evictPeerDomainDeviceKeys(peerDomain);
      }
      if (channelId) {
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
      } else {
        cooldownsCleared += this.clearChannelKeyFetchCooldown();
      }
    }

    if ((devicesEvicted > 0 || bumpGen) && this.cacheEvictionGen === startGen) {
      this.cacheEvictionGen += 1;
    }

    return { devicesEvicted, ceksEvicted, cooldownsCleared };
  }

  private async requestRaw(
    method: string,
    path: string,
    options: {
      rawBody?: Uint8Array;
      extraHeaders?: Record<string, string>;
      auth?: boolean;
      retryOn429?: boolean;
      maxRetries?: number;
      maxResponseBytes?: number;
    } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = {};
    if (options.auth !== false && this.accessToken) {
      headers.authorization = `Bearer ${this.accessToken}`;
    }
    if (options.extraHeaders) {
      for (const [k, v] of Object.entries(options.extraHeaders)) {
        if (k.toLowerCase() === "authorization" && options.auth === false) continue;
        headers[k] = v;
      }
    }
    const maxRetries = options.maxRetries ?? UPLOAD_MAX_RETRIES;
    let attempt = 0;
    while (true) {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: options.rawBody as unknown as BodyInit | undefined,
      });
      if (options.retryOn429 && resp.status === 429 && attempt < maxRetries) {
        const delayMs = parseRetryAfterMs(resp.headers.get("retry-after"), attempt);
        if (resp.body) {
          await resp.body.cancel().catch(() => {});
        }
        await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
        attempt += 1;
        continue;
      }
      if (!resp.ok) {
        if (resp.body) {
          await resp.body.cancel().catch(() => {});
        }
        const err = new CampfireClientError(
          `HTTP ${resp.status} for ${method} ${path}`,
        ) as CampfireClientError & { status?: number };
        err.status = resp.status;
        throw err;
      }
      return resp;
    }
  }

  private async request<T>(
    method: string,
    path: string,
    options: {
      body?: unknown;
      auth?: boolean;
      retryOn429?: boolean;
      maxRetries?: number;
      maxResponseBytes?: number;
    } = {},
  ): Promise<T> {
    const headers: Record<string, string> = {};
    if (options.auth !== false && this.accessToken) {
      headers.authorization = `Bearer ${this.accessToken}`;
    }
    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers["content-type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }
    const maxRetries = options.maxRetries ?? UPLOAD_MAX_RETRIES;
    let attempt = 0;
    while (true) {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: bodyStr,
      });
      if (options.retryOn429 && resp.status === 429 && attempt < maxRetries) {
        const delayMs = parseRetryAfterMs(resp.headers.get("retry-after"), attempt);
        if (resp.body) {
          await resp.body.cancel().catch(() => {});
        }
        await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
        attempt += 1;
        continue;
      }
      if (!resp.ok) {
        if (resp.body) {
          await resp.body.cancel().catch(() => {});
        }
        const err = new CampfireClientError(
          `HTTP ${resp.status} for ${method} ${path}`,
        ) as CampfireClientError & {
          status?: number;
        };
        err.status = resp.status;
        throw err;
      }
      if (resp.status === 204) return undefined as T;
      const text = await readResponseTextCapped(
        resp,
        options.maxResponseBytes ?? MAX_HTTP_RESPONSE_BYTES,
      );
      return JSON.parse(text) as T;
    }
  }

  async getInfo(verifyTofu = true): Promise<ServerInfo> {
    const info = await this.request<ServerInfo>("GET", "/api/v1/info", { auth: false });
    if (verifyTofu) this.tofu.verifyServerInfo(info, this.baseUrl);
    return info;
  }

  /** Fetch and validate `GET /.well-known/campfire-server` from this or another server. */
  async discoverWellKnown(
    baseUrl?: string,
    options: { requireFederationEnabled?: boolean } = {},
  ): Promise<WellKnownServerInfo> {
    const requireFederationEnabled = options.requireFederationEnabled ?? false;
    if (baseUrl && baseUrl.trim()) {
      const queriedBase = baseUrl.trim().replace(/\/+$/, "");
      const target = `${queriedBase}/.well-known/campfire-server`;
      const resp = await this.fetchImpl(target, { method: "GET" });
      if (!resp.ok) {
        if (resp.body) {
          await resp.body.cancel().catch(() => {});
        }
        const err = new CampfireClientError(
          `HTTP ${resp.status} for GET /.well-known/campfire-server`,
        ) as CampfireClientError & { status?: number };
        err.status = resp.status;
        throw err;
      }
      const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
      const data = JSON.parse(text) as WellKnownServerInfo;
      return validateWellKnownInfo(data, queriedBase, requireFederationEnabled);
    }
    const data = await this.request<WellKnownServerInfo>("GET", "/.well-known/campfire-server", {
      auth: false,
    });
    return validateWellKnownInfo(data, this.baseUrl, requireFederationEnabled);
  }

  /** List peered trusted servers visible to local human members. */
  async listFederationPeers(): Promise<FederationPeer[]> {
    return this.request<FederationPeer[]>("GET", "/api/v1/federation/peers");
  }

  /** Mint a short-lived Hybrid PQ Guest Passport (`cfp1.`) for visiting a peered server. */
  async mintGuestPassport(
    targetDomain: string,
    options: { channelId?: string; ttlSeconds?: number } = {},
  ): Promise<GuestPassportResponse> {
    const ttlSeconds = options.ttlSeconds ?? crypto.PASSPORT_MAX_TTL_SECONDS;
    if (ttlSeconds < 1 || ttlSeconds > crypto.PASSPORT_MAX_TTL_SECONDS) {
      throw new Error(`ttlSeconds must be between 1 and ${crypto.PASSPORT_MAX_TTL_SECONDS}`);
    }
    const body: Record<string, unknown> = {
      target_domain: targetDomain.trim().toLowerCase(),
      ttl_seconds: ttlSeconds,
    };
    if (options.channelId !== undefined) {
      body.channel_id = options.channelId;
    }
    return this.request<GuestPassportResponse>("POST", "/api/v1/federation/passports", { body });
  }

  /** Exchange a `cfp1.` Guest Passport for a non-refreshable guest access token. */
  async exchangeGuestPassport(
    passport: string,
    options: { applyToken?: boolean } = {},
  ): Promise<GuestExchangeResponse> {
    const raw = await this.request<GuestExchangeResponse>(
      "POST",
      "/api/v1/federation/guest/exchange",
      {
        body: { passport: passport.trim() },
        auth: false,
      },
    );
    const res: GuestExchangeResponse = {
      ...raw,
      allow_stream_broadcast: Boolean(raw.allow_stream_broadcast ?? false),
    };
    if (options.applyToken !== false) {
      this.accessToken = res.access_token;
      this.refreshToken = undefined;
      this.deviceId = res.device_id;
      this.userId = res.user.id;
    }
    return res;
  }

  /** Enter a federated channel as a guest (zero-history grant). */
  async guestEnterChannel(channelId: string): Promise<GuestChannelEnterResponse> {
    return this.request<GuestChannelEnterResponse>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/guest/enter`,
    );
  }

  /** Leave a federated channel as a guest and revoke the guest grant. */
  async guestLeaveChannel(channelId: string): Promise<GuestChannelLeaveResponse> {
    return this.request<GuestChannelLeaveResponse>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/guest/leave`,
    );
  }

  // ------------------------------------------------------------------
  // "The Campsite" Discovery Graph & Nexus Directory (Phase 9)
  // ------------------------------------------------------------------

  /** Fetch and strictly PQ-verify `GET /api/v1/federation/card`. */
  async getServerCard(
    options: crypto.VerifyServerCardOptions = {},
  ): Promise<VerifiedServerCard> {
    const raw = await this.request<Record<string, unknown>>(
      "GET",
      "/api/v1/federation/card",
      { auth: false },
    );
    let defaultDomain: string | undefined;
    try {
      const h = normalizeHostname(new URL(this.baseUrl).hostname);
      if (h) defaultDomain = h;
    } catch {
      defaultDomain = undefined;
    }
    return crypto.verifyServerCardEnvelope(raw, {
      ...options,
      expectedDomain: options.expectedDomain ?? defaultDomain,
    });
  }

  /** Fetch `GET /api/v1/federation/directory` (local auth) and verify cards. */
  async getFederationDirectory(
    options: {
      verify?: boolean;
      allowLoopbackHttp?: boolean;
      allowlistHosts?: string[];
      now?: Date | number;
    } = {},
  ): Promise<DirectoryResponse> {
    const verify = options.verify ?? true;
    const raw = await this.request<Record<string, unknown>>(
      "GET",
      "/api/v1/federation/directory",
    );
    let baseDomain: string | undefined;
    try {
      const h = normalizeHostname(new URL(this.baseUrl).hostname);
      if (h) baseDomain = h;
    } catch {
      baseDomain = undefined;
    }

    let localCard: VerifiedServerCard | null = null;
    if (raw.local_card && typeof raw.local_card === "object" && !Array.isArray(raw.local_card)) {
      const lc = raw.local_card as Record<string, unknown>;
      if (verify) {
        localCard = crypto.verifyServerCardEnvelope(lc, {
          expectedDomain: baseDomain,
          allowLoopbackHttp: options.allowLoopbackHttp,
          allowlistHosts: options.allowlistHosts,
          now: options.now,
        });
      } else {
        const cardObj = lc.card as ServerCard;
        localCard = {
          domain: String(cardObj.domain),
          card: cardObj,
          signature: String(lc.signature),
          fingerprint_sha384: String(cardObj.server_sig_fingerprint_sha384),
          issued_at: crypto.parseCardUtcIso(cardObj.issued_at, "issued_at"),
          expires_at: crypto.parseCardUtcIso(cardObj.expires_at, "expires_at"),
          raw_card: { ...(cardObj as unknown as Record<string, unknown>) },
          signature_verified: false,
        };
      }
    }

    const entries: DirectoryCardEntry[] = [];
    const rawCards = Array.isArray(raw.cards) ? raw.cards : [];
    for (const item of rawCards) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const entry = item as Record<string, unknown>;
      const hop = entry.hop_distance;
      if (
        typeof hop !== "number" ||
        !Number.isInteger(hop) ||
        hop < 1 ||
        hop > crypto.DISCOVERY_MAX_HOP_DISTANCE
      ) {
        continue;
      }
      if (verify) {
        try {
          const verified = crypto.verifyServerCardEnvelope(entry, {
            allowLoopbackHttp: options.allowLoopbackHttp,
            allowlistHosts: options.allowlistHosts,
            now: options.now,
          });
          entries.push({
            hop_distance: hop,
            card: verified.card,
            signature: verified.signature,
            verified,
          });
        } catch {
          // Skip tampered, expired, or invalid gossiped cards.
          continue;
        }
      } else if (
        entry.card &&
        typeof entry.card === "object" &&
        !Array.isArray(entry.card) &&
        typeof entry.signature === "string"
      ) {
        entries.push({
          hop_distance: hop,
          card: entry.card as ServerCard,
          signature: entry.signature,
          verified: null,
        });
      }
    }

    return { local_card: localCard, cards: entries };
  }

  /**
   * Query an opt-in Nexus directory relay without sending any home Bearer token or cookies.
   * When `verifyCards` is `false`, returned card objects carry `signature_verified: false`.
   */
  async fetchNexusDirectory(
    relayUrl: string,
    options: {
      q?: string;
      tag?: string;
      theme?: string;
      minOpenSeats?: number;
      limit?: number;
      offset?: number;
      verifyCards?: boolean;
      allowLoopbackHttp?: boolean;
      allowlistHosts?: string[];
      now?: Date | number;
      fetchImpl?: typeof fetch;
    } = {},
  ): Promise<NexusDirectoryResponse> {
    const normRelay = validateNexusRelayUrl(relayUrl);
    const params = new URLSearchParams();
    params.set("limit", String(options.limit ?? 50));
    params.set("offset", String(options.offset ?? 0));
    if (options.q) params.set("q", options.q);
    if (options.tag) params.set("tag", options.tag);
    if (options.theme) params.set("theme", options.theme);
    if (options.minOpenSeats !== undefined) {
      params.set("min_open_seats", String(options.minOpenSeats));
    }
    const targetUrl = `${normRelay}/api/v1/nexus/directory?${params.toString()}`;
    const fetcher = options.fetchImpl ?? this.fetchImpl;

    // Never send the home server's Authorization Bearer token or cookies to a Nexus relay.
    const resp = await fetcher(targetUrl, {
      method: "GET",
      headers: {},
      credentials: "omit",
      redirect: "manual",
    });
    if (!resp.ok) {
      if (resp.body) {
        await resp.body.cancel().catch(() => {});
      }
      const err = new CampfireClientError(
        `HTTP ${resp.status} for GET /api/v1/nexus/directory`,
      ) as CampfireClientError & { status?: number };
      err.status = resp.status;
      throw err;
    }
    const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
    const data = JSON.parse(text) as Record<string, unknown>;
    const verifyCards = options.verifyCards ?? true;

    const cards: VerifiedServerCard[] = [];
    const rawCards = Array.isArray(data.cards) ? data.cards : [];
    for (const item of rawCards) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      if (verifyCards) {
        try {
          cards.push(
            crypto.verifyServerCardEnvelope(item, {
              allowLoopbackHttp: options.allowLoopbackHttp,
              allowlistHosts: options.allowlistHosts,
              now: options.now,
            }),
          );
        } catch {
          // Skip invalid or tampered cards from public relays.
          continue;
        }
      } else {
        const env = item as Record<string, unknown>;
        if (
          env.card &&
          typeof env.card === "object" &&
          !Array.isArray(env.card) &&
          typeof env.signature === "string"
        ) {
          const cardObj = env.card as ServerCard;
          cards.push({
            domain: String(cardObj.domain),
            card: cardObj,
            signature: env.signature,
            fingerprint_sha384: String(cardObj.server_sig_fingerprint_sha384),
            issued_at: crypto.parseCardUtcIso(cardObj.issued_at, "issued_at"),
            expires_at: crypto.parseCardUtcIso(cardObj.expires_at, "expires_at"),
            raw_card: { ...(cardObj as unknown as Record<string, unknown>) },
            signature_verified: false,
          });
        }
      }
    }

    const edges: NexusEdge[] = [];
    const rawEdges = Array.isArray(data.edges) ? data.edges : [];
    for (const e of rawEdges) {
      if (e && typeof e === "object" && !Array.isArray(e)) {
        const edge = e as Record<string, unknown>;
        if (typeof edge.source === "string" && typeof edge.target === "string") {
          edges.push({ source: edge.source, target: edge.target });
        }
      }
    }

    const rawGeneratedAt = data.generated_at;
    if (typeof rawGeneratedAt !== "string" || !rawGeneratedAt.trim()) {
      throw new CampfireClientError(
        "Nexus directory response missing ISO-8601 UTC generated_at string",
      );
    }
    const generatedAt = rawGeneratedAt.trim();
    try {
      crypto.parseCardUtcIso(generatedAt, "generated_at");
    } catch (err) {
      throw new CampfireClientError(err instanceof Error ? err.message : "Invalid generated_at");
    }

    return {
      cards,
      edges,
      total: typeof data.total === "number" ? data.total : cards.length,
      generated_at: generatedAt,
    };
  }

  async listChannels(): Promise<Channel[]> {
    const rows = await this.request<Channel[]>("GET", "/api/v1/channels");
    return rows.map((r) => ({
      ...r,
      is_archived: Boolean(r.is_archived ?? false),
      active_bridges: Array.isArray(r.active_bridges)
        ? r.active_bridges.map(parseBridgeBadge).filter((b): b is BridgeBadge => Boolean(b))
        : [],
    }));
  }

  async createChannel(options: CreateChannelOptions): Promise<Channel> {
    const payload: Record<string, unknown> = {
      name: options.name,
      type: options.type ?? "text",
      position: options.position ?? 0,
      is_private: Boolean(options.is_private ?? false),
      is_listed: Boolean(options.is_listed ?? false),
      federation_access: options.federation_access ?? "local_only",
      max_occupants: options.max_occupants ?? 16,
    };
    if (options.is_archived) payload.is_archived = true;
    if (options.theme_tag !== undefined) payload.theme_tag = options.theme_tag;
    if (options.scene_id !== undefined) payload.scene_id = options.scene_id;
    if (options.member_ids !== undefined) payload.member_ids = options.member_ids;
    if (options.creator_device_id !== undefined) {
      payload.creator_device_id = options.creator_device_id;
    }
    const ch = await this.request<Channel>("POST", "/api/v1/channels", { body: payload });
    return { ...ch, is_archived: Boolean(ch.is_archived ?? false) };
  }

  async updateChannel(channelId: string, options: UpdateChannelOptions): Promise<Channel> {
    const payload: Record<string, unknown> = {};
    if (options.name !== undefined) payload.name = options.name;
    if (options.is_private !== undefined) payload.is_private = Boolean(options.is_private);
    if (options.is_archived !== undefined) payload.is_archived = Boolean(options.is_archived);
    if (options.is_listed !== undefined) payload.is_listed = Boolean(options.is_listed);
    if (options.position !== undefined) payload.position = options.position;
    if (options.federation_access !== undefined) {
      payload.federation_access = options.federation_access;
    }
    if (options.theme_tag !== undefined) payload.theme_tag = options.theme_tag;
    if (options.scene_id !== undefined) payload.scene_id = options.scene_id;
    if (options.max_occupants !== undefined) payload.max_occupants = options.max_occupants;
    const ch = await this.request<Channel>(
      "PATCH",
      `/api/v1/channels/${encodeURIComponent(channelId)}`,
      { body: payload },
    );
    return { ...ch, is_archived: Boolean(ch.is_archived ?? false) };
  }

  private parseDmThread(r: any): DmThread {
    const peer = r.peer && typeof r.peer === "object" ? r.peer : null;
    const participants: DmParticipant[] = Array.isArray(r.participants)
      ? r.participants.map((p: any) => ({
          id: String(p.id),
          username: String(p.username),
          handle: String(p.handle),
          display_name: String(p.display_name),
          has_avatar: Boolean(p.has_avatar ?? false),
          avatar_sha256: p.avatar_sha256 ?? null,
          presence: p.presence ?? null,
        }))
      : [];
    return {
      dm_id: String(r.dm_id),
      channel_id: String(r.channel_id),
      peer_id: peer ? String(peer.id) : "",
      peer_username: peer ? String(peer.username) : "",
      peer_handle: peer ? String(peer.handle) : "",
      peer_display_name: peer ? String(peer.display_name) : "",
      current_key_epoch: Number(r.current_key_epoch ?? 1),
      unread_count: Number(r.unread_count ?? 0),
      muted: Boolean(r.muted ?? false),
      last_message_at: r.last_message_at ?? null,
      is_group: Boolean(r.is_group ?? false),
      owner_id: r.owner_id ? String(r.owner_id) : null,
      name_ciphertext_b64: r.name_ciphertext_b64 ?? null,
      name_nonce_b64: r.name_nonce_b64 ?? null,
      participants,
      disappearing_ttl_seconds: r.disappearing_ttl_seconds ?? null,
      retention_mode: typeof r.retention_mode === "string" && r.retention_mode ? r.retention_mode : "archive",
    };
  }

  async listDms(): Promise<DmThread[]> {
    const rows = await this.request<any[]>("GET", "/api/v1/dms");
    return rows.map((r) => this.parseDmThread(r));
  }

  /** Create or fetch a 1:1 DM by local user ID or `username` / `username@domain` handle. */
  async createDm(options: { peerUserId?: string; peerHandle?: string }): Promise<DmThread> {
    const body: Record<string, string> = {};
    if (options.peerUserId !== undefined) body.peer_user_id = options.peerUserId;
    if (options.peerHandle !== undefined) body.peer_handle = options.peerHandle.trim().toLowerCase();
    const r = await this.request<any>("POST", "/api/v1/dms", { body });
    return this.parseDmThread(r);
  }

  async listFriends(): Promise<FriendEntry[]> {
    const rows = await this.request<any[]>("GET", "/api/v1/friends");
    return rows.map((r) => ({
      id: String(r.id),
      peer_user_id: r.peer_user_id ? String(r.peer_user_id) : null,
      peer_handle: String(r.peer_handle),
      peer_domain: String(r.peer_domain),
      status: String(r.status),
      display_name: r.display_name ?? null,
      presence: r.presence ?? null,
    }));
  }

  /** Send a friend request to a local `username` or federated `username@domain` handle. */
  async sendFriendRequest(handle: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("POST", "/api/v1/friends/request", {
      body: { handle: handle.trim().toLowerCase() },
    });
  }

  async acceptFriendRequest(peerUserId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      "POST",
      `/api/v1/friends/${encodeURIComponent(peerUserId)}/accept`,
    );
  }

  /** Remove an accepted friendship or decline/cancel a pending friend request. */
  async removeFriend(peerUserId: string): Promise<void> {
    await this.request<void>("DELETE", `/api/v1/friends/${encodeURIComponent(peerUserId)}`);
  }

  /** Block a user (replaces caller's friendship row with `blocked`). */
  async blockUser(peerUserId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      "POST",
      `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`,
    );
  }

  /** Remove the caller's block entry for `peerUserId`. */
  async unblockUser(peerUserId: string): Promise<void> {
    await this.request<void>("DELETE", `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`);
  }

  private parseReadState(r: any): ReadState {
    return {
      channel_id: String(r.channel_id),
      last_read_message_id:
        r.last_read_message_id !== null && r.last_read_message_id !== undefined
          ? String(r.last_read_message_id)
          : null,
      unread_count: Number(r.unread_count ?? 0),
      muted: Boolean(r.muted ?? false),
      updated_at: String(r.updated_at ?? ""),
    };
  }

  /**
   * Return read states for all visible non-DM channels.
   * DM `unread_count` and `muted` values come from `listDms()`, while
   * `markChannelRead` and `setChannelMute` work on both regular and DM channels.
   */
  async listReadStates(): Promise<ReadState[]> {
    const rows = await this.request<any[]>("GET", "/api/v1/read-states");
    return rows.map((r) => this.parseReadState(r));
  }

  /** Reset unread count and update `last_read_message_id` for a channel or DM. */
  async markChannelRead(
    channelId: string,
    options: { lastReadMessageId?: string | null; muted?: boolean } = {},
  ): Promise<ReadState> {
    const body: Record<string, unknown> = {
      last_read_message_id: options.lastReadMessageId ?? null,
    };
    if (options.muted !== undefined) {
      body.muted = Boolean(options.muted);
    }
    const r = await this.request<any>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/read`,
      { body },
    );
    return this.parseReadState(r);
  }

  /** Toggle mute state for a regular channel or DM channel. */
  async setChannelMute(channelId: string, muted: boolean): Promise<ReadState> {
    const r = await this.request<any>(
      "PATCH",
      `/api/v1/channels/${encodeURIComponent(channelId)}/mute`,
      { body: { muted: Boolean(muted) } },
    );
    return this.parseReadState(r);
  }

  async createGroupDm(
    memberUserIds: string[],
    options: { nameCiphertextB64?: string | null; nameNonceB64?: string | null } = {},
  ): Promise<DmThread> {
    const nameCt = options.nameCiphertextB64 ?? null;
    const nameNonce = options.nameNonceB64 ?? null;
    if ((nameCt === null) !== (nameNonce === null)) {
      throw new Error(
        "nameCiphertextB64 and nameNonceB64 must both be provided or both omitted",
      );
    }
    const body: Record<string, unknown> = { member_user_ids: memberUserIds };
    if (nameCt !== null && nameNonce !== null) {
      body.name_ciphertext_b64 = nameCt;
      body.name_nonce_b64 = nameNonce;
    }
    const r = await this.request<any>("POST", "/api/v1/dms/group", { body });
    return this.parseDmThread(r);
  }

  async addGroupDmMember(dmId: string, userId: string): Promise<DmThread> {
    const r = await this.request<any>("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/members`, {
      body: { user_id: userId },
    });
    return this.parseDmThread(r);
  }

  async removeGroupDmMember(dmId: string, userId: string): Promise<void> {
    await this.request<void>(
      "DELETE",
      `/api/v1/dms/${encodeURIComponent(dmId)}/members/${encodeURIComponent(userId)}`,
    );
  }

  async updateGroupDmName(
    dmId: string,
    nameCiphertextB64: string | null,
    nameNonceB64: string | null,
  ): Promise<DmThread> {
    if ((nameCiphertextB64 === null) !== (nameNonceB64 === null)) {
      throw new Error(
        "nameCiphertextB64 and nameNonceB64 must both be provided or both omitted",
      );
    }
    const r = await this.request<any>("PATCH", `/api/v1/dms/${encodeURIComponent(dmId)}`, {
      body: {
        name_ciphertext_b64: nameCiphertextB64,
        name_nonce_b64: nameNonceB64,
      },
    });
    return this.parseDmThread(r);
  }

  private parseAndVerifyDeviceKeys(
    rows: any[],
    verifyTofu: boolean,
    cacheKeys: boolean,
  ): DeviceKey[] {
    const keys: DeviceKey[] = [];
    this.tofu.runInBatch(() => {
      for (const r of rows) {
        const dk: DeviceKey = {
          user_id: String(r.user_id),
          username: String(r.username ?? ""),
          device_id: String(r.device_id),
          ik_sig_pub: crypto.b64Decode(String(r.ik_sig_pub)),
          dk_kem_pub: crypto.b64Decode(String(r.dk_kem_pub)),
          device_self_sig: crypto.b64Decode(String(r.device_self_sig)),
          fingerprint_sha384: String(r.fingerprint_sha384),
          is_bot: Boolean(r.is_bot ?? false),
          home_domain:
            r.home_domain !== undefined && r.home_domain !== null ? String(r.home_domain) : null,
          is_guest: Boolean(r.is_guest ?? false),
        };
        if (verifyTofu) this.tofu.verifyDeviceKey(dk);
        if (cacheKeys) this.cacheDeviceKey(dk);
        keys.push(dk);
      }
    });
    return keys;
  }

  async getChannelKeys(channelId: string, verifyTofu = true): Promise<DeviceKey[]> {
    const evictGen = this.cacheEvictionGen;
    const rows = await this.request<any[]>("GET", `/api/v1/channels/${channelId}/keys`, {
      maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES,
    });
    return this.parseAndVerifyDeviceKeys(rows, verifyTofu, evictGen === this.cacheEvictionGen);
  }

  async getDmKeys(dmId: string, verifyTofu = true): Promise<DeviceKey[]> {
    const evictGen = this.cacheEvictionGen;
    const rows = await this.request<any[]>("GET", `/api/v1/dms/${encodeURIComponent(dmId)}/keys`, {
      maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES,
    });
    return this.parseAndVerifyDeviceKeys(rows, verifyTofu, evictGen === this.cacheEvictionGen);
  }

  private async fetchChannelKeysRateLimited(channelId: string, verifyTofu = true): Promise<DeviceKey[]> {
    const cid = channelId.toLowerCase();
    const inflight = this.channelKeyFetchInflight.get(cid);
    if (inflight) return inflight;
    const now = Date.now();
    const last = this.channelKeyFetchTs.get(cid);
    if (last !== undefined && now - last < this.channelKeyRefreshCooldownMs) {
      this.channelKeyFetchTs.delete(cid);
      this.channelKeyFetchTs.set(cid, last);
      return [];
    }
    const evictGen = this.cacheEvictionGen;
    lruSet(this.channelKeyFetchTs, cid, now, this.maxChannelFetchTsCacheSize);
    const promise = this.getChannelKeys(channelId, verifyTofu)
      .catch((err) => {
        if (err instanceof TofuKeyMismatchError) throw err;
        return [] as DeviceKey[];
      })
      .finally(() => {
        if (
          evictGen !== this.cacheEvictionGen &&
          this.channelKeyFetchTs.get(cid) === now
        ) {
          this.channelKeyFetchTs.delete(cid);
        }
        this.channelKeyFetchInflight.delete(cid);
      });
    this.channelKeyFetchInflight.set(cid, promise);
    return promise;
  }

  async wrapAndUploadCek(
    channelId: string,
    epoch: number,
    cek?: Uint8Array,
    options: { recipients?: DeviceKey[] } = {},
  ): Promise<Buffer> {
    if (!this.sigKeypair) {
      throw new CampfireClientError("sigKeypair is required to sign CEK envelopes");
    }
    const actualCek = cek ? Buffer.from(cek) : randomBytes(crypto.AES256GCM_KEY_LEN);
    let recipients: DeviceKey[];
    if (options.recipients !== undefined) {
      recipients = options.recipients;
      this.tofu.runInBatch(() => {
        for (const dk of recipients) {
          this.tofu.verifyDeviceKey(dk);
        }
      });
    } else {
      // getChannelKeys(channelId, true) verifies each device once with a batched TOFU flush.
      recipients = await this.getChannelKeys(channelId, true);
    }
    const envelopes = recipients.map((dk) => {
      const wrapped = crypto.wrapCekEnvelope({
        cek: actualCek,
        channelId,
        epoch,
        senderDeviceId: this.deviceId,
        recipientDeviceId: dk.device_id,
        recipientDkKemPub: dk.dk_kem_pub,
        senderIkSigPriv: this.sigKeypair!.privateKey,
      });
      return {
        recipient_device_id: dk.device_id,
        kem_ciphertext: crypto.b64Encode(wrapped.kemCiphertext),
        wrapped_cek: crypto.b64Encode(wrapped.wrappedCek),
        sender_sig: crypto.b64Encode(wrapped.senderSig),
      };
    });
    for (let offset = 0; offset < envelopes.length; offset += CEK_ENVELOPE_UPLOAD_BATCH_SIZE) {
      const batch = envelopes.slice(offset, offset + CEK_ENVELOPE_UPLOAD_BATCH_SIZE);
      await this.request("POST", `/api/v1/channels/${channelId}/envelopes`, {
        body: { epoch, sender_device_id: this.deviceId, envelopes: batch },
        retryOn429: true,
      });
    }
    this.setChannelCek(channelId, epoch, actualCek);
    return actualCek;
  }

  async fetchAndUnwrapEnvelopes(
    channelId: string,
    sinceEpoch?: number,
    verifyTofu = true,
  ): Promise<void> {
    if (!this.kemKeypair) {
      throw new CampfireClientError("kemKeypair is required to unwrap CEK envelopes");
    }
    let effectiveSince = sinceEpoch;
    if (effectiveSince === undefined) {
      const latest = this.getLatestChannelCek(channelId);
      effectiveSince = latest ? latest.epoch + 1 : 1;
    }
    const rows = await this.request<any[]>(
      "GET",
      `/api/v1/channels/${channelId}/envelopes/me?device_id=${encodeURIComponent(this.deviceId)}&since_epoch=${effectiveSince}`,
    );
    await this.tofu.runInBatchAsync(async () => {
      for (const r of rows) {
        const senderPub = crypto.b64Decode(String(r.sender_ik_sig_pub));
        const senderDeviceId = String(r.sender_device_id);
        const envelopeChannelId = String(r.channel_id);
        if (verifyTofu) {
          if (
            typeof r.sender_dk_kem_pub === "string" &&
            typeof r.sender_device_self_sig === "string"
          ) {
            const senderDkKem = crypto.b64Decode(r.sender_dk_kem_pub);
            const senderSelfSig = crypto.b64Decode(r.sender_device_self_sig);
            if (
              !crypto.verifyDeviceSelfSig(senderDeviceId, senderPub, senderDkKem, senderSelfSig)
            ) {
              throw new TofuKeyMismatchError(
                `Envelope sender device ${senderDeviceId} failed device_self_sig verification`,
              );
            }
            const fp = crypto.sigFingerprintSha384(senderPub).toString("hex");
            this.tofu.verifyAndPin(`device:${senderDeviceId.toLowerCase()}`, fp);
          } else {
            let cached = this.getCachedDeviceKey(senderDeviceId);
            if (!cached) {
              await this.fetchChannelKeysRateLimited(envelopeChannelId, true);
              cached = this.getCachedDeviceKey(senderDeviceId);
            }
            if (!cached) {
              throw new TofuKeyMismatchError(
                `Cannot verify device_self_sig for envelope sender ${senderDeviceId}: not present in channel keys`,
              );
            }
            if (!cached.ik_sig_pub.equals(senderPub)) {
              throw new TofuKeyMismatchError(
                `Envelope sender_ik_sig_pub mismatch for device ${senderDeviceId}`,
              );
            }
            const fp = crypto.sigFingerprintSha384(senderPub).toString("hex");
            this.tofu.verifyAndPin(`device:${senderDeviceId.toLowerCase()}`, fp);
          }
        }
        const rawMerkleRoot = r.merkle_root;
        let cek: Buffer;
        if (rawMerkleRoot !== null && rawMerkleRoot !== undefined) {
          const rawProof = r.merkle_proof;
          const rawLeafCount = r.merkle_leaf_count;
          if (
            !Number.isInteger(rawLeafCount) ||
            rawLeafCount < 1 ||
            !Array.isArray(rawProof) ||
            typeof rawMerkleRoot !== "string"
          ) {
            throw new crypto.DecryptionError("Malformed Merkle-batch CEK envelope metadata");
          }
          const {
            CEK_MERKLE_BATCH_SIG_DOMAIN,
            buildMerkleRootSigPayload,
            verifyMerkleEnvelopeProof,
          } = await import("./scale_pq.ts");
          const senderSigBytes = crypto.b64Decode(String(r.sender_sig));
          const rootSigPayload = buildMerkleRootSigPayload(
            envelopeChannelId,
            Number(r.epoch),
            senderDeviceId,
            rawMerkleRoot,
            rawLeafCount,
          );
          if (
            !crypto.sigVerify(
              senderPub,
              rootSigPayload,
              senderSigBytes,
              CEK_MERKLE_BATCH_SIG_DOMAIN,
            )
          ) {
            throw new crypto.DecryptionError("Merkle-batch CEK root signature verification failed");
          }
          const kemCt = crypto.b64Decode(String(r.kem_ciphertext));
          const wrappedCek = crypto.b64Decode(String(r.wrapped_cek));
          const envSigPayload = crypto.buildCekEnvelopeSigPayload(
            envelopeChannelId,
            Number(r.epoch),
            senderDeviceId,
            String(r.recipient_device_id),
            kemCt,
            wrappedCek,
          );
          if (
            !verifyMerkleEnvelopeProof(envSigPayload, rawProof, rawMerkleRoot, {
              leafCount: rawLeafCount,
            })
          ) {
            throw new crypto.DecryptionError(
              "Merkle-batch CEK inclusion proof verification failed",
            );
          }
          const sharedSecret = crypto.kemDecapsulate(
            this.kemKeypair!.privateKey,
            kemCt,
            this.kemKeypair!.publicKey,
          );
          const aad = crypto.buildCekEnvelopeAad(
            envelopeChannelId,
            Number(r.epoch),
            senderDeviceId,
            String(r.recipient_device_id),
          );
          cek = crypto.aeadDecrypt(sharedSecret, wrappedCek.subarray(0, 12), wrappedCek.subarray(12), aad);
        } else {
          cek = crypto.unwrapCekEnvelope({
            channelId: envelopeChannelId,
            epoch: Number(r.epoch),
            senderDeviceId,
            recipientDeviceId: String(r.recipient_device_id),
            recipientDkKemPriv: this.kemKeypair!.privateKey,
            senderIkSigPub: senderPub,
            kemCiphertext: crypto.b64Decode(String(r.kem_ciphertext)),
            wrappedCek: crypto.b64Decode(String(r.wrapped_cek)),
            senderSig: crypto.b64Decode(String(r.sender_sig)),
            recipientDkKemPub: this.kemKeypair!.publicKey,
          });
        }
        this.setChannelCek(envelopeChannelId, Number(r.epoch), cek);
      }
    });
  }

  async loginChallenge(username: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("POST", "/api/v1/auth/login-challenge", {
      body: { username: username.trim().toLowerCase() },
      auth: false,
    });
  }

  private applySessionBundle(data: Record<string, any>): void {
    if (typeof data.access_token === "string") this.accessToken = data.access_token;
    if (typeof data.refresh_token === "string") this.refreshToken = data.refresh_token;
    if (typeof data.device_id === "string") this.deviceId = data.device_id;
    const user = data.user;
    if (user && typeof user === "object" && typeof user.id === "string") {
      this.userId = user.id;
    }
  }

  async register(params: {
    username: string;
    displayName: string;
    password: string;
    recoveryKey: string;
    inviteCode?: string | null;
    serverPassword?: string | null;
    deviceLabel?: string;
  }): Promise<Record<string, unknown>> {
    if (!this.sigKeypair) this.sigKeypair = crypto.sigKeygen();
    if (!this.kemKeypair) this.kemKeypair = crypto.kemKeygen();
    const authSalt = randomBytes(crypto.ARGON2_SALT_LEN);
    const recSalt = randomBytes(crypto.ARGON2_SALT_LEN);
    const pwKeys = await crypto.derivePasswordKeysAsync(Buffer.from(params.password, "utf8"), authSalt);
    const recKeys = await crypto.deriveRecoveryKeysAsync(Buffer.from(params.recoveryKey, "utf8"), recSalt);
    const vaultPlain = Buffer.from(
      JSON.stringify({
        v: 1,
        device_id: this.deviceId,
        ik_sig_priv_b64: crypto.b64Encode(this.sigKeypair.privateKey),
        dk_kem_priv_b64: crypto.b64Encode(this.kemKeypair.privateKey),
      }),
      "utf8",
    );
    const pwVault = crypto.VaultManager.wrapVault(
      pwKeys.vaultKey,
      vaultPlain,
      crypto.VAULT_AAD_PASSWORD,
    );
    const recVault = crypto.VaultManager.wrapVault(
      recKeys.recoveryVaultKey,
      vaultPlain,
      crypto.VAULT_AAD_RECOVERY,
    );
    const labelCt = crypto.VaultManager.encryptDeviceLabel(
      pwKeys.vaultKey,
      this.deviceId,
      params.deviceLabel ?? "campfire-sdk",
    );
    const selfSig = crypto.signDeviceSelfSig(
      this.sigKeypair.privateKey,
      this.deviceId,
      this.sigKeypair.publicKey,
      this.kemKeypair.publicKey,
    );
    const body: Record<string, unknown> = {
      username: params.username.trim().toLowerCase(),
      display_name: params.displayName,
      auth_salt: crypto.b64Encode(authSalt),
      auth_secret_b64: crypto.b64Encode(pwKeys.authSecret),
      recovery_salt: crypto.b64Encode(recSalt),
      recovery_auth_secret_b64: crypto.b64Encode(recKeys.recoveryAuthSecret),
      device_id: this.deviceId,
      device_label_ciphertext: crypto.b64Encode(labelCt),
      ik_sig_pub: crypto.b64Encode(this.sigKeypair.publicKey),
      dk_kem_pub: crypto.b64Encode(this.kemKeypair.publicKey),
      device_self_sig: crypto.b64Encode(selfSig),
      key_backup: {
        kdf_params_json: {
          alg: "argon2id",
          memory_kib: crypto.ARGON2_MEMORY_KIB,
          time_cost: crypto.ARGON2_TIME_COST,
          parallelism: crypto.ARGON2_PARALLELISM,
        },
        password_wrapped_vault: crypto.b64Encode(pwVault),
        recovery_wrapped_vault: crypto.b64Encode(recVault),
      },
    };
    if (params.inviteCode) body.invite_code = params.inviteCode.trim();
    if (params.serverPassword) body.server_password = params.serverPassword;
    const data = await this.request<Record<string, any>>("POST", "/api/v1/auth/register", {
      body,
      auth: false,
    });
    this.applySessionBundle(data);
    return data;
  }

  async login(params: {
    username: string;
    password: string;
    totpCode?: string | null;
    backupCode?: string | null;
    registerDeviceIfNew?: boolean;
    deviceLabel?: string;
  }): Promise<Record<string, unknown>> {
    const challenge = (await this.loginChallenge(params.username)) as Record<string, any>;
    const authSalt = crypto.b64Decode(String(challenge.auth_salt));
    const kdf = (challenge.kdf_params_json ?? {}) as Record<string, unknown>;
    const pwKeys = await crypto.derivePasswordKeysAsync(
      Buffer.from(params.password, "utf8"),
      authSalt,
      {
        memoryKib: Number(kdf.memory_kib ?? crypto.ARGON2_MEMORY_KIB),
        timeCost: Number(kdf.time_cost ?? crypto.ARGON2_TIME_COST),
        parallelism: Number(kdf.parallelism ?? crypto.ARGON2_PARALLELISM),
      },
    );
    const body: Record<string, unknown> = {
      username: params.username.trim().toLowerCase(),
      auth_secret_b64: crypto.b64Encode(pwKeys.authSecret),
      device_id: this.deviceId,
    };
    if (params.totpCode) body.totp_code = params.totpCode.trim();
    if (params.backupCode) body.backup_code = params.backupCode.trim();

    let pendingSig: crypto.HybridSigKeypair | undefined;
    let pendingKem: crypto.HybridKemKeypair | undefined;
    if (params.registerDeviceIfNew) {
      pendingSig = this.sigKeypair ?? crypto.sigKeygen();
      pendingKem = this.kemKeypair ?? crypto.kemKeygen();
      const labelCt = crypto.VaultManager.encryptDeviceLabel(
        pwKeys.vaultKey,
        this.deviceId,
        params.deviceLabel ?? "campfire-sdk",
      );
      const selfSig = crypto.signDeviceSelfSig(
        pendingSig.privateKey,
        this.deviceId,
        pendingSig.publicKey,
        pendingKem.publicKey,
      );
      body.device_label_ciphertext = crypto.b64Encode(labelCt);
      body.ik_sig_pub = crypto.b64Encode(pendingSig.publicKey);
      body.dk_kem_pub = crypto.b64Encode(pendingKem.publicKey);
      body.device_self_sig = crypto.b64Encode(selfSig);
    }

    const resp = await this.fetchImpl(`${this.baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      let detail = `HTTP ${resp.status} for POST /api/v1/auth/login`;
      let mfa = false;
      try {
        const parsed = (await resp.json()) as Record<string, unknown>;
        if (parsed.mfa_required === true || parsed.detail === "mfa_required") mfa = true;
        if (typeof parsed.detail === "string") detail = parsed.detail;
      } catch {
        // ignore JSON parse error
      }
      if (resp.status === 401 && mfa) {
        throw new MfaRequiredError(detail);
      }
      const err = new CampfireClientError(detail) as CampfireClientError & { status?: number };
      err.status = resp.status;
      throw err;
    }
    const data = (await resp.json()) as Record<string, any>;
    this.applySessionBundle(data);
    if (pendingSig && pendingKem) {
      this.sigKeypair = pendingSig;
      this.kemKeypair = pendingKem;
    } else if (
      !this.sigKeypair &&
      data.key_backup &&
      typeof data.key_backup.password_wrapped_vault === "string"
    ) {
      const blob = crypto.b64Decode(data.key_backup.password_wrapped_vault);
      if (blob.length > crypto.AES256GCM_NONCE_LEN + crypto.AES256GCM_TAG_LEN) {
        const plain = crypto.VaultManager.unwrapVault(
          pwKeys.vaultKey,
          blob,
          crypto.VAULT_AAD_PASSWORD,
        );
        const vault = JSON.parse(plain.toString("utf8")) as Record<string, string>;
        const sigPriv = crypto.b64Decode(vault.ik_sig_priv_b64);
        const kemPriv = crypto.b64Decode(vault.dk_kem_priv_b64);
        this.sigKeypair = { publicKey: crypto.sigPublicFromPrivate(sigPriv), privateKey: sigPriv };
        this.kemKeypair = { publicKey: crypto.kemPublicFromPrivate(kemPriv), privateKey: kemPriv };
      }
    }
    return data;
  }

  async claimAccount(params: {
    claimToken: string;
    password: string;
    recoveryKey: string;
    deviceLabel?: string;
  }): Promise<Record<string, unknown>> {
    if (!this.sigKeypair) this.sigKeypair = crypto.sigKeygen();
    if (!this.kemKeypair) this.kemKeypair = crypto.kemKeygen();
    const authSalt = randomBytes(crypto.ARGON2_SALT_LEN);
    const recSalt = randomBytes(crypto.ARGON2_SALT_LEN);
    const pwKeys = await crypto.derivePasswordKeysAsync(Buffer.from(params.password, "utf8"), authSalt);
    const recKeys = await crypto.deriveRecoveryKeysAsync(Buffer.from(params.recoveryKey, "utf8"), recSalt);
    const vaultPlain = Buffer.from(
      JSON.stringify({
        v: 1,
        device_id: this.deviceId,
        ik_sig_priv_b64: crypto.b64Encode(this.sigKeypair.privateKey),
        dk_kem_priv_b64: crypto.b64Encode(this.kemKeypair.privateKey),
      }),
      "utf8",
    );
    const pwVault = crypto.VaultManager.wrapVault(
      pwKeys.vaultKey,
      vaultPlain,
      crypto.VAULT_AAD_PASSWORD,
    );
    const recVault = crypto.VaultManager.wrapVault(
      recKeys.recoveryVaultKey,
      vaultPlain,
      crypto.VAULT_AAD_RECOVERY,
    );
    const labelCt = crypto.VaultManager.encryptDeviceLabel(
      pwKeys.vaultKey,
      this.deviceId,
      params.deviceLabel ?? "campfire-sdk",
    );
    const selfSig = crypto.signDeviceSelfSig(
      this.sigKeypair.privateKey,
      this.deviceId,
      this.sigKeypair.publicKey,
      this.kemKeypair.publicKey,
    );
    const data = await this.request<Record<string, any>>("POST", "/api/v1/auth/claim-account", {
      body: {
        claim_token: params.claimToken.trim(),
        auth_salt: crypto.b64Encode(authSalt),
        auth_secret_b64: crypto.b64Encode(pwKeys.authSecret),
        recovery_salt: crypto.b64Encode(recSalt),
        recovery_auth_secret_b64: crypto.b64Encode(recKeys.recoveryAuthSecret),
        device_id: this.deviceId,
        device_label_ciphertext: crypto.b64Encode(labelCt),
        ik_sig_pub: crypto.b64Encode(this.sigKeypair.publicKey),
        dk_kem_pub: crypto.b64Encode(this.kemKeypair.publicKey),
        device_self_sig: crypto.b64Encode(selfSig),
        key_backup: {
          kdf_params_json: {
            alg: "argon2id",
            memory_kib: crypto.ARGON2_MEMORY_KIB,
            time_cost: crypto.ARGON2_TIME_COST,
            parallelism: crypto.ARGON2_PARALLELISM,
          },
          password_wrapped_vault: crypto.b64Encode(pwVault),
          recovery_wrapped_vault: crypto.b64Encode(recVault),
        },
      },
      auth: false,
    });
    this.applySessionBundle(data);
    return data;
  }

  async refreshSession(): Promise<Record<string, unknown>> {
    if (!this.refreshToken) {
      throw new CampfireClientError("No refreshToken available");
    }
    const data = await this.request<Record<string, unknown>>("POST", "/api/v1/auth/refresh", {
      body: { refresh_token: this.refreshToken },
      auth: false,
    });
    if (typeof data.access_token === "string") this.accessToken = data.access_token;
    if (typeof data.refresh_token === "string") this.refreshToken = data.refresh_token;
    if (typeof data.device_id === "string") this.deviceId = data.device_id;
    const user = data.user;
    if (user && typeof user === "object" && typeof (user as Record<string, unknown>).id === "string") {
      this.userId = (user as Record<string, unknown>).id as string;
    }
    return data;
  }

  async logout(allDevices = false): Promise<void> {
    await this.request<void>("POST", "/api/v1/auth/logout", {
      body: { all_devices: allDevices },
    });
    this.accessToken = undefined;
    this.refreshToken = undefined;
  }

  async getMe(): Promise<Record<string, unknown>> {
    const data = await this.request<Record<string, any>>("GET", "/api/v1/users/me");
    if (typeof data.id === "string") {
      this.userId = data.id;
    } else if (data.user?.id) {
      this.userId = String(data.user.id);
    }
    if (typeof data.device_id === "string") this.deviceId = data.device_id;
    return data;
  }

  async listUsers(options: { paginated?: false }): Promise<UserDirectoryEntry[]>;
  async listUsers(options: {
    paginated: true;
    limit?: number;
    afterId?: string | null;
  }): Promise<UserDirectoryPage>;
  async listUsers(
    options: { paginated?: boolean; limit?: number; afterId?: string | null } = {},
  ): Promise<UserDirectoryEntry[] | UserDirectoryPage> {
    if (options.paginated) {
      const q = new URLSearchParams({
        paginated: "true",
        limit: String(Math.max(1, Math.min(200, options.limit ?? 200))),
      });
      if (options.afterId) q.set("after_id", options.afterId);
      const page = await this.request<UserDirectoryPage>("GET", `/api/v1/users?${q.toString()}`);
      return {
        items: Array.isArray(page.items) ? page.items : [],
        has_more: Boolean(page.has_more),
        next_cursor: page.next_cursor ?? null,
      };
    }
    return this.request<UserDirectoryEntry[]>("GET", "/api/v1/users");
  }

  async *iterUsers(
    options: { pageSize?: number; maxUsers?: number } = {},
  ): AsyncGenerator<UserDirectoryEntry> {
    const maxUsers = options.maxUsers;
    if (maxUsers !== undefined && maxUsers <= 0) return;
    const clampedPageSize = Math.max(1, Math.min(200, Math.floor(options.pageSize ?? 100)));
    let yielded = 0;
    let afterId: string | null = null;
    const seenCursors = new Set<string>();
    while (true) {
      const reqLimit =
        maxUsers !== undefined ? Math.min(clampedPageSize, maxUsers - yielded) : clampedPageSize;
      const page = await this.listUsers({ paginated: true, limit: reqLimit, afterId });
      for (const user of page.items) {
        yield user;
        yielded += 1;
        if (maxUsers !== undefined && yielded >= maxUsers) return;
      }
      if (!page.has_more || !page.next_cursor || seenCursors.has(page.next_cursor)) return;
      seenCursors.add(page.next_cursor);
      afterId = page.next_cursor;
    }
  }

  async getUserAvatar(
    userId: string,
    options: { ifNoneMatch?: string | null; maxBytes?: number } = {},
  ): Promise<AvatarResult> {
    const headers: Record<string, string> = {};
    if (this.accessToken) headers.authorization = `Bearer ${this.accessToken}`;
    if (options.ifNoneMatch) headers["If-None-Match"] = options.ifNoneMatch;
    const resp = await this.fetchImpl(
      `${this.baseUrl}/api/v1/users/${encodeURIComponent(userId)}/avatar`,
      { method: "GET", headers },
    );
    const etag = resp.headers.get("etag");
    if (resp.status === 304) {
      return { notModified: true, data: null, mimeType: null, etag };
    }
    if (!resp.ok) {
      if (resp.body) await resp.body.cancel().catch(() => {});
      const err = new CampfireClientError(
        `HTTP ${resp.status} for GET /api/v1/users/${userId}/avatar`,
      ) as CampfireClientError & { status?: number };
      err.status = resp.status;
      throw err;
    }
    const bytes = await readResponseBytesCapped(resp, options.maxBytes ?? 512 * 1024);
    return {
      notModified: false,
      data: new Uint8Array(bytes),
      mimeType: resp.headers.get("content-type") ?? "image/png",
      etag,
    };
  }

  async uploadAvatar(imageBytes: Uint8Array): Promise<UserDirectoryEntry> {
    return this.request<UserDirectoryEntry>("PUT", "/api/v1/users/me/avatar", {
      body: { image_b64: Buffer.from(imageBytes).toString("base64") },
    });
  }

  async deleteAvatar(): Promise<UserDirectoryEntry> {
    return this.request<UserDirectoryEntry>("DELETE", "/api/v1/users/me/avatar");
  }

  async listCustomEmojis(): Promise<CustomEmoji[]> {
    return this.request<CustomEmoji[]>("GET", "/api/v1/emojis");
  }

  async downloadCustomEmojiBlob(
    emojiId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
    const resp = await this.requestRaw(
      "GET",
      `/api/v1/emojis/${encodeURIComponent(emojiId)}/blob`,
    );
    return readResponseBytesCapped(resp, options.maxBytes ?? 512 * 1024);
  }

  async ensureBotDeviceRegistered(
    deviceId?: string,
    deviceLabel = "campfire-bot",
    labelKey?: Uint8Array,
  ): Promise<Record<string, unknown>> {
    if (!this.sigKeypair || !this.kemKeypair) {
      throw new CampfireClientError(
        "sigKeypair and kemKeypair are required to register a bot device",
      );
    }
    if (deviceId) this.deviceId = deviceId;

    try {
      const existingRows = await this.request<any[]>("GET", "/api/v1/keys/devices/me");
      if (Array.isArray(existingRows)) {
        const active = existingRows.find((row) => !row.revoked_at && row.device_id);
        if (active) {
          this.deviceId = String(active.device_id);
          return active as Record<string, unknown>;
        }
      }
    } catch (err) {
      if ((err as { status?: number }).status !== 401) throw err;
    }

    const deviceSelfSig = crypto.signDeviceSelfSig(
      this.sigKeypair.privateKey,
      this.deviceId,
      this.sigKeypair.publicKey,
      this.kemKeypair.publicKey,
    );
    const actualLabelKey = labelKey ?? crypto.deriveBotDeviceLabelKey(this.kemKeypair.privateKey);
    const encryptedLabel = crypto.VaultManager.encryptDeviceLabel(
      actualLabelKey,
      this.deviceId,
      deviceLabel,
    );
    try {
      return await this.request<Record<string, unknown>>("POST", "/api/v1/keys/devices", {
        body: {
          device_id: this.deviceId,
          device_label_ciphertext: crypto.b64Encode(encryptedLabel),
          ik_sig_pub: crypto.b64Encode(this.sigKeypair.publicKey),
          dk_kem_pub: crypto.b64Encode(this.kemKeypair.publicKey),
          device_self_sig: crypto.b64Encode(deviceSelfSig),
        },
      });
    } catch (err) {
      if ((err as { status?: number }).status === 409) {
        const rows = await this.request<any[]>("GET", "/api/v1/keys/devices/me");
        const match = rows.find(
          (row) => String(row.device_id ?? "").toLowerCase() === this.deviceId.toLowerCase(),
        );
        if (match) return match as Record<string, unknown>;
      }
      throw err;
    }
  }

  async registerBotCommands(commands: CommandSpec[]): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("PUT", "/api/v1/bots/me/commands", {
      body: {
        commands: commands.map((c) => ({
          name: c.name,
          description: c.description,
          args_schema: { options: c.options ?? [] },
        })),
      },
    });
  }

  async sendMessage(
    channelId: string,
    content: string | Embed | MessageEnvelope,
    options: {
      epoch?: number;
      replyToId?: string | null;
      messageId?: string;
      bridgedAuthor?: BridgedAuthor | null;
      attachments?: Record<string, unknown>[] | null;
      deniable?: boolean;
      pad?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    const deniable = options.deniable ?? false;
    const pad = options.pad ?? true;
    if (!deniable && !this.sigKeypair) {
      throw new CampfireClientError("sigKeypair is required to sign messages");
    }
    if (!this.userId) await this.getMe();
    const dmRatchet = this.getDmRatchet(channelId);
    if (deniable && !dmRatchet) {
      throw new CampfireClientError(
        "deniable_dm_v1 requires an active SPQR ratchet session for this 1:1 DM",
      );
    }
    let epoch = options.epoch;
    let cek: Buffer | undefined;
    if (epoch === undefined) {
      const latest = this.getLatestChannelCek(channelId);
      if (!latest) throw new MissingChannelKeyError(`No CEK cached for channel ${channelId}`);
      epoch = latest.epoch;
      cek = latest.cek;
    } else {
      cek = this.getChannelCek(channelId, epoch);
      if (!cek) {
        throw new MissingChannelKeyError(`No CEK cached for channel ${channelId} epoch ${epoch}`);
      }
    }

    const validatedBa = options.bridgedAuthor
      ? validateBridgedAuthor(options.bridgedAuthor)
      : undefined;
    let env: MessageEnvelope =
      typeof content === "string"
        ? buildTextEnvelope(content, {
            bridged_author: validatedBa,
            attachments: options.attachments ?? undefined,
          })
        : "kind" in content
          ? content
          : buildEmbedEnvelope(content);
    if (typeof content !== "string" && (validatedBa || options.attachments !== undefined)) {
      env = {
        ...env,
        ...(validatedBa ? { bridged_author: validatedBa } : {}),
        ...(options.attachments !== undefined
          ? {
              attachments:
                options.attachments === null
                  ? undefined
                  : options.attachments.map((a) => ({ ...a })),
            }
          : {}),
      };
    }

    const msgId = options.messageId ?? randomUUID();
    const rawPt = encodeEnvelope(env);
    let encNonce: Uint8Array;
    let encCiphertext: Uint8Array;
    let encAad: Uint8Array;
    let chainIndex: number | undefined;
    let ratchetHeaderDict: Record<string, unknown> | undefined;
    if (dmRatchet) {
      const paddedPt = pad ? crypto.padMessagePayload(rawPt) : rawPt;
      const frame = await dmRatchet.encrypt(paddedPt);
      encNonce = frame.nonce;
      encCiphertext = frame.ciphertext;
      encAad = frame.aad;
      chainIndex = Number(frame.header.msgIndex ?? frame.header.msg_index);
      ratchetHeaderDict = {
        dh_pub: crypto.b64Encode(frame.header.dhPub),
        prev_chain_len: frame.header.prevChainLen,
        msg_index: frame.header.msgIndex,
        dh_turn: frame.header.dhTurn,
        pq_epoch: frame.header.pqEpoch,
        ...(frame.header.pqPub ? { pq_pub: crypto.b64Encode(frame.header.pqPub) } : {}),
        ...(frame.header.pqCt ? { pq_ct: crypto.b64Encode(frame.header.pqCt) } : {}),
      };
    } else {
      const encrypted = crypto.encryptMessage({
        cek,
        channelId,
        objUuid: msgId,
        authorId: this.userId!,
        epoch,
        plaintext: rawPt,
        replyToId: options.replyToId,
        pad,
      });
      encNonce = encrypted.nonce;
      encCiphertext = encrypted.ciphertext;
      encAad = encrypted.aad;
    }
    const senderSigB64 = deniable
      ? null
      : crypto.b64Encode(
          crypto.signMessage(
            this.sigKeypair!.privateKey,
            encAad,
            encNonce,
            encCiphertext,
          ),
        );
    const msgBody: Record<string, unknown> = {
      id: msgId,
      sender_device_id: this.deviceId,
      epoch,
      reply_to_id: options.replyToId ?? null,
      message_type: "default",
      nonce: crypto.b64Encode(encNonce),
      ciphertext: crypto.b64Encode(encCiphertext),
      sender_sig: senderSigB64,
    };
    if (chainIndex !== undefined && ratchetHeaderDict) {
      msgBody.chain_index = chainIndex;
      msgBody.ratchet_header = ratchetHeaderDict;
    }
    return this.request<Record<string, unknown>>("POST", `/api/v1/channels/${channelId}/messages`, {
      body: msgBody,
    });
  }

  async importMessagesBatch(
    channelId: string,
    options: { epoch: number; items: ImportMessageItem[]; cek?: Uint8Array },
  ): Promise<ImportBatchResponse> {
    if (!this.sigKeypair) {
      throw new CampfireClientError("sigKeypair is required to sign imported messages");
    }
    const epoch = options.epoch;
    if (!Number.isInteger(epoch) || epoch < 1) {
      throw new RangeError(`epoch must be a positive integer >= 1, got ${epoch}`);
    }
    if (!options.items.length || options.items.length > 100) {
      throw new RangeError(
        `importMessagesBatch requires 1..100 items, got ${options.items.length}`,
      );
    }
    if (!this.userId) await this.getMe();
    const cek = options.cek
      ? Buffer.from(options.cek)
      : this.getChannelCek(channelId, epoch);
    if (!cek) {
      throw new MissingChannelKeyError(`No CEK cached for channel ${channelId} epoch ${epoch}`);
    }
    if (cek.length !== crypto.AES256GCM_KEY_LEN) {
      throw new RangeError(`CEK must be ${crypto.AES256GCM_KEY_LEN} bytes`);
    }

    const messages: Record<string, unknown>[] = [];
    for (const item of options.items) {
      const msgId = item.id ?? randomUUID();
      const replyToId = item.reply_to_id ?? null;
      const messageType = item.message_type ?? "default";
      if (messageType !== "default" && messageType !== "system") {
        throw new Error(`Invalid imported message_type: ${String(messageType)}`);
      }
      let env: MessageEnvelope;
      if (item.envelope) {
        env = item.envelope;
      } else if (typeof item.body === "string") {
        env = buildTextEnvelope(item.body, {
          archived_origin: item.archived_origin,
          attachments: item.attachments,
        });
      } else {
        throw new Error("Each imported item must provide 'envelope' or string 'body'");
      }
      const encrypted = crypto.encryptMessage({
        cek,
        channelId,
        objUuid: msgId,
        authorId: this.userId!,
        epoch,
        plaintext: encodeEnvelope(env),
        replyToId,
      });
      if (encrypted.ciphertext.length < 16 || encrypted.ciphertext.length > 65536) {
        throw new RangeError(
          `Encrypted ciphertext length ${encrypted.ciphertext.length} outside 16..65536 bytes`,
        );
      }
      const sig = crypto.signMessage(
        this.sigKeypair.privateKey,
        encrypted.aad,
        encrypted.nonce,
        encrypted.ciphertext,
      );
      const wire: Record<string, unknown> = {
        id: msgId,
        epoch,
        reply_to_id: replyToId,
        message_type: messageType,
        nonce: crypto.b64Encode(encrypted.nonce),
        ciphertext: crypto.b64Encode(encrypted.ciphertext),
        sender_sig: crypto.b64Encode(sig),
        attachment_ids: item.attachment_ids ? [...item.attachment_ids] : [],
      };
      if (item.created_at && item.created_at.trim()) {
        wire.created_at = item.created_at.trim();
      }
      messages.push(wire);
    }

    // Chunk serialized JSON payloads to <= 4 MiB so padded batches never trip Caddy's 10MB cap.
    const maxChunkBytes = 4 * 1024 * 1024;
    const chunks: Record<string, unknown>[][] = [];
    let current: Record<string, unknown>[] = [];
    let currentBytes = 64;
    for (const msg of messages) {
      const msgBytes = JSON.stringify(msg).length + 1;
      if (current.length > 0 && currentBytes + msgBytes > maxChunkBytes) {
        chunks.push(current);
        current = [msg];
        currentBytes = 64 + msgBytes;
      } else {
        current.push(msg);
        currentBytes += msgBytes;
      }
    }
    if (current.length > 0) chunks.push(current);

    let lastResp: ImportBatchResponse | undefined;
    let totalImported = 0;
    let totalSkipped = 0;
    const allImportedIds: string[] = [];
    for (const chunk of chunks) {
      const res = await this.request<ImportBatchResponse>(
        "POST",
        `/api/v1/channels/${encodeURIComponent(channelId)}/messages/import-batch`,
        {
          body: {
            sender_device_id: this.deviceId,
            messages: chunk,
          },
          retryOn429: true,
        },
      );
      lastResp = res;
      totalImported += Number(res.imported_count ?? 0) || 0;
      totalSkipped += Number(res.skipped_duplicate_count ?? 0) || 0;
      if (Array.isArray(res.imported_ids)) {
        allImportedIds.push(...res.imported_ids);
      }
    }
    if (chunks.length > 1 && lastResp) {
      return {
        ...lastResp,
        imported_count: totalImported,
        skipped_duplicate_count: totalSkipped,
        imported_ids: allImportedIds,
      };
    }
    return lastResp!;
  }

  async sendToyEvent(
    channelId: string,
    toyEvent: ToyEvent,
    options: { epoch?: number; replyToId?: string | null; messageId?: string } = {},
  ): Promise<Record<string, unknown>> {
    const env = buildToyEventEnvelope(toyEvent);
    return this.sendMessage(channelId, env, options);
  }

  async editMessage(
    channelId: string,
    messageId: string,
    content: string | Embed | MessageEnvelope,
    epochOrOptions?: number | { epoch?: number; deniable?: boolean; pad?: boolean },
  ): Promise<Record<string, unknown>> {
    const deniable = typeof epochOrOptions === "object" ? (epochOrOptions?.deniable ?? false) : false;
    const pad = typeof epochOrOptions === "object" ? (epochOrOptions?.pad ?? true) : true;
    if (deniable) {
      throw new CampfireClientError(
        "deniable_dm_v1 static-CEK edits are disallowed; edits must carry sender_sig",
      );
    }
    if (!deniable && !this.sigKeypair) {
      throw new CampfireClientError("sigKeypair is required to sign message edits");
    }
    if (!this.userId) await this.getMe();
    let epoch = typeof epochOrOptions === "number" ? epochOrOptions : epochOrOptions?.epoch;
    let cek: Buffer | undefined;
    if (epoch === undefined) {
      const latest = this.getLatestChannelCek(channelId);
      if (!latest) throw new MissingChannelKeyError(`No CEK cached for channel ${channelId}`);
      epoch = latest.epoch;
      cek = latest.cek;
    } else {
      cek = this.getChannelCek(channelId, epoch);
      if (!cek) {
        throw new MissingChannelKeyError(`No CEK cached for channel ${channelId} epoch ${epoch}`);
      }
    }

    const env: MessageEnvelope =
      typeof content === "string"
        ? buildTextEnvelope(content)
        : "kind" in content
          ? content
          : buildEmbedEnvelope(content);

    const encrypted = crypto.encryptMessageEdit({
      cek,
      channelId,
      messageId,
      authorId: this.userId!,
      epoch,
      plaintext: encodeEnvelope(env),
      pad,
    });
    const senderSigB64 = deniable
      ? null
      : crypto.b64Encode(
          crypto.signMessageEdit(
            this.sigKeypair!.privateKey,
            encrypted.aad,
            encrypted.nonce,
            encrypted.ciphertext,
          ),
        );
    return this.request<Record<string, unknown>>(
      "PATCH",
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
      {
        body: {
          sender_device_id: this.deviceId,
          epoch,
          nonce: crypto.b64Encode(encrypted.nonce),
          ciphertext: crypto.b64Encode(encrypted.ciphertext),
          sender_sig: senderSigB64,
        },
      },
    );
  }

  async deleteMessage(channelId: string, messageId: string): Promise<void> {
    await this.request<void>(
      "DELETE",
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
    );
  }

  async decryptMessagePayload(
    row: Record<string, any>,
    options: {
      requireValidSignature?: boolean;
      allowDeniable1to1?: boolean;
      channelIsArchived?: boolean;
      activeBridges?: readonly BridgeBadge[];
      knownCampfireHandles?: Iterable<string>;
      localHomeDomain?: string | null;
    } = {},
  ): Promise<DecryptedMessage> {
    const requireValidSignature = options.requireValidSignature ?? true;
    const allowDeniable1to1 = options.allowDeniable1to1 ?? false;
    const channelIsArchived = options.channelIsArchived ?? false;
    const channelId = String(row.channel_id);
    const epoch = Number(row.epoch);
    let cek = this.getChannelCek(channelId, epoch);
    if (!cek) {
      const latest = this.getLatestChannelCek(channelId);
      const sinceEpoch = latest && epoch > latest.epoch ? latest.epoch + 1 : 1;
      await this.fetchAndUnwrapEnvelopes(channelId, sinceEpoch);
      cek = this.getChannelCek(channelId, epoch);
    }
    if (!cek) {
      throw new MissingChannelKeyError(`No CEK available for ${channelId} epoch ${epoch}`);
    }
    const msgId = String(row.id);
    const hasRatchet =
      (row.chain_index !== null && row.chain_index !== undefined) ||
      (row.ratchet_header !== null && row.ratchet_header !== undefined);
    const dmRatchet = hasRatchet ? this.getDmRatchet(channelId) : undefined;
    if (hasRatchet && (!dmRatchet || !row.ratchet_header || typeof row.ratchet_header !== "object")) {
      throw new crypto.CampfireCryptoError(
        `unsupported_ratchet_envelope: message ${msgId} uses Phase 14.5 ratchet headers`,
      );
    }
    const authorId = String(row.author_id);
    const senderDeviceId = String(row.sender_device_id);
    const replyToId = row.reply_to_id ? String(row.reply_to_id) : null;
    const nonce = crypto.b64Decode(String(row.nonce));
    const ciphertext = crypto.b64Decode(String(row.ciphertext));
    let hasSig = false;
    let senderSig = Buffer.alloc(0);
    if (row.sender_sig === null || row.sender_sig === undefined) {
      hasSig = false;
    } else if (typeof row.sender_sig === "string" && row.sender_sig.length > 0) {
      hasSig = true;
      try {
        if (
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
            row.sender_sig,
          )
        ) {
          throw new Error("Invalid base64 encoding");
        }
        senderSig = crypto.b64Decode(row.sender_sig);
      } catch {
        if (requireValidSignature) {
          throw new crypto.CampfireCryptoError(`Malformed sender_sig on message ${msgId}`);
        }
        senderSig = Buffer.alloc(0);
      }
    } else {
      hasSig = true;
      if (requireValidSignature) {
        throw new crypto.CampfireCryptoError(`Malformed sender_sig on message ${msgId}`);
      }
    }
    const msgType = String(row.message_type ?? "default");
    const deniableAccepted =
      allowDeniable1to1 && !hasSig && msgType === "default" && hasRatchet && Boolean(dmRatchet);
    let senderKey = hasSig || deniableAccepted ? this.getCachedDeviceKey(senderDeviceId) : undefined;
    if ((hasSig || deniableAccepted) && !senderKey) {
      await this.fetchChannelKeysRateLimited(channelId, true);
      senderKey = this.getCachedDeviceKey(senderDeviceId);
    }
    if (
      deniableAccepted &&
      requireValidSignature &&
      (!senderKey ||
        (senderKey.user_id && senderKey.user_id.toLowerCase() !== authorId.toLowerCase()))
    ) {
      throw new crypto.CampfireCryptoError(
        `Deniable 1:1 DM ${msgId} sender device ${senderDeviceId} is missing or does not belong to author`,
      );
    }
    let sigValid = false;
    let plaintext: Buffer;
    if (hasRatchet && dmRatchet && row.ratchet_header && typeof row.ratchet_header === "object") {
      const rh = row.ratchet_header as Record<string, any>;
      const header = {
        dhPub: crypto.b64Decode(String(rh.dh_pub)),
        prevChainLen: Number(rh.prev_chain_len),
        msgIndex: Number(rh.msg_index),
        dhTurn: Number(rh.dh_turn),
        pqEpoch: Number(rh.pq_epoch),
        pqPub: rh.pq_pub ? crypto.b64Decode(String(rh.pq_pub)) : null,
        pqCt: rh.pq_ct ? crypto.b64Decode(String(rh.pq_ct)) : null,
      };
      const extraInput = Buffer.concat([
        header.pqCt ?? Buffer.alloc(0),
        header.pqPub ?? Buffer.alloc(0),
      ]);
      const digest = new Uint8Array(
        await globalThis.crypto.subtle.digest("SHA-384", extraInput),
      );
      const spqrAad = Buffer.from(
        `campfire-dm-ratchet-aad-v1|${dmRatchet.dmId}|${Buffer.from(header.dhPub).toString("hex")}|${header.prevChainLen}|${header.msgIndex}|${header.dhTurn}|${header.pqEpoch}|${Buffer.from(digest).toString("hex")}`,
        "utf8",
      );
      sigValid =
        senderKey && senderSig.length > 0
          ? crypto.verifyMessageSig(senderKey.ik_sig_pub, spqrAad, nonce, ciphertext, senderSig)
          : false;
      if (requireValidSignature && !sigValid && !deniableAccepted) {
        throw new crypto.CampfireCryptoError(
          `Message ${msgId} from device ${senderDeviceId} failed hybrid Ed25519+ML-DSA-65 ratchet signature verification`,
        );
      }
      const paddedPt = await dmRatchet.decrypt({ header, nonce, ciphertext, aad: spqrAad });
      plaintext = Buffer.from(crypto.unpadMessagePayload(paddedPt));
    } else if (row.edited_at) {
      const editAad = crypto.buildMessageEditAad(channelId, msgId, authorId, epoch);
      if (senderKey && senderSig.length > 0) {
        const sigPayload = Buffer.concat([editAad, Buffer.from("|", "utf8"), nonce, ciphertext]);
        sigValid = crypto.sigVerify(
          senderKey.ik_sig_pub,
          sigPayload,
          senderSig,
          crypto.MSG_EDIT_SIG_DOMAIN,
        );
      }
      if (requireValidSignature && !sigValid && !deniableAccepted) {
        throw new crypto.CampfireCryptoError(
          `Message ${msgId} from device ${senderDeviceId} failed hybrid Ed25519+ML-DSA-65 edit signature verification`,
        );
      }
      const kObj = crypto.deriveObjectKey(cek, nonce, msgId);
      plaintext = Buffer.from(
        crypto.unpadMessagePayload(crypto.aeadDecrypt(kObj, nonce, ciphertext, editAad)),
      );
      kObj.fill(0);
    } else {
      const aad = crypto.buildMessageAad(channelId, msgId, authorId, epoch, replyToId);
      sigValid =
        senderKey && senderSig.length > 0
          ? crypto.verifyMessageSig(senderKey.ik_sig_pub, aad, nonce, ciphertext, senderSig)
          : false;
      if (requireValidSignature && !sigValid && !deniableAccepted) {
        throw new crypto.CampfireCryptoError(
          `Message ${msgId} from device ${senderDeviceId} failed hybrid Ed25519+ML-DSA-65 signature verification`,
        );
      }
      plaintext = crypto.decryptMessage({
        cek,
        channelId,
        objUuid: msgId,
        authorId,
        epoch,
        nonce,
        ciphertext,
        replyToId,
      });
    }
    const env = parseMessageEnvelope(plaintext, { unpad: false });
    return {
      id: msgId,
      channel_id: channelId,
      author_id: authorId,
      sender_device_id: senderDeviceId,
      epoch,
      envelope: env,
      signature_valid: sigValid,
      reply_to_id: replyToId,
      message_type: String(row.message_type ?? "default"),
      created_at: row.created_at ? String(row.created_at) : null,
      edited_at: row.edited_at ? String(row.edited_at) : null,
      archived_origin: resolveArchivedOrigin(env, channelIsArchived),
      bridged_author: resolveBridgedAuthor(authorId, env.bridged_author, {
        activeBridges: options.activeBridges,
        knownCampfireHandles: options.knownCampfireHandles,
        localHomeDomain: options.localHomeDomain,
      }),
      deniable: deniableAccepted,
      requires_delivery_ack: Boolean(row.requires_delivery_ack),
    };
  }

  async listMessagesPage(
    channelId: string,
    options: ListMessagesOptions = {},
  ): Promise<MessageHistoryPage> {
    const limit = Math.max(1, Math.min(100, Math.floor(options.limit ?? 50)));
    const requireValidSignature = options.requireValidSignature ?? true;
    const skipUndecryptable = options.skipUndecryptable ?? true;
    const autoFetchEnvelopes = options.autoFetchEnvelopes ?? true;
    const allowDeniable1to1 = options.allowDeniable1to1 ?? false;
    const channelIsArchived = options.channelIsArchived ?? false;

    const params = new URLSearchParams();
    params.set("paginated", "true");
    params.set("limit", String(limit));
    const cursorId = options.beforeId ?? options.before;
    if (cursorId) params.set("before_id", cursorId);
    if (options.beforeCreatedAt) params.set("before_created_at", options.beforeCreatedAt);

    const raw = await this.request<any>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages?${params.toString()}`,
    );
    const isPage = raw && typeof raw === "object" && !Array.isArray(raw);
    const rows: any[] = isPage
      ? Array.isArray(raw.messages)
        ? raw.messages
        : []
      : Array.isArray(raw)
        ? raw
        : [];
    const hasMore = isPage ? Boolean(raw.has_more) : false;
    const nextBeforeId = isPage && raw.next_before_id ? String(raw.next_before_id) : null;
    const nextBeforeCreatedAt =
      isPage && raw.next_before_created_at ? String(raw.next_before_created_at) : null;

    const out: DecryptedMessage[] = [];
    const skipped: UndecryptableMessageEntry[] = [];
    const missingEpochs = new Set<number>();
    let attemptedEnvelopeFetch = false;

    for (const r of rows) {
      if (r.deleted_at) continue;
      const epoch = Number(r.epoch);
      if (!this.getChannelCek(channelId, epoch)) {
        if (autoFetchEnvelopes && !attemptedEnvelopeFetch) {
          attemptedEnvelopeFetch = true;
          try {
            await this.fetchAndUnwrapEnvelopes(channelId, 1);
          } catch (err) {
            if (err instanceof TofuKeyMismatchError) throw err;
            if (err instanceof CampfireClientError && err.statusCode === 401) throw err;
          }
        }
        if (!this.getChannelCek(channelId, epoch)) {
          const missErr = new MissingChannelKeyError(
            `No CEK available for ${channelId} epoch ${epoch}`,
          );
          if (!skipUndecryptable) throw missErr;
          if (Number.isFinite(epoch) && epoch > 0) missingEpochs.add(epoch);
          skipped.push({
            id: String(r.id ?? ""),
            channel_id: String(r.channel_id ?? channelId),
            author_id: String(r.author_id ?? ""),
            sender_device_id: String(r.sender_device_id ?? ""),
            epoch: Number.isFinite(epoch) ? epoch : 0,
            created_at: r.created_at ? String(r.created_at) : null,
            reason: "missing_key",
            detail: missErr.message,
          });
          continue;
        }
      }
      try {
        out.push(
          await this.decryptMessagePayload(r, {
            requireValidSignature,
            allowDeniable1to1,
            channelIsArchived,
            activeBridges: options.activeBridges,
            knownCampfireHandles: options.knownCampfireHandles,
            localHomeDomain: options.localHomeDomain,
          }),
        );
      } catch (err) {
        if (err instanceof TofuKeyMismatchError) throw err;
        if (!skipUndecryptable) throw err;
        const detail = err instanceof Error ? err.message : String(err);
        let reason: UndecryptableMessageReason;
        if (err instanceof MissingChannelKeyError) {
          reason = "missing_key";
          if (Number.isFinite(epoch) && epoch > 0) missingEpochs.add(epoch);
        } else if (detail.toLowerCase().includes("unknown sender device")) {
          reason = "unknown_device";
        } else if (detail.toLowerCase().includes("signature")) {
          reason = "invalid_signature";
        } else {
          reason = "decrypt_failed";
        }
        skipped.push({
          id: String(r.id ?? ""),
          channel_id: String(r.channel_id ?? channelId),
          author_id: String(r.author_id ?? ""),
          sender_device_id: String(r.sender_device_id ?? ""),
          epoch: Number.isFinite(epoch) ? epoch : 0,
          created_at: r.created_at ? String(r.created_at) : null,
          reason,
          detail,
        });
      }
    }

    return {
      messages: out,
      has_more: hasMore,
      next_before_id: nextBeforeId,
      next_before_created_at: nextBeforeCreatedAt,
      skipped,
      missing_epochs: [...missingEpochs].sort((a, b) => a - b),
    };
  }

  async listMessages(
    channelId: string,
    options: ListMessagesOptions & { paginated: true },
  ): Promise<MessageHistoryPage>;
  async listMessages(
    channelId: string,
    limitOrOptions?: number | (ListMessagesOptions & { paginated?: false }),
  ): Promise<DecryptedMessage[]>;
  async listMessages(
    channelId: string,
    limitOrOptions: number | ListMessagesOptions = 50,
  ): Promise<DecryptedMessage[] | MessageHistoryPage> {
    const opts: ListMessagesOptions =
      typeof limitOrOptions === "number" ? { limit: limitOrOptions } : limitOrOptions;
    const page = await this.listMessagesPage(channelId, opts);
    if (opts.paginated) return page;
    return page.messages;
  }

  async *iterMessages(
    channelId: string,
    options: {
      pageSize?: number;
      maxMessages?: number;
      requireValidSignature?: boolean;
      skipUndecryptable?: boolean;
      autoFetchEnvelopes?: boolean;
      channelIsArchived?: boolean;
      activeBridges?: readonly BridgeBadge[];
      knownCampfireHandles?: Iterable<string>;
      localHomeDomain?: string | null;
    } = {},
  ): AsyncGenerator<DecryptedMessage> {
    const maxMessages = options.maxMessages;
    if (maxMessages !== undefined && maxMessages <= 0) return;
    const clampedPageSize = Math.max(1, Math.min(100, Math.floor(options.pageSize ?? 50)));
    let yielded = 0;
    let beforeId: string | undefined;
    let beforeCreatedAt: string | undefined;
    const seenCursors = new Set<string>();
    while (true) {
      const reqLimit =
        maxMessages !== undefined ? Math.min(clampedPageSize, maxMessages - yielded) : clampedPageSize;
      const page = await this.listMessagesPage(channelId, {
        limit: reqLimit,
        beforeId,
        beforeCreatedAt,
        requireValidSignature: options.requireValidSignature,
        skipUndecryptable: options.skipUndecryptable,
        autoFetchEnvelopes: options.autoFetchEnvelopes,
        channelIsArchived: options.channelIsArchived,
        activeBridges: options.activeBridges,
        knownCampfireHandles: options.knownCampfireHandles,
        localHomeDomain: options.localHomeDomain,
      });
      for (const msg of page.messages) {
        yield msg;
        yielded += 1;
        if (maxMessages !== undefined && yielded >= maxMessages) return;
      }
      if (!page.has_more) return;
      if (!page.next_before_id && !page.next_before_created_at) return;
      const cursorKey = `${page.next_before_created_at ?? ""}|${page.next_before_id ?? ""}`;
      if (seenCursors.has(cursorKey)) return;
      seenCursors.add(cursorKey);
      beforeId = page.next_before_id ?? undefined;
      beforeCreatedAt = page.next_before_created_at ?? undefined;
    }
  }

  // ------------------------------------------------------------------
  // Phase 9.8: DM Calling, Attachments & P2P File Signaling
  // ------------------------------------------------------------------

  private static validateCrossOriginHostUrl(
    hostApiBaseUrl: string,
    hostDomain: string,
    options: { allowLoopbackHttp?: boolean; allowlistHosts?: string[] } = {},
  ): string {
    const cleaned = hostApiBaseUrl.trim().replace(/\/+$/, "");
    if (!cleaned || /[\u0000-\u0020\u007f]/.test(cleaned)) {
      throw new CampfireClientError("Invalid host_api_base_url");
    }
    if (cleaned.includes("#")) {
      throw new CampfireClientError("host_api_base_url must not contain fragments");
    }
    let parsed: URL;
    try {
      parsed = new URL(cleaned);
    } catch {
      throw new CampfireClientError("host_api_base_url is malformed");
    }
    if (parsed.username || parsed.password || parsed.host.includes("@")) {
      throw new CampfireClientError("host_api_base_url must not contain userinfo credentials");
    }
    const host = normalizeHostname(parsed.hostname);
    const expected = normalizeHostname(hostDomain);
    if (!host || !expected || host !== expected) {
      throw new CampfireClientError(
        `host_api_base_url host '${host}' does not match host_domain '${expected}'`,
      );
    }
    const allowSet = new Set(
      (options.allowlistHosts ?? []).filter((h) => h && h.trim()).map((h) => normalizeHostname(h)),
    );
    if (parsed.protocol === "http:") {
      const isLoopback = Boolean(options.allowLoopbackHttp && LOOPBACK_HOSTS.has(host));
      if (!isLoopback && !allowSet.has(host)) {
        throw new CampfireClientError(
          `Insecure host_api_base_url scheme 'http:' for host '${host}'; https:// is required`,
        );
      }
    } else if (parsed.protocol !== "https:") {
      throw new CampfireClientError(
        `Unsupported host_api_base_url scheme '${parsed.protocol}'; https:// is required`,
      );
    }
    return cleaned;
  }

  private parseDmCallState(raw: any): DmCallState {
    return {
      call_id: String(raw.call_id),
      dm_id: String(raw.dm_id),
      initiator_id: String(raw.initiator_id),
      initiator_handle: String(raw.initiator_handle),
      call_type: String(raw.call_type) as DmCallType,
      status: String(raw.status),
      host_domain: String(raw.host_domain),
      host_api_base_url: String(raw.host_api_base_url),
      is_federated: Boolean(raw.is_federated ?? false),
      is_group: Boolean(raw.is_group ?? false),
      ring_expires_in_seconds: Number(raw.ring_expires_in_seconds ?? 0),
      ringing_user_ids: Array.isArray(raw.ringing_user_ids)
        ? raw.ringing_user_ids.map((u: unknown) => String(u))
        : [],
      accepted_user_ids: Array.isArray(raw.accepted_user_ids)
        ? raw.accepted_user_ids.map((u: unknown) => String(u))
        : [],
      declined_user_ids: Array.isArray(raw.declined_user_ids)
        ? raw.declined_user_ids.map((u: unknown) => String(u))
        : [],
      created_at: String(raw.created_at ?? ""),
    };
  }

  async getDmCall(dmId: string): Promise<DmCallState | null> {
    const raw = await this.request<any | null>(
      "GET",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call`,
    );
    return raw ? this.parseDmCallState(raw) : null;
  }

  async ringDmCall(dmId: string, callType: DmCallType = "audio"): Promise<DmCallState> {
    if (callType !== "audio" && callType !== "video") {
      throw new Error(`callType must be 'audio' or 'video', got '${String(callType)}'`);
    }
    const raw = await this.request<any>("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/call/ring`, {
      body: { call_type: callType },
    });
    return this.parseDmCallState(raw);
  }

  async acceptDmCall(dmId: string, callId: string): Promise<DmCallAcceptResult> {
    const raw = await this.request<any>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call/accept`,
      { body: { call_id: callId } },
    );
    const fedRaw = raw.federated_join;
    const federated_join: FederatedCallJoinInfo | null =
      fedRaw && typeof fedRaw === "object"
        ? {
            host_domain: String(fedRaw.host_domain),
            host_api_base_url: String(fedRaw.host_api_base_url),
            passport: String(fedRaw.passport),
            dm_id: String(fedRaw.dm_id),
          }
        : null;
    return { call: this.parseDmCallState(raw.call), federated_join };
  }

  async declineDmCall(
    dmId: string,
    callId: string,
    options: { reason?: string } = {},
  ): Promise<DmCallActionResult> {
    const body: Record<string, unknown> = { call_id: callId };
    if (options.reason !== undefined) body.reason = options.reason;
    const raw = await this.request<any>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call/decline`,
      { body },
    );
    return {
      call: this.parseDmCallState(raw.call),
      ended: Boolean(raw.ended ?? false),
      reason: raw.reason !== undefined && raw.reason !== null ? String(raw.reason) : null,
    };
  }

  async endDmCall(
    dmId: string,
    options: { callId?: string } = {},
  ): Promise<DmCallActionResult> {
    const body: Record<string, unknown> = {};
    if (options.callId !== undefined) body.call_id = options.callId;
    const raw = await this.request<any>("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/call/end`, {
      body,
    });
    return {
      call: this.parseDmCallState(raw.call),
      ended: Boolean(raw.ended ?? false),
      reason: raw.reason !== undefined && raw.reason !== null ? String(raw.reason) : null,
    };
  }

  async joinDmCall(
    dmId: string,
    options: {
      epoch?: number;
      cek?: Uint8Array;
      federatedJoin?: FederatedCallJoinInfo | null;
      allowLoopbackHttp?: boolean;
      allowlistHosts?: string[];
      hostFetchImpl?: typeof fetch;
    } = {},
  ): Promise<DmCallJoinResult> {
    let data: any;
    let targetDmId: string;
    let isFederated = false;
    let hostDomain: string | null = null;

    if (options.federatedJoin) {
      const fj = options.federatedJoin;
      if (fj.dm_id.trim().toLowerCase() !== dmId.trim().toLowerCase()) {
        throw new CampfireClientError("federatedJoin.dm_id does not match requested dmId");
      }
      const hostBase = CampfireClient.validateCrossOriginHostUrl(
        fj.host_api_base_url,
        fj.host_domain,
        {
          allowLoopbackHttp: options.allowLoopbackHttp,
          allowlistHosts: options.allowlistHosts,
        },
      );
      // Strict cross-origin isolation: fresh client with zero home credentials.
      const hostClient = new CampfireClient(hostBase, {
        tofuStore: this.tofu,
        fetchImpl: options.hostFetchImpl,
      });
      await hostClient.exchangeGuestPassport(fj.passport, { applyToken: true });
      data = await hostClient.request<any>(
        "POST",
        `/api/v1/channels/${encodeURIComponent(fj.dm_id)}/join`,
      );
      targetDmId = fj.dm_id;
      isFederated = true;
      hostDomain = fj.host_domain.trim().toLowerCase();
    } else {
      data = await this.request<any>("POST", `/api/v1/channels/${encodeURIComponent(dmId)}/join`);
      targetDmId = dmId;
    }

    const currentEpoch = Number(data.current_key_epoch);
    const mekEpoch = options.epoch ?? currentEpoch;
    validatePositiveInt("epoch", mekEpoch);
    const resolvedCek = options.cek ?? this.getChannelCek(targetDmId, mekEpoch);
    const mek = resolvedCek ? crypto.deriveMek(resolvedCek, targetDmId, mekEpoch) : null;

    return {
      livekit_url: String(data.livekit_url),
      token: String(data.token),
      room_name: String(data.room_name),
      expires_in_seconds: Number(data.expires_in_seconds),
      reservation_expires_in_seconds: Number(data.reservation_expires_in_seconds ?? 0),
      current_key_epoch: currentEpoch,
      mek,
      is_federated: isFederated,
      host_domain: hostDomain,
      room_snapshot:
        data.room_snapshot && typeof data.room_snapshot === "object"
          ? (data.room_snapshot as Record<string, unknown>)
          : {},
    };
  }

  async startStream(
    channelId: string,
    options: {
      streamType?: string;
      preset?: string;
      hasAudio?: boolean;
      surfaceId?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      stream_type: options.streamType ?? "screen",
      preset: options.preset ?? "720p30",
      has_audio: options.hasAudio ?? false,
    };
    if (options.surfaceId !== undefined) body.surface_id = options.surfaceId;
    return this.request<Record<string, unknown>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/streams/start`,
      { body },
    );
  }

  async stopStream(channelId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/streams/stop`,
    );
  }

  async uploadAttachment(
    channelId: string,
    encryptedBlob: Uint8Array,
    options: { attachmentId?: string } = {},
  ): Promise<Record<string, unknown>> {
    const extraHeaders: Record<string, string> = {
      "content-type": "application/octet-stream",
    };
    if (options.attachmentId && options.attachmentId.trim()) {
      extraHeaders["x-attachment-id"] = options.attachmentId.trim();
    }
    const resp = await this.requestRaw(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/attachments`,
      { rawBody: encryptedBlob, extraHeaders, retryOn429: true },
    );
    const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
    return JSON.parse(text) as Record<string, unknown>;
  }

  async uploadAttachmentPreview(
    attachmentId: string,
    encryptedPreview: Uint8Array,
  ): Promise<Record<string, unknown>> {
    const resp = await this.requestRaw(
      "POST",
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`,
      {
        rawBody: encryptedPreview,
        extraHeaders: { "content-type": "application/octet-stream" },
        retryOn429: true,
      },
    );
    const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
    return JSON.parse(text) as Record<string, unknown>;
  }

  async downloadAttachment(
    attachmentId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
    const resp = await this.requestRaw(
      "GET",
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}`,
    );
    return readResponseBytesCapped(resp, options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES);
  }

  async downloadAttachmentPreview(
    attachmentId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
    const resp = await this.requestRaw(
      "GET",
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`,
    );
    return readResponseBytesCapped(resp, options.maxBytes ?? MAX_ATTACHMENT_PREVIEW_BYTES);
  }

  async getIceServers(): Promise<IceServerConfig[]> {
    const raw = await this.request<{ ice_servers?: any[] }>("GET", "/api/v1/p2p/ice-servers");
    return (raw.ice_servers ?? []).map((item) => ({
      urls: Array.isArray(item.urls) ? item.urls.map((u: unknown) => String(u)) : [],
      username: item.username !== undefined && item.username !== null ? String(item.username) : null,
      credential:
        item.credential !== undefined && item.credential !== null ? String(item.credential) : null,
    }));
  }

  async sendP2pSignal(params: {
    dmId: string;
    transferId: string;
    targetUserId: string;
    signalType: string;
    epoch: number;
    senderDeviceId: string;
    nonce: string;
    ciphertext: string;
    senderSig: string;
    targetDeviceId?: string | null;
  }): Promise<Record<string, unknown>> {
    if (!crypto.P2P_VALID_SIGNAL_TYPES.has(params.signalType)) {
      throw new Error(`Invalid P2P signalType: '${params.signalType}'`);
    }
    validatePositiveInt("epoch", params.epoch);
    const body: Record<string, unknown> = {
      transfer_id: params.transferId,
      target_user_id: params.targetUserId,
      signal_type: params.signalType,
      epoch: params.epoch,
      sender_device_id: params.senderDeviceId,
      nonce: params.nonce,
      ciphertext: params.ciphertext,
      sender_sig: params.senderSig,
    };
    if (params.targetDeviceId !== undefined && params.targetDeviceId !== null) {
      body.target_device_id = params.targetDeviceId;
    }
    return this.request<Record<string, unknown>>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(params.dmId)}/p2p-signal`,
      { body },
    );
  }

  async sendP2pSignalEncrypted(params: {
    dmId: string;
    transferId: string;
    targetUserId: string;
    signalType: string;
    epoch: number;
    payload: Uint8Array | Record<string, unknown>;
    targetDeviceId?: string | null;
    cek?: Uint8Array;
    senderDeviceId?: string;
    senderUserId?: string;
    senderIkSigPriv?: Uint8Array;
    nonce?: Uint8Array;
  }): Promise<Record<string, unknown>> {
    if (!crypto.P2P_VALID_SIGNAL_TYPES.has(params.signalType)) {
      throw new Error(`Invalid P2P signalType: '${params.signalType}'`);
    }
    validatePositiveInt("epoch", params.epoch);
    const cek = params.cek ?? this.getChannelCek(params.dmId, params.epoch);
    if (!cek) {
      throw new MissingChannelKeyError(`No CEK cached for DM ${params.dmId} epoch ${params.epoch}`);
    }
    const senderUserId = params.senderUserId ?? this.userId;
    if (!senderUserId) {
      throw new CampfireClientError("senderUserId or client.userId is required");
    }
    const senderPriv = params.senderIkSigPriv ?? this.sigKeypair?.privateKey;
    if (!senderPriv) {
      throw new CampfireClientError("senderIkSigPriv or client.sigKeypair is required");
    }
    const rawPt =
      params.payload instanceof Uint8Array
        ? params.payload
        : Buffer.from(JSON.stringify(params.payload), "utf8");
    const enc = crypto.encryptP2pSignal({
      cek,
      dmId: params.dmId,
      transferId: params.transferId,
      senderUserId,
      epoch: params.epoch,
      plaintext: rawPt,
      senderIkSigPriv: senderPriv,
      nonce: params.nonce,
    });
    return this.sendP2pSignal({
      dmId: params.dmId,
      transferId: params.transferId,
      targetUserId: params.targetUserId,
      targetDeviceId: params.targetDeviceId,
      signalType: params.signalType,
      epoch: params.epoch,
      senderDeviceId: params.senderDeviceId ?? this.deviceId,
      nonce: crypto.b64Encode(enc.nonce),
      ciphertext: crypto.b64Encode(enc.ciphertext),
      senderSig: crypto.b64Encode(enc.senderSig),
    });
  }

  async decryptP2pSignalEvent(
    eventPayload: Record<string, any>,
    options: {
      cek?: Uint8Array;
      senderIkSigPub?: Uint8Array;
      verifyTofu?: boolean;
    } = {},
  ): Promise<Buffer> {
    const dmId = String(eventPayload.dm_id);
    const transferId = String(eventPayload.transfer_id);
    const senderUserId = String(eventPayload.sender_user_id);
    const senderDeviceId = String(eventPayload.sender_device_id);
    const signalType = String(eventPayload.signal_type ?? "");
    const epoch = validatePositiveInt("epoch", Number(eventPayload.epoch));
    if (!crypto.P2P_VALID_SIGNAL_TYPES.has(signalType)) {
      throw new crypto.DecryptionError(`Invalid P2P signal_type: '${signalType}'`);
    }

    let senderPub = options.senderIkSigPub;
    if (!senderPub) {
      let dk = this.getCachedDeviceKey(senderDeviceId);
      if (!dk) {
        const keys = await this.getDmKeys(dmId, options.verifyTofu ?? true);
        dk = keys.find((k) => k.device_id.toLowerCase() === senderDeviceId.toLowerCase());
      }
      if (!dk) {
        throw new crypto.DecryptionError(
          `Unknown sender device ${senderDeviceId} for P2P signal`,
        );
      }
      senderPub = dk.ik_sig_pub;
    }

    const nonce = crypto.b64Decode(String(eventPayload.nonce));
    const ciphertext = crypto.b64Decode(String(eventPayload.ciphertext));
    const senderSig = crypto.b64Decode(String(eventPayload.sender_sig));
    const cek = options.cek ?? this.getChannelCek(dmId, epoch);
    if (!cek) {
      throw new MissingChannelKeyError(`No CEK cached for DM ${dmId} epoch ${epoch}`);
    }
    return crypto.decryptP2pSignal({
      cek,
      dmId,
      transferId,
      senderUserId,
      epoch,
      nonce,
      ciphertext,
      senderSig,
      senderIkSigPub: senderPub,
    });
  }

  // ------------------------------------------------------------------
  // Phase 10 Wave 2: Hearth Rituals & Push Wakeup
  // ------------------------------------------------------------------

  async getHearthStatus(): Promise<HearthStatus> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/hearth/status");
    return parseHearthStatus(raw);
  }

  async lightSpark(
    channelId: string,
    options: {
      ttlMinutes?: number;
      sparkId?: string;
      epoch?: number;
      noteNonce?: string;
      noteCiphertext?: string;
      senderSig?: string;
      senderDeviceId?: string;
    } = {},
  ): Promise<HearthSpark> {
    const ttlMinutes = options.ttlMinutes ?? 20;
    validatePositiveInt("ttlMinutes", ttlMinutes);
    const body: Record<string, unknown> = {
      channel_id: channelId,
      ttl_minutes: ttlMinutes,
    };
    const noteFields = [options.noteNonce, options.noteCiphertext, options.senderSig];
    if (noteFields.some((v) => v !== undefined)) {
      if (!noteFields.every((v) => typeof v === "string" && v.length > 0)) {
        throw new Error(
          "noteNonce, noteCiphertext, and senderSig must all be provided together",
        );
      }
      if (!options.sparkId) {
        throw new Error("sparkId is required when attaching an encrypted spark note");
      }
      if (options.epoch === undefined) {
        throw new Error("epoch is required when attaching an encrypted spark note");
      }
      validatePositiveInt("epoch", options.epoch);
      body.id = options.sparkId;
      body.epoch = options.epoch;
      body.note_nonce = options.noteNonce;
      body.note_ciphertext = options.noteCiphertext;
      body.sender_sig = options.senderSig;
      const resolvedDeviceId = options.senderDeviceId ?? this.deviceId;
      if (resolvedDeviceId) {
        body.sender_device_id = resolvedDeviceId;
      }
    } else if (options.sparkId !== undefined) {
      body.id = options.sparkId;
    }
    const raw = await this.request<Record<string, any>>("POST", "/api/v1/sparks", {
      body,
    });
    return parseHearthSpark(raw);
  }

  async extinguishSpark(): Promise<void> {
    await this.request<void>("DELETE", "/api/v1/sparks/me");
  }

  async getVapidPublicKey(): Promise<string | null> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/push/vapid-public-key");
    const key = raw.public_key_b64url ?? raw.vapid_public_key ?? raw.public_key;
    return key !== null && key !== undefined && String(key).length > 0 ? String(key) : null;
  }

  async getNotificationPreferences(): Promise<NotificationPreferences> {
    const raw = await this.request<Record<string, any>>(
      "GET",
      "/api/v1/push/preferences",
    );
    return parseNotificationPreferences(raw);
  }

  async updateNotificationPreferences(prefs: {
    pushEnabled?: boolean;
    notifySparks?: boolean;
    notifyCampfireLit?: boolean;
    notifyDmMessages?: boolean;
    notifyDmCalls?: boolean;
    campfireLitThreshold?: number;
    quietHoursEnabled?: boolean;
    quietHoursStartMin?: number;
    quietHoursEndMin?: number;
    sparksEnabled?: boolean;
    campfireLitEnabled?: boolean;
    quietHoursStart?: string | null;
    quietHoursEnd?: string | null;
    timezone?: string;
  }): Promise<NotificationPreferences> {
    const body: Record<string, unknown> = {};
    if (prefs.pushEnabled !== undefined) body.push_enabled = Boolean(prefs.pushEnabled);
    const effSparks = prefs.notifySparks ?? prefs.sparksEnabled;
    if (effSparks !== undefined) body.notify_sparks = Boolean(effSparks);
    const effLit = prefs.notifyCampfireLit ?? prefs.campfireLitEnabled;
    if (effLit !== undefined) body.notify_campfire_lit = Boolean(effLit);
    if (prefs.notifyDmMessages !== undefined) body.notify_dm_messages = Boolean(prefs.notifyDmMessages);
    if (prefs.notifyDmCalls !== undefined) body.notify_dm_calls = Boolean(prefs.notifyDmCalls);
    if (prefs.campfireLitThreshold !== undefined) {
      body.campfire_lit_threshold = Math.trunc(prefs.campfireLitThreshold);
    }
    if (prefs.quietHoursEnabled !== undefined) {
      body.quiet_hours_enabled = Boolean(prefs.quietHoursEnabled);
    }
    if (prefs.quietHoursStartMin !== undefined) {
      body.quiet_hours_start_min = Math.trunc(prefs.quietHoursStartMin);
    } else if (typeof prefs.quietHoursStart === "string" && prefs.quietHoursStart.includes(":")) {
      const [hh, mm] = prefs.quietHoursStart.split(":");
      body.quiet_hours_start_min = Number.parseInt(hh, 10) * 60 + Number.parseInt(mm, 10);
    }
    if (prefs.quietHoursEndMin !== undefined) {
      body.quiet_hours_end_min = Math.trunc(prefs.quietHoursEndMin);
    } else if (typeof prefs.quietHoursEnd === "string" && prefs.quietHoursEnd.includes(":")) {
      const [hh, mm] = prefs.quietHoursEnd.split(":");
      body.quiet_hours_end_min = Number.parseInt(hh, 10) * 60 + Number.parseInt(mm, 10);
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      "/api/v1/push/preferences",
      { body },
    );
    return parseNotificationPreferences(raw);
  }

  async listPushSubscriptions(): Promise<PushSubscription[]> {
    const rows = await this.request<Record<string, any>[]>("GET", "/api/v1/push/subscriptions");
    return rows.map(parsePushSubscription);
  }

  async registerPushSubscription(
    endpoint: string,
    options: {
      transport?: PushTransport;
      p256dh?: string | null;
      auth?: string | null;
      deviceId?: string | null;
    } = {},
  ): Promise<PushSubscription> {
    const cleanedEndpoint = endpoint.trim();
    if (!cleanedEndpoint) {
      throw new Error("endpoint must be non-empty");
    }
    const transport = options.transport ?? "webpush";
    if (!VALID_PUSH_TRANSPORTS.has(transport)) {
      throw new Error(
        `Invalid push transport '${String(transport)}'; expected one of ${[...VALID_PUSH_TRANSPORTS].sort().join(", ")}`,
      );
    }
    const body: Record<string, unknown> = {
      endpoint_url: cleanedEndpoint,
      kind: transport,
    };
    if (transport === "webpush") {
      if (!options.p256dh || !options.auth) {
        throw new Error("p256dh and auth are required for webpush subscriptions");
      }
      body.p256dh_b64 = options.p256dh;
      body.auth_b64 = options.auth;
    } else {
      if (options.p256dh !== undefined && options.p256dh !== null) body.p256dh_b64 = options.p256dh;
      if (options.auth !== undefined && options.auth !== null) body.auth_b64 = options.auth;
    }
    const resolvedDeviceId = options.deviceId !== undefined ? options.deviceId : this.deviceId;
    if (resolvedDeviceId) {
      body.device_id = resolvedDeviceId;
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      "/api/v1/push/subscriptions",
      { body },
    );
    return parsePushSubscription(raw);
  }

  async deletePushSubscription(subscriptionId: string): Promise<void> {
    await this.request<void>(
      "DELETE",
      `/api/v1/push/subscriptions/${encodeURIComponent(subscriptionId)}`,
    );
  }

  // ------------------------------------------------------------------
  // Phase 10 Wave 3: Async Hearth Traces & Ember Warmth
  // ------------------------------------------------------------------

  async listChannelTraces(channelId: string): Promise<ChannelTracesResponse> {
    const cid = encodeURIComponent(channelId);
    const raw = await this.request<Record<string, any>>("GET", `/api/v1/channels/${cid}/traces`);
    return parseChannelTracesResponse(raw);
  }

  async createChannelTrace(
    channelId: string,
    params: {
      traceId: string;
      surfaceId: string;
      traceKind: TraceKind;
      epoch: number;
      metaNonce: string;
      metaCiphertext: string;
      senderSig: string;
      expectedBlobBytes?: number;
      ttlHours?: number;
      senderDeviceId?: string | null;
    },
  ): Promise<HearthTrace> {
    if (!VALID_TRACE_KINDS.has(params.traceKind)) {
      throw new Error(
        `Invalid traceKind '${String(params.traceKind)}'; expected one of ${[...VALID_TRACE_KINDS].sort().join(", ")}`,
      );
    }
    validatePositiveInt("epoch", params.epoch);
    const ttlHours = params.ttlHours ?? 24;
    validatePositiveInt("ttlHours", ttlHours);
    const expectedBlobBytes = params.expectedBlobBytes ?? 0;
    if (!Number.isInteger(expectedBlobBytes) || expectedBlobBytes < 0) {
      throw new Error(
        `expectedBlobBytes must be a non-negative integer, got ${String(expectedBlobBytes)}`,
      );
    }
    for (const [name, val] of [
      ["traceId", params.traceId],
      ["surfaceId", params.surfaceId],
      ["metaNonce", params.metaNonce],
      ["metaCiphertext", params.metaCiphertext],
      ["senderSig", params.senderSig],
    ] as const) {
      if (typeof val !== "string" || !val.trim()) {
        throw new Error(`${name} must be a non-empty string`);
      }
    }
    const resolvedDeviceId =
      params.senderDeviceId !== undefined ? params.senderDeviceId : this.deviceId;
    const body: Record<string, unknown> = {
      id: params.traceId,
      surface_id: params.surfaceId,
      trace_kind: params.traceKind,
      epoch: params.epoch,
      sender_device_id: resolvedDeviceId,
      ttl_hours: ttlHours,
      meta_nonce: params.metaNonce,
      meta_ciphertext: params.metaCiphertext,
      sender_sig: params.senderSig,
      expected_blob_bytes: expectedBlobBytes,
    };
    const cid = encodeURIComponent(channelId);
    const raw = await this.request<Record<string, any>>("POST", `/api/v1/channels/${cid}/traces`, {
      body,
    });
    return parseHearthTrace(raw);
  }

  async uploadTraceBlob(
    channelId: string,
    traceId: string,
    blobCiphertext: Uint8Array,
  ): Promise<Record<string, unknown>> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    const resp = await this.requestRaw(
      "PUT",
      `/api/v1/channels/${cid}/traces/${tid}/blob`,
      {
        rawBody: blobCiphertext,
        extraHeaders: { "content-type": "application/octet-stream" },
        retryOn429: true,
      },
    );
    const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
    if (!text.trim()) return {};
    return JSON.parse(text) as Record<string, unknown>;
  }

  async downloadTraceBlob(
    channelId: string,
    traceId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    const resp = await this.requestRaw(
      "GET",
      `/api/v1/channels/${cid}/traces/${tid}/blob`,
    );
    return readResponseBytesCapped(resp, options.maxBytes ?? MAX_TRACE_BLOB_BYTES);
  }

  async deleteChannelTrace(channelId: string, traceId: string): Promise<void> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    await this.request<void>("DELETE", `/api/v1/channels/${cid}/traces/${tid}`);
  }

  /** Connect to `WSS /api/v1/ws` using strict first-frame auth (never query-string). */
  connectWs(
    onEvent: (event: Record<string, any>) => void | Promise<void>,
    options: { wsUrl?: string; onClose?: () => void } = {},
  ): WebSocket {
    if (!this.accessToken) {
      throw new CampfireClientError("No accessToken or botToken configured for WebSocket auth");
    }
    const target = validateWsUrl(options.wsUrl ?? httpToWsUrl(this.baseUrl));
    const ws = new WebSocket(target);
    this.activeWs = ws;
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: this.accessToken }));
    });
    ws.addEventListener("message", (ev) => {
      if (typeof ev.data !== "string") {
        if (ev.data instanceof ArrayBuffer && ev.data.byteLength > MAX_WS_FRAME_BYTES) {
          ws.close(1009, "Message too big");
        } else if (ArrayBuffer.isView(ev.data) && ev.data.byteLength > MAX_WS_FRAME_BYTES) {
          ws.close(1009, "Message too big");
        }
        return;
      }
      if (Buffer.byteLength(ev.data, "utf8") > MAX_WS_FRAME_BYTES) {
        ws.close(1009, "Message too big");
        return;
      }
      try {
        const frame = JSON.parse(ev.data) as Record<string, any>;
        if (frame.type === "auth_ok") {
          if (typeof frame.user_id === "string") this.userId = frame.user_id;
          if (typeof frame.device_id === "string") this.deviceId = frame.device_id;
        }
        this.handleWsCacheEvent(frame);
        void onEvent(frame);
      } catch {
        // ignore malformed frame
      }
    });
    ws.addEventListener("close", () => {
      if (this.activeWs === ws) {
        this.activeWs = null;
      }
      if (options.onClose) {
        options.onClose();
      }
    });
    return ws;
  }

  private requireOpenWs(ws?: WebSocket): WebSocket {
    const target = ws ?? this.activeWs;
    if (!target || target.readyState !== WebSocket.OPEN) {
      throw new CampfireClientError("No open WebSocket connection");
    }
    return target;
  }

  /** Send an outbound `presence` control frame on an open WebSocket. */
  setPresence(status: PresenceStatus, ws?: WebSocket): void {
    if (!VALID_PRESENCE_STATES.has(status)) {
      throw new Error(
        `Invalid presence status '${String(status)}'; expected one of ${[...VALID_PRESENCE_STATES].sort().join(", ")}`,
      );
    }
    this.requireOpenWs(ws).send(JSON.stringify({ type: "presence", status }));
  }

  /** Send a `reauth` control frame on an open WebSocket with a fresh access JWT. */
  reauthWs(accessToken?: string, ws?: WebSocket): void {
    const token = accessToken !== undefined ? accessToken : this.accessToken;
    if (typeof token !== "string" || !token.trim()) {
      throw new CampfireClientError("No accessToken available for WebSocket re-authentication");
    }
    this.requireOpenWs(ws).send(JSON.stringify({ type: "reauth", token }));
  }

  /** Send a `ping` control frame on an open WebSocket. */
  sendWsPing(ws?: WebSocket): void {
    this.requireOpenWs(ws).send(JSON.stringify({ type: "ping" }));
  }

  /** Send a `set_posture` control frame on an open WebSocket. */
  sendWsPosture(channelId: string, posture: PresencePosture, ws?: WebSocket): void {
    if (!VALID_POSTURES.has(posture)) {
      throw new Error(
        `Invalid posture '${String(posture)}'; expected one of ${[...VALID_POSTURES].sort().join(", ")}`,
      );
    }
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) {
      throw new Error("channelId must be non-empty");
    }
    this.requireOpenWs(ws).send(
      JSON.stringify({ type: "set_posture", channel_id: normCid, posture }),
    );
  }

  // ------------------------------------------------------------------
  // Phase 11 Wave 1: Spatial Booths & Graduated Presence Postures
  // ------------------------------------------------------------------

  async enterBooth(
    channelId: string,
    boothId: string,
    options: { position?: readonly [number, number, number] } = {},
  ): Promise<BoothState> {
    const normCid = channelId.trim().toLowerCase();
    const cleanBid = boothId.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanBid || cleanBid.includes("|")) {
      throw new Error("boothId must be non-empty and must not contain '|'");
    }
    const body: Record<string, unknown> = {};
    if (options.position !== undefined) {
      if (
        !Array.isArray(options.position) ||
        options.position.length !== 3 ||
        !options.position.every((v) => typeof v === "number" && Number.isFinite(v))
      ) {
        throw new Error("position must be a 3-element tuple of finite numbers");
      }
      body.position = [...options.position];
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/booths/${encodeURIComponent(cleanBid)}/enter`,
      { body },
    );
    return parseBoothState(raw ?? {}, normCid);
  }

  async leaveBooth(channelId: string): Promise<BoothState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/booths/leave`,
      { body: {} },
    );
    return parseBoothState(raw ?? {}, normCid);
  }

  async uploadBoothEnvelopes(
    channelId: string,
    boothId: string,
    boothEpoch: number,
    envelopes: ReadonlyArray<
      Pick<
        BoothKeyEnvelope,
        "recipient_device_id" | "kem_ciphertext" | "wrapped_booth_key" | "sender_sig"
      >
    >,
    options: { senderDeviceId?: string } = {},
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    const cleanBid = boothId.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanBid || cleanBid.includes("|")) {
      throw new Error("boothId must be non-empty and must not contain '|'");
    }
    validatePositiveInt("boothEpoch", boothEpoch);
    const senderDeviceId = (options.senderDeviceId ?? this.deviceId ?? "").trim().toLowerCase();
    if (!senderDeviceId) {
      throw new CampfireClientError("senderDeviceId is required to upload booth envelopes");
    }
    const serialized = envelopes.map((env) => ({
      recipient_device_id: env.recipient_device_id,
      kem_ciphertext: env.kem_ciphertext,
      wrapped_booth_key: env.wrapped_booth_key,
      sender_sig: env.sender_sig,
    }));
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/booths/${encodeURIComponent(cleanBid)}/envelopes`,
      {
        body: {
          booth_epoch: boothEpoch,
          sender_device_id: senderDeviceId,
          envelopes: serialized,
        },
        retryOn429: true,
      },
    );
    return raw ?? {};
  }

  async getBoothEnvelopes(
    channelId: string,
    boothId: string,
    options: { epoch: number; deviceId?: string },
  ): Promise<BoothKeyEnvelope[]> {
    const normCid = channelId.trim().toLowerCase();
    const cleanBid = boothId.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanBid || cleanBid.includes("|")) {
      throw new Error("boothId must be non-empty and must not contain '|'");
    }
    validatePositiveInt("epoch", options.epoch);
    const deviceId = (options.deviceId ?? this.deviceId ?? "").trim().toLowerCase();
    if (!deviceId) {
      throw new CampfireClientError("deviceId is required to fetch booth envelopes");
    }
    const qs = new URLSearchParams({ epoch: String(options.epoch), device_id: deviceId });
    const raw = await this.request<unknown>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/booths/${encodeURIComponent(cleanBid)}/envelopes?${qs.toString()}`,
    );
    const rows = Array.isArray(raw)
      ? raw
      : raw && typeof raw === "object" && Array.isArray((raw as Record<string, unknown>).envelopes)
        ? ((raw as Record<string, unknown>).envelopes as unknown[])
        : null;
    if (!rows) {
      throw new CampfireClientError("Unexpected booth envelopes response format");
    }
    return rows
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((row) =>
        parseBoothKeyEnvelope(row, {
          channelId: normCid,
          boothId: cleanBid,
          boothEpoch: options.epoch,
        }),
      );
  }

  async setRoomPosture(
    channelId: string,
    posture: PresencePosture,
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_POSTURES.has(posture)) {
      throw new Error(
        `Invalid posture '${String(posture)}'; expected one of ${[...VALID_POSTURES].sort().join(", ")}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/posture`,
      { body: { posture } },
    );
    return raw ?? { channel_id: normCid, posture };
  }

  // ------------------------------------------------------------------
  // Phase 12 Wave 1: Media Sync (Bard & Co-Watch) and Activity Presence
  // ------------------------------------------------------------------

  /** Send a `set_activity` control frame on an open WebSocket. */
  sendActivity(
    activity: ActivityStatus | null,
    visibility: ActivityVisibility = "friends_only",
    ws?: WebSocket,
  ): void {
    if (!VALID_ACTIVITY_VISIBILITIES.has(visibility)) {
      throw new Error(
        `Invalid activity visibility '${String(visibility)}'; expected one of ${[...VALID_ACTIVITY_VISIBILITIES].sort().join(", ")}`,
      );
    }
    if (activity !== null && (typeof activity !== "object" || Array.isArray(activity))) {
      throw new TypeError("activity must be an ActivityStatus object or null");
    }
    const payloadActivity =
      activity === null ? null : parseActivityStatus(activity as Record<string, any>);
    this.requireOpenWs(ws).send(
      JSON.stringify({
        type: "set_activity",
        activity: payloadActivity,
        visibility,
      }),
    );
  }

  /** Clear the user's rich activity status via WebSocket `set_activity`. */
  clearActivity(ws?: WebSocket): void {
    this.sendActivity(null, "friends_only", ws);
  }

  async getMediaSync(channelId: string): Promise<MediaSyncSnapshot> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/media-sync`,
    );
    return parseMediaSyncSnapshot(raw ?? {}, normCid);
  }

  async bardEnqueue(
    channelId: string,
    sourceKind: BardSourceKind,
    options: {
      jukeboxTrackId?: string | null;
      titleCiphertext?: string | null;
      durationMs?: number;
    } = {},
  ): Promise<BardState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_BARD_SOURCE_KINDS.has(sourceKind)) {
      throw new Error(
        `Invalid sourceKind '${String(sourceKind)}'; expected one of ${[...VALID_BARD_SOURCE_KINDS].sort().join(", ")}`,
      );
    }
    const durationMs = options.durationMs ?? 0;
    if (!Number.isInteger(durationMs) || durationMs < 0) {
      throw new RangeError(`durationMs must be a non-negative integer, got ${String(durationMs)}`);
    }
    const body: Record<string, unknown> = {
      source_kind: sourceKind,
      duration_ms: durationMs,
    };
    if (options.jukeboxTrackId !== undefined && options.jukeboxTrackId !== null) {
      body.jukebox_track_id = options.jukeboxTrackId;
    }
    if (options.titleCiphertext !== undefined && options.titleCiphertext !== null) {
      body.title_ciphertext = options.titleCiphertext;
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/bard/queue`,
      { body },
    );
    const data = raw ?? {};
    const bardRaw =
      data.bard && typeof data.bard === "object" ? (data.bard as Record<string, any>) : data;
    return parseBardState(bardRaw);
  }

  async bardRemove(channelId: string, itemId: string): Promise<BardState> {
    const normCid = channelId.trim().toLowerCase();
    const cleanItemId = itemId.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanItemId) throw new Error("itemId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "DELETE",
      `/api/v1/channels/${encodeURIComponent(normCid)}/bard/queue/${encodeURIComponent(cleanItemId)}`,
    );
    const data = raw ?? {};
    const bardRaw =
      data.bard && typeof data.bard === "object" ? (data.bard as Record<string, any>) : data;
    return parseBardState(bardRaw);
  }

  async bardTransport(
    channelId: string,
    action: BardTransportAction,
    options: {
      positionMs?: number | null;
      queueIndex?: number | null;
    } = {},
  ): Promise<BardState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_BARD_TRANSPORT_ACTIONS.has(action)) {
      throw new Error(
        `Invalid Bard transport action '${String(action)}'; expected one of ${[...VALID_BARD_TRANSPORT_ACTIONS].sort().join(", ")}`,
      );
    }
    const body: Record<string, unknown> = { action };
    if (options.positionMs !== undefined && options.positionMs !== null) {
      if (!Number.isInteger(options.positionMs) || options.positionMs < 0) {
        throw new RangeError(
          `positionMs must be a non-negative integer, got ${String(options.positionMs)}`,
        );
      }
      body.position_ms = options.positionMs;
    }
    if (options.queueIndex !== undefined && options.queueIndex !== null) {
      if (!Number.isInteger(options.queueIndex) || options.queueIndex < 0) {
        throw new RangeError(
          `queueIndex must be a non-negative integer, got ${String(options.queueIndex)}`,
        );
      }
      body.queue_index = options.queueIndex;
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/bard/transport`,
      { body },
    );
    const data = raw ?? {};
    const bardRaw =
      data.bard && typeof data.bard === "object" ? (data.bard as Record<string, any>) : data;
    return parseBardState(bardRaw);
  }

  async cowatchTransport(
    channelId: string,
    action: CoWatchTransportAction,
    options: {
      surfaceId?: string;
      positionMs?: number | null;
      playbackRate?: number | null;
      requestedBitrateKbps?: number | null;
    } = {},
  ): Promise<CoWatchState> {
    const normCid = channelId.trim().toLowerCase();
    const surfaceId = (options.surfaceId ?? "Screen_main").trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!surfaceId) throw new Error("surfaceId must be non-empty");
    if (!VALID_COWATCH_TRANSPORT_ACTIONS.has(action)) {
      throw new Error(
        `Invalid Co-Watch transport action '${String(action)}'; expected one of ${[...VALID_COWATCH_TRANSPORT_ACTIONS].sort().join(", ")}`,
      );
    }
    const body: Record<string, unknown> = { action, surface_id: surfaceId };
    if (options.positionMs !== undefined && options.positionMs !== null) {
      if (!Number.isInteger(options.positionMs) || options.positionMs < 0) {
        throw new RangeError(
          `positionMs must be a non-negative integer, got ${String(options.positionMs)}`,
        );
      }
      body.position_ms = options.positionMs;
    }
    if (options.playbackRate !== undefined && options.playbackRate !== null) {
      if (
        typeof options.playbackRate !== "number" ||
        !Number.isFinite(options.playbackRate) ||
        options.playbackRate <= 0
      ) {
        throw new RangeError(
          `playbackRate must be a finite positive number, got ${String(options.playbackRate)}`,
        );
      }
      body.playback_rate = options.playbackRate;
    }
    if (
      options.requestedBitrateKbps !== undefined &&
      options.requestedBitrateKbps !== null
    ) {
      validatePositiveInt("requestedBitrateKbps", options.requestedBitrateKbps);
      body.requested_bitrate_kbps = options.requestedBitrateKbps;
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/cowatch/transport`,
      { body },
    );
    const data = raw ?? {};
    const cowatchRaw =
      data.cowatch && typeof data.cowatch === "object"
        ? (data.cowatch as Record<string, any>)
        : data;
    return parseCoWatchState(cowatchRaw);
  }

  async cowatchHandoff(
    channelId: string,
    action: CoWatchHandoffAction,
    options: { targetUserId?: string | null } = {},
  ): Promise<CoWatchState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_COWATCH_HANDOFF_ACTIONS.has(action)) {
      throw new Error(
        `Invalid Co-Watch handoff action '${String(action)}'; expected one of ${[...VALID_COWATCH_HANDOFF_ACTIONS].sort().join(", ")}`,
      );
    }
    const body: Record<string, unknown> = { action };
    if (options.targetUserId !== undefined && options.targetUserId !== null) {
      body.target_user_id = options.targetUserId;
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/cowatch/handoff`,
      { body },
    );
    const data = raw ?? {};
    const cowatchRaw =
      data.cowatch && typeof data.cowatch === "object"
        ? (data.cowatch as Record<string, any>)
        : data;
    return parseCoWatchState(cowatchRaw);
  }

  // ------------------------------------------------------------------
  // Phase 13: Tabletop OS (.cfcart) Sessions, Envelopes & Private Slices
  // ------------------------------------------------------------------

  async listTables(channelId: string): Promise<TableSession[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables`,
    );
    if (!raw || typeof raw !== "object" || !Array.isArray(raw.tables)) {
      throw new CampfireClientError("Invalid GET /tables response: expected { tables: [...] }");
    }
    return raw.tables
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseTableSession(r));
  }

  async openTable(
    channelId: string,
    tableId: string,
    cartridgeId: string,
    cartridgeSha384: string,
    maxSeats = 4,
  ): Promise<TableSession> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanTid = tableId.trim();
    if (!cleanTid || cleanTid.includes("|")) {
      throw new Error("tableId must be non-empty and contain no '|'");
    }
    const cleanCart = cartridgeId.trim();
    if (!cleanCart || cleanCart.includes("|")) {
      throw new Error("cartridgeId must be non-empty and contain no '|'");
    }
    const cleanSha = cartridgeSha384.trim().toLowerCase();
    if (!/^[0-9a-f]{96}$/.test(cleanSha)) {
      throw new Error("cartridgeSha384 must be exactly 96 hex characters");
    }
    if (!Number.isInteger(maxSeats) || maxSeats < 1 || maxSeats > 8) {
      throw new RangeError(`maxSeats must be an integer in [1, 8], got ${String(maxSeats)}`);
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/open`,
      {
        body: {
          cartridge_id: cleanCart,
          cartridge_sha384: cleanSha,
          max_seats: maxSeats,
        },
      },
    );
    const tableRaw = raw?.table;
    if (!tableRaw || typeof tableRaw !== "object" || Array.isArray(tableRaw)) {
      throw new CampfireClientError("Invalid POST /open response: expected { table: {...} }");
    }
    return parseTableSession(tableRaw as Record<string, any>);
  }

  async seatTable(
    channelId: string,
    tableId: string,
    action: TableSeatAction,
    seatIndex?: number | null,
  ): Promise<TableSession> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanTid = tableId.trim();
    if (!cleanTid || cleanTid.includes("|")) {
      throw new Error("tableId must be non-empty and contain no '|'");
    }
    const cleanAction = action.trim();
    if (!VALID_TABLE_SEAT_ACTIONS.has(cleanAction)) {
      throw new Error(
        `Invalid table seat action '${action}'; expected one of ${[...VALID_TABLE_SEAT_ACTIONS].sort().join(", ")}`,
      );
    }
    const body: Record<string, unknown> = { action: cleanAction };
    if (seatIndex !== undefined && seatIndex !== null) {
      if (!Number.isInteger(seatIndex) || seatIndex < 0 || seatIndex > 7) {
        throw new RangeError(`seatIndex must be an integer in [0, 7], got ${String(seatIndex)}`);
      }
      body.seat_index = seatIndex;
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/seat`,
      { body },
    );
    const tableRaw = raw?.table;
    if (!tableRaw || typeof tableRaw !== "object" || Array.isArray(tableRaw)) {
      throw new CampfireClientError("Invalid POST /seat response: expected { table: {...} }");
    }
    return parseTableSession(tableRaw as Record<string, any>);
  }

  async closeTable(channelId: string, tableId: string): Promise<TableSession> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanTid = tableId.trim();
    if (!cleanTid || cleanTid.includes("|")) {
      throw new Error("tableId must be non-empty and contain no '|'");
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/close`,
    );
    const tableRaw = raw?.table;
    if (!tableRaw || typeof tableRaw !== "object" || Array.isArray(tableRaw)) {
      throw new CampfireClientError("Invalid POST /close response: expected { table: {...} }");
    }
    return parseTableSession(tableRaw as Record<string, any>);
  }

  async postTableEnvelope(
    channelId: string,
    tableId: string,
    params: {
      tableEpoch: number;
      seq: number;
      envelopeKind: TableEnvelopeKind;
      senderDeviceId: string;
      nonceB64: string;
      ciphertextB64: string;
      senderSigB64: string;
    },
  ): Promise<TableStateEnvelope> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanTid = tableId.trim();
    if (!cleanTid || cleanTid.includes("|")) {
      throw new Error("tableId must be non-empty and contain no '|'");
    }
    if (!Number.isInteger(params.tableEpoch) || params.tableEpoch < 1) {
      throw new RangeError(`tableEpoch must be an integer >= 1, got ${String(params.tableEpoch)}`);
    }
    if (!Number.isInteger(params.seq) || params.seq < 0) {
      throw new RangeError(`seq must be an integer >= 0, got ${String(params.seq)}`);
    }
    if (!VALID_TABLE_ENVELOPE_KINDS.has(params.envelopeKind)) {
      throw new Error(
        `Invalid envelopeKind '${String(params.envelopeKind)}'; expected one of ${[...VALID_TABLE_ENVELOPE_KINDS].sort().join(", ")}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/envelope`,
      {
        body: {
          table_epoch: params.tableEpoch,
          seq: params.seq,
          envelope_kind: params.envelopeKind,
          nonce_b64: params.nonceB64,
          ciphertext_b64: params.ciphertextB64,
          sender_device_id: params.senderDeviceId.trim().toLowerCase(),
          sender_sig_b64: params.senderSigB64,
        },
      },
    );
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new CampfireClientError("Invalid POST /envelope response: expected JSON object");
    }
    return parseTableStateEnvelope(raw, normCid);
  }

  async postTableSlices(
    channelId: string,
    tableId: string,
    params: {
      tableEpoch: number;
      seatIndex: number;
      senderDeviceId: string;
      envelopes: TableSliceEnvelopeItem[];
    },
  ): Promise<UploadTableSlicesResponse> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanTid = tableId.trim();
    if (!cleanTid || cleanTid.includes("|")) {
      throw new Error("tableId must be non-empty and contain no '|'");
    }
    if (!Number.isInteger(params.tableEpoch) || params.tableEpoch < 1) {
      throw new RangeError(`tableEpoch must be an integer >= 1, got ${String(params.tableEpoch)}`);
    }
    if (!Number.isInteger(params.seatIndex) || params.seatIndex < 0 || params.seatIndex > 7) {
      throw new RangeError(
        `seatIndex must be an integer in [0, 7], got ${String(params.seatIndex)}`,
      );
    }
    if (params.envelopes.length < 1 || params.envelopes.length > MAX_TABLE_SLICES_PER_BATCH) {
      throw new RangeError(
        `envelopes must contain 1..${MAX_TABLE_SLICES_PER_BATCH} items, got ${params.envelopes.length}`,
      );
    }
    const encodedEnvelopes = params.envelopes.map((item) => {
      const parsed = parseTableSliceEnvelopeItem(item as Record<string, any>);
      return {
        recipient_user_id: parsed.recipient_user_id.trim().toLowerCase(),
        recipient_device_id: parsed.recipient_device_id.trim().toLowerCase(),
        kem_ciphertext_b64: parsed.kem_ciphertext_b64,
        wrapped_slice_b64: parsed.wrapped_slice_b64,
        sender_sig_b64: parsed.sender_sig_b64,
      };
    });
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/slices`,
      {
        body: {
          table_epoch: params.tableEpoch,
          seat_index: params.seatIndex,
          sender_device_id: params.senderDeviceId.trim().toLowerCase(),
          envelopes: encodedEnvelopes,
        },
      },
    );
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new CampfireClientError("Invalid POST /slices response: expected JSON object");
    }
    return parseUploadTableSlicesResponse(raw);
  }

  async getTableSlices(
    channelId: string,
    tableId: string,
    epoch?: number | null,
    deviceId?: string | null,
  ): Promise<TablePrivateSlice[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanTid = tableId.trim();
    if (!cleanTid || cleanTid.includes("|")) {
      throw new Error("tableId must be non-empty and contain no '|'");
    }
    const params = new URLSearchParams();
    if (epoch !== undefined && epoch !== null) {
      if (!Number.isInteger(epoch) || epoch < 1) {
        throw new RangeError(`epoch must be an integer >= 1, got ${String(epoch)}`);
      }
      params.set("epoch", String(epoch));
    }
    if (deviceId !== undefined && deviceId !== null) {
      const normDid = deviceId.trim().toLowerCase();
      if (!normDid) throw new Error("deviceId must be non-empty");
      params.set("device_id", normDid);
    }
    const qs = params.toString();
    const raw = await this.request<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/slices${qs ? `?${qs}` : ""}`,
    );
    if (!Array.isArray(raw)) {
      throw new CampfireClientError("Invalid GET /slices response: expected JSON array");
    }
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseTablePrivateSlice(r, normCid));
  }

  // ------------------------------------------------------------------
  // Phase 14: Diegetic Portals, Travel Parties, Contact Cards & Visit Keys
  // ------------------------------------------------------------------

  async listPortals(channelId: string): Promise<PortalBinding[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.request<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/portals`,
    );
    if (!Array.isArray(raw)) {
      throw new CampfireClientError(
        "Invalid GET /api/v1/channels/{channel_id}/portals response: expected array",
      );
    }
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parsePortalBinding(r));
  }

  async putAdminPortal(
    channelId: string,
    portalId: string,
    options: {
      targetDomain: string;
      targetChannelId?: string | null;
      displayLabel?: string;
    },
  ): Promise<PortalBinding> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanPid = validatePortalId(portalId, "portalId");
    const normDomain = options.targetDomain.trim().toLowerCase();
    if (!normDomain) throw new Error("targetDomain must be non-empty");
    const displayLabel = options.displayLabel ?? "";
    if (displayLabel.length > 80) {
      throw new RangeError(`displayLabel must be <= 80 chars, got ${displayLabel.length}`);
    }
    const body: Record<string, unknown> = {
      target_domain: normDomain,
      display_label: displayLabel,
    };
    if (options.targetChannelId !== undefined && options.targetChannelId !== null) {
      body.target_channel_id = options.targetChannelId.trim().toLowerCase();
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/admin/channels/${encodeURIComponent(normCid)}/portals/${encodeURIComponent(cleanPid)}`,
      { body },
    );
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new CampfireClientError("Invalid PUT admin portal response: expected JSON object");
    }
    return parsePortalBinding(raw);
  }

  async deleteAdminPortal(channelId: string, portalId: string): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const cleanPid = validatePortalId(portalId, "portalId");
    const raw = await this.request<Record<string, any>>(
      "DELETE",
      `/api/v1/admin/channels/${encodeURIComponent(normCid)}/portals/${encodeURIComponent(cleanPid)}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async partyGather(
    channelId: string,
    options: {
      targetDomain?: string;
      targetChannelId?: string | null;
    } = {},
  ): Promise<PartyState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const body: Record<string, unknown> = {
      target_domain: (options.targetDomain ?? "").trim().toLowerCase(),
    };
    if (options.targetChannelId !== undefined && options.targetChannelId !== null) {
      body.target_channel_id = options.targetChannelId.trim().toLowerCase();
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/gather`,
      { body },
    );
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new CampfireClientError("Invalid POST /party/gather response");
    }
    return parsePartyState(raw);
  }

  async partyJoin(channelId: string, partyId: string): Promise<PartyState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const normPid = partyId.trim().toLowerCase();
    if (!normPid) throw new Error("partyId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/join`,
      { body: { party_id: normPid } },
    );
    return parsePartyState(raw ?? {});
  }

  async partyLeave(
    channelId: string,
    partyId: string,
  ): Promise<PartyState | { party_id: string; disbanded: true }> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const normPid = partyId.trim().toLowerCase();
    if (!normPid) throw new Error("partyId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/leave`,
      { body: { party_id: normPid } },
    );
    if (raw && raw.disbanded === true) {
      return { party_id: String(raw.party_id ?? normPid), disbanded: true };
    }
    return parsePartyState(raw ?? {});
  }

  async partyDepart(
    channelId: string,
    partyId: string,
    options: {
      targetDomain: string;
      targetChannelId: string;
      ttlSeconds?: number;
    },
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const normPid = partyId.trim().toLowerCase();
    if (!normPid) throw new Error("partyId must be non-empty");
    const normDomain = options.targetDomain.trim().toLowerCase();
    if (!normDomain) throw new Error("targetDomain must be non-empty");
    const normTargetCid = options.targetChannelId.trim().toLowerCase();
    if (!normTargetCid) throw new Error("targetChannelId must be non-empty");
    const ttlSeconds = options.ttlSeconds ?? crypto.PASSPORT_MAX_TTL_SECONDS;
    if (
      !Number.isInteger(ttlSeconds) ||
      ttlSeconds < 30 ||
      ttlSeconds > crypto.PASSPORT_MAX_TTL_SECONDS
    ) {
      throw new RangeError(
        `ttlSeconds must be an integer in [30, ${crypto.PASSPORT_MAX_TTL_SECONDS}], got ${String(ttlSeconds)}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/depart`,
      {
        body: {
          party_id: normPid,
          target_domain: normDomain,
          target_channel_id: normTargetCid,
          ttl_seconds: ttlSeconds,
        },
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async partyReturnHome(
    channelId: string,
    partyId?: string | null,
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const body: Record<string, unknown> = {};
    if (partyId !== undefined && partyId !== null) {
      const normPid = partyId.trim().toLowerCase();
      if (!normPid) throw new Error("partyId must be non-empty");
      body.party_id = normPid;
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/return-home`,
      { body },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async postPartyWhisperEnvelopes(
    channelId: string,
    partyId: string,
    params: {
      partyEpoch: number;
      senderDeviceId: string;
      envelopes: Record<string, any>[];
    },
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const normPid = partyId.trim().toLowerCase();
    if (!normPid) throw new Error("partyId must be non-empty");
    if (!Number.isInteger(params.partyEpoch) || params.partyEpoch < 1) {
      throw new RangeError(`partyEpoch must be an integer >= 1, got ${String(params.partyEpoch)}`);
    }
    const normSender = params.senderDeviceId.trim().toLowerCase();
    if (!normSender) throw new Error("senderDeviceId must be non-empty");
    if (params.envelopes.length < 1 || params.envelopes.length > 64) {
      throw new RangeError(
        `envelopes must contain 1..64 items, got ${params.envelopes.length}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/whisper-envelopes`,
      {
        body: {
          party_id: normPid,
          party_epoch: params.partyEpoch,
          sender_device_id: normSender,
          envelopes: params.envelopes.map((e) => ({ ...e })),
        },
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getPartyWhisperEnvelopes(
    channelId: string,
    partyId: string,
    options: { deviceId: string; epoch?: number | null },
  ): Promise<PartyWhisperEnvelope[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const normPid = partyId.trim().toLowerCase();
    if (!normPid) throw new Error("partyId must be non-empty");
    const normDid = options.deviceId.trim().toLowerCase();
    if (!normDid) throw new Error("deviceId must be non-empty");
    const params = new URLSearchParams();
    params.set("party_id", normPid);
    params.set("device_id", normDid);
    if (options.epoch !== undefined && options.epoch !== null) {
      if (!Number.isInteger(options.epoch) || options.epoch < 1) {
        throw new RangeError(`epoch must be an integer >= 1, got ${String(options.epoch)}`);
      }
      params.set("epoch", String(options.epoch));
    }
    const raw = await this.request<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/whisper-envelopes?${params.toString()}`,
    );
    if (!Array.isArray(raw)) {
      throw new CampfireClientError(
        "Invalid GET /party/whisper-envelopes response: expected array",
      );
    }
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parsePartyWhisperEnvelope(r, normCid));
  }

  async setReachability(inboundReachability: ReachabilityTier): Promise<Record<string, any>> {
    if (typeof inboundReachability !== "string" || !VALID_REACHABILITY_TIERS.has(inboundReachability)) {
      throw new Error(
        `Invalid inbound_reachability '${String(inboundReachability)}'; expected one of ${[...VALID_REACHABILITY_TIERS].sort().join(", ")}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      "/api/v1/users/me/reachability",
      { body: { inbound_reachability: inboundReachability } },
    );
    return raw && typeof raw === "object"
      ? { ...raw }
      : { inbound_reachability: inboundReachability };
  }

  async listContactCards(): Promise<ContactCard[]> {
    const raw = await this.request<Record<string, any>[]>(
      "GET",
      "/api/v1/users/me/contact-cards",
    );
    if (!Array.isArray(raw)) {
      throw new CampfireClientError("Invalid GET /api/v1/users/me/contact-cards response");
    }
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseContactCard(r));
  }

  async createContactCard(
    options: {
      label?: string;
      maxUses?: number;
      expiresInHours?: number | null;
    } = {},
  ): Promise<ContactCard> {
    const label = options.label ?? "";
    if (label.length > 64) {
      throw new RangeError(`label must be <= 64 chars, got ${label.length}`);
    }
    const maxUses = options.maxUses ?? 10;
    if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
      throw new RangeError(`maxUses must be an integer in [1, 1000], got ${String(maxUses)}`);
    }
    const body: Record<string, unknown> = {
      label,
      max_uses: maxUses,
    };
    if (options.expiresInHours !== undefined && options.expiresInHours !== null) {
      if (
        !Number.isInteger(options.expiresInHours) ||
        options.expiresInHours < 1 ||
        options.expiresInHours > 8760
      ) {
        throw new RangeError(
          `expiresInHours must be an integer in [1, 8760], got ${String(options.expiresInHours)}`,
        );
      }
      body.expires_in_hours = options.expiresInHours;
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      "/api/v1/users/me/contact-cards",
      { body },
    );
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new CampfireClientError("Invalid POST /api/v1/users/me/contact-cards response");
    }
    return parseContactCard(raw);
  }

  async deleteContactCard(cardId: string): Promise<Record<string, any>> {
    const normId = cardId.trim().toLowerCase();
    if (!normId) throw new Error("cardId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "DELETE",
      `/api/v1/users/me/contact-cards/${encodeURIComponent(normId)}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async setChannelFederationAccess(
    channelId: string,
    federationAccess: FederationAccess,
  ): Promise<{ channel_id: string; federation_access: FederationAccess; is_listed: boolean }> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (
      typeof federationAccess !== "string" ||
      !VALID_FEDERATION_ACCESS_VALUES.has(federationAccess)
    ) {
      throw new Error(
        `Invalid federationAccess '${String(federationAccess)}'; expected one of ${[...VALID_FEDERATION_ACCESS_VALUES].sort().join(", ")}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/admin/channels/${encodeURIComponent(normCid)}/federation-access`,
      { body: { federation_access: federationAccess } },
    );
    return {
      channel_id: String(raw?.channel_id ?? normCid),
      federation_access: String(raw?.federation_access ?? federationAccess) as FederationAccess,
      is_listed: Boolean(raw?.is_listed ?? false),
    };
  }

  async postVisitKeys(
    channelId: string,
    params: {
      visitEpoch: number;
      senderDeviceId: string;
      envelopes: Record<string, any>[];
    },
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!Number.isInteger(params.visitEpoch) || params.visitEpoch < 1) {
      throw new RangeError(`visitEpoch must be an integer >= 1, got ${String(params.visitEpoch)}`);
    }
    const normSender = params.senderDeviceId.trim().toLowerCase();
    if (!normSender) throw new Error("senderDeviceId must be non-empty");
    if (params.envelopes.length < 1 || params.envelopes.length > 64) {
      throw new RangeError(
        `envelopes must contain 1..64 items, got ${params.envelopes.length}`,
      );
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/visit-keys`,
      {
        body: {
          visit_epoch: params.visitEpoch,
          sender_device_id: normSender,
          envelopes: params.envelopes.map((e) => ({ ...e })),
        },
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getVisitKeys(
    channelId: string,
    options: { deviceId: string; epoch?: number | null },
  ): Promise<VisitKeyEnvelope[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const normDid = options.deviceId.trim().toLowerCase();
    if (!normDid) throw new Error("deviceId must be non-empty");
    const params = new URLSearchParams();
    params.set("device_id", normDid);
    if (options.epoch !== undefined && options.epoch !== null) {
      if (!Number.isInteger(options.epoch) || options.epoch < 1) {
        throw new RangeError(`epoch must be an integer >= 1, got ${String(options.epoch)}`);
      }
      params.set("epoch", String(options.epoch));
    }
    const raw = await this.request<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/visit-keys?${params.toString()}`,
    );
    if (!Array.isArray(raw)) {
      throw new CampfireClientError("Invalid GET /visit-keys response: expected array");
    }
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseVisitKeyEnvelope(r, normCid));
  }

  // ------------------------------------------------------------------
  // Phase 14.5 — PQXDH Prekeys & Disappearing Retention Policies
  // ------------------------------------------------------------------

  async uploadPrekeys(payload: Record<string, any>): Promise<Record<string, any>> {
    if (!payload || typeof payload !== "object") {
      throw new Error("payload must be an object");
    }
    for (const req of [
      "device_id",
      "signed_prekey_id",
      "spk_x25519_pub_b64",
      "spk_mlkem_pub_b64",
      "spk_sig_b64",
    ]) {
      if (!(req in payload)) {
        throw new Error(`Missing required prekey field: ${req}`);
      }
    }
    const raw = await this.request<Record<string, any>>("POST", "/api/v1/keys/prekeys", {
      body: { ...payload },
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getMyPrekeyCount(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/keys/prekeys/me/count");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async claimUserPrekeys(userId: string): Promise<Record<string, any>> {
    const normUid = userId.trim().toLowerCase();
    if (!normUid) throw new Error("userId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/keys/prekeys/${encodeURIComponent(normUid)}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async setChannelRetention(
    channelId: string,
    disappearingTtlSeconds: number | null,
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (
      disappearingTtlSeconds !== null &&
      (typeof disappearingTtlSeconds !== "number" ||
        !Number.isInteger(disappearingTtlSeconds) ||
        disappearingTtlSeconds < 300 ||
        disappearingTtlSeconds > 2_592_000)
    ) {
      throw new RangeError(
        `disappearingTtlSeconds must be null or an integer in [300, 2592000], got ${String(disappearingTtlSeconds)}`,
      );
    }
    const body = { disappearing_ttl_seconds: disappearingTtlSeconds };
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/retention`,
      { body },
    );
    return raw && typeof raw === "object" ? { ...raw } : body;
  }

  async setDmRetention(
    dmId: string,
    disappearingTtlSeconds: number | null,
    retentionMode?: "archive" | "disappearing" | "delete_on_delivery",
  ): Promise<Record<string, any>> {
    const normDm = dmId.trim().toLowerCase();
    if (!normDm) throw new Error("dmId must be non-empty");
    if (
      retentionMode !== undefined &&
      retentionMode !== "archive" &&
      retentionMode !== "disappearing" &&
      retentionMode !== "delete_on_delivery"
    ) {
      throw new Error(`Invalid retentionMode: ${String(retentionMode)}`);
    }
    if (
      disappearingTtlSeconds !== null &&
      (typeof disappearingTtlSeconds !== "number" ||
        !Number.isInteger(disappearingTtlSeconds) ||
        disappearingTtlSeconds < 300 ||
        disappearingTtlSeconds > 2_592_000)
    ) {
      throw new RangeError(
        `disappearingTtlSeconds must be null or an integer in [300, 2592000], got ${String(disappearingTtlSeconds)}`,
      );
    }
    const body: Record<string, any> = { disappearing_ttl_seconds: disappearingTtlSeconds };
    if (retentionMode !== undefined) {
      body.retention_mode = retentionMode;
    }
    const raw = await this.request<Record<string, any>>(
      "PUT",
      `/api/v1/dms/${encodeURIComponent(normDm)}/retention`,
      { body },
    );
    return raw && typeof raw === "object" ? { ...raw } : body;
  }

  async ackDmMessages(
    dmId: string,
    messageIds: string[],
    deviceId?: string,
  ): Promise<Record<string, any>> {
    const normDm = dmId.trim().toLowerCase();
    if (!normDm) throw new Error("dmId must be non-empty");
    const dev = (deviceId ?? this.deviceId ?? "").trim().toLowerCase();
    if (!dev) throw new Error("deviceId is required to acknowledge DM delivery");
    const ids = messageIds.map((m) => String(m).trim().toLowerCase()).filter(Boolean);
    if (!ids.length || ids.length > 100) {
      throw new RangeError(`ackDmMessages requires 1..100 messageIds, got ${ids.length}`);
    }
    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(normDm)}/acks`,
      { body: { device_id: dev, message_ids: ids } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  // ------------------------------------------------------------------
  // Phase 15 — Immortal Communities & Hearth Keepers
  // ------------------------------------------------------------------

  async getCommunityRoot(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/community/root", {
      auth: false,
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  // ------------------------------------------------------------------
  // Phase 16.6 — Live SPQR Ratchet, TreeKEM Sync & Migration Auto-Follow
  // ------------------------------------------------------------------

  setDmRatchet(channelId: string, ratchet: any): void {
    this.dmRatchets.set(channelId.trim().toLowerCase(), ratchet);
  }

  getDmRatchet(channelId: string): any | undefined {
    return this.dmRatchets.get(channelId.trim().toLowerCase());
  }

  clearDmRatchet(channelId: string): void {
    const key = channelId.trim().toLowerCase();
    const r = this.dmRatchets.get(key);
    if (r && typeof r.wipe === "function") r.wipe();
    this.dmRatchets.delete(key);
  }

  hasDmRatchet(channelId: string): boolean {
    return this.dmRatchets.has(channelId.trim().toLowerCase());
  }

  setTreekemState(channelId: string, state: any): void {
    this.treekemStates.set(channelId.trim().toLowerCase(), state);
  }

  getTreekemState(channelId: string): any | undefined {
    return this.treekemStates.get(channelId.trim().toLowerCase());
  }

  clearTreekemState(channelId: string): void {
    this.treekemStates.delete(channelId.trim().toLowerCase());
  }

  async syncChannelTreekem(channelId: string, sinceEpoch?: number): Promise<number> {
    const { applyTreekemCommit } = await import("./scale_pq.ts");
    const normCid = channelId.trim().toLowerCase();
    let state = this.treekemStates.get(normCid);
    if (!state) return 0;
    const startEpoch = sinceEpoch && sinceEpoch >= 1 ? sinceEpoch : state.epoch + 1;
    const resp = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree/commits?since_epoch=${encodeURIComponent(String(startEpoch))}`,
    );
    const commits = Array.isArray(resp.commits) ? resp.commits : [];
    let applied = 0;
    for (const item of commits) {
      if (!item || typeof item !== "object") continue;
      const epoch = Number(item.epoch ?? 0);
      if (epoch <= state.epoch) continue;
      const senderDeviceId = String(item.sender_device_id ?? "").trim().toLowerCase();
      if (!senderDeviceId) continue;
      let senderKey = this.getCachedDeviceKey(senderDeviceId);
      if (!senderKey) {
        await this.fetchChannelKeysRateLimited(normCid, true);
        senderKey = this.getCachedDeviceKey(senderDeviceId);
      }
      if (!senderKey) continue;
      const payload = {
        ...(item.commit_json ?? {}),
        channel_id: normCid,
        epoch,
        sender_device_id: senderDeviceId,
        leaf_count: item.leaf_count ?? item.commit_json?.leaf_count,
        sender_sig_b64: item.commit_sig ?? item.commit_json?.sender_sig_b64,
      };
      const res = applyTreekemCommit(state, payload, senderKey.ik_sig_pub);
      this.setChannelCek(normCid, epoch, res.cek);
      state = res.newState;
      this.treekemStates.set(normCid, state);
      applied += 1;
    }
    return applied;
  }

  pinCommunityRoot(root: Record<string, any>): void {
    const cid = String(root.community_id ?? "").trim().toLowerCase();
    const threshold = Number(root.quorum_threshold);
    const rawStewards = Array.isArray(root.stewards) ? root.stewards : [];
    const stewards: Record<string, Buffer> = {};
    for (const s of rawStewards) {
      const pubRaw = s.steward_sig_pub ?? s.steward_sig_pub_b64;
      const pubBuf =
        pubRaw instanceof Uint8Array ? Buffer.from(pubRaw) : crypto.b64Decode(String(pubRaw));
      const fp = crypto.sigFingerprintSha384(pubBuf).toString("hex");
      stewards[fp] = pubBuf;
    }
    const derived = crypto.computeCommunityId(threshold, Object.keys(stewards));
    if (derived !== cid) {
      throw new crypto.CampfireCryptoError(
        `Community root community_id mismatch: got ${cid}, derived ${derived}`,
      );
    }
    const latestCert = root.latest_migration_cert;
    const seq =
      latestCert && typeof latestCert === "object" && Number.isInteger(latestCert.monotonic_seq)
        ? Math.max(0, Number(latestCert.monotonic_seq))
        : 0;
    this.pinnedCommunityRoot = { community_id: cid, quorum_threshold: threshold, stewards, monotonic_seq: seq };
  }

  verifyAndApplyDomainMigration(
    eventOrCert: Record<string, any>,
    options: { allowLoopbackHttp?: boolean; allowlistHttpHosts?: string[] } = {},
  ) {
    if (!this.pinnedCommunityRoot) {
      throw new crypto.CampfireCryptoError("No pinned community root for migration verification");
    }
    const cert =
      eventOrCert.cert && typeof eventOrCert.cert === "object" ? eventOrCert.cert : eventOrCert;
    const verified = crypto.verifyMigrationCert(cert as any, this.pinnedCommunityRoot.stewards, {
      expectedThreshold: this.pinnedCommunityRoot.quorum_threshold,
      expectedCommunityId: this.pinnedCommunityRoot.community_id,
      prevSeq: this.pinnedCommunityRoot.monotonic_seq,
      allowLoopbackHttp: options.allowLoopbackHttp,
      allowlistHttpHosts: options.allowlistHttpHosts,
    });
    this.pinnedCommunityRoot.monotonic_seq = verified.monotonic_seq;
    const newUrl = verified.new_api_base_url.replace(/\/+$/, "");
    (this as { baseUrl: string }).baseUrl = newUrl;
    this.tofu.repinKey(`server:${newUrl.toLowerCase()}`, verified.new_server_sig_fp.toLowerCase());
    return verified;
  }

  async updateCommunityQuorum(payload: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>(
      "PUT",
      "/api/v1/admin/community/quorum",
      { body: { ...payload } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async publishMigrationCert(cert: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>(
      "POST",
      "/api/v1/admin/community/migration-cert",
      { body: { cert: { ...cert } } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async registerKeeper(payload: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("POST", "/api/v1/keeper/register", {
      body: { ...payload },
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getKeeperStatus(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/keeper/status");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async unregisterKeeper(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("DELETE", "/api/v1/keeper/register");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async triggerKeeperSnapshot(payload: Record<string, any> = {}): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("POST", "/api/v1/keeper/snapshot", {
      body: { ...payload },
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getKeeperLog(options: { sinceSeq?: number; limit?: number } = {}): Promise<Record<string, any>> {
    const sinceSeq = options.sinceSeq ?? 0;
    const limit = options.limit ?? 500;
    if (!Number.isInteger(sinceSeq) || sinceSeq < 0) {
      throw new RangeError(`sinceSeq must be an integer >= 0, got ${String(sinceSeq)}`);
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
      throw new RangeError(`limit must be an integer in [1, 500], got ${String(limit)}`);
    }
    const qs = new URLSearchParams({ since_seq: String(sinceSeq), limit: String(limit) });
    const raw = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/keeper/log?${qs.toString()}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async downloadKeeperBlob(
    blobId: string,
    options: { expectedSha384?: string; maxBytes?: number } = {},
  ): Promise<{ bytes: Buffer; sha384: string }> {
    const normId = blobId.trim();
    if (!normId) throw new Error("blobId must be non-empty");
    const resp = await this.requestRaw(
      "GET",
      `/api/v1/keeper/blobs/${encodeURIComponent(normId)}`,
    );
    const bytes = await readResponseBytesCapped(
      resp,
      options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES,
    );
    const actualSha = createHash("sha384").update(bytes).digest("hex");
    const headerSha = resp.headers.get("x-campfire-blob-sha384");
    if (headerSha !== null) {
      const normHdr = headerSha.trim().toLowerCase();
      if (normHdr !== actualSha) {
        throw new CampfireClientError(
          `Keeper blob ${normId} SHA-384 mismatch against X-Campfire-Blob-Sha384: expected ${normHdr}, got ${actualSha}`,
        );
      }
    }
    if (options.expectedSha384 !== undefined) {
      const normExp = options.expectedSha384.trim().toLowerCase();
      if (normExp !== actualSha) {
        throw new CampfireClientError(
          `Keeper blob ${normId} SHA-384 mismatch: expected ${normExp}, got ${actualSha}`,
        );
      }
    }
    return { bytes, sha384: actualSha };
  }

  async repitchCommunity(bundle: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>(
      "POST",
      "/api/v1/admin/community/repitch",
      { body: { ...bundle } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  // ------------------------------------------------------------------
  // Phase 16 Wave 16.1 — Merkle-Batch Envelopes & PQ-TreeKEM Endpoints
  // ------------------------------------------------------------------

  async uploadEnvelopesMerkle(
    channelId: string,
    epoch: number,
    senderDeviceId: string,
    envelopes: Record<string, any>[],
    merkleRoot: Uint8Array | string,
    batchSig: Uint8Array | string,
    leafCount: number,
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    const normSender = senderDeviceId.trim().toLowerCase();
    if (!normCid || !normSender) {
      throw new Error("channelId and senderDeviceId must be non-empty");
    }
    if (!Number.isInteger(epoch) || epoch < 1) {
      throw new RangeError(`epoch must be an integer >= 1, got ${String(epoch)}`);
    }
    if (!Number.isInteger(leafCount) || leafCount < 1) {
      throw new RangeError(`leafCount must be an integer >= 1, got ${String(leafCount)}`);
    }
    if (!envelopes.length) {
      throw new Error("envelopes must be non-empty");
    }

    let rootBytes: Buffer;
    if (merkleRoot instanceof Uint8Array) {
      rootBytes = Buffer.from(merkleRoot);
    } else if (typeof merkleRoot === "string") {
      const cleaned = merkleRoot.trim();
      rootBytes = /^[0-9a-fA-F]{96}$/.test(cleaned)
        ? Buffer.from(cleaned, "hex")
        : crypto.b64Decode(cleaned);
    } else {
      throw new TypeError("merkleRoot must be a 48-byte Uint8Array, 96-char hex string, or base64 string");
    }
    if (rootBytes.byteLength !== 48) {
      throw new Error(`merkleRoot must decode to 48 bytes, got ${rootBytes.byteLength}`);
    }
    const wireMerkleRoot = crypto.b64Encode(rootBytes);

    let wireBatchSig: string;
    if (batchSig instanceof Uint8Array) {
      wireBatchSig = crypto.b64Encode(batchSig);
    } else if (typeof batchSig === "string") {
      wireBatchSig = batchSig.trim();
      if (!wireBatchSig) throw new Error("batchSig must be non-empty");
    } else {
      throw new TypeError("batchSig must be a Uint8Array or base64 string");
    }

    const wireEnvelopes = envelopes.map((env) => {
      if (typeof env.recipient_device_id !== "string" || !env.recipient_device_id.trim()) {
        throw new Error("Envelope missing non-empty recipient_device_id");
      }
      const kemRaw = env.kem_ciphertext ?? env.kem_ciphertext_b64;
      if (kemRaw === undefined || kemRaw === null) {
        throw new Error("Envelope missing kem_ciphertext / kem_ciphertext_b64");
      }
      const wrappedRaw = env.wrapped_cek ?? env.wrapped_cek_b64;
      if (wrappedRaw === undefined || wrappedRaw === null) {
        throw new Error("Envelope missing wrapped_cek / wrapped_cek_b64");
      }
      const wireKem =
        kemRaw instanceof Uint8Array ? crypto.b64Encode(kemRaw) : String(kemRaw).trim();
      const wireWrapped =
        wrappedRaw instanceof Uint8Array ? crypto.b64Encode(wrappedRaw) : String(wrappedRaw).trim();
      if (!wireKem || !wireWrapped) {
        throw new Error("Envelope kem_ciphertext and wrapped_cek must be non-empty");
      }
      const item: Record<string, any> = {
        recipient_device_id: env.recipient_device_id.trim().toLowerCase(),
        kem_ciphertext: wireKem,
        wrapped_cek: wireWrapped,
      };
      if (env.merkle_proof !== undefined && env.merkle_proof !== null) {
        if (!Array.isArray(env.merkle_proof)) {
          throw new Error("Envelope merkle_proof must be an array");
        }
        item.merkle_proof = env.merkle_proof.map((step: any) => {
          if (!step || typeof step !== "object") {
            throw new Error("Each merkle_proof step must be an object");
          }
          const hash = typeof step.hash === "string" ? step.hash.trim().toLowerCase() : "";
          if (!/^[0-9a-f]{96}$/.test(hash)) {
            throw new Error("merkle_proof step hash must be 96 hex characters");
          }
          if (step.side !== "L" && step.side !== "R") {
            throw new Error(`merkle_proof step side must be 'L' or 'R', got ${String(step.side)}`);
          }
          return { hash, side: step.side };
        });
      }
      return item;
    });

    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/keys/envelopes`,
      {
        body: {
          mode: "merkle_batch",
          epoch,
          sender_device_id: normSender,
          merkle_root: wireMerkleRoot,
          batch_sig: wireBatchSig,
          leaf_count: leafCount,
          envelopes: wireEnvelopes,
        },
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getChannelTreekemState(channelId: string): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async commitChannelTreekem(
    channelId: string,
    commitPayload: Record<string, any>,
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!commitPayload || typeof commitPayload !== "object") {
      throw new Error("commitPayload must be an object");
    }
    const epoch = commitPayload.epoch;
    if (!Number.isInteger(epoch) || epoch < 1) {
      throw new RangeError(`epoch must be an integer >= 1, got ${String(epoch)}`);
    }
    const senderRaw = commitPayload.sender_device_id;
    if (typeof senderRaw !== "string" || !senderRaw.trim()) {
      throw new Error("commitPayload missing non-empty sender_device_id");
    }
    const leafCount = commitPayload.leaf_count;
    if (!Number.isInteger(leafCount) || leafCount < 1) {
      throw new RangeError(`leaf_count must be an integer >= 1, got ${String(leafCount)}`);
    }
    const sigRaw = commitPayload.sender_sig_b64;
    if (typeof sigRaw !== "string" || !sigRaw.trim()) {
      throw new Error("commitPayload missing non-empty sender_sig_b64");
    }
    const rawRemoved = commitPayload.removed_leaf_indices ?? [];
    if (!Array.isArray(rawRemoved)) {
      throw new Error("removed_leaf_indices must be an array");
    }
    const removedLeafIndices = rawRemoved.map((idx) => {
      if (!Number.isInteger(idx) || idx < 0) {
        throw new RangeError(`Invalid removed_leaf_indices entry: ${String(idx)}`);
      }
      return idx as number;
    });
    const rawUpdated = commitPayload.updated_nodes ?? [];
    if (!Array.isArray(rawUpdated)) {
      throw new Error("updated_nodes must be an array");
    }
    const updatedNodes = rawUpdated.map((node: any) => {
      if (!node || typeof node !== "object") {
        throw new Error("Each updated_nodes entry must be an object");
      }
      if (!Number.isInteger(node.node_idx) || node.node_idx < 0) {
        throw new RangeError(`Invalid updated_nodes node_idx: ${String(node.node_idx)}`);
      }
      if (typeof node.node_pub_b64 !== "string" || !node.node_pub_b64.trim()) {
        throw new Error("updated_nodes entry missing non-empty node_pub_b64");
      }
      if (typeof node.encrypted_node_priv_b64 !== "string" || !node.encrypted_node_priv_b64.trim()) {
        throw new Error("updated_nodes entry missing non-empty encrypted_node_priv_b64");
      }
      const wireNode: Record<string, any> = {
        node_idx: node.node_idx,
        node_pub_b64: node.node_pub_b64.trim(),
        encrypted_node_priv_b64: node.encrypted_node_priv_b64.trim(),
      };
      if (node.device_id !== undefined && node.device_id !== null) {
        const devRaw = String(node.device_id).trim().toLowerCase();
        if (devRaw) wireNode.device_id = devRaw;
      }
      return wireNode;
    });
    const rawCopath = commitPayload.copath_ciphertexts ?? [];
    if (!Array.isArray(rawCopath)) {
      throw new Error("copath_ciphertexts must be an array");
    }
    const copathCiphertexts = rawCopath.map((ct: any) => {
      if (!ct || typeof ct !== "object") {
        throw new Error("Each copath_ciphertexts entry must be an object");
      }
      if (!Number.isInteger(ct.node_idx) || ct.node_idx < 0) {
        throw new RangeError(`Invalid copath_ciphertexts node_idx: ${String(ct.node_idx)}`);
      }
      if (!Number.isInteger(ct.target_node_idx) || ct.target_node_idx < 0) {
        throw new RangeError(
          `Invalid copath_ciphertexts target_node_idx: ${String(ct.target_node_idx)}`,
        );
      }
      if (typeof ct.kem_ciphertext_b64 !== "string" || !ct.kem_ciphertext_b64.trim()) {
        throw new Error("copath_ciphertexts entry missing non-empty kem_ciphertext_b64");
      }
      if (typeof ct.wrapped_path_secret_b64 !== "string" || !ct.wrapped_path_secret_b64.trim()) {
        throw new Error("copath_ciphertexts entry missing non-empty wrapped_path_secret_b64");
      }
      return {
        node_idx: ct.node_idx,
        target_node_idx: ct.target_node_idx,
        kem_ciphertext_b64: ct.kem_ciphertext_b64.trim(),
        wrapped_path_secret_b64: ct.wrapped_path_secret_b64.trim(),
      };
    });

    const raw = await this.request<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree/commit`,
      {
        body: {
          epoch,
          sender_device_id: senderRaw.trim().toLowerCase(),
          leaf_count: leafCount,
          removed_leaf_indices: removedLeafIndices,
          updated_nodes: updatedNodes,
          copath_ciphertexts: copathCiphertexts,
          sender_sig_b64: sigRaw.trim(),
        },
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async listChannelTreekemCommits(
    channelId: string,
    sinceEpoch = 1,
  ): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!Number.isInteger(sinceEpoch) || sinceEpoch < 1) {
      throw new RangeError(`sinceEpoch must be an integer >= 1, got ${String(sinceEpoch)}`);
    }
    const qs = new URLSearchParams({ since_epoch: String(sinceEpoch) });
    const raw = await this.request<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree/commits?${qs.toString()}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }
}
