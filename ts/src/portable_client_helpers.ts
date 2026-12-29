/**
 * Internal pure helpers shared by `portable_client.ts` domain modules.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Apache-2.0 License.
 */

import {
  b64Decode,
  b64Encode,
  hexDecode,
  hexEncode,
  randomUuid,
  utf8Decode,
  utf8Encode,
  zeroBytes,
} from "./bytes.ts";
import { padMessagePayload, unpadMessagePayload } from "./privacy.ts";
import {
  CEK_MERKLE_BATCH_SIG_DOMAIN,
  buildCekEnvelopeAadPortable,
  buildCekEnvelopeSigPayloadPortable,
  buildMerkleRootSigPayloadPortable,
  decodeMerkleRootPortable,
  deserializePortableTreeKemState,
  serializePortableTreeKemState,
  verifyAndApplyTreekemCommitPortable,
  verifyCommunityRootPortable,
  verifyDomainMigrationCertPortable,
  verifyMerkleEnvelopeProofPortable,
  type PortablePinnedCommunityRoot,
  type PortableTreeKemState,
  type PortableVerifiedMigrationCert,
  type SerializedPortableTreeKemState,
} from "./portable_scale.ts";
import {
  generatePortablePrekeyBundle,
  initiatePortablePqxdh,
  type PortableMlkemProvider,
  type PortablePrekeyLocalState,
} from "./portable_ratchet.ts";
import {
  buildTextEnvelope,
  encodeEnvelope,
  parseBardState,
  parseBoothKeyEnvelope,
  parseBoothState,
  parseChannelTracesResponse,
  parseContactCard,
  parseCoWatchState,
  parseHearthSpark,
  parseHearthStatus,
  parseHearthTrace,
  parseBridgeBadge,
  parseMediaSyncSnapshot,
  parseMessageEnvelope,
  parseNotificationPreferences,
  parsePartyState,
  parsePartyWhisperEnvelope,
  parsePortalBinding,
  parsePushSubscription,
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
  type CommandSpec,
  type ContactCard,
  type CoWatchHandoffAction,
  type CoWatchState,
  type CoWatchTransportAction,
  type CreateChannelOptions,
  type CustomEmoji,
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
  type TableSliceEnvelopeItem,
  type TableStateEnvelope,
  type TraceKind,
  type UndecryptableMessageEntry,
  type UndecryptableMessageReason,
  type UpdateChannelOptions,
  type UploadTableSlicesResponse,
  type UserDirectoryEntry,
  type UserDirectoryPage,
  type VerifiedServerCard,
  type VisitKeyEnvelope,
  type WellKnownServerInfo,
} from "./models.ts";
import * as accountApi from "./portable_account.ts";
import * as socialApi from "./portable_social.ts";
import * as adminApi from "./portable_admin.ts";
import {
  CEK_ENVELOPE_UPLOAD_BATCH_SIZE,
  DEFAULT_CHANNEL_KEY_REFRESH_COOLDOWN_MS,
  DEFAULT_MAX_CEK_CACHE_SIZE,
  DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
  DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
  DISCOVERY_MAX_HOP_DISTANCE,
  GLOBAL_CEK_ROTATION_REASONS,
  MAX_ATTACHMENT_DOWNLOAD_BYTES,
  MAX_ATTACHMENT_PREVIEW_BYTES,
  MAX_CHANNEL_KEYS_RESPONSE_BYTES,
  MAX_CUSTOM_ROOM_BLOB_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_JUKEBOX_BLOB_BYTES,
  MAX_SERVER_ICON_BYTES,
  MAX_TRACE_BLOB_BYTES,
  MAX_WS_FRAME_BYTES,
  PASSPORT_MAX_TTL_SECONDS,
  UPLOAD_MAX_RETRIES,
  lruGet,
  lruSet,
  normalizeHostname,
  normOptStr,
  parseCardUtcIsoPortable,
  parseRetryAfterMs,
  readResponseBytesCapped,
  readResponseTextCapped,
  validateNexusRelayUrl,
  validatePositiveInt,
  validateWellKnownInfo,
  verifyServerCardEnvelopePortable,
  type CacheEvictionStats,
  type PortableDomainContext,
  type PortableRequestBytesOptions,
  type PortableRequestJsonOptions,
  type PortableRequestRawOptions,
  type VerifyServerCardPortableOptions,
} from "./portable_transport.ts";
import {
  AES256GCM_NONCE_LEN,
  AES256GCM_TAG_LEN,
  ARGON2_MEMORY_KIB,
  ARGON2_PARALLELISM,
  ARGON2_SALT_LEN,
  ARGON2_TIME_COST,
  CampfireClientError,
  HYBRID_SIG_PUB_LEN,
  MfaRequiredError,
  MissingChannelKeyError,
  PortableClientError,
  PortableMfaRequiredError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  PortableTofuPinStore,
  PQC_SUITE_VERSION,
  TofuKeyMismatchError,
  VAULT_AAD_PASSWORD,
  VAULT_AAD_RECOVERY,
  WS_STATE_OPEN,
  isOpaqueKeyHandle,
  type CampfireCryptoProvider,
  type PinStorage,
  type PortableKemKeypair,
  type PortableSigKeypair,
  type WsFactory,
  type WsLike,
} from "./provider.ts";

const FORBIDDEN_WS_QUERY_PARAMS = new Set(["token", "access_token", "jwt", "auth"]);

export interface PortableClientThis {
  [key: string]: any;
  requestJson<T = any>(...args: any[]): Promise<T>;
  requestRaw(...args: any[]): Promise<Response>;
  requestBytes(...args: any[]): Promise<Uint8Array>;
}

export function validatePortableWsUrl(wsUrl: string): string {
  const parsed = new URL(wsUrl);
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new PortableClientError(`Unsupported WebSocket scheme: ${parsed.protocol}`);
  }
  for (const key of parsed.searchParams.keys()) {
    if (FORBIDDEN_WS_QUERY_PARAMS.has(key.toLowerCase())) {
      throw new PortableClientError(
        `Query-string auth parameter '${key}' is forbidden; use first-frame auth`,
      );
    }
  }
  return wsUrl;
}

export function httpToWsUrl(baseUrl: string): string {
  const parsed = new URL(baseUrl);
  const proto = parsed.protocol === "https:" ? "wss:" : "ws:";
  const basePath = parsed.pathname.replace(/\/+$/, "");
  return `${proto}//${parsed.host}${basePath}/api/v1/ws`;
}

export interface PortableClientOptions {
  cryptoProvider: CampfireCryptoProvider;
  fetchImpl?: typeof fetch;
  wsFactory?: WsFactory;
  pinStorage?: PinStorage;
  tofuStore?: PortableTofuPinStore;
  botToken?: string;
  accessToken?: string;
  refreshToken?: string;
  deviceId?: string;
  userId?: string;
  sigKeypair?: PortableSigKeypair;
  kemKeypair?: PortableKemKeypair;
  channelKeyRefreshCooldownMs?: number;
  maxDeviceKeyCacheSize?: number;
  maxCekCacheSize?: number;
  maxChannelFetchTsCacheSize?: number;
}

export interface RegisterParams {
  username: string;
  displayName: string;
  password: string;
  recoveryKey: string;
  recoverySalt?: Uint8Array;
  inviteCode?: string | null;
  serverPassword?: string | null;
  deviceLabel?: string;
}

export interface LoginParams {
  username: string;
  password: string;
  totpCode?: string | null;
  backupCode?: string | null;
  registerDeviceIfNew?: boolean;
  deviceLabel?: string;
}

export interface ClaimAccountParams {
  claimToken: string;
  password: string;
  recoveryKey: string;
  recoverySalt?: Uint8Array;
  deviceLabel?: string;
}

export async function deriveObjectKeyPortable(
  cek: Uint8Array,
  nonce: Uint8Array,
  objUuid: string,
  cryptoProvider?: CampfireCryptoProvider,
): Promise<Uint8Array> {
  const info = utf8Encode(`campfire-obj-key-v1:${objUuid}`);
  if (cryptoProvider?.hkdfSha384) {
    return cryptoProvider.hkdfSha384(cek, nonce, info, 32);
  }
  const cekCopy = new Uint8Array(cek.byteLength);
  cekCopy.set(cek);
  const nonceCopy = new Uint8Array(nonce.byteLength);
  nonceCopy.set(nonce);
  const infoCopy = new Uint8Array(info.byteLength);
  infoCopy.set(info);
  const key = await globalThis.crypto.subtle.importKey("raw", cekCopy, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-384", salt: nonceCopy, info: infoCopy },
    key,
    256,
  );
  return new Uint8Array(bits);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

export function clampMaxRetries(value: number | undefined): number {
  if (value === undefined) return UPLOAD_MAX_RETRIES;
  if (!Number.isFinite(value)) return value === Infinity ? UPLOAD_MAX_RETRIES : 0;
  return Math.max(0, Math.min(UPLOAD_MAX_RETRIES, Math.trunc(value)));
}

export function isOriginMatch(baseUrl: string, candidateUrl: string): boolean {
  try {
    return new URL(baseUrl).origin === new URL(candidateUrl).origin;
  } catch {
    return false;
  }
}

export function validateFederatedHostApiUrl(hostApiBaseUrl: string, hostDomain: string): string {
  const cleaned = hostApiBaseUrl.trim().replace(/\/+$/, "");
  if (!cleaned || /[\u0000-\u0020\u007f]/.test(cleaned)) {
    throw new PortableClientError("Invalid host_api_base_url");
  }
  if (cleaned.includes("?") || cleaned.includes("#")) {
    throw new PortableClientError("host_api_base_url must not contain query or fragment");
  }
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new PortableClientError("host_api_base_url is malformed");
  }
  if (parsed.protocol !== "https:") {
    throw new PortableClientError(
      `Insecure host_api_base_url scheme '${parsed.protocol}'; https:// is required`,
    );
  }
  if (parsed.username || parsed.password || parsed.host.includes("@")) {
    throw new PortableClientError("host_api_base_url must not contain userinfo credentials");
  }
  if (parsed.search || parsed.hash) {
    throw new PortableClientError("host_api_base_url must not contain query or fragment");
  }
  const host = normalizeHostname(parsed.hostname);
  const expected = normalizeHostname(hostDomain);
  if (!host || !expected || host !== expected) {
    throw new PortableClientError(
      `host_api_base_url host '${host}' does not match host_domain '${expected}'`,
    );
  }
  return cleaned;
}

export async function resolveRecoverySaltPortable(
  crypto: CampfireCryptoProvider,
  recoverySalt?: Uint8Array,
): Promise<Uint8Array> {
  if (recoverySalt === undefined) {
    return crypto.randomBytes(ARGON2_SALT_LEN);
  }
  if (!(recoverySalt instanceof Uint8Array) || recoverySalt.byteLength !== ARGON2_SALT_LEN) {
    throw new RangeError(
      `recoverySalt must be ${ARGON2_SALT_LEN} bytes, got ${
        recoverySalt instanceof Uint8Array ? recoverySalt.byteLength : typeof recoverySalt
      }`,
    );
  }
  return recoverySalt;
}

export function zeroizeSecretObject(value: unknown, seen: WeakSet<object>): void {
  if (value === null || value === undefined || typeof value !== "object") return;
  if (value instanceof Uint8Array) {
    zeroBytes(value);
    return;
  }
  if (seen.has(value)) return;
  seen.add(value);
  if (typeof (value as { wipe?: unknown }).wipe === "function") {
    try {
      (value as { wipe: () => void }).wipe();
    } catch {
      // continue sweeping fields below
    }
  }
  if (value instanceof Map) {
    for (const v of value.values()) zeroizeSecretObject(v, seen);
    value.clear();
    return;
  }
  if (value instanceof Set) {
    for (const v of value.values()) zeroizeSecretObject(v, seen);
    value.clear();
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) zeroizeSecretObject(item, seen);
    return;
  }
  for (const v of Object.values(value as Record<string, unknown>)) {
    zeroizeSecretObject(v, seen);
  }
}

