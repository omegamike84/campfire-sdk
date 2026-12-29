/**
 * Runtime-agnostic human & multi-account Campfire client for browsers, Tauri WebViews, and Node.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Inject a `CampfireCryptoProvider` (e.g. Rust Tauri IPC or Node 24 OpenSSL) plus optional
 * `fetchImpl`, `wsFactory`, and `PinStorage` adapters.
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
  verifyAndApplyTreekemCommitPortable,
  verifyCommunityRootPortable,
  verifyDomainMigrationCertPortable,
  verifyMerkleEnvelopeProofPortable,
  type PortablePinnedCommunityRoot,
  type PortableTreeKemState,
  type PortableVerifiedMigrationCert,
} from "./portable_scale.ts";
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
  type CampfireCryptoProvider,
  type PinStorage,
  type PortableKemKeypair,
  type PortableSigKeypair,
  type WsFactory,
  type WsLike,
} from "./provider.ts";

export {
  CampfireClientError,
  MfaRequiredError,
  MissingChannelKeyError,
  PortableClientError,
  PortableMfaRequiredError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  TofuKeyMismatchError,
  MAX_ATTACHMENT_DOWNLOAD_BYTES,
  MAX_ATTACHMENT_PREVIEW_BYTES,
  MAX_CHANNEL_KEYS_RESPONSE_BYTES,
  MAX_CUSTOM_ROOM_BLOB_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_JUKEBOX_BLOB_BYTES,
  MAX_SERVER_ICON_BYTES,
  MAX_TRACE_BLOB_BYTES,
  MAX_WS_FRAME_BYTES,
  CEK_ENVELOPE_UPLOAD_BATCH_SIZE,
  DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
  DEFAULT_MAX_CEK_CACHE_SIZE,
  DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
  UPLOAD_MAX_RETRIES,
  type CacheEvictionStats,
};

const FORBIDDEN_WS_QUERY_PARAMS = new Set(["token", "access_token", "jwt", "auth"]);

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

function httpToWsUrl(baseUrl: string): string {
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

async function deriveObjectKeyPortable(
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

function concatBytes(...parts: Uint8Array[]): Uint8Array {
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

function clampMaxRetries(value: number | undefined): number {
  if (value === undefined) return UPLOAD_MAX_RETRIES;
  if (!Number.isFinite(value)) return value === Infinity ? UPLOAD_MAX_RETRIES : 0;
  return Math.max(0, Math.min(UPLOAD_MAX_RETRIES, Math.trunc(value)));
}

function isOriginMatch(baseUrl: string, candidateUrl: string): boolean {
  try {
    return new URL(baseUrl).origin === new URL(candidateUrl).origin;
  } catch {
    return false;
  }
}

function validateFederatedHostApiUrl(hostApiBaseUrl: string, hostDomain: string): string {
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

async function resolveRecoverySaltPortable(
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

function zeroizeSecretObject(value: unknown, seen: WeakSet<object>): void {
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

export class CampfirePortableClient<
  TTofu = PortableTofuPinStore,
  TCek extends Uint8Array = Uint8Array,
> {
  readonly baseUrl: string;
  readonly crypto: CampfireCryptoProvider;
  readonly tofu: TTofu;
  protected readonly _portableTofu: PortableTofuPinStore;
  protected readonly fetchImpl: typeof fetch;
  protected readonly wsFactory: WsFactory | undefined;
  protected readonly botToken: string | undefined;
  protected readonly maxDeviceKeyCacheSize: number;
  protected readonly maxCekCacheSize: number;
  protected readonly maxChannelFetchTsCacheSize: number;
  protected readonly channelKeyRefreshCooldownMs: number;
  protected readonly cekCache = new Map<string, TCek>();
  protected readonly deviceKeyCache = new Map<string, DeviceKey>();
  protected readonly channelKeyFetchTs = new Map<string, number>();
  protected readonly channelKeyFetchInflight = new Map<string, Promise<DeviceKey[]>>();
  protected readonly dmRatchets = new Map<string, any>();
  protected readonly treekemStates = new Map<string, PortableTreeKemState>();
  protected pinnedCommunityRoot: any = null;
  protected accessToken: string | undefined;
  protected refreshToken: string | undefined;
  protected activeWs: WsLike | null = null;
  protected cacheEvictionGen = 0;

  baseUrlMutable(): string {
    return this.baseUrl;
  }

  setBaseUrlAfterVerifiedMigration(newUrl: string): void {
    (this as { baseUrl: string }).baseUrl = newUrl.replace(/\/+$/, "");
  }

  deviceId: string;
  userId: string | undefined;
  sigKeypair: PortableSigKeypair | undefined;
  kemKeypair: PortableKemKeypair | undefined;

  constructor(baseUrl: string, options: PortableClientOptions) {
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
    this.crypto = options.cryptoProvider;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.wsFactory = options.wsFactory;
    this._portableTofu =
      options.tofuStore ?? new PortableTofuPinStore(options.cryptoProvider, options.pinStorage);
    this.tofu = this._portableTofu as unknown as TTofu;
    this.botToken = options.botToken;
    this.accessToken = options.accessToken ?? options.botToken;
    this.refreshToken = options.refreshToken;
    this.deviceId = options.deviceId ?? randomUuid();
    this.userId = options.userId;
    this.sigKeypair = options.sigKeypair;
    this.kemKeypair = options.kemKeypair;
    this.channelKeyRefreshCooldownMs =
      options.channelKeyRefreshCooldownMs ?? DEFAULT_CHANNEL_KEY_REFRESH_COOLDOWN_MS;
  }

  get isBotToken(): boolean {
    return Boolean(this.botToken?.startsWith("cfb_"));
  }

  protected _domainCtx(): PortableDomainContext {
    return {
      baseUrl: this.baseUrl,
      crypto: this.crypto,
      fetchImpl: this.fetchImpl,
      requestJson: (m, p, o) => this.requestJson(m, p, o),
      requestRaw: (m, p, o) => this.requestRaw(m, p, o),
      requestBytes: (m, p, o) => this.requestBytes(m, p, o),
      getChannelCek: (cid, ep) => this.getChannelCek(cid, ep),
    };
  }

  protected cacheDeviceKey(dk: DeviceKey): void {
    lruSet(this.deviceKeyCache, dk.device_id.toLowerCase(), dk, this.maxDeviceKeyCacheSize);
  }

  protected getCachedDeviceKey(deviceId: string): DeviceKey | undefined {
    return lruGet(this.deviceKeyCache, deviceId.toLowerCase());
  }

  getAccessToken(): string | undefined {
    return this.accessToken;
  }

  getRefreshToken(): string | undefined {
    return this.refreshToken;
  }

  setTokens(accessToken?: string, refreshToken?: string): void {
    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
  }

  private cekKey(channelId: string, epoch: number): string {
    return `${channelId.toLowerCase()}:${epoch}`;
  }

  setChannelCek(channelId: string, epoch: number, cek: Uint8Array): void {
    validatePositiveInt("epoch", epoch);
    const copy = new Uint8Array(cek.byteLength);
    copy.set(cek);
    lruSet(this.cekCache, this.cekKey(channelId, epoch), copy as unknown as TCek, this.maxCekCacheSize);
  }

  getChannelCek(channelId: string, epoch: number): TCek | undefined {
    return lruGet(this.cekCache, this.cekKey(channelId, epoch));
  }

  getLatestChannelCek(channelId: string): { epoch: number; cek: TCek } | undefined {
    const prefix = `${channelId.toLowerCase()}:`;
    let bestEpoch = -1;
    let bestKey: string | undefined;
    for (const key of this.cekCache.keys()) {
      if (!key.startsWith(prefix)) continue;
      const epoch = Number(key.slice(prefix.length));
      if (Number.isInteger(epoch) && epoch > bestEpoch) {
        bestEpoch = epoch;
        bestKey = key;
      }
    }
    if (bestKey === undefined) return undefined;
    const cek = this.cekCache.get(bestKey)!;
    this.cekCache.delete(bestKey);
    this.cekCache.set(bestKey, cek);
    return { epoch: bestEpoch, cek };
  }

  /** Evict a single cached device key (never modifies TOFU pins). */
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

  exportKeyring(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of this.cekCache.entries()) {
      out[k] = b64Encode(v);
    }
    return out;
  }

  importKeyring(entries: Record<string, string>): void {
    for (const [k, b64] of Object.entries(entries)) {
      const idx = k.lastIndexOf(":");
      if (idx <= 0) continue;
      const chId = k.slice(0, idx);
      const epoch = Number(k.slice(idx + 1));
      if (Number.isInteger(epoch) && epoch >= 1) {
        this.setChannelCek(chId, epoch, b64Decode(b64));
      }
    }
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
    } else if (eventType === "device_revoked") {
      bumpGen = true;
      const devId = normOptStr(payload.device_id ?? payload.excluded_device_id);
      if (devId) {
        if (this.evictDeviceKey(devId)) devicesEvicted += 1;
      }
      if (devId && selfDev && devId === selfDev) {
        ceksEvicted += this.evictAllCeks();
      }
      cooldownsCleared += this.clearChannelKeyFetchCooldown();
    } else if (eventType === "member_deleted" || eventType === "identity_reset" || eventType === "user_banned") {
      bumpGen = true;
      const userId = normOptStr(payload.user_id ?? payload.target_user_id);
      if (userId) {
        devicesEvicted += this.evictUserDeviceKeys(userId);
      }
      if (userId && selfUser && userId === selfUser) {
        ceksEvicted += this.evictAllCeks();
      }
      cooldownsCleared += this.clearChannelKeyFetchCooldown();
    } else if (eventType === "channel_deleted" || eventType === "dm_removed") {
      const channelId = normOptStr(payload.channel_id ?? payload.dm_id);
      if (channelId) {
        ceksEvicted += this.evictChannelCeks(channelId);
        cooldownsCleared += this.clearChannelKeyFetchCooldown(channelId);
      }
    } else if (eventType === "member_kicked") {
      const channelId = normOptStr(payload.channel_id);
      const targetUserId = normOptStr(payload.target_user_id ?? payload.user_id);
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

  protected async requestRaw(
    method: string,
    path: string,
    options: PortableRequestRawOptions = {},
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
    const maxRetries = clampMaxRetries(options.maxRetries);
    let attempt = 0;
    while (true) {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: options.rawBody as BodyInit | undefined,
      });
      if (options.retryOn429 && resp.status === 429 && attempt < maxRetries) {
        const delayMs = parseRetryAfterMs(resp.headers?.get("retry-after") ?? null, attempt);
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
        throw new CampfireClientError(`HTTP ${resp.status} for ${method} ${path}`, resp.status);
      }
      return resp;
    }
  }

  protected async requestJson<T>(
    method: string,
    path: string,
    options: PortableRequestJsonOptions = {},
  ): Promise<T> {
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
    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers["content-type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }
    const maxRetries = clampMaxRetries(options.maxRetries);
    const maxBytes = options.maxResponseBytes ?? MAX_HTTP_RESPONSE_BYTES;
    let attempt = 0;
    while (true) {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: bodyStr,
      });
      if (options.retryOn429 && resp.status === 429 && attempt < maxRetries) {
        const delayMs = parseRetryAfterMs(resp.headers?.get("retry-after") ?? null, attempt);
        if (resp.body) {
          await resp.body.cancel().catch(() => {});
        }
        await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
        attempt += 1;
        continue;
      }
      if (!resp.ok) {
        let detail = `HTTP ${resp.status} for ${method} ${path}`;
        let mfaRequired = false;
        try {
          const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
          if (text) {
            const parsed = JSON.parse(text) as Record<string, unknown>;
            if (parsed.mfa_required === true || parsed.detail === "mfa_required") {
              mfaRequired = true;
            }
            if (typeof parsed.detail === "string") {
              detail = parsed.detail;
            }
          }
        } catch {
          // ignore body parse/cap failure on error response
        }
        if (options.parseMfa && resp.status === 401 && mfaRequired) {
          throw new MfaRequiredError(detail);
        }
        throw new CampfireClientError(detail, resp.status);
      }
      if (resp.status === 204) return undefined as T;
      const text = await readResponseTextCapped(resp, maxBytes);
      return JSON.parse(text) as T;
    }
  }

  protected async requestBytes(
    method: string,
    path: string,
    options: PortableRequestBytesOptions = {},
  ): Promise<Uint8Array> {
    const extraHeaders: Record<string, string> = { ...(options.extraHeaders ?? {}) };
    if (options.contentType) extraHeaders["content-type"] = options.contentType;
    const resp = await this.requestRaw(method, path, {
      rawBody: options.body,
      extraHeaders,
      auth: options.auth,
      retryOn429: options.retryOn429,
      maxRetries: options.maxRetries,
    });
    return readResponseBytesCapped(resp, options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES);
  }

  // ------------------------------------------------------------------
  // Discovery & Health
  // ------------------------------------------------------------------

  async getInfo(verifyTofu = true): Promise<ServerInfo> {
    const data = await this.requestJson<ServerInfo>("GET", "/api/v1/info", { auth: false });
    if (data.pqc_suite_version !== PQC_SUITE_VERSION) {
      throw new PortableClientError(`Unsupported server PQC suite: ${data.pqc_suite_version}`);
    }
    const rawPub = b64Decode(data.server_sig_public_key);
    if (rawPub.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new PortableClientError(`Invalid server_sig_public_key length: ${rawPub.byteLength}`);
    }
    const computed = hexEncode(await this.crypto.sha384(rawPub));
    if (computed !== data.server_sig_fingerprint_sha384.toLowerCase()) {
      throw new PortableClientError("Server identity fingerprint SHA-384 mismatch");
    }
    if (verifyTofu) {
      await this._portableTofu.verifyServerInfo(data, this.baseUrl);
    }
    return data;
  }

  async healthz(): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>("GET", "/healthz", { auth: false });
  }

  // ------------------------------------------------------------------
  // Human Auth, Onboarding & Session Management
  // ------------------------------------------------------------------

  async loginChallenge(username: string): Promise<{
    auth_salt: string;
    recovery_salt?: string;
    kdf_params_json: Record<string, unknown>;
  }> {
    return this.requestJson("POST", "/api/v1/auth/login-challenge", {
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

  async register(params: RegisterParams): Promise<Record<string, any>> {
    if (!this.sigKeypair) this.sigKeypair = await this.crypto.sigKeygen();
    if (!this.kemKeypair) this.kemKeypair = await this.crypto.kemKeygen();

    const authSalt = await this.crypto.randomBytes(ARGON2_SALT_LEN);
    const recSalt = await resolveRecoverySaltPortable(this.crypto, params.recoverySalt);
    const pwKeys = await this.crypto.derivePasswordKeys(utf8Encode(params.password), authSalt);
    const recKeys = await this.crypto.deriveRecoveryKeys(utf8Encode(params.recoveryKey), recSalt);

    const vaultPlain = utf8Encode(
      JSON.stringify({
        v: 1,
        device_id: this.deviceId,
        ik_sig_priv_b64: b64Encode(this.sigKeypair.privateKey),
        dk_kem_priv_b64: b64Encode(this.kemKeypair.privateKey),
      }),
    );
    const pwVault = await this.crypto.wrapVault(pwKeys.vaultKey, vaultPlain, VAULT_AAD_PASSWORD);
    const recVault = await this.crypto.wrapVault(
      recKeys.recoveryVaultKey,
      vaultPlain,
      VAULT_AAD_RECOVERY,
    );
    const labelCt = await this.crypto.encryptDeviceLabel(
      pwKeys.vaultKey,
      this.deviceId,
      params.deviceLabel ?? "Campfire Pager",
    );
    const selfSig = await this.crypto.signDeviceSelfSig(
      this.sigKeypair.privateKey,
      this.deviceId,
      this.sigKeypair.publicKey,
      this.kemKeypair.publicKey,
    );

    const body: Record<string, unknown> = {
      username: params.username.trim().toLowerCase(),
      display_name: params.displayName.trim(),
      auth_salt: b64Encode(authSalt),
      auth_secret_b64: b64Encode(pwKeys.authSecret),
      recovery_salt: b64Encode(recSalt),
      recovery_auth_secret_b64: b64Encode(recKeys.recoveryAuthSecret),
      device_id: this.deviceId,
      device_label_ciphertext: b64Encode(labelCt),
      ik_sig_pub: b64Encode(this.sigKeypair.publicKey),
      dk_kem_pub: b64Encode(this.kemKeypair.publicKey),
      device_self_sig: b64Encode(selfSig),
      key_backup: {
        kdf_params_json: {
          alg: "argon2id",
          memory_kib: ARGON2_MEMORY_KIB,
          time_cost: ARGON2_TIME_COST,
          parallelism: ARGON2_PARALLELISM,
        },
        password_wrapped_vault: b64Encode(pwVault),
        recovery_wrapped_vault: b64Encode(recVault),
      },
    };
    if (params.inviteCode) body.invite_code = params.inviteCode.trim();
    if (params.serverPassword) body.server_password = params.serverPassword;

    const data = await this.requestJson<Record<string, any>>("POST", "/api/v1/auth/register", {
      body,
      auth: false,
    });
    this.applySessionBundle(data);
    return { ...data, recovery_salt_b64: b64Encode(recSalt) };
  }

  async login(params: LoginParams): Promise<Record<string, any>> {
    const challenge = await this.loginChallenge(params.username);
    const authSalt = b64Decode(challenge.auth_salt);
    const kdf = challenge.kdf_params_json ?? {};
    const pwKeys = await this.crypto.derivePasswordKeys(utf8Encode(params.password), authSalt, {
      memoryKib: Number(kdf.memory_kib ?? ARGON2_MEMORY_KIB),
      timeCost: Number(kdf.time_cost ?? ARGON2_TIME_COST),
      parallelism: Number(kdf.parallelism ?? ARGON2_PARALLELISM),
    });

    const body: Record<string, unknown> = {
      username: params.username.trim().toLowerCase(),
      auth_secret_b64: b64Encode(pwKeys.authSecret),
      device_id: this.deviceId,
    };
    if (params.totpCode) body.totp_code = params.totpCode.trim();
    if (params.backupCode) body.backup_code = params.backupCode.trim();

    let pendingSig: PortableSigKeypair | undefined;
    let pendingKem: PortableKemKeypair | undefined;
    if (params.registerDeviceIfNew) {
      pendingSig = this.sigKeypair ?? (await this.crypto.sigKeygen());
      pendingKem = this.kemKeypair ?? (await this.crypto.kemKeygen());
      const labelCt = await this.crypto.encryptDeviceLabel(
        pwKeys.vaultKey,
        this.deviceId,
        params.deviceLabel ?? "Campfire Pager",
      );
      const selfSig = await this.crypto.signDeviceSelfSig(
        pendingSig.privateKey,
        this.deviceId,
        pendingSig.publicKey,
        pendingKem.publicKey,
      );
      body.device_label_ciphertext = b64Encode(labelCt);
      body.ik_sig_pub = b64Encode(pendingSig.publicKey);
      body.dk_kem_pub = b64Encode(pendingKem.publicKey);
      body.device_self_sig = b64Encode(selfSig);
    }

    const data = await this.requestJson<Record<string, any>>("POST", "/api/v1/auth/login", {
      body,
      auth: false,
      parseMfa: true,
    });
    this.applySessionBundle(data);

    if (pendingSig && pendingKem) {
      this.sigKeypair = pendingSig;
      this.kemKeypair = pendingKem;
    } else if (
      !this.sigKeypair &&
      data.key_backup &&
      typeof data.key_backup.password_wrapped_vault === "string"
    ) {
      const blob = b64Decode(data.key_backup.password_wrapped_vault);
      if (blob.byteLength > AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
        const vaultPlain = await this.crypto.unwrapVault(pwKeys.vaultKey, blob, VAULT_AAD_PASSWORD);
        const vault = JSON.parse(utf8Decode(vaultPlain)) as Record<string, string>;
        const sigPriv = b64Decode(vault.ik_sig_priv_b64);
        const kemPriv = b64Decode(vault.dk_kem_priv_b64);
        this.sigKeypair = {
          publicKey: await this.crypto.sigPublicFromPrivate(sigPriv),
          privateKey: sigPriv,
        };
        this.kemKeypair = {
          publicKey: await this.crypto.kemPublicFromPrivate(kemPriv),
          privateKey: kemPriv,
        };
      }
    }
    return data;
  }

  async claimAccount(params: ClaimAccountParams): Promise<Record<string, any>> {
    if (!this.sigKeypair) this.sigKeypair = await this.crypto.sigKeygen();
    if (!this.kemKeypair) this.kemKeypair = await this.crypto.kemKeygen();

    const authSalt = await this.crypto.randomBytes(ARGON2_SALT_LEN);
    const recSalt = await resolveRecoverySaltPortable(this.crypto, params.recoverySalt);
    const pwKeys = await this.crypto.derivePasswordKeys(utf8Encode(params.password), authSalt);
    const recKeys = await this.crypto.deriveRecoveryKeys(utf8Encode(params.recoveryKey), recSalt);

    const vaultPlain = utf8Encode(
      JSON.stringify({
        v: 1,
        device_id: this.deviceId,
        ik_sig_priv_b64: b64Encode(this.sigKeypair.privateKey),
        dk_kem_priv_b64: b64Encode(this.kemKeypair.privateKey),
      }),
    );
    const pwVault = await this.crypto.wrapVault(pwKeys.vaultKey, vaultPlain, VAULT_AAD_PASSWORD);
    const recVault = await this.crypto.wrapVault(
      recKeys.recoveryVaultKey,
      vaultPlain,
      VAULT_AAD_RECOVERY,
    );
    const labelCt = await this.crypto.encryptDeviceLabel(
      pwKeys.vaultKey,
      this.deviceId,
      params.deviceLabel ?? "Campfire Pager",
    );
    const selfSig = await this.crypto.signDeviceSelfSig(
      this.sigKeypair.privateKey,
      this.deviceId,
      this.sigKeypair.publicKey,
      this.kemKeypair.publicKey,
    );

    const data = await this.requestJson<Record<string, any>>("POST", "/api/v1/auth/claim-account", {
      body: {
        claim_token: params.claimToken.trim(),
        auth_salt: b64Encode(authSalt),
        auth_secret_b64: b64Encode(pwKeys.authSecret),
        recovery_salt: b64Encode(recSalt),
        recovery_auth_secret_b64: b64Encode(recKeys.recoveryAuthSecret),
        device_id: this.deviceId,
        device_label_ciphertext: b64Encode(labelCt),
        ik_sig_pub: b64Encode(this.sigKeypair.publicKey),
        dk_kem_pub: b64Encode(this.kemKeypair.publicKey),
        device_self_sig: b64Encode(selfSig),
        key_backup: {
          kdf_params_json: {
            alg: "argon2id",
            memory_kib: ARGON2_MEMORY_KIB,
            time_cost: ARGON2_TIME_COST,
            parallelism: ARGON2_PARALLELISM,
          },
          password_wrapped_vault: b64Encode(pwVault),
          recovery_wrapped_vault: b64Encode(recVault),
        },
      },
      auth: false,
    });
    this.applySessionBundle(data);
    return { ...data, recovery_salt_b64: b64Encode(recSalt) };
  }

  async refreshSession(): Promise<Record<string, any>> {
    if (!this.refreshToken) {
      throw new PortableClientError("No refreshToken available");
    }
    const data = await this.requestJson<Record<string, any>>("POST", "/api/v1/auth/refresh", {
      body: { refresh_token: this.refreshToken },
      auth: false,
    });
    this.applySessionBundle(data);
    return data;
  }

  async logout(allDevices = false): Promise<void> {
    await this.requestJson<void>("POST", "/api/v1/auth/logout", {
      body: { all_devices: allDevices },
    });
    this.accessToken = undefined;
    this.refreshToken = undefined;
  }

  async getMe(): Promise<Record<string, any>> {
    const data = await this.requestJson<Record<string, any>>("GET", "/api/v1/users/me");
    if (typeof data.id === "string") this.userId = data.id;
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
      const page = await this.requestJson<UserDirectoryPage>(
        "GET",
        `/api/v1/users?${q.toString()}`,
      );
      return {
        items: Array.isArray(page.items) ? page.items : [],
        has_more: Boolean(page.has_more),
        next_cursor: page.next_cursor ?? null,
      };
    }
    return this.requestJson<UserDirectoryEntry[]>("GET", "/api/v1/users");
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
      const page: UserDirectoryPage = await this.listUsers({ paginated: true, limit: reqLimit, afterId });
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
      if (resp.body) await resp.body.cancel().catch(() => {});
      return { notModified: true, data: null, mimeType: null, etag };
    }
    if (!resp.ok) {
      if (resp.body) await resp.body.cancel().catch(() => {});
      throw new PortableClientError(
        `HTTP ${resp.status} for GET /api/v1/users/${userId}/avatar`,
        resp.status,
      );
    }
    const maxBytes = options.maxBytes ?? 512 * 1024;
    const buf = await readResponseBytesCapped(resp, maxBytes);
    return {
      notModified: false,
      data: buf,
      mimeType: resp.headers.get("content-type") ?? "image/png",
      etag,
    };
  }

  async uploadAvatar(imageBytes: Uint8Array): Promise<UserDirectoryEntry> {
    return this.requestJson<UserDirectoryEntry>("PUT", "/api/v1/users/me/avatar", {
      body: { image_b64: b64Encode(imageBytes) },
    });
  }

  async deleteAvatar(): Promise<UserDirectoryEntry> {
    return this.requestJson<UserDirectoryEntry>("DELETE", "/api/v1/users/me/avatar");
  }

  async listCustomEmojis(): Promise<CustomEmoji[]> {
    return this.requestJson<CustomEmoji[]>("GET", "/api/v1/emojis");
  }

  async downloadCustomEmojiBlob(emojiId: string, maxBytes = 512 * 1024): Promise<Uint8Array> {
    return this.requestBytes("GET", `/api/v1/emojis/${encodeURIComponent(emojiId)}/blob`, {
      maxBytes,
    });
  }

  async decryptCustomEmoji(params: {
    emojiKey: Uint8Array;
    emoji: CustomEmoji;
    blobBytes: Uint8Array;
    senderIkSigPub: Uint8Array;
  }): Promise<Uint8Array> {
    const { emojiKey, emoji, blobBytes, senderIkSigPub } = params;
    if (emojiKey.byteLength !== 32) throw new PortableClientError("emojiKey must be 32 bytes");
    if (blobBytes.byteLength <= AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
      throw new PortableClientError("Custom emoji blob truncated");
    }
    const normSc = emoji.shortcode.trim().toLowerCase();
    const fekAad = utf8Encode(
      `campfire-emoji-fek-aad-v1|${emoji.id}|${normSc}|${emoji.sender_device_id}|${emoji.epoch}`,
    );
    const blobAad = utf8Encode(`campfire-emoji-blob-aad-v1|${emoji.id}|${normSc}|${emoji.epoch}`);
    const fekNonce = b64Decode(emoji.nonce_b64);
    const wrappedFek = b64Decode(emoji.wrapped_fek_b64);
    const senderSig = b64Decode(emoji.sender_sig_b64);
    const blobSha = await this.crypto.sha384(blobBytes);
    const pipe = new Uint8Array([0x7c]);
    const sigPayload = new Uint8Array(
      fekAad.byteLength + 1 + fekNonce.byteLength + wrappedFek.byteLength + 1 + blobSha.byteLength,
    );
    let off = 0;
    sigPayload.set(fekAad, off); off += fekAad.byteLength;
    sigPayload.set(pipe, off); off += 1;
    sigPayload.set(fekNonce, off); off += fekNonce.byteLength;
    sigPayload.set(wrappedFek, off); off += wrappedFek.byteLength;
    sigPayload.set(pipe, off); off += 1;
    sigPayload.set(blobSha, off);
    const ok = await this.crypto.hybridVerify(
      senderIkSigPub,
      utf8Encode("campfire-emoji-sig-v1|"),
      sigPayload,
      senderSig,
    );
    if (!ok) {
      throw new PortableClientError("Invalid Hybrid PQ signature on custom emoji envelope");
    }
    const fek = await this.crypto.aeadDecrypt(emojiKey, fekNonce, wrappedFek, fekAad);
    const blobNonce = blobBytes.subarray(0, AES256GCM_NONCE_LEN);
    const blobCt = blobBytes.subarray(AES256GCM_NONCE_LEN);
    return this.crypto.aeadDecrypt(fek, blobNonce, blobCt, blobAad);
  }

  // ------------------------------------------------------------------
  // Channels & Read States
  // ------------------------------------------------------------------

  async listChannels(): Promise<Channel[]> {
    const rows = await this.requestJson<Channel[]>("GET", "/api/v1/channels");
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
    const ch = await this.requestJson<Channel>("POST", "/api/v1/channels", { body: payload });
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
    const ch = await this.requestJson<Channel>(
      "PATCH",
      `/api/v1/channels/${encodeURIComponent(channelId)}`,
      { body: payload },
    );
    return { ...ch, is_archived: Boolean(ch.is_archived ?? false) };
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

  async listReadStates(): Promise<ReadState[]> {
    const rows = await this.requestJson<any[]>("GET", "/api/v1/read-states");
    return rows.map((r) => this.parseReadState(r));
  }

  async markChannelRead(
    channelId: string,
    options: { lastReadMessageId?: string | null; muted?: boolean } = {},
  ): Promise<ReadState> {
    const body: Record<string, unknown> = {
      last_read_message_id: options.lastReadMessageId ?? null,
    };
    if (options.muted !== undefined) body.muted = Boolean(options.muted);
    return this.parseReadState(
      await this.requestJson("POST", `/api/v1/channels/${encodeURIComponent(channelId)}/read`, {
        body,
      }),
    );
  }

  async setChannelMute(channelId: string, muted: boolean): Promise<ReadState> {
    return this.parseReadState(
      await this.requestJson("PATCH", `/api/v1/channels/${encodeURIComponent(channelId)}/mute`, {
        body: { muted: Boolean(muted) },
      }),
    );
  }

  // ------------------------------------------------------------------
  // Friends & Direct Messages
  // ------------------------------------------------------------------

  async listFriends(): Promise<FriendEntry[]> {
    const rows = await this.requestJson<any[]>("GET", "/api/v1/friends");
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

  async sendFriendRequest(handle: string): Promise<Record<string, any>> {
    return this.requestJson("POST", "/api/v1/friends/request", {
      body: { handle: handle.trim().toLowerCase() },
    });
  }

  async acceptFriendRequest(peerUserId: string): Promise<Record<string, any>> {
    return this.requestJson("POST", `/api/v1/friends/${encodeURIComponent(peerUserId)}/accept`);
  }

  async removeFriend(peerUserId: string): Promise<void> {
    await this.requestJson<void>("DELETE", `/api/v1/friends/${encodeURIComponent(peerUserId)}`);
  }

  async blockUser(peerUserId: string): Promise<Record<string, any>> {
    return this.requestJson("POST", `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`);
  }

  async unblockUser(peerUserId: string): Promise<void> {
    await this.requestJson<void>(
      "DELETE",
      `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`,
    );
  }

  private parseDmThread(r: any): DmThread {
    const peer = r.peer ?? {};
    const participants: DmParticipant[] = Array.isArray(r.participants)
      ? r.participants.map((p: any) => ({
          id: String(p.id),
          username: String(p.username ?? ""),
          handle: String(p.handle ?? ""),
          display_name: String(p.display_name ?? ""),
          has_avatar: Boolean(p.has_avatar ?? false),
          avatar_sha256: p.avatar_sha256 ?? null,
          presence: p.presence ?? null,
        }))
      : [];
    return {
      dm_id: String(r.dm_id),
      channel_id: String(r.channel_id),
      peer_id: String(peer.id ?? ""),
      peer_username: String(peer.username ?? ""),
      peer_handle: String(peer.handle ?? ""),
      peer_display_name: String(peer.display_name ?? ""),
      current_key_epoch: Number(r.current_key_epoch ?? 1),
      unread_count: Number(r.unread_count ?? 0),
      muted: Boolean(r.muted ?? false),
      last_message_at: r.last_message_at ?? null,
      is_group: Boolean(r.is_group ?? false),
      owner_id: r.owner_id ?? null,
      name_ciphertext_b64: r.name_ciphertext_b64 ?? null,
      name_nonce_b64: r.name_nonce_b64 ?? null,
      participants,
      disappearing_ttl_seconds: r.disappearing_ttl_seconds ?? null,
      retention_mode: typeof r.retention_mode === "string" && r.retention_mode ? r.retention_mode : "archive",
    };
  }

  async listDms(): Promise<DmThread[]> {
    const rows = await this.requestJson<any[]>("GET", "/api/v1/dms");
    return rows.map((r) => this.parseDmThread(r));
  }

  async createDm(options: { peerUserId?: string; peerHandle?: string }): Promise<DmThread> {
    const body: Record<string, string> = {};
    if (options.peerUserId) body.peer_user_id = options.peerUserId;
    if (options.peerHandle) body.peer_handle = options.peerHandle.trim().toLowerCase();
    return this.parseDmThread(await this.requestJson("POST", "/api/v1/dms", { body }));
  }

  async createGroupDm(
    memberUserIds: string[],
    options: { nameCiphertextB64?: string | null; nameNonceB64?: string | null } = {},
  ): Promise<DmThread> {
    const body: Record<string, unknown> = { member_user_ids: memberUserIds };
    if (options.nameCiphertextB64 && options.nameNonceB64) {
      body.name_ciphertext_b64 = options.nameCiphertextB64;
      body.name_nonce_b64 = options.nameNonceB64;
    }
    return this.parseDmThread(await this.requestJson("POST", "/api/v1/dms/group", { body }));
  }

  async addGroupDmMember(dmId: string, userId: string): Promise<DmThread> {
    return this.parseDmThread(
      await this.requestJson("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/members`, {
        body: { user_id: userId },
      }),
    );
  }

  async removeGroupDmMember(dmId: string, userId: string): Promise<void> {
    await this.requestJson<void>(
      "DELETE",
      `/api/v1/dms/${encodeURIComponent(dmId)}/members/${encodeURIComponent(userId)}`,
    );
  }

  async updateGroupDmName(
    dmId: string,
    nameCiphertextB64: string,
    nameNonceB64: string,
  ): Promise<DmThread> {
    return this.parseDmThread(
      await this.requestJson("PATCH", `/api/v1/dms/${encodeURIComponent(dmId)}`, {
        body: { name_ciphertext_b64: nameCiphertextB64, name_nonce_b64: nameNonceB64 },
      }),
    );
  }

  // ------------------------------------------------------------------
  // E2EE Keys, Envelopes & Messages
  // ------------------------------------------------------------------

  private async parseAndVerifyDeviceKeys(rows: any[], verifyTofu: boolean): Promise<DeviceKey[]> {
    const out: DeviceKey[] = [];
    for (const r of rows) {
      const dk: DeviceKey = {
        user_id: String(r.user_id),
        username: String(r.username ?? ""),
        device_id: String(r.device_id),
        ik_sig_pub: b64Decode(String(r.ik_sig_pub)),
        dk_kem_pub: b64Decode(String(r.dk_kem_pub)),
        device_self_sig: b64Decode(String(r.device_self_sig)),
        fingerprint_sha384: String(r.fingerprint_sha384),
        is_bot: Boolean(r.is_bot ?? false),
        is_guest: Boolean(r.is_guest ?? false),
        home_domain: r.home_domain ?? null,
      };
      if (verifyTofu) {
        await this._portableTofu.verifyDeviceKey(dk);
      }
      this.cacheDeviceKey(dk);
      out.push(dk);
    }
    return out;
  }

  async getChannelKeys(
    channelId: string,
    verifyTofu = true,
    options: { forceRefresh?: boolean } = {},
  ): Promise<DeviceKey[]> {
    const cid = channelId.trim().toLowerCase();
    const force = options.forceRefresh ?? false;
    const inflightKey = `${cid}:${verifyTofu ? 1 : 0}`;
    if (!force) {
      const existing = this.channelKeyFetchInflight.get(inflightKey);
      if (existing) return existing;
    }
    const gen = this.cacheEvictionGen;
    let task!: Promise<DeviceKey[]>;
    task = (async () => {
      try {
        const rows = await this.requestJson<any[]>(
          "GET",
          `/api/v1/channels/${encodeURIComponent(channelId)}/keys`,
          { maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES },
        );
        if (gen !== this.cacheEvictionGen) return [];
        lruSet(this.channelKeyFetchTs, cid, Date.now(), this.maxChannelFetchTsCacheSize);
        return this._portableTofu.runInBatchAsync(() => this.parseAndVerifyDeviceKeys(rows, verifyTofu));
      } finally {
        if (this.channelKeyFetchInflight.get(inflightKey) === task) {
          this.channelKeyFetchInflight.delete(inflightKey);
        }
      }
    })();
    this.channelKeyFetchInflight.set(inflightKey, task);
    return task;
  }

  async getDmKeys(dmId: string, verifyTofu = true): Promise<DeviceKey[]> {
    const gen = this.cacheEvictionGen;
    const rows = await this.requestJson<any[]>(
      "GET",
      `/api/v1/dms/${encodeURIComponent(dmId)}/keys`,
      { maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES },
    );
    if (gen !== this.cacheEvictionGen) return [];
    return this._portableTofu.runInBatchAsync(() => this.parseAndVerifyDeviceKeys(rows, verifyTofu));
  }

  async createEpoch(
    channelId: string,
    epoch: number,
    rotationReason = "manual",
  ): Promise<Record<string, any>> {
    return this.requestJson("POST", `/api/v1/channels/${encodeURIComponent(channelId)}/epochs`, {
      body: { epoch, sender_device_id: this.deviceId, rotation_reason: rotationReason },
    });
  }

  async wrapAndUploadCek(
    channelId: string,
    epoch: number,
    options: { cek?: Uint8Array; isDm?: boolean } = {},
  ): Promise<Uint8Array> {
    if (!this.sigKeypair) throw new PortableClientError("sigKeypair required to wrap CEK");
    const cek = options.cek ?? (await this.crypto.randomBytes(32));
    const keys = options.isDm
      ? await this.getDmKeys(channelId, true)
      : await this.getChannelKeys(channelId, true);
    const envelopes: Array<Record<string, string>> = [];
    for (const dk of keys) {
      const env = await this.crypto.wrapCekEnvelope({
        channelId,
        epoch,
        senderDeviceId: this.deviceId,
        senderIkSigPriv: this.sigKeypair.privateKey,
        recipientDeviceId: dk.device_id,
        recipientDkKemPub: dk.dk_kem_pub,
        cek,
      });
      envelopes.push({
        recipient_device_id: dk.device_id,
        kem_ciphertext: b64Encode(env.kemCiphertext),
        wrapped_cek: b64Encode(env.wrappedCek),
        sender_sig: b64Encode(env.senderSig),
      });
    }
    for (let i = 0; i < envelopes.length; i += CEK_ENVELOPE_UPLOAD_BATCH_SIZE) {
      const batch = envelopes.slice(i, i + CEK_ENVELOPE_UPLOAD_BATCH_SIZE);
      await this.requestJson(
        "POST",
        `/api/v1/channels/${encodeURIComponent(channelId)}/envelopes`,
        {
          body: { epoch, sender_device_id: this.deviceId, envelopes: batch },
          retryOn429: true,
        },
      );
    }
    this.setChannelCek(channelId, epoch, cek);
    return cek;
  }

  async fetchAndUnwrapEnvelopes(channelId: string, sinceEpoch = 1): Promise<number> {
    if (!this.kemKeypair) throw new PortableClientError("kemKeypair required to unwrap CEKs");
    const rows = await this.requestJson<any[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(channelId)}/envelopes/me?since_epoch=${sinceEpoch}`,
    );
    let unwrapped = 0;
    for (const r of rows) {
      const senderDev = String(r.sender_device_id).toLowerCase();
      let dk = this.deviceKeyCache.get(senderDev);
      if (!dk) {
        const keys = await this.getChannelKeys(channelId, true);
        dk = keys.find((k) => k.device_id.toLowerCase() === senderDev);
      }
      if (!dk) continue;
      let cek: Uint8Array;
      const rawMerkleRoot = r.merkle_root;
      if (rawMerkleRoot !== null && rawMerkleRoot !== undefined) {
        const rawProof = r.merkle_proof;
        const rawLeafCount = r.merkle_leaf_count;
        if (
          typeof rawMerkleRoot !== "string" ||
          !Array.isArray(rawProof) ||
          typeof rawLeafCount !== "number" ||
          !Number.isInteger(rawLeafCount) ||
          rawLeafCount < 1
        ) {
          throw new PortableClientError("Malformed Merkle-batch CEK envelope metadata");
        }
        let rootBytes: Uint8Array;
        try {
          rootBytes = decodeMerkleRootPortable(rawMerkleRoot);
        } catch (err) {
          throw new PortableClientError(
            err instanceof Error ? err.message : "Invalid Merkle-batch root",
          );
        }
        const chNorm = channelId.trim().toLowerCase();
        const senderNorm = dk.device_id.trim().toLowerCase();
        const recNorm = this.deviceId.trim().toLowerCase();
        const epochNum = Number(r.epoch);
        let rootSigPayload: Uint8Array;
        try {
          rootSigPayload = buildMerkleRootSigPayloadPortable(
            chNorm,
            epochNum,
            senderNorm,
            rootBytes,
            rawLeafCount,
          );
        } catch (err) {
          throw new PortableClientError(
            err instanceof Error ? err.message : "Malformed Merkle-batch root payload",
          );
        }
        const sigBytes = b64Decode(String(r.sender_sig));
        const rootOk = await this.crypto.hybridVerify(
          dk.ik_sig_pub,
          CEK_MERKLE_BATCH_SIG_DOMAIN,
          rootSigPayload,
          sigBytes,
        );
        if (!rootOk) {
          throw new PortableClientError("Merkle-batch CEK root signature verification failed");
        }
        const kemCt = b64Decode(String(r.kem_ciphertext));
        const wrappedCek = b64Decode(String(r.wrapped_cek));
        const envSigPayload = buildCekEnvelopeSigPayloadPortable(
          chNorm,
          epochNum,
          senderNorm,
          recNorm,
          kemCt,
          wrappedCek,
        );
        const proofOk = await verifyMerkleEnvelopeProofPortable(
          this.crypto,
          envSigPayload,
          rawProof,
          rootBytes,
          { leafCount: rawLeafCount },
        );
        if (!proofOk) {
          throw new PortableClientError("Merkle-batch CEK inclusion proof verification failed");
        }
        const sharedSecret = await this.crypto.kemDecapsulate(
          this.kemKeypair.privateKey,
          kemCt,
          this.kemKeypair.publicKey,
        );
        const aad = buildCekEnvelopeAadPortable(chNorm, epochNum, senderNorm, recNorm);
        cek = await this.crypto.aeadDecrypt(
          sharedSecret,
          wrappedCek.subarray(0, AES256GCM_NONCE_LEN),
          wrappedCek.subarray(AES256GCM_NONCE_LEN),
          aad,
        );
      } else {
        cek = await this.crypto.unwrapCekEnvelope({
          channelId,
          epoch: Number(r.epoch),
          senderDeviceId: dk.device_id,
          senderIkSigPub: dk.ik_sig_pub,
          recipientDeviceId: this.deviceId,
          recipientDkKemPriv: this.kemKeypair.privateKey,
          kemCiphertext: b64Decode(String(r.kem_ciphertext)),
          wrappedCek: b64Decode(String(r.wrapped_cek)),
          senderSig: b64Decode(String(r.sender_sig)),
        });
      }
      this.setChannelCek(channelId, Number(r.epoch), cek);
      unwrapped += 1;
    }
    return unwrapped;
  }

  async sendMessage(
    channelId: string,
    bodyOrEnvelope: string | MessageEnvelope,
    options: {
      epoch?: number;
      replyToId?: string | null;
      messageId?: string;
      bridgedAuthor?: BridgedAuthor | null;
      attachments?: Record<string, unknown>[] | null;
      deniable?: boolean;
      pad?: boolean;
    } = {},
  ): Promise<Record<string, any>> {
    const deniable = options.deniable ?? false;
    const pad = options.pad ?? true;
    if ((!deniable && !this.sigKeypair) || !this.userId) {
      throw new PortableClientError("sigKeypair and userId required to send E2EE messages");
    }
    const dmRatchet = this.getDmRatchet(channelId);
    if (deniable && !dmRatchet) {
      throw new PortableClientError(
        "deniable_dm_v1 requires an active SPQR ratchet session for this 1:1 DM",
      );
    }
    const latest = this.getLatestChannelCek(channelId);
    const epoch = options.epoch ?? latest?.epoch;
    if (!epoch) throw new PortableMissingKeyError(`No CEK cached for channel ${channelId}`);
    const cek = this.getChannelCek(channelId, epoch);
    if (!cek) throw new PortableMissingKeyError(`No CEK cached for ${channelId} epoch ${epoch}`);

    const msgId = options.messageId ?? randomUuid();
    const validatedBa = options.bridgedAuthor
      ? validateBridgedAuthor(options.bridgedAuthor)
      : undefined;
    let env: MessageEnvelope =
      typeof bodyOrEnvelope === "string"
        ? buildTextEnvelope(bodyOrEnvelope, {
            bridged_author: validatedBa,
            attachments: options.attachments ?? undefined,
          })
        : bodyOrEnvelope;
    if (typeof bodyOrEnvelope !== "string" && (validatedBa || options.attachments !== undefined)) {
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
    const rawPlaintext = encodeEnvelope(env);
    const encPlaintext = pad ? padMessagePayload(rawPlaintext) : rawPlaintext;
    let encNonce: Uint8Array;
    let encCiphertext: Uint8Array;
    let encAad: Uint8Array;
    let chainIndex: number | undefined;
    let ratchetHeaderDict: Record<string, any> | undefined;
    if (dmRatchet) {
      const frame = await dmRatchet.encrypt(encPlaintext);
      encNonce = frame.nonce;
      encCiphertext = frame.ciphertext;
      encAad = frame.aad;
      chainIndex = Number(frame.header.msgIndex ?? frame.header.msg_index);
      ratchetHeaderDict =
        typeof frame.header.toDict === "function"
          ? frame.header.toDict()
          : {
              dh_pub: b64Encode(frame.header.dhPub),
              prev_chain_len: frame.header.prevChainLen,
              msg_index: frame.header.msgIndex,
              dh_turn: frame.header.dhTurn,
              pq_epoch: frame.header.pqEpoch,
              ...(frame.header.pqPub ? { pq_pub: b64Encode(frame.header.pqPub) } : {}),
              ...(frame.header.pqCt ? { pq_ct: b64Encode(frame.header.pqCt) } : {}),
            };
    } else {
      const enc = await this.crypto.encryptMessage({
        cek,
        channelId,
        objUuid: msgId,
        authorId: this.userId,
        epoch,
        plaintext: encPlaintext,
        replyToId: options.replyToId ?? null,
      });
      encNonce = enc.nonce;
      encCiphertext = enc.ciphertext;
      encAad = enc.aad;
    }
    const senderSigB64 = deniable
      ? null
      : b64Encode(
          await this.crypto.signMessage(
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
      nonce: b64Encode(encNonce),
      ciphertext: b64Encode(encCiphertext),
      sender_sig: senderSigB64,
    };
    if (chainIndex !== undefined && ratchetHeaderDict) {
      msgBody.chain_index = chainIndex;
      msgBody.ratchet_header = ratchetHeaderDict;
    }
    return this.requestJson("POST", `/api/v1/channels/${encodeURIComponent(channelId)}/messages`, {
      body: msgBody,
    });
  }

  async importMessagesBatch(
    channelId: string,
    options: { epoch: number; items: ImportMessageItem[]; cek?: Uint8Array },
  ): Promise<ImportBatchResponse> {
    if (!this.sigKeypair || !this.userId) {
      throw new PortableClientError("sigKeypair and userId required to import E2EE messages");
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
    const cek = options.cek ?? this.getChannelCek(channelId, epoch);
    if (!cek) {
      throw new PortableMissingKeyError(`No CEK cached for ${channelId} epoch ${epoch}`);
    }
    if (cek.length !== 32) {
      throw new RangeError("CEK must be 32 bytes");
    }

    const messages: Record<string, unknown>[] = [];
    for (const item of options.items) {
      const msgId = item.id ?? randomUuid();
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
      const enc = await this.crypto.encryptMessage({
        cek,
        channelId,
        objUuid: msgId,
        authorId: this.userId,
        epoch,
        plaintext: encodeEnvelope(env),
        replyToId,
      });
      if (enc.ciphertext.length < 16 || enc.ciphertext.length > 65536) {
        throw new RangeError(
          `Encrypted ciphertext length ${enc.ciphertext.length} outside 16..65536 bytes`,
        );
      }
      const sig = await this.crypto.signMessage(
        this.sigKeypair.privateKey,
        enc.aad,
        enc.nonce,
        enc.ciphertext,
      );
      const wire: Record<string, unknown> = {
        id: msgId,
        epoch,
        reply_to_id: replyToId,
        message_type: messageType,
        nonce: b64Encode(enc.nonce),
        ciphertext: b64Encode(enc.ciphertext),
        sender_sig: b64Encode(sig),
        attachment_ids: item.attachment_ids ? [...item.attachment_ids] : [],
      };
      if (item.created_at && item.created_at.trim()) {
        wire.created_at = item.created_at.trim();
      }
      messages.push(wire);
    }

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
      const res = await this.requestJson<ImportBatchResponse>(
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

  async editMessage(
    channelId: string,
    messageId: string,
    bodyOrEnvelope: string | MessageEnvelope,
    epoch: number,
    options: { deniable?: boolean; pad?: boolean } = {},
  ): Promise<Record<string, any>> {
    const deniable = options.deniable ?? false;
    const pad = options.pad ?? true;
    if (deniable) {
      throw new PortableClientError(
        "deniable_dm_v1 static-CEK edits are disallowed; edits must carry sender_sig",
      );
    }
    if ((!deniable && !this.sigKeypair) || !this.userId) {
      throw new PortableClientError("sigKeypair and userId required to edit E2EE messages");
    }
    const cek = this.getChannelCek(channelId, epoch);
    if (!cek) throw new PortableMissingKeyError(`No CEK cached for ${channelId} epoch ${epoch}`);
    const env: MessageEnvelope =
      typeof bodyOrEnvelope === "string"
        ? { v: 1, kind: "text", body: bodyOrEnvelope }
        : bodyOrEnvelope;
    const nonce = await this.crypto.randomBytes(AES256GCM_NONCE_LEN);
    const kObj = await deriveObjectKeyPortable(cek, nonce, messageId, this.crypto);
    const aad = utf8Encode(
      `campfire-msg-edit-aad-v1|${channelId}|${messageId}|${this.userId}|${epoch}`,
    );
    const rawPlaintext = encodeEnvelope(env);
    const encPlaintext = pad ? padMessagePayload(rawPlaintext) : rawPlaintext;
    const ciphertext = await this.crypto.aeadEncrypt(kObj, nonce, encPlaintext, aad);
    kObj.fill(0);
    const senderSigB64 = deniable
      ? null
      : b64Encode(
          await this.crypto.hybridSign(
            this.sigKeypair!.privateKey,
            utf8Encode("campfire-msg-edit-sig-v1|"),
            concatBytes(aad, utf8Encode("|"), nonce, ciphertext),
          ),
        );
    return this.requestJson(
      "PATCH",
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
      {
        body: {
          sender_device_id: this.deviceId,
          epoch,
          nonce: b64Encode(nonce),
          ciphertext: b64Encode(ciphertext),
          sender_sig: senderSigB64,
        },
      },
    );
  }

  async deleteMessage(channelId: string, messageId: string): Promise<void> {
    await this.requestJson<void>(
      "DELETE",
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
    );
  }

  async decryptMessagePayload(
    payload: Record<string, any>,
    options: {
      requireValidSignature?: boolean;
      allowDeniable1to1?: boolean;
      channelIsArchived?: boolean;
      activeBridges?: readonly BridgeBadge[];
      knownCampfireHandles?: Iterable<string>;
      localHomeDomain?: string | null;
      preVerifiedSig?: boolean;
    } = {},
  ): Promise<DecryptedMessage> {
    const requireValidSignature = options.requireValidSignature ?? true;
    const allowDeniable1to1 = options.allowDeniable1to1 ?? false;
    const channelIsArchived = options.channelIsArchived ?? false;
    const channelId = String(payload.channel_id);
    const msgId = String(payload.id);
    const hasRatchet =
      (payload.chain_index !== null && payload.chain_index !== undefined) ||
      (payload.ratchet_header !== null && payload.ratchet_header !== undefined);
    const dmRatchet = hasRatchet ? this.getDmRatchet(channelId) : undefined;
    if (hasRatchet && (!dmRatchet || !payload.ratchet_header || typeof payload.ratchet_header !== "object")) {
      throw new PortableClientError(
        `unsupported_ratchet_envelope: message ${msgId} uses Phase 14.5 ratchet headers`,
      );
    }
    const authorId = String(payload.author_id);
    const senderDeviceId = String(payload.sender_device_id);
    const epoch = Number(payload.epoch);
    const replyToId = payload.reply_to_id ? String(payload.reply_to_id) : null;
    const cek = this.getChannelCek(channelId, epoch);
    if (!cek) {
      throw new PortableMissingKeyError(`No CEK cached for ${channelId} epoch ${epoch}`);
    }

    const nonce = b64Decode(String(payload.nonce));
    const ciphertext = b64Decode(String(payload.ciphertext));
    let hasSig = false;
    let senderSig: Uint8Array = new Uint8Array(0);
    if (payload.sender_sig === null || payload.sender_sig === undefined) {
      hasSig = false;
    } else if (typeof payload.sender_sig === "string" && payload.sender_sig.length > 0) {
      hasSig = true;
      try {
        if (
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
            payload.sender_sig,
          )
        ) {
          throw new Error("Invalid base64 encoding");
        }
        senderSig = b64Decode(payload.sender_sig);
      } catch {
        if (requireValidSignature) {
          throw new PortableClientError(`Malformed sender_sig on message ${msgId}`);
        }
        senderSig = new Uint8Array(0);
      }
    } else {
      hasSig = true;
      if (requireValidSignature) {
        throw new PortableClientError(`Malformed sender_sig on message ${msgId}`);
      }
    }
    const msgType = String(payload.message_type ?? "default");
    const deniableAccepted =
      allowDeniable1to1 && !hasSig && msgType === "default" && hasRatchet && Boolean(dmRatchet);

    let dk = hasSig || deniableAccepted ? this.deviceKeyCache.get(senderDeviceId.toLowerCase()) : undefined;
    if ((hasSig || deniableAccepted) && !dk) {
      const keys = await this.getChannelKeys(channelId, true);
      dk = keys.find((k) => k.device_id.toLowerCase() === senderDeviceId.toLowerCase());
    }
    if ((hasSig || deniableAccepted) && !dk && requireValidSignature) {
      throw new PortableClientError(`Unknown sender device ${senderDeviceId}`);
    }
    if (
      deniableAccepted &&
      requireValidSignature &&
      dk?.user_id &&
      dk.user_id.toLowerCase() !== authorId.toLowerCase()
    ) {
      throw new PortableClientError(
        `Deniable 1:1 DM ${msgId} sender device ${senderDeviceId} does not belong to author`,
      );
    }

    let sigOk = false;
    let plaintext: Uint8Array;
    if (hasRatchet && dmRatchet && payload.ratchet_header && typeof payload.ratchet_header === "object") {
      const rh = payload.ratchet_header as Record<string, any>;
      const header = {
        dhPub: b64Decode(String(rh.dh_pub)),
        prevChainLen: Number(rh.prev_chain_len),
        msgIndex: Number(rh.msg_index),
        dhTurn: Number(rh.dh_turn),
        pqEpoch: Number(rh.pq_epoch),
        pqPub: rh.pq_pub ? b64Decode(String(rh.pq_pub)) : null,
        pqCt: rh.pq_ct ? b64Decode(String(rh.pq_ct)) : null,
      };
      const extra = concatBytes(
        header.pqCt ?? new Uint8Array(0),
        header.pqPub ?? new Uint8Array(0),
      );
      const digest = hexEncode(await this.crypto.sha384(extra));
      const spqrAad = utf8Encode(
        `campfire-dm-ratchet-aad-v1|${dmRatchet.dmId}|${hexEncode(header.dhPub)}|${header.prevChainLen}|${header.msgIndex}|${header.dhTurn}|${header.pqEpoch}|${digest}`,
      );
      if (dk && senderSig.length > 0) {
        sigOk = await this.crypto.verifyMessageSignature(
          dk.ik_sig_pub,
          spqrAad,
          nonce,
          ciphertext,
          senderSig,
        );
      }
      if (requireValidSignature && !sigOk && !deniableAccepted) {
        throw new PortableClientError(`Invalid Hybrid PQ ratchet signature for ${msgId}`);
      }
      const paddedPt = await dmRatchet.decrypt({ header, nonce, ciphertext, aad: spqrAad });
      plaintext = unpadMessagePayload(paddedPt);
    } else if (payload.edited_at) {
      const editAad = utf8Encode(
        `campfire-msg-edit-aad-v1|${channelId}|${msgId}|${authorId}|${epoch}`,
      );
      if (dk && senderSig.length > 0) {
        const sigPayload = concatBytes(editAad, utf8Encode("|"), nonce, ciphertext);
        sigOk = await this.crypto.hybridVerify(
          dk.ik_sig_pub,
          utf8Encode("campfire-msg-edit-sig-v1|"),
          sigPayload,
          senderSig,
        );
      }
      if (requireValidSignature && !sigOk && !deniableAccepted) {
        throw new PortableClientError(`Invalid Hybrid PQ edit signature for ${msgId}`);
      }
      const kObj = await deriveObjectKeyPortable(cek, nonce, msgId, this.crypto);
      plaintext = unpadMessagePayload(await this.crypto.aeadDecrypt(kObj, nonce, ciphertext, editAad));
      kObj.fill(0);
    } else {
      const aadPrefix = utf8Encode(
        `campfire-msg-aad-v1|${channelId}|${msgId}|${authorId}|${epoch}|${replyToId ?? ""}`,
      );
      if (dk && senderSig.length > 0) {
        if (options.preVerifiedSig !== undefined) {
          sigOk = options.preVerifiedSig;
        } else {
          sigOk = await this.crypto.verifyMessageSignature(
            dk.ik_sig_pub,
            aadPrefix,
            nonce,
            ciphertext,
            senderSig,
          );
        }
      }
      if (requireValidSignature && !sigOk && !deniableAccepted) {
        throw new PortableClientError(`Invalid Hybrid PQ message signature for ${msgId}`);
      }
      plaintext = unpadMessagePayload(
        await this.crypto.decryptMessage({
          cek,
          channelId,
          objUuid: msgId,
          authorId,
          epoch,
          nonce,
          ciphertext,
          replyToId,
        }),
      );
    }
    const env = parseMessageEnvelope(plaintext, { unpad: false });
    return {
      id: msgId,
      channel_id: channelId,
      author_id: authorId,
      sender_device_id: senderDeviceId,
      epoch,
      reply_to_id: replyToId,
      envelope: env,
      signature_valid: sigOk,
      message_type: String(payload.message_type ?? "default"),
      created_at: payload.created_at ?? null,
      edited_at: payload.edited_at ?? null,
      archived_origin: resolveArchivedOrigin(env, channelIsArchived),
      bridged_author: resolveBridgedAuthor(authorId, env.bridged_author, {
        activeBridges: options.activeBridges,
        knownCampfireHandles: options.knownCampfireHandles,
        localHomeDomain: options.localHomeDomain,
      }),
      deniable: deniableAccepted,
      requires_delivery_ack: Boolean(payload.requires_delivery_ack),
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

    const raw = await this.requestJson<any>(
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

    const liveRows = rows.filter((r) => !r.deleted_at);
    // Fetch envelopes once upfront if any row is missing a cached CEK.
    if (autoFetchEnvelopes) {
      for (const r of liveRows) {
        const epoch = Number(r.epoch);
        if (!this.getChannelCek(channelId, epoch)) {
          attemptedEnvelopeFetch = true;
          try {
            await this.fetchAndUnwrapEnvelopes(channelId, 1);
          } catch (err) {
            if (err instanceof PortableTofuMismatchError) throw err;
            if (err instanceof PortableClientError && err.status === 401) throw err;
          }
          break;
        }
      }
    }

    // Optional batch signature verification fast path for standard (non-ratchet, non-edited) messages.
    const preVerifiedByIdx = new Map<number, boolean>();
    if (typeof this.crypto.batchVerifyMessageSignatures === "function" && liveRows.length > 0) {
      let needKeys = false;
      for (const r of liveRows) {
        const hasRatchet =
          (r.chain_index !== null && r.chain_index !== undefined) ||
          (r.ratchet_header !== null && r.ratchet_header !== undefined);
        if (hasRatchet || r.edited_at) continue;
        if (typeof r.sender_sig === "string" && r.sender_sig.length > 0) {
          const senderDev = String(r.sender_device_id ?? "").toLowerCase();
          if (senderDev && !this.deviceKeyCache.has(senderDev)) {
            needKeys = true;
            break;
          }
        }
      }
      if (needKeys) {
        try {
          await this.getChannelKeys(channelId, true);
        } catch (err) {
          if (err instanceof PortableTofuMismatchError) throw err;
          if (err instanceof PortableClientError && err.status === 401) throw err;
        }
      }

      const batchItems: Array<{
        ikSigPub: Uint8Array;
        aad: Uint8Array;
        nonce: Uint8Array;
        ciphertext: Uint8Array;
        signature: Uint8Array;
      }> = [];
      const batchRowIndices: number[] = [];
      for (let idx = 0; idx < liveRows.length; idx++) {
        const r = liveRows[idx]!;
        const hasRatchet =
          (r.chain_index !== null && r.chain_index !== undefined) ||
          (r.ratchet_header !== null && r.ratchet_header !== undefined);
        if (hasRatchet || r.edited_at) continue;
        if (typeof r.sender_sig !== "string" || !r.sender_sig.length) continue;
        const epoch = Number(r.epoch);
        if (!this.getChannelCek(channelId, epoch)) continue;
        const senderDev = String(r.sender_device_id ?? "").toLowerCase();
        const dk = this.deviceKeyCache.get(senderDev);
        if (!dk) continue;
        try {
          const rowChannelId = String(r.channel_id ?? channelId).toLowerCase();
          const msgId = String(r.id).toLowerCase();
          const authorId = String(r.author_id).toLowerCase();
          const replyToId = r.reply_to_id ? String(r.reply_to_id).toLowerCase() : null;
          if (
            !rowChannelId ||
            !msgId ||
            !authorId ||
            rowChannelId.includes("|") ||
            msgId.includes("|") ||
            authorId.includes("|") ||
            (replyToId !== null && replyToId.includes("|"))
          ) {
            continue;
          }
          const nonce = b64Decode(String(r.nonce));
          const ciphertext = b64Decode(String(r.ciphertext));
          const signature = b64Decode(r.sender_sig);
          const aad = utf8Encode(
            `campfire-msg-aad-v1|${rowChannelId}|${msgId}|${authorId}|${epoch}|${replyToId ?? ""}`,
          );
          batchItems.push({ ikSigPub: dk.ik_sig_pub, aad, nonce, ciphertext, signature });
          batchRowIndices.push(idx);
        } catch {
          // Malformed base64 falls through to decryptMessagePayload for strict error handling.
        }
      }
      if (batchItems.length > 0) {
        try {
          const results = await this.crypto.batchVerifyMessageSignatures(batchItems);
          for (let i = 0; i < batchRowIndices.length; i++) {
            preVerifiedByIdx.set(batchRowIndices[i]!, Boolean(results[i]));
          }
        } catch (err) {
          // Fall back cleanly to per-message verifyMessageSignature so skipUndecryptable still works.
          preVerifiedByIdx.clear();
          console.warn(
            "batchVerifyMessageSignatures failed; falling back to per-message verification:",
            err instanceof Error ? err.message : String(err),
          );
        }
      }
    }

    for (let idx = 0; idx < liveRows.length; idx++) {
      const r = liveRows[idx]!;
      const epoch = Number(r.epoch);
      if (!this.getChannelCek(channelId, epoch) && autoFetchEnvelopes && !attemptedEnvelopeFetch) {
        attemptedEnvelopeFetch = true;
        try {
          await this.fetchAndUnwrapEnvelopes(channelId, 1);
        } catch (err) {
          if (err instanceof PortableTofuMismatchError) throw err;
          if (err instanceof PortableClientError && err.status === 401) throw err;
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
            preVerifiedSig: preVerifiedByIdx.get(idx),
          }),
        );
      } catch (err) {
        if (err instanceof PortableTofuMismatchError) throw err;
        if (!skipUndecryptable) throw err;
        const detail = err instanceof Error ? err.message : String(err);
        let reason: UndecryptableMessageReason;
        if (err instanceof PortableMissingKeyError) {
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
  // Attachments, DM Calling & P2P Signaling
  // ------------------------------------------------------------------

  async uploadAttachment(
    channelId: string,
    ciphertext: Uint8Array,
    attachmentId?: string,
  ): Promise<Record<string, any>> {
    const aid = attachmentId?.trim() || randomUuid();
    const resp = await this.requestRaw(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/attachments`,
      {
        rawBody: ciphertext,
        extraHeaders: {
          "content-type": "application/octet-stream",
          "x-attachment-id": aid,
        },
        retryOn429: true,
      },
    );
    const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
    return JSON.parse(text) as Record<string, any>;
  }

  async uploadAttachmentPreview(
    attachmentId: string,
    encryptedPreview: Uint8Array,
  ): Promise<Record<string, any>> {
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
    return JSON.parse(text) as Record<string, any>;
  }

  async downloadAttachment(attachmentId: string): Promise<Uint8Array> {
    return this.requestBytes("GET", `/api/v1/attachments/${encodeURIComponent(attachmentId)}`, {
      maxBytes: MAX_ATTACHMENT_DOWNLOAD_BYTES,
    });
  }

  async downloadAttachmentPreview(attachmentId: string): Promise<Uint8Array> {
    return this.requestBytes(
      "GET",
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`,
      { maxBytes: MAX_ATTACHMENT_PREVIEW_BYTES },
    );
  }

  async getDmCall(dmId: string): Promise<DmCallState | null> {
    return this.requestJson<DmCallState | null>(
      "GET",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call`,
    );
  }

  async ringDmCall(dmId: string, callType: DmCallType = "audio"): Promise<DmCallState> {
    return this.requestJson<DmCallState>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call/ring`,
      { body: { call_type: callType } },
    );
  }

  async acceptDmCall(dmId: string, callId: string): Promise<DmCallAcceptResult> {
    return this.requestJson<DmCallAcceptResult>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call/accept`,
      { body: { call_id: callId } },
    );
  }

  async declineDmCall(dmId: string, callId: string): Promise<DmCallActionResult> {
    return this.requestJson<DmCallActionResult>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call/decline`,
      { body: { call_id: callId } },
    );
  }

  async endDmCall(dmId: string, callId?: string): Promise<DmCallActionResult> {
    return this.requestJson<DmCallActionResult>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(dmId)}/call/end`,
      { body: callId ? { call_id: callId } : {} },
    );
  }

  async joinDmCall(
    dmId: string,
    options: { federatedJoin?: FederatedCallJoinInfo | null } = {},
  ): Promise<DmCallJoinResult> {
    const fj = options.federatedJoin;
    let joinResp: Record<string, any>;
    let isFederated = false;
    let hostDomain: string | null = null;
    if (fj && !isOriginMatch(this.baseUrl, fj.host_api_base_url)) {
      const hostBase = validateFederatedHostApiUrl(fj.host_api_base_url, fj.host_domain);
      isFederated = true;
      hostDomain = fj.host_domain;
      // Strict cross-origin token isolation: exchange passport without home bearer token.
      const exch = await this.fetchImpl(`${hostBase}/api/v1/federation/guest/exchange`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passport: fj.passport }),
      });
      if (!exch.ok) {
        if (exch.body) await exch.body.cancel().catch(() => {});
        throw new PortableClientError(`Guest exchange failed: HTTP ${exch.status}`);
      }
      const exchText = await readResponseTextCapped(exch, MAX_HTTP_RESPONSE_BYTES);
      const exchData = JSON.parse(exchText) as { access_token: string };
      const j = await this.fetchImpl(
        `${hostBase}/api/v1/channels/${encodeURIComponent(fj.dm_id)}/join`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${exchData.access_token}` },
        },
      );
      if (!j.ok) {
        if (j.body) await j.body.cancel().catch(() => {});
        throw new PortableClientError(`Federated DM join failed: HTTP ${j.status}`);
      }
      const joinText = await readResponseTextCapped(j, MAX_HTTP_RESPONSE_BYTES);
      joinResp = JSON.parse(joinText) as Record<string, any>;
    } else {
      joinResp = await this.requestJson<Record<string, any>>(
        "POST",
        `/api/v1/channels/${encodeURIComponent(dmId)}/join`,
      );
    }
    const epoch = Number(joinResp.current_key_epoch ?? 1);
    const cek = this.getChannelCek(dmId, epoch);
    const mek = cek ? await this.crypto.deriveMek(cek, dmId, epoch) : null;
    return {
      livekit_url: String(joinResp.livekit_url),
      token: String(joinResp.token),
      room_name: String(joinResp.room_name),
      expires_in_seconds: Number(joinResp.expires_in_seconds ?? 600),
      reservation_expires_in_seconds: Number(joinResp.reservation_expires_in_seconds ?? 30),
      current_key_epoch: epoch,
      mek,
      is_federated: isFederated,
      host_domain: hostDomain,
      room_snapshot: (joinResp.room_snapshot ?? {}) as Record<string, unknown>,
    };
  }

  async getIceServers(): Promise<IceServerConfig[]> {
    const data = await this.requestJson<{ ice_servers: IceServerConfig[] }>(
      "GET",
      "/api/v1/p2p/ice-servers",
    );
    return data.ice_servers ?? [];
  }

  async sendP2pSignalEncrypted(params: {
    dmId: string;
    transferId: string;
    targetUserId: string;
    targetDeviceId?: string | null;
    signalType: string;
    epoch: number;
    payload: Record<string, unknown>;
  }): Promise<Record<string, any>> {
    if (!this.sigKeypair || !this.userId) {
      throw new PortableClientError("sigKeypair and userId required for P2P signaling");
    }
    const cek = this.getChannelCek(params.dmId, params.epoch);
    if (!cek) {
      throw new PortableMissingKeyError(`No CEK cached for DM ${params.dmId} epoch ${params.epoch}`);
    }
    const enc = await this.crypto.encryptP2pSignal({
      cek,
      dmId: params.dmId,
      transferId: params.transferId,
      senderUserId: this.userId,
      epoch: params.epoch,
      plaintext: utf8Encode(JSON.stringify(params.payload)),
      senderIkSigPriv: this.sigKeypair.privateKey,
    });
    return this.requestJson("POST", `/api/v1/dms/${encodeURIComponent(params.dmId)}/p2p-signal`, {
      body: {
        transfer_id: params.transferId,
        target_user_id: params.targetUserId,
        target_device_id: params.targetDeviceId ?? null,
        signal_type: params.signalType,
        epoch: params.epoch,
        sender_device_id: this.deviceId,
        nonce: b64Encode(enc.nonce),
        ciphertext: b64Encode(enc.ciphertext),
        sender_sig: b64Encode(enc.senderSig),
      },
    });
  }

  async decryptP2pSignalEvent(eventPayload: Record<string, any>): Promise<Uint8Array> {
    const dmId = String(eventPayload.dm_id);
    const transferId = String(eventPayload.transfer_id);
    const senderUserId = String(eventPayload.sender_user_id);
    const senderDeviceId = String(eventPayload.sender_device_id);
    const epoch = Number(eventPayload.epoch);
    const cek = this.getChannelCek(dmId, epoch);
    if (!cek) throw new PortableMissingKeyError(`No CEK cached for DM ${dmId} epoch ${epoch}`);
    let dk = this.deviceKeyCache.get(senderDeviceId.toLowerCase());
    if (!dk) {
      const keys = await this.getDmKeys(dmId, true);
      dk = keys.find((k) => k.device_id.toLowerCase() === senderDeviceId.toLowerCase());
    }
    if (!dk) throw new PortableClientError(`Unknown sender device ${senderDeviceId}`);
    return this.crypto.decryptP2pSignal({
      cek,
      dmId,
      transferId,
      senderUserId,
      epoch,
      nonce: b64Decode(String(eventPayload.nonce)),
      ciphertext: b64Decode(String(eventPayload.ciphertext)),
      senderSig: b64Decode(String(eventPayload.sender_sig)),
      senderIkSigPub: dk.ik_sig_pub,
    });
  }

  // ------------------------------------------------------------------
  // Realtime WebSocket (First-Frame Auth + Outbound Control Frames)
  // ------------------------------------------------------------------

  // ------------------------------------------------------------------
  // Phase 10 Wave 2: Hearth Rituals & Push Wakeup
  // ------------------------------------------------------------------

  async getHearthStatus(): Promise<HearthStatus> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/hearth/status");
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
    const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/sparks", {
      body,
    });
    return parseHearthSpark(raw);
  }

  async extinguishSpark(): Promise<void> {
    await this.requestJson<void>("DELETE", "/api/v1/sparks/me");
  }

  async getVapidPublicKey(): Promise<string | null> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/push/vapid-public-key");
    const key = raw.public_key_b64url ?? raw.vapid_public_key ?? raw.public_key;
    return key !== null && key !== undefined && String(key).length > 0 ? String(key) : null;
  }

  async getNotificationPreferences(): Promise<NotificationPreferences> {
    const raw = await this.requestJson<Record<string, any>>(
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
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      "/api/v1/push/preferences",
      { body },
    );
    return parseNotificationPreferences(raw);
  }

  async listPushSubscriptions(): Promise<PushSubscription[]> {
    const rows = await this.requestJson<Record<string, any>[]>("GET", "/api/v1/push/subscriptions");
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
    const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/push/subscriptions", {
      body,
    });
    return parsePushSubscription(raw);
  }

  async deletePushSubscription(subscriptionId: string): Promise<void> {
    await this.requestJson<void>(
      "DELETE",
      `/api/v1/push/subscriptions/${encodeURIComponent(subscriptionId)}`,
    );
  }

  // ------------------------------------------------------------------
  // Phase 10 Wave 3: Async Hearth Traces & Ember Warmth
  // ------------------------------------------------------------------

  async listChannelTraces(channelId: string): Promise<ChannelTracesResponse> {
    const cid = encodeURIComponent(channelId);
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/channels/${cid}/traces`,
    );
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
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${cid}/traces`,
      { body },
    );
    return parseHearthTrace(raw);
  }

  async uploadTraceBlob(
    channelId: string,
    traceId: string,
    blobCiphertext: Uint8Array,
  ): Promise<Record<string, any>> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    const resp = await this.requestRaw("PUT", `/api/v1/channels/${cid}/traces/${tid}/blob`, {
      rawBody: blobCiphertext,
      extraHeaders: { "content-type": "application/octet-stream" },
      retryOn429: true,
    });
    const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
    if (!text.trim()) return {};
    return JSON.parse(text) as Record<string, any>;
  }

  async downloadTraceBlob(
    channelId: string,
    traceId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Uint8Array> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    return this.requestBytes("GET", `/api/v1/channels/${cid}/traces/${tid}/blob`, {
      maxBytes: options.maxBytes ?? MAX_TRACE_BLOB_BYTES,
    });
  }

  async deleteChannelTrace(channelId: string, traceId: string): Promise<void> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    await this.requestJson<void>("DELETE", `/api/v1/channels/${cid}/traces/${tid}`);
  }

  connectWs(
    onEvent: (event: Record<string, any>) => void | Promise<void>,
    options: { wsUrl?: string; onClose?: () => void } = {},
  ): WsLike {
    if (!this.accessToken) {
      throw new PortableClientError("No accessToken configured for WebSocket auth");
    }
    const target = validatePortableWsUrl(options.wsUrl ?? httpToWsUrl(this.baseUrl));
    const ws: WsLike = this.wsFactory
      ? this.wsFactory(target)
      : (new WebSocket(target) as unknown as WsLike);
    this.activeWs = ws;
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", token: this.accessToken }));
    });
    ws.addEventListener("message", (ev: any) => {
      if (typeof ev.data !== "string") return;
      if (utf8Encode(ev.data).byteLength > MAX_WS_FRAME_BYTES) {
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
      if (this.activeWs === ws) this.activeWs = null;
      options.onClose?.();
    });
    return ws;
  }

  private requireOpenWs(ws?: WsLike): WsLike {
    const target = ws ?? this.activeWs;
    if (!target || target.readyState !== WS_STATE_OPEN) {
      throw new PortableClientError("No open WebSocket connection");
    }
    return target;
  }

  setPresence(status: PresenceStatus, ws?: WsLike): void {
    if (!VALID_PRESENCE_STATES.has(status)) {
      throw new Error(
        `Invalid presence status '${String(status)}'; expected one of ${[...VALID_PRESENCE_STATES].sort().join(", ")}`,
      );
    }
    this.requireOpenWs(ws).send(JSON.stringify({ type: "presence", status }));
  }

  reauthWs(accessToken?: string, ws?: WsLike): void {
    const token = accessToken !== undefined ? accessToken : this.accessToken;
    if (typeof token !== "string" || !token.trim()) {
      throw new PortableClientError("No accessToken available for WebSocket re-authentication");
    }
    this.requireOpenWs(ws).send(JSON.stringify({ type: "reauth", token }));
  }

  sendWsPing(ws?: WsLike): void {
    this.requireOpenWs(ws).send(JSON.stringify({ type: "ping" }));
  }

  sendWsPosture(channelId: string, posture: PresencePosture, ws?: WsLike): void {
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
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/booths/${encodeURIComponent(cleanBid)}/enter`,
      { body },
    );
    return parseBoothState(raw ?? {}, normCid);
  }

  async leaveBooth(channelId: string): Promise<BoothState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.requestJson<Record<string, any>>(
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
      throw new PortableClientError("senderDeviceId is required to upload booth envelopes");
    }
    const serialized = envelopes.map((env) => ({
      recipient_device_id: env.recipient_device_id,
      kem_ciphertext: env.kem_ciphertext,
      wrapped_booth_key: env.wrapped_booth_key,
      sender_sig: env.sender_sig,
    }));
    const raw = await this.requestJson<Record<string, any>>(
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
      throw new PortableClientError("deviceId is required to fetch booth envelopes");
    }
    const qs = new URLSearchParams({ epoch: String(options.epoch), device_id: deviceId });
    const raw = await this.requestJson<unknown>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/booths/${encodeURIComponent(cleanBid)}/envelopes?${qs.toString()}`,
    );
    const rows = Array.isArray(raw)
      ? raw
      : raw && typeof raw === "object" && Array.isArray((raw as Record<string, unknown>).envelopes)
        ? ((raw as Record<string, unknown>).envelopes as unknown[])
        : null;
    if (!rows) {
      throw new PortableClientError("Unexpected booth envelopes response format");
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
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/posture`,
      { body: { posture } },
    );
    return raw ?? { channel_id: normCid, posture };
  }

  // ------------------------------------------------------------------
  // Phase 15 — Immortal Communities & Hearth Keepers
  // ------------------------------------------------------------------

  async getCommunityRoot(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/community/root", {
      auth: false,
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  // ------------------------------------------------------------------
  // Phase 16.6 — Live Ratchet, TreeKEM Sync & Migration Auto-Follow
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

  setTreekemState(channelId: string, state: PortableTreeKemState): void {
    this.treekemStates.set(channelId.trim().toLowerCase(), state);
  }

  getTreekemState(channelId: string): PortableTreeKemState | undefined {
    return this.treekemStates.get(channelId.trim().toLowerCase());
  }

  clearTreekemState(channelId: string): void {
    this.treekemStates.delete(channelId.trim().toLowerCase());
  }

  async applyTreekemCommitEvent(
    channelId: string,
    sinceEpoch?: number,
  ): Promise<number> {
    const normCid = channelId.trim().toLowerCase();
    let state = this.treekemStates.get(normCid);
    if (!state) return 0;
    const startEpoch = sinceEpoch && sinceEpoch >= 1 ? sinceEpoch : state.epoch + 1;
    const resp = await this.listChannelTreekemCommits(normCid, startEpoch);
    const commits = Array.isArray(resp.commits) ? resp.commits : [];
    let applied = 0;
    for (const item of commits) {
      if (!item || typeof item !== "object") continue;
      const epoch = Number(item.epoch ?? 0);
      if (epoch <= state.epoch) continue;
      const senderDeviceId = String(item.sender_device_id ?? "").trim().toLowerCase();
      if (!senderDeviceId) continue;
      let senderKey = this.deviceKeyCache.get(senderDeviceId);
      if (!senderKey) {
        const keys = await this.getChannelKeys(normCid, true);
        senderKey = keys.find((k) => k.device_id.toLowerCase() === senderDeviceId);
      }
      if (!senderKey) continue;
      const payload: Record<string, any> = {
        ...(item.commit_json ?? {}),
        channel_id: normCid,
        epoch,
        sender_device_id: senderDeviceId,
        leaf_count: item.leaf_count ?? item.commit_json?.leaf_count,
        sender_sig_b64: item.commit_sig ?? item.commit_json?.sender_sig_b64,
      };
      const res = await verifyAndApplyTreekemCommitPortable(
        this.crypto,
        state,
        payload,
        senderKey.ik_sig_pub,
      );
      this.setChannelCek(normCid, epoch, res.cek);
      state = res.nextState;
      this.treekemStates.set(normCid, state);
      applied += 1;
    }
    return applied;
  }

  async pinCommunityRoot(root: Record<string, any>): Promise<PortablePinnedCommunityRoot> {
    const pinned = await verifyCommunityRootPortable(this.crypto, root);
    this.pinnedCommunityRoot = pinned;
    return pinned;
  }

  getPinnedCommunityRoot(): PortablePinnedCommunityRoot | null {
    return this.pinnedCommunityRoot;
  }

  async verifyAndApplyDomainMigration(
    eventOrCert: Record<string, any>,
    options: { allowLoopbackHttp?: boolean } = {},
  ): Promise<PortableVerifiedMigrationCert> {
    if (!this.pinnedCommunityRoot) {
      throw new PortableClientError("No pinned community root for migration verification");
    }
    const cert =
      eventOrCert.cert && typeof eventOrCert.cert === "object"
        ? (eventOrCert.cert as Record<string, any>)
        : eventOrCert;
    const verified = await verifyDomainMigrationCertPortable(
      this.crypto,
      cert,
      this.pinnedCommunityRoot,
      options,
    );
    this.pinnedCommunityRoot.monotonic_seq = verified.monotonic_seq;
    this.setBaseUrlAfterVerifiedMigration(verified.new_api_base_url);
    await this._portableTofu.repinKey(
      `server:${verified.new_api_base_url.replace(/\/+$/, "").toLowerCase()}`,
      verified.new_server_sig_fp,
    );
    return verified;
  }

  async updateCommunityQuorum(payload: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      "/api/v1/admin/community/quorum",
      { body: { ...payload } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async publishMigrationCert(cert: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      "/api/v1/admin/community/migration-cert",
      { body: { cert: { ...cert } } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async registerKeeper(payload: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/keeper/register", {
      body: { ...payload },
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getKeeperStatus(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/keeper/status");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async unregisterKeeper(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("DELETE", "/api/v1/keeper/register");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async triggerKeeperSnapshot(payload: Record<string, any> = {}): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/keeper/snapshot", {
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
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/keeper/log?${qs.toString()}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async downloadKeeperBlob(
    blobId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Uint8Array> {
    const normId = blobId.trim();
    if (!normId) throw new Error("blobId must be non-empty");
    return this.requestBytes("GET", `/api/v1/keeper/blobs/${encodeURIComponent(normId)}`, {
      maxBytes: options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES,
    });
  }

  async repitchCommunity(bundle: Record<string, any>): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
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

    let rootBytes: Uint8Array;
    if (merkleRoot instanceof Uint8Array) {
      rootBytes = merkleRoot;
    } else if (typeof merkleRoot === "string") {
      const cleaned = merkleRoot.trim();
      rootBytes = /^[0-9a-fA-F]{96}$/.test(cleaned) ? hexDecode(cleaned) : b64Decode(cleaned);
    } else {
      throw new TypeError("merkleRoot must be a 48-byte Uint8Array, 96-char hex string, or base64 string");
    }
    if (rootBytes.byteLength !== 48) {
      throw new Error(`merkleRoot must decode to 48 bytes, got ${rootBytes.byteLength}`);
    }
    const wireMerkleRoot = b64Encode(rootBytes);

    let wireBatchSig: string;
    if (batchSig instanceof Uint8Array) {
      wireBatchSig = b64Encode(batchSig);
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
      const wireKem = kemRaw instanceof Uint8Array ? b64Encode(kemRaw) : String(kemRaw).trim();
      const wireWrapped =
        wrappedRaw instanceof Uint8Array ? b64Encode(wrappedRaw) : String(wrappedRaw).trim();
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

    const raw = await this.requestJson<Record<string, any>>(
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
        retryOn429: true,
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getChannelTreekemState(channelId: string): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.requestJson<Record<string, any>>(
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

    const raw = await this.requestJson<Record<string, any>>(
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
    const raw = await this.requestJson<Record<string, any>>(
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
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/dms/${encodeURIComponent(normDm)}/acks`,
      { body: { device_id: dev, message_ids: ids } },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  /** Zeroize private keys, cached CEKs, TreeKEM/ratchet state, WS, and session tokens in memory on lock/logout. */
  zeroizeSecrets(): void {
    if (this.sigKeypair?.privateKey) {
      zeroBytes(this.sigKeypair.privateKey);
    }
    if (this.kemKeypair?.privateKey) {
      zeroBytes(this.kemKeypair.privateKey);
    }
    for (const cek of this.cekCache.values()) {
      if (cek instanceof Uint8Array) zeroBytes(cek);
    }
    this.cekCache.clear();
    const seen = new WeakSet<object>();
    for (const state of this.treekemStates.values()) {
      if (state?.nodePrivs instanceof Map) {
        for (const priv of state.nodePrivs.values()) {
          if (priv instanceof Uint8Array) zeroBytes(priv);
        }
        state.nodePrivs.clear();
      }
    }
    this.treekemStates.clear();
    for (const ratchet of this.dmRatchets.values()) {
      zeroizeSecretObject(ratchet, seen);
    }
    this.dmRatchets.clear();
    if (this.activeWs) {
      try {
        this.activeWs.close();
      } catch {
        // ignore close errors during zeroization
      }
      this.activeWs = null;
    }
    this.deviceKeyCache.clear();
    this.accessToken = undefined;
    this.refreshToken = undefined;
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
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree/commits?${qs.toString()}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  // ------------------------------------------------------------------
  // Ported Base Client Capabilities (Devices, Prekeys, Retention, Bots, Streams)
  // ------------------------------------------------------------------

  async registerDevice(payload: {
    device_id: string;
    device_label_ciphertext: string;
    ik_sig_pub: string;
    dk_kem_pub: string;
    device_self_sig: string;
  }): Promise<Record<string, any>> {
    return this.requestJson<Record<string, any>>("POST", "/api/v1/keys/devices", {
      body: { ...payload },
    });
  }

  async listMyDevices(): Promise<accountApi.MyDeviceEntry[]> {
    return this.requestJson<accountApi.MyDeviceEntry[]>("GET", "/api/v1/keys/devices/me");
  }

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
    const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/keys/prekeys", {
      body: { ...payload },
    });
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getPrekeyCount(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/keys/prekeys/me/count");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getMyPrekeyCount(): Promise<Record<string, any>> {
    return this.getPrekeyCount();
  }

  async fetchPrekeys(userId: string): Promise<Record<string, any>> {
    const normUid = userId.trim().toLowerCase();
    if (!normUid) throw new Error("userId must be non-empty");
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/keys/prekeys/${encodeURIComponent(normUid)}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async claimUserPrekeys(userId: string): Promise<Record<string, any>> {
    return this.fetchPrekeys(userId);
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
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/retention`,
      { body },
    );
    return raw && typeof raw === "object" ? { ...raw } : body;
  }

  async putBotCommands(
    commands: CommandSpec[],
    channelId?: string | null,
  ): Promise<Record<string, any>> {
    const body: Record<string, unknown> = {
      commands: commands.map((c) => ({
        name: c.name,
        description: c.description,
        args_schema: { options: c.options ?? [] },
      })),
    };
    if (channelId !== undefined && channelId !== null) body.channel_id = channelId;
    return this.requestJson<Record<string, any>>("PUT", "/api/v1/bots/me/commands", { body });
  }

  async registerBotCommands(commands: CommandSpec[]): Promise<Record<string, any>> {
    return this.putBotCommands(commands);
  }

  async startStream(
    channelId: string,
    options: {
      streamType?: string;
      preset?: string;
      hasAudio?: boolean;
      surfaceId?: string;
    } = {},
  ): Promise<Record<string, any>> {
    const body: Record<string, unknown> = {
      stream_type: options.streamType ?? "screen",
      preset: options.preset ?? "720p30",
      has_audio: options.hasAudio ?? false,
    };
    if (options.surfaceId !== undefined) body.surface_id = options.surfaceId;
    return this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/streams/start`,
      { body },
    );
  }

  async stopStream(channelId: string): Promise<Record<string, any>> {
    return this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/streams/stop`,
    );
  }

  // ------------------------------------------------------------------
  // Federation, Discovery & Nexus (9 routes)
  // ------------------------------------------------------------------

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
        if (resp.body) await resp.body.cancel().catch(() => {});
        throw new CampfireClientError(
          `HTTP ${resp.status} for GET /.well-known/campfire-server`,
          resp.status,
        );
      }
      const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
      return validateWellKnownInfo(
        JSON.parse(text) as WellKnownServerInfo,
        queriedBase,
        requireFederationEnabled,
      );
    }
    const data = await this.requestJson<WellKnownServerInfo>("GET", "/.well-known/campfire-server", {
      auth: false,
    });
    return validateWellKnownInfo(data, this.baseUrl, requireFederationEnabled);
  }

  async listFederationPeers(): Promise<FederationPeer[]> {
    return this.requestJson<FederationPeer[]>("GET", "/api/v1/federation/peers");
  }

  async mintGuestPassport(
    targetDomain: string,
    options: { channelId?: string; ttlSeconds?: number } = {},
  ): Promise<GuestPassportResponse> {
    const ttlSeconds = options.ttlSeconds ?? PASSPORT_MAX_TTL_SECONDS;
    if (ttlSeconds < 1 || ttlSeconds > PASSPORT_MAX_TTL_SECONDS) {
      throw new Error(`ttlSeconds must be between 1 and ${PASSPORT_MAX_TTL_SECONDS}`);
    }
    const body: Record<string, unknown> = {
      target_domain: targetDomain.trim().toLowerCase(),
      ttl_seconds: ttlSeconds,
    };
    if (options.channelId !== undefined) body.channel_id = options.channelId;
    return this.requestJson<GuestPassportResponse>("POST", "/api/v1/federation/passports", { body });
  }

  async exchangeGuestPassport(
    passport: string,
    options: { applyToken?: boolean } = {},
  ): Promise<GuestExchangeResponse> {
    const raw = await this.requestJson<GuestExchangeResponse>(
      "POST",
      "/api/v1/federation/guest/exchange",
      { body: { passport: passport.trim() }, auth: false },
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

  async guestEnterChannel(channelId: string): Promise<GuestChannelEnterResponse> {
    return this.requestJson<GuestChannelEnterResponse>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/guest/enter`,
    );
  }

  async guestLeaveChannel(channelId: string): Promise<GuestChannelLeaveResponse> {
    return this.requestJson<GuestChannelLeaveResponse>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId)}/guest/leave`,
    );
  }

  async getServerCard(options: VerifyServerCardPortableOptions = {}): Promise<VerifiedServerCard> {
    const raw = await this.requestJson<Record<string, unknown>>("GET", "/api/v1/federation/card", {
      auth: false,
    });
    let defaultDomain: string | undefined;
    try {
      const h = normalizeHostname(new URL(this.baseUrl).hostname);
      if (h) defaultDomain = h;
    } catch {
      defaultDomain = undefined;
    }
    return verifyServerCardEnvelopePortable(this.crypto, raw, {
      ...options,
      expectedDomain: options.expectedDomain ?? defaultDomain,
    });
  }

  async getFederationDirectory(
    options: {
      verify?: boolean;
      allowLoopbackHttp?: boolean;
      allowlistHosts?: string[];
      now?: Date | number;
    } = {},
  ): Promise<DirectoryResponse> {
    const verify = options.verify ?? true;
    const raw = await this.requestJson<Record<string, unknown>>(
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
        localCard = await verifyServerCardEnvelopePortable(this.crypto, lc, {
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
          issued_at: parseCardUtcIsoPortable(cardObj.issued_at, "issued_at"),
          expires_at: parseCardUtcIsoPortable(cardObj.expires_at, "expires_at"),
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
      if (typeof hop !== "number" || !Number.isInteger(hop) || hop < 1 || hop > DISCOVERY_MAX_HOP_DISTANCE) {
        continue;
      }
      if (verify) {
        try {
          const verified = await verifyServerCardEnvelopePortable(this.crypto, entry, {
            allowLoopbackHttp: options.allowLoopbackHttp,
            allowlistHosts: options.allowlistHosts,
            now: options.now,
          });
          entries.push({ hop_distance: hop, card: verified.card, signature: verified.signature, verified });
        } catch {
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
    if (options.minOpenSeats !== undefined) params.set("min_open_seats", String(options.minOpenSeats));
    const targetUrl = `${normRelay}/api/v1/nexus/directory?${params.toString()}`;
    const fetcher = options.fetchImpl ?? this.fetchImpl;
    // Never send home Bearer token or cookies to a Nexus relay.
    const resp = await fetcher(targetUrl, {
      method: "GET",
      headers: {},
      credentials: "omit",
      redirect: "manual",
    });
    if (!resp.ok) {
      if (resp.body) await resp.body.cancel().catch(() => {});
      throw new CampfireClientError(
        `HTTP ${resp.status} for GET /api/v1/nexus/directory`,
        resp.status,
      );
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
            await verifyServerCardEnvelopePortable(this.crypto, item, {
              allowLoopbackHttp: options.allowLoopbackHttp,
              allowlistHosts: options.allowlistHosts,
              now: options.now,
            }),
          );
        } catch {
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
            issued_at: parseCardUtcIsoPortable(cardObj.issued_at, "issued_at"),
            expires_at: parseCardUtcIsoPortable(cardObj.expires_at, "expires_at"),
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
    parseCardUtcIsoPortable(generatedAt, "generated_at");
    return {
      cards,
      edges,
      total: typeof data.total === "number" ? data.total : cards.length,
      generated_at: generatedAt,
    };
  }

  // ------------------------------------------------------------------
  // Media Sync (Bard & Co-Watch) & Tabletop OS (12 routes)
  // ------------------------------------------------------------------

  async getMediaSync(channelId: string): Promise<MediaSyncSnapshot> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/media-sync`,
    );
    return parseMediaSyncSnapshot(raw ?? {}, normCid);
  }

  async bardEnqueue(
    channelId: string,
    sourceKind: BardSourceKind,
    options: { jukeboxTrackId?: string | null; titleCiphertext?: string | null; durationMs?: number } = {},
  ): Promise<BardState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_BARD_SOURCE_KINDS.has(sourceKind)) {
      throw new Error(`Invalid sourceKind '${String(sourceKind)}'`);
    }
    const durationMs = options.durationMs ?? 0;
    if (!Number.isInteger(durationMs) || durationMs < 0) {
      throw new RangeError(`durationMs must be a non-negative integer, got ${String(durationMs)}`);
    }
    const body: Record<string, unknown> = { source_kind: sourceKind, duration_ms: durationMs };
    if (options.jukeboxTrackId !== undefined && options.jukeboxTrackId !== null) {
      body.jukebox_track_id = options.jukeboxTrackId;
    }
    if (options.titleCiphertext !== undefined && options.titleCiphertext !== null) {
      body.title_ciphertext = options.titleCiphertext;
    }
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/bard/queue`,
      { body },
    );
    const data = raw ?? {};
    return parseBardState(data.bard && typeof data.bard === "object" ? data.bard : data);
  }

  async bardRemove(channelId: string, itemId: string): Promise<BardState> {
    const normCid = channelId.trim().toLowerCase();
    const cleanItemId = itemId.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanItemId) throw new Error("itemId must be non-empty");
    const raw = await this.requestJson<Record<string, any>>(
      "DELETE",
      `/api/v1/channels/${encodeURIComponent(normCid)}/bard/queue/${encodeURIComponent(cleanItemId)}`,
    );
    const data = raw ?? {};
    return parseBardState(data.bard && typeof data.bard === "object" ? data.bard : data);
  }

  async bardTransport(
    channelId: string,
    action: BardTransportAction,
    options: { positionMs?: number | null; queueIndex?: number | null } = {},
  ): Promise<BardState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_BARD_TRANSPORT_ACTIONS.has(action)) {
      throw new Error(`Invalid Bard transport action '${String(action)}'`);
    }
    const body: Record<string, unknown> = { action };
    if (options.positionMs !== undefined && options.positionMs !== null) {
      if (!Number.isInteger(options.positionMs) || options.positionMs < 0) {
        throw new RangeError(`positionMs must be a non-negative integer`);
      }
      body.position_ms = options.positionMs;
    }
    if (options.queueIndex !== undefined && options.queueIndex !== null) {
      if (!Number.isInteger(options.queueIndex) || options.queueIndex < 0) {
        throw new RangeError(`queueIndex must be a non-negative integer`);
      }
      body.queue_index = options.queueIndex;
    }
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/bard/transport`,
      { body },
    );
    const data = raw ?? {};
    return parseBardState(data.bard && typeof data.bard === "object" ? data.bard : data);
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
      throw new Error(`Invalid Co-Watch transport action '${String(action)}'`);
    }
    const body: Record<string, unknown> = { action, surface_id: surfaceId };
    if (options.positionMs !== undefined && options.positionMs !== null) {
      body.position_ms = options.positionMs;
    }
    if (options.playbackRate !== undefined && options.playbackRate !== null) {
      body.playback_rate = options.playbackRate;
    }
    if (options.requestedBitrateKbps !== undefined && options.requestedBitrateKbps !== null) {
      validatePositiveInt("requestedBitrateKbps", options.requestedBitrateKbps);
      body.requested_bitrate_kbps = options.requestedBitrateKbps;
    }
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      `/api/v1/channels/${encodeURIComponent(normCid)}/cowatch/transport`,
      { body },
    );
    const data = raw ?? {};
    return parseCoWatchState(data.cowatch && typeof data.cowatch === "object" ? data.cowatch : data);
  }

  async cowatchHandoff(
    channelId: string,
    action: CoWatchHandoffAction,
    options: { targetUserId?: string | null } = {},
  ): Promise<CoWatchState> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!VALID_COWATCH_HANDOFF_ACTIONS.has(action)) {
      throw new Error(`Invalid Co-Watch handoff action '${String(action)}'`);
    }
    const body: Record<string, unknown> = { action };
    if (options.targetUserId !== undefined && options.targetUserId !== null) {
      body.target_user_id = options.targetUserId;
    }
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/cowatch/handoff`,
      { body },
    );
    const data = raw ?? {};
    return parseCoWatchState(data.cowatch && typeof data.cowatch === "object" ? data.cowatch : data);
  }

  async listTables(channelId: string): Promise<TableSession[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables`,
    );
    if (!raw || typeof raw !== "object" || !Array.isArray(raw.tables)) {
      throw new CampfireClientError("Invalid GET /tables response: expected { tables: [...] }");
    }
    return raw.tables
      .filter((r: any): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r: any) => parseTableSession(r));
  }

  async openTable(
    channelId: string,
    tableId: string,
    cartridgeId: string,
    cartridgeSha384: string,
    maxSeats = 4,
  ): Promise<TableSession> {
    const normCid = channelId.trim().toLowerCase();
    const cleanTid = tableId.trim();
    const cleanCart = cartridgeId.trim();
    const cleanSha = cartridgeSha384.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanTid || cleanTid.includes("|")) throw new Error("Invalid tableId");
    if (!cleanCart || cleanCart.includes("|")) throw new Error("Invalid cartridgeId");
    if (!/^[0-9a-f]{96}$/.test(cleanSha)) throw new Error("cartridgeSha384 must be 96 hex chars");
    if (!Number.isInteger(maxSeats) || maxSeats < 1 || maxSeats > 8) {
      throw new RangeError(`maxSeats must be in [1, 8]`);
    }
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/open`,
      { body: { cartridge_id: cleanCart, cartridge_sha384: cleanSha, max_seats: maxSeats } },
    );
    if (!raw?.table || typeof raw.table !== "object" || Array.isArray(raw.table)) {
      throw new CampfireClientError("Invalid POST /open response");
    }
    return parseTableSession(raw.table as Record<string, any>);
  }

  async seatTable(
    channelId: string,
    tableId: string,
    action: TableSeatAction,
    seatIndex?: number | null,
  ): Promise<TableSession> {
    const normCid = channelId.trim().toLowerCase();
    const cleanTid = tableId.trim();
    const cleanAction = action.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanTid || cleanTid.includes("|")) throw new Error("Invalid tableId");
    if (!VALID_TABLE_SEAT_ACTIONS.has(cleanAction)) {
      throw new Error(`Invalid table seat action '${action}'`);
    }
    const body: Record<string, unknown> = { action: cleanAction };
    if (seatIndex !== undefined && seatIndex !== null) {
      if (!Number.isInteger(seatIndex) || seatIndex < 0 || seatIndex > 7) {
        throw new RangeError(`seatIndex must be in [0, 7]`);
      }
      body.seat_index = seatIndex;
    }
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/seat`,
      { body },
    );
    if (!raw?.table || typeof raw.table !== "object" || Array.isArray(raw.table)) {
      throw new CampfireClientError("Invalid POST /seat response");
    }
    return parseTableSession(raw.table as Record<string, any>);
  }

  async closeTable(channelId: string, tableId: string): Promise<TableSession> {
    const normCid = channelId.trim().toLowerCase();
    const cleanTid = tableId.trim();
    if (!normCid) throw new Error("channelId must be non-empty");
    if (!cleanTid || cleanTid.includes("|")) throw new Error("Invalid tableId");
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/close`,
    );
    if (!raw?.table || typeof raw.table !== "object" || Array.isArray(raw.table)) {
      throw new CampfireClientError("Invalid POST /close response");
    }
    return parseTableSession(raw.table as Record<string, any>);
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
    const cleanTid = tableId.trim();
    if (!normCid || !cleanTid || cleanTid.includes("|")) throw new Error("Invalid channelId/tableId");
    if (!Number.isInteger(params.tableEpoch) || params.tableEpoch < 1) {
      throw new RangeError("tableEpoch must be >= 1");
    }
    if (!Number.isInteger(params.seq) || params.seq < 0) throw new RangeError("seq must be >= 0");
    if (!VALID_TABLE_ENVELOPE_KINDS.has(params.envelopeKind)) {
      throw new Error(`Invalid envelopeKind '${String(params.envelopeKind)}'`);
    }
    const raw = await this.requestJson<Record<string, any>>(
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
      throw new CampfireClientError("Invalid POST /envelope response");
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
    const cleanTid = tableId.trim();
    if (!normCid || !cleanTid || cleanTid.includes("|")) throw new Error("Invalid channelId/tableId");
    if (!Number.isInteger(params.tableEpoch) || params.tableEpoch < 1) {
      throw new RangeError("tableEpoch must be >= 1");
    }
    if (!Number.isInteger(params.seatIndex) || params.seatIndex < 0 || params.seatIndex > 7) {
      throw new RangeError("seatIndex must be in [0, 7]");
    }
    if (params.envelopes.length < 1 || params.envelopes.length > MAX_TABLE_SLICES_PER_BATCH) {
      throw new RangeError(`envelopes must contain 1..${MAX_TABLE_SLICES_PER_BATCH} items`);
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
    const raw = await this.requestJson<Record<string, any>>(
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
      throw new CampfireClientError("Invalid POST /slices response");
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
    const cleanTid = tableId.trim();
    if (!normCid || !cleanTid || cleanTid.includes("|")) throw new Error("Invalid channelId/tableId");
    const params = new URLSearchParams();
    if (epoch !== undefined && epoch !== null) {
      validatePositiveInt("epoch", epoch);
      params.set("epoch", String(epoch));
    }
    if (deviceId !== undefined && deviceId !== null) {
      params.set("device_id", deviceId.trim().toLowerCase());
    }
    const qs = params.toString();
    const raw = await this.requestJson<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/tables/${encodeURIComponent(cleanTid)}/slices${qs ? `?${qs}` : ""}`,
    );
    if (!Array.isArray(raw)) throw new CampfireClientError("Invalid GET /slices response");
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseTablePrivateSlice(r, normCid));
  }

  // ------------------------------------------------------------------
  // Portals, Parties, Reachability, Contact Cards & Visit Keys (16 routes)
  // ------------------------------------------------------------------

  async listPortals(channelId: string): Promise<PortalBinding[]> {
    const normCid = channelId.trim().toLowerCase();
    if (!normCid) throw new Error("channelId must be non-empty");
    const raw = await this.requestJson<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/portals`,
    );
    if (!Array.isArray(raw)) throw new CampfireClientError("Invalid GET /portals response");
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parsePortalBinding(r));
  }

  async putAdminPortal(
    channelId: string,
    portalId: string,
    options: { targetDomain: string; targetChannelId?: string | null; displayLabel?: string },
  ): Promise<PortalBinding> {
    const normCid = channelId.trim().toLowerCase();
    const cleanPid = validatePortalId(portalId, "portalId");
    const normDomain = options.targetDomain.trim().toLowerCase();
    const displayLabel = options.displayLabel ?? "";
    if (!normCid || !normDomain) throw new Error("channelId and targetDomain required");
    const body: Record<string, unknown> = { target_domain: normDomain, display_label: displayLabel };
    if (options.targetChannelId !== undefined && options.targetChannelId !== null) {
      body.target_channel_id = options.targetChannelId.trim().toLowerCase();
    }
    const raw = await this.requestJson<Record<string, any>>(
      "PUT",
      `/api/v1/admin/channels/${encodeURIComponent(normCid)}/portals/${encodeURIComponent(cleanPid)}`,
      { body },
    );
    return parsePortalBinding(raw ?? {});
  }

  async deleteAdminPortal(channelId: string, portalId: string): Promise<Record<string, any>> {
    const normCid = channelId.trim().toLowerCase();
    const cleanPid = validatePortalId(portalId, "portalId");
    const raw = await this.requestJson<Record<string, any>>(
      "DELETE",
      `/api/v1/admin/channels/${encodeURIComponent(normCid)}/portals/${encodeURIComponent(cleanPid)}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async partyGather(
    channelId: string,
    options: { targetDomain?: string; targetChannelId?: string | null } = {},
  ): Promise<PartyState> {
    const normCid = channelId.trim().toLowerCase();
    const body: Record<string, unknown> = {
      target_domain: (options.targetDomain ?? "").trim().toLowerCase(),
    };
    if (options.targetChannelId !== undefined && options.targetChannelId !== null) {
      body.target_channel_id = options.targetChannelId.trim().toLowerCase();
    }
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/gather`,
      { body },
    );
    return parsePartyState(raw ?? {});
  }

  async partyJoin(channelId: string, partyId: string): Promise<PartyState> {
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/join`,
      { body: { party_id: partyId.trim().toLowerCase() } },
    );
    return parsePartyState(raw ?? {});
  }

  async partyLeave(
    channelId: string,
    partyId: string,
  ): Promise<PartyState | { party_id: string; disbanded: true }> {
    const normPid = partyId.trim().toLowerCase();
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/leave`,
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
    options: { targetDomain: string; targetChannelId: string; ttlSeconds?: number },
  ): Promise<Record<string, any>> {
    const ttlSeconds = options.ttlSeconds ?? PASSPORT_MAX_TTL_SECONDS;
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 30 || ttlSeconds > PASSPORT_MAX_TTL_SECONDS) {
      throw new RangeError(`ttlSeconds must be in [30, ${PASSPORT_MAX_TTL_SECONDS}]`);
    }
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/depart`,
      {
        body: {
          party_id: partyId.trim().toLowerCase(),
          target_domain: options.targetDomain.trim().toLowerCase(),
          target_channel_id: options.targetChannelId.trim().toLowerCase(),
          ttl_seconds: ttlSeconds,
        },
      },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async partyReturnHome(channelId: string, partyId?: string | null): Promise<Record<string, any>> {
    const body: Record<string, unknown> = {};
    if (partyId !== undefined && partyId !== null) body.party_id = partyId.trim().toLowerCase();
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/return-home`,
      { body },
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async postPartyWhisperEnvelopes(
    channelId: string,
    partyId: string,
    params: { partyEpoch: number; senderDeviceId: string; envelopes: Record<string, any>[] },
  ): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/whisper-envelopes`,
      {
        body: {
          party_id: partyId.trim().toLowerCase(),
          party_epoch: params.partyEpoch,
          sender_device_id: params.senderDeviceId.trim().toLowerCase(),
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
    const params = new URLSearchParams({
      party_id: partyId.trim().toLowerCase(),
      device_id: options.deviceId.trim().toLowerCase(),
    });
    if (options.epoch !== undefined && options.epoch !== null) {
      params.set("epoch", String(options.epoch));
    }
    const raw = await this.requestJson<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/party/whisper-envelopes?${params.toString()}`,
    );
    if (!Array.isArray(raw)) throw new CampfireClientError("Invalid whisper envelopes response");
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parsePartyWhisperEnvelope(r, normCid));
  }

  async setReachability(inboundReachability: ReachabilityTier): Promise<Record<string, any>> {
    if (typeof inboundReachability !== "string" || !VALID_REACHABILITY_TIERS.has(inboundReachability)) {
      throw new Error(`Invalid inbound_reachability '${String(inboundReachability)}'`);
    }
    const raw = await this.requestJson<Record<string, any>>("PUT", "/api/v1/users/me/reachability", {
      body: { inbound_reachability: inboundReachability },
    });
    return raw && typeof raw === "object" ? { ...raw } : { inbound_reachability: inboundReachability };
  }

  async listContactCards(): Promise<ContactCard[]> {
    const raw = await this.requestJson<Record<string, any>[]>("GET", "/api/v1/users/me/contact-cards");
    if (!Array.isArray(raw)) throw new CampfireClientError("Invalid contact cards response");
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseContactCard(r));
  }

  async createContactCard(
    options: { label?: string; maxUses?: number; expiresInHours?: number | null } = {},
  ): Promise<ContactCard> {
    const body: Record<string, unknown> = {
      label: options.label ?? "",
      max_uses: options.maxUses ?? 10,
    };
    if (options.expiresInHours !== undefined && options.expiresInHours !== null) {
      body.expires_in_hours = options.expiresInHours;
    }
    const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/users/me/contact-cards", {
      body,
    });
    return parseContactCard(raw ?? {});
  }

  async deleteContactCard(cardId: string): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "DELETE",
      `/api/v1/users/me/contact-cards/${encodeURIComponent(cardId.trim().toLowerCase())}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async setChannelFederationAccess(
    channelId: string,
    federationAccess: FederationAccess,
  ): Promise<{ channel_id: string; federation_access: FederationAccess; is_listed: boolean }> {
    const normCid = channelId.trim().toLowerCase();
    if (typeof federationAccess !== "string" || !VALID_FEDERATION_ACCESS_VALUES.has(federationAccess)) {
      throw new Error(`Invalid federationAccess '${String(federationAccess)}'`);
    }
    const raw = await this.requestJson<Record<string, any>>(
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
    params: { visitEpoch: number; senderDeviceId: string; envelopes: Record<string, any>[] },
  ): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "POST",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/visit-keys`,
      {
        body: {
          visit_epoch: params.visitEpoch,
          sender_device_id: params.senderDeviceId.trim().toLowerCase(),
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
    const params = new URLSearchParams({ device_id: options.deviceId.trim().toLowerCase() });
    if (options.epoch !== undefined && options.epoch !== null) {
      params.set("epoch", String(options.epoch));
    }
    const raw = await this.requestJson<Record<string, any>[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(normCid)}/visit-keys?${params.toString()}`,
    );
    if (!Array.isArray(raw)) throw new CampfireClientError("Invalid visit keys response");
    return raw
      .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
      .map((r) => parseVisitKeyEnvelope(r, normCid));
  }

  // ------------------------------------------------------------------
  // Phase 17 Account, MFA, Recovery, Email & Devices (18 routes)
  // ------------------------------------------------------------------

  getAuthMe(): Promise<accountApi.AuthMeResponse> {
    return accountApi.getAuthMe(this._domainCtx());
  }
  deleteAccount(payload: accountApi.AccountDeleteParams): Promise<accountApi.AccountDeleteResponse> {
    return accountApi.deleteAccount(this._domainCtx(), payload);
  }
  recoveryChallenge(
    payload: accountApi.RecoveryChallengeParams,
  ): Promise<accountApi.RecoveryChallengeResponse> {
    return accountApi.recoveryChallenge(this._domainCtx(), payload);
  }
  recoveryComplete(
    payload: accountApi.RecoveryCompleteParams,
  ): Promise<accountApi.RecoveryCompleteResponse> {
    return accountApi.recoveryComplete(this._domainCtx(), payload);
  }
  completeAdminReset(payload: accountApi.ResetWithTokenParams): Promise<Record<string, any>> {
    return accountApi.completeAdminReset(this._domainCtx(), payload);
  }
  completeTokenReset(payload: accountApi.ResetWithTokenParams): Promise<Record<string, any>> {
    return accountApi.completeTokenReset(this._domainCtx(), payload);
  }
  enrollMfa(): Promise<accountApi.MfaEnrollResponse> {
    return accountApi.enrollMfa(this._domainCtx());
  }
  confirmMfa(
    pendingEnrollmentToken: string,
    totpCode: string,
  ): Promise<accountApi.MfaConfirmResponse> {
    return accountApi.confirmMfa(this._domainCtx(), pendingEnrollmentToken, totpCode);
  }
  disableMfa(payload: accountApi.MfaDisableParams): Promise<{ mfa_enabled: boolean }> {
    return accountApi.disableMfa(this._domainCtx(), payload);
  }
  regenerateMfaBackupCodes(totpCode: string): Promise<{ backup_codes: string[] }> {
    return accountApi.regenerateMfaBackupCodes(this._domainCtx(), totpCode);
  }
  getMfaStatus(): Promise<accountApi.MfaStatusResponse> {
    return accountApi.getMfaStatus(this._domainCtx());
  }
  setAccountEmail(payload: accountApi.SetAccountEmailParams): Promise<{ email_configured: boolean }> {
    return accountApi.setAccountEmail(this._domainCtx(), payload);
  }
  deleteAccountEmail(payload: accountApi.DeleteAccountEmailParams): Promise<void> {
    return accountApi.deleteAccountEmail(this._domainCtx(), payload);
  }
  requestSmtpReset(email: string): Promise<{ status: string }> {
    return accountApi.requestSmtpReset(this._domainCtx(), email);
  }
  listAllDevices(includeRevoked = false): Promise<accountApi.MyDeviceEntry[]> {
    return accountApi.listAllDevices(this._domainCtx(), includeRevoked);
  }
  revokeDevice(deviceId: string): Promise<accountApi.DeviceRevokeResponse> {
    return accountApi.revokeDevice(this._domainCtx(), deviceId);
  }
  deleteDevice(deviceId: string): Promise<void> {
    return accountApi.deleteDevice(this._domainCtx(), deviceId);
  }
  getUserKeys(userId: string, includeRevoked = false): Promise<Record<string, any>[]> {
    return accountApi.getUserKeys(this._domainCtx(), userId, includeRevoked);
  }

  // ------------------------------------------------------------------
  // Phase 17 Channels, Social, Reactions, Polls, Emojis & Rooms (20 routes)
  // ------------------------------------------------------------------

  getChannel(channelId: string): Promise<Channel> {
    return socialApi.getChannel(this._domainCtx(), channelId);
  }
  deleteChannel(channelId: string): Promise<void> {
    return socialApi.deleteChannel(this._domainCtx(), channelId);
  }
  listChannelMembers(
    channelId: string,
    options: { paginated?: boolean; limit?: number; afterId?: string } = {},
  ): Promise<socialApi.ChannelMemberEntry[] | socialApi.ChannelMemberPage> {
    return socialApi.listChannelMembers(this._domainCtx(), channelId, options);
  }
  addChannelMember(channelId: string, userId: string): Promise<socialApi.ChannelMemberEntry> {
    return socialApi.addChannelMember(this._domainCtx(), channelId, userId);
  }
  removeChannelMember(channelId: string, userId: string): Promise<void> {
    return socialApi.removeChannelMember(this._domainCtx(), channelId, userId);
  }
  listChannelEpochs(channelId: string): Promise<socialApi.ChannelEpochsResponse> {
    return socialApi.listChannelEpochs(this._domainCtx(), channelId);
  }
  deleteAttachment(attachmentId: string): Promise<void> {
    return socialApi.deleteAttachment(this._domainCtx(), attachmentId);
  }
  getServerIcon(
    options: { ifNoneMatch?: string; maxBytes?: number } = {},
  ): Promise<socialApi.ServerIconResult> {
    return socialApi.getServerIcon(this._domainCtx(), options);
  }
  createPoll(channelId: string, payload: socialApi.CreatePollParams): Promise<Record<string, any>> {
    return socialApi.createPoll(this._domainCtx(), channelId, payload);
  }
  votePoll(pollId: string, optionId: string): Promise<Record<string, any>> {
    return socialApi.votePoll(this._domainCtx(), pollId, optionId);
  }
  closePoll(pollId: string): Promise<Record<string, any>> {
    return socialApi.closePoll(this._domainCtx(), pollId);
  }
  addReaction(
    channelId: string,
    messageId: string,
    payload: socialApi.AddReactionParams,
  ): Promise<Record<string, any>> {
    return socialApi.addReaction(this._domainCtx(), channelId, messageId, payload);
  }
  removeReaction(
    channelId: string,
    messageId: string,
    reactionSlotId: string,
  ): Promise<void> {
    return socialApi.removeReaction(this._domainCtx(), channelId, messageId, reactionSlotId);
  }
  createCustomEmoji(payload: socialApi.CreateCustomEmojiParams): Promise<CustomEmoji> {
    return socialApi.createCustomEmoji(this._domainCtx(), payload);
  }
  deleteCustomEmoji(emojiId: string): Promise<void> {
    return socialApi.deleteCustomEmoji(this._domainCtx(), emojiId);
  }
  listChannelCommands(channelId: string): Promise<Record<string, any>> {
    return socialApi.listChannelCommands(this._domainCtx(), channelId);
  }
  joinChannel(
    channelId: string,
    options: { avatarRecipe?: Record<string, any> | null; cek?: Uint8Array; deriveMek?: boolean } = {},
  ): Promise<socialApi.JoinChannelResponse> {
    return socialApi.joinChannel(this._domainCtx(), channelId, options);
  }
  leaveChannel(channelId: string): Promise<socialApi.LeaveChannelResponse> {
    return socialApi.leaveChannel(this._domainCtx(), channelId);
  }
  kickFromChannel(
    channelId: string,
    payload: socialApi.KickChannelParams,
  ): Promise<socialApi.KickChannelResponse> {
    return socialApi.kickFromChannel(this._domainCtx(), channelId, payload);
  }
  muteInChannel(
    channelId: string,
    payload: socialApi.MuteChannelParams,
  ): Promise<socialApi.MuteChannelResponse> {
    return socialApi.muteInChannel(this._domainCtx(), channelId, payload);
  }

  // ------------------------------------------------------------------
  // Phase 17 Admin, Invites, Bots/AI, Discovery/Fed & Worlds (68 routes)
  // ------------------------------------------------------------------

  listAdminUsers(
    options: { q?: string; role?: string; status?: string; limit?: number; offset?: number } = {},
  ): Promise<Record<string, any>> {
    return adminApi.listAdminUsers(this._domainCtx(), options);
  }
  setAdminUserRole(
    userId: string,
    role: string,
    reason?: string | null,
  ): Promise<Record<string, any>> {
    return adminApi.setAdminUserRole(this._domainCtx(), userId, role, reason);
  }
  listAdminBans(options: { limit?: number; offset?: number } = {}): Promise<Record<string, any>> {
    return adminApi.listAdminBans(this._domainCtx(), options);
  }
  banUser(userId: string, reason?: string | null): Promise<Record<string, any>> {
    return adminApi.banUser(this._domainCtx(), userId, reason);
  }
  unbanUser(userId: string, reason?: string | null): Promise<Record<string, any>> {
    return adminApi.unbanUser(this._domainCtx(), userId, reason);
  }
  listAuditLogs(
    options: { action?: string; targetUserId?: string; limit?: number; offset?: number } = {},
  ): Promise<Record<string, any>> {
    return adminApi.listAuditLogs(this._domainCtx(), options);
  }
  provisionUser(payload: {
    username: string;
    display_name: string;
    role?: string;
    expires_in_hours?: number;
  }): Promise<Record<string, any>> {
    return adminApi.provisionUser(this._domainCtx(), payload);
  }
  adminResetUserMfa(
    userId: string,
    options: { reason?: string | null; revoke_sessions?: boolean } = {},
  ): Promise<Record<string, any>> {
    return adminApi.adminResetUserMfa(this._domainCtx(), userId, options);
  }
  adminIssueResetToken(
    userId: string,
    options: { reason?: string | null; expires_in_hours?: number } = {},
  ): Promise<Record<string, any>> {
    return adminApi.adminIssueResetToken(this._domainCtx(), userId, options);
  }
  getAdminSettings(): Promise<Record<string, any>> {
    return adminApi.getAdminSettings(this._domainCtx());
  }
  updateAdminSettings(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.updateAdminSettings(this._domainCtx(), payload);
  }
  uploadServerIcon(imageBytesOrB64: Uint8Array | string): Promise<Record<string, any>> {
    return adminApi.uploadServerIcon(this._domainCtx(), imageBytesOrB64);
  }
  deleteServerIcon(): Promise<Record<string, any>> {
    return adminApi.deleteServerIcon(this._domainCtx());
  }
  getAdminHealth(): Promise<Record<string, any>> {
    return adminApi.getAdminHealth(this._domainCtx());
  }
  createInvite(
    payload: { grants_role?: string; expires_in_hours?: number | null; max_uses?: number | null } = {},
  ): Promise<Record<string, any>> {
    return adminApi.createInvite(this._domainCtx(), payload);
  }
  listInvites(): Promise<Record<string, any>[]> {
    return adminApi.listInvites(this._domainCtx());
  }
  revokeInvite(inviteId: string): Promise<void> {
    return adminApi.revokeInvite(this._domainCtx(), inviteId);
  }
  createBot(payload: {
    username: string;
    display_name: string;
    token_label?: string;
    expires_in_days?: number | null;
    bridge_network?: string | null;
    bridge_label?: string | null;
  }): Promise<Record<string, any>> {
    return adminApi.createBot(this._domainCtx(), payload);
  }
  listBots(): Promise<Record<string, any>[]> {
    return adminApi.listBots(this._domainCtx());
  }
  deleteBot(botId: string): Promise<void> {
    return adminApi.deleteBot(this._domainCtx(), botId);
  }
  upsertBotBridge(
    botId: string,
    payload: { network: string; network_label?: string | null },
  ): Promise<Record<string, any>> {
    return adminApi.upsertBotBridge(this._domainCtx(), botId, payload);
  }
  deleteBotBridge(botId: string): Promise<void> {
    return adminApi.deleteBotBridge(this._domainCtx(), botId);
  }
  mintBotToken(
    botId: string,
    payload: { label?: string; expires_in_days?: number | null } = {},
  ): Promise<Record<string, any>> {
    return adminApi.mintBotToken(this._domainCtx(), botId, payload);
  }
  revokeBotToken(botId: string, tokenId: string): Promise<void> {
    return adminApi.revokeBotToken(this._domainCtx(), botId, tokenId);
  }
  grantBotChannel(botId: string, channelId: string): Promise<Record<string, any>> {
    return adminApi.grantBotChannel(this._domainCtx(), botId, channelId);
  }
  revokeBotChannel(botId: string, channelId: string): Promise<void> {
    return adminApi.revokeBotChannel(this._domainCtx(), botId, channelId);
  }
  listAiAgents(): Promise<Record<string, any>[]> {
    return adminApi.listAiAgents(this._domainCtx());
  }
  createAiAgent(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.createAiAgent(this._domainCtx(), payload);
  }
  updateAiAgent(botId: string, payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.updateAiAgent(this._domainCtx(), botId, payload);
  }
  deleteAiAgent(botId: string): Promise<void> {
    return adminApi.deleteAiAgent(this._domainCtx(), botId);
  }
  testAiAgentHandshake(botId: string): Promise<Record<string, any>> {
    return adminApi.testAiAgentHandshake(this._domainCtx(), botId);
  }
  listMyAiMemories(botId: string, refresh = false): Promise<Record<string, any>> {
    return adminApi.listMyAiMemories(this._domainCtx(), botId, refresh);
  }
  forgetMyAiMemories(botId: string): Promise<Record<string, any>> {
    return adminApi.forgetMyAiMemories(this._domainCtx(), botId);
  }
  getBotAiConfig(): Promise<Record<string, any>> {
    return adminApi.getBotAiConfig(this._domainCtx());
  }
  reportBotAiUsage(tokensDelta: number): Promise<Record<string, any>> {
    return adminApi.reportBotAiUsage(this._domainCtx(), tokensDelta);
  }
  listBotMemoryRequests(): Promise<Record<string, any>[]> {
    return adminApi.listBotMemoryRequests(this._domainCtx());
  }
  fulfillBotMemoryRequest(
    requestId: string,
    responseJson?: Record<string, any> | null,
  ): Promise<Record<string, any>> {
    return adminApi.fulfillBotMemoryRequest(this._domainCtx(), requestId, responseJson);
  }
  getAdminDiscoverySettings(): Promise<Record<string, any>> {
    return adminApi.getAdminDiscoverySettings(this._domainCtx());
  }
  updateAdminDiscoverySettings(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.updateAdminDiscoverySettings(this._domainCtx(), payload);
  }
  triggerGossipSync(): Promise<Record<string, any>> {
    return adminApi.triggerGossipSync(this._domainCtx());
  }
  triggerNexusCheckin(): Promise<Record<string, any>> {
    return adminApi.triggerNexusCheckin(this._domainCtx());
  }
  getAdminFederationSettings(): Promise<Record<string, any>> {
    return adminApi.getAdminFederationSettings(this._domainCtx());
  }
  updateAdminFederationSettings(payload: {
    federation_enabled?: boolean;
    dm_federation_policy?: string;
  }): Promise<Record<string, any>> {
    return adminApi.updateAdminFederationSettings(this._domainCtx(), payload);
  }
  listAdminFederationPeers(): Promise<Record<string, any>[]> {
    return adminApi.listAdminFederationPeers(this._domainCtx());
  }
  addAdminFederationPeer(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.addAdminFederationPeer(this._domainCtx(), payload);
  }
  updateAdminFederationPeer(
    domain: string,
    payload: Record<string, any>,
  ): Promise<Record<string, any>> {
    return adminApi.updateAdminFederationPeer(this._domainCtx(), domain, payload);
  }
  deleteAdminFederationPeer(domain: string): Promise<void> {
    return adminApi.deleteAdminFederationPeer(this._domainCtx(), domain);
  }
  suspendAdminFederationPeer(domain: string): Promise<Record<string, any>> {
    return adminApi.suspendAdminFederationPeer(this._domainCtx(), domain);
  }
  unsuspendAdminFederationPeer(domain: string): Promise<Record<string, any>> {
    return adminApi.unsuspendAdminFederationPeer(this._domainCtx(), domain);
  }
  listFederationDomainRules(): Promise<Record<string, any>[]> {
    return adminApi.listFederationDomainRules(this._domainCtx());
  }
  upsertFederationDomainRule(
    domain: string,
    payload: { rule: string; reason?: string | null },
  ): Promise<Record<string, any>> {
    return adminApi.upsertFederationDomainRule(this._domainCtx(), domain, payload);
  }
  deleteFederationDomainRule(domain: string): Promise<void> {
    return adminApi.deleteFederationDomainRule(this._domainCtx(), domain);
  }
  getChannelFederationPeers(channelId: string): Promise<Record<string, any>> {
    return adminApi.getChannelFederationPeers(this._domainCtx(), channelId);
  }
  setChannelFederationPeers(
    channelId: string,
    peerDomains: string[],
  ): Promise<Record<string, any>> {
    return adminApi.setChannelFederationPeers(this._domainCtx(), channelId, peerDomains);
  }
  banFederatedGuest(handle: string): Promise<Record<string, any>> {
    return adminApi.banFederatedGuest(this._domainCtx(), handle);
  }
  unbanFederatedGuest(handle: string): Promise<void> {
    return adminApi.unbanFederatedGuest(this._domainCtx(), handle);
  }
  listFederationOutbox(): Promise<Record<string, any>[]> {
    return adminApi.listFederationOutbox(this._domainCtx());
  }
  retryFederationOutbox(includePermanent = false): Promise<Record<string, any>> {
    return adminApi.retryFederationOutbox(this._domainCtx(), includePermanent);
  }
  listCustomRooms(): Promise<Record<string, any>[]> {
    return adminApi.listCustomRooms(this._domainCtx());
  }
  downloadCustomRoomBlob(sceneId: string, maxBytes?: number): Promise<Uint8Array> {
    return adminApi.downloadCustomRoomBlob(this._domainCtx(), sceneId, maxBytes);
  }
  createCustomRoom(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.createCustomRoom(this._domainCtx(), payload);
  }
  uploadCustomRoomBlob(sceneId: string, blob: Uint8Array): Promise<Record<string, any>> {
    return adminApi.uploadCustomRoomBlob(this._domainCtx(), sceneId, blob);
  }
  deleteCustomRoom(sceneId: string): Promise<void> {
    return adminApi.deleteCustomRoom(this._domainCtx(), sceneId);
  }
  listJukeboxTracks(channelId?: string | null): Promise<Record<string, any>[]> {
    return adminApi.listJukeboxTracks(this._domainCtx(), channelId);
  }
  downloadJukeboxTrackBlob(trackId: string, maxBytes?: number): Promise<Uint8Array> {
    return adminApi.downloadJukeboxTrackBlob(this._domainCtx(), trackId, maxBytes);
  }
  createJukeboxTrack(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.createJukeboxTrack(this._domainCtx(), payload);
  }
  uploadJukeboxTrackBlob(trackId: string, blob: Uint8Array): Promise<Record<string, any>> {
    return adminApi.uploadJukeboxTrackBlob(this._domainCtx(), trackId, blob);
  }
  deleteJukeboxTrack(trackId: string): Promise<void> {
    return adminApi.deleteJukeboxTrack(this._domainCtx(), trackId);
  }
}
