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
import { parseContactCardInput } from "./constellation.ts";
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

import * as cryptoOps from "./portable_crypto_ops.ts";
import * as messagingOps from "./portable_messaging.ts";
import * as federationOps from "./portable_federation.ts";
export {
  validatePortableWsUrl,
  type ClaimAccountParams,
  type LoginParams,
  type PortableClientOptions,
  type RegisterParams,
} from "./portable_client_helpers.ts";
import {
  clampMaxRetries,
  concatBytes,
  deriveObjectKeyPortable,
  httpToWsUrl,
  isOriginMatch,
  resolveRecoverySaltPortable,
  validateFederatedHostApiUrl,
  validatePortableWsUrl,
  zeroizeSecretObject,
  type ClaimAccountParams,
  type LoginParams,
  type PortableClientOptions,
  type RegisterParams,
} from "./portable_client_helpers.ts";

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
  protected pqxdhResponder: ((channelId: string, pqxdhInit: Record<string, any>) => Promise<any | null>) | null = null;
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

  async register(params: RegisterParams): Promise<Record<string, any>> { return cryptoOps.registerImpl.call(this as any, params); }

  async login(params: LoginParams): Promise<Record<string, any>> { return cryptoOps.loginImpl.call(this as any, params); }

  async claimAccount(params: ClaimAccountParams): Promise<Record<string, any>> { return cryptoOps.claimAccountImpl.call(this as any, params); }

  async refreshSession(): Promise<Record<string, any>> { return cryptoOps.refreshSessionImpl.call(this as any); }

  async logout(allDevices = false): Promise<void> { return cryptoOps.logoutImpl.call(this as any, allDevices); }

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
  async listUsers( options: { paginated?: boolean; limit?: number; afterId?: string | null } = {}, ): Promise<UserDirectoryEntry[] | UserDirectoryPage> { return cryptoOps.listUsersImpl.call(this as any, options); }

  async *iterUsers( options: { pageSize?: number; maxUsers?: number } = {}, ): AsyncGenerator<UserDirectoryEntry> { yield* cryptoOps.iterUsersImpl.call(this as any, options); }

  async getUserAvatar( userId: string, options: { ifNoneMatch?: string | null; maxBytes?: number } = {}, ): Promise<AvatarResult> { return cryptoOps.getUserAvatarImpl.call(this as any, userId, options); }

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

  async decryptCustomEmoji(params: { emojiKey: Uint8Array; emoji: CustomEmoji; blobBytes: Uint8Array; senderIkSigPub: Uint8Array; }): Promise<Uint8Array> { return cryptoOps.decryptCustomEmojiImpl.call(this as any, params); }

  // ------------------------------------------------------------------
  // Channels & Read States
  // ------------------------------------------------------------------

  async listChannels(): Promise<Channel[]> { return messagingOps.listChannelsImpl.call(this as any); }

  async createChannel(options: CreateChannelOptions): Promise<Channel> { return messagingOps.createChannelImpl.call(this as any, options); }

  async updateChannel(channelId: string, options: UpdateChannelOptions): Promise<Channel> { return messagingOps.updateChannelImpl.call(this as any, channelId, options); }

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

  async markChannelRead( channelId: string, options: { lastReadMessageId?: string | null; muted?: boolean } = {}, ): Promise<ReadState> { return messagingOps.markChannelReadImpl.call(this as any, channelId, options); }

  async setChannelMute(channelId: string, muted: boolean): Promise<ReadState> { return messagingOps.setChannelMuteImpl.call(this as any, channelId, muted); }

  // ------------------------------------------------------------------
  // Friends & Direct Messages
  // ------------------------------------------------------------------

  async listFriends(): Promise<FriendEntry[]> { return messagingOps.listFriendsImpl.call(this as any); }

  async sendFriendRequest(
    handle: string,
    opts?: { introToken?: string },
  ): Promise<Record<string, any>> {
    const parsed = parseContactCardInput(handle);
    const intro = (opts?.introToken ?? parsed.introToken ?? "").trim();
    const body: Record<string, any> = { handle: parsed.handle };
    if (intro) body.intro_token = intro;
    return this.requestJson("POST", "/api/v1/friends/request", { body });
  }

  async acceptFriendRequest(peerUserId: string): Promise<Record<string, any>> {
    return this.requestJson("POST", `/api/v1/friends/${encodeURIComponent(peerUserId)}/accept`);
  }

  async removeFriend(peerUserId: string): Promise<void> {
    await this.requestJson<void>("DELETE", `/api/v1/friends/${encodeURIComponent(peerUserId)}`);
  }

  async blockUser(
    peerUserId: string,
    options?: { reportSpam?: boolean },
  ): Promise<Record<string, any>> {
    const reqOpts = options?.reportSpam ? { body: { report_spam: true } } : undefined;
    return this.requestJson(
      "POST",
      `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`,
      reqOpts,
    );
  }

  async unblockUser(peerUserId: string): Promise<void> { return messagingOps.unblockUserImpl.call(this as any, peerUserId); }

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
      peer_trust_tier: typeof r.peer_trust_tier === "string" ? r.peer_trust_tier : undefined,
      is_peered_domain: typeof r.is_peered_domain === "boolean" ? r.is_peered_domain : undefined,
    };
  }

  async listDms(): Promise<DmThread[]> {
    const rows = await this.requestJson<any[]>("GET", "/api/v1/dms");
    return rows.map((r) => this.parseDmThread(r));
  }

  async createDm(options: { peerUserId?: string; peerHandle?: string }): Promise<DmThread> { return messagingOps.createDmImpl.call(this as any, options); }

  async createGroupDm( memberUserIds: string[], options: { nameCiphertextB64?: string | null; nameNonceB64?: string | null } = {}, ): Promise<DmThread> { return messagingOps.createGroupDmImpl.call(this as any, memberUserIds, options); }

  async addGroupDmMember(dmId: string, userId: string): Promise<DmThread> { return messagingOps.addGroupDmMemberImpl.call(this as any, dmId, userId); }

  async removeGroupDmMember(dmId: string, userId: string): Promise<void> { return messagingOps.removeGroupDmMemberImpl.call(this as any, dmId, userId); }

  async updateGroupDmName( dmId: string, nameCiphertextB64: string, nameNonceB64: string, ): Promise<DmThread> { return messagingOps.updateGroupDmNameImpl.call(this as any, dmId, nameCiphertextB64, nameNonceB64); }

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

  async getChannelKeys( channelId: string, verifyTofu = true, options: { forceRefresh?: boolean } = {}, ): Promise<DeviceKey[]> { return cryptoOps.getChannelKeysImpl.call(this as any, channelId, verifyTofu, options); }

  async getDmKeys(dmId: string, verifyTofu = true): Promise<DeviceKey[]> { return cryptoOps.getDmKeysImpl.call(this as any, dmId, verifyTofu); }

  async createEpoch( channelId: string, epoch: number, rotationReason = "manual", ): Promise<Record<string, any>> { return cryptoOps.createEpochImpl.call(this as any, channelId, epoch, rotationReason); }

  async wrapAndUploadCek( channelId: string, epoch: number, options: { cek?: Uint8Array; isDm?: boolean } = {}, ): Promise<Uint8Array> { return cryptoOps.wrapAndUploadCekImpl.call(this as any, channelId, epoch, options); }

  async fetchAndUnwrapEnvelopes(channelId: string, sinceEpoch = 1): Promise<number> { return cryptoOps.fetchAndUnwrapEnvelopesImpl.call(this as any, channelId, sinceEpoch); }

  async sendMessage( channelId: string, bodyOrEnvelope: string | MessageEnvelope, options: { epoch?: number; replyToId?: string | null; messageId?: string; bridgedAuthor?: BridgedAuthor | null; attachments?: Record<string, unknown>[] | null; deniable?: boolean; pad?: boolean; } = {}, ): Promise<Record<string, any>> { return cryptoOps.sendMessageImpl.call(this as any, channelId, bodyOrEnvelope, options); }

  async importMessagesBatch( channelId: string, options: { epoch: number; items: ImportMessageItem[]; cek?: Uint8Array }, ): Promise<ImportBatchResponse> { return cryptoOps.importMessagesBatchImpl.call(this as any, channelId, options); }

  async editMessage( channelId: string, messageId: string, bodyOrEnvelope: string | MessageEnvelope, epoch: number, options: { deniable?: boolean; pad?: boolean } = {}, ): Promise<Record<string, any>> { return cryptoOps.editMessageImpl.call(this as any, channelId, messageId, bodyOrEnvelope, epoch, options); }

  async deleteMessage(channelId: string, messageId: string): Promise<void> { return cryptoOps.deleteMessageImpl.call(this as any, channelId, messageId); }

  async decryptMessagePayload( payload: Record<string, any>, options: { requireValidSignature?: boolean; allowDeniable1to1?: boolean; channelIsArchived?: boolean; activeBridges?: readonly BridgeBadge[]; knownCampfireHandles?: Iterable<string>; localHomeDomain?: string | null; preVerifiedSig?: boolean; } = {}, ): Promise<DecryptedMessage> { return cryptoOps.decryptMessagePayloadImpl.call(this as any, payload, options); }

  async listMessagesPage( channelId: string, options: ListMessagesOptions = {}, ): Promise<MessageHistoryPage> { return cryptoOps.listMessagesPageImpl.call(this as any, channelId, options); }

  async listMessages(
    channelId: string,
    options: ListMessagesOptions & { paginated: true },
  ): Promise<MessageHistoryPage>;
  async listMessages(
    channelId: string,
    limitOrOptions?: number | (ListMessagesOptions & { paginated?: false }),
  ): Promise<DecryptedMessage[]>;
  async listMessages( channelId: string, limitOrOptions: number | ListMessagesOptions = 50, ): Promise<DecryptedMessage[] | MessageHistoryPage> { return cryptoOps.listMessagesImpl.call(this as any, channelId, limitOrOptions); }

  async *iterMessages( channelId: string, options: { pageSize?: number; maxMessages?: number; requireValidSignature?: boolean; skipUndecryptable?: boolean; autoFetchEnvelopes?: boolean; channelIsArchived?: boolean; activeBridges?: readonly BridgeBadge[]; knownCampfireHandles?: Iterable<string>; localHomeDomain?: string | null; } = {}, ): AsyncGenerator<DecryptedMessage> { yield* cryptoOps.iterMessagesImpl.call(this as any, channelId, options); }

  // ------------------------------------------------------------------
  // Attachments, DM Calling & P2P Signaling
  // ------------------------------------------------------------------

  async uploadAttachment( channelId: string, ciphertext: Uint8Array, attachmentId?: string, ): Promise<Record<string, any>> { return messagingOps.uploadAttachmentImpl.call(this as any, channelId, ciphertext, attachmentId); }

  async uploadAttachmentPreview( attachmentId: string, encryptedPreview: Uint8Array, ): Promise<Record<string, any>> { return messagingOps.uploadAttachmentPreviewImpl.call(this as any, attachmentId, encryptedPreview); }

  async downloadAttachment(attachmentId: string): Promise<Uint8Array> {
    return this.requestBytes("GET", `/api/v1/attachments/${encodeURIComponent(attachmentId)}`, {
      maxBytes: MAX_ATTACHMENT_DOWNLOAD_BYTES,
    });
  }

  async downloadAttachmentPreview(attachmentId: string): Promise<Uint8Array> { return messagingOps.downloadAttachmentPreviewImpl.call(this as any, attachmentId); }

  async getDmCall(dmId: string): Promise<DmCallState | null> { return messagingOps.getDmCallImpl.call(this as any, dmId); }

  async ringDmCall(dmId: string, callType: DmCallType = "audio"): Promise<DmCallState> { return messagingOps.ringDmCallImpl.call(this as any, dmId, callType); }

  async acceptDmCall(dmId: string, callId: string): Promise<DmCallAcceptResult> { return messagingOps.acceptDmCallImpl.call(this as any, dmId, callId); }

  async declineDmCall(dmId: string, callId: string): Promise<DmCallActionResult> { return messagingOps.declineDmCallImpl.call(this as any, dmId, callId); }

  async endDmCall(dmId: string, callId?: string): Promise<DmCallActionResult> { return messagingOps.endDmCallImpl.call(this as any, dmId, callId); }

  async joinDmCall( dmId: string, options: { federatedJoin?: FederatedCallJoinInfo | null } = {}, ): Promise<DmCallJoinResult> { return messagingOps.joinDmCallImpl.call(this as any, dmId, options); }

  async getIceServers(): Promise<IceServerConfig[]> { return messagingOps.getIceServersImpl.call(this as any); }

  async sendP2pSignalEncrypted(params: { dmId: string; transferId: string; targetUserId: string; targetDeviceId?: string | null; signalType: string; epoch: number; payload: Record<string, unknown>; }): Promise<Record<string, any>> { return messagingOps.sendP2pSignalEncryptedImpl.call(this as any, params); }

  async decryptP2pSignalEvent(eventPayload: Record<string, any>): Promise<Uint8Array> { return messagingOps.decryptP2pSignalEventImpl.call(this as any, eventPayload); }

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

  async lightSpark( channelId: string, options: { ttlMinutes?: number; sparkId?: string; epoch?: number; noteNonce?: string; noteCiphertext?: string; senderSig?: string; senderDeviceId?: string; } = {}, ): Promise<HearthSpark> { return messagingOps.lightSparkImpl.call(this as any, channelId, options); }

  async extinguishSpark(): Promise<void> {
    await this.requestJson<void>("DELETE", "/api/v1/sparks/me");
  }

  async getVapidPublicKey(): Promise<string | null> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/push/vapid-public-key");
    const key = raw.public_key_b64url ?? raw.vapid_public_key ?? raw.public_key;
    return key !== null && key !== undefined && String(key).length > 0 ? String(key) : null;
  }

  async getNotificationPreferences(): Promise<NotificationPreferences> { return messagingOps.getNotificationPreferencesImpl.call(this as any); }

  async updateNotificationPreferences(prefs: { pushEnabled?: boolean; notifySparks?: boolean; notifyCampfireLit?: boolean; notifyDmMessages?: boolean; notifyDmCalls?: boolean; campfireLitThreshold?: number; quietHoursEnabled?: boolean; quietHoursStartMin?: number; quietHoursEndMin?: number; sparksEnabled?: boolean; campfireLitEnabled?: boolean; quietHoursStart?: string | null; quietHoursEnd?: string | null; timezone?: string; }): Promise<NotificationPreferences> { return messagingOps.updateNotificationPreferencesImpl.call(this as any, prefs); }

  async listPushSubscriptions(): Promise<PushSubscription[]> {
    const rows = await this.requestJson<Record<string, any>[]>("GET", "/api/v1/push/subscriptions");
    return rows.map(parsePushSubscription);
  }

  async registerPushSubscription( endpoint: string, options: { transport?: PushTransport; p256dh?: string | null; auth?: string | null; deviceId?: string | null; } = {}, ): Promise<PushSubscription> { return messagingOps.registerPushSubscriptionImpl.call(this as any, endpoint, options); }

  async deletePushSubscription(subscriptionId: string): Promise<void> { return messagingOps.deletePushSubscriptionImpl.call(this as any, subscriptionId); }

  // ------------------------------------------------------------------
  // Phase 10 Wave 3: Async Hearth Traces & Ember Warmth
  // ------------------------------------------------------------------

  async listChannelTraces(channelId: string): Promise<ChannelTracesResponse> { return messagingOps.listChannelTracesImpl.call(this as any, channelId); }

  async createChannelTrace( channelId: string, params: { traceId: string; surfaceId: string; traceKind: TraceKind; epoch: number; metaNonce: string; metaCiphertext: string; senderSig: string; expectedBlobBytes?: number; ttlHours?: number; senderDeviceId?: string | null; }, ): Promise<HearthTrace> { return messagingOps.createChannelTraceImpl.call(this as any, channelId, params); }

  async uploadTraceBlob( channelId: string, traceId: string, blobCiphertext: Uint8Array, ): Promise<Record<string, any>> { return messagingOps.uploadTraceBlobImpl.call(this as any, channelId, traceId, blobCiphertext); }

  async downloadTraceBlob( channelId: string, traceId: string, options: { maxBytes?: number } = {}, ): Promise<Uint8Array> { return messagingOps.downloadTraceBlobImpl.call(this as any, channelId, traceId, options); }

  async deleteChannelTrace(channelId: string, traceId: string): Promise<void> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    await this.requestJson<void>("DELETE", `/api/v1/channels/${cid}/traces/${tid}`);
  }

  connectWs( onEvent: (event: Record<string, any>) => void | Promise<void>, options: { wsUrl?: string; onClose?: () => void } = {}, ): WsLike { return messagingOps.connectWsImpl.call(this as any, onEvent, options); }

  private requireOpenWs(ws?: WsLike): WsLike {
    const target = ws ?? this.activeWs;
    if (!target || target.readyState !== WS_STATE_OPEN) {
      throw new PortableClientError("No open WebSocket connection");
    }
    return target;
  }

  setPresence(status: PresenceStatus, ws?: WsLike): void { return messagingOps.setPresenceImpl.call(this as any, status, ws); }

  reauthWs(accessToken?: string, ws?: WsLike): void { return messagingOps.reauthWsImpl.call(this as any, accessToken, ws); }

  sendWsPing(ws?: WsLike): void {
    this.requireOpenWs(ws).send(JSON.stringify({ type: "ping" }));
  }

  sendWsPosture(channelId: string, posture: PresencePosture, ws?: WsLike): void { return messagingOps.sendWsPostureImpl.call(this as any, channelId, posture, ws); }

  // ------------------------------------------------------------------
  // Phase 11 Wave 1: Spatial Booths & Graduated Presence Postures
  // ------------------------------------------------------------------

  async enterBooth( channelId: string, boothId: string, options: { position?: readonly [number, number, number] } = {}, ): Promise<BoothState> { return messagingOps.enterBoothImpl.call(this as any, channelId, boothId, options); }

  async leaveBooth(channelId: string): Promise<BoothState> { return messagingOps.leaveBoothImpl.call(this as any, channelId); }

  async uploadBoothEnvelopes( channelId: string, boothId: string, boothEpoch: number, envelopes: ReadonlyArray< Pick< BoothKeyEnvelope, "recipient_device_id" | "kem_ciphertext" | "wrapped_booth_key" | "sender_sig" > >, options: { senderDeviceId?: string } = {}, ): Promise<Record<string, any>> { return messagingOps.uploadBoothEnvelopesImpl.call(this as any, channelId, boothId, boothEpoch, envelopes, options); }

  async getBoothEnvelopes( channelId: string, boothId: string, options: { epoch: number; deviceId?: string }, ): Promise<BoothKeyEnvelope[]> { return messagingOps.getBoothEnvelopesImpl.call(this as any, channelId, boothId, options); }

  async setRoomPosture( channelId: string, posture: PresencePosture, ): Promise<Record<string, any>> { return messagingOps.setRoomPostureImpl.call(this as any, channelId, posture); }

  // ------------------------------------------------------------------
  // Phase 15 — Immortal Communities & Hearth Keepers
  // ------------------------------------------------------------------

  async getCommunityRoot(): Promise<Record<string, any>> { return cryptoOps.getCommunityRootImpl.call(this as any); }

  // ------------------------------------------------------------------
  // Phase 16.6 — Live Ratchet, TreeKEM Sync & Migration Auto-Follow
  // ------------------------------------------------------------------

  setDmRatchet(channelId: string, ratchet: any): void {
    this.dmRatchets.set(channelId.trim().toLowerCase(), ratchet);
  }

  setPqxdhResponder(
    handler: ((channelId: string, pqxdhInit: Record<string, any>) => Promise<any | null>) | null,
  ): void {
    this.pqxdhResponder = handler;
  }

  getDmRatchet(channelId: string): any | undefined {
    return this.dmRatchets.get(channelId.trim().toLowerCase());
  }

  clearDmRatchet(channelId: string): void { return cryptoOps.clearDmRatchetImpl.call(this as any, channelId); }

  hasDmRatchet(channelId: string): boolean {
    return this.dmRatchets.has(channelId.trim().toLowerCase());
  }

  setTreekemState(channelId: string, state: PortableTreeKemState): void {
    this.treekemStates.set(channelId.trim().toLowerCase(), state);
  }

  getTreekemState(channelId: string): PortableTreeKemState | undefined {
    return this.treekemStates.get(channelId.trim().toLowerCase());
  }

  clearTreekemState(channelId: string): void { return cryptoOps.clearTreekemStateImpl.call(this as any, channelId); }

  exportTreekemStates(): Record<string, SerializedPortableTreeKemState> { return cryptoOps.exportTreekemStatesImpl.call(this as any); }

  importTreekemStates(rawMap?: Record<string, unknown> | null): number { return cryptoOps.importTreekemStatesImpl.call(this as any, rawMap); }

  async generatePrekeyBundlePayload(
    mlkem: PortableMlkemProvider,
    options: { signedPrekeyId?: number; opkCount?: number; startOpkId?: number } = {},
  ): Promise<{ uploadPayload: Record<string, any>; localState: PortablePrekeyLocalState }> {
    if (!this.sigKeypair) throw new PortableClientError("sigKeypair required to sign prekey bundle");
    return generatePortablePrekeyBundle({
      deviceId: this.deviceId,
      ikSigPriv: this.sigKeypair.privateKey,
      hybridSign: (priv, domain, msg) => this.crypto.hybridSign(priv, domain, msg),
      mlkem,
      ...options,
    });
  }

  async initiateDmRatchetFromPrekeyBundle(
    channelId: string,
    peerUserId: string,
    peerBundle: Record<string, any>,
    mlkem: PortableMlkemProvider,
  ): Promise<{ ratchet: any; initMetadata: Record<string, any> }> {
    const respDeviceId = String(peerBundle.device_id ?? "").trim().toLowerCase();
    if (!respDeviceId) throw new Error("peerBundle.device_id is required");
    // Fetch via getDmKeys(channelId, true) so peer identity keys are TOFU-verified against tofuStore.
    let matched: DeviceKey | undefined;
    try {
      const dmKeys = await this.getDmKeys(channelId, true);
      matched = dmKeys.find(
        (k) =>
          k.user_id.trim().toLowerCase() === peerUserId.trim().toLowerCase() &&
          k.device_id.trim().toLowerCase() === respDeviceId,
      );
    } catch {
      // Fallback: explicitly TOFU-verify key fetched via getUserKeys.
    }
    let respIkSigPub: Uint8Array;
    if (matched) {
      respIkSigPub = matched.ik_sig_pub;
    } else {
      const keys = await this.getUserKeys(peerUserId);
      const rawMatched = keys.find(
        (k: Record<string, any>) => String(k.device_id ?? "").trim().toLowerCase() === respDeviceId,
      );
      if (!rawMatched || typeof rawMatched.ik_sig_pub !== "string") {
        throw new Error(`No verified identity key found for device ${respDeviceId}`);
      }
      respIkSigPub = b64Decode(rawMatched.ik_sig_pub);
      const fpHex = hexEncode(await this.crypto.sigFingerprintSha384(respIkSigPub));
      await (this.tofu as any).verifyAndPin?.(`device:${respDeviceId}`, fpHex);
    }
    const res = await initiatePortablePqxdh({
      dmId: channelId,
      initDeviceId: this.deviceId,
      respBundle: peerBundle,
      respIkSigPub,
      hybridVerify: (pub, domain, msg, sig) => this.crypto.hybridVerify(pub, domain, msg, sig),
      mlkem,
    });
    this.setDmRatchet(channelId, res.ratchet);
    return res;
  }

  async applyTreekemCommitEvent( channelId: string, sinceEpoch?: number, ): Promise<number> { return cryptoOps.applyTreekemCommitEventImpl.call(this as any, channelId, sinceEpoch); }

  async pinCommunityRoot(root: Record<string, any>): Promise<PortablePinnedCommunityRoot> {
    const pinned = await verifyCommunityRootPortable(this.crypto, root);
    this.pinnedCommunityRoot = pinned;
    return pinned;
  }

  getPinnedCommunityRoot(): PortablePinnedCommunityRoot | null {
    return this.pinnedCommunityRoot;
  }

  async verifyAndApplyDomainMigration( eventOrCert: Record<string, any>, options: { allowLoopbackHttp?: boolean } = {}, ): Promise<PortableVerifiedMigrationCert> { return cryptoOps.verifyAndApplyDomainMigrationImpl.call(this as any, eventOrCert, options); }

  async updateCommunityQuorum(payload: Record<string, any>): Promise<Record<string, any>> { return cryptoOps.updateCommunityQuorumImpl.call(this as any, payload); }

  async publishMigrationCert(cert: Record<string, any>): Promise<Record<string, any>> { return cryptoOps.publishMigrationCertImpl.call(this as any, cert); }

  async registerKeeper(payload: Record<string, any>): Promise<Record<string, any>> { return cryptoOps.registerKeeperImpl.call(this as any, payload); }

  async getKeeperStatus(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/keeper/status");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async unregisterKeeper(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("DELETE", "/api/v1/keeper/register");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async triggerKeeperSnapshot(payload: Record<string, any> = {}): Promise<Record<string, any>> { return cryptoOps.triggerKeeperSnapshotImpl.call(this as any, payload); }

  async getKeeperLog(options: { sinceSeq?: number; limit?: number } = {}): Promise<Record<string, any>> { return cryptoOps.getKeeperLogImpl.call(this as any, options); }

  async downloadKeeperBlob( blobId: string, options: { maxBytes?: number } = {}, ): Promise<Uint8Array> { return cryptoOps.downloadKeeperBlobImpl.call(this as any, blobId, options); }

  async repitchCommunity(bundle: Record<string, any>): Promise<Record<string, any>> { return cryptoOps.repitchCommunityImpl.call(this as any, bundle); }

  // ------------------------------------------------------------------
  // Phase 16 Wave 16.1 — Merkle-Batch Envelopes & PQ-TreeKEM Endpoints
  // ------------------------------------------------------------------

  async uploadEnvelopesMerkle( channelId: string, epoch: number, senderDeviceId: string, envelopes: Record<string, any>[], merkleRoot: Uint8Array | string, batchSig: Uint8Array | string, leafCount: number, ): Promise<Record<string, any>> { return cryptoOps.uploadEnvelopesMerkleImpl.call(this as any, channelId, epoch, senderDeviceId, envelopes, merkleRoot, batchSig, leafCount); }

  async getChannelTreekemState(channelId: string): Promise<Record<string, any>> { return cryptoOps.getChannelTreekemStateImpl.call(this as any, channelId); }

  async commitChannelTreekem( channelId: string, commitPayload: Record<string, any>, ): Promise<Record<string, any>> { return cryptoOps.commitChannelTreekemImpl.call(this as any, channelId, commitPayload); }

  async setDmRetention( dmId: string, disappearingTtlSeconds: number | null, retentionMode?: "archive" | "disappearing" | "delete_on_delivery", ): Promise<Record<string, any>> { return cryptoOps.setDmRetentionImpl.call(this as any, dmId, disappearingTtlSeconds, retentionMode); }

  async ackDmMessages( dmId: string, messageIds: string[], deviceId?: string, ): Promise<Record<string, any>> { return cryptoOps.ackDmMessagesImpl.call(this as any, dmId, messageIds, deviceId); }

  /** Zeroize private keys, cached CEKs, TreeKEM/ratchet state, WS, and session tokens in memory on lock/logout. */
  zeroizeSecrets(): void { return cryptoOps.zeroizeSecretsImpl.call(this as any); }

  async listChannelTreekemCommits( channelId: string, sinceEpoch = 1, ): Promise<Record<string, any>> { return cryptoOps.listChannelTreekemCommitsImpl.call(this as any, channelId, sinceEpoch); }

  // ------------------------------------------------------------------
  // Ported Base Client Capabilities (Devices, Prekeys, Retention, Bots, Streams)
  // ------------------------------------------------------------------

  async registerDevice(payload: { device_id: string; device_label_ciphertext: string; ik_sig_pub: string; dk_kem_pub: string; device_self_sig: string; }): Promise<Record<string, any>> { return federationOps.registerDeviceImpl.call(this as any, payload); }

  async listMyDevices(): Promise<accountApi.MyDeviceEntry[]> {
    return this.requestJson<accountApi.MyDeviceEntry[]>("GET", "/api/v1/keys/devices/me");
  }

  async uploadPrekeys(payload: Record<string, any>): Promise<Record<string, any>> { return federationOps.uploadPrekeysImpl.call(this as any, payload); }

  async getPrekeyCount(): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/keys/prekeys/me/count");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async getMyPrekeyCount(): Promise<Record<string, any>> {
    return this.getPrekeyCount();
  }

  async fetchPrekeys(userId: string): Promise<Record<string, any>> { return federationOps.fetchPrekeysImpl.call(this as any, userId); }

  async claimUserPrekeys(userId: string): Promise<Record<string, any>> {
    return this.fetchPrekeys(userId);
  }

  async setChannelRetention( channelId: string, disappearingTtlSeconds: number | null, ): Promise<Record<string, any>> { return federationOps.setChannelRetentionImpl.call(this as any, channelId, disappearingTtlSeconds); }

  async putBotCommands( commands: CommandSpec[], channelId?: string | null, ): Promise<Record<string, any>> { return federationOps.putBotCommandsImpl.call(this as any, commands, channelId); }

  async registerBotCommands(commands: CommandSpec[]): Promise<Record<string, any>> {
    return this.putBotCommands(commands);
  }

  async startStream( channelId: string, options: { streamType?: string; preset?: string; hasAudio?: boolean; surfaceId?: string; } = {}, ): Promise<Record<string, any>> { return federationOps.startStreamImpl.call(this as any, channelId, options); }

  async stopStream(channelId: string): Promise<Record<string, any>> { return federationOps.stopStreamImpl.call(this as any, channelId); }

  // ------------------------------------------------------------------
  // Federation, Discovery & Nexus (9 routes)
  // ------------------------------------------------------------------

  async discoverWellKnown( baseUrl?: string, options: { requireFederationEnabled?: boolean } = {}, ): Promise<WellKnownServerInfo> { return federationOps.discoverWellKnownImpl.call(this as any, baseUrl, options); }

  async listFederationPeers(): Promise<FederationPeer[]> {
    return this.requestJson<FederationPeer[]>("GET", "/api/v1/federation/peers");
  }

  async mintGuestPassport( targetDomain: string, options: { channelId?: string; ttlSeconds?: number } = {}, ): Promise<GuestPassportResponse> { return federationOps.mintGuestPassportImpl.call(this as any, targetDomain, options); }

  async exchangeGuestPassport( passport: string, options: { applyToken?: boolean } = {}, ): Promise<GuestExchangeResponse> { return federationOps.exchangeGuestPassportImpl.call(this as any, passport, options); }

  async guestEnterChannel(channelId: string): Promise<GuestChannelEnterResponse> { return federationOps.guestEnterChannelImpl.call(this as any, channelId); }

  async guestLeaveChannel(channelId: string): Promise<GuestChannelLeaveResponse> { return federationOps.guestLeaveChannelImpl.call(this as any, channelId); }

  async getServerCard(options: VerifyServerCardPortableOptions = {}): Promise<VerifiedServerCard> { return federationOps.getServerCardImpl.call(this as any, options); }

  async getFederationDirectory( options: { verify?: boolean; allowLoopbackHttp?: boolean; allowlistHosts?: string[]; now?: Date | number; } = {}, ): Promise<DirectoryResponse> { return federationOps.getFederationDirectoryImpl.call(this as any, options); }

  async fetchNexusDirectory( relayUrl: string, options: { q?: string; tag?: string; theme?: string; minOpenSeats?: number; limit?: number; offset?: number; verifyCards?: boolean; allowLoopbackHttp?: boolean; allowlistHosts?: string[]; now?: Date | number; fetchImpl?: typeof fetch; } = {}, ): Promise<NexusDirectoryResponse> { return federationOps.fetchNexusDirectoryImpl.call(this as any, relayUrl, options); }

  // ------------------------------------------------------------------
  // Media Sync (Bard & Co-Watch) & Tabletop OS (12 routes)
  // ------------------------------------------------------------------

  async getMediaSync(channelId: string): Promise<MediaSyncSnapshot> { return federationOps.getMediaSyncImpl.call(this as any, channelId); }

  async bardEnqueue( channelId: string, sourceKind: BardSourceKind, options: { jukeboxTrackId?: string | null; titleCiphertext?: string | null; durationMs?: number } = {}, ): Promise<BardState> { return federationOps.bardEnqueueImpl.call(this as any, channelId, sourceKind, options); }

  async bardRemove(channelId: string, itemId: string): Promise<BardState> { return federationOps.bardRemoveImpl.call(this as any, channelId, itemId); }

  async bardTransport( channelId: string, action: BardTransportAction, options: { positionMs?: number | null; queueIndex?: number | null } = {}, ): Promise<BardState> { return federationOps.bardTransportImpl.call(this as any, channelId, action, options); }

  async cowatchTransport( channelId: string, action: CoWatchTransportAction, options: { surfaceId?: string; positionMs?: number | null; playbackRate?: number | null; requestedBitrateKbps?: number | null; } = {}, ): Promise<CoWatchState> { return federationOps.cowatchTransportImpl.call(this as any, channelId, action, options); }

  async cowatchHandoff( channelId: string, action: CoWatchHandoffAction, options: { targetUserId?: string | null } = {}, ): Promise<CoWatchState> { return federationOps.cowatchHandoffImpl.call(this as any, channelId, action, options); }

  async listTables(channelId: string): Promise<TableSession[]> { return federationOps.listTablesImpl.call(this as any, channelId); }

  async openTable( channelId: string, tableId: string, cartridgeId: string, cartridgeSha384: string, maxSeats = 4, ): Promise<TableSession> { return federationOps.openTableImpl.call(this as any, channelId, tableId, cartridgeId, cartridgeSha384, maxSeats); }

  async seatTable( channelId: string, tableId: string, action: TableSeatAction, seatIndex?: number | null, ): Promise<TableSession> { return federationOps.seatTableImpl.call(this as any, channelId, tableId, action, seatIndex); }

  async closeTable(channelId: string, tableId: string): Promise<TableSession> { return federationOps.closeTableImpl.call(this as any, channelId, tableId); }

  async postTableEnvelope( channelId: string, tableId: string, params: { tableEpoch: number; seq: number; envelopeKind: TableEnvelopeKind; senderDeviceId: string; nonceB64: string; ciphertextB64: string; senderSigB64: string; }, ): Promise<TableStateEnvelope> { return federationOps.postTableEnvelopeImpl.call(this as any, channelId, tableId, params); }

  async postTableSlices( channelId: string, tableId: string, params: { tableEpoch: number; seatIndex: number; senderDeviceId: string; envelopes: TableSliceEnvelopeItem[]; }, ): Promise<UploadTableSlicesResponse> { return federationOps.postTableSlicesImpl.call(this as any, channelId, tableId, params); }

  async getTableSlices( channelId: string, tableId: string, epoch?: number | null, deviceId?: string | null, ): Promise<TablePrivateSlice[]> { return federationOps.getTableSlicesImpl.call(this as any, channelId, tableId, epoch, deviceId); }

  // ------------------------------------------------------------------
  // Portals, Parties, Reachability, Contact Cards & Visit Keys (16 routes)
  // ------------------------------------------------------------------

  async listPortals(channelId: string): Promise<PortalBinding[]> { return federationOps.listPortalsImpl.call(this as any, channelId); }

  async putAdminPortal( channelId: string, portalId: string, options: { targetDomain: string; targetChannelId?: string | null; displayLabel?: string }, ): Promise<PortalBinding> { return federationOps.putAdminPortalImpl.call(this as any, channelId, portalId, options); }

  async deleteAdminPortal(channelId: string, portalId: string): Promise<Record<string, any>> { return federationOps.deleteAdminPortalImpl.call(this as any, channelId, portalId); }

  async partyGather( channelId: string, options: { targetDomain?: string; targetChannelId?: string | null } = {}, ): Promise<PartyState> { return federationOps.partyGatherImpl.call(this as any, channelId, options); }

  async partyJoin(channelId: string, partyId: string): Promise<PartyState> { return federationOps.partyJoinImpl.call(this as any, channelId, partyId); }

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

  async partyDepart( channelId: string, partyId: string, options: { targetDomain: string; targetChannelId: string; ttlSeconds?: number }, ): Promise<Record<string, any>> { return federationOps.partyDepartImpl.call(this as any, channelId, partyId, options); }

  async partyReturnHome(channelId: string, partyId?: string | null): Promise<Record<string, any>> { return federationOps.partyReturnHomeImpl.call(this as any, channelId, partyId); }

  async postPartyWhisperEnvelopes( channelId: string, partyId: string, params: { partyEpoch: number; senderDeviceId: string; envelopes: Record<string, any>[] }, ): Promise<Record<string, any>> { return federationOps.postPartyWhisperEnvelopesImpl.call(this as any, channelId, partyId, params); }

  async getPartyWhisperEnvelopes( channelId: string, partyId: string, options: { deviceId: string; epoch?: number | null }, ): Promise<PartyWhisperEnvelope[]> { return federationOps.getPartyWhisperEnvelopesImpl.call(this as any, channelId, partyId, options); }

  async setReachability(
    inboundReachability: ReachabilityTier,
    options?: { quarantineUnpeeredRequests?: boolean },
  ): Promise<Record<string, any>> {
    return federationOps.setReachabilityImpl.call(this as any, inboundReachability, options);
  }

  async listContactCards(): Promise<ContactCard[]> { return federationOps.listContactCardsImpl.call(this as any); }

  async createContactCard( options: { label?: string; maxUses?: number; expiresInHours?: number | null } = {}, ): Promise<ContactCard> { return federationOps.createContactCardImpl.call(this as any, options); }

  async deleteContactCard(cardId: string): Promise<Record<string, any>> { return federationOps.deleteContactCardImpl.call(this as any, cardId); }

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

  async postVisitKeys( channelId: string, params: { visitEpoch: number; senderDeviceId: string; envelopes: Record<string, any>[] }, ): Promise<Record<string, any>> { return federationOps.postVisitKeysImpl.call(this as any, channelId, params); }

  async getVisitKeys( channelId: string, options: { deviceId: string; epoch?: number | null }, ): Promise<VisitKeyEnvelope[]> { return federationOps.getVisitKeysImpl.call(this as any, channelId, options); }

  // ------------------------------------------------------------------
  // Phase 17 Account, MFA, Recovery, Email & Devices (18 routes)
  // ------------------------------------------------------------------

  getAuthMe(): Promise<accountApi.AuthMeResponse> {
    return accountApi.getAuthMe(this._domainCtx());
  }
  deleteAccount(payload: accountApi.AccountDeleteParams): Promise<accountApi.AccountDeleteResponse> {
    return accountApi.deleteAccount(this._domainCtx(), payload);
  }
  recoveryParams(username: string): Promise<accountApi.RecoveryParamsResponse> {
    return accountApi.recoveryParams(this._domainCtx(), username);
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
  getAiCompanionStatus(): Promise<Record<string, any>> {
    return adminApi.getAiCompanionStatus(this._domainCtx());
  }
  listAiProviderModels(payload: Record<string, any>): Promise<Record<string, any>> {
    return adminApi.listAiProviderModels(this._domainCtx(), payload);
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
    allow_contact_card_dms?: boolean;
    default_federation_discoverability?: string;
    allow_nexus_domain_fallback?: boolean;
    federation_posture?: "isolated" | "peered_cards" | "constellation" | "open";
    min_constellation_domain_age_hours?: number;
    s2s_intro_pow_difficulty_bits?: number;
    s2s_intro_pow_mode?: "fixed" | "auto";
    s2s_cold_intro_origin_limit_per_hour?: number;
    s2s_cold_intro_sender_limit_per_hour?: number;
    max_pending_inbound_requests_per_origin?: number;
    spam_circuit_breaker_unique_users?: number;
    spam_circuit_breaker_cooldown_days?: number;
  }): Promise<Record<string, any>> {
    return adminApi.updateAdminFederationSettings(this._domainCtx(), payload);
  }
  listConstellationHubs(): Promise<Record<string, any>[]> {
    return adminApi.listConstellationHubs(this._domainCtx());
  }
  addConstellationHub(payload: {
    nexus_url: string;
    send_telemetry?: boolean;
    list_publicly?: boolean;
    enable_constellation_dms?: boolean;
    trust_hop1_vouchers?: boolean;
    bootstrap?: boolean;
    invite_token?: string;
  }): Promise<Record<string, any>> {
    return adminApi.addConstellationHub(this._domainCtx(), payload);
  }
  updateConstellationHub(
    hubId: string,
    payload: {
      send_telemetry?: boolean;
      list_publicly?: boolean;
      enable_constellation_dms?: boolean;
      trust_hop1_vouchers?: boolean;
      invite_token?: string;
    },
  ): Promise<Record<string, any>> {
    return adminApi.updateConstellationHub(this._domainCtx(), hubId, payload);
  }
  deleteConstellationHub(hubId: string): Promise<void> {
    return adminApi.deleteConstellationHub(this._domainCtx(), hubId);
  }
  syncConstellationHubs(): Promise<Record<string, any>> {
    return adminApi.syncConstellationHubs(this._domainCtx());
  }
  getNexusMeshStatus(nexusUrl: string): Promise<Record<string, any>> {
    return adminApi.getNexusMeshStatus(nexusUrl);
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
    payload: { rule: string; reason?: string | null; expires_in_days?: number | null },
  ): Promise<Record<string, any>> {
    return adminApi.upsertFederationDomainRule(this._domainCtx(), domain, payload);
  }
  listFederationSpamSignals(): Promise<Record<string, any>[]> {
    return adminApi.listFederationSpamSignals(this._domainCtx());
  }
  reportSpamDomainToNexus(
    domain: string,
    payload: { reason?: string; details?: string; nexus_url?: string } = {},
  ): Promise<Record<string, any>> {
    return adminApi.reportSpamDomainToNexus(this._domainCtx(), domain, payload);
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
