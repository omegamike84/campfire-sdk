import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { chmod, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import * as crypto from "./crypto.ts";
import { parseContactCardInput } from "./constellation.ts";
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
import {
  TofuPinStore,
  createNodeCryptoProvider,
  httpToWsUrl,
  loadOrCreateDeviceIdentityAsync,
  loadOrGenerateBotKeys,
  normalizeServerPinKey,
  readResponseBytesCapped,
  readResponseTextCapped,
  validateWsUrl,
} from "./client_node_helpers.ts";
import * as nodeCryptoOps from "./client_crypto_ops.ts";
import * as nodeMessagingOps from "./client_messaging.ts";
import * as nodeFederationOps from "./client_federation.ts";
export * from "./client_node_helpers.ts";

export class CampfireClient extends CampfirePortableClient<TofuPinStore, Buffer> {
  declare readonly tofu: TofuPinStore;
  declare sigKeypair: crypto.HybridSigKeypair | undefined;
  declare kemKeypair: crypto.HybridKemKeypair | undefined;
  declare protected activeWs: WebSocket | null;

  constructor(baseUrl: string, options: CampfireClientOptions = {}) {
    const cryptoProvider = createNodeCryptoProvider();
    const nodeTofu = options.tofuStore ?? new TofuPinStore();
    const portableTofu = new PortableTofuPinStore(cryptoProvider, nodeTofu.toPortablePinStorage());
    super(baseUrl, {
      cryptoProvider,
      tofuStore: portableTofu,
      botToken: options.botToken,
      accessToken: options.accessToken,
      refreshToken: options.refreshToken,
      deviceId: options.deviceId ?? randomUUID(),
      userId: options.userId,
      sigKeypair: options.sigKeypair,
      kemKeypair: options.kemKeypair,
      fetchImpl: options.fetchImpl ?? globalThis.fetch,
      channelKeyRefreshCooldownMs: options.channelKeyRefreshCooldownMs,
      maxDeviceKeyCacheSize: options.maxDeviceKeyCacheSize,
      maxCekCacheSize: options.maxCekCacheSize,
      maxChannelFetchTsCacheSize: options.maxChannelFetchTsCacheSize,
    });
    (this as { tofu: TofuPinStore }).tofu = nodeTofu;
  }

  get isBotToken(): boolean {
    return Boolean(this.botToken?.startsWith("cfb_"));
  }

  protected override cacheDeviceKey(dk: DeviceKey): void {
    lruSet(this.deviceKeyCache, dk.device_id.toLowerCase(), dk, this.maxDeviceKeyCacheSize);
  }

  protected override getCachedDeviceKey(deviceId: string): DeviceKey | undefined {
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

  protected override async requestRaw(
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
  async getServerCard( options: crypto.VerifyServerCardOptions = {}, ): Promise<VerifiedServerCard> { return nodeCryptoOps.getServerCardImpl.call(this, options); }

  /** Fetch `GET /api/v1/federation/directory` (local auth) and verify cards. */
  async getFederationDirectory( options: { verify?: boolean; allowLoopbackHttp?: boolean; allowlistHosts?: string[]; now?: Date | number; } = {}, ): Promise<DirectoryResponse> { return nodeCryptoOps.getFederationDirectoryImpl.call(this, options); }

  /**
   * Query an opt-in Nexus directory relay without sending any home Bearer token or cookies.
   * When `verifyCards` is `false`, returned card objects carry `signature_verified: false`.
   */
  async fetchNexusDirectory( relayUrl: string, options: { q?: string; tag?: string; theme?: string; minOpenSeats?: number; limit?: number; offset?: number; verifyCards?: boolean; allowLoopbackHttp?: boolean; allowlistHosts?: string[]; now?: Date | number; fetchImpl?: typeof fetch; } = {}, ): Promise<NexusDirectoryResponse> { return nodeCryptoOps.fetchNexusDirectoryImpl.call(this, relayUrl, options); }

  async listChannels(): Promise<Channel[]> { return nodeCryptoOps.listChannelsImpl.call(this); }

  async createChannel(options: CreateChannelOptions): Promise<Channel> { return nodeCryptoOps.createChannelImpl.call(this, options); }

  async updateChannel(channelId: string, options: UpdateChannelOptions): Promise<Channel> { return nodeCryptoOps.updateChannelImpl.call(this, channelId, options); }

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
      peer_trust_tier: typeof r.peer_trust_tier === "string" ? r.peer_trust_tier : undefined,
      is_peered_domain: typeof r.is_peered_domain === "boolean" ? r.is_peered_domain : undefined,
    };
  }

  async listDms(): Promise<DmThread[]> {
    const rows = await this.request<any[]>("GET", "/api/v1/dms");
    return rows.map((r) => this.parseDmThread(r));
  }

  /** Create or fetch a 1:1 DM by local user ID or `username` / `username@domain` handle. */
  async createDm(options: { peerUserId?: string; peerHandle?: string }): Promise<DmThread> { return nodeCryptoOps.createDmImpl.call(this, options); }

  async listFriends(): Promise<FriendEntry[]> { return nodeCryptoOps.listFriendsImpl.call(this); }

  /** Send a friend request to a local `username`, `username@domain`, or `campfire://contact/...` URI. */
  async sendFriendRequest(
    handle: string,
    opts?: { introToken?: string },
  ): Promise<Record<string, unknown>> {
    const parsed = parseContactCardInput(handle);
    const intro = (opts?.introToken ?? parsed.introToken ?? "").trim();
    const body: Record<string, unknown> = { handle: parsed.handle };
    if (intro) body.intro_token = intro;
    return this.request<Record<string, unknown>>("POST", "/api/v1/friends/request", { body });
  }

  async acceptFriendRequest(peerUserId: string): Promise<Record<string, unknown>> { return nodeCryptoOps.acceptFriendRequestImpl.call(this, peerUserId); }

  /** Remove an accepted friendship or decline/cancel a pending friend request. */
  async removeFriend(peerUserId: string): Promise<void> {
    await this.request<void>("DELETE", `/api/v1/friends/${encodeURIComponent(peerUserId)}`);
  }

  /** Block a user (replaces caller's friendship row with `blocked`). */
  async blockUser(
    peerUserId: string,
    options?: { reportSpam?: boolean },
  ): Promise<Record<string, unknown>> {
    return nodeCryptoOps.blockUserImpl.call(this, peerUserId, options);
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
  async markChannelRead( channelId: string, options: { lastReadMessageId?: string | null; muted?: boolean } = {}, ): Promise<ReadState> { return nodeCryptoOps.markChannelReadImpl.call(this, channelId, options); }

  /** Toggle mute state for a regular channel or DM channel. */
  async setChannelMute(channelId: string, muted: boolean): Promise<ReadState> { return nodeCryptoOps.setChannelMuteImpl.call(this, channelId, muted); }

  async createGroupDm( memberUserIds: string[], options: { nameCiphertextB64?: string | null; nameNonceB64?: string | null } = {}, ): Promise<DmThread> { return nodeCryptoOps.createGroupDmImpl.call(this, memberUserIds, options); }

  async addGroupDmMember(dmId: string, userId: string): Promise<DmThread> { return nodeCryptoOps.addGroupDmMemberImpl.call(this, dmId, userId); }

  async removeGroupDmMember(dmId: string, userId: string): Promise<void> { return nodeCryptoOps.removeGroupDmMemberImpl.call(this, dmId, userId); }

  async updateGroupDmName( dmId: string, nameCiphertextB64: string | null, nameNonceB64: string | null, ): Promise<DmThread> { return nodeCryptoOps.updateGroupDmNameImpl.call(this, dmId, nameCiphertextB64, nameNonceB64); }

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

  async getChannelKeys(channelId: string, verifyTofu = true): Promise<DeviceKey[]> { return nodeCryptoOps.getChannelKeysImpl.call(this, channelId, verifyTofu); }

  async getDmKeys(dmId: string, verifyTofu = true): Promise<DeviceKey[]> { return nodeCryptoOps.getDmKeysImpl.call(this, dmId, verifyTofu); }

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

  async wrapAndUploadCek( channelId: string, epoch: number, cek?: Uint8Array, options: { recipients?: DeviceKey[] } = {}, ): Promise<Buffer> { return nodeCryptoOps.wrapAndUploadCekImpl.call(this, channelId, epoch, cek, options); }

  async fetchAndUnwrapEnvelopes( channelId: string, sinceEpoch?: number, verifyTofu = true, ): Promise<void> { return nodeCryptoOps.fetchAndUnwrapEnvelopesImpl.call(this, channelId, sinceEpoch, verifyTofu); }

  async loginChallenge(username: string): Promise<{
    auth_salt: string;
    recovery_salt?: string;
    kdf_params_json: Record<string, unknown>;
    [key: string]: unknown;
  }> {
    return this.request("POST", "/api/v1/auth/login-challenge", {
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

  async register(params: { username: string; displayName: string; password: string; recoveryKey: string; recoverySalt?: Uint8Array; inviteCode?: string | null; serverPassword?: string | null; deviceLabel?: string; }): Promise<Record<string, unknown>> { return nodeCryptoOps.registerImpl.call(this, params); }

  async login(params: { username: string; password: string; totpCode?: string | null; backupCode?: string | null; registerDeviceIfNew?: boolean; deviceLabel?: string; }): Promise<Record<string, unknown>> { return nodeCryptoOps.loginImpl.call(this, params); }

  async claimAccount(params: { claimToken: string; password: string; recoveryKey: string; recoverySalt?: Uint8Array; deviceLabel?: string; }): Promise<Record<string, unknown>> { return nodeCryptoOps.claimAccountImpl.call(this, params); }

  async refreshSession(): Promise<Record<string, unknown>> { return nodeCryptoOps.refreshSessionImpl.call(this); }

  async logout(allDevices = false): Promise<void> { return nodeCryptoOps.logoutImpl.call(this, allDevices); }

  async getMe(): Promise<Record<string, unknown>> { return nodeCryptoOps.getMeImpl.call(this); }

  async listUsers(options: { paginated?: false }): Promise<UserDirectoryEntry[]>;
  async listUsers(options: {
    paginated: true;
    limit?: number;
    afterId?: string | null;
  }): Promise<UserDirectoryPage>;
  async listUsers( options: { paginated?: boolean; limit?: number; afterId?: string | null } = {}, ): Promise<UserDirectoryEntry[] | UserDirectoryPage> { return nodeCryptoOps.listUsersImpl.call(this, options); }

  async *iterUsers( options: { pageSize?: number; maxUsers?: number } = {}, ): AsyncGenerator<UserDirectoryEntry> { yield* nodeCryptoOps.iterUsersImpl.call(this, options); }

  async getUserAvatar( userId: string, options: { ifNoneMatch?: string | null; maxBytes?: number } = {}, ): Promise<AvatarResult> { return nodeCryptoOps.getUserAvatarImpl.call(this, userId, options); }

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

  async downloadCustomEmojiBlob( emojiId: string, options: { maxBytes?: number } = {}, ): Promise<Buffer> { return nodeCryptoOps.downloadCustomEmojiBlobImpl.call(this, emojiId, options); }

  async ensureBotDeviceRegistered( deviceId?: string, deviceLabel = "campfire-bot", labelKey?: Uint8Array, ): Promise<Record<string, unknown>> { return nodeCryptoOps.ensureBotDeviceRegisteredImpl.call(this, deviceId, deviceLabel, labelKey); }

  async registerBotCommands(commands: CommandSpec[]): Promise<Record<string, unknown>> { return nodeCryptoOps.registerBotCommandsImpl.call(this, commands); }

  async sendMessage( channelId: string, content: string | Embed | MessageEnvelope, options: { epoch?: number; replyToId?: string | null; messageId?: string; bridgedAuthor?: BridgedAuthor | null; attachments?: Record<string, unknown>[] | null; deniable?: boolean; pad?: boolean; } = {}, ): Promise<Record<string, unknown>> { return nodeCryptoOps.sendMessageImpl.call(this, channelId, content, options); }

  async importMessagesBatch( channelId: string, options: { epoch: number; items: ImportMessageItem[]; cek?: Uint8Array }, ): Promise<ImportBatchResponse> { return nodeCryptoOps.importMessagesBatchImpl.call(this, channelId, options); }

  async sendToyEvent( channelId: string, toyEvent: ToyEvent, options: { epoch?: number; replyToId?: string | null; messageId?: string } = {}, ): Promise<Record<string, unknown>> { return nodeCryptoOps.sendToyEventImpl.call(this, channelId, toyEvent, options); }

  async editMessage( channelId: string, messageId: string, content: string | Embed | MessageEnvelope, epochOrOptions?: number | { epoch?: number; deniable?: boolean; pad?: boolean }, ): Promise<Record<string, unknown>> { return nodeCryptoOps.editMessageImpl.call(this, channelId, messageId, content, epochOrOptions); }

  async deleteMessage(channelId: string, messageId: string): Promise<void> { return nodeCryptoOps.deleteMessageImpl.call(this, channelId, messageId); }

  async decryptMessagePayload( row: Record<string, any>, options: { requireValidSignature?: boolean; allowDeniable1to1?: boolean; channelIsArchived?: boolean; activeBridges?: readonly BridgeBadge[]; knownCampfireHandles?: Iterable<string>; localHomeDomain?: string | null; } = {}, ): Promise<DecryptedMessage> { return nodeCryptoOps.decryptMessagePayloadImpl.call(this, row, options); }

  async listMessagesPage( channelId: string, options: ListMessagesOptions = {}, ): Promise<MessageHistoryPage> { return nodeCryptoOps.listMessagesPageImpl.call(this, channelId, options); }

  async listMessages(
    channelId: string,
    options: ListMessagesOptions & { paginated: true },
  ): Promise<MessageHistoryPage>;
  async listMessages(
    channelId: string,
    limitOrOptions?: number | (ListMessagesOptions & { paginated?: false }),
  ): Promise<DecryptedMessage[]>;
  async listMessages( channelId: string, limitOrOptions: number | ListMessagesOptions = 50, ): Promise<DecryptedMessage[] | MessageHistoryPage> { return nodeCryptoOps.listMessagesImpl.call(this, channelId, limitOrOptions); }

  async *iterMessages( channelId: string, options: { pageSize?: number; maxMessages?: number; requireValidSignature?: boolean; skipUndecryptable?: boolean; autoFetchEnvelopes?: boolean; channelIsArchived?: boolean; activeBridges?: readonly BridgeBadge[]; knownCampfireHandles?: Iterable<string>; localHomeDomain?: string | null; } = {}, ): AsyncGenerator<DecryptedMessage> { yield* nodeCryptoOps.iterMessagesImpl.call(this, channelId, options); }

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

  async getDmCall(dmId: string): Promise<DmCallState | null> { return nodeMessagingOps.getDmCallImpl.call(this, dmId); }

  async ringDmCall(dmId: string, callType: DmCallType = "audio"): Promise<DmCallState> { return nodeMessagingOps.ringDmCallImpl.call(this, dmId, callType); }

  async acceptDmCall(dmId: string, callId: string): Promise<DmCallAcceptResult> { return nodeMessagingOps.acceptDmCallImpl.call(this, dmId, callId); }

  async declineDmCall( dmId: string, callId: string, options: { reason?: string } = {}, ): Promise<DmCallActionResult> { return nodeMessagingOps.declineDmCallImpl.call(this, dmId, callId, options); }

  async endDmCall( dmId: string, options: { callId?: string } = {}, ): Promise<DmCallActionResult> { return nodeMessagingOps.endDmCallImpl.call(this, dmId, options); }

  async joinDmCall( dmId: string, options: { epoch?: number; cek?: Uint8Array; federatedJoin?: FederatedCallJoinInfo | null; allowLoopbackHttp?: boolean; allowlistHosts?: string[]; hostFetchImpl?: typeof fetch; } = {}, ): Promise<DmCallJoinResult> { return nodeMessagingOps.joinDmCallImpl.call(this, dmId, options); }

  async startStream( channelId: string, options: { streamType?: string; preset?: string; hasAudio?: boolean; surfaceId?: string; } = {}, ): Promise<Record<string, unknown>> { return nodeMessagingOps.startStreamImpl.call(this, channelId, options); }

  async stopStream(channelId: string): Promise<Record<string, unknown>> { return nodeMessagingOps.stopStreamImpl.call(this, channelId); }

  async uploadAttachment( channelId: string, encryptedBlob: Uint8Array, options: { attachmentId?: string } = {}, ): Promise<Record<string, unknown>> { return nodeMessagingOps.uploadAttachmentImpl.call(this, channelId, encryptedBlob, options); }

  async uploadAttachmentPreview( attachmentId: string, encryptedPreview: Uint8Array, ): Promise<Record<string, unknown>> { return nodeMessagingOps.uploadAttachmentPreviewImpl.call(this, attachmentId, encryptedPreview); }

  async downloadAttachment( attachmentId: string, options: { maxBytes?: number } = {}, ): Promise<Buffer> { return nodeMessagingOps.downloadAttachmentImpl.call(this, attachmentId, options); }

  async downloadAttachmentPreview( attachmentId: string, options: { maxBytes?: number } = {}, ): Promise<Buffer> { return nodeMessagingOps.downloadAttachmentPreviewImpl.call(this, attachmentId, options); }

  async getIceServers(): Promise<IceServerConfig[]> { return nodeMessagingOps.getIceServersImpl.call(this); }

  async sendP2pSignal(params: { dmId: string; transferId: string; targetUserId: string; signalType: string; epoch: number; senderDeviceId: string; nonce: string; ciphertext: string; senderSig: string; targetDeviceId?: string | null; }): Promise<Record<string, unknown>> { return nodeMessagingOps.sendP2pSignalImpl.call(this, params); }

  async sendP2pSignalEncrypted(params: { dmId: string; transferId: string; targetUserId: string; signalType: string; epoch: number; payload: Uint8Array | Record<string, unknown>; targetDeviceId?: string | null; cek?: Uint8Array; senderDeviceId?: string; senderUserId?: string; senderIkSigPriv?: Uint8Array; nonce?: Uint8Array; }): Promise<Record<string, unknown>> { return nodeMessagingOps.sendP2pSignalEncryptedImpl.call(this, params); }

  async decryptP2pSignalEvent( eventPayload: Record<string, any>, options: { cek?: Uint8Array; senderIkSigPub?: Uint8Array; verifyTofu?: boolean; } = {}, ): Promise<Buffer> { return nodeMessagingOps.decryptP2pSignalEventImpl.call(this, eventPayload, options); }

  // ------------------------------------------------------------------
  // Phase 10 Wave 2: Hearth Rituals & Push Wakeup
  // ------------------------------------------------------------------

  async getHearthStatus(): Promise<HearthStatus> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/hearth/status");
    return parseHearthStatus(raw);
  }

  async lightSpark( channelId: string, options: { ttlMinutes?: number; sparkId?: string; epoch?: number; noteNonce?: string; noteCiphertext?: string; senderSig?: string; senderDeviceId?: string; } = {}, ): Promise<HearthSpark> { return nodeMessagingOps.lightSparkImpl.call(this, channelId, options); }

  async extinguishSpark(): Promise<void> {
    await this.request<void>("DELETE", "/api/v1/sparks/me");
  }

  async getVapidPublicKey(): Promise<string | null> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/push/vapid-public-key");
    const key = raw.public_key_b64url ?? raw.vapid_public_key ?? raw.public_key;
    return key !== null && key !== undefined && String(key).length > 0 ? String(key) : null;
  }

  async getNotificationPreferences(): Promise<NotificationPreferences> { return nodeMessagingOps.getNotificationPreferencesImpl.call(this); }

  async updateNotificationPreferences(prefs: { pushEnabled?: boolean; notifySparks?: boolean; notifyCampfireLit?: boolean; notifyDmMessages?: boolean; notifyDmCalls?: boolean; campfireLitThreshold?: number; quietHoursEnabled?: boolean; quietHoursStartMin?: number; quietHoursEndMin?: number; sparksEnabled?: boolean; campfireLitEnabled?: boolean; quietHoursStart?: string | null; quietHoursEnd?: string | null; timezone?: string; }): Promise<NotificationPreferences> { return nodeMessagingOps.updateNotificationPreferencesImpl.call(this, prefs); }

  async listPushSubscriptions(): Promise<PushSubscription[]> {
    const rows = await this.request<Record<string, any>[]>("GET", "/api/v1/push/subscriptions");
    return rows.map(parsePushSubscription);
  }

  async registerPushSubscription( endpoint: string, options: { transport?: PushTransport; p256dh?: string | null; auth?: string | null; deviceId?: string | null; } = {}, ): Promise<PushSubscription> { return nodeMessagingOps.registerPushSubscriptionImpl.call(this, endpoint, options); }

  async deletePushSubscription(subscriptionId: string): Promise<void> { return nodeMessagingOps.deletePushSubscriptionImpl.call(this, subscriptionId); }

  // ------------------------------------------------------------------
  // Phase 10 Wave 3: Async Hearth Traces & Ember Warmth
  // ------------------------------------------------------------------

  async listChannelTraces(channelId: string): Promise<ChannelTracesResponse> {
    const cid = encodeURIComponent(channelId);
    const raw = await this.request<Record<string, any>>("GET", `/api/v1/channels/${cid}/traces`);
    return parseChannelTracesResponse(raw);
  }

  async createChannelTrace( channelId: string, params: { traceId: string; surfaceId: string; traceKind: TraceKind; epoch: number; metaNonce: string; metaCiphertext: string; senderSig: string; expectedBlobBytes?: number; ttlHours?: number; senderDeviceId?: string | null; }, ): Promise<HearthTrace> { return nodeMessagingOps.createChannelTraceImpl.call(this, channelId, params); }

  async uploadTraceBlob( channelId: string, traceId: string, blobCiphertext: Uint8Array, ): Promise<Record<string, unknown>> { return nodeMessagingOps.uploadTraceBlobImpl.call(this, channelId, traceId, blobCiphertext); }

  async downloadTraceBlob( channelId: string, traceId: string, options: { maxBytes?: number } = {}, ): Promise<Buffer> { return nodeMessagingOps.downloadTraceBlobImpl.call(this, channelId, traceId, options); }

  async deleteChannelTrace(channelId: string, traceId: string): Promise<void> {
    const cid = encodeURIComponent(channelId);
    const tid = encodeURIComponent(traceId);
    await this.request<void>("DELETE", `/api/v1/channels/${cid}/traces/${tid}`);
  }

  /** Connect to `WSS /api/v1/ws` using strict first-frame auth (never query-string). */
  connectWs( onEvent: (event: Record<string, any>) => void | Promise<void>, options: { wsUrl?: string; onClose?: () => void } = {}, ): WebSocket { return nodeMessagingOps.connectWsImpl.call(this, onEvent, options); }

  private requireOpenWs(ws?: WebSocket): WebSocket {
    const target = ws ?? this.activeWs;
    if (!target || target.readyState !== WebSocket.OPEN) {
      throw new CampfireClientError("No open WebSocket connection");
    }
    return target;
  }

  /** Send an outbound `presence` control frame on an open WebSocket. */
  setPresence(status: PresenceStatus, ws?: WebSocket): void { return nodeMessagingOps.setPresenceImpl.call(this, status, ws); }

  /** Send a `reauth` control frame on an open WebSocket with a fresh access JWT. */
  reauthWs(accessToken?: string, ws?: WebSocket): void { return nodeMessagingOps.reauthWsImpl.call(this, accessToken, ws); }

  /** Send a `ping` control frame on an open WebSocket. */
  sendWsPing(ws?: WebSocket): void {
    this.requireOpenWs(ws).send(JSON.stringify({ type: "ping" }));
  }

  /** Send a `set_posture` control frame on an open WebSocket. */
  sendWsPosture(channelId: string, posture: PresencePosture, ws?: WebSocket): void { return nodeMessagingOps.sendWsPostureImpl.call(this, channelId, posture, ws); }

  // ------------------------------------------------------------------
  // Phase 11 Wave 1: Spatial Booths & Graduated Presence Postures
  // ------------------------------------------------------------------

  async enterBooth( channelId: string, boothId: string, options: { position?: readonly [number, number, number] } = {}, ): Promise<BoothState> { return nodeMessagingOps.enterBoothImpl.call(this, channelId, boothId, options); }

  async leaveBooth(channelId: string): Promise<BoothState> { return nodeMessagingOps.leaveBoothImpl.call(this, channelId); }

  async uploadBoothEnvelopes( channelId: string, boothId: string, boothEpoch: number, envelopes: ReadonlyArray< Pick< BoothKeyEnvelope, "recipient_device_id" | "kem_ciphertext" | "wrapped_booth_key" | "sender_sig" > >, options: { senderDeviceId?: string } = {}, ): Promise<Record<string, any>> { return nodeMessagingOps.uploadBoothEnvelopesImpl.call(this, channelId, boothId, boothEpoch, envelopes, options); }

  async getBoothEnvelopes( channelId: string, boothId: string, options: { epoch: number; deviceId?: string }, ): Promise<BoothKeyEnvelope[]> { return nodeMessagingOps.getBoothEnvelopesImpl.call(this, channelId, boothId, options); }

  async setRoomPosture( channelId: string, posture: PresencePosture, ): Promise<Record<string, any>> { return nodeMessagingOps.setRoomPostureImpl.call(this, channelId, posture); }

  // ------------------------------------------------------------------
  // Phase 12 Wave 1: Media Sync (Bard & Co-Watch) and Activity Presence
  // ------------------------------------------------------------------

  /** Send a `set_activity` control frame on an open WebSocket. */
  sendActivity( activity: ActivityStatus | null, visibility: ActivityVisibility = "friends_only", ws?: WebSocket, ): void { return nodeMessagingOps.sendActivityImpl.call(this, activity, visibility, ws); }

  /** Clear the user's rich activity status via WebSocket `set_activity`. */
  clearActivity(ws?: WebSocket): void {
    this.sendActivity(null, "friends_only", ws);
  }

  async getMediaSync(channelId: string): Promise<MediaSyncSnapshot> { return nodeMessagingOps.getMediaSyncImpl.call(this, channelId); }

  async bardEnqueue( channelId: string, sourceKind: BardSourceKind, options: { jukeboxTrackId?: string | null; titleCiphertext?: string | null; durationMs?: number; } = {}, ): Promise<BardState> { return nodeMessagingOps.bardEnqueueImpl.call(this, channelId, sourceKind, options); }

  async bardRemove(channelId: string, itemId: string): Promise<BardState> { return nodeMessagingOps.bardRemoveImpl.call(this, channelId, itemId); }

  async bardTransport( channelId: string, action: BardTransportAction, options: { positionMs?: number | null; queueIndex?: number | null; } = {}, ): Promise<BardState> { return nodeMessagingOps.bardTransportImpl.call(this, channelId, action, options); }

  async cowatchTransport( channelId: string, action: CoWatchTransportAction, options: { surfaceId?: string; positionMs?: number | null; playbackRate?: number | null; requestedBitrateKbps?: number | null; } = {}, ): Promise<CoWatchState> { return nodeMessagingOps.cowatchTransportImpl.call(this, channelId, action, options); }

  async cowatchHandoff( channelId: string, action: CoWatchHandoffAction, options: { targetUserId?: string | null } = {}, ): Promise<CoWatchState> { return nodeMessagingOps.cowatchHandoffImpl.call(this, channelId, action, options); }

  // ------------------------------------------------------------------
  // Phase 13: Tabletop OS (.cfcart) Sessions, Envelopes & Private Slices
  // ------------------------------------------------------------------

  async listTables(channelId: string): Promise<TableSession[]> { return nodeMessagingOps.listTablesImpl.call(this, channelId); }

  async openTable( channelId: string, tableId: string, cartridgeId: string, cartridgeSha384: string, maxSeats = 4, ): Promise<TableSession> { return nodeMessagingOps.openTableImpl.call(this, channelId, tableId, cartridgeId, cartridgeSha384, maxSeats); }

  async seatTable( channelId: string, tableId: string, action: TableSeatAction, seatIndex?: number | null, ): Promise<TableSession> { return nodeMessagingOps.seatTableImpl.call(this, channelId, tableId, action, seatIndex); }

  async closeTable(channelId: string, tableId: string): Promise<TableSession> { return nodeMessagingOps.closeTableImpl.call(this, channelId, tableId); }

  async postTableEnvelope( channelId: string, tableId: string, params: { tableEpoch: number; seq: number; envelopeKind: TableEnvelopeKind; senderDeviceId: string; nonceB64: string; ciphertextB64: string; senderSigB64: string; }, ): Promise<TableStateEnvelope> { return nodeMessagingOps.postTableEnvelopeImpl.call(this, channelId, tableId, params); }

  async postTableSlices( channelId: string, tableId: string, params: { tableEpoch: number; seatIndex: number; senderDeviceId: string; envelopes: TableSliceEnvelopeItem[]; }, ): Promise<UploadTableSlicesResponse> { return nodeMessagingOps.postTableSlicesImpl.call(this, channelId, tableId, params); }

  async getTableSlices( channelId: string, tableId: string, epoch?: number | null, deviceId?: string | null, ): Promise<TablePrivateSlice[]> { return nodeMessagingOps.getTableSlicesImpl.call(this, channelId, tableId, epoch, deviceId); }

  // ------------------------------------------------------------------
  // Phase 14: Diegetic Portals, Travel Parties, Contact Cards & Visit Keys
  // ------------------------------------------------------------------

  async listPortals(channelId: string): Promise<PortalBinding[]> { return nodeFederationOps.listPortalsImpl.call(this, channelId); }

  async putAdminPortal( channelId: string, portalId: string, options: { targetDomain: string; targetChannelId?: string | null; displayLabel?: string; }, ): Promise<PortalBinding> { return nodeFederationOps.putAdminPortalImpl.call(this, channelId, portalId, options); }

  async deleteAdminPortal(channelId: string, portalId: string): Promise<Record<string, any>> { return nodeFederationOps.deleteAdminPortalImpl.call(this, channelId, portalId); }

  async partyGather( channelId: string, options: { targetDomain?: string; targetChannelId?: string | null; } = {}, ): Promise<PartyState> { return nodeFederationOps.partyGatherImpl.call(this, channelId, options); }

  async partyJoin(channelId: string, partyId: string): Promise<PartyState> { return nodeFederationOps.partyJoinImpl.call(this, channelId, partyId); }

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

  async partyDepart( channelId: string, partyId: string, options: { targetDomain: string; targetChannelId: string; ttlSeconds?: number; }, ): Promise<Record<string, any>> { return nodeFederationOps.partyDepartImpl.call(this, channelId, partyId, options); }

  async partyReturnHome( channelId: string, partyId?: string | null, ): Promise<Record<string, any>> { return nodeFederationOps.partyReturnHomeImpl.call(this, channelId, partyId); }

  async postPartyWhisperEnvelopes( channelId: string, partyId: string, params: { partyEpoch: number; senderDeviceId: string; envelopes: Record<string, any>[]; }, ): Promise<Record<string, any>> { return nodeFederationOps.postPartyWhisperEnvelopesImpl.call(this, channelId, partyId, params); }

  async getPartyWhisperEnvelopes( channelId: string, partyId: string, options: { deviceId: string; epoch?: number | null }, ): Promise<PartyWhisperEnvelope[]> { return nodeFederationOps.getPartyWhisperEnvelopesImpl.call(this, channelId, partyId, options); }

  async setReachability(
    inboundReachability: ReachabilityTier,
    options?: { quarantineUnpeeredRequests?: boolean },
  ): Promise<Record<string, any>> {
    return nodeFederationOps.setReachabilityImpl.call(this, inboundReachability, options);
  }

  async listContactCards(): Promise<ContactCard[]> { return nodeFederationOps.listContactCardsImpl.call(this); }

  async createContactCard( options: { label?: string; maxUses?: number; expiresInHours?: number | null; } = {}, ): Promise<ContactCard> { return nodeFederationOps.createContactCardImpl.call(this, options); }

  async deleteContactCard(cardId: string): Promise<Record<string, any>> { return nodeFederationOps.deleteContactCardImpl.call(this, cardId); }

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

  async postVisitKeys( channelId: string, params: { visitEpoch: number; senderDeviceId: string; envelopes: Record<string, any>[]; }, ): Promise<Record<string, any>> { return nodeFederationOps.postVisitKeysImpl.call(this, channelId, params); }

  async getVisitKeys( channelId: string, options: { deviceId: string; epoch?: number | null }, ): Promise<VisitKeyEnvelope[]> { return nodeFederationOps.getVisitKeysImpl.call(this, channelId, options); }

  // ------------------------------------------------------------------
  // Phase 14.5 — PQXDH Prekeys & Disappearing Retention Policies
  // ------------------------------------------------------------------

  async uploadPrekeys(payload: Record<string, any>): Promise<Record<string, any>> { return nodeFederationOps.uploadPrekeysImpl.call(this, payload); }

  async getMyPrekeyCount(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/keys/prekeys/me/count");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async claimUserPrekeys(userId: string): Promise<Record<string, any>> { return nodeFederationOps.claimUserPrekeysImpl.call(this, userId); }

  async setChannelRetention( channelId: string, disappearingTtlSeconds: number | null, ): Promise<Record<string, any>> { return nodeFederationOps.setChannelRetentionImpl.call(this, channelId, disappearingTtlSeconds); }

  async setDmRetention( dmId: string, disappearingTtlSeconds: number | null, retentionMode?: "archive" | "disappearing" | "delete_on_delivery", ): Promise<Record<string, any>> { return nodeFederationOps.setDmRetentionImpl.call(this, dmId, disappearingTtlSeconds, retentionMode); }

  async ackDmMessages( dmId: string, messageIds: string[], deviceId?: string, ): Promise<Record<string, any>> { return nodeFederationOps.ackDmMessagesImpl.call(this, dmId, messageIds, deviceId); }

  // ------------------------------------------------------------------
  // Phase 15 — Immortal Communities & Hearth Keepers
  // ------------------------------------------------------------------

  async getCommunityRoot(): Promise<Record<string, any>> { return nodeFederationOps.getCommunityRootImpl.call(this); }

  // ------------------------------------------------------------------
  // Phase 16.6 — Live SPQR Ratchet, TreeKEM Sync & Migration Auto-Follow
  // ------------------------------------------------------------------

  setDmRatchet(channelId: string, ratchet: any): void {
    this.dmRatchets.set(channelId.trim().toLowerCase(), ratchet);
  }

  getDmRatchet(channelId: string): any | undefined {
    return this.dmRatchets.get(channelId.trim().toLowerCase());
  }

  clearDmRatchet(channelId: string): void { return nodeFederationOps.clearDmRatchetImpl.call(this, channelId); }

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

  async syncChannelTreekem(channelId: string, sinceEpoch?: number): Promise<number> { return nodeFederationOps.syncChannelTreekemImpl.call(this, channelId, sinceEpoch); }

  pinCommunityRoot(root: Record<string, any>): void { return nodeFederationOps.pinCommunityRootImpl.call(this, root); }

  verifyAndApplyDomainMigration( eventOrCert: Record<string, any>, options: { allowLoopbackHttp?: boolean; allowlistHttpHosts?: string[] } = {}, ) { return nodeFederationOps.verifyAndApplyDomainMigrationImpl.call(this, eventOrCert, options); }

  async updateCommunityQuorum(payload: Record<string, any>): Promise<Record<string, any>> { return nodeFederationOps.updateCommunityQuorumImpl.call(this, payload); }

  async publishMigrationCert(cert: Record<string, any>): Promise<Record<string, any>> { return nodeFederationOps.publishMigrationCertImpl.call(this, cert); }

  async registerKeeper(payload: Record<string, any>): Promise<Record<string, any>> { return nodeFederationOps.registerKeeperImpl.call(this, payload); }

  async getKeeperStatus(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("GET", "/api/v1/keeper/status");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async unregisterKeeper(): Promise<Record<string, any>> {
    const raw = await this.request<Record<string, any>>("DELETE", "/api/v1/keeper/register");
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async triggerKeeperSnapshot(payload: Record<string, any> = {}): Promise<Record<string, any>> { return nodeFederationOps.triggerKeeperSnapshotImpl.call(this, payload); }

  async getKeeperLog(options: { sinceSeq?: number; limit?: number } = {}): Promise<Record<string, any>> { return nodeFederationOps.getKeeperLogImpl.call(this, options); }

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

  async repitchCommunity(bundle: Record<string, any>): Promise<Record<string, any>> { return nodeFederationOps.repitchCommunityImpl.call(this, bundle); }

  // ------------------------------------------------------------------
  // Phase 16 Wave 16.1 — Merkle-Batch Envelopes & PQ-TreeKEM Endpoints
  // ------------------------------------------------------------------

  async uploadEnvelopesMerkle( channelId: string, epoch: number, senderDeviceId: string, envelopes: Record<string, any>[], merkleRoot: Uint8Array | string, batchSig: Uint8Array | string, leafCount: number, ): Promise<Record<string, any>> { return nodeFederationOps.uploadEnvelopesMerkleImpl.call(this, channelId, epoch, senderDeviceId, envelopes, merkleRoot, batchSig, leafCount); }

  async getChannelTreekemState(channelId: string): Promise<Record<string, any>> { return nodeFederationOps.getChannelTreekemStateImpl.call(this, channelId); }

  async commitChannelTreekem( channelId: string, commitPayload: Record<string, any>, ): Promise<Record<string, any>> { return nodeFederationOps.commitChannelTreekemImpl.call(this, channelId, commitPayload); }

  async listChannelTreekemCommits( channelId: string, sinceEpoch = 1, ): Promise<Record<string, any>> { return nodeFederationOps.listChannelTreekemCommitsImpl.call(this, channelId, sinceEpoch); }
}
