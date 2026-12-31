/**
 * Browser-safe domain operations extracted from `portable_client.ts` (Phase 18).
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
  type PortableClientThis,
  type RegisterParams,
} from "./portable_client_helpers.ts";


export async function registerDeviceImpl(this: PortableClientThis, payload: {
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

export async function uploadPrekeysImpl(this: PortableClientThis, payload: Record<string, any>): Promise<Record<string, any>> {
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

export async function fetchPrekeysImpl(this: PortableClientThis, userId: string): Promise<Record<string, any>> {
  const normUid = userId.trim().toLowerCase();
  if (!normUid) throw new Error("userId must be non-empty");
  const raw = await this.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/keys/prekeys/${encodeURIComponent(normUid)}`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function setChannelRetentionImpl(this: PortableClientThis, 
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

export async function putBotCommandsImpl(this: PortableClientThis, 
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

export async function startStreamImpl(this: PortableClientThis, 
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

export async function stopStreamImpl(this: PortableClientThis, channelId: string): Promise<Record<string, any>> {
  return this.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/streams/stop`,
  );
}

export async function discoverWellKnownImpl(this: PortableClientThis, 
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

export async function mintGuestPassportImpl(this: PortableClientThis, 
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

export async function exchangeGuestPassportImpl(this: PortableClientThis, 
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

export async function guestEnterChannelImpl(this: PortableClientThis, channelId: string): Promise<GuestChannelEnterResponse> {
  return this.requestJson<GuestChannelEnterResponse>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/guest/enter`,
  );
}

export async function guestLeaveChannelImpl(this: PortableClientThis, channelId: string): Promise<GuestChannelLeaveResponse> {
  return this.requestJson<GuestChannelLeaveResponse>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/guest/leave`,
  );
}

export async function getServerCardImpl(this: PortableClientThis, options: VerifyServerCardPortableOptions = {}): Promise<VerifiedServerCard> {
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

export async function getFederationDirectoryImpl(this: PortableClientThis, 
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

export async function fetchNexusDirectoryImpl(this: PortableClientThis, 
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

export async function getMediaSyncImpl(this: PortableClientThis, channelId: string): Promise<MediaSyncSnapshot> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const raw = await this.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(normCid)}/media-sync`,
  );
  return parseMediaSyncSnapshot(raw ?? {}, normCid);
}

export async function bardEnqueueImpl(this: PortableClientThis, 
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

export async function bardRemoveImpl(this: PortableClientThis, channelId: string, itemId: string): Promise<BardState> {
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

export async function bardTransportImpl(this: PortableClientThis, 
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

export async function cowatchTransportImpl(this: PortableClientThis, 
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

export async function cowatchHandoffImpl(this: PortableClientThis, 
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

export async function listTablesImpl(this: PortableClientThis, channelId: string): Promise<TableSession[]> {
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

export async function openTableImpl(this: PortableClientThis, 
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

export async function seatTableImpl(this: PortableClientThis, 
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

export async function closeTableImpl(this: PortableClientThis, channelId: string, tableId: string): Promise<TableSession> {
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

export async function postTableEnvelopeImpl(this: PortableClientThis, 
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

export async function postTableSlicesImpl(this: PortableClientThis, 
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

export async function getTableSlicesImpl(this: PortableClientThis, 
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

export async function listPortalsImpl(this: PortableClientThis, channelId: string): Promise<PortalBinding[]> {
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

export async function putAdminPortalImpl(this: PortableClientThis, 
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

export async function deleteAdminPortalImpl(this: PortableClientThis, channelId: string, portalId: string): Promise<Record<string, any>> {
  const normCid = channelId.trim().toLowerCase();
  const cleanPid = validatePortalId(portalId, "portalId");
  const raw = await this.requestJson<Record<string, any>>(
    "DELETE",
    `/api/v1/admin/channels/${encodeURIComponent(normCid)}/portals/${encodeURIComponent(cleanPid)}`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function partyGatherImpl(this: PortableClientThis, 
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

export async function partyJoinImpl(this: PortableClientThis, channelId: string, partyId: string): Promise<PartyState> {
  const raw = await this.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/join`,
    { body: { party_id: partyId.trim().toLowerCase() } },
  );
  return parsePartyState(raw ?? {});
}

export async function partyDepartImpl(this: PortableClientThis, 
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

export async function partyReturnHomeImpl(this: PortableClientThis, channelId: string, partyId?: string | null): Promise<Record<string, any>> {
  const body: Record<string, unknown> = {};
  if (partyId !== undefined && partyId !== null) body.party_id = partyId.trim().toLowerCase();
  const raw = await this.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/party/return-home`,
    { body },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function postPartyWhisperEnvelopesImpl(this: PortableClientThis, 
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

export async function getPartyWhisperEnvelopesImpl(this: PortableClientThis, 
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

export async function setReachabilityImpl(
  this: PortableClientThis,
  inboundReachability: ReachabilityTier,
  options?: { quarantineUnpeeredRequests?: boolean },
): Promise<Record<string, any>> {
  if (typeof inboundReachability !== "string" || !VALID_REACHABILITY_TIERS.has(inboundReachability)) {
    throw new Error(`Invalid inbound_reachability '${String(inboundReachability)}'`);
  }
  const body: Record<string, any> = { inbound_reachability: inboundReachability };
  if (options?.quarantineUnpeeredRequests !== undefined) {
    body.quarantine_unpeered_requests = Boolean(options.quarantineUnpeeredRequests);
  }
  const raw = await this.requestJson<Record<string, any>>("PUT", "/api/v1/users/me/reachability", {
    body,
  });
  return raw && typeof raw === "object" ? { ...raw } : { inbound_reachability: inboundReachability };
}

export async function listContactCardsImpl(this: PortableClientThis): Promise<ContactCard[]> {
  const raw = await this.requestJson<Record<string, any>[]>("GET", "/api/v1/users/me/contact-cards");
  if (!Array.isArray(raw)) throw new CampfireClientError("Invalid contact cards response");
  return raw
    .filter((r): r is Record<string, any> => Boolean(r && typeof r === "object"))
    .map((r) => parseContactCard(r));
}

export async function createContactCardImpl(this: PortableClientThis, 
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

export async function deleteContactCardImpl(this: PortableClientThis, cardId: string): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>(
    "DELETE",
    `/api/v1/users/me/contact-cards/${encodeURIComponent(cardId.trim().toLowerCase())}`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function postVisitKeysImpl(this: PortableClientThis, 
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

export async function getVisitKeysImpl(this: PortableClientThis, 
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
