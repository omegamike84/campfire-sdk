/**
 * Node domain operations extracted from `client.ts` (Phase 18).
 * Preserves 100% identical runtime behavior and public API.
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

export async function getServerCardImpl(this: any, 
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

export async function getFederationDirectoryImpl(this: any, 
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

export async function fetchNexusDirectoryImpl(this: any, 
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

export async function listChannelsImpl(this: any): Promise<Channel[]> {
  const rows = await this.request<Channel[]>("GET", "/api/v1/channels");
  return rows.map((r) => ({
    ...r,
    is_archived: Boolean(r.is_archived ?? false),
    active_bridges: Array.isArray(r.active_bridges)
      ? r.active_bridges.map(parseBridgeBadge).filter((b): b is BridgeBadge => Boolean(b))
      : [],
  }));
}

export async function createChannelImpl(this: any, options: CreateChannelOptions): Promise<Channel> {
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

export async function updateChannelImpl(this: any, channelId: string, options: UpdateChannelOptions): Promise<Channel> {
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

export async function createDmImpl(this: any, options: { peerUserId?: string; peerHandle?: string }): Promise<DmThread> {
  const body: Record<string, string> = {};
  if (options.peerUserId !== undefined) body.peer_user_id = options.peerUserId;
  if (options.peerHandle !== undefined) body.peer_handle = options.peerHandle.trim().toLowerCase();
  const r = await this.request<any>("POST", "/api/v1/dms", { body });
  return this.parseDmThread(r);
}

export async function listFriendsImpl(this: any): Promise<FriendEntry[]> {
  const rows = await this.request<any[]>("GET", "/api/v1/friends");
  return rows.map((r) => ({
    id: String(r.id),
    peer_user_id: r.peer_user_id ? String(r.peer_user_id) : null,
    peer_handle: String(r.peer_handle),
    peer_domain: String(r.peer_domain),
    status: String(r.status),
    display_name: r.display_name ?? null,
    presence: r.presence ?? null,
    intro_trust_tier: r.intro_trust_tier ? String(r.intro_trust_tier) : undefined,
    is_quarantined: Boolean(r.is_quarantined ?? false),
    issuer_nexus_id: r.issuer_nexus_id ? String(r.issuer_nexus_id) : null,
  }));
}

export async function acceptFriendRequestImpl(this: any, peerUserId: string): Promise<Record<string, unknown>> {
  return this.request<Record<string, unknown>>(
    "POST",
    `/api/v1/friends/${encodeURIComponent(peerUserId)}/accept`,
  );
}

export async function blockUserImpl(
  this: any,
  peerUserId: string,
  options?: { reportSpam?: boolean },
): Promise<Record<string, unknown>> {
  const reqOpts = options?.reportSpam ? { body: { report_spam: true } } : undefined;
  return this.request<Record<string, unknown>>(
    "POST",
    `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`,
    reqOpts,
  );
}

export async function markChannelReadImpl(this: any, 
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

export async function setChannelMuteImpl(this: any, channelId: string, muted: boolean): Promise<ReadState> {
  const r = await this.request<any>(
    "PATCH",
    `/api/v1/channels/${encodeURIComponent(channelId)}/mute`,
    { body: { muted: Boolean(muted) } },
  );
  return this.parseReadState(r);
}

export async function createGroupDmImpl(this: any, 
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

export async function addGroupDmMemberImpl(this: any, dmId: string, userId: string): Promise<DmThread> {
  const r = await this.request<any>("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/members`, {
    body: { user_id: userId },
  });
  return this.parseDmThread(r);
}

export async function removeGroupDmMemberImpl(this: any, dmId: string, userId: string): Promise<void> {
  await this.request<void>(
    "DELETE",
    `/api/v1/dms/${encodeURIComponent(dmId)}/members/${encodeURIComponent(userId)}`,
  );
}

export async function updateGroupDmNameImpl(this: any, 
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

export async function getChannelKeysImpl(this: any, channelId: string, verifyTofu = true): Promise<DeviceKey[]> {
  const evictGen = this.cacheEvictionGen;
  const rows = await this.request<any[]>("GET", `/api/v1/channels/${channelId}/keys`, {
    maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES,
  });
  return this.parseAndVerifyDeviceKeys(rows, verifyTofu, evictGen === this.cacheEvictionGen);
}

export async function getDmKeysImpl(this: any, dmId: string, verifyTofu = true): Promise<DeviceKey[]> {
  const evictGen = this.cacheEvictionGen;
  const rows = await this.request<any[]>("GET", `/api/v1/dms/${encodeURIComponent(dmId)}/keys`, {
    maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES,
  });
  return this.parseAndVerifyDeviceKeys(rows, verifyTofu, evictGen === this.cacheEvictionGen);
}

export async function wrapAndUploadCekImpl(this: any, 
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

export async function fetchAndUnwrapEnvelopesImpl(this: any, 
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
          buildCekEnvelopeSigPayload,
          buildMerkleRootSigPayload,
          verifyMerkleEnvelopeProof,
        } = await import("./scale_pq.ts");
        const { decodeMerkleRootPortable } = await import("./portable_scale.ts");
        const merkleRootBytes = decodeMerkleRootPortable(rawMerkleRoot);
        const senderSigBytes = crypto.b64Decode(String(r.sender_sig));
        const rootSigPayload = buildMerkleRootSigPayload(
          envelopeChannelId,
          Number(r.epoch),
          senderDeviceId,
          merkleRootBytes,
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
        const envSigPayload = buildCekEnvelopeSigPayload(
          envelopeChannelId,
          Number(r.epoch),
          senderDeviceId,
          String(r.recipient_device_id),
          kemCt,
          wrappedCek,
        );
        if (
          !verifyMerkleEnvelopeProof(envSigPayload, rawProof, merkleRootBytes, {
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

export async function registerImpl(this: any, params: {
    username: string;
    displayName: string;
    password: string;
    recoveryKey: string;
    recoverySalt?: Uint8Array;
    inviteCode?: string | null;
    serverPassword?: string | null;
    deviceLabel?: string;
  }): Promise<Record<string, unknown>> {
  if (!this.sigKeypair) this.sigKeypair = crypto.sigKeygen();
  if (!this.kemKeypair) this.kemKeypair = crypto.kemKeygen();
  const authSalt = randomBytes(crypto.ARGON2_SALT_LEN);
  const recSalt =
    params.recoverySalt === undefined
      ? randomBytes(crypto.ARGON2_SALT_LEN)
      : (() => {
          if (
            !(params.recoverySalt instanceof Uint8Array) ||
            params.recoverySalt.byteLength !== crypto.ARGON2_SALT_LEN
          ) {
            throw new RangeError(`recoverySalt must be ${crypto.ARGON2_SALT_LEN} bytes`);
          }
          return params.recoverySalt;
        })();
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
  return { ...data, recovery_salt_b64: crypto.b64Encode(recSalt) };
}

export async function loginImpl(this: any, params: {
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

export async function claimAccountImpl(this: any, params: {
    claimToken: string;
    password: string;
    recoveryKey: string;
    recoverySalt?: Uint8Array;
    deviceLabel?: string;
  }): Promise<Record<string, unknown>> {
  if (!this.sigKeypair) this.sigKeypair = crypto.sigKeygen();
  if (!this.kemKeypair) this.kemKeypair = crypto.kemKeygen();
  const authSalt = randomBytes(crypto.ARGON2_SALT_LEN);
  const recSalt =
    params.recoverySalt === undefined
      ? randomBytes(crypto.ARGON2_SALT_LEN)
      : (() => {
          if (
            !(params.recoverySalt instanceof Uint8Array) ||
            params.recoverySalt.byteLength !== crypto.ARGON2_SALT_LEN
          ) {
            throw new RangeError(`recoverySalt must be ${crypto.ARGON2_SALT_LEN} bytes`);
          }
          return params.recoverySalt;
        })();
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
  return { ...data, recovery_salt_b64: crypto.b64Encode(recSalt) };
}

export async function refreshSessionImpl(this: any): Promise<Record<string, unknown>> {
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

export async function logoutImpl(this: any, allDevices = false): Promise<void> {
  await this.request<void>("POST", "/api/v1/auth/logout", {
    body: { all_devices: allDevices },
  });
  this.accessToken = undefined;
  this.refreshToken = undefined;
}

export async function getMeImpl(this: any): Promise<Record<string, unknown>> {
  const data = await this.request<Record<string, any>>("GET", "/api/v1/users/me");
  if (typeof data.id === "string") {
    this.userId = data.id;
  } else if (data.user?.id) {
    this.userId = String(data.user.id);
  }
  if (typeof data.device_id === "string") this.deviceId = data.device_id;
  return data;
}

export async function listUsersImpl(this: any, 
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

export async function* iterUsersImpl(this: any, 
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

export async function getUserAvatarImpl(this: any, 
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

export async function downloadCustomEmojiBlobImpl(this: any, 
    emojiId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
  const resp = await this.requestRaw(
    "GET",
    `/api/v1/emojis/${encodeURIComponent(emojiId)}/blob`,
  );
  return readResponseBytesCapped(resp, options.maxBytes ?? 512 * 1024);
}

export async function ensureBotDeviceRegisteredImpl(this: any, 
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

export async function registerBotCommandsImpl(this: any, commands: CommandSpec[]): Promise<Record<string, unknown>> {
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

export async function sendMessageImpl(this: any, 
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

export async function importMessagesBatchImpl(this: any, 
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

export async function sendToyEventImpl(this: any, 
    channelId: string,
    toyEvent: ToyEvent,
    options: { epoch?: number; replyToId?: string | null; messageId?: string } = {},
  ): Promise<Record<string, unknown>> {
  const env = buildToyEventEnvelope(toyEvent);
  return this.sendMessage(channelId, env, options);
}

export async function editMessageImpl(this: any, 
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

export async function deleteMessageImpl(this: any, channelId: string, messageId: string): Promise<void> {
  await this.request<void>(
    "DELETE",
    `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
  );
}

export async function decryptMessagePayloadImpl(this: any, 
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

export async function listMessagesPageImpl(this: any, 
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

export async function listMessagesImpl(this: any, 
    channelId: string,
    limitOrOptions: number | ListMessagesOptions = 50,
  ): Promise<DecryptedMessage[] | MessageHistoryPage> {
  const opts: ListMessagesOptions =
    typeof limitOrOptions === "number" ? { limit: limitOrOptions } : limitOrOptions;
  const page = await this.listMessagesPage(channelId, opts);
  if (opts.paginated) return page;
  return page.messages;
}

export async function* iterMessagesImpl(this: any, 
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
