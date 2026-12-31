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

export async function listPortalsImpl(this: any, channelId: string): Promise<PortalBinding[]> {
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

export async function putAdminPortalImpl(this: any, 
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

export async function deleteAdminPortalImpl(this: any, channelId: string, portalId: string): Promise<Record<string, any>> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const cleanPid = validatePortalId(portalId, "portalId");
  const raw = await this.request<Record<string, any>>(
    "DELETE",
    `/api/v1/admin/channels/${encodeURIComponent(normCid)}/portals/${encodeURIComponent(cleanPid)}`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function partyGatherImpl(this: any, 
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

export async function partyJoinImpl(this: any, channelId: string, partyId: string): Promise<PartyState> {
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

export async function partyDepartImpl(this: any, 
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

export async function partyReturnHomeImpl(this: any, 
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

export async function postPartyWhisperEnvelopesImpl(this: any, 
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

export async function getPartyWhisperEnvelopesImpl(this: any, 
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

export async function setReachabilityImpl(
  this: any,
  inboundReachability: ReachabilityTier,
  options?: { quarantineUnpeeredRequests?: boolean },
): Promise<Record<string, any>> {
  if (typeof inboundReachability !== "string" || !VALID_REACHABILITY_TIERS.has(inboundReachability)) {
    throw new Error(
      `Invalid inbound_reachability '${String(inboundReachability)}'; expected one of ${[...VALID_REACHABILITY_TIERS].sort().join(", ")}`,
    );
  }
  const body: Record<string, any> = { inbound_reachability: inboundReachability };
  if (options?.quarantineUnpeeredRequests !== undefined) {
    body.quarantine_unpeered_requests = Boolean(options.quarantineUnpeeredRequests);
  }
  const raw = await this.request<Record<string, any>>(
    "PUT",
    "/api/v1/users/me/reachability",
    { body },
  );
  return raw && typeof raw === "object"
    ? { ...raw }
    : { inbound_reachability: inboundReachability };
}

export async function listContactCardsImpl(this: any): Promise<ContactCard[]> {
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

export async function createContactCardImpl(this: any, 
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

export async function deleteContactCardImpl(this: any, cardId: string): Promise<Record<string, any>> {
  const normId = cardId.trim().toLowerCase();
  if (!normId) throw new Error("cardId must be non-empty");
  const raw = await this.request<Record<string, any>>(
    "DELETE",
    `/api/v1/users/me/contact-cards/${encodeURIComponent(normId)}`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function postVisitKeysImpl(this: any, 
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

export async function getVisitKeysImpl(this: any, 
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

export async function uploadPrekeysImpl(this: any, payload: Record<string, any>): Promise<Record<string, any>> {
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

export async function claimUserPrekeysImpl(this: any, userId: string): Promise<Record<string, any>> {
  const normUid = userId.trim().toLowerCase();
  if (!normUid) throw new Error("userId must be non-empty");
  const raw = await this.request<Record<string, any>>(
    "GET",
    `/api/v1/keys/prekeys/${encodeURIComponent(normUid)}`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function setChannelRetentionImpl(this: any, 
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

export async function setDmRetentionImpl(this: any, 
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

export async function ackDmMessagesImpl(this: any, 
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

export async function getCommunityRootImpl(this: any): Promise<Record<string, any>> {
  const raw = await this.request<Record<string, any>>("GET", "/api/v1/community/root", {
    auth: false,
  });
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export function clearDmRatchetImpl(this: any, channelId: string): void {
  const key = channelId.trim().toLowerCase();
  const r = this.dmRatchets.get(key);
  if (r && typeof r.wipe === "function") r.wipe();
  this.dmRatchets.delete(key);
}

export async function syncChannelTreekemImpl(this: any, channelId: string, sinceEpoch?: number): Promise<number> {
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

export function pinCommunityRootImpl(this: any, root: Record<string, any>): void {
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

export function verifyAndApplyDomainMigrationImpl(this: any, 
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

export async function updateCommunityQuorumImpl(this: any, payload: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.request<Record<string, any>>(
    "PUT",
    "/api/v1/admin/community/quorum",
    { body: { ...payload } },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function publishMigrationCertImpl(this: any, cert: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.request<Record<string, any>>(
    "POST",
    "/api/v1/admin/community/migration-cert",
    { body: { cert: { ...cert } } },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function registerKeeperImpl(this: any, payload: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.request<Record<string, any>>("POST", "/api/v1/keeper/register", {
    body: { ...payload },
  });
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function triggerKeeperSnapshotImpl(this: any, payload: Record<string, any> = {}): Promise<Record<string, any>> {
  const raw = await this.request<Record<string, any>>("POST", "/api/v1/keeper/snapshot", {
    body: { ...payload },
  });
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function getKeeperLogImpl(this: any, options: { sinceSeq?: number; limit?: number } = {}): Promise<Record<string, any>> {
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

export async function repitchCommunityImpl(this: any, bundle: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.request<Record<string, any>>(
    "POST",
    "/api/v1/admin/community/repitch",
    { body: { ...bundle } },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function uploadEnvelopesMerkleImpl(this: any, 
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

export async function getChannelTreekemStateImpl(this: any, channelId: string): Promise<Record<string, any>> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const raw = await this.request<Record<string, any>>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function commitChannelTreekemImpl(this: any, 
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

export async function listChannelTreekemCommitsImpl(this: any, 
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
