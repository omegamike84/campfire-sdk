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

export async function getDmCallImpl(this: any, dmId: string): Promise<DmCallState | null> {
  const raw = await this.request<any | null>(
    "GET",
    `/api/v1/dms/${encodeURIComponent(dmId)}/call`,
  );
  return raw ? this.parseDmCallState(raw) : null;
}

export async function ringDmCallImpl(this: any, dmId: string, callType: DmCallType = "audio"): Promise<DmCallState> {
  if (callType !== "audio" && callType !== "video") {
    throw new Error(`callType must be 'audio' or 'video', got '${String(callType)}'`);
  }
  const raw = await this.request<any>("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/call/ring`, {
    body: { call_type: callType },
  });
  return this.parseDmCallState(raw);
}

export async function acceptDmCallImpl(this: any, dmId: string, callId: string): Promise<DmCallAcceptResult> {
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

export async function declineDmCallImpl(this: any, 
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

export async function endDmCallImpl(this: any, 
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

export async function joinDmCallImpl(this: any, 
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
    const Cls = this.constructor as any;
    const hostBase = Cls.validateCrossOriginHostUrl(
      fj.host_api_base_url,
      fj.host_domain,
      {
        allowLoopbackHttp: options.allowLoopbackHttp,
        allowlistHosts: options.allowlistHosts,
      },
    );
    // Strict cross-origin isolation: fresh client with zero home credentials.
    const hostClient = new Cls(hostBase, {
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

export async function startStreamImpl(this: any, 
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

export async function stopStreamImpl(this: any, channelId: string): Promise<Record<string, unknown>> {
  return this.request<Record<string, unknown>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/streams/stop`,
  );
}

export async function uploadAttachmentImpl(this: any, 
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

export async function uploadAttachmentPreviewImpl(this: any, 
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

export async function downloadAttachmentImpl(this: any, 
    attachmentId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
  const resp = await this.requestRaw(
    "GET",
    `/api/v1/attachments/${encodeURIComponent(attachmentId)}`,
  );
  return readResponseBytesCapped(resp, options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES);
}

export async function downloadAttachmentPreviewImpl(this: any, 
    attachmentId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Buffer> {
  const resp = await this.requestRaw(
    "GET",
    `/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`,
  );
  return readResponseBytesCapped(resp, options.maxBytes ?? MAX_ATTACHMENT_PREVIEW_BYTES);
}

export async function getIceServersImpl(this: any): Promise<IceServerConfig[]> {
  const raw = await this.request<{ ice_servers?: any[] }>("GET", "/api/v1/p2p/ice-servers");
  return (raw.ice_servers ?? []).map((item) => ({
    urls: Array.isArray(item.urls) ? item.urls.map((u: unknown) => String(u)) : [],
    username: item.username !== undefined && item.username !== null ? String(item.username) : null,
    credential:
      item.credential !== undefined && item.credential !== null ? String(item.credential) : null,
  }));
}

export async function sendP2pSignalImpl(this: any, params: {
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

export async function sendP2pSignalEncryptedImpl(this: any, params: {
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

export async function decryptP2pSignalEventImpl(this: any, 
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

export async function lightSparkImpl(this: any, 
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

export async function getNotificationPreferencesImpl(this: any): Promise<NotificationPreferences> {
  const raw = await this.request<Record<string, any>>(
    "GET",
    "/api/v1/push/preferences",
  );
  return parseNotificationPreferences(raw);
}

export async function updateNotificationPreferencesImpl(this: any, prefs: {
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

export async function registerPushSubscriptionImpl(this: any, 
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

export async function deletePushSubscriptionImpl(this: any, subscriptionId: string): Promise<void> {
  await this.request<void>(
    "DELETE",
    `/api/v1/push/subscriptions/${encodeURIComponent(subscriptionId)}`,
  );
}

export async function createChannelTraceImpl(this: any, 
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

export async function uploadTraceBlobImpl(this: any, 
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

export async function downloadTraceBlobImpl(this: any, 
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

export function connectWsImpl(this: any, 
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

export function setPresenceImpl(this: any, status: PresenceStatus, ws?: WebSocket): void {
  if (!VALID_PRESENCE_STATES.has(status)) {
    throw new Error(
      `Invalid presence status '${String(status)}'; expected one of ${[...VALID_PRESENCE_STATES].sort().join(", ")}`,
    );
  }
  this.requireOpenWs(ws).send(JSON.stringify({ type: "presence", status }));
}

export function reauthWsImpl(this: any, accessToken?: string, ws?: WebSocket): void {
  const token = accessToken !== undefined ? accessToken : this.accessToken;
  if (typeof token !== "string" || !token.trim()) {
    throw new CampfireClientError("No accessToken available for WebSocket re-authentication");
  }
  this.requireOpenWs(ws).send(JSON.stringify({ type: "reauth", token }));
}

export function sendWsPostureImpl(this: any, channelId: string, posture: PresencePosture, ws?: WebSocket): void {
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

export async function enterBoothImpl(this: any, 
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

export async function leaveBoothImpl(this: any, channelId: string): Promise<BoothState> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const raw = await this.request<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(normCid)}/booths/leave`,
    { body: {} },
  );
  return parseBoothState(raw ?? {}, normCid);
}

export async function uploadBoothEnvelopesImpl(this: any, 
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

export async function getBoothEnvelopesImpl(this: any, 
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

export async function setRoomPostureImpl(this: any, 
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

export function sendActivityImpl(this: any, 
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

export async function getMediaSyncImpl(this: any, channelId: string): Promise<MediaSyncSnapshot> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const raw = await this.request<Record<string, any>>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(normCid)}/media-sync`,
  );
  return parseMediaSyncSnapshot(raw ?? {}, normCid);
}

export async function bardEnqueueImpl(this: any, 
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

export async function bardRemoveImpl(this: any, channelId: string, itemId: string): Promise<BardState> {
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

export async function bardTransportImpl(this: any, 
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

export async function cowatchTransportImpl(this: any, 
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

export async function cowatchHandoffImpl(this: any, 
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

export async function listTablesImpl(this: any, channelId: string): Promise<TableSession[]> {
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

export async function openTableImpl(this: any, 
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

export async function seatTableImpl(this: any, 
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

export async function closeTableImpl(this: any, channelId: string, tableId: string): Promise<TableSession> {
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

export async function postTableEnvelopeImpl(this: any, 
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

export async function postTableSlicesImpl(this: any, 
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

export async function getTableSlicesImpl(this: any, 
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
