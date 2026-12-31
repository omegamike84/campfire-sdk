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


export async function listChannelsImpl(this: PortableClientThis): Promise<Channel[]> {
  const rows = await this.requestJson<Channel[]>("GET", "/api/v1/channels");
  return rows.map((r) => ({
    ...r,
    is_archived: Boolean(r.is_archived ?? false),
    active_bridges: Array.isArray(r.active_bridges)
      ? r.active_bridges.map(parseBridgeBadge).filter((b): b is BridgeBadge => Boolean(b))
      : [],
  }));
}

export async function createChannelImpl(this: PortableClientThis, options: CreateChannelOptions): Promise<Channel> {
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

export async function updateChannelImpl(this: PortableClientThis, channelId: string, options: UpdateChannelOptions): Promise<Channel> {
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

export async function markChannelReadImpl(this: PortableClientThis, 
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

export async function setChannelMuteImpl(this: PortableClientThis, channelId: string, muted: boolean): Promise<ReadState> {
  return this.parseReadState(
    await this.requestJson("PATCH", `/api/v1/channels/${encodeURIComponent(channelId)}/mute`, {
      body: { muted: Boolean(muted) },
    }),
  );
}

export async function listFriendsImpl(this: PortableClientThis): Promise<FriendEntry[]> {
  const rows = await this.requestJson<any[]>("GET", "/api/v1/friends");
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

export async function unblockUserImpl(this: PortableClientThis, peerUserId: string): Promise<void> {
  await this.requestJson<void>(
    "DELETE",
    `/api/v1/friends/${encodeURIComponent(peerUserId)}/block`,
  );
}

export async function createDmImpl(this: PortableClientThis, options: { peerUserId?: string; peerHandle?: string }): Promise<DmThread> {
  const body: Record<string, string> = {};
  if (options.peerUserId) body.peer_user_id = options.peerUserId;
  if (options.peerHandle) body.peer_handle = options.peerHandle.trim().toLowerCase();
  return this.parseDmThread(await this.requestJson("POST", "/api/v1/dms", { body }));
}

export async function createGroupDmImpl(this: PortableClientThis, 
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

export async function addGroupDmMemberImpl(this: PortableClientThis, dmId: string, userId: string): Promise<DmThread> {
  return this.parseDmThread(
    await this.requestJson("POST", `/api/v1/dms/${encodeURIComponent(dmId)}/members`, {
      body: { user_id: userId },
    }),
  );
}

export async function removeGroupDmMemberImpl(this: PortableClientThis, dmId: string, userId: string): Promise<void> {
  await this.requestJson<void>(
    "DELETE",
    `/api/v1/dms/${encodeURIComponent(dmId)}/members/${encodeURIComponent(userId)}`,
  );
}

export async function updateGroupDmNameImpl(this: PortableClientThis, 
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

export async function uploadAttachmentImpl(this: PortableClientThis, 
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

export async function uploadAttachmentPreviewImpl(this: PortableClientThis, 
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

export async function downloadAttachmentPreviewImpl(this: PortableClientThis, attachmentId: string): Promise<Uint8Array> {
  return this.requestBytes(
    "GET",
    `/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`,
    { maxBytes: MAX_ATTACHMENT_PREVIEW_BYTES },
  );
}

export async function getDmCallImpl(this: PortableClientThis, dmId: string): Promise<DmCallState | null> {
  return this.requestJson<DmCallState | null>(
    "GET",
    `/api/v1/dms/${encodeURIComponent(dmId)}/call`,
  );
}

export async function ringDmCallImpl(this: PortableClientThis, dmId: string, callType: DmCallType = "audio"): Promise<DmCallState> {
  return this.requestJson<DmCallState>(
    "POST",
    `/api/v1/dms/${encodeURIComponent(dmId)}/call/ring`,
    { body: { call_type: callType } },
  );
}

export async function acceptDmCallImpl(this: PortableClientThis, dmId: string, callId: string): Promise<DmCallAcceptResult> {
  return this.requestJson<DmCallAcceptResult>(
    "POST",
    `/api/v1/dms/${encodeURIComponent(dmId)}/call/accept`,
    { body: { call_id: callId } },
  );
}

export async function declineDmCallImpl(this: PortableClientThis, dmId: string, callId: string): Promise<DmCallActionResult> {
  return this.requestJson<DmCallActionResult>(
    "POST",
    `/api/v1/dms/${encodeURIComponent(dmId)}/call/decline`,
    { body: { call_id: callId } },
  );
}

export async function endDmCallImpl(this: PortableClientThis, dmId: string, callId?: string): Promise<DmCallActionResult> {
  return this.requestJson<DmCallActionResult>(
    "POST",
    `/api/v1/dms/${encodeURIComponent(dmId)}/call/end`,
    { body: callId ? { call_id: callId } : {} },
  );
}

function toHomeRelayWsUrl(baseUrl: string, proxiedWsPath: string): string {
  const cleanedPath = proxiedWsPath.trim();
  if (!cleanedPath.startsWith("/api/v1/dms/") || cleanedPath.split("/").includes("..")) {
    throw new PortableClientError("Relayed federated DM call missing valid proxied_ws_path");
  }
  const base = baseUrl.trim().replace(/\/+$/, "");
  if (base.startsWith("https://")) return `wss://${base.slice("https://".length)}${cleanedPath}`;
  if (base.startsWith("http://")) return `ws://${base.slice("http://".length)}${cleanedPath}`;
  throw new PortableClientError("Unsupported home server baseUrl scheme for WS relay");
}

export async function joinDmCallImpl(this: PortableClientThis, 
    dmId: string,
    options: { federatedJoin?: FederatedCallJoinInfo | null } = {},
  ): Promise<DmCallJoinResult> {
  const fj = options.federatedJoin;
  let joinResp: Record<string, any>;
  let isFederated = false;
  let hostDomain: string | null = null;
  let relayOnly = false;
  let relayIceServers: IceServerConfig[] = [];
  if (fj && (fj.relay_only || fj.proxied_join)) {
    joinResp = { ...(fj.proxied_join ?? {}) };
    const wsPath = String(fj.proxied_ws_path ?? joinResp.proxied_ws_path ?? "").trim();
    joinResp.livekit_url = toHomeRelayWsUrl(this.baseUrl, wsPath);
    isFederated = true;
    hostDomain = fj.host_domain;
    relayOnly = true;
    const rawIce = fj.relay_ice_servers ?? joinResp.relay_ice_servers;
    relayIceServers = Array.isArray(rawIce) ? (rawIce as IceServerConfig[]) : [];
  } else if (fj && !isOriginMatch(this.baseUrl, fj.host_api_base_url)) {
    const hostBase = validateFederatedHostApiUrl(fj.host_api_base_url, fj.host_domain);
    isFederated = true;
    hostDomain = fj.host_domain;
    // Strict cross-origin token isolation: exchange passport without home bearer token.
    const exch = await this.fetchImpl(`${hostBase}/api/v1/federation/guest/exchange`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ passport: fj.passport ?? "" }),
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
    relayOnly = Boolean(joinResp.relay_only);
    relayIceServers = Array.isArray(joinResp.relay_ice_servers)
      ? (joinResp.relay_ice_servers as IceServerConfig[])
      : [];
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
    relay_only: relayOnly,
    relay_ice_servers: relayIceServers,
  };
}

export async function getIceServersImpl(this: PortableClientThis): Promise<IceServerConfig[]> {
  const data = await this.requestJson<{ ice_servers: IceServerConfig[] }>(
    "GET",
    "/api/v1/p2p/ice-servers",
  );
  return data.ice_servers ?? [];
}

export async function sendP2pSignalEncryptedImpl(this: PortableClientThis, params: {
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

export async function decryptP2pSignalEventImpl(this: PortableClientThis, eventPayload: Record<string, any>): Promise<Uint8Array> {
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
    dk = keys.find((k: any) => k.device_id.toLowerCase() === senderDeviceId.toLowerCase());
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

export async function lightSparkImpl(this: PortableClientThis, 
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

export async function getNotificationPreferencesImpl(this: PortableClientThis): Promise<NotificationPreferences> {
  const raw = await this.requestJson<Record<string, any>>(
    "GET",
    "/api/v1/push/preferences",
  );
  return parseNotificationPreferences(raw);
}

export async function updateNotificationPreferencesImpl(this: PortableClientThis, prefs: {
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

export async function registerPushSubscriptionImpl(this: PortableClientThis, 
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

export async function deletePushSubscriptionImpl(this: PortableClientThis, subscriptionId: string): Promise<void> {
  await this.requestJson<void>(
    "DELETE",
    `/api/v1/push/subscriptions/${encodeURIComponent(subscriptionId)}`,
  );
}

export async function listChannelTracesImpl(this: PortableClientThis, channelId: string): Promise<ChannelTracesResponse> {
  const cid = encodeURIComponent(channelId);
  const raw = await this.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/channels/${cid}/traces`,
  );
  return parseChannelTracesResponse(raw);
}

export async function createChannelTraceImpl(this: PortableClientThis, 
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

export async function uploadTraceBlobImpl(this: PortableClientThis, 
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

export async function downloadTraceBlobImpl(this: PortableClientThis, 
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

export function connectWsImpl(this: PortableClientThis, 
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

export function setPresenceImpl(this: PortableClientThis, status: PresenceStatus, ws?: WsLike): void {
  if (!VALID_PRESENCE_STATES.has(status)) {
    throw new Error(
      `Invalid presence status '${String(status)}'; expected one of ${[...VALID_PRESENCE_STATES].sort().join(", ")}`,
    );
  }
  this.requireOpenWs(ws).send(JSON.stringify({ type: "presence", status }));
}

export function reauthWsImpl(this: PortableClientThis, accessToken?: string, ws?: WsLike): void {
  const token = accessToken !== undefined ? accessToken : this.accessToken;
  if (typeof token !== "string" || !token.trim()) {
    throw new PortableClientError("No accessToken available for WebSocket re-authentication");
  }
  this.requireOpenWs(ws).send(JSON.stringify({ type: "reauth", token }));
}

export function sendWsPostureImpl(this: PortableClientThis, channelId: string, posture: PresencePosture, ws?: WsLike): void {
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

export async function enterBoothImpl(this: PortableClientThis, 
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

export async function leaveBoothImpl(this: PortableClientThis, channelId: string): Promise<BoothState> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const raw = await this.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(normCid)}/booths/leave`,
    { body: {} },
  );
  return parseBoothState(raw ?? {}, normCid);
}

export async function uploadBoothEnvelopesImpl(this: PortableClientThis, 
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

export async function getBoothEnvelopesImpl(this: PortableClientThis, 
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

export async function setRoomPostureImpl(this: PortableClientThis, 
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
