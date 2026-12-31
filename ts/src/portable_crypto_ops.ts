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


export async function registerImpl(this: PortableClientThis, params: RegisterParams): Promise<Record<string, any>> {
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

export async function loginImpl(this: PortableClientThis, params: LoginParams): Promise<Record<string, any>> {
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
      pendingSig!.privateKey,
      this.deviceId,
      pendingSig!.publicKey,
      pendingKem!.publicKey,
    );
    body.device_label_ciphertext = b64Encode(labelCt);
    body.ik_sig_pub = b64Encode(pendingSig!.publicKey);
    body.dk_kem_pub = b64Encode(pendingKem!.publicKey);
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

export async function claimAccountImpl(this: PortableClientThis, params: ClaimAccountParams): Promise<Record<string, any>> {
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

export async function refreshSessionImpl(this: PortableClientThis): Promise<Record<string, any>> {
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

export async function logoutImpl(this: PortableClientThis, allDevices = false): Promise<void> {
  await this.requestJson<void>("POST", "/api/v1/auth/logout", {
    body: { all_devices: allDevices },
  });
  this.accessToken = undefined;
  this.refreshToken = undefined;
}

export async function listUsersImpl(this: PortableClientThis, 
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

export async function* iterUsersImpl(this: PortableClientThis, 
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

export async function getUserAvatarImpl(this: PortableClientThis, 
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

export async function decryptCustomEmojiImpl(this: PortableClientThis, params: {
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

async function fetchChannelKeysRateLimited(
  client: PortableClientThis,
  channelId: string,
  verifyTofu = true,
): Promise<DeviceKey[]> {
  const cid = channelId.trim().toLowerCase();
  const lastTs = client.channelKeyFetchTs.get(cid);
  if (lastTs !== undefined && Date.now() - lastTs < client.channelKeyRefreshCooldownMs) {
    return [];
  }
  return client.getChannelKeys(channelId, verifyTofu);
}

export async function getChannelKeysImpl(this: PortableClientThis, 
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

export async function getDmKeysImpl(this: PortableClientThis, dmId: string, verifyTofu = true): Promise<DeviceKey[]> {
  const gen = this.cacheEvictionGen;
  const rows = await this.requestJson<any[]>(
    "GET",
    `/api/v1/dms/${encodeURIComponent(dmId)}/keys`,
    { maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES },
  );
  if (gen !== this.cacheEvictionGen) return [];
  return this._portableTofu.runInBatchAsync(() => this.parseAndVerifyDeviceKeys(rows, verifyTofu));
}

export async function createEpochImpl(this: PortableClientThis, 
    channelId: string,
    epoch: number,
    rotationReason = "manual",
  ): Promise<Record<string, any>> {
  return this.requestJson("POST", `/api/v1/channels/${encodeURIComponent(channelId)}/epochs`, {
    body: { epoch, sender_device_id: this.deviceId, rotation_reason: rotationReason },
  });
}

export async function wrapAndUploadCekImpl(this: PortableClientThis, 
    channelId: string,
    epoch: number,
    options: { cek?: Uint8Array; isDm?: boolean } = {},
  ): Promise<Uint8Array> {
  if (!this.sigKeypair) throw new PortableClientError("sigKeypair required to wrap CEK");
  const cek =
    options.cek ??
    (this.crypto.randomCek ? await this.crypto.randomCek() : await this.crypto.randomBytes(32));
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

export async function fetchAndUnwrapEnvelopesImpl(this: PortableClientThis, channelId: string, sinceEpoch = 1): Promise<number> {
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
      const keys = await fetchChannelKeysRateLimited(this, channelId, true);
      dk = keys.find((k: any) => k.device_id.toLowerCase() === senderDev);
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

export async function sendMessageImpl(this: PortableClientThis, 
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
    if (ratchetHeaderDict && dmRatchet.pendingPqxdhInit && typeof dmRatchet.pendingPqxdhInit === "object") {
      ratchetHeaderDict.pqxdh_init = dmRatchet.pendingPqxdhInit;
    }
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

export async function importMessagesBatchImpl(this: PortableClientThis, 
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
  if (cek.length !== 32 && !isOpaqueKeyHandle(cek)) {
    throw new RangeError("CEK must be 32 bytes or an opaque CFKHv1 key handle");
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

export async function editMessageImpl(this: PortableClientThis, 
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

export async function deleteMessageImpl(this: PortableClientThis, channelId: string, messageId: string): Promise<void> {
  await this.requestJson<void>(
    "DELETE",
    `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
  );
}

export async function decryptMessagePayloadImpl(this: PortableClientThis, 
    payload: Record<string, any>,
    options: {
      requireValidSignature?: boolean;
      allowDeniable1to1?: boolean;
      channelIsArchived?: boolean;
      activeBridges?: readonly BridgeBadge[];
      knownCampfireHandles?: Iterable<string>;
      localHomeDomain?: string | null;
      preVerifiedSig?: boolean;
      preDecryptedPlaintext?: Uint8Array;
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
  let dmRatchet = hasRatchet ? this.getDmRatchet(channelId) : undefined;
  if (
    hasRatchet &&
    !dmRatchet &&
    payload.ratchet_header &&
    typeof payload.ratchet_header === "object" &&
    (payload.ratchet_header as Record<string, any>).pqxdh_init &&
    typeof (payload.ratchet_header as Record<string, any>).pqxdh_init === "object" &&
    typeof this.pqxdhResponder === "function"
  ) {
    const pqxdhInit = (payload.ratchet_header as Record<string, any>).pqxdh_init as Record<string, any>;
    const respDev = String(pqxdhInit.resp_device_id ?? "").trim().toLowerCase();
    if (respDev && this.deviceId && respDev === this.deviceId.trim().toLowerCase()) {
      const bootstrapped = await this.pqxdhResponder(channelId, pqxdhInit);
      if (bootstrapped) {
        this.setDmRatchet(channelId, bootstrapped);
        dmRatchet = bootstrapped;
      }
    }
  }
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
    const keys = await fetchChannelKeysRateLimited(this, channelId, true);
    dk = keys.find((k: any) => k.device_id.toLowerCase() === senderDeviceId.toLowerCase());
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
      options.preDecryptedPlaintext !== undefined
        ? options.preDecryptedPlaintext
        : await this.crypto.decryptMessage({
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

export async function listMessagesPageImpl(this: PortableClientThis, 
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

  // Optional batch AEAD message decryption fast path for standard (non-ratchet, non-edited) messages.
  const preDecryptedByIdx = new Map<number, Uint8Array>();
  if (typeof this.crypto.batchDecryptMessages === "function" && liveRows.length > 0) {
    const decItems: Array<{
      cek: Uint8Array;
      channelId: string;
      objUuid: string;
      authorId: string;
      epoch: number;
      nonce: Uint8Array;
      ciphertext: Uint8Array;
      replyToId?: string | null;
    }> = [];
    const decRowIndices: number[] = [];
    for (let idx = 0; idx < liveRows.length; idx++) {
      const r = liveRows[idx]!;
      const hasRatchet =
        (r.chain_index !== null && r.chain_index !== undefined) ||
        (r.ratchet_header !== null && r.ratchet_header !== undefined);
      if (hasRatchet || r.edited_at) continue;
      if (requireValidSignature && preVerifiedByIdx.get(idx) === false) continue;
      const epoch = Number(r.epoch);
      const cek = this.getChannelCek(channelId, epoch);
      if (!cek) continue;
      try {
        const rowChannelId = String(r.channel_id ?? channelId).toLowerCase();
        const msgId = String(r.id).toLowerCase();
        const authorId = String(r.author_id).toLowerCase();
        const replyToId = r.reply_to_id ? String(r.reply_to_id).toLowerCase() : null;
        if (!rowChannelId || !msgId || !authorId) continue;
        const nonce = b64Decode(String(r.nonce));
        const ciphertext = b64Decode(String(r.ciphertext));
        decItems.push({
          cek,
          channelId: rowChannelId,
          objUuid: msgId,
          authorId,
          epoch,
          nonce,
          ciphertext,
          replyToId,
        });
        decRowIndices.push(idx);
      } catch {
        // Malformed base64 falls through to decryptMessagePayload for strict error handling.
      }
    }
    if (decItems.length > 0) {
      try {
        const decResults = await this.crypto.batchDecryptMessages(decItems);
        for (let i = 0; i < decRowIndices.length; i++) {
          const entry = decResults[i];
          if (entry && entry.ok) {
            preDecryptedByIdx.set(decRowIndices[i]!, entry.plaintext);
          }
        }
      } catch (err) {
        // Fall back cleanly to per-message decryptMessage.
        preDecryptedByIdx.clear();
        console.warn(
          "batchDecryptMessages failed; falling back to per-message decryption:",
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
          preDecryptedPlaintext: preDecryptedByIdx.get(idx),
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

export async function listMessagesImpl(this: PortableClientThis, 
    channelId: string,
    limitOrOptions: number | ListMessagesOptions = 50,
  ): Promise<DecryptedMessage[] | MessageHistoryPage> {
  const opts: ListMessagesOptions =
    typeof limitOrOptions === "number" ? { limit: limitOrOptions } : limitOrOptions;
  const page = await this.listMessagesPage(channelId, opts);
  if (opts.paginated) return page;
  return page.messages;
}

export async function* iterMessagesImpl(this: PortableClientThis, 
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

export async function getCommunityRootImpl(this: PortableClientThis): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>("GET", "/api/v1/community/root", {
    auth: false,
  });
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export function clearDmRatchetImpl(this: PortableClientThis, channelId: string): void {
  const key = channelId.trim().toLowerCase();
  const r = this.dmRatchets.get(key);
  if (r && typeof r.wipe === "function") r.wipe();
  this.dmRatchets.delete(key);
}

export function clearTreekemStateImpl(this: PortableClientThis, channelId: string): void {
  const normCid = channelId.trim().toLowerCase();
  const existing = this.treekemStates.get(normCid);
  if (existing?.nodePrivs instanceof Map) {
    for (const priv of existing.nodePrivs.values()) {
      if (priv instanceof Uint8Array) zeroBytes(priv);
    }
    existing.nodePrivs.clear();
  }
  this.treekemStates.delete(normCid);
}

export function exportTreekemStatesImpl(this: PortableClientThis): Record<string, SerializedPortableTreeKemState> {
  const out: Record<string, SerializedPortableTreeKemState> = {};
  for (const [cid, state] of this.treekemStates.entries()) {
    out[cid] = serializePortableTreeKemState(state);
  }
  return out;
}

export function importTreekemStatesImpl(this: PortableClientThis, rawMap?: Record<string, unknown> | null): number {
  if (!rawMap || typeof rawMap !== "object") return 0;
  let count = 0;
  for (const [cid, rawState] of Object.entries(rawMap)) {
    try {
      const parsed = deserializePortableTreeKemState(rawState);
      const normCid = cid.trim().toLowerCase() || parsed.channelId;
      this.treekemStates.set(normCid, parsed);
      count += 1;
    } catch {
      // Skip corrupted persisted TreeKEM entry cleanly without crashing client startup.
    }
  }
  return count;
}

export async function applyTreekemCommitEventImpl(this: PortableClientThis, 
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
      const keys = await fetchChannelKeysRateLimited(this, normCid, true);
      senderKey = keys.find((k: any) => k.device_id.toLowerCase() === senderDeviceId);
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

export async function verifyAndApplyDomainMigrationImpl(this: PortableClientThis, 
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

export async function updateCommunityQuorumImpl(this: PortableClientThis, payload: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>(
    "PUT",
    "/api/v1/admin/community/quorum",
    { body: { ...payload } },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function publishMigrationCertImpl(this: PortableClientThis, cert: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>(
    "POST",
    "/api/v1/admin/community/migration-cert",
    { body: { cert: { ...cert } } },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function registerKeeperImpl(this: PortableClientThis, payload: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/keeper/register", {
    body: { ...payload },
  });
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function triggerKeeperSnapshotImpl(this: PortableClientThis, payload: Record<string, any> = {}): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>("POST", "/api/v1/keeper/snapshot", {
    body: { ...payload },
  });
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function getKeeperLogImpl(this: PortableClientThis, options: { sinceSeq?: number; limit?: number } = {}): Promise<Record<string, any>> {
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

export async function downloadKeeperBlobImpl(this: PortableClientThis, 
    blobId: string,
    options: { maxBytes?: number } = {},
  ): Promise<Uint8Array> {
  const normId = blobId.trim();
  if (!normId) throw new Error("blobId must be non-empty");
  return this.requestBytes("GET", `/api/v1/keeper/blobs/${encodeURIComponent(normId)}`, {
    maxBytes: options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES,
  });
}

export async function repitchCommunityImpl(this: PortableClientThis, bundle: Record<string, any>): Promise<Record<string, any>> {
  const raw = await this.requestJson<Record<string, any>>(
    "POST",
    "/api/v1/admin/community/repitch",
    { body: { ...bundle } },
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function uploadEnvelopesMerkleImpl(this: PortableClientThis, 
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

export async function getChannelTreekemStateImpl(this: PortableClientThis, channelId: string): Promise<Record<string, any>> {
  const normCid = channelId.trim().toLowerCase();
  if (!normCid) throw new Error("channelId must be non-empty");
  const raw = await this.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(normCid)}/keys/tree`,
  );
  return raw && typeof raw === "object" ? { ...raw } : {};
}

export async function commitChannelTreekemImpl(this: PortableClientThis, 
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

export async function setDmRetentionImpl(this: PortableClientThis, 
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

export async function ackDmMessagesImpl(this: PortableClientThis, 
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

export function zeroizeSecretsImpl(this: PortableClientThis): void {
  const releaseIfHandle = (buf?: Uint8Array | null) => {
    if (buf && isOpaqueKeyHandle(buf) && this.crypto.releaseKeyHandle) {
      const handleCopy = new Uint8Array(buf);
      void this.crypto.releaseKeyHandle(handleCopy);
    }
  };
  if (this.sigKeypair?.privateKey) {
    releaseIfHandle(this.sigKeypair.privateKey);
    zeroBytes(this.sigKeypair.privateKey);
  }
  if (this.kemKeypair?.privateKey) {
    releaseIfHandle(this.kemKeypair.privateKey);
    zeroBytes(this.kemKeypair.privateKey);
  }
  for (const cek of this.cekCache.values()) {
    if (cek instanceof Uint8Array) {
      releaseIfHandle(cek);
      zeroBytes(cek);
    }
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

export async function listChannelTreekemCommitsImpl(this: PortableClientThis, 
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
