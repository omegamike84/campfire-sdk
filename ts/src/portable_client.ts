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
} from "./bytes.ts";
import { padMessagePayload, unpadMessagePayload } from "./privacy.ts";
import {
  verifyAndApplyTreekemCommitPortable,
  verifyCommunityRootPortable,
  verifyDomainMigrationCertPortable,
  type PortablePinnedCommunityRoot,
  type PortableTreeKemState,
  type PortableVerifiedMigrationCert,
} from "./portable_scale.ts";
import {
  buildTextEnvelope,
  encodeEnvelope,
  parseBoothKeyEnvelope,
  parseBoothState,
  parseChannelTracesResponse,
  parseHearthSpark,
  parseHearthStatus,
  parseHearthTrace,
  parseBridgeBadge,
  parseMessageEnvelope,
  parseNotificationPreferences,
  parsePushSubscription,
  resolveArchivedOrigin,
  resolveBridgedAuthor,
  validateBridgedAuthor,
  VALID_POSTURES,
  VALID_PRESENCE_STATES,
  VALID_PUSH_TRANSPORTS,
  VALID_TRACE_KINDS,
  type AvatarResult,
  type BoothKeyEnvelope,
  type BoothState,
  type BridgeBadge,
  type BridgedAuthor,
  type Channel,
  type ChannelTracesResponse,
  type CreateChannelOptions,
  type CustomEmoji,
  type DecryptedMessage,
  type DeviceKey,
  type DmCallAcceptResult,
  type DmCallActionResult,
  type DmCallJoinResult,
  type DmCallState,
  type DmCallType,
  type DmParticipant,
  type DmThread,
  type FederatedCallJoinInfo,
  type FriendEntry,
  type HearthSpark,
  type HearthStatus,
  type HearthTrace,
  type IceServerConfig,
  type ImportBatchResponse,
  type ImportMessageItem,
  type ListMessagesOptions,
  type LitChannel,
  type MessageEnvelope,
  type MessageHistoryPage,
  type NotificationPreferences,
  type PresencePosture,
  type PresenceStatus,
  type PushSubscription,
  type PushTransport,
  type ReadState,
  type ServerInfo,
  type TraceKind,
  type UndecryptableMessageEntry,
  type UndecryptableMessageReason,
  type UpdateChannelOptions,
  type UserDirectoryEntry,
  type UserDirectoryPage,
} from "./models.ts";
import {
  AES256GCM_NONCE_LEN,
  AES256GCM_TAG_LEN,
  ARGON2_MEMORY_KIB,
  ARGON2_PARALLELISM,
  ARGON2_SALT_LEN,
  ARGON2_TIME_COST,
  HYBRID_SIG_PUB_LEN,
  PortableClientError,
  PortableMfaRequiredError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  PortableTofuPinStore,
  PQC_SUITE_VERSION,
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

const FORBIDDEN_WS_QUERY_PARAMS = new Set(["token", "access_token", "jwt", "auth"]);
const MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_CHANNEL_KEYS_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_ATTACHMENT_DOWNLOAD_BYTES = 60 * 1024 * 1024;
const MAX_ATTACHMENT_PREVIEW_BYTES = 4 * 1024 * 1024;
const MAX_TRACE_BLOB_BYTES = 8 * 1024 * 1024;
const MAX_WS_FRAME_BYTES = 256 * 1024;
const CEK_ENVELOPE_UPLOAD_BATCH_SIZE = 200;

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

function lruSet<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

function validatePositiveInt(name: string, value: number): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer >= 1, got ${value}`);
  }
  return value;
}

function isOriginMatch(baseUrl: string, candidateUrl: string): boolean {
  try {
    return new URL(baseUrl).origin === new URL(candidateUrl).origin;
  } catch {
    return false;
  }
}

export interface PortableClientOptions {
  cryptoProvider: CampfireCryptoProvider;
  fetchImpl?: typeof fetch;
  wsFactory?: WsFactory;
  pinStorage?: PinStorage;
  tofuStore?: PortableTofuPinStore;
  accessToken?: string;
  refreshToken?: string;
  deviceId?: string;
  userId?: string;
  sigKeypair?: PortableSigKeypair;
  kemKeypair?: PortableKemKeypair;
  maxDeviceKeyCacheSize?: number;
  maxCekCacheSize?: number;
}

export interface RegisterParams {
  username: string;
  displayName: string;
  password: string;
  recoveryKey: string;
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
  deviceLabel?: string;
}

async function deriveObjectKeyPortable(
  cek: Uint8Array,
  nonce: Uint8Array,
  objUuid: string,
): Promise<Uint8Array> {
  const cekCopy = new Uint8Array(cek.byteLength);
  cekCopy.set(cek);
  const nonceCopy = new Uint8Array(nonce.byteLength);
  nonceCopy.set(nonce);
  const info = utf8Encode(`campfire-obj-key-v1:${objUuid}`);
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

export class CampfirePortableClient {
  readonly baseUrl: string;
  readonly crypto: CampfireCryptoProvider;
  readonly tofu: PortableTofuPinStore;
  private readonly fetchImpl: typeof fetch;
  private readonly wsFactory: WsFactory | undefined;
  private readonly maxDeviceKeyCacheSize: number;
  private readonly maxCekCacheSize: number;
  private readonly cekCache = new Map<string, Uint8Array>();
  private readonly deviceKeyCache = new Map<string, DeviceKey>();
  private readonly dmRatchets = new Map<string, any>();
  private readonly treekemStates = new Map<string, PortableTreeKemState>();
  private pinnedCommunityRoot: PortablePinnedCommunityRoot | null = null;
  private accessToken: string | undefined;
  private refreshToken: string | undefined;
  private activeWs: WsLike | null = null;
  private cacheEvictionGen = 0;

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
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.crypto = options.cryptoProvider;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.wsFactory = options.wsFactory;
    this.tofu = options.tofuStore ?? new PortableTofuPinStore(options.cryptoProvider, options.pinStorage);
    this.accessToken = options.accessToken;
    this.refreshToken = options.refreshToken;
    this.deviceId = options.deviceId ?? randomUuid();
    this.userId = options.userId;
    this.sigKeypair = options.sigKeypair;
    this.kemKeypair = options.kemKeypair;
    this.maxDeviceKeyCacheSize = validatePositiveInt(
      "maxDeviceKeyCacheSize",
      options.maxDeviceKeyCacheSize ?? 4096,
    );
    this.maxCekCacheSize = validatePositiveInt("maxCekCacheSize", options.maxCekCacheSize ?? 2048);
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
    lruSet(this.cekCache, this.cekKey(channelId, epoch), copy, this.maxCekCacheSize);
  }

  getChannelCek(channelId: string, epoch: number): Uint8Array | undefined {
    const key = this.cekKey(channelId, epoch);
    const val = this.cekCache.get(key);
    if (val) {
      this.cekCache.delete(key);
      this.cekCache.set(key, val);
    }
    return val;
  }

  getLatestChannelCek(channelId: string): { epoch: number; cek: Uint8Array } | undefined {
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

  handleWsCacheEvent(event: Record<string, any>): void {
    const eventType = String(event.type ?? "");
    const payload = (event.payload ?? {}) as Record<string, any>;
    if (eventType === "channel_deleted" || eventType === "dm_removed") {
      const cid = String(payload.channel_id ?? payload.dm_id ?? "").toLowerCase();
      if (cid) {
        this.cacheEvictionGen += 1;
        const prefix = `${cid}:`;
        for (const k of [...this.cekCache.keys()]) {
          if (k.startsWith(prefix)) this.cekCache.delete(k);
        }
      }
    } else if (eventType === "member_kicked" || eventType === "user_banned") {
      const uid = String(payload.user_id ?? "").toLowerCase();
      if (uid) {
        this.cacheEvictionGen += 1;
        for (const [did, dk] of [...this.deviceKeyCache.entries()]) {
          if (dk.user_id.toLowerCase() === uid) this.deviceKeyCache.delete(did);
        }
      }
    }
  }

  private async requestJson<T>(
    method: string,
    path: string,
    options: {
      body?: unknown;
      auth?: boolean;
      maxResponseBytes?: number;
      parseMfa?: boolean;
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
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: bodyStr,
    });
    if (!resp.ok) {
      let detail = `HTTP ${resp.status} for ${method} ${path}`;
      let mfaRequired = false;
      try {
        const text = await resp.text();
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
        // ignore body parse failure
      }
      if (options.parseMfa && resp.status === 401 && mfaRequired) {
        throw new PortableMfaRequiredError(detail);
      }
      throw new PortableClientError(detail, resp.status);
    }
    if (resp.status === 204) return undefined as T;
    const text = await resp.text();
    const maxBytes = options.maxResponseBytes ?? MAX_HTTP_RESPONSE_BYTES;
    if (utf8Encode(text).byteLength > maxBytes) {
      throw new PortableClientError(`Response exceeded cap of ${maxBytes} bytes`);
    }
    return JSON.parse(text) as T;
  }

  private async requestBytes(
    method: string,
    path: string,
    options: { body?: Uint8Array; contentType?: string; maxBytes?: number } = {},
  ): Promise<Uint8Array> {
    const headers: Record<string, string> = {};
    if (this.accessToken) headers.authorization = `Bearer ${this.accessToken}`;
    if (options.contentType) headers["content-type"] = options.contentType;
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: options.body as BodyInit | undefined,
    });
    if (!resp.ok) {
      throw new PortableClientError(`HTTP ${resp.status} for ${method} ${path}`, resp.status);
    }
    const buf = new Uint8Array(await resp.arrayBuffer());
    const maxBytes = options.maxBytes ?? MAX_ATTACHMENT_DOWNLOAD_BYTES;
    if (buf.byteLength > maxBytes) {
      throw new PortableClientError(`Binary response exceeded cap of ${maxBytes} bytes`);
    }
    return buf;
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
      await this.tofu.verifyServerInfo(data, this.baseUrl);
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
    const recSalt = await this.crypto.randomBytes(ARGON2_SALT_LEN);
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
    return data;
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
    const recSalt = await this.crypto.randomBytes(ARGON2_SALT_LEN);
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
    return data;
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
      return { notModified: true, data: null, mimeType: null, etag };
    }
    if (!resp.ok) {
      throw new PortableClientError(
        `HTTP ${resp.status} for GET /api/v1/users/${userId}/avatar`,
        resp.status,
      );
    }
    const buf = new Uint8Array(await resp.arrayBuffer());
    const maxBytes = options.maxBytes ?? 512 * 1024;
    if (buf.byteLength > maxBytes) {
      throw new PortableClientError(`Avatar response exceeded cap of ${maxBytes} bytes`);
    }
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
        await this.tofu.verifyDeviceKey(dk);
      }
      lruSet(this.deviceKeyCache, dk.device_id.toLowerCase(), dk, this.maxDeviceKeyCacheSize);
      out.push(dk);
    }
    return out;
  }

  async getChannelKeys(channelId: string, verifyTofu = true): Promise<DeviceKey[]> {
    const gen = this.cacheEvictionGen;
    const rows = await this.requestJson<any[]>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(channelId)}/keys`,
      { maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES },
    );
    if (gen !== this.cacheEvictionGen) return [];
    return this.tofu.runInBatchAsync(() => this.parseAndVerifyDeviceKeys(rows, verifyTofu));
  }

  async getDmKeys(dmId: string, verifyTofu = true): Promise<DeviceKey[]> {
    const gen = this.cacheEvictionGen;
    const rows = await this.requestJson<any[]>(
      "GET",
      `/api/v1/dms/${encodeURIComponent(dmId)}/keys`,
      { maxResponseBytes: MAX_CHANNEL_KEYS_RESPONSE_BYTES },
    );
    if (gen !== this.cacheEvictionGen) return [];
    return this.tofu.runInBatchAsync(() => this.parseAndVerifyDeviceKeys(rows, verifyTofu));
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
        const rootBytes = b64Decode(rawMerkleRoot);
        if (rootBytes.byteLength !== 48) {
          throw new PortableClientError("Invalid Merkle-batch root length");
        }
        const maxDepth = rawLeafCount <= 1 ? 0 : Math.ceil(Math.log2(rawLeafCount));
        if (rawProof.length > 32 || rawProof.length > maxDepth) {
          throw new PortableClientError("Merkle-batch proof exceeds maximum depth");
        }
        const chNorm = channelId.trim().toLowerCase();
        const senderNorm = dk.device_id.trim().toLowerCase();
        const recNorm = this.deviceId.trim().toLowerCase();
        const epochNum = Number(r.epoch);
        const leafBytes = new Uint8Array(4);
        new DataView(leafBytes.buffer).setUint32(0, rawLeafCount, false);
        const rootSigPayload = concatBytes(
          utf8Encode(`${chNorm}|${epochNum}|${senderNorm}|`),
          rootBytes,
          utf8Encode("|"),
          leafBytes,
        );
        const sigBytes = b64Decode(String(r.sender_sig));
        const rootOk = await this.crypto.hybridVerify(
          dk.ik_sig_pub,
          utf8Encode("campfire-cek-merkle-batch-v1|"),
          rootSigPayload,
          sigBytes,
        );
        if (!rootOk) {
          throw new PortableClientError("Merkle-batch CEK root signature verification failed");
        }
        const kemCt = b64Decode(String(r.kem_ciphertext));
        const wrappedCek = b64Decode(String(r.wrapped_cek));
        const envSigPayload = concatBytes(
          utf8Encode(`${chNorm}|${epochNum}|${senderNorm}|${recNorm}|`),
          kemCt,
          utf8Encode("|"),
          wrappedCek,
        );
        let cur = await this.crypto.sha384(
          concatBytes(utf8Encode("campfire-cek-merkle-leaf-v1|"), envSigPayload),
        );
        for (const step of rawProof) {
          if (!step || typeof step !== "object" || Array.isArray(step)) {
            throw new PortableClientError("Invalid Merkle proof step");
          }
          const rec = step as Record<string, unknown>;
          const keys = Object.keys(rec);
          if (keys.length !== 2 || typeof rec.hash !== "string" || !/^[0-9a-f]{96}$/.test(rec.hash)) {
            throw new PortableClientError("Invalid Merkle proof step hash");
          }
          if (rec.side !== "L" && rec.side !== "R") {
            throw new PortableClientError("Invalid Merkle proof step side");
          }
          const sib = new Uint8Array(48);
          for (let i = 0; i < 48; i += 1) {
            sib[i] = parseInt(rec.hash.slice(i * 2, i * 2 + 2), 16);
          }
          cur = await this.crypto.sha384(
            concatBytes(
              utf8Encode("campfire-cek-merkle-node-v1|"),
              rec.side === "L" ? sib : cur,
              rec.side === "L" ? cur : sib,
            ),
          );
        }
        let diff = 0;
        for (let i = 0; i < 48; i += 1) diff |= cur[i] ^ rootBytes[i];
        if (diff !== 0) {
          throw new PortableClientError("Merkle-batch CEK inclusion proof verification failed");
        }
        const sharedSecret = await this.crypto.kemDecapsulate(this.kemKeypair.privateKey, kemCt);
        const aad = utf8Encode(`campfire-cek-env-v1|${chNorm}|${epochNum}|${senderNorm}|${recNorm}`);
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
    const kObj = await deriveObjectKeyPortable(cek, nonce, messageId);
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
    const deniableAccepted = allowDeniable1to1 && !hasSig && msgType === "default";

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
      const kObj = await deriveObjectKeyPortable(cek, nonce, msgId);
      plaintext = unpadMessagePayload(await this.crypto.aeadDecrypt(kObj, nonce, ciphertext, editAad));
      kObj.fill(0);
    } else {
      const aadPrefix = utf8Encode(
        `campfire-msg-aad-v1|${channelId}|${msgId}|${authorId}|${epoch}|${replyToId ?? ""}`,
      );
      if (dk && senderSig.length > 0) {
        sigOk = await this.crypto.verifyMessageSignature(
          dk.ik_sig_pub,
          aadPrefix,
          nonce,
          ciphertext,
          senderSig,
        );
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

    for (const r of rows) {
      if (r.deleted_at) continue;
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
    const headers: Record<string, string> = {
      ...(this.accessToken ? { authorization: `Bearer ${this.accessToken}` } : {}),
      "content-type": "application/octet-stream",
      "x-attachment-id": aid,
    };
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/v1/channels/${encodeURIComponent(channelId)}/attachments`,
      {
        method: "POST",
        headers,
        body: ciphertext as BodyInit,
      },
    );
    if (!res.ok) throw new PortableClientError(`HTTP ${res.status} uploading attachment`, res.status);
    return (await res.json()) as Record<string, any>;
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
      isFederated = true;
      hostDomain = fj.host_domain;
      // Strict cross-origin token isolation: exchange passport without home bearer token.
      const exch = await this.fetchImpl(`${fj.host_api_base_url}/api/v1/federation/guest/exchange`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passport: fj.passport }),
      });
      if (!exch.ok) throw new PortableClientError(`Guest exchange failed: HTTP ${exch.status}`);
      const exchData = (await exch.json()) as { access_token: string };
      const j = await this.fetchImpl(
        `${fj.host_api_base_url}/api/v1/channels/${encodeURIComponent(fj.dm_id)}/join`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${exchData.access_token}` },
        },
      );
      if (!j.ok) throw new PortableClientError(`Federated DM join failed: HTTP ${j.status}`);
      joinResp = (await j.json()) as Record<string, any>;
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
    const headers: Record<string, string> = {
      ...(this.accessToken ? { authorization: `Bearer ${this.accessToken}` } : {}),
      "content-type": "application/octet-stream",
    };
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/v1/channels/${cid}/traces/${tid}/blob`,
      {
        method: "PUT",
        headers,
        body: blobCiphertext as BodyInit,
      },
    );
    if (!res.ok) {
      throw new PortableClientError(`HTTP ${res.status} uploading trace blob`, res.status);
    }
    const text = await res.text();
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

  async getChannelTreekemState(channelId: string): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/keys/tree`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
  }

  async listChannelTreekemCommits(
    channelId: string,
    sinceEpoch = 1,
  ): Promise<Record<string, any>> {
    const raw = await this.requestJson<Record<string, any>>(
      "GET",
      `/api/v1/channels/${encodeURIComponent(channelId.trim().toLowerCase())}/keys/tree/commits?since_epoch=${encodeURIComponent(String(sinceEpoch))}`,
    );
    return raw && typeof raw === "object" ? { ...raw } : {};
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
    await this.tofu.repinKey(
      `server:${verified.new_api_base_url.toLowerCase()}`,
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

  /** Zeroize private keys, cached CEKs, and session tokens in memory on lock/logout. */
  zeroizeSecrets(): void {
    if (this.sigKeypair?.privateKey) {
      this.sigKeypair.privateKey.fill(0);
    }
    if (this.kemKeypair?.privateKey) {
      this.kemKeypair.privateKey.fill(0);
    }
    for (const cek of this.cekCache.values()) {
      if (cek instanceof Uint8Array) cek.fill(0);
    }
    this.cekCache.clear();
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
}
