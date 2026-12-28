/**
 * Browser-safe transport helpers, size caps, retry/backoff, and discovery validators
 * shared by CampfirePortableClient and its domain helper modules.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Apache-2.0 License.
 */

import { b64Decode, concatBytes, constantTimeEqual, hexEncode, utf8Decode, utf8Encode } from "./bytes.ts";
import type { ServerCard, VerifiedServerCard, WellKnownServerInfo } from "./models.ts";
import {
  CampfireClientError,
  HYBRID_SIG_LEN,
  HYBRID_SIG_PUB_LEN,
  type CampfireCryptoProvider,
} from "./provider.ts";

export const CEK_ENVELOPE_UPLOAD_BATCH_SIZE = 200;
export const MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_CHANNEL_KEYS_RESPONSE_BYTES = 16 * 1024 * 1024; // 16 MiB
export const MAX_ATTACHMENT_DOWNLOAD_BYTES = 60 * 1024 * 1024; // 60 MiB
export const MAX_ATTACHMENT_PREVIEW_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_TRACE_BLOB_BYTES = 8 * 1024 * 1024; // 8 MiB
export const MAX_CUSTOM_ROOM_BLOB_BYTES = 32 * 1024 * 1024; // 32 MiB
export const MAX_JUKEBOX_BLOB_BYTES = 15 * 1024 * 1024; // 15 MiB
export const MAX_SERVER_ICON_BYTES = 512 * 1024; // 512 KiB
export const MAX_WS_FRAME_BYTES = 256 * 1024; // 256 KiB
export const MAX_RETRY_AFTER_SECONDS = 30;
export const RETRY_BACKOFF_BASE_SECONDS = 0.5;
export const UPLOAD_MAX_RETRIES = 4;
export const DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE = 4096;
export const DEFAULT_MAX_CEK_CACHE_SIZE = 2048;
export const DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE = 2048;
export const DEFAULT_CHANNEL_KEY_REFRESH_COOLDOWN_MS = 15_000;
export const PASSPORT_MAX_TTL_SECONDS = 3600;
export const DISCOVERY_MAX_HOP_DISTANCE = 2;

export const SERVER_CARD_SIG_DOMAIN = utf8Encode("campfire-server-card-v1|");
export const SERVER_CARD_SCHEMA_VERSION = 1;
export const SERVER_CARD_MAX_TTL_SECONDS = 86400;
export const SERVER_CARD_MAX_CLOCK_SKEW_SECONDS = 300;
export const SERVER_CARD_MAX_COMMUNITY_NAME_LEN = 120;
export const SERVER_CARD_MAX_DESCRIPTION_LEN = 500;
export const SERVER_CARD_MAX_TAGS = 12;
export const SERVER_CARD_MAX_ROOMS = 32;
export const SERVER_CARD_MAX_PORTALS = 64;
export const SERVER_CARD_MAX_PUBLIC_LINK_LEN = 512;

export const GLOBAL_CEK_ROTATION_REASONS = new Set([
  "device_revoked",
  "ban",
  "member_deleted",
  "identity_reset",
]);

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
const UTC_ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|\+00:00)$/;
const CANONICAL_B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;
const CARD_TAG_RE = /^[a-z0-9-]{1,24}$/;
const CARD_DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CARD_ALLOWED_ROOM_TYPES = new Set(["text", "video", "campfire"]);
const CARD_ALLOWED_FED_ACCESS = new Set([
  "federated_public",
  "federated_allowlist",
  "peered_only",
  "open_guests",
]);
const CARD_REQUIRED_ROOM_KEYS = [
  "channel_id",
  "name",
  "type",
  "scene_id",
  "theme_tag",
  "federation_access",
  "occupant_count",
  "max_occupants",
];

export interface CacheEvictionStats {
  devicesEvicted: number;
  ceksEvicted: number;
  cooldownsCleared: number;
}

export interface PortableRequestJsonOptions {
  body?: unknown;
  auth?: boolean;
  maxResponseBytes?: number;
  parseMfa?: boolean;
  retryOn429?: boolean;
  maxRetries?: number;
  extraHeaders?: Record<string, string>;
}

export interface PortableRequestRawOptions {
  rawBody?: Uint8Array;
  extraHeaders?: Record<string, string>;
  auth?: boolean;
  retryOn429?: boolean;
  maxRetries?: number;
}

export interface PortableRequestBytesOptions {
  body?: Uint8Array;
  contentType?: string;
  maxBytes?: number;
  auth?: boolean;
  extraHeaders?: Record<string, string>;
  retryOn429?: boolean;
  maxRetries?: number;
}

export interface PortableDomainContext {
  readonly baseUrl: string;
  readonly crypto: CampfireCryptoProvider;
  readonly fetchImpl: typeof fetch;
  requestJson<T>(
    method: string,
    path: string,
    options?: PortableRequestJsonOptions,
  ): Promise<T>;
  requestRaw(
    method: string,
    path: string,
    options?: PortableRequestRawOptions,
  ): Promise<Response>;
  requestBytes(
    method: string,
    path: string,
    options?: PortableRequestBytesOptions,
  ): Promise<Uint8Array>;
  getChannelCek(channelId: string, epoch: number): Uint8Array | undefined;
}

export function validatePositiveInt(name: string, value: number): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer >= 1, got ${String(value)}`);
  }
  return value;
}

export function normOptStr(value: unknown): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

export function lruGet<K, V>(map: Map<K, V>, key: K): V | undefined {
  if (!map.has(key)) return undefined;
  const value = map.get(key)!;
  map.delete(key);
  map.set(key, value);
  return value;
}

export function lruSet<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

export function parseRetryAfterMs(headerValue: string | null, attempt: number): number {
  if (headerValue !== null) {
    const raw = headerValue.trim();
    if (raw.length > 0) {
      const parsed = Number(raw);
      if (Number.isFinite(parsed) && parsed >= 0) {
        return Math.min(MAX_RETRY_AFTER_SECONDS, parsed) * 1000;
      }
    }
  }
  return Math.min(MAX_RETRY_AFTER_SECONDS, RETRY_BACKOFF_BASE_SECONDS * 2 ** attempt) * 1000;
}

/**
 * Read a Fetch `Response` body with a strict byte cap.
 * Checks `Content-Length` upfront and streams via `resp.body.getReader()` with immediate
 * cancel on overflow; falls back to `arrayBuffer()` when `resp.body` is null (mock responses).
 */
export async function readResponseBytesCapped(
  resp: Response,
  maxBytes = MAX_HTTP_RESPONSE_BYTES,
): Promise<Uint8Array> {
  const rawLen = resp.headers?.get("content-length") ?? null;
  if (rawLen !== null) {
    const declared = Number(rawLen.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      if (resp.body) {
        await resp.body.cancel().catch(() => {});
      }
      throw new CampfireClientError(
        `HTTP response exceeds maximum allowed size of ${maxBytes} bytes`,
      );
    }
  }
  if (resp.body) {
    const reader = resp.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new CampfireClientError(
              `HTTP response exceeds maximum allowed size of ${maxBytes} bytes`,
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    return concatBytes(...chunks);
  }
  const buf = new Uint8Array(await resp.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new CampfireClientError(
      `HTTP response exceeds maximum allowed size of ${maxBytes} bytes`,
    );
  }
  return buf;
}

export async function readResponseTextCapped(
  resp: Response,
  maxBytes = MAX_HTTP_RESPONSE_BYTES,
): Promise<string> {
  return utf8Decode(await readResponseBytesCapped(resp, maxBytes));
}

export function normalizeHostname(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
}

export function validateNexusRelayUrl(relayUrl: string): string {
  const cleaned = relayUrl.trim().replace(/\/+$/, "");
  if (!cleaned) {
    throw new CampfireClientError("Nexus relayUrl must not be empty");
  }
  for (let i = 0; i < cleaned.length; i++) {
    const code = cleaned.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || /\s/.test(cleaned[i]!)) {
      throw new CampfireClientError("Nexus relayUrl must not contain whitespace or control chars");
    }
  }
  if (cleaned.includes("#")) {
    throw new CampfireClientError("Nexus relayUrl must not contain fragments");
  }
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new CampfireClientError(`Invalid Nexus relayUrl: ${relayUrl}`);
  }
  const authority = cleaned.split("/")[2] ?? "";
  if (parsed.username || parsed.password || authority.includes("@")) {
    throw new CampfireClientError("Nexus relayUrl must not contain userinfo credentials");
  }
  const host = normalizeHostname(parsed.hostname);
  if (!host) {
    throw new CampfireClientError(`Nexus relayUrl missing hostname: ${relayUrl}`);
  }
  if (parsed.protocol === "http:") {
    if (!LOOPBACK_HOSTS.has(host)) {
      throw new CampfireClientError(
        `Insecure Nexus relayUrl scheme http: for host ${host}; https:// is required outside localhost/loopback`,
      );
    }
  } else if (parsed.protocol !== "https:") {
    throw new CampfireClientError(
      `Unsupported Nexus relayUrl scheme ${parsed.protocol}; https:// is required`,
    );
  }
  return cleaned;
}

export function validateWellKnownInfo(
  data: WellKnownServerInfo,
  queriedUrl: string,
  requireFederationEnabled = false,
): WellKnownServerInfo {
  const rawDomain = String(data.domain);
  const domainNorm = normalizeHostname(rawDomain);
  const apiBaseUrl = String(data.api_base_url).trim();
  const federationEnabled = Boolean(data.federation_enabled);

  let parsedApi: URL;
  try {
    parsedApi = new URL(apiBaseUrl);
  } catch {
    throw new CampfireClientError(`Invalid well-known api_base_url: ${JSON.stringify(apiBaseUrl)}`);
  }

  const apiScheme = parsedApi.protocol.toLowerCase();
  const apiHost = normalizeHostname(parsedApi.hostname);
  if (!apiHost) {
    throw new CampfireClientError(
      `Invalid well-known api_base_url (missing hostname): ${JSON.stringify(apiBaseUrl)}`,
    );
  }
  if (apiScheme === "http:") {
    if (!LOOPBACK_HOSTS.has(apiHost)) {
      throw new CampfireClientError(
        `Insecure well-known api_base_url scheme '${apiScheme}' for host '${apiHost}'; https:// is required outside localhost/loopback`,
      );
    }
  } else if (apiScheme !== "https:") {
    throw new CampfireClientError(
      `Unsupported well-known api_base_url scheme '${apiScheme}'; https:// is required`,
    );
  }

  let targetHost = "";
  try {
    targetHost = normalizeHostname(new URL(queriedUrl).hostname);
  } catch {
    targetHost = "";
  }
  if (targetHost && apiHost !== targetHost) {
    throw new CampfireClientError(
      `Well-known api_base_url host '${apiHost}' does not match queried domain '${targetHost}'`,
    );
  }
  if (domainNorm && targetHost && domainNorm !== targetHost) {
    throw new CampfireClientError(
      `Well-known domain '${rawDomain}' does not match queried domain '${targetHost}'`,
    );
  }
  if (requireFederationEnabled && !federationEnabled) {
    throw new CampfireClientError(`Federation is disabled on '${targetHost || domainNorm}'`);
  }

  return {
    domain: rawDomain,
    api_base_url: apiBaseUrl,
    api_version: String(data.api_version),
    pqc_suite_version: String(data.pqc_suite_version),
    server_sig_fingerprint_sha384: String(data.server_sig_fingerprint_sha384),
    federation_enabled: federationEnabled,
  };
}

function escapeAsciiJsonString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    if (ch === 0x22) out += '\\"';
    else if (ch === 0x5c) out += "\\\\";
    else if (ch === 0x08) out += "\\b";
    else if (ch === 0x0c) out += "\\f";
    else if (ch === 0x0a) out += "\\n";
    else if (ch === 0x0d) out += "\\r";
    else if (ch === 0x09) out += "\\t";
    else if (ch < 0x20 || ch >= 0x7f) {
      out += `\\u${ch.toString(16).padStart(4, "0")}`;
    } else {
      out += s[i]!;
    }
  }
  return `${out}"`;
}

export function canonicalJsonCompactPortable(obj: unknown): string {
  if (obj === null || obj === undefined) return "null";
  if (typeof obj === "boolean") return obj ? "true" : "false";
  if (typeof obj === "number") {
    if (!Number.isFinite(obj)) {
      throw new CampfireClientError("Non-finite numbers are not valid canonical JSON");
    }
    return JSON.stringify(obj);
  }
  if (typeof obj === "string") return escapeAsciiJsonString(obj);
  if (Array.isArray(obj)) {
    return `[${obj.map((item) => canonicalJsonCompactPortable(item)).join(",")}]`;
  }
  if (typeof obj === "object") {
    const rec = obj as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    return `{${keys
      .map((k) => `${escapeAsciiJsonString(k)}:${canonicalJsonCompactPortable(rec[k])}`)
      .join(",")}}`;
  }
  throw new CampfireClientError(`Unsupported canonical JSON value type: ${typeof obj}`);
}

export function parseCardUtcIsoPortable(raw: unknown, fieldName: string): Date {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new CampfireClientError(`${fieldName} must be a non-empty ISO-8601 UTC string`);
  }
  const text = raw.trim();
  const match = UTC_ISO_RE.exec(text);
  if (!match) {
    throw new CampfireClientError(`${fieldName} must be UTC ISO-8601 (ending in Z or +00:00)`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracStr = match[7] ?? "";
  const ms = fracStr ? Math.floor(Number(`0.${fracStr}`) * 1000) : 0;
  const parsed = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day ||
    parsed.getUTCHours() !== hour ||
    parsed.getUTCMinutes() !== minute ||
    parsed.getUTCSeconds() !== second
  ) {
    throw new CampfireClientError(`${fieldName} is not a valid calendar timestamp`);
  }
  return parsed;
}

function cardHasControlOrWs(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || /\s/.test(value[i]!)) return true;
  }
  return false;
}

function decodeB64Exact(raw: unknown, fieldName: string, exactLen: number): Uint8Array {
  if (typeof raw !== "string") {
    throw new CampfireClientError(`${fieldName} must be a non-empty base64 string`);
  }
  const cleaned = raw.trim();
  if (!cleaned || !CANONICAL_B64_RE.test(cleaned)) {
    throw new CampfireClientError(`${fieldName} is not valid base64`);
  }
  const decoded = b64Decode(cleaned);
  if (decoded.byteLength !== exactLen) {
    throw new CampfireClientError(`${fieldName} must decode to exactly ${exactLen} bytes`);
  }
  return decoded;
}

export interface VerifyServerCardPortableOptions {
  expectedDomain?: string;
  expectedFingerprint?: string;
  allowLoopbackHttp?: boolean;
  allowlistHosts?: string[];
  now?: Date | number;
}

export async function verifyServerCardEnvelopePortable(
  cryptoProvider: CampfireCryptoProvider,
  envelope: unknown,
  options: VerifyServerCardPortableOptions = {},
): Promise<VerifiedServerCard> {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new CampfireClientError("Server card envelope must be a JSON object");
  }
  const env = envelope as Record<string, unknown>;
  const card = env.card;
  const sigB64 = env.signature;
  if (!card || typeof card !== "object" || Array.isArray(card)) {
    throw new CampfireClientError("Server card envelope missing 'card' object");
  }
  if (typeof sigB64 !== "string" || !sigB64.trim()) {
    throw new CampfireClientError("Server card envelope missing 'signature' string");
  }
  const cardObj = card as Record<string, unknown>;
  if (cardObj.schema_version !== SERVER_CARD_SCHEMA_VERSION) {
    throw new CampfireClientError("Unsupported server card schema_version");
  }
  const domain = cardObj.domain;
  if (typeof domain !== "string" || domain !== domain.toLowerCase() || !CARD_DOMAIN_RE.test(domain)) {
    throw new CampfireClientError("Invalid server card domain");
  }
  if (
    options.expectedDomain !== undefined &&
    domain !== options.expectedDomain.trim().toLowerCase()
  ) {
    throw new CampfireClientError(
      `Server card domain mismatch: got ${domain}, expected ${options.expectedDomain}`,
    );
  }
  const apiBaseUrl = cardObj.api_base_url;
  if (typeof apiBaseUrl !== "string" || !apiBaseUrl.trim()) {
    throw new CampfireClientError("Server card missing api_base_url");
  }
  const cleanedApi = apiBaseUrl.trim();
  if (cardHasControlOrWs(cleanedApi) || cleanedApi.includes("#")) {
    throw new CampfireClientError("api_base_url must not contain whitespace, control chars, or fragments");
  }
  let parsedApi: URL;
  try {
    parsedApi = new URL(cleanedApi);
  } catch {
    throw new CampfireClientError("api_base_url is malformed");
  }
  const authority = cleanedApi.split("/")[2] ?? "";
  if (parsedApi.username || parsedApi.password || authority.includes("@")) {
    throw new CampfireClientError("api_base_url must not contain userinfo credentials");
  }
  const baseHost = normalizeHostname(parsedApi.hostname);
  if (!baseHost || (baseHost !== domain && !baseHost.endsWith(`.${domain}`))) {
    throw new CampfireClientError(`api_base_url host ${baseHost} does not match domain ${domain}`);
  }
  const allowSet = new Set(
    (options.allowlistHosts ?? []).filter((h) => h && h.trim()).map(normalizeHostname),
  );
  if (parsedApi.protocol === "http:") {
    const isAllowedLoopback = Boolean(options.allowLoopbackHttp) && LOOPBACK_HOSTS.has(baseHost);
    if (!isAllowedLoopback && !allowSet.has(baseHost)) {
      throw new CampfireClientError(
        `Insecure api_base_url scheme http: for host ${baseHost}; https:// is required`,
      );
    }
  } else if (parsedApi.protocol !== "https:") {
    throw new CampfireClientError(
      `Unsupported api_base_url scheme ${parsedApi.protocol}; https:// is required`,
    );
  }
  const communityName = cardObj.community_name;
  if (
    typeof communityName !== "string" ||
    communityName.length < 1 ||
    communityName.length > SERVER_CARD_MAX_COMMUNITY_NAME_LEN
  ) {
    throw new CampfireClientError(
      `community_name must be 1..${SERVER_CARD_MAX_COMMUNITY_NAME_LEN} chars`,
    );
  }
  const description = cardObj.description;
  if (typeof description !== "string" || description.length > SERVER_CARD_MAX_DESCRIPTION_LEN) {
    throw new CampfireClientError(`description must be 0..${SERVER_CARD_MAX_DESCRIPTION_LEN} chars`);
  }
  if (!Array.isArray(cardObj.tags) || cardObj.tags.length > SERVER_CARD_MAX_TAGS) {
    throw new CampfireClientError("Invalid tags list");
  }
  for (const tag of cardObj.tags) {
    if (typeof tag !== "string" || !CARD_TAG_RE.test(tag)) {
      throw new CampfireClientError(`invalid tag ${String(tag)}`);
    }
  }
  if (cardObj.public_link !== null && typeof cardObj.public_link !== "string") {
    throw new CampfireClientError("public_link must be a string or null");
  }
  if (typeof cardObj.public_link === "string" && cardObj.public_link) {
    if (
      cardObj.public_link.length > SERVER_CARD_MAX_PUBLIC_LINK_LEN ||
      cardHasControlOrWs(cardObj.public_link) ||
      cardObj.public_link.includes("#")
    ) {
      throw new CampfireClientError("Invalid public_link");
    }
    const pl = new URL(cardObj.public_link);
    if (pl.protocol !== "https:" || pl.username || pl.password) {
      throw new CampfireClientError("public_link must use https:// without credentials");
    }
  }
  if (typeof cardObj.require_invite !== "boolean") {
    throw new CampfireClientError("require_invite must be a boolean");
  }
  if (!Array.isArray(cardObj.listed_rooms) || cardObj.listed_rooms.length > SERVER_CARD_MAX_ROOMS) {
    throw new CampfireClientError("Invalid listed_rooms");
  }
  for (const room of cardObj.listed_rooms) {
    if (!room || typeof room !== "object" || Array.isArray(room)) {
      throw new CampfireClientError("each listed_rooms entry must be an object");
    }
    const r = room as Record<string, unknown>;
    for (const k of CARD_REQUIRED_ROOM_KEYS) {
      if (!(k in r)) throw new CampfireClientError("listed_rooms entry missing required fields");
    }
    if (typeof r.type !== "string" || !CARD_ALLOWED_ROOM_TYPES.has(r.type)) {
      throw new CampfireClientError("listed_rooms.type invalid");
    }
    if (typeof r.federation_access !== "string" || !CARD_ALLOWED_FED_ACCESS.has(r.federation_access)) {
      throw new CampfireClientError("listed_rooms.federation_access invalid");
    }
  }
  if (!Array.isArray(cardObj.linked_portals) || cardObj.linked_portals.length > SERVER_CARD_MAX_PORTALS) {
    throw new CampfireClientError("Invalid linked_portals");
  }
  for (const entry of cardObj.linked_portals) {
    if (typeof entry !== "string" || entry !== entry.toLowerCase() || !CARD_DOMAIN_RE.test(entry)) {
      throw new CampfireClientError(`invalid linked_portals domain: ${String(entry)}`);
    }
  }

  const pubBytes = decodeB64Exact(cardObj.server_sig_public_key, "server_sig_public_key", HYBRID_SIG_PUB_LEN);
  const fpHex = cardObj.server_sig_fingerprint_sha384;
  if (typeof fpHex !== "string" || !HEX_SHA384_LOWER_RE.test(fpHex)) {
    throw new CampfireClientError("server_sig_fingerprint_sha384 must be 96 lowercase hex chars");
  }
  const actualFp = hexEncode(await cryptoProvider.sigFingerprintSha384(pubBytes)).toLowerCase();
  if (!constantTimeEqual(utf8Encode(actualFp), utf8Encode(fpHex))) {
    throw new CampfireClientError("server_sig_fingerprint_sha384 does not match public key");
  }
  if (
    options.expectedFingerprint !== undefined &&
    !constantTimeEqual(utf8Encode(actualFp), utf8Encode(options.expectedFingerprint.trim().toLowerCase()))
  ) {
    throw new CampfireClientError("Server card signing key does not match expected fingerprint");
  }

  const issuedAt = parseCardUtcIsoPortable(cardObj.issued_at, "issued_at");
  const expiresAt = parseCardUtcIsoPortable(cardObj.expires_at, "expires_at");
  const refNowMs =
    options.now === undefined
      ? Date.now()
      : options.now instanceof Date
        ? options.now.getTime()
        : options.now * 1000;
  const ttlSeconds = (expiresAt.getTime() - issuedAt.getTime()) / 1000;
  if (ttlSeconds <= 0 || ttlSeconds > SERVER_CARD_MAX_TTL_SECONDS) {
    throw new CampfireClientError(`Server card TTL must be in (0, ${SERVER_CARD_MAX_TTL_SECONDS}] seconds`);
  }
  if (issuedAt.getTime() > refNowMs + SERVER_CARD_MAX_CLOCK_SKEW_SECONDS * 1000) {
    throw new CampfireClientError("Server card issued_at is too far in the future");
  }
  if (expiresAt.getTime() <= refNowMs) {
    throw new CampfireClientError("Server card has expired");
  }

  const sigBytes = decodeB64Exact(sigB64, "signature", HYBRID_SIG_LEN);
  const canonicalBytes = utf8Encode(canonicalJsonCompactPortable(cardObj));
  const ok = await cryptoProvider.hybridVerify(pubBytes, SERVER_CARD_SIG_DOMAIN, canonicalBytes, sigBytes);
  if (!ok) {
    throw new CampfireClientError("Invalid hybrid Ed25519+ML-DSA-65 server card signature");
  }

  return {
    domain,
    card: cardObj as unknown as ServerCard,
    signature: sigB64.trim(),
    fingerprint_sha384: actualFp,
    issued_at: issuedAt,
    expires_at: expiresAt,
    raw_card: { ...cardObj },
    signature_verified: true,
  };
}
