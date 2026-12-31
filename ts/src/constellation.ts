/**
 * Phase 19 — Constellation Supernode Mesh verification & constants (Apache-2.0).
 *
 * Browser / Tauri WebView safe: ZERO `node:*` imports and ZERO `Buffer` references.
 * Byte-for-byte compatible with `campfire-sdk/vectors/pqc_constellation_v1_vectors.json`.
 */

import { b64Decode, b64Encode, hexDecode, hexEncode, utf8Decode, utf8Encode } from "./bytes.ts";

export const CONSTELLATION_VOUCHER_SIG_DOMAIN = utf8Encode("campfire-constellation-voucher-v1|");
export const CONSTELLATION_ROSTER_SIG_DOMAIN = utf8Encode("campfire-constellation-roster-v1|");
export const CONSTELLATION_MESH_SYNC_SIG_DOMAIN = utf8Encode("campfire-constellation-mesh-sync-v1|");
export const CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN = utf8Encode(
  "campfire-constellation-locator-v1|",
);

export const MAX_CONSTELLATION_VOUCHER_TTL_SECONDS = 43200;
export const VOUCHER_V2_PREFIX = "cfv2.";
export const MAX_VOUCHER_HEADER_BYTES = 16384;
export const MAX_MESH_ROSTER_TTL_SECONDS = 7 * 86400;
export const MAX_MESH_ROSTER_PEERS = 16;
export const MAX_SYNC_TOMBSTONES = 500;
export const MAX_SYNC_LOCATORS = 1000;
export const MAX_CONSTELLATION_HUBS = 5;

export const HYBRID_SIG_PUB_LEN_CONSTELLATION = 1984;
export const HYBRID_SIG_LEN_CONSTELLATION = 3373;

const HEX96_RE = /^[0-9a-f]{96}$/;
const B64U_RE = /^[A-Za-z0-9_-]+=*$/;
const STANDARD_V1_VOUCHER_KEYS = new Set([
  "v",
  "issuer_nexus_id",
  "issuer_nexus_url",
  "domain",
  "community_id",
  "api_base_url",
  "server_sig_fingerprint_sha384",
  "issued_at",
  "expires_at",
]);

function b64uEncode(raw: Uint8Array): string {
  return b64Encode(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(val: string, fieldName = "value"): Uint8Array {
  if (typeof val !== "string" || !val || /\s/.test(val)) {
    throw new ConstellationVerificationError(`Invalid base64url ${fieldName}`);
  }
  if (!B64U_RE.test(val)) {
    throw new ConstellationVerificationError(`Invalid base64url characters in ${fieldName}`);
  }
  const unpadded = val.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) {
    throw new ConstellationVerificationError(`Invalid base64url length in ${fieldName}`);
  }
  const padLen = (4 - (unpadded.length % 4)) % 4;
  const standard = unpadded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  try {
    return b64Decode(standard);
  } catch {
    throw new ConstellationVerificationError(`Malformed base64url ${fieldName}`);
  }
}

/**
 * Pack a v1 ConstellationVoucher envelope into single-pass `cfv2.` wire form (< 4.8 KiB).
 */
export function encodeConstellationVoucherV2(envelope: unknown): string {
  if (!isPlainObject(envelope)) {
    throw new ConstellationVerificationError("Voucher envelope must be an object");
  }
  const voucher = envelope.voucher;
  if (!isPlainObject(voucher) || voucher.v !== 1) {
    throw new ConstellationVerificationError("Voucher payload must be a v1 object");
  }
  const sigBytes = decodeExact(envelope.signature, HYBRID_SIG_LEN_CONSTELLATION, "voucher.signature");

  const domain = voucher.domain;
  const issuerUrl = voucher.issuer_nexus_url;
  const apiBaseUrl = voucher.api_base_url;
  const issuerId = voucher.issuer_nexus_id;
  const serverFp = voucher.server_sig_fingerprint_sha384;
  const communityId = voucher.community_id;
  const issuedAt = voucher.issued_at;
  const expiresAt = voucher.expires_at;

  if (typeof domain !== "string" || !domain.trim()) {
    throw new ConstellationVerificationError("Voucher domain must be non-empty");
  }
  if (typeof issuerUrl !== "string" || !issuerUrl.trim()) {
    throw new ConstellationVerificationError("Voucher issuer_nexus_url must be non-empty");
  }
  if (typeof apiBaseUrl !== "string" || !apiBaseUrl.trim()) {
    throw new ConstellationVerificationError("Voucher api_base_url must be non-empty");
  }
  if (typeof issuerId !== "string" || !HEX96_RE.test(issuerId.trim().toLowerCase())) {
    throw new ConstellationVerificationError("Invalid issuer_nexus_id");
  }
  if (typeof serverFp !== "string" || !HEX96_RE.test(serverFp.trim().toLowerCase())) {
    throw new ConstellationVerificationError("Invalid server_sig_fingerprint_sha384");
  }
  if (!isStrictInt(issuedAt) || !isStrictInt(expiresAt) || expiresAt <= issuedAt) {
    throw new ConstellationVerificationError("issued_at and expires_at must be valid integers");
  }

  const normDomain = domain.trim().toLowerCase();
  const compact: Record<string, unknown> = {
    d: normDomain,
    i: b64uEncode(hexDecode(issuerId.trim().toLowerCase())),
    u: issuerUrl.trim().replace(/\/+$/, ""),
    f: b64uEncode(hexDecode(serverFp.trim().toLowerCase())),
    t: issuedAt,
    l: expiresAt - issuedAt,
  };
  const normApi = apiBaseUrl.trim().replace(/\/+$/, "");
  if (normApi !== `https://${normDomain}`) {
    compact.a = normApi;
  }
  if (communityId !== null && communityId !== undefined) {
    if (typeof communityId !== "string" || !HEX96_RE.test(communityId.trim().toLowerCase())) {
      throw new ConstellationVerificationError("Invalid community_id");
    }
    compact.c = b64uEncode(hexDecode(communityId.trim().toLowerCase()));
  }
  const extras: Record<string, unknown> = {};
  let hasExtras = false;
  for (const [k, v] of Object.entries(voucher)) {
    if (!STANDARD_V1_VOUCHER_KEYS.has(k)) {
      extras[k] = v;
      hasExtras = true;
    }
  }
  if (hasExtras) {
    compact.x = extras;
  }
  const claimsBytes = canonicalJsonCompactAscii(compact);
  return `${VOUCHER_V2_PREFIX}${b64uEncode(claimsBytes)}.${b64uEncode(sigBytes)}`;
}

/**
 * Decode either compact `cfv2.` or legacy `v1` base64-JSON voucher header into a v1 envelope.
 */
export function decodeConstellationVoucherHeader(rawHeader: string): Record<string, unknown> {
  const cleaned = (rawHeader || "").trim();
  if (!cleaned || cleaned.length > MAX_VOUCHER_HEADER_BYTES) {
    throw new ConstellationVerificationError("Missing or oversized constellation voucher header");
  }
  if (cleaned.startsWith(VOUCHER_V2_PREFIX)) {
    const parts = cleaned.split(".");
    if (parts.length !== 3 || parts[0] !== "cfv2") {
      throw new ConstellationVerificationError("Malformed cfv2 constellation voucher format");
    }
    const claimsBytes = b64uDecode(parts[1], "claims");
    const sigBytes = b64uDecode(parts[2], "signature");
    if (sigBytes.byteLength !== HYBRID_SIG_LEN_CONSTELLATION) {
      throw new ConstellationVerificationError(
        `Invalid cfv2 voucher signature length: ${sigBytes.byteLength}`,
      );
    }
    let claims: unknown;
    try {
      claims = JSON.parse(utf8Decode(claimsBytes));
    } catch {
      throw new ConstellationVerificationError("Malformed cfv2 voucher claims JSON");
    }
    if (!isPlainObject(claims)) {
      throw new ConstellationVerificationError("cfv2 voucher claims must be an object");
    }
    const domain = claims.d;
    const issuerUrl = claims.u;
    const issuerIdRaw = claims.i;
    const serverFpRaw = claims.f;
    const issuedAt = claims.t;
    const ttl = claims.l;
    if (typeof domain !== "string" || !domain.trim()) {
      throw new ConstellationVerificationError("cfv2 voucher domain missing");
    }
    if (typeof issuerUrl !== "string" || !issuerUrl.trim()) {
      throw new ConstellationVerificationError("cfv2 voucher issuer_nexus_url missing");
    }
    if (!isStrictInt(issuedAt) || !isStrictInt(ttl) || ttl <= 0) {
      throw new ConstellationVerificationError("cfv2 voucher issued_at/ttl invalid");
    }
    const issuerIdBytes = b64uDecode(String(issuerIdRaw ?? ""), "issuer_nexus_id");
    const serverFpBytes = b64uDecode(String(serverFpRaw ?? ""), "server_sig_fingerprint_sha384");
    if (issuerIdBytes.byteLength !== 48 || serverFpBytes.byteLength !== 48) {
      throw new ConstellationVerificationError("cfv2 voucher fingerprint fields must be 48 bytes");
    }
    let communityId: string | null = null;
    if (claims.c !== null && claims.c !== undefined) {
      const cidBytes = b64uDecode(String(claims.c), "community_id");
      if (cidBytes.byteLength !== 48) {
        throw new ConstellationVerificationError("cfv2 voucher community_id must be 48 bytes");
      }
      communityId = hexEncode(cidBytes);
    }
    const apiBaseUrl = "a" in claims ? claims.a : `https://${domain}`;
    if (typeof apiBaseUrl !== "string" || !apiBaseUrl.trim()) {
      throw new ConstellationVerificationError("cfv2 voucher api_base_url must be non-empty");
    }
    const voucher: Record<string, unknown> = {
      v: 1,
      issuer_nexus_id: hexEncode(issuerIdBytes),
      issuer_nexus_url: issuerUrl,
      domain,
      community_id: communityId,
      api_base_url: apiBaseUrl,
      server_sig_fingerprint_sha384: hexEncode(serverFpBytes),
      issued_at: issuedAt,
      expires_at: issuedAt + ttl,
    };
    if (claims.x !== undefined && claims.x !== null) {
      if (!isPlainObject(claims.x)) {
        throw new ConstellationVerificationError("cfv2 voucher extras must be an object");
      }
      for (const [k, v] of Object.entries(claims.x)) {
        if (!(k in voucher)) {
          voucher[k] = v;
        }
      }
    }
    return {
      voucher,
      signature: b64Encode(sigBytes),
    };
  }

  let envelope: unknown;
  try {
    envelope = JSON.parse(utf8Decode(b64Decode(cleaned)));
  } catch {
    throw new ConstellationVerificationError("Malformed constellation voucher encoding");
  }
  if (!isPlainObject(envelope) || !isPlainObject(envelope.voucher)) {
    throw new ConstellationVerificationError("Malformed constellation voucher envelope");
  }
  return envelope;
}

export interface ConstellationVerifierDeps {
  verifyHybridSignature(
    pubKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    domainPrefix: Uint8Array,
  ): Promise<boolean> | boolean;
  sha384Hex(data: Uint8Array): Promise<string> | string;
}

export class ConstellationVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConstellationVerificationError";
  }
}

function escapeAsciiJsonString(value: string): string {
  const raw = JSON.stringify(value);
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code > 0x7f) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += raw[i];
    }
  }
  return out;
}

function serializeCanonicalAscii(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new ConstellationVerificationError("Non-finite number in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return escapeAsciiJsonString(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeCanonicalAscii(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    const parts: string[] = [];
    for (const k of keys) {
      const v = rec[k];
      if (v === undefined) continue;
      parts.push(`${escapeAsciiJsonString(k)}:${serializeCanonicalAscii(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new ConstellationVerificationError(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalJsonCompactAscii(obj: unknown): Uint8Array {
  return utf8Encode(serializeCanonicalAscii(obj));
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isStrictInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v);
}

function normUrl(raw: unknown, fieldName: string): string {
  if (typeof raw !== "string") {
    throw new ConstellationVerificationError(`${fieldName} must be a string`);
  }
  const cleaned = raw.trim().replace(/\/+$/, "");
  if (!cleaned || (!cleaned.startsWith("https://") && !cleaned.startsWith("http://"))) {
    throw new ConstellationVerificationError(`${fieldName} must be a valid http(s) URL`);
  }
  return cleaned;
}

function decodeExact(raw: unknown, expectedLen: number, fieldName: string): Uint8Array {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new ConstellationVerificationError(`${fieldName} must be a non-empty base64 string`);
  }
  let decoded: Uint8Array;
  try {
    decoded = b64Decode(raw);
  } catch {
    throw new ConstellationVerificationError(`${fieldName} is not valid base64`);
  }
  if (decoded.byteLength !== expectedLen) {
    throw new ConstellationVerificationError(
      `${fieldName} must be ${expectedLen} bytes, got ${decoded.byteLength}`,
    );
  }
  return decoded;
}

export async function defaultSha384Hex(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await globalThis.crypto.subtle.digest("SHA-384", copy.buffer);
  return hexEncode(new Uint8Array(digest));
}

export async function verifyConstellationVoucher(
  envelope: unknown,
  issuerSigPub: Uint8Array,
  deps: ConstellationVerifierDeps,
  options: { now: number; maxClockSkewSeconds?: number },
): Promise<Record<string, unknown>> {
  const skew = options.maxClockSkewSeconds ?? 300;
  if (!isPlainObject(envelope)) {
    throw new ConstellationVerificationError("Voucher envelope must be an object");
  }
  const voucher = envelope.voucher;
  if (!isPlainObject(voucher)) {
    throw new ConstellationVerificationError("Voucher payload must be an object");
  }
  if (voucher.v !== 1) {
    throw new ConstellationVerificationError("Unsupported voucher version");
  }
  const issuerId = voucher.issuer_nexus_id;
  if (typeof issuerId !== "string" || !HEX96_RE.test(issuerId)) {
    throw new ConstellationVerificationError("Invalid issuer_nexus_id");
  }
  if ((await deps.sha384Hex(issuerSigPub)).toLowerCase() !== issuerId) {
    throw new ConstellationVerificationError("issuer_nexus_id does not match issuer public key");
  }
  normUrl(voucher.issuer_nexus_url, "issuer_nexus_url");
  normUrl(voucher.api_base_url, "api_base_url");
  if (typeof voucher.domain !== "string" || !voucher.domain.trim()) {
    throw new ConstellationVerificationError("Voucher domain must be non-empty");
  }
  if (
    typeof voucher.server_sig_fingerprint_sha384 !== "string" ||
    !HEX96_RE.test(voucher.server_sig_fingerprint_sha384)
  ) {
    throw new ConstellationVerificationError("Invalid server_sig_fingerprint_sha384");
  }
  if (
    voucher.community_id !== null &&
    voucher.community_id !== undefined &&
    (typeof voucher.community_id !== "string" || !HEX96_RE.test(voucher.community_id))
  ) {
    throw new ConstellationVerificationError("Invalid community_id");
  }
  const issuedAt = voucher.issued_at;
  const expiresAt = voucher.expires_at;
  if (!isStrictInt(issuedAt) || !isStrictInt(expiresAt)) {
    throw new ConstellationVerificationError("issued_at and expires_at must be integers");
  }
  if (expiresAt <= issuedAt || expiresAt - issuedAt > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS) {
    throw new ConstellationVerificationError("Invalid voucher TTL bounds");
  }
  if (issuedAt > options.now + skew) {
    throw new ConstellationVerificationError("Voucher issued_at is too far in the future");
  }
  if (expiresAt < options.now - skew) {
    throw new ConstellationVerificationError("Voucher has expired");
  }
  const sigBytes = decodeExact(envelope.signature, HYBRID_SIG_LEN_CONSTELLATION, "voucher.signature");
  const ok = await deps.verifyHybridSignature(
    issuerSigPub,
    canonicalJsonCompactAscii(voucher),
    sigBytes,
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
  );
  if (!ok) {
    throw new ConstellationVerificationError("Invalid ConstellationVoucher hybrid signature");
  }
  return voucher;
}

export async function verifyConstellationMeshRoster(
  envelope: unknown,
  issuerSigPub: Uint8Array,
  deps: ConstellationVerifierDeps,
  options: { now: number; maxClockSkewSeconds?: number },
): Promise<Record<string, unknown>> {
  const skew = options.maxClockSkewSeconds ?? 300;
  if (!isPlainObject(envelope)) {
    throw new ConstellationVerificationError("Roster envelope must be an object");
  }
  const roster = envelope.roster;
  if (!isPlainObject(roster)) {
    throw new ConstellationVerificationError("Roster payload must be an object");
  }
  if (roster.v !== 1) {
    throw new ConstellationVerificationError("Unsupported roster version");
  }
  const nexusId = roster.nexus_id;
  if (typeof nexusId !== "string" || !HEX96_RE.test(nexusId)) {
    throw new ConstellationVerificationError("Invalid roster nexus_id");
  }
  if ((await deps.sha384Hex(issuerSigPub)).toLowerCase() !== nexusId) {
    throw new ConstellationVerificationError("Roster nexus_id does not match issuer key");
  }
  normUrl(roster.nexus_url, "roster.nexus_url");
  const issuedAt = roster.issued_at;
  const expiresAt = roster.expires_at;
  if (!isStrictInt(issuedAt) || !isStrictInt(expiresAt)) {
    throw new ConstellationVerificationError("roster.issued_at and expires_at must be integers");
  }
  if (expiresAt <= issuedAt || expiresAt - issuedAt > MAX_MESH_ROSTER_TTL_SECONDS) {
    throw new ConstellationVerificationError("Invalid roster TTL bounds");
  }
  if (issuedAt > options.now + skew) {
    throw new ConstellationVerificationError("Roster issued_at is too far in the future");
  }
  if (expiresAt < options.now - skew) {
    throw new ConstellationVerificationError("Roster has expired");
  }
  const peers = roster.peers;
  if (!Array.isArray(peers) || peers.length > MAX_MESH_ROSTER_PEERS) {
    throw new ConstellationVerificationError("Invalid roster peers list");
  }
  const seen = new Set<string>();
  for (const p of peers) {
    if (!isPlainObject(p)) {
      throw new ConstellationVerificationError("Each roster peer must be an object");
    }
    const pid = p.nexus_id;
    if (typeof pid !== "string" || !HEX96_RE.test(pid)) {
      throw new ConstellationVerificationError("Invalid peer nexus_id in roster");
    }
    if (pid === nexusId || seen.has(pid)) {
      throw new ConstellationVerificationError("Duplicate or self-referencing peer in roster");
    }
    seen.add(pid);
    normUrl(p.url, "peer.url");
    const pubRaw = decodeExact(p.nexus_sig_pub, HYBRID_SIG_PUB_LEN_CONSTELLATION, "peer.nexus_sig_pub");
    if ((await deps.sha384Hex(pubRaw)).toLowerCase() !== pid) {
      throw new ConstellationVerificationError("Roster peer nexus_id does not match peer pubkey");
    }
    if (typeof p.accept_failover !== "boolean") {
      throw new ConstellationVerificationError("peer.accept_failover must be boolean");
    }
  }
  const sigBytes = decodeExact(envelope.signature, HYBRID_SIG_LEN_CONSTELLATION, "roster.signature");
  const ok = await deps.verifyHybridSignature(
    issuerSigPub,
    canonicalJsonCompactAscii(roster),
    sigBytes,
    CONSTELLATION_ROSTER_SIG_DOMAIN,
  );
  if (!ok) {
    throw new ConstellationVerificationError("Invalid ConstellationMeshRoster hybrid signature");
  }
  return roster;
}

export async function verifyMeshSyncPayload(
  payload: unknown,
  sigB64: unknown,
  senderSigPub: Uint8Array,
  deps: ConstellationVerifierDeps,
  options: { now: number; maxClockSkewSeconds?: number },
): Promise<Record<string, unknown>> {
  const skew = options.maxClockSkewSeconds ?? 300;
  if (!isPlainObject(payload)) {
    throw new ConstellationVerificationError("Sync payload must be an object");
  }
  if (payload.v !== 1) {
    throw new ConstellationVerificationError("Unsupported sync payload version");
  }
  const senderId = payload.sender_nexus_id;
  if (typeof senderId !== "string" || !HEX96_RE.test(senderId)) {
    throw new ConstellationVerificationError("Invalid sender_nexus_id");
  }
  if ((await deps.sha384Hex(senderSigPub)).toLowerCase() !== senderId) {
    throw new ConstellationVerificationError("sender_nexus_id does not match sender key");
  }
  normUrl(payload.sender_nexus_url, "sender_nexus_url");
  const ts = payload.timestamp;
  if (!isStrictInt(ts) || Math.abs(options.now - ts) > skew) {
    throw new ConstellationVerificationError("Sync payload timestamp outside clock skew window");
  }
  const nonce = payload.nonce;
  if (typeof nonce !== "string" || nonce.length < 8 || nonce.length > 128) {
    throw new ConstellationVerificationError("Invalid sync nonce");
  }
  if (!Array.isArray(payload.delisted_tombstones) || payload.delisted_tombstones.length > MAX_SYNC_TOMBSTONES) {
    throw new ConstellationVerificationError("Invalid delisted_tombstones list");
  }
  if (!Array.isArray(payload.locators) || payload.locators.length > MAX_SYNC_LOCATORS) {
    throw new ConstellationVerificationError("Invalid locators list");
  }
  const sigBytes = decodeExact(sigB64, HYBRID_SIG_LEN_CONSTELLATION, "sync.signature");
  const ok = await deps.verifyHybridSignature(
    senderSigPub,
    canonicalJsonCompactAscii(payload),
    sigBytes,
    CONSTELLATION_MESH_SYNC_SIG_DOMAIN,
  );
  if (!ok) {
    throw new ConstellationVerificationError("Invalid ConstellationMeshSyncPayload hybrid signature");
  }
  return payload;
}

export async function verifyLocatorAttestation(
  envelope: Record<string, any>,
  deps: ConstellationVerifierDeps,
  options: { now: number; maxClockSkewSeconds?: number },
): Promise<Record<string, any>> {
  const skew = options.maxClockSkewSeconds ?? 300;
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new ConstellationVerificationError("Locator attestation envelope must be an object");
  }
  const att = envelope.attestation;
  if (!att || typeof att !== "object" || Array.isArray(att) || att.v !== 1) {
    throw new ConstellationVerificationError("Unsupported locator attestation payload");
  }
  const domain = typeof att.domain === "string" ? att.domain.trim().toLowerCase().replace(/\.$/, "") : "";
  if (!domain) {
    throw new ConstellationVerificationError("Locator attestation domain must be non-empty");
  }
  const apiUrl = normUrl(att.api_base_url, "attestation.api_base_url");
  let host = "";
  try {
    host = new URL(apiUrl).hostname.trim().toLowerCase().replace(/\.$/, "");
  } catch {
    throw new ConstellationVerificationError("Invalid attestation.api_base_url");
  }
  if (!host || (host !== domain && !host.endsWith(`.${domain}`))) {
    throw new ConstellationVerificationError("Locator attestation api_base_url host mismatch");
  }
  const cid = att.community_id;
  if (cid !== null && cid !== undefined && (typeof cid !== "string" || !HEX96_RE.test(cid))) {
    throw new ConstellationVerificationError("Invalid locator attestation community_id");
  }
  const pubBytes = decodeExact(att.server_sig_pub, HYBRID_SIG_PUB_LEN_CONSTELLATION, "attestation.server_sig_pub");
  const fp = att.server_sig_fingerprint_sha384;
  if (typeof fp !== "string" || !HEX96_RE.test(fp)) {
    throw new ConstellationVerificationError("Invalid locator attestation fingerprint");
  }
  if ((await deps.sha384Hex(pubBytes)).toLowerCase() !== fp) {
    throw new ConstellationVerificationError("Locator attestation pubkey mismatch");
  }
  const issuedAt = att.issued_at;
  const expiresAt = att.expires_at;
  if (!isStrictInt(issuedAt) || !isStrictInt(expiresAt)) {
    throw new ConstellationVerificationError("attestation timestamps must be integers");
  }
  if (expiresAt <= issuedAt || expiresAt - issuedAt > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS) {
    throw new ConstellationVerificationError("Invalid locator attestation TTL bounds");
  }
  if (issuedAt > options.now + skew || expiresAt < options.now - skew) {
    throw new ConstellationVerificationError("Locator attestation expired or not yet valid");
  }
  const sigBytes = decodeExact(envelope.signature, HYBRID_SIG_LEN_CONSTELLATION, "attestation.signature");
  const ok = await deps.verifyHybridSignature(
    pubBytes,
    canonicalJsonCompactAscii(att),
    sigBytes,
    CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
  );
  if (!ok) {
    throw new ConstellationVerificationError("Invalid locator attestation hybrid signature");
  }
  return att;
}

export type DmTrustTier = "local" | "peered" | "constellation" | "lease" | "open";

export interface DmTrustLike {
  peer_trust_tier?: DmTrustTier | string | null;
  is_peered_domain?: boolean | null;
}

export interface IceServerLike {
  urls: string | string[];
  username?: string;
  credential?: string;
  [key: string]: unknown;
}

export interface SafeIceSelection {
  mode: "direct" | "relay_only" | "blocked_no_turn";
  rtcConfig: { iceServers: IceServerLike[]; iceTransportPolicy: "all" | "relay" } | null;
  fallbackReason: string | null;
}

/**
 * Fail-closed check: returns `true` (treat as non-peered) whenever DM metadata
 * is missing, empty, or does not explicitly confirm `local` or `peered` trust.
 */
export function isNonPeeredFederatedDm(dm: DmTrustLike | null | undefined): boolean {
  if (!dm || typeof dm !== "object") return true;
  if (dm.is_peered_domain === false) return true;
  if (typeof dm.peer_trust_tier === "string") {
    const tier = dm.peer_trust_tier.trim().toLowerCase();
    if (tier === "constellation" || tier === "lease" || tier === "open") {
      return true;
    }
    if (tier === "local" || tier === "peered") {
      return false;
    }
  }
  if (dm.is_peered_domain === true) {
    return false;
  }
  return true;
}

function filterTurnServers(iceServers: readonly IceServerLike[]): IceServerLike[] {
  const out: IceServerLike[] = [];
  for (const entry of iceServers) {
    if (!entry || typeof entry !== "object") continue;
    const raw = entry.urls;
    const list =
      typeof raw === "string"
        ? [raw]
        : Array.isArray(raw)
          ? raw.filter((u): u is string => typeof u === "string")
          : [];
    const filtered = list.filter((u) => /^turns?:/i.test(u.trim()));
    if (filtered.length > 0) {
      out.push({
        ...entry,
        urls: typeof raw === "string" ? filtered[0] : filtered,
      });
    }
  }
  return out;
}

export interface ParsedContactCardInput {
  handle: string;
  introToken: string | null;
  fingerprintSha384: string | null;
}

/**
 * Browser-safe parser for Add Friend inputs accepting either a plain handle
 * (`user` / `user@domain`) or a `campfire://contact/<handle>?fp=...&intro=...` URI.
 * Preserves case on `intro_token`!
 */
export function parseContactCardInput(raw: string): ParsedContactCardInput {
  const trimmed = String(raw ?? "").trim();
  if (!/^campfire:\/\/contact\//i.test(trimmed)) {
    return {
      handle: trimmed.toLowerCase(),
      introToken: null,
      fingerprintSha384: null,
    };
  }
  const rest = trimmed.slice("campfire://contact/".length);
  const qIdx = rest.indexOf("?");
  const rawHandle = (qIdx >= 0 ? rest.slice(0, qIdx) : rest).trim();
  let decodedHandle = rawHandle;
  try {
    decodedHandle = decodeURIComponent(rawHandle);
  } catch {
    throw new Error("Invalid percent-encoding in contact card handle");
  }
  const handle = decodedHandle.trim().toLowerCase();
  if (!handle || !handle.includes("@")) {
    throw new Error("Contact card URI must contain a federated user@domain handle");
  }
  const params = new URLSearchParams(qIdx >= 0 ? rest.slice(qIdx + 1) : "");
  const introRaw = (params.get("intro") ?? "").trim();
  const fpRaw = (params.get("fp") ?? "").trim().toLowerCase();
  if (fpRaw && !/^[0-9a-f]{96}$/.test(fpRaw)) {
    throw new Error("Contact card fingerprint must be 96 lowercase hex characters");
  }
  return {
    handle,
    introToken: introRaw || null,
    fingerprintSha384: fpRaw || null,
  };
}

/**
 * Select an IP-privacy-safe ICE configuration for a DM WebRTC connection.
 * Non-peered federated DMs MUST NEVER emit `host` or `srflx` candidates.
 */
export function selectSafeIceConfig(
  iceServers: readonly IceServerLike[] | null | undefined,
  dm: DmTrustLike | null | undefined,
): SafeIceSelection {
  const servers = Array.isArray(iceServers) ? [...iceServers] : [];
  if (!isNonPeeredFederatedDm(dm)) {
    return {
      mode: "direct",
      rtcConfig: { iceServers: servers, iceTransportPolicy: "all" },
      fallbackReason: null,
    };
  }
  const turnOnly = filterTurnServers(servers);
  if (turnOnly.length > 0) {
    return {
      mode: "relay_only",
      rtcConfig: { iceServers: turnOnly, iceTransportPolicy: "relay" },
      fallbackReason: null,
    };
  }
  return {
    mode: "blocked_no_turn",
    rtcConfig: null,
    fallbackReason: "non_peered_dm_requires_turn_relay",
  };
}
