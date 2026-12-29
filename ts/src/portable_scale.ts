/**
 * Portable Phase 15 & Phase 16 scaling helpers for @campfire/sdk/browser.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Implements:
 * - Canonical JSON serialization matching Python/Node/GDScript byte-for-byte.
 * - M-of-N `DomainMigrationCertificate` verification against a pinned community root.
 * - `computeCommunityId` verification.
 * - Portable Hybrid PQ-TreeKEM commit signature verification & CEK derivation.
 *
 * Apache-2.0 License.
 */

import {
  b64Decode,
  b64Encode,
  concatBytes,
  constantTimeEqual,
  hexDecode,
  hexEncode,
  utf8Encode,
  zeroBytes,
} from "./bytes.ts";
import { HYBRID_SIG_LEN, HYBRID_SIG_PUB_LEN, type CampfireCryptoProvider } from "./provider.ts";

export const CEK_ENVELOPE_AAD_PREFIX = utf8Encode("campfire-cek-env-aad-v1|");
export const CEK_MERKLE_LEAF_DOMAIN = utf8Encode("campfire-cek-merkle-leaf-v1|");
export const CEK_MERKLE_NODE_DOMAIN = utf8Encode("campfire-cek-merkle-node-v1|");
export const CEK_MERKLE_BATCH_SIG_DOMAIN = utf8Encode("campfire-cek-merkle-batch-sig-v1|");
export const SHA384_DIGEST_LEN = 48;
export const MAX_MERKLE_PROOF_DEPTH = 32;

export const COMMUNITY_ROOT_DOMAIN = utf8Encode("campfire-community-root-v1|");
export const COMMUNITY_MIGRATION_SIG_DOMAIN = utf8Encode("campfire-community-migration-v1|");
export const TREEKEM_COMMIT_SIG_DOMAIN = utf8Encode("campfire-treekem-commit-sig-v2|");
export const TREEKEM_PATH_INFO = utf8Encode("campfire-treekem-path-v2|");
export const TREEKEM_CEK_INFO = utf8Encode("campfire-treekem-cek-v2|");
export const TREEKEM_NODE_PRIV_INFO = utf8Encode("campfire-treekem-node-priv-key-v2|");
export const TREEKEM_NODE_PRIV_AAD_PREFIX = utf8Encode("campfire-treekem-node-priv-v2|");
export const TREEKEM_WRAP_INFO = utf8Encode("campfire-treekem-wrap-v2|");
export const TREEKEM_WRAP_AAD_PREFIX = utf8Encode("campfire-treekem-wrap-aad-v2|");

const HEX96_LOWER_RE = /^[0-9a-f]{96}$/;
const HEX96_ANY_RE = /^[0-9a-fA-F]{96}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PIPE_BYTE = utf8Encode("|");

function toUtf8NoPipePortable(value: string, fieldName: string): Uint8Array {
  const bytes = utf8Encode(value);
  if (bytes.includes(0x7c)) {
    throw new Error(`AAD field '${fieldName}' must not contain '|'`);
  }
  return bytes;
}

function uuidToBytes16Portable(value: string | Uint8Array, fieldName: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== 16) {
      throw new Error(`${fieldName} bytes must be 16 bytes, got ${value.byteLength}`);
    }
    return value;
  }
  const trimmed = value.trim();
  if (!UUID_RE.test(trimmed)) {
    throw new Error(`${fieldName} must be a valid UUID string, got ${value}`);
  }
  return hexDecode(trimmed.replaceAll("-", "").toLowerCase());
}

export function decodeMerkleRootPortable(rawRoot: Uint8Array | string): Uint8Array {
  let bytes: Uint8Array;
  if (rawRoot instanceof Uint8Array) {
    bytes = rawRoot;
  } else if (typeof rawRoot === "string") {
    const cleaned = rawRoot.trim();
    bytes = HEX96_ANY_RE.test(cleaned) ? hexDecode(cleaned) : b64Decode(cleaned);
  } else {
    throw new TypeError("merkle_root must be a 48-byte Uint8Array, 96-char hex string, or base64 string");
  }
  if (bytes.byteLength !== SHA384_DIGEST_LEN) {
    throw new Error(`Invalid Merkle-batch root length: expected ${SHA384_DIGEST_LEN}, got ${bytes.byteLength}`);
  }
  return bytes;
}

export function buildCekEnvelopeAadPortable(
  channelId: string,
  epoch: number,
  senderDeviceId: string,
  recipientDeviceId: string,
): Uint8Array {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be >= 1, got ${String(epoch)}`);
  }
  const ch = toUtf8NoPipePortable(channelId, "channel_id");
  const sender = toUtf8NoPipePortable(senderDeviceId, "sender_device_id");
  const recipient = toUtf8NoPipePortable(recipientDeviceId, "recipient_device_id");
  if (!ch.byteLength || !sender.byteLength || !recipient.byteLength) {
    throw new Error("channel_id, sender_device_id, and recipient_device_id must be non-empty");
  }
  return concatBytes(
    CEK_ENVELOPE_AAD_PREFIX,
    ch,
    PIPE_BYTE,
    utf8Encode(String(epoch)),
    PIPE_BYTE,
    sender,
    PIPE_BYTE,
    recipient,
  );
}

export function buildCekEnvelopeSigPayloadPortable(
  channelId: string,
  epoch: number,
  senderDeviceId: string,
  recipientDeviceId: string,
  kemCiphertext: Uint8Array,
  wrappedCek: Uint8Array,
): Uint8Array {
  const aad = buildCekEnvelopeAadPortable(channelId, epoch, senderDeviceId, recipientDeviceId);
  return concatBytes(aad, PIPE_BYTE, kemCiphertext, wrappedCek);
}

export function buildMerkleRootSigPayloadPortable(
  channelId: string | Uint8Array,
  epoch: number,
  senderDeviceId: string | Uint8Array,
  merkleRoot: Uint8Array,
  leafCount: number,
): Uint8Array {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be an integer >= 1, got ${String(epoch)}`);
  }
  if (!Number.isInteger(leafCount) || leafCount < 1 || leafCount > 0xffffffff) {
    throw new Error(`leafCount must be an integer in [1, 2^32-1], got ${String(leafCount)}`);
  }
  if (merkleRoot.byteLength !== SHA384_DIGEST_LEN) {
    throw new Error(`merkleRoot must be ${SHA384_DIGEST_LEN} bytes, got ${merkleRoot.byteLength}`);
  }
  const chBytes = uuidToBytes16Portable(channelId, "channel_id");
  const senderBytes = uuidToBytes16Portable(senderDeviceId, "sender_device_id");
  const epochBytes = new Uint8Array(8);
  new DataView(epochBytes.buffer).setBigUint64(0, BigInt(epoch), false);
  const countBytes = new Uint8Array(4);
  new DataView(countBytes.buffer).setUint32(0, leafCount, false);
  return concatBytes(chBytes, epochBytes, senderBytes, merkleRoot, countBytes);
}

function maxMerkleProofDepthPortable(leafCount: number): number {
  if (leafCount <= 1) return 0;
  return 32 - Math.clz32(leafCount - 1);
}

export async function verifyMerkleEnvelopeProofPortable(
  crypto: CampfireCryptoProvider,
  envelopeSigPayload: Uint8Array,
  merkleProof: unknown,
  merkleRoot: Uint8Array | string,
  options: { leafCount?: number } = {},
): Promise<boolean> {
  let expectedRoot: Uint8Array;
  try {
    expectedRoot = decodeMerkleRootPortable(merkleRoot);
  } catch {
    return false;
  }
  if (!Array.isArray(merkleProof) || merkleProof.length > MAX_MERKLE_PROOF_DEPTH) {
    return false;
  }
  if (options.leafCount !== undefined) {
    if (!Number.isInteger(options.leafCount) || options.leafCount < 1) return false;
    if (merkleProof.length > maxMerkleProofDepthPortable(options.leafCount)) return false;
  }

  let cur = await crypto.sha384(concatBytes(CEK_MERKLE_LEAF_DOMAIN, envelopeSigPayload));
  for (const step of merkleProof) {
    if (!step || typeof step !== "object" || Array.isArray(step)) return false;
    const rec = step as Record<string, unknown>;
    const keys = Object.keys(rec);
    if (keys.length !== 2 || !("hash" in rec) || !("side" in rec)) return false;
    if (typeof rec.hash !== "string" || !HEX96_LOWER_RE.test(rec.hash)) return false;
    if (rec.side !== "L" && rec.side !== "R") return false;
    const sibling = hexDecode(rec.hash);
    cur = await crypto.sha384(
      concatBytes(
        CEK_MERKLE_NODE_DOMAIN,
        rec.side === "L" ? sibling : cur,
        rec.side === "L" ? cur : sibling,
      ),
    );
  }
  return constantTimeEqual(cur, expectedRoot);
}
const MIGRATION_KEYS = [
  "community_id",
  "old_domain",
  "new_domain",
  "new_api_base_url",
  "new_server_sig_pub",
  "new_server_sig_fp",
  "monotonic_seq",
  "threshold",
  "issued_at",
  "reason",
] as const;

export function canonicalJsonPortable(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError("Non-finite number in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJsonPortable(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonPortable(obj[k])}`).join(",")}}`;
  }
  throw new TypeError(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export interface PortableStewardEntry {
  steward_sig_fp: string;
  steward_sig_pub?: string;
  steward_sig_pub_b64?: string;
}

export interface PortablePinnedCommunityRoot {
  community_id: string;
  quorum_threshold: number;
  stewards: Map<string, Uint8Array>;
  monotonic_seq: number;
}

export interface PortableVerifiedMigrationCert {
  valid: true;
  community_id: string;
  old_domain: string;
  new_domain: string;
  new_api_base_url: string;
  new_server_sig_fp: string;
  monotonic_seq: number;
  threshold: number;
  issued_at: number;
  reason: string;
  valid_signers: string[];
}

export async function computeCommunityIdPortable(
  crypto: CampfireCryptoProvider,
  threshold: number,
  stewardFps: readonly string[],
): Promise<string> {
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 16) {
    throw new Error(`Invalid quorum threshold: ${threshold}`);
  }
  const normalized = stewardFps.map((fp) => fp.trim().toLowerCase());
  const unique = new Set(normalized);
  if (unique.size !== normalized.length || unique.size < threshold) {
    throw new Error("Steward fingerprints must be unique and >= threshold");
  }
  for (const fp of normalized) {
    if (!HEX96_LOWER_RE.test(fp)) {
      throw new Error(`Invalid steward SHA-384 fingerprint: ${fp}`);
    }
  }
  const sorted = [...normalized].sort();
  const body = utf8Encode(canonicalJsonPortable({ steward_fingerprints: sorted, threshold }));
  const digest = await crypto.sha384(concatBytes(COMMUNITY_ROOT_DOMAIN, body));
  return hexEncode(digest);
}

export async function verifyCommunityRootPortable(
  crypto: CampfireCryptoProvider,
  root: Record<string, any>,
): Promise<PortablePinnedCommunityRoot> {
  const cid = String(root.community_id ?? "").trim().toLowerCase();
  if (!HEX96_LOWER_RE.test(cid)) {
    throw new Error("Invalid community_id");
  }
  const threshold = Number(root.quorum_threshold);
  const rawStewards = Array.isArray(root.stewards) ? root.stewards : [];
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 16) {
    throw new Error("Invalid quorum_threshold");
  }
  if (rawStewards.length < threshold || rawStewards.length > 16) {
    throw new Error("Invalid steward count");
  }
  const stewards = new Map<string, Uint8Array>();
  for (const raw of rawStewards as PortableStewardEntry[]) {
    if (!raw || typeof raw !== "object") throw new Error("Invalid steward entry");
    const declaredFp = String(raw.steward_sig_fp ?? "").trim().toLowerCase();
    const pubB64 = raw.steward_sig_pub ?? raw.steward_sig_pub_b64;
    if (typeof pubB64 !== "string" || !pubB64) {
      throw new Error("Steward missing public key");
    }
    const pubBytes = b64Decode(pubB64);
    if (pubBytes.byteLength !== HYBRID_SIG_PUB_LEN) {
      throw new Error(`Invalid steward public key length: ${pubBytes.byteLength}`);
    }
    const actualFp = hexEncode(await crypto.sigFingerprintSha384(pubBytes));
    if (!constantTimeEqual(utf8Encode(actualFp), utf8Encode(declaredFp))) {
      throw new Error("Steward public key does not match declared fingerprint");
    }
    if (stewards.has(actualFp)) {
      throw new Error("Duplicate steward fingerprint");
    }
    stewards.set(actualFp, pubBytes);
  }
  const derivedCid = await computeCommunityIdPortable(crypto, threshold, [...stewards.keys()]);
  if (!constantTimeEqual(utf8Encode(derivedCid), utf8Encode(cid))) {
    throw new Error("Community root community_id does not match steward quorum");
  }
  const latestCert = root.latest_migration_cert;
  const seq =
    latestCert && typeof latestCert === "object" && Number.isInteger(latestCert.monotonic_seq)
      ? Math.max(0, Number(latestCert.monotonic_seq))
      : 0;
  return { community_id: cid, quorum_threshold: threshold, stewards, monotonic_seq: seq };
}

function validateMigrationBaseUrl(
  rawUrl: string,
  newDomain: string,
  allowLoopbackHttp: boolean,
): string {
  const parsed = new URL(rawUrl.trim());
  const isHttps = parsed.protocol === "https:";
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const dom = newDomain.trim().toLowerCase().replace(/\.$/, "");
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  if (!isHttps && !(allowLoopbackHttp && parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`Migration target URL must use HTTPS (got ${parsed.protocol})`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Migration target URL must not contain userinfo, query, or fragment");
  }
  if (!host || !dom || (host !== dom && !host.endsWith(`.${dom}`))) {
    throw new Error(`Migration target URL host (${host}) does not match new_domain (${dom})`);
  }
  return rawUrl.trim().replace(/\/+$/, "");
}

export async function verifyDomainMigrationCertPortable(
  crypto: CampfireCryptoProvider,
  cert: Record<string, any>,
  root: PortablePinnedCommunityRoot,
  options: { allowLoopbackHttp?: boolean } = {},
): Promise<PortableVerifiedMigrationCert> {
  if (!cert || typeof cert !== "object" || Array.isArray(cert)) {
    throw new Error("Migration certificate must be an object");
  }
  const keys = Object.keys(cert);
  const expectedKeys = new Set<string>([...MIGRATION_KEYS, "quorum_sigs"]);
  if (keys.length !== expectedKeys.size || keys.some((k) => !expectedKeys.has(k))) {
    throw new Error("Invalid migration certificate key set");
  }
  const threshold = Number(cert.threshold);
  if (!Number.isInteger(threshold) || threshold !== root.quorum_threshold) {
    throw new Error("Migration cert threshold mismatch");
  }
  const cid = String(cert.community_id ?? "").trim().toLowerCase();
  if (!constantTimeEqual(utf8Encode(cid), utf8Encode(root.community_id))) {
    throw new Error("Migration cert community_id mismatch");
  }
  const seq = Number(cert.monotonic_seq);
  if (!Number.isInteger(seq) || seq <= root.monotonic_seq) {
    throw new Error(
      `Migration cert monotonic_seq (${seq}) must exceed current (${root.monotonic_seq})`,
    );
  }
  const newDomain = String(cert.new_domain ?? "").trim().toLowerCase();
  const newUrl = validateMigrationBaseUrl(
    String(cert.new_api_base_url ?? ""),
    newDomain,
    options.allowLoopbackHttp ?? false,
  );
  const issuedAt = Number(cert.issued_at);
  if (!Number.isFinite(issuedAt) || issuedAt <= 0 || issuedAt > Math.floor(Date.now() / 1000) + 300) {
    throw new Error(`Migration cert issued_at is invalid or too far in the future: ${issuedAt}`);
  }
  const newPubBytes = b64Decode(String(cert.new_server_sig_pub ?? ""));
  if (newPubBytes.byteLength !== HYBRID_SIG_PUB_LEN) {
    throw new Error("Invalid new_server_sig_pub length");
  }
  const newFpDeclared = String(cert.new_server_sig_fp ?? "").trim().toLowerCase();
  const newFpActual = hexEncode(await crypto.sigFingerprintSha384(newPubBytes));
  if (!constantTimeEqual(utf8Encode(newFpActual), utf8Encode(newFpDeclared))) {
    throw new Error("new_server_sig_fp does not match new_server_sig_pub");
  }

  const payload: Record<string, unknown> = {
    community_id: cid,
    old_domain: String(cert.old_domain ?? "").trim().toLowerCase(),
    new_domain: String(cert.new_domain ?? "").trim().toLowerCase(),
    new_api_base_url: newUrl,
    new_server_sig_pub: b64Encode(newPubBytes),
    new_server_sig_fp: newFpDeclared,
    monotonic_seq: seq,
    threshold,
    issued_at: Number(cert.issued_at),
    reason: String(cert.reason ?? ""),
  };
  const canonicalBytes = utf8Encode(canonicalJsonPortable(payload));

  const sigs = Array.isArray(cert.quorum_sigs) ? cert.quorum_sigs : [];
  const validSigners = new Set<string>();
  for (const entry of sigs) {
    if (!entry || typeof entry !== "object") continue;
    const fp = String(entry.steward_fp ?? entry.steward_sig_fp ?? "").trim().toLowerCase();
    const pub = root.stewards.get(fp);
    if (!pub || validSigners.has(fp)) continue;
    const sigRaw = entry.signature ?? entry.sig ?? entry.sig_b64;
    if (typeof sigRaw !== "string") continue;
    const sigBytes = b64Decode(sigRaw);
    if (sigBytes.byteLength !== HYBRID_SIG_LEN) continue;
    const ok = await crypto.hybridVerify(pub, COMMUNITY_MIGRATION_SIG_DOMAIN, canonicalBytes, sigBytes);
    if (ok) validSigners.add(fp);
  }
  if (validSigners.size < threshold) {
    throw new Error(
      `Migration cert insufficient quorum signatures: got ${validSigners.size}, need ${threshold}`,
    );
  }
  return {
    valid: true,
    community_id: cid,
    old_domain: String(payload.old_domain),
    new_domain: String(payload.new_domain),
    new_api_base_url: newUrl,
    new_server_sig_fp: newFpDeclared,
    monotonic_seq: seq,
    threshold,
    issued_at: Number(payload.issued_at),
    reason: String(payload.reason),
    valid_signers: [...validSigners].sort(),
  };
}

export async function hkdfSha384Portable(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number,
): Promise<Uint8Array> {
  const ikmCopy = new Uint8Array(ikm.byteLength);
  ikmCopy.set(ikm);
  const saltCopy = new Uint8Array(salt.byteLength);
  saltCopy.set(salt);
  const infoCopy = new Uint8Array(info.byteLength);
  infoCopy.set(info);
  const key = await globalThis.crypto.subtle.importKey("raw", ikmCopy, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-384", salt: saltCopy, info: infoCopy },
    key,
    lengthBytes * 8,
  );
  ikmCopy.fill(0);
  return new Uint8Array(bits);
}

export interface PortableTreeKemState {
  channelId: string;
  epoch: number;
  leafCount: number;
  ownLeafIdx: number;
  nodePrivs: Map<number, Uint8Array>;
}

export interface SerializedPortableTreeKemState {
  version: 1;
  channel_id: string;
  epoch: number;
  leaf_count: number;
  own_leaf_idx: number;
  node_privs: Record<string, string>;
}

export function serializePortableTreeKemState(
  state: PortableTreeKemState,
): SerializedPortableTreeKemState {
  const nodePrivs: Record<string, string> = {};
  for (const [idx, priv] of state.nodePrivs.entries()) {
    if (!Number.isInteger(idx) || idx < 0) {
      throw new RangeError(`Invalid TreeKEM node index: ${String(idx)}`);
    }
    nodePrivs[String(idx)] = b64Encode(priv);
  }
  return {
    version: 1,
    channel_id: state.channelId.trim().toLowerCase(),
    epoch: state.epoch,
    leaf_count: state.leafCount,
    own_leaf_idx: state.ownLeafIdx,
    node_privs: nodePrivs,
  };
}

export function deserializePortableTreeKemState(raw: unknown): PortableTreeKemState {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("TreeKEM state must be an object");
  }
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1) {
    throw new Error(`Unsupported TreeKEM state version: ${String(rec.version)}`);
  }
  const channelId = typeof rec.channel_id === "string" ? rec.channel_id.trim().toLowerCase() : "";
  if (!channelId) throw new Error("TreeKEM state channel_id must be a non-empty string");
  const epoch = Number(rec.epoch);
  const leafCount = Number(rec.leaf_count);
  const ownLeafIdx = Number(rec.own_leaf_idx);
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`Invalid TreeKEM state epoch: ${String(rec.epoch)}`);
  }
  if (!Number.isInteger(leafCount) || leafCount < 1 || leafCount > 65536) {
    throw new Error(`Invalid TreeKEM state leaf_count: ${String(rec.leaf_count)}`);
  }
  if (!Number.isInteger(ownLeafIdx) || ownLeafIdx < 0 || ownLeafIdx >= leafCount) {
    throw new Error(`Invalid TreeKEM state own_leaf_idx: ${String(rec.own_leaf_idx)}`);
  }
  const rawPrivs = rec.node_privs;
  if (!rawPrivs || typeof rawPrivs !== "object" || Array.isArray(rawPrivs)) {
    throw new Error("TreeKEM state node_privs must be an object");
  }
  const maxNodes = 2 * treekemCapacity(leafCount);
  const entries = Object.entries(rawPrivs as Record<string, unknown>);
  if (entries.length > maxNodes) {
    throw new Error(`TreeKEM state node_privs exceeds max nodes (${maxNodes})`);
  }
  const nodePrivs = new Map<number, Uint8Array>();
  for (const [k, v] of entries) {
    if (!/^\d+$/.test(k) || typeof v !== "string" || !v) {
      throw new Error(`Invalid TreeKEM node_privs entry: ${k}`);
    }
    const idx = Number(k);
    if (!Number.isSafeInteger(idx) || idx < 0 || idx >= maxNodes) {
      throw new Error(`Invalid TreeKEM node index: ${k}`);
    }
    const decoded = b64Decode(v);
    if (decoded.byteLength === 0 || decoded.byteLength > 4096) {
      throw new Error(`Invalid TreeKEM node private key length at index ${k}`);
    }
    nodePrivs.set(idx, decoded);
  }
  return {
    channelId,
    epoch,
    leafCount,
    ownLeafIdx,
    nodePrivs,
  };
}

function treekemCapacity(leafCount: number): number {
  let cap = 1;
  while (cap < leafCount) cap <<= 1;
  return cap;
}

function treekemLeafNodeIndex(leafIdx: number, leafCount: number): number {
  return treekemCapacity(leafCount) - 1 + leafIdx;
}

function treekemParent(nodeIdx: number): number {
  return Math.floor((nodeIdx - 1) / 2);
}

function treekemDirectPath(leafNodeIdx: number): number[] {
  const path: number[] = [];
  let cur = leafNodeIdx;
  while (cur > 0) {
    cur = treekemParent(cur);
    path.push(cur);
  }
  return path;
}

export async function verifyAndApplyTreekemCommitPortable(
  crypto: CampfireCryptoProvider,
  state: PortableTreeKemState,
  commitPayload: Record<string, any>,
  senderIkSigPub: Uint8Array,
): Promise<{ cek: Uint8Array; nextState: PortableTreeKemState }> {
  const channelId = String(commitPayload.channel_id ?? "").trim().toLowerCase();
  if (channelId !== state.channelId.trim().toLowerCase()) {
    throw new Error("TreeKEM commit channel_id mismatch");
  }
  const epoch = Number(commitPayload.epoch);
  if (!Number.isInteger(epoch) || epoch <= state.epoch) {
    throw new Error(`TreeKEM commit epoch (${epoch}) must exceed current (${state.epoch})`);
  }
  const leafCount = Number(commitPayload.leaf_count);
  if (!Number.isInteger(leafCount) || leafCount < 1) {
    throw new Error("Invalid TreeKEM leaf_count");
  }
  const removed = Array.isArray(commitPayload.removed_leaf_indices)
    ? commitPayload.removed_leaf_indices.map((n: any) => Number(n))
    : [];
  if (removed.some((r: number) => !Number.isInteger(r) || r < 0 || r >= leafCount)) {
    throw new Error("Invalid removed_leaf_indices entry in TreeKEM commit");
  }
  if (removed.includes(state.ownLeafIdx)) {
    throw new Error(`Local leaf ${state.ownLeafIdx} was removed in epoch ${epoch}`);
  }
  const updatedList = Array.isArray(commitPayload.updated_nodes)
    ? commitPayload.updated_nodes
    : [];
  const updatedByIdx = new Map<number, { pub: Uint8Array; encPriv: Uint8Array }>();
  const removedNodeSet = new Set<number>(removed.map((r: number) => treekemLeafNodeIndex(r, leafCount)));
  for (const item of updatedList) {
    const nIdx = Number(item.node_idx);
    if (removedNodeSet.has(nIdx)) {
      throw new Error(`TreeKEM commit cannot re-insert removed leaf node ${nIdx}`);
    }
    const pub = b64Decode(String(item.node_pub_b64));
    const encPriv = b64Decode(String(item.encrypted_node_priv_b64));
    updatedByIdx.set(nIdx, { pub, encPriv });
  }
  const sigB64 = String(commitPayload.sender_sig_b64 ?? commitPayload.commit_sig ?? "");
  const sigBytes = b64Decode(sigB64);
  if (sigBytes.byteLength !== HYBRID_SIG_LEN) {
    throw new Error("Invalid TreeKEM commit signature length");
  }
  const sigObj: Record<string, unknown> = {
    channel_id: channelId,
    epoch,
    leaf_count: leafCount,
    removed_leaf_indices: removed,
    sender_device_id: String(commitPayload.sender_device_id ?? "").trim().toLowerCase(),
    updated_nodes: commitPayload.updated_nodes ?? [],
    copath_ciphertexts: commitPayload.copath_ciphertexts ?? [],
  };
  const sigPayload = utf8Encode(canonicalJsonPortable(sigObj));
  const ok = await crypto.hybridVerify(senderIkSigPub, TREEKEM_COMMIT_SIG_DOMAIN, sigPayload, sigBytes);
  if (!ok) {
    throw new Error("TreeKEM commit hybrid signature verification failed");
  }

  const myNodeIdx = treekemLeafNodeIndex(state.ownLeafIdx, leafCount);
  const myPath = [myNodeIdx, ...treekemDirectPath(myNodeIdx)];
  const pathPos = new Map<number, number>();
  myPath.forEach((n, i) => pathPos.set(n, i));

  let matched: { u: number; target: number; ct: Record<string, any> } | null = null;
  let bestPos = myPath.length + 1;
  const copath = Array.isArray(commitPayload.copath_ciphertexts)
    ? commitPayload.copath_ciphertexts
    : [];
  for (const ct of copath) {
    const u = Number(ct.node_idx);
    const target = Number(ct.target_node_idx);
    const tPos = pathPos.get(target);
    const uPos = pathPos.get(u);
    if (
      state.nodePrivs.has(target) &&
      tPos !== undefined &&
      uPos !== undefined &&
      tPos < uPos &&
      tPos < bestPos
    ) {
      bestPos = tPos;
      matched = { u, target, ct };
    }
  }
  if (!matched) {
    throw new Error("No decryptable copath ciphertext found for local TreeKEM leaf");
  }
  const targetPriv = state.nodePrivs.get(matched.target)!;
  const kemCt = b64Decode(String(matched.ct.kem_ciphertext_b64));
  const wrapped = b64Decode(String(matched.ct.wrapped_path_secret_b64));
  const ss = await crypto.kemDecapsulate(targetPriv, kemCt);
  const wrapKey = await hkdfSha384Portable(ss, new Uint8Array(0), TREEKEM_WRAP_INFO, 32);
  zeroBytes(ss);
  const wrapAad = concatBytes(
    TREEKEM_WRAP_AAD_PREFIX,
    utf8Encode(`${channelId}|${epoch}|${matched.u}|${matched.target}`),
  );
  const nonce = wrapped.subarray(0, 12);
  const ctBytes = wrapped.subarray(12);
  let curSecret: Uint8Array;
  try {
    curSecret = await crypto.aeadDecrypt(wrapKey, nonce, ctBytes, wrapAad);
  } finally {
    zeroBytes(wrapKey);
  }

  const dirtyNodes = new Set<number>();
  for (const r of removed) {
    let d = treekemLeafNodeIndex(r, leafCount);
    dirtyNodes.add(d);
    while (d > 0) {
      d = treekemParent(d);
      dirtyNodes.add(d);
    }
  }
  const newNodePrivs = new Map<number, Uint8Array>();
  let cek: Uint8Array;
  try {
    let curNode = matched.u;
    while (true) {
      const upd = updatedByIdx.get(curNode);
      if (upd) {
        const encKey = await hkdfSha384Portable(curSecret, new Uint8Array(0), TREEKEM_NODE_PRIV_INFO, 32);
        let nodePriv: Uint8Array;
        try {
          const pNonce = upd.encPriv.subarray(0, 12);
          const pCt = upd.encPriv.subarray(12);
          const pAad = concatBytes(
            TREEKEM_NODE_PRIV_AAD_PREFIX,
            utf8Encode(`${channelId}|${epoch}|${curNode}`),
          );
          nodePriv = await crypto.aeadDecrypt(encKey, pNonce, pCt, pAad);
        } finally {
          zeroBytes(encKey);
        }
        const derivedPub = await crypto.kemPublicFromPrivate(nodePriv);
        if (!constantTimeEqual(derivedPub, upd.pub)) {
          zeroBytes(nodePriv);
          throw new Error(`Decrypted node_priv does not match node_pub at node ${curNode}`);
        }
        newNodePrivs.set(curNode, nodePriv);
      }
      if (curNode === 0) break;
      curNode = treekemParent(curNode);
      const nextInfo = concatBytes(TREEKEM_PATH_INFO, utf8Encode(`${channelId}|${epoch}|${curNode}`));
      const nextSecret = await hkdfSha384Portable(curSecret, new Uint8Array(0), nextInfo, 32);
      zeroBytes(curSecret);
      curSecret = nextSecret;
    }
    const cekInfo = concatBytes(TREEKEM_CEK_INFO, utf8Encode(`${channelId}|${epoch}`));
    cek = await hkdfSha384Portable(curSecret, new Uint8Array(0), cekInfo, 32);
  } catch (err) {
    for (const v of newNodePrivs.values()) zeroBytes(v);
    throw err;
  } finally {
    zeroBytes(curSecret);
  }

  const nextPrivs = new Map<number, Uint8Array>();
  for (const [k, v] of state.nodePrivs.entries()) {
    if (dirtyNodes.has(k) || updatedByIdx.has(k)) continue;
    const copy = new Uint8Array(v.byteLength);
    copy.set(v);
    nextPrivs.set(k, copy);
  }
  for (const [k, v] of newNodePrivs.entries()) {
    nextPrivs.set(k, v);
  }
  return {
    cek,
    nextState: {
      channelId,
      epoch,
      leafCount,
      ownLeafIdx: state.ownLeafIdx,
      nodePrivs: nextPrivs,
    },
  };
}
