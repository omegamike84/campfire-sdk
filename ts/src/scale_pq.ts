/**
 * Phase 16 Wave 16.1 — Post-Quantum Scaling Primitives for Campfire (Node 24+).
 *
 * Implements the canonical Phase 16 wire & cryptographic spec matching
 * `vectors/pqc_scale_v2_vectors.json` byte-for-byte:
 *
 * 1. Merkle-Batch CEK Envelope Signing (`pqc_merkle_batch_v1`)
 *    - Odd trailing node promoted as-is (NEVER duplicated).
 *    - Single domain prefix `CEK_MERKLE_BATCH_SIG_DOMAIN` (NEVER double-prefixed).
 *    - Strict proof depth/format validation and constant-time root comparison.
 *
 * 2. Hybrid PQ-TreeKEM (`O(log D)`) Profile (`mlkem768-mldsa65-aes256gcm-treekem-v2`)
 *    - Left-balanced complete binary tree array indexing.
 *    - Minimal non-blank uncontaminated copath resolution.
 *    - Single Hybrid `Ed25519 + ML-DSA-65` commit signature under
 *      `TREEKEM_COMMIT_SIG_DOMAIN` (single domain prefix).
 *
 * Apache-2.0 License.
 */

import nodeCrypto from "node:crypto";
import {
  AES256GCM_KEY_LEN,
  AES256GCM_NONCE_LEN,
  AES256GCM_TAG_LEN,
  DecryptionError,
  HYBRID_KEM_CT_LEN,
  HYBRID_KEM_PRIV_LEN,
  HYBRID_KEM_PUB_LEN,
  HYBRID_KEM_SEED_PRIV_LEN,
  HYBRID_SIG_LEN,
  HYBRID_SIG_PRIV_LEN,
  HYBRID_SIG_PUB_LEN,
  HYBRID_SIG_SEED_PRIV_LEN,
  aeadDecrypt,
  aeadEncrypt,
  b64Decode,
  b64Encode,
  buildCekEnvelopeAad,
  canonicalJsonUtf8,
  hkdfSha384,
  kemDecapsulate,
  kemEncapsulate,
  kemKeygen,
  kemPublicFromPrivate,
  sigSign,
  sigVerify,
} from "./crypto.ts";

// ---------------------------------------------------------------------------
// Canonical Phase 16 Constants
// ---------------------------------------------------------------------------

export const PQC_MERKLE_BATCH_PROFILE = "pqc_merkle_batch_v1";
export const CEK_MERKLE_LEAF_DOMAIN = Buffer.from("campfire-cek-merkle-leaf-v1|", "utf8");
export const CEK_MERKLE_NODE_DOMAIN = Buffer.from("campfire-cek-merkle-node-v1|", "utf8");
export const CEK_MERKLE_BATCH_SIG_DOMAIN = Buffer.from("campfire-cek-merkle-batch-sig-v1|", "utf8");

export const SHA384_DIGEST_LEN = 48;
export const SHA384_HEX_LEN = 96;
export const MAX_MERKLE_PROOF_DEPTH = 32;

export const PQC_SUITE_TREEKEM_V2 = "mlkem768-mldsa65-aes256gcm-treekem-v2";
export const TREEKEM_PATH_INFO = Buffer.from("campfire-treekem-path-v2|", "utf8");
export const TREEKEM_CEK_INFO = Buffer.from("campfire-treekem-cek-v2|", "utf8");
export const TREEKEM_NODE_PRIV_INFO = Buffer.from("campfire-treekem-node-priv-key-v2|", "utf8");
export const TREEKEM_NODE_PRIV_AAD_PREFIX = Buffer.from("campfire-treekem-node-priv-v2|", "utf8");
export const TREEKEM_WRAP_INFO = Buffer.from("campfire-treekem-wrap-v2|", "utf8");
export const TREEKEM_WRAP_AAD_PREFIX = Buffer.from("campfire-treekem-wrap-aad-v2|", "utf8");
export const TREEKEM_COMMIT_SIG_DOMAIN = Buffer.from("campfire-treekem-commit-sig-v2|", "utf8");

const PIPE_BYTE = Buffer.from("|", "utf8");
const HEX96_LOWER_RE = /^[0-9a-f]{96}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface MerkleProofStep {
  hash: string;
  side: "L" | "R";
}

export interface MerkleEnvelopeInput {
  recipient_device_id: string;
  kem_ciphertext?: Uint8Array | string;
  kem_ciphertext_b64?: string;
  wrapped_cek?: Uint8Array | string;
  wrapped_cek_b64?: string;
  merkle_proof?: MerkleProofStep[];
}

export interface MerkleEnvelopeOutput {
  recipient_device_id: string;
  kem_ciphertext_b64: string;
  wrapped_cek_b64: string;
  leaf_hash_hex: string;
  merkle_proof: MerkleProofStep[];
}

export interface MerkleEnvelopeBatch {
  profile: typeof PQC_MERKLE_BATCH_PROFILE;
  mode: "merkle_batch";
  channel_id: string;
  epoch: number;
  sender_device_id: string;
  leaf_count: number;
  merkle_root_hex: string;
  batch_sig_b64: string;
  envelopes: MerkleEnvelopeOutput[];
}

export interface TreeKemUpdatedNode {
  node_idx: number;
  node_pub_b64: string;
  encrypted_node_priv_b64: string;
}

export interface TreeKemCopathCiphertext {
  node_idx: number;
  target_node_idx: number;
  kem_ciphertext_b64: string;
  wrapped_path_secret_b64: string;
}

export interface TreeKemCommitPayload {
  pqc_suite_version: typeof PQC_SUITE_TREEKEM_V2;
  channel_id: string;
  epoch: number;
  leaf_count: number;
  sender_device_id: string;
  removed_leaf_indices: number[];
  updated_nodes: TreeKemUpdatedNode[];
  copath_ciphertexts: TreeKemCopathCiphertext[];
  sender_sig_b64: string;
}

function isStrictInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

function hasExactKeys(obj: Record<string, unknown>, expected: ReadonlySet<string>): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expected.size) return false;
  for (const k of keys) {
    if (!expected.has(k)) return false;
  }
  return true;
}

const PROOF_STEP_KEYS = new Set(["hash", "side"]);
const UPDATED_NODE_KEYS = new Set(["node_idx", "node_pub_b64", "encrypted_node_priv_b64"]);
const COPATH_CT_KEYS = new Set([
  "node_idx",
  "target_node_idx",
  "kem_ciphertext_b64",
  "wrapped_path_secret_b64",
]);

function uuidToBytes16(value: string | Uint8Array, fieldName: string): Buffer {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== 16) {
      throw new Error(`${fieldName} bytes must be 16 bytes, got ${value.byteLength}`);
    }
    return Buffer.from(value);
  }
  const trimmed = value.trim();
  if (!UUID_RE.test(trimmed)) {
    throw new Error(`${fieldName} must be a valid UUID string, got ${value}`);
  }
  return Buffer.from(trimmed.replaceAll("-", "").toLowerCase(), "hex");
}

function extractBytes(value: Uint8Array | string, fieldName: string): Buffer {
  if (value instanceof Uint8Array) {
    return Buffer.from(value);
  }
  if (typeof value === "string") {
    return b64Decode(value);
  }
  throw new TypeError(`${fieldName} must be Uint8Array or base64 string`);
}

function normalizeExpectedRoot(merkleRoot: Uint8Array | string): Buffer | null {
  if (merkleRoot instanceof Uint8Array) {
    return merkleRoot.byteLength === SHA384_DIGEST_LEN ? Buffer.from(merkleRoot) : null;
  }
  if (typeof merkleRoot === "string" && HEX96_LOWER_RE.test(merkleRoot)) {
    return Buffer.from(merkleRoot, "hex");
  }
  return null;
}

function bitLength(n: number): number {
  if (n <= 0) return 0;
  return 32 - Math.clz32(n);
}

// ---------------------------------------------------------------------------
// 1. Merkle-Batch CEK Envelope Signing (pqc_merkle_batch_v1)
// ---------------------------------------------------------------------------

export function buildCekEnvelopeSigPayload(
  channelId: string,
  epoch: number,
  senderDeviceId: string,
  recipientDeviceId: string,
  kemCiphertext: Uint8Array,
  wrappedCek: Uint8Array,
): Buffer {
  const aad = buildCekEnvelopeAad(channelId, epoch, senderDeviceId, recipientDeviceId);
  return Buffer.concat([aad, PIPE_BYTE, kemCiphertext, wrappedCek]);
}

export function computeMerkleLeafHash(envelopeSigPayload: Uint8Array): Buffer {
  return nodeCrypto
    .createHash("sha384")
    .update(CEK_MERKLE_LEAF_DOMAIN)
    .update(envelopeSigPayload)
    .digest();
}

export function computeMerkleNodeHash(left: Uint8Array, right: Uint8Array): Buffer {
  if (left.byteLength !== SHA384_DIGEST_LEN || right.byteLength !== SHA384_DIGEST_LEN) {
    throw new Error("Merkle node inputs must both be 48 bytes");
  }
  return nodeCrypto
    .createHash("sha384")
    .update(CEK_MERKLE_NODE_DOMAIN)
    .update(left)
    .update(right)
    .digest();
}

export function buildMerkleRootSigPayload(
  channelId: string | Uint8Array,
  epoch: number,
  senderDeviceId: string | Uint8Array,
  merkleRoot: Uint8Array,
  leafCount: number,
): Buffer {
  if (!isStrictInt(epoch) || epoch < 1) {
    throw new Error(`epoch must be an integer >= 1, got ${String(epoch)}`);
  }
  if (!isStrictInt(leafCount) || leafCount < 1 || leafCount > 0xffffffff) {
    throw new Error(`leafCount must be an integer in [1, 2^32-1], got ${String(leafCount)}`);
  }
  if (merkleRoot.byteLength !== SHA384_DIGEST_LEN) {
    throw new Error(`merkleRoot must be ${SHA384_DIGEST_LEN} bytes, got ${merkleRoot.byteLength}`);
  }
  const chBytes = uuidToBytes16(channelId, "channel_id");
  const senderBytes = uuidToBytes16(senderDeviceId, "sender_device_id");
  const epochBuf = Buffer.alloc(8);
  epochBuf.writeBigUInt64BE(BigInt(epoch));
  const countBuf = Buffer.alloc(4);
  countBuf.writeUInt32BE(leafCount);
  return Buffer.concat([chBytes, epochBuf, senderBytes, merkleRoot, countBuf]);
}

export function maxMerkleProofDepth(leafCount: number): number {
  if (!isStrictInt(leafCount) || leafCount < 1) {
    throw new Error(`leafCount must be a positive integer, got ${String(leafCount)}`);
  }
  return leafCount === 1 ? 0 : bitLength(leafCount - 1);
}

function computeTreeAndProofs(leafHashes: Buffer[]): { root: Buffer; proofs: MerkleProofStep[][] } {
  const n = leafHashes.length;
  if (n < 1) throw new Error("leafHashes must be non-empty");
  for (const h of leafHashes) {
    if (h.byteLength !== SHA384_DIGEST_LEN) {
      throw new Error(`Each leaf hash must be ${SHA384_DIGEST_LEN} bytes`);
    }
  }
  const levels: Buffer[][] = [leafHashes.slice()];
  while (levels[levels.length - 1].length > 1) {
    const cur = levels[levels.length - 1];
    const nxt: Buffer[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      if (i + 1 < cur.length) {
        nxt.push(computeMerkleNodeHash(cur[i], cur[i + 1]));
      } else {
        // Odd trailing node promoted as-is (do NOT duplicate).
        nxt.push(cur[i]);
      }
    }
    levels.push(nxt);
  }
  const root = levels[levels.length - 1][0];
  const proofs: MerkleProofStep[][] = [];
  for (let leafIdx = 0; leafIdx < n; leafIdx++) {
    let idx = leafIdx;
    const proof: MerkleProofStep[] = [];
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const level = levels[lvl];
      if (idx % 2 === 0) {
        if (idx + 1 < level.length) {
          proof.push({ hash: level[idx + 1].toString("hex"), side: "R" });
        }
      } else {
        proof.push({ hash: level[idx - 1].toString("hex"), side: "L" });
      }
      idx = Math.floor(idx / 2);
    }
    proofs.push(proof);
  }
  return { root, proofs };
}

function parseEnvelopeFields(env: MerkleEnvelopeInput): {
  recipientDeviceId: string;
  kemCiphertext: Buffer;
  wrappedCek: Buffer;
} {
  if (typeof env.recipient_device_id !== "string" || !env.recipient_device_id.trim()) {
    throw new Error("Envelope missing non-empty recipient_device_id");
  }
  const recipientDeviceId = env.recipient_device_id.trim().toLowerCase();
  const kemRaw = env.kem_ciphertext ?? env.kem_ciphertext_b64;
  if (kemRaw === undefined) {
    throw new Error("Envelope missing kem_ciphertext / kem_ciphertext_b64");
  }
  const wrappedRaw = env.wrapped_cek ?? env.wrapped_cek_b64;
  if (wrappedRaw === undefined) {
    throw new Error("Envelope missing wrapped_cek / wrapped_cek_b64");
  }
  const kemCiphertext = extractBytes(kemRaw, "kem_ciphertext");
  const wrappedCek = extractBytes(wrappedRaw, "wrapped_cek");
  if (kemCiphertext.byteLength !== HYBRID_KEM_CT_LEN) {
    throw new Error(
      `kem_ciphertext must be ${HYBRID_KEM_CT_LEN} bytes, got ${kemCiphertext.byteLength}`,
    );
  }
  if (wrappedCek.byteLength < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
    throw new Error("wrapped_cek shorter than nonce + GCM tag");
  }
  return { recipientDeviceId, kemCiphertext, wrappedCek };
}

export function buildMerkleEnvelopeBatch(params: {
  channelId: string;
  epoch: number;
  senderDeviceId: string;
  envelopes: MerkleEnvelopeInput[];
  senderIkSigPriv: Uint8Array;
}): MerkleEnvelopeBatch {
  if (!params.envelopes.length) {
    throw new Error("envelopes must be non-empty");
  }
  if (!isStrictInt(params.epoch) || params.epoch < 1) {
    throw new Error(`epoch must be an integer >= 1, got ${String(params.epoch)}`);
  }
  if (
    params.senderIkSigPriv.byteLength !== HYBRID_SIG_PRIV_LEN &&
    params.senderIkSigPriv.byteLength !== HYBRID_SIG_SEED_PRIV_LEN
  ) {
    throw new Error(
      `senderIkSigPriv must be ${HYBRID_SIG_PRIV_LEN} bytes (expanded) or ${HYBRID_SIG_SEED_PRIV_LEN} bytes (seed), got ${params.senderIkSigPriv.byteLength}`,
    );
  }
  const chNorm = params.channelId.trim().toLowerCase();
  const senderNorm = params.senderDeviceId.trim().toLowerCase();

  const seen = new Set<string>();
  const leafHashes: Buffer[] = [];
  const outEnvelopes: MerkleEnvelopeOutput[] = [];

  for (const env of params.envelopes) {
    const { recipientDeviceId, kemCiphertext, wrappedCek } = parseEnvelopeFields(env);
    if (seen.has(recipientDeviceId)) {
      throw new Error(`Duplicate recipient_device_id in Merkle batch: ${recipientDeviceId}`);
    }
    seen.add(recipientDeviceId);
    const sigPayload = buildCekEnvelopeSigPayload(
      chNorm,
      params.epoch,
      senderNorm,
      recipientDeviceId,
      kemCiphertext,
      wrappedCek,
    );
    const leafHash = computeMerkleLeafHash(sigPayload);
    leafHashes.push(leafHash);
    outEnvelopes.push({
      recipient_device_id: recipientDeviceId,
      kem_ciphertext_b64: b64Encode(kemCiphertext),
      wrapped_cek_b64: b64Encode(wrappedCek),
      leaf_hash_hex: leafHash.toString("hex"),
      merkle_proof: [],
    });
  }

  const leafCount = leafHashes.length;
  const { root, proofs } = computeTreeAndProofs(leafHashes);
  for (let i = 0; i < outEnvelopes.length; i++) {
    outEnvelopes[i].merkle_proof = proofs[i];
  }

  const rootSigPayload = buildMerkleRootSigPayload(
    chNorm,
    params.epoch,
    senderNorm,
    root,
    leafCount,
  );
  // Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
  const batchSig = sigSign(params.senderIkSigPriv, rootSigPayload, CEK_MERKLE_BATCH_SIG_DOMAIN);

  return {
    profile: PQC_MERKLE_BATCH_PROFILE,
    mode: "merkle_batch",
    channel_id: chNorm,
    epoch: params.epoch,
    sender_device_id: senderNorm,
    leaf_count: leafCount,
    merkle_root_hex: root.toString("hex"),
    batch_sig_b64: b64Encode(batchSig),
    envelopes: outEnvelopes,
  };
}

export function verifyMerkleEnvelopeProof(
  envelopeSigPayload: Uint8Array,
  merkleProof: unknown,
  merkleRoot: Uint8Array | string,
  options: { leafCount?: number } = {},
): boolean {
  const expectedRoot = normalizeExpectedRoot(merkleRoot);
  if (!expectedRoot) return false;
  if (!Array.isArray(merkleProof)) return false;
  if (merkleProof.length > MAX_MERKLE_PROOF_DEPTH) return false;
  if (options.leafCount !== undefined) {
    if (!isStrictInt(options.leafCount) || options.leafCount < 1) return false;
    if (merkleProof.length > maxMerkleProofDepth(options.leafCount)) return false;
  }

  let cur = computeMerkleLeafHash(envelopeSigPayload);
  for (const step of merkleProof) {
    if (!step || typeof step !== "object" || Array.isArray(step)) return false;
    if (!hasExactKeys(step as Record<string, unknown>, PROOF_STEP_KEYS)) return false;
    const rec = step as { hash: unknown; side: unknown };
    if (typeof rec.hash !== "string" || !HEX96_LOWER_RE.test(rec.hash)) return false;
    if (rec.side !== "L" && rec.side !== "R") return false;
    const sibling = Buffer.from(rec.hash, "hex");
    cur =
      rec.side === "L"
        ? computeMerkleNodeHash(sibling, cur)
        : computeMerkleNodeHash(cur, sibling);
  }
  return nodeCrypto.timingSafeEqual(cur, expectedRoot);
}

export function verifyMerkleEnvelopeBatch(params: {
  channelId: string;
  epoch: number;
  senderDeviceId: string;
  merkleRoot: Uint8Array | string;
  batchSig: Uint8Array | string;
  leafCount: number;
  senderIkSigPub: Uint8Array;
  envelopes?: MerkleEnvelopeInput[];
}): boolean {
  if (params.senderIkSigPub.byteLength !== HYBRID_SIG_PUB_LEN) return false;
  const expectedRoot = normalizeExpectedRoot(params.merkleRoot);
  if (!expectedRoot) return false;
  let sigBytes: Buffer;
  try {
    sigBytes = extractBytes(params.batchSig, "batchSig");
  } catch {
    return false;
  }
  if (sigBytes.byteLength !== HYBRID_SIG_LEN) return false;

  let rootSigPayload: Buffer;
  try {
    rootSigPayload = buildMerkleRootSigPayload(
      params.channelId,
      params.epoch,
      params.senderDeviceId,
      expectedRoot,
      params.leafCount,
    );
  } catch {
    return false;
  }

  // Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
  if (!sigVerify(params.senderIkSigPub, rootSigPayload, sigBytes, CEK_MERKLE_BATCH_SIG_DOMAIN)) {
    return false;
  }

  if (params.envelopes === undefined) return true;
  if (params.envelopes.length !== params.leafCount) return false;

  const chNorm = params.channelId.trim().toLowerCase();
  const senderNorm = params.senderDeviceId.trim().toLowerCase();
  const seen = new Set<string>();
  const leafHashes: Buffer[] = [];

  for (const env of params.envelopes) {
    let parsed: { recipientDeviceId: string; kemCiphertext: Buffer; wrappedCek: Buffer };
    try {
      parsed = parseEnvelopeFields(env);
    } catch {
      return false;
    }
    if (seen.has(parsed.recipientDeviceId)) return false;
    seen.add(parsed.recipientDeviceId);
    const sigPayload = buildCekEnvelopeSigPayload(
      chNorm,
      params.epoch,
      senderNorm,
      parsed.recipientDeviceId,
      parsed.kemCiphertext,
      parsed.wrappedCek,
    );
    if (
      env.merkle_proof !== undefined &&
      !verifyMerkleEnvelopeProof(sigPayload, env.merkle_proof, expectedRoot, {
        leafCount: params.leafCount,
      })
    ) {
      return false;
    }
    leafHashes.push(computeMerkleLeafHash(sigPayload));
  }
  const { root } = computeTreeAndProofs(leafHashes);
  return nodeCrypto.timingSafeEqual(root, expectedRoot);
}

// ---------------------------------------------------------------------------
// 2. Hybrid PQ-TreeKEM (O(log D)) Profile
// ---------------------------------------------------------------------------

export function treekemCapacity(leafCount: number): number {
  if (!isStrictInt(leafCount) || leafCount < 1) {
    throw new Error(`leafCount must be an integer >= 1, got ${String(leafCount)}`);
  }
  return leafCount <= 1 ? 1 : 1 << bitLength(leafCount - 1);
}

export function treekemMaxNodeIndex(leafCount: number): number {
  return 2 * treekemCapacity(leafCount) - 2;
}

export function treekemLeafNodeIndex(leafIdx: number, leafCount: number): number {
  if (!isStrictInt(leafIdx) || leafIdx < 0 || leafIdx >= leafCount) {
    throw new Error(`leafIdx must be in [0, ${leafCount - 1}], got ${String(leafIdx)}`);
  }
  return treekemCapacity(leafCount) - 1 + leafIdx;
}

export function treekemParent(nodeIdx: number): number {
  if (nodeIdx <= 0) throw new Error("Root node 0 has no parent");
  return Math.floor((nodeIdx - 1) / 2);
}

export function treekemLeft(nodeIdx: number): number {
  return 2 * nodeIdx + 1;
}

export function treekemRight(nodeIdx: number): number {
  return 2 * nodeIdx + 2;
}

export function treekemSibling(nodeIdx: number): number {
  if (nodeIdx <= 0) throw new Error("Root node 0 has no sibling");
  return nodeIdx % 2 === 1 ? nodeIdx + 1 : nodeIdx - 1;
}

export function treekemDirectPath(leafNodeIdx: number): number[] {
  const path: number[] = [];
  let curr = leafNodeIdx;
  while (curr > 0) {
    curr = treekemParent(curr);
    path.push(curr);
  }
  return path;
}

function derivePathSecret(
  prevSecret: Uint8Array,
  channelId: string,
  epoch: number,
  nodeIdx: number,
): Buffer {
  const info = Buffer.concat([
    TREEKEM_PATH_INFO,
    Buffer.from(`${channelId}|${epoch}|${nodeIdx}`, "ascii"),
  ]);
  return hkdfSha384(prevSecret, Buffer.alloc(0), info, AES256GCM_KEY_LEN);
}

function deriveNodePrivKey(pathSecret: Uint8Array): Buffer {
  return hkdfSha384(pathSecret, Buffer.alloc(0), TREEKEM_NODE_PRIV_INFO, AES256GCM_KEY_LEN);
}

function nodePrivAad(channelId: string, epoch: number, nodeIdx: number): Buffer {
  return Buffer.concat([
    TREEKEM_NODE_PRIV_AAD_PREFIX,
    Buffer.from(`${channelId}|${epoch}|${nodeIdx}`, "ascii"),
  ]);
}

function wrapAad(
  channelId: string,
  epoch: number,
  nodeIdx: number,
  targetNodeIdx: number,
): Buffer {
  return Buffer.concat([
    TREEKEM_WRAP_AAD_PREFIX,
    Buffer.from(`${channelId}|${epoch}|${nodeIdx}|${targetNodeIdx}`, "ascii"),
  ]);
}

function deriveTreekemCek(rootSecret: Uint8Array, channelId: string, epoch: number): Buffer {
  const info = Buffer.concat([
    TREEKEM_CEK_INFO,
    Buffer.from(`${channelId}|${epoch}`, "ascii"),
  ]);
  return hkdfSha384(rootSecret, Buffer.alloc(0), info, AES256GCM_KEY_LEN);
}

function dirtyNodesForRemovals(removedLeafIndices: number[], leafCount: number): Set<number> {
  const dirty = new Set<number>();
  for (const rLeaf of removedLeafIndices) {
    let node = treekemLeafNodeIndex(rLeaf, leafCount);
    while (true) {
      if (dirty.has(node)) break;
      dirty.add(node);
      if (node === 0) break;
      node = treekemParent(node);
    }
  }
  return dirty;
}

export function resolveCopathNode(
  nodeIdx: number,
  leafCount: number,
  nodePubs: ReadonlyMap<number, Uint8Array>,
  dirtyNodes: ReadonlySet<number>,
): number[] {
  const maxIdx = treekemMaxNodeIndex(leafCount);
  const capacity = treekemCapacity(leafCount);
  if (nodeIdx < 0 || nodeIdx > maxIdx) return [];

  const out: number[] = [];
  const stack: number[] = [nodeIdx];
  while (stack.length > 0) {
    const curr = stack.pop()!;
    if (curr > maxIdx) continue;
    const isLeaf = curr >= capacity - 1;
    if (isLeaf) {
      const leafIdx = curr - (capacity - 1);
      if (leafIdx >= leafCount) continue;
      if (dirtyNodes.has(curr)) continue;
      if (nodePubs.has(curr)) out.push(curr);
      continue;
    }
    if (!dirtyNodes.has(curr) && nodePubs.has(curr)) {
      out.push(curr);
      continue;
    }
    stack.push(treekemRight(curr));
    stack.push(treekemLeft(curr));
  }
  return out;
}

export function buildTreekemCommitSigPayload(params: {
  channelId: string;
  epoch: number;
  leafCount: number;
  senderDeviceId: string;
  removedLeafIndices: number[];
  updatedNodes: TreeKemUpdatedNode[];
  copathCiphertexts: TreeKemCopathCiphertext[];
}): Buffer {
  const sortedUpdated = params.updatedNodes
    .map((n) => ({
      encrypted_node_priv_b64: String(n.encrypted_node_priv_b64),
      node_idx: Number(n.node_idx),
      node_pub_b64: String(n.node_pub_b64),
    }))
    .sort((a, b) => a.node_idx - b.node_idx);

  const sortedCopath = params.copathCiphertexts
    .map((c) => ({
      kem_ciphertext_b64: String(c.kem_ciphertext_b64),
      node_idx: Number(c.node_idx),
      target_node_idx: Number(c.target_node_idx),
      wrapped_path_secret_b64: String(c.wrapped_path_secret_b64),
    }))
    .sort((a, b) => a.node_idx - b.node_idx || a.target_node_idx - b.target_node_idx);

  const sortedRemoved = Array.from(new Set(params.removedLeafIndices.map((i) => Number(i)))).sort(
    (a, b) => a - b,
  );

  return canonicalJsonUtf8({
    channel_id: params.channelId,
    copath_ciphertexts: sortedCopath,
    epoch: params.epoch,
    leaf_count: params.leafCount,
    removed_leaf_indices: sortedRemoved,
    sender_device_id: params.senderDeviceId,
    updated_nodes: sortedUpdated,
  });
}

export class TreeKemState {
  channelId: string;
  epoch: number;
  leafCount: number;
  nodePubs: Map<number, Buffer>;
  ownLeafIdx: number | null;
  nodePrivs: Map<number, Buffer>;

  constructor(params: {
    channelId: string;
    epoch: number;
    leafCount: number;
    nodePubs?: Map<number, Uint8Array>;
    ownLeafIdx?: number | null;
    nodePrivs?: Map<number, Uint8Array>;
  }) {
    this.channelId = params.channelId;
    this.epoch = params.epoch;
    this.leafCount = params.leafCount;
    this.nodePubs = new Map();
    if (params.nodePubs) {
      for (const [k, v] of params.nodePubs.entries()) {
        this.nodePubs.set(k, Buffer.from(v));
      }
    }
    this.ownLeafIdx = params.ownLeafIdx ?? null;
    this.nodePrivs = new Map();
    if (params.nodePrivs) {
      for (const [k, v] of params.nodePrivs.entries()) {
        this.nodePrivs.set(k, Buffer.from(v));
      }
    }
  }

  clone(): TreeKemState {
    return new TreeKemState({
      channelId: this.channelId,
      epoch: this.epoch,
      leafCount: this.leafCount,
      nodePubs: this.nodePubs,
      ownLeafIdx: this.ownLeafIdx,
      nodePrivs: this.nodePrivs,
    });
  }
}

function applyBlankingAndUpdates(
  state: TreeKemState,
  epoch: number,
  leafCount: number,
  removedLeafIndices: number[],
  updatedNodePubs: Map<number, Buffer>,
): TreeKemState {
  const next = state.clone();
  next.epoch = epoch;
  next.leafCount = leafCount;
  const dirty = dirtyNodesForRemovals(removedLeafIndices, leafCount);
  for (const idx of dirty) {
    next.nodePubs.delete(idx);
    next.nodePrivs.delete(idx);
  }
  for (const [idx, pub] of updatedNodePubs.entries()) {
    next.nodePubs.set(idx, pub);
  }
  return next;
}

export function createTreekemCommit(
  state: TreeKemState,
  params: {
    updaterLeafIdx: number;
    epoch: number;
    senderDeviceId: string;
    senderIkSigPriv: Uint8Array;
    removedLeafIndices?: number[];
    leafSecret?: Uint8Array;
  },
): { commitPayload: TreeKemCommitPayload; cek: Buffer; newState: TreeKemState } {
  const chNorm = state.channelId.trim().toLowerCase();
  const senderNorm = params.senderDeviceId.trim().toLowerCase();
  if (!chNorm || !senderNorm) {
    throw new Error("channelId and senderDeviceId must be non-empty");
  }
  if (!isStrictInt(params.epoch) || params.epoch < 1) {
    throw new Error(`epoch must be an integer >= 1, got ${String(params.epoch)}`);
  }
  if (
    params.senderIkSigPriv.byteLength !== HYBRID_SIG_PRIV_LEN &&
    params.senderIkSigPriv.byteLength !== HYBRID_SIG_SEED_PRIV_LEN
  ) {
    throw new Error(
      `senderIkSigPriv must be ${HYBRID_SIG_PRIV_LEN} bytes (expanded) or ${HYBRID_SIG_SEED_PRIV_LEN} bytes (seed), got ${params.senderIkSigPriv.byteLength}`,
    );
  }

  const leafCount = state.leafCount;
  const updaterNodeIdx = treekemLeafNodeIndex(params.updaterLeafIdx, leafCount);
  const removedSet = new Set<number>();
  for (const r of params.removedLeafIndices ?? []) {
    if (!isStrictInt(r) || r < 0 || r >= leafCount) {
      throw new Error(`removed leaf index out of range: ${String(r)}`);
    }
    if (r === params.updaterLeafIdx) {
      throw new Error("Updater leaf cannot remove itself");
    }
    removedSet.add(r);
  }

  let currSecret: Buffer;
  if (params.leafSecret === undefined) {
    currSecret = nodeCrypto.randomBytes(AES256GCM_KEY_LEN);
  } else {
    if (params.leafSecret.byteLength !== AES256GCM_KEY_LEN) {
      throw new Error(`leafSecret must be ${AES256GCM_KEY_LEN} bytes`);
    }
    currSecret = Buffer.from(params.leafSecret);
  }

  const sortedRemoved = Array.from(removedSet).sort((a, b) => a - b);
  const dirty = dirtyNodesForRemovals(sortedRemoved, leafCount);

  const updatedNodes: TreeKemUpdatedNode[] = [];
  const copathCiphertexts: TreeKemCopathCiphertext[] = [];
  const newNodePubs = new Map<number, Buffer>();
  const newNodePrivs = new Map<number, Buffer>();

  let cek: Buffer;
  try {
    let child = updaterNodeIdx;
    while (child > 0) {
      const u = treekemParent(child);
      const sib = treekemSibling(child);

      const nextSecret = derivePathSecret(currSecret, chNorm, params.epoch, u);
      currSecret.fill(0);
      currSecret = nextSecret;
      const kp = kemKeygen();
      newNodePubs.set(u, Buffer.from(kp.publicKey));
      newNodePrivs.set(u, Buffer.from(kp.privateKey));

      const encKey = deriveNodePrivKey(currSecret);
      let encPriv: Buffer;
      try {
        const nonce = nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
        encPriv = Buffer.concat([
          nonce,
          aeadEncrypt(encKey, nonce, kp.privateKey, nodePrivAad(chNorm, params.epoch, u)),
        ]);
      } finally {
        encKey.fill(0);
      }
      updatedNodes.push({
        node_idx: u,
        node_pub_b64: b64Encode(kp.publicKey),
        encrypted_node_priv_b64: b64Encode(encPriv),
      });

      const targets = resolveCopathNode(sib, leafCount, state.nodePubs, dirty);
      for (const target of targets) {
        const targetPub = state.nodePubs.get(target)!;
        const { kemCiphertext, sharedSecret } = kemEncapsulate(targetPub);
        let wrapKey: Buffer | undefined;
        let wrappedSecret: Buffer;
        try {
          wrapKey = hkdfSha384(sharedSecret, Buffer.alloc(0), TREEKEM_WRAP_INFO, AES256GCM_KEY_LEN);
          const wrapNonce = nodeCrypto.randomBytes(AES256GCM_NONCE_LEN);
          wrappedSecret = Buffer.concat([
            wrapNonce,
            aeadEncrypt(wrapKey, wrapNonce, currSecret, wrapAad(chNorm, params.epoch, u, target)),
          ]);
        } finally {
          sharedSecret.fill(0);
          wrapKey?.fill(0);
        }
        copathCiphertexts.push({
          node_idx: u,
          target_node_idx: target,
          kem_ciphertext_b64: b64Encode(kemCiphertext),
          wrapped_path_secret_b64: b64Encode(wrappedSecret),
        });
      }

      child = u;
    }

    cek = deriveTreekemCek(currSecret, chNorm, params.epoch);
  } finally {
    currSecret.fill(0);
  }
  updatedNodes.sort((a, b) => a.node_idx - b.node_idx);
  copathCiphertexts.sort((a, b) => a.node_idx - b.node_idx || a.target_node_idx - b.target_node_idx);

  const sigPayload = buildTreekemCommitSigPayload({
    channelId: chNorm,
    epoch: params.epoch,
    leafCount,
    senderDeviceId: senderNorm,
    removedLeafIndices: sortedRemoved,
    updatedNodes,
    copathCiphertexts,
  });
  // Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
  const sig = sigSign(params.senderIkSigPriv, sigPayload, TREEKEM_COMMIT_SIG_DOMAIN);

  const commitPayload: TreeKemCommitPayload = {
    pqc_suite_version: PQC_SUITE_TREEKEM_V2,
    channel_id: chNorm,
    epoch: params.epoch,
    leaf_count: leafCount,
    sender_device_id: senderNorm,
    removed_leaf_indices: sortedRemoved,
    updated_nodes: updatedNodes,
    copath_ciphertexts: copathCiphertexts,
    sender_sig_b64: b64Encode(sig),
  };

  const newState = applyBlankingAndUpdates(state, params.epoch, leafCount, sortedRemoved, newNodePubs);
  for (const [k, v] of newNodePrivs.entries()) {
    newState.nodePrivs.set(k, v);
  }
  return { commitPayload, cek, newState };
}

function findReinsertedRemovedLeafNode(
  removedLeafIndices: number[],
  updatedNodes: TreeKemUpdatedNode[],
  leafCount: number,
): number | null {
  if (!removedLeafIndices.length) return null;
  const capacity = treekemCapacity(leafCount);
  const removedNodes = new Set<number>(removedLeafIndices.map((r) => capacity - 1 + r));
  for (const item of updatedNodes) {
    if (isStrictInt(item.node_idx) && removedNodes.has(item.node_idx)) {
      return item.node_idx;
    }
  }
  return null;
}

function validateCommitStructure(
  commitPayload: unknown,
  checkRemovedUpdates = true,
): commitPayload is TreeKemCommitPayload {
  if (!commitPayload || typeof commitPayload !== "object" || Array.isArray(commitPayload)) {
    return false;
  }
  const c = commitPayload as Record<string, unknown>;
  if (typeof c.channel_id !== "string" || !c.channel_id.trim()) return false;
  if (typeof c.sender_device_id !== "string" || !c.sender_device_id.trim()) return false;
  if (!isStrictInt(c.epoch) || c.epoch < 1) return false;
  if (!isStrictInt(c.leaf_count) || c.leaf_count < 1) return false;
  if (!Array.isArray(c.removed_leaf_indices)) return false;
  if (!Array.isArray(c.updated_nodes)) return false;
  if (!Array.isArray(c.copath_ciphertexts)) return false;
  if (typeof c.sender_sig_b64 !== "string") return false;

  const maxIdx = treekemMaxNodeIndex(c.leaf_count);
  const seenRemoved = new Set<number>();
  for (const r of c.removed_leaf_indices) {
    if (!isStrictInt(r) || r < 0 || r >= c.leaf_count || seenRemoved.has(r)) return false;
    seenRemoved.add(r);
  }

  const seenUpdated = new Set<number>();
  for (const item of c.updated_nodes) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return false;
    if (!hasExactKeys(item as Record<string, unknown>, UPDATED_NODE_KEYS)) return false;
    const rec = item as Record<string, unknown>;
    if (!isStrictInt(rec.node_idx) || rec.node_idx < 0 || rec.node_idx > maxIdx) return false;
    if (seenUpdated.has(rec.node_idx)) return false;
    seenUpdated.add(rec.node_idx);
    if (typeof rec.node_pub_b64 !== "string" || typeof rec.encrypted_node_priv_b64 !== "string") {
      return false;
    }
  }

  const seenPairs = new Set<string>();
  for (const ct of c.copath_ciphertexts) {
    if (!ct || typeof ct !== "object" || Array.isArray(ct)) return false;
    if (!hasExactKeys(ct as Record<string, unknown>, COPATH_CT_KEYS)) return false;
    const rec = ct as Record<string, unknown>;
    if (
      !isStrictInt(rec.node_idx) ||
      !isStrictInt(rec.target_node_idx) ||
      rec.node_idx < 0 ||
      rec.node_idx > maxIdx ||
      rec.target_node_idx < 0 ||
      rec.target_node_idx > maxIdx
    ) {
      return false;
    }
    const key = `${rec.node_idx}:${rec.target_node_idx}`;
    if (seenPairs.has(key)) return false;
    seenPairs.add(key);
    if (
      typeof rec.kem_ciphertext_b64 !== "string" ||
      typeof rec.wrapped_path_secret_b64 !== "string"
    ) {
      return false;
    }
  }
  if (
    checkRemovedUpdates &&
    findReinsertedRemovedLeafNode(
      c.removed_leaf_indices as number[],
      c.updated_nodes as TreeKemUpdatedNode[],
      c.leaf_count as number,
    ) !== null
  ) {
    return false;
  }
  return true;
}

function verifyTreekemCommitSigInternal(
  commitPayload: unknown,
  senderIkSigPub: Uint8Array,
  checkRemovedUpdates: boolean,
): boolean {
  if (senderIkSigPub.byteLength !== HYBRID_SIG_PUB_LEN) return false;
  if (!validateCommitStructure(commitPayload, checkRemovedUpdates)) return false;
  let sig: Buffer;
  try {
    sig = b64Decode(commitPayload.sender_sig_b64);
  } catch {
    return false;
  }
  if (sig.byteLength !== HYBRID_SIG_LEN) return false;

  const sigPayload = buildTreekemCommitSigPayload({
    channelId: commitPayload.channel_id,
    epoch: commitPayload.epoch,
    leafCount: commitPayload.leaf_count,
    senderDeviceId: commitPayload.sender_device_id,
    removedLeafIndices: commitPayload.removed_leaf_indices,
    updatedNodes: commitPayload.updated_nodes,
    copathCiphertexts: commitPayload.copath_ciphertexts,
  });
  // Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
  return sigVerify(senderIkSigPub, sigPayload, sig, TREEKEM_COMMIT_SIG_DOMAIN);
}

export function verifyTreekemCommitSig(
  commitPayload: unknown,
  senderIkSigPub: Uint8Array,
): boolean {
  return verifyTreekemCommitSigInternal(commitPayload, senderIkSigPub, true);
}

export function applyTreekemCommit(
  state: TreeKemState,
  commitPayload: TreeKemCommitPayload,
  senderIkSigPub: Uint8Array,
  options: { verifyNodePubBinding?: boolean } = {},
): { cek: Buffer; newState: TreeKemState } {
  const verifyBinding = options.verifyNodePubBinding ?? true;
  if (!verifyTreekemCommitSigInternal(commitPayload, senderIkSigPub, false)) {
    throw new DecryptionError("TreeKEM commit signature verification failed");
  }
  const chNorm = commitPayload.channel_id.trim().toLowerCase();
  if (chNorm !== state.channelId.trim().toLowerCase()) {
    throw new DecryptionError("TreeKEM commit channel_id mismatch");
  }
  const epoch = commitPayload.epoch;
  if (epoch <= state.epoch) {
    throw new DecryptionError(
      `TreeKEM commit epoch ${epoch} must be greater than current epoch ${state.epoch}`,
    );
  }
  const leafCount = commitPayload.leaf_count;
  const removedList = commitPayload.removed_leaf_indices;

  if (state.ownLeafIdx === null) {
    throw new DecryptionError("TreeKemState.ownLeafIdx is required to apply commit");
  }
  if (removedList.includes(state.ownLeafIdx)) {
    throw new DecryptionError(`Leaf ${state.ownLeafIdx} was removed in epoch ${epoch}`);
  }
  const reinsertedNode = findReinsertedRemovedLeafNode(
    removedList,
    commitPayload.updated_nodes,
    leafCount,
  );
  if (reinsertedNode !== null) {
    throw new DecryptionError(
      `TreeKEM commit cannot re-insert removed leaf node ${reinsertedNode}`,
    );
  }

  const updatedByIdx = new Map<number, { pub: Buffer; encPriv: Buffer }>();
  const updatedPubs = new Map<number, Buffer>();
  for (const item of commitPayload.updated_nodes) {
    const pub = b64Decode(item.node_pub_b64);
    const encPriv = b64Decode(item.encrypted_node_priv_b64);
    if (pub.byteLength !== HYBRID_KEM_PUB_LEN) {
      throw new DecryptionError(`Invalid node_pub length at node ${item.node_idx}`);
    }
    if (encPriv.byteLength < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
      throw new DecryptionError(`Invalid encrypted_node_priv length at node ${item.node_idx}`);
    }
    updatedByIdx.set(item.node_idx, { pub, encPriv });
    updatedPubs.set(item.node_idx, pub);
  }

  const myNodeIdx = treekemLeafNodeIndex(state.ownLeafIdx, leafCount);
  const myPath = [myNodeIdx, ...treekemDirectPath(myNodeIdx)];
  const pathPos = new Map<number, number>();
  for (let i = 0; i < myPath.length; i++) {
    pathPos.set(myPath[i], i);
  }

  let matched: { u: number; target: number; entry: TreeKemCopathCiphertext } | null = null;
  let bestPos = myPath.length + 1;
  for (const ct of commitPayload.copath_ciphertexts) {
    const u = ct.node_idx;
    const target = ct.target_node_idx;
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
      matched = { u, target, entry: ct };
    }
  }
  if (!matched) {
    throw new DecryptionError("No matching TreeKEM copath ciphertext found for member leaf");
  }

  const { u, target, entry } = matched;
  const kemCt = b64Decode(entry.kem_ciphertext_b64);
  const wrappedSecret = b64Decode(entry.wrapped_path_secret_b64);
  if (kemCt.byteLength !== HYBRID_KEM_CT_LEN) {
    throw new DecryptionError("Invalid TreeKEM copath kem_ciphertext length");
  }
  if (wrappedSecret.byteLength < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN) {
    throw new DecryptionError("Invalid TreeKEM wrapped_path_secret length");
  }

  const targetPriv = state.nodePrivs.get(target)!;
  const targetPub = state.nodePubs.get(target);
  const kemSs = kemDecapsulate(targetPriv, kemCt, targetPub);
  let wrapKey: Buffer | undefined;
  let currSecret: Buffer;
  try {
    wrapKey = hkdfSha384(kemSs, Buffer.alloc(0), TREEKEM_WRAP_INFO, AES256GCM_KEY_LEN);
    const wNonce = wrappedSecret.subarray(0, AES256GCM_NONCE_LEN);
    const wCt = wrappedSecret.subarray(AES256GCM_NONCE_LEN);
    currSecret = aeadDecrypt(wrapKey, wNonce, wCt, wrapAad(chNorm, epoch, u, target));
  } finally {
    kemSs.fill(0);
    wrapKey?.fill(0);
  }
  if (currSecret.byteLength !== AES256GCM_KEY_LEN) {
    currSecret.fill(0);
    throw new DecryptionError(`Unexpected TreeKEM path_secret length: ${currSecret.byteLength}`);
  }

  const newNodePrivs = new Map<number, Buffer>();
  let cek: Buffer;
  try {
    let curr = u;
    while (true) {
      const upd = updatedByIdx.get(curr);
      if (upd) {
        const encKey = deriveNodePrivKey(currSecret);
        let nodePriv: Buffer;
        try {
          const pNonce = upd.encPriv.subarray(0, AES256GCM_NONCE_LEN);
          const pCt = upd.encPriv.subarray(AES256GCM_NONCE_LEN);
          nodePriv = aeadDecrypt(encKey, pNonce, pCt, nodePrivAad(chNorm, epoch, curr));
        } finally {
          encKey.fill(0);
        }
        if (
          nodePriv.byteLength !== HYBRID_KEM_PRIV_LEN &&
          nodePriv.byteLength !== HYBRID_KEM_SEED_PRIV_LEN
        ) {
          nodePriv.fill(0);
          throw new DecryptionError(`Invalid decrypted node_priv length at node ${curr}`);
        }
        if (verifyBinding) {
          const derivedPub = kemPublicFromPrivate(nodePriv);
          if (!nodeCrypto.timingSafeEqual(derivedPub, upd.pub)) {
            nodePriv.fill(0);
            throw new DecryptionError(
              `Decrypted node_priv does not match node_pub at node ${curr}`,
            );
          }
        }
        newNodePrivs.set(curr, nodePriv);
      }

      if (curr === 0) break;
      curr = treekemParent(curr);
      const nextSecret = derivePathSecret(currSecret, chNorm, epoch, curr);
      currSecret.fill(0);
      currSecret = nextSecret;
    }

    cek = deriveTreekemCek(currSecret, chNorm, epoch);
  } finally {
    currSecret.fill(0);
  }
  const newState = applyBlankingAndUpdates(state, epoch, leafCount, removedList, updatedPubs);
  for (const [k, v] of newNodePrivs.entries()) {
    newState.nodePrivs.set(k, v);
  }
  return { cek, newState };
}
