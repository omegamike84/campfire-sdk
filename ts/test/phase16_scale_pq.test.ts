import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CEK_MERKLE_BATCH_SIG_DOMAIN,
  CEK_MERKLE_LEAF_DOMAIN,
  CEK_MERKLE_NODE_DOMAIN,
  PQC_MERKLE_BATCH_PROFILE,
  PQC_SUITE_TREEKEM_V2,
  TREEKEM_CEK_INFO,
  TREEKEM_COMMIT_SIG_DOMAIN,
  TREEKEM_NODE_PRIV_AAD_PREFIX,
  TREEKEM_NODE_PRIV_INFO,
  TREEKEM_PATH_INFO,
  TREEKEM_WRAP_AAD_PREFIX,
  TREEKEM_WRAP_INFO,
  CampfireClient,
  CampfirePortableClient,
  TreeKemState,
  applyTreekemCommit,
  buildCekEnvelopeSigPayload,
  buildMerkleEnvelopeBatch,
  buildMerkleRootSigPayload,
  buildTreekemCommitSigPayload,
  createTreekemCommit,
  maxMerkleProofDepth,
  treekemLeafNodeIndex,
  verifyMerkleEnvelopeBatch,
  verifyMerkleEnvelopeProof,
  verifyTreekemCommitSig,
  crypto,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = path.resolve(__dirname, "../../vectors/pqc_scale_v2_vectors.json");

function loadVectors(): any {
  return JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
}

function memberPrivsForLeaf(
  allPrivs: Map<number, Buffer>,
  leafIdx: number,
  leafCount: number,
): Map<number, Buffer> {
  const nodeIdx = treekemLeafNodeIndex(leafIdx, leafCount);
  const privs = new Map<number, Buffer>();
  privs.set(nodeIdx, allPrivs.get(nodeIdx)!);
  let cur = nodeIdx;
  while (cur > 0) {
    cur = Math.floor((cur - 1) / 2);
    privs.set(cur, allPrivs.get(cur)!);
  }
  return privs;
}

test("Phase 16 vector constants match canonical spec", () => {
  const vec = loadVectors();
  const c = vec.constants;
  assert.equal(c.merkle_batch_profile, PQC_MERKLE_BATCH_PROFILE);
  assert.equal(c.cek_merkle_leaf_domain, CEK_MERKLE_LEAF_DOMAIN.toString("ascii"));
  assert.equal(c.cek_merkle_node_domain, CEK_MERKLE_NODE_DOMAIN.toString("ascii"));
  assert.equal(c.cek_merkle_batch_sig_domain, CEK_MERKLE_BATCH_SIG_DOMAIN.toString("ascii"));
  assert.equal(c.treekem_suite_version, PQC_SUITE_TREEKEM_V2);
  assert.equal(c.treekem_path_info, TREEKEM_PATH_INFO.toString("ascii"));
  assert.equal(c.treekem_cek_info, TREEKEM_CEK_INFO.toString("ascii"));
  assert.equal(c.treekem_node_priv_info, TREEKEM_NODE_PRIV_INFO.toString("ascii"));
  assert.equal(c.treekem_node_priv_aad_prefix, TREEKEM_NODE_PRIV_AAD_PREFIX.toString("ascii"));
  assert.equal(c.treekem_wrap_info, TREEKEM_WRAP_INFO.toString("ascii"));
  assert.equal(c.treekem_wrap_aad_prefix, TREEKEM_WRAP_AAD_PREFIX.toString("ascii"));
  assert.equal(c.treekem_commit_sig_domain, TREEKEM_COMMIT_SIG_DOMAIN.toString("ascii"));
});

test("Phase 16 Merkle batch 5-leaf vector parity and single-domain-prefix framing", () => {
  const vec = loadVectors().merkle_batch;
  const pub = crypto.b64Decode(vec.sender_ik_sig_pub_b64);
  const sig = crypto.b64Decode(vec.batch_sig_b64);
  const rootBytes = Buffer.from(vec.merkle_root_hex, "hex");

  // Odd trailing node promotion on 5 leaves gives depths [3, 3, 3, 3, 1].
  assert.deepEqual(
    vec.envelopes.map((e: any) => e.merkle_proof.length),
    [3, 3, 3, 3, 1],
  );
  assert.equal(maxMerkleProofDepth(5), 3);

  const rootPayload = buildMerkleRootSigPayload(
    vec.channel_id,
    vec.epoch,
    vec.sender_device_id,
    rootBytes,
    vec.leaf_count,
  );
  assert.equal(rootPayload.byteLength, 92);
  assert.equal(rootPayload.toString("hex"), vec.root_sig_payload_hex);

  // Single domain prefix only — never double-prefixed with MSG_SIG_DOMAIN.
  assert.equal(crypto.sigVerify(pub, rootPayload, sig, CEK_MERKLE_BATCH_SIG_DOMAIN), true);
  assert.equal(crypto.sigVerify(pub, rootPayload, sig, crypto.MSG_SIG_DOMAIN), false);
  assert.equal(
    crypto.sigVerify(
      pub,
      rootPayload,
      sig,
      Buffer.concat([crypto.MSG_SIG_DOMAIN, CEK_MERKLE_BATCH_SIG_DOMAIN]),
    ),
    false,
  );

  assert.equal(
    verifyMerkleEnvelopeBatch({
      channelId: vec.channel_id,
      epoch: vec.epoch,
      senderDeviceId: vec.sender_device_id,
      merkleRoot: vec.merkle_root_hex,
      batchSig: vec.batch_sig_b64,
      leafCount: vec.leaf_count,
      senderIkSigPub: pub,
      envelopes: vec.envelopes,
    }),
    true,
  );

  const env0 = vec.envelopes[vec.tampered_proof_envelope_index];
  const sigPayload0 = buildCekEnvelopeSigPayload(
    vec.channel_id,
    vec.epoch,
    vec.sender_device_id,
    env0.recipient_device_id,
    crypto.b64Decode(env0.kem_ciphertext_b64),
    crypto.b64Decode(env0.wrapped_cek_b64),
  );
  assert.equal(
    verifyMerkleEnvelopeProof(sigPayload0, env0.merkle_proof, vec.merkle_root_hex, {
      leafCount: 5,
    }),
    true,
  );
  assert.equal(
    verifyMerkleEnvelopeProof(sigPayload0, vec.tampered_proof, vec.merkle_root_hex, {
      leafCount: 5,
    }),
    false,
  );
  assert.equal(
    verifyMerkleEnvelopeBatch({
      channelId: vec.channel_id,
      epoch: vec.epoch,
      senderDeviceId: vec.sender_device_id,
      merkleRoot: vec.merkle_root_hex,
      batchSig: vec.batch_sig_b64,
      leafCount: vec.tampered_leaf_count,
      senderIkSigPub: pub,
      envelopes: vec.envelopes,
    }),
    false,
  );

  // Strict proof depth & format validation.
  assert.equal(
    verifyMerkleEnvelopeProof(
      sigPayload0,
      [...env0.merkle_proof, { hash: "00".repeat(48), side: "R" }],
      vec.merkle_root_hex,
      { leafCount: 5 },
    ),
    false,
  );
  assert.equal(
    verifyMerkleEnvelopeProof(
      sigPayload0,
      [{ hash: env0.merkle_proof[0].hash.toUpperCase(), side: "R" }],
      vec.merkle_root_hex,
    ),
    false,
  );
  assert.equal(
    verifyMerkleEnvelopeProof(sigPayload0, [{ hash: "00".repeat(48), side: "Z" }], vec.merkle_root_hex),
    false,
  );
});

test("Phase 16 Merkle batch TS round-trip", () => {
  const sigKp = crypto.sigKeygen();
  const channelId = "11111111-2222-4333-8444-555555555555";
  const senderId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const cek = Buffer.alloc(32, 0x42);

  const envs = [0, 1, 2].map((i) => {
    const recId = `00000000-0000-4000-8000-${String(i + 1).padStart(12, "0")}`;
    const recKp = crypto.kemKeygen();
    const wrapped = crypto.wrapCekEnvelope({
      cek,
      channelId,
      epoch: 1,
      senderDeviceId: senderId,
      recipientDeviceId: recId,
      recipientDkKemPub: recKp.publicKey,
      senderIkSigPriv: sigKp.privateKey,
    });
    return {
      recipient_device_id: recId,
      kem_ciphertext: wrapped.kemCiphertext,
      wrapped_cek: wrapped.wrappedCek,
    };
  });

  const batch = buildMerkleEnvelopeBatch({
    channelId,
    epoch: 1,
    senderDeviceId: senderId,
    envelopes: envs,
    senderIkSigPriv: sigKp.privateKey,
  });
  assert.equal(batch.leaf_count, 3);
  assert.deepEqual(
    batch.envelopes.map((e) => e.merkle_proof.length),
    [2, 2, 1],
  );
  assert.equal(
    verifyMerkleEnvelopeBatch({
      channelId,
      epoch: 1,
      senderDeviceId: senderId,
      merkleRoot: batch.merkle_root_hex,
      batchSig: batch.batch_sig_b64,
      leafCount: 3,
      senderIkSigPub: sigKp.publicKey,
      envelopes: batch.envelopes,
    }),
    true,
  );
});

test("Phase 16 PQ-TreeKEM v2 8-leaf vector parity and removal exclusion", () => {
  const vec = loadVectors().treekem_v2;
  const senderPub = crypto.b64Decode(vec.sender_ik_sig_pub_b64);
  const commit = vec.commit_payload;
  const expectedCekHex = vec.expected_cek_hex;

  const sigPayload = buildTreekemCommitSigPayload({
    channelId: commit.channel_id,
    epoch: commit.epoch,
    leafCount: commit.leaf_count,
    senderDeviceId: commit.sender_device_id,
    removedLeafIndices: commit.removed_leaf_indices,
    updatedNodes: commit.updated_nodes,
    copathCiphertexts: commit.copath_ciphertexts,
  });
  assert.equal(sigPayload.equals(crypto.b64Decode(vec.canonical_sig_payload_b64)), true);

  // Single domain prefix only.
  const sig = crypto.b64Decode(commit.sender_sig_b64);
  assert.equal(crypto.sigVerify(senderPub, sigPayload, sig, TREEKEM_COMMIT_SIG_DOMAIN), true);
  assert.equal(crypto.sigVerify(senderPub, sigPayload, sig, crypto.MSG_SIG_DOMAIN), false);
  assert.equal(
    crypto.sigVerify(
      senderPub,
      sigPayload,
      sig,
      Buffer.concat([crypto.MSG_SIG_DOMAIN, TREEKEM_COMMIT_SIG_DOMAIN]),
    ),
    false,
  );
  assert.equal(verifyTreekemCommitSig(commit, senderPub), true);

  assert.deepEqual(
    commit.copath_ciphertexts.map((c: any) => [c.node_idx, c.target_node_idx]),
    [
      [0, 2],
      [1, 9],
      [3, 8],
    ],
  );

  const nodePubs = new Map<number, Buffer>();
  for (const [k, v] of Object.entries(vec.initial_node_pubs_b64)) {
    nodePubs.set(Number(k), crypto.b64Decode(v as string));
  }
  const nodePrivs = new Map<number, Buffer>();
  for (const [k, v] of Object.entries(vec.initial_node_privs_b64)) {
    nodePrivs.set(Number(k), crypto.b64Decode(v as string));
  }

  for (const leafIdx of [1, 2, 4, 5, 6, 7]) {
    const state = new TreeKemState({
      channelId: vec.channel_id,
      epoch: vec.prev_epoch,
      leafCount: vec.leaf_count,
      nodePubs,
      ownLeafIdx: leafIdx,
      nodePrivs: memberPrivsForLeaf(nodePrivs, leafIdx, vec.leaf_count),
    });
    const { cek, newState } = applyTreekemCommit(state, commit, senderPub);
    assert.equal(cek.toString("hex"), expectedCekHex);
    assert.equal(newState.epoch, vec.epoch);
    assert.equal(newState.nodePubs.has(10), false);
    assert.equal(newState.nodePubs.has(4), false);
  }

  // Removed leaf 3 fails to decrypt.
  const removedState = new TreeKemState({
    channelId: vec.channel_id,
    epoch: vec.prev_epoch,
    leafCount: vec.leaf_count,
    nodePubs,
    ownLeafIdx: 3,
    nodePrivs: memberPrivsForLeaf(nodePrivs, 3, vec.leaf_count),
  });
  assert.throws(() => applyTreekemCommit(removedState, commit, senderPub), /removed/i);

  // Tampered commit fails verification.
  assert.equal(
    verifyTreekemCommitSig({ ...commit, removed_leaf_indices: [] }, senderPub),
    false,
  );
});

test("Phase 16 PQ-TreeKEM v2 TS create/apply round-trip", () => {
  const sigKp = crypto.sigKeygen();
  const channelId = "33333333-4444-4555-8666-777777777777";
  const leafCount = 4;
  const kps = [0, 1, 2, 3].map(() => crypto.kemKeygen());
  const nodePubs = new Map<number, Buffer>();
  for (let i = 0; i < leafCount; i++) {
    nodePubs.set(treekemLeafNodeIndex(i, leafCount), kps[i].publicKey);
  }
  const updaterState = new TreeKemState({
    channelId,
    epoch: 0,
    leafCount,
    nodePubs,
    ownLeafIdx: 0,
    nodePrivs: new Map([[treekemLeafNodeIndex(0, leafCount), kps[0].privateKey]]),
  });
  const { commitPayload, cek } = createTreekemCommit(updaterState, {
    updaterLeafIdx: 0,
    epoch: 1,
    senderDeviceId: "aaaaaaaa-0000-4000-8000-000000000001",
    senderIkSigPriv: sigKp.privateKey,
    removedLeafIndices: [2],
  });
  const member1 = new TreeKemState({
    channelId,
    epoch: 0,
    leafCount,
    nodePubs,
    ownLeafIdx: 1,
    nodePrivs: new Map([[treekemLeafNodeIndex(1, leafCount), kps[1].privateKey]]),
  });
  const { cek: derived1 } = applyTreekemCommit(member1, commitPayload, sigKp.publicKey);
  assert.equal(derived1.equals(cek), true);
});

test("Phase 16 PQ-TreeKEM v2 rejects epoch rollback and removed-leaf re-insertion", () => {
  const vec = loadVectors().treekem_v2;
  const senderPub = crypto.b64Decode(vec.sender_ik_sig_pub_b64);
  const commit = vec.commit_payload;
  const nodePubs = new Map<number, Buffer>();
  for (const [k, v] of Object.entries(vec.initial_node_pubs_b64)) {
    nodePubs.set(Number(k), crypto.b64Decode(v as string));
  }
  const nodePrivs = new Map<number, Buffer>();
  for (const [k, v] of Object.entries(vec.initial_node_privs_b64)) {
    nodePrivs.set(Number(k), crypto.b64Decode(v as string));
  }

  for (const currentEpoch of [commit.epoch, commit.epoch + 2]) {
    const staleState = new TreeKemState({
      channelId: vec.channel_id,
      epoch: currentEpoch,
      leafCount: vec.leaf_count,
      nodePubs,
      ownLeafIdx: 1,
      nodePrivs: memberPrivsForLeaf(nodePrivs, 1, vec.leaf_count),
    });
    assert.throws(() => applyTreekemCommit(staleState, commit, senderPub), /epoch/i);
  }

  const channelId = "44444444-5555-4666-8777-888888888888";
  const senderId = "aaaaaaaa-0000-4000-8000-000000000001";
  const sigKp = crypto.sigKeygen();
  const leafCount = 4;
  const kps = [0, 1, 2, 3].map(() => crypto.kemKeygen());
  const leafPubs = new Map<number, Buffer>();
  for (let i = 0; i < leafCount; i++) {
    leafPubs.set(treekemLeafNodeIndex(i, leafCount), kps[i].publicKey);
  }
  const state0 = new TreeKemState({
    channelId,
    epoch: 0,
    leafCount,
    nodePubs: leafPubs,
    ownLeafIdx: 0,
    nodePrivs: new Map([[treekemLeafNodeIndex(0, leafCount), kps[0].privateKey]]),
  });
  const { commitPayload: badCommit } = createTreekemCommit(state0, {
    updaterLeafIdx: 0,
    epoch: 1,
    senderDeviceId: senderId,
    senderIkSigPriv: sigKp.privateKey,
    removedLeafIndices: [2],
  });
  const removedNodeIdx = treekemLeafNodeIndex(2, leafCount);
  assert.equal(removedNodeIdx, 5);
  badCommit.updated_nodes.push({
    node_idx: removedNodeIdx,
    node_pub_b64: crypto.b64Encode(kps[2].publicKey),
    encrypted_node_priv_b64: crypto.b64Encode(Buffer.alloc(40, 0)),
  });
  const badSigPayload = buildTreekemCommitSigPayload({
    channelId: badCommit.channel_id,
    epoch: badCommit.epoch,
    leafCount: badCommit.leaf_count,
    senderDeviceId: badCommit.sender_device_id,
    removedLeafIndices: badCommit.removed_leaf_indices,
    updatedNodes: badCommit.updated_nodes,
    copathCiphertexts: badCommit.copath_ciphertexts,
  });
  badCommit.sender_sig_b64 = crypto.b64Encode(
    crypto.sigSign(sigKp.privateKey, badSigPayload, TREEKEM_COMMIT_SIG_DOMAIN),
  );

  assert.equal(verifyTreekemCommitSig(badCommit, sigKp.publicKey), false);
  const state1 = new TreeKemState({
    channelId,
    epoch: 0,
    leafCount,
    nodePubs: leafPubs,
    ownLeafIdx: 1,
    nodePrivs: new Map([[treekemLeafNodeIndex(1, leafCount), kps[1].privateKey]]),
  });
  assert.throws(() => applyTreekemCommit(state1, badCommit, sigKp.publicKey), /re-insert/i);
});

test("Phase 16 PQ-TreeKEM v2 supports leaf_count=1 and non-power-of-two (3, 5)", () => {
  const channelId = "55555555-6666-4777-8888-999999999999";
  const senderId = "bbbbbbbb-0000-4000-8000-000000000001";
  const sigKp = crypto.sigKeygen();

  for (const leafCount of [1, 3, 5]) {
    const kps = Array.from({ length: leafCount }, () => crypto.kemKeygen());
    const leafPubs = new Map<number, Buffer>();
    for (let i = 0; i < leafCount; i++) {
      leafPubs.set(treekemLeafNodeIndex(i, leafCount), kps[i].publicKey);
    }
    const updater = new TreeKemState({
      channelId,
      epoch: 0,
      leafCount,
      nodePubs: leafPubs,
      ownLeafIdx: 0,
      nodePrivs: new Map([[treekemLeafNodeIndex(0, leafCount), kps[0].privateKey]]),
    });
    const removed = leafCount >= 3 ? [leafCount - 1] : [];
    const { commitPayload, cek, newState } = createTreekemCommit(updater, {
      updaterLeafIdx: 0,
      epoch: 1,
      senderDeviceId: senderId,
      senderIkSigPriv: sigKp.privateKey,
      removedLeafIndices: removed,
    });
    assert.equal(cek.byteLength, 32);
    assert.equal(verifyTreekemCommitSig(commitPayload, sigKp.publicKey), true);
    assert.equal(newState.epoch, 1);

    if (leafCount === 1) {
      assert.deepEqual(commitPayload.updated_nodes, []);
      assert.deepEqual(commitPayload.copath_ciphertexts, []);
      continue;
    }

    for (let leafIdx = 1; leafIdx < leafCount; leafIdx++) {
      const member = new TreeKemState({
        channelId,
        epoch: 0,
        leafCount,
        nodePubs: leafPubs,
        ownLeafIdx: leafIdx,
        nodePrivs: new Map([[treekemLeafNodeIndex(leafIdx, leafCount), kps[leafIdx].privateKey]]),
      });
      if (removed.includes(leafIdx)) {
        assert.throws(() => applyTreekemCommit(member, commitPayload, sigKp.publicKey), /removed/i);
      } else {
        const { cek: derived, newState: nextMember } = applyTreekemCommit(
          member,
          commitPayload,
          sigKp.publicKey,
        );
        assert.equal(derived.equals(cek), true);
        assert.equal(nextMember.epoch, 1);
        for (const r of removed) {
          assert.equal(nextMember.nodePubs.has(treekemLeafNodeIndex(r, leafCount)), false);
        }
      }
    }
  }
});

test("Phase 16 REST client helpers on CampfireClient and CampfirePortableClient", async () => {
  const ch = "11111111-2222-4333-8444-555555555555";
  const sender = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const root = Buffer.alloc(48, 0xab);
  const rootB64 = crypto.b64Encode(root);
  const sig = Buffer.alloc(crypto.HYBRID_SIG_LEN, 0xcd);
  const sigB64 = crypto.b64Encode(sig);
  const proofHashUpper = "AA".repeat(48);
  const envs = [
    {
      recipient_device_id: sender.toUpperCase(),
      kem_ciphertext_b64: "AA==",
      wrapped_cek_b64: "BB==",
      leaf_hash_hex: "ff".repeat(48),
      merkle_proof: [{ hash: proofHashUpper, side: "R" }],
    },
  ];
  const commitWithExtras = {
    pqc_suite_version: PQC_SUITE_TREEKEM_V2,
    channel_id: ch,
    epoch: 2,
    sender_device_id: sender.toUpperCase(),
    leaf_count: 4,
    removed_leaf_indices: [2],
    updated_nodes: [
      {
        node_idx: 1,
        node_pub_b64: "CC==",
        encrypted_node_priv_b64: "DD==",
        device_id: sender.toUpperCase(),
        extra_node_field: "drop-me",
      },
    ],
    copath_ciphertexts: [
      {
        node_idx: 1,
        target_node_idx: 4,
        kem_ciphertext_b64: "EE==",
        wrapped_path_secret_b64: "FF==",
        extra_ct_field: "drop-me",
      },
    ],
    sender_sig_b64: sigB64,
    unexpected_extra: true,
  };

  const expectedUploadBody = {
    mode: "merkle_batch",
    epoch: 5,
    sender_device_id: sender,
    merkle_root: rootB64,
    batch_sig: sigB64,
    leaf_count: 1,
    envelopes: [
      {
        recipient_device_id: sender,
        kem_ciphertext: "AA==",
        wrapped_cek: "BB==",
        merkle_proof: [{ hash: proofHashUpper.toLowerCase(), side: "R" }],
      },
    ],
  };

  for (const kind of ["node", "portable"] as const) {
    const calls: { method: string; url: string; body: any }[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const body = init?.body ? JSON.parse(String(init.body)) : null;
      calls.push({ method: init?.method ?? "GET", url, body });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const client =
      kind === "node"
        ? new CampfireClient("https://cf.example", { accessToken: "tok", fetchImpl: mockFetch })
        : new CampfirePortableClient("https://cf.example", {
            accessToken: "tok",
            cryptoProvider: {} as any,
            fetchImpl: mockFetch,
          });

    assert.equal((await client.uploadEnvelopesMerkle(ch, 5, sender, envs, root, sig, 1)).ok, true);
    assert.equal(
      (await client.uploadEnvelopesMerkle(ch, 5, sender, envs, root.toString("hex"), sigB64, 1)).ok,
      true,
    );
    assert.equal((await client.getChannelTreekemState(ch)).ok, true);
    assert.equal((await client.commitChannelTreekem(ch, commitWithExtras)).ok, true);
    assert.equal((await client.listChannelTreekemCommits(ch, 3)).ok, true);

    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url, `https://cf.example/api/v1/channels/${ch}/keys/envelopes`);
    assert.deepEqual(calls[0].body, expectedUploadBody);
    assert.deepEqual(
      Object.keys(calls[0].body).sort(),
      [
        "batch_sig",
        "envelopes",
        "epoch",
        "leaf_count",
        "merkle_root",
        "mode",
        "sender_device_id",
      ],
    );
    assert.deepEqual(
      Object.keys(calls[0].body.envelopes[0]).sort(),
      ["kem_ciphertext", "merkle_proof", "recipient_device_id", "wrapped_cek"],
    );
    assert.deepEqual(calls[1].body, expectedUploadBody);

    assert.equal(calls[2].method, "GET");
    assert.equal(calls[2].url, `https://cf.example/api/v1/channels/${ch}/keys/tree`);

    assert.equal(calls[3].method, "POST");
    assert.equal(calls[3].url, `https://cf.example/api/v1/channels/${ch}/keys/tree/commit`);
    assert.deepEqual(calls[3].body, {
      epoch: 2,
      sender_device_id: sender,
      leaf_count: 4,
      removed_leaf_indices: [2],
      updated_nodes: [
        {
          node_idx: 1,
          node_pub_b64: "CC==",
          encrypted_node_priv_b64: "DD==",
          device_id: sender,
        },
      ],
      copath_ciphertexts: [
        {
          node_idx: 1,
          target_node_idx: 4,
          kem_ciphertext_b64: "EE==",
          wrapped_path_secret_b64: "FF==",
        },
      ],
      sender_sig_b64: sigB64,
    });
    assert.equal("pqc_suite_version" in calls[3].body, false);
    assert.equal("channel_id" in calls[3].body, false);

    assert.equal(calls[4].method, "GET");
    assert.equal(calls[4].url, `https://cf.example/api/v1/channels/${ch}/keys/tree/commits?since_epoch=3`);
  }
});
