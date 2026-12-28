import assert from "node:assert/strict";
import test from "node:test";
import {
  CampfireClient,
  CampfirePortableClient,
  MemoryPinStorage,
  PortableTofuMismatchError,
  PortableTofuPinStore,
  TofuKeyMismatchError,
  TofuPinStore,
  createNodeCryptoProvider,
  crypto,
  scalePq,
} from "../src/index.ts";
import { SpqrDoubleRatchet } from "../src/ratchet.ts";

test("TOFU forgetPin and repinKey work in Node and Portable stores", async () => {
  const fp1 = "aa".repeat(48);
  const fp2 = "bb".repeat(48);

  const nodeStore = new TofuPinStore();
  nodeStore.verifyAndPin("server:https://a.example", fp1);
  assert.throws(() => nodeStore.verifyAndPin("server:https://a.example", fp2), TofuKeyMismatchError);
  assert.equal(nodeStore.forgetPin("server:https://a.example"), true);
  assert.equal(nodeStore.forgetPin("server:https://a.example"), false);
  nodeStore.repinKey("server:https://a.example", fp2);
  assert.equal(nodeStore.get("server:https://a.example"), fp2);

  const provider = createNodeCryptoProvider();
  const storage = new MemoryPinStorage();
  const pStore = new PortableTofuPinStore(provider, storage);
  await pStore.verifyAndPin("server:https://a.example", fp1);
  await assert.rejects(
    () => pStore.verifyAndPin("server:https://a.example", fp2),
    PortableTofuMismatchError,
  );
  assert.equal(await pStore.forgetPin("server:https://a.example"), true);
  await pStore.repinKey("server:https://a.example", fp2);
  assert.equal(await pStore.get("server:https://a.example"), fp2);
});

test("CampfirePortableClient & CampfireClient verify M-of-N migration certs and reject M-1", async () => {
  const stewKps = [crypto.sigKeygen(), crypto.sigKeygen(), crypto.sigKeygen()];
  const stewards = stewKps.map((kp) => ({
    steward_sig_fp: crypto.sigFingerprintSha384(kp.publicKey).toString("hex"),
    steward_sig_pub: crypto.b64Encode(kp.publicKey),
  }));
  const cid = crypto.computeCommunityId(
    2,
    stewards.map((s) => s.steward_sig_fp),
  );
  const newSrv = crypto.sigKeygen();
  const newFp = crypto.sigFingerprintSha384(newSrv.publicKey).toString("hex");
  const payload = crypto.buildMigrationCertPayload({
    community_id: cid,
    old_domain: "old.example",
    new_domain: "new.example",
    new_api_base_url: "https://new.example",
    new_server_sig_pub: newSrv.publicKey,
    new_server_sig_fp: newFp,
    monotonic_seq: 1,
    threshold: 2,
    issued_at: 1766880000,
    reason: "cutover",
  });
  const cert1 = {
    ...payload,
    quorum_sigs: [crypto.signMigrationCert(payload, stewKps[0].privateKey)],
  };
  const cert2 = {
    ...payload,
    quorum_sigs: [
      crypto.signMigrationCert(payload, stewKps[0].privateKey),
      crypto.signMigrationCert(payload, stewKps[1].privateKey),
    ],
  };

  const portable = new CampfirePortableClient("https://old.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl: async () => new Response("{}", { status: 200 }),
  });
  await portable.pinCommunityRoot({
    community_id: cid,
    quorum_threshold: 2,
    stewards,
  });
  await assert.rejects(() => portable.verifyAndApplyDomainMigration({ cert: cert1 }));
  assert.equal(portable.baseUrl, "https://old.example");
  const verified = await portable.verifyAndApplyDomainMigration({ cert: cert2 });
  assert.equal(verified.valid, true);
  assert.equal(portable.baseUrl, "https://new.example");
  assert.equal(await portable.tofu.get("server:https://new.example"), newFp);
  // Replay rejected
  await assert.rejects(() => portable.verifyAndApplyDomainMigration({ cert: cert2 }));

  const node = new CampfireClient("https://old.example", {
    fetchImpl: async () => new Response("{}", { status: 200 }),
  });
  node.pinCommunityRoot({ community_id: cid, quorum_threshold: 2, stewards });
  assert.throws(() => node.verifyAndApplyDomainMigration({ cert: cert1 }));
  node.verifyAndApplyDomainMigration({ cert: cert2 });
  assert.equal(node.baseUrl, "https://new.example");
});

test("CampfirePortableClient TreeKEM commit sync & SPQR ratchet enforcement", async () => {
  const chId = "01950000-0000-7000-8000-00000000c100";
  const aliceSig = crypto.sigKeygen();
  const aliceDev = "01950000-0000-7000-8000-00000000d0a1";
  const aliceKem = crypto.kemKeygen();
  const bobDev = "01950000-0000-7000-8000-00000000d0b2";
  const bobKem = crypto.kemKeygen();
  const aliceSelfSig = crypto.signDeviceSelfSig(
    aliceSig.privateKey,
    aliceDev,
    aliceSig.publicKey,
    aliceKem.publicKey,
  );
  const aliceLeaf = scalePq.treekemLeafNodeIndex(0, 2);
  const bobLeaf = scalePq.treekemLeafNodeIndex(1, 2);
  const aliceState = new scalePq.TreeKemState({
    channelId: chId,
    epoch: 1,
    leafCount: 2,
    ownLeafIdx: 0,
    nodePubs: new Map([
      [aliceLeaf, aliceKem.publicKey],
      [bobLeaf, bobKem.publicKey],
    ]),
    nodePrivs: new Map([[aliceLeaf, aliceKem.privateKey]]),
  });
  const { commitPayload: commit, cek, newState: aliceState2 } = scalePq.createTreekemCommit(aliceState, {
    updaterLeafIdx: 0,
    senderDeviceId: aliceDev,
    senderIkSigPriv: aliceSig.privateKey,
    epoch: 2,
    removedLeafIndices: [],
  });

  const portable = new CampfirePortableClient("https://tree.example", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "tok",
    userId: "01950000-0000-7000-8000-00000000u0b2",
    deviceId: bobDev,
    sigKeypair: crypto.sigKeygen(),
    fetchImpl: async (input, init) => {
      const u = new URL(String(input));
      if (u.pathname.endsWith("/keys")) {
        return new Response(
          JSON.stringify([
            {
              device_id: aliceDev,
              user_id: "01950000-0000-7000-8000-00000000u0a1",
              ik_sig_pub: crypto.b64Encode(aliceSig.publicKey),
              dk_kem_pub: crypto.b64Encode(aliceKem.publicKey),
              device_self_sig: crypto.b64Encode(aliceSelfSig),
              fingerprint_sha384: crypto.sigFingerprintSha384(aliceSig.publicKey).toString("hex"),
            },
          ]),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/keys/tree/commits")) {
        return new Response(
          JSON.stringify({
            channel_id: chId,
            commits: [
              {
                channel_id: chId,
                epoch: 2,
                sender_device_id: aliceDev,
                leaf_count: 2,
                commit_json: commit,
                commit_sig: commit.sender_sig_b64,
              },
            ],
          }),
          { status: 200 },
        );
      }
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      return new Response(JSON.stringify({ ...body, channel_id: chId, author_id: "u" }), {
        status: 201,
      });
    },
  });
  portable.setTreekemState(chId, {
    channelId: chId,
    epoch: 1,
    leafCount: 2,
    ownLeafIdx: 1,
    nodePrivs: new Map([[bobLeaf, bobKem.privateKey]]),
  });
  const applied = await portable.applyTreekemCommitEvent(chId, 2);
  assert.equal(applied, 1);
  assert.deepEqual(Buffer.from(portable.getChannelCek(chId, 2)!), cek);

  // Epoch 3 multi-epoch TreeKEM continuity using decrypted intermediate node keys
  const { commitPayload: commit3, cek: cek3 } = scalePq.createTreekemCommit(
    aliceState2,
    {
      updaterLeafIdx: 0,
      senderDeviceId: aliceDev,
      senderIkSigPriv: aliceSig.privateKey,
      epoch: 3,
      removedLeafIndices: [],
    },
  );
  const portable3 = new CampfirePortableClient("https://tree.example", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "tok",
    userId: "01950000-0000-7000-8000-00000000u0b2",
    deviceId: bobDev,
    sigKeypair: crypto.sigKeygen(),
    fetchImpl: async (input) => {
      const u = new URL(String(input));
      if (u.pathname.endsWith("/keys")) {
        return new Response(
          JSON.stringify([
            {
              device_id: aliceDev,
              user_id: "01950000-0000-7000-8000-00000000u0a1",
              ik_sig_pub: crypto.b64Encode(aliceSig.publicKey),
              dk_kem_pub: crypto.b64Encode(aliceKem.publicKey),
              device_self_sig: crypto.b64Encode(aliceSelfSig),
              fingerprint_sha384: crypto.sigFingerprintSha384(aliceSig.publicKey).toString("hex"),
            },
          ]),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          channel_id: chId,
          commits: [
            {
              channel_id: chId,
              epoch: 3,
              sender_device_id: aliceDev,
              leaf_count: 2,
              commit_json: commit3,
              commit_sig: commit3.sender_sig_b64,
            },
          ],
        }),
        { status: 200 },
      );
    },
  });
  portable3.setTreekemState(chId, portable.getTreekemState(chId)!);
  const applied3 = await portable3.applyTreekemCommitEvent(chId, 3);
  assert.equal(applied3, 1);
  assert.deepEqual(Buffer.from(portable3.getChannelCek(chId, 3)!), cek3);

  // PortableSpqrDoubleRatchet round-trip + state persistence
  const { PortableSpqrDoubleRatchet } = await import("../src/portable_ratchet.ts");
  const mlkemProvider = {
    async mlkemKeygen() {
      return crypto.mlkem768Keygen();
    },
    async mlkemEncapsulate(pub: Uint8Array) {
      return crypto.mlkem768Encapsulate(pub);
    },
    async mlkemDecapsulate(priv: Uint8Array, ct: Uint8Array) {
      return crypto.mlkem768Decapsulate(priv, ct);
    },
  };
  const bDh = await globalThis.crypto.subtle.generateKey("X25519", true, ["deriveBits"]);
  const bDhPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", bDh.publicKey));
  const bDhPkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", bDh.privateKey));
  const bDhPriv = bDhPkcs8.subarray(bDhPkcs8.byteLength - 32);
  const bPq = crypto.mlkem768Keygen();
  const shared = new Uint8Array(32).fill(0x5a);
  const pAlice = await PortableSpqrDoubleRatchet.initAlice({
    dmId: chId,
    mlkem: mlkemProvider,
    sharedSecret: shared,
    remoteDhPub: bDhPub,
    remotePqPub: bPq.publicKey,
  });
  const pBob = PortableSpqrDoubleRatchet.initBob({
    dmId: chId,
    mlkem: mlkemProvider,
    sharedSecret: shared,
    localDhPriv: bDhPriv,
    localDhPub: bDhPub,
    localPqPriv: bPq.privateKey,
    localPqPub: bPq.publicKey,
  });
  const f1 = await pAlice.encrypt(new TextEncoder().encode("portable spqr hi"));
  const pBobReloaded = PortableSpqrDoubleRatchet.fromState(pBob.exportState(), mlkemProvider);
  const d1 = await pBobReloaded.decrypt(f1);
  assert.equal(new TextDecoder().decode(d1), "portable spqr hi");

  // Deniable send strictly requires an active SPQR ratchet session
  await assert.rejects(
    () => portable.sendMessage(chId, "blocked", { deniable: true }),
    /SPQR ratchet/,
  );
  const bobDhKp = await globalThis.crypto.subtle.generateKey("X25519", true, ["deriveBits"]);
  const bobDhPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", bobDhKp.publicKey));
  const bobPqKp = crypto.mlkem768Keygen();
  const aliceR = await SpqrDoubleRatchet.initAlice({
    dmId: chId,
    sharedSecret: new Uint8Array(32).fill(0x21),
    remoteDhPub: bobDhPub,
    remotePqPub: bobPqKp.publicKey,
  });
  portable.setDmRatchet(chId, aliceR);
  const sent = await portable.sendMessage(chId, "ok", { deniable: true });
  assert.equal(sent.sender_sig, null);
  assert.ok(sent.ratchet_header);

  // Lock PortableSpqrDoubleRatchet HKDF steps byte-for-byte against pqc_ratchet_v1_vectors.json
  const { readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const { dirname, resolve } = await import("node:path");
  const { stepPortableSpqrDhRatchet, stepPortableSpqrPqRatchet, stepPortableSpqrChain } =
    await import("../src/portable_ratchet.ts");
  const { hexDecode, hexEncode } = await import("../src/bytes.ts");
  const vecPath = resolve(
    dirname(fileURLToPath(import.meta.url)),
    "../../vectors/pqc_ratchet_v1_vectors.json",
  );
  const vec = JSON.parse(readFileSync(vecPath, "utf8"));
  const dhStep = await stepPortableSpqrDhRatchet(
    hexDecode(vec.spqr_dh_ratchet_step.root_key_hex),
    hexDecode(vec.spqr_dh_ratchet_step.x25519_dh_hex),
  );
  assert.equal(hexEncode(dhStep.nextRootKey), vec.spqr_dh_ratchet_step.expected_next_root_key_hex);
  assert.equal(hexEncode(dhStep.newChainKey), vec.spqr_dh_ratchet_step.expected_new_chain_key_hex);

  const pqStep = await stepPortableSpqrPqRatchet(
    hexDecode(vec.spqr_pq_ratchet_step.root_key_hex),
    hexDecode(vec.spqr_pq_ratchet_step.kem_ss_hex),
  );
  assert.equal(hexEncode(pqStep.nextRootKey), vec.spqr_pq_ratchet_step.expected_next_root_key_hex);
  assert.equal(hexEncode(pqStep.newChainKey), vec.spqr_pq_ratchet_step.expected_new_chain_key_hex);

  const cStep = await stepPortableSpqrChain(hexDecode(vec.spqr_chain_step.chain_key_hex));
  assert.equal(hexEncode(cStep.nextChainKey), vec.spqr_chain_step.expected_next_chain_key_hex);
  assert.equal(hexEncode(cStep.messageKey), vec.spqr_chain_step.expected_message_key_hex);
});
