import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CampfireClient,
  MAX_SKIPPED_CHAIN_KEYS,
  MSG_RATCHET_AAD_PREFIX,
  MSG_RATCHET_STEP_INFO,
  PHASE145_WS_EVENTS,
  PQXDH_SALT,
  PREKEY_SIG_DOMAIN,
  PqxdhPrekeyManager,
  RatchetError,
  ReplayOrExpiredKeyError,
  SENDER_CHAIN_INIT_PREFIX,
  SPQR_CHAIN_STEP_INFO,
  SPQR_DH_RATCHET_INFO,
  SPQR_KEM_INTERVAL,
  SPQR_PQ_RATCHET_INFO,
  SenderChainRatchet,
  SkippedKeyLimitError,
  SpqrDoubleRatchet,
  buildMsgRatchetAad,
  buildPrekeySigPayload,
  crypto,
  derivePqxdhSk,
  deriveSenderChainKey0,
  parsePhase145WsEvent,
  stepSenderChainKey,
  stepSpqrChain,
  stepSpqrDhRatchet,
  stepSpqrPqRatchet,
} from "../src/index.ts";
import { b64Encode, concatBytes, hexDecode, hexEncode, utf8Decode, utf8Encode } from "../src/bytes.ts";
import { x25519DhWebCrypto, x25519KeygenWebCrypto } from "../src/ratchet.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(__dirname, "../../vectors/pqc_ratchet_v1_vectors.json");

function loadVectors(): Record<string, any> {
  return JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
}

test("pqc_ratchet_v1_vectors.json matches byte-for-byte", async () => {
  const vec = loadVectors();
  const c = vec.constants;
  assert.equal(utf8Decode(SENDER_CHAIN_INIT_PREFIX), c.sender_chain_init_prefix_utf8);
  assert.equal(utf8Decode(MSG_RATCHET_STEP_INFO), c.msg_ratchet_step_info_utf8);
  assert.equal(utf8Decode(MSG_RATCHET_AAD_PREFIX), c.msg_ratchet_aad_prefix_utf8);
  assert.equal(MAX_SKIPPED_CHAIN_KEYS, c.max_skipped_chain_keys);
  assert.equal(MAX_SKIPPED_CHAIN_KEYS, 256);
  assert.equal(utf8Decode(PREKEY_SIG_DOMAIN), c.prekey_sig_domain_utf8);
  assert.equal(utf8Decode(PQXDH_SALT), c.pqxdh_salt_utf8);
  assert.equal(utf8Decode(SPQR_DH_RATCHET_INFO), c.spqr_dh_ratchet_info_utf8);
  assert.equal(utf8Decode(SPQR_PQ_RATCHET_INFO), c.spqr_pq_ratchet_info_utf8);
  assert.equal(utf8Decode(SPQR_CHAIN_STEP_INFO), c.spqr_chain_step_info_utf8);
  assert.equal(SPQR_KEM_INTERVAL, c.spqr_kem_interval);
  assert.equal(SPQR_KEM_INTERVAL, 16);

  // sender_chain_init
  const sci = vec.sender_chain_init;
  const ck0 = await deriveSenderChainKey0(
    hexDecode(sci.cek_hex),
    sci.channel_id,
    sci.epoch,
    sci.sender_device_id,
  );
  assert.equal(hexEncode(ck0), sci.expected_chain_key_0_hex);

  // msg_ratchet_steps (0, 1, 2)
  let ck = ck0;
  for (const step of vec.msg_ratchet_steps) {
    assert.equal(hexEncode(ck), step.input_chain_key_hex);
    const out = await stepSenderChainKey(ck);
    assert.equal(hexEncode(out.nextChainKey), step.next_chain_key_hex);
    assert.equal(hexEncode(out.messageKey), step.message_key_hex);
    ck = out.nextChainKey;
  }

  // msg_ratchet_aad
  const aadV = vec.msg_ratchet_aad;
  const aadWith = buildMsgRatchetAad(
    aadV.channel_id,
    aadV.obj_uuid,
    aadV.author_id,
    aadV.epoch,
    aadV.sender_device_id,
    aadV.chain_index,
    aadV.reply_to_id,
  );
  assert.equal(utf8Decode(aadWith), aadV.expected_utf8);
  assert.equal(hexEncode(aadWith), aadV.expected_hex);

  const aadNone = buildMsgRatchetAad(
    aadV.channel_id,
    aadV.obj_uuid,
    aadV.author_id,
    aadV.epoch,
    aadV.sender_device_id,
    aadV.chain_index,
    null,
  );
  assert.equal(utf8Decode(aadNone), aadV.expected_no_reply_utf8);
  assert.equal(hexEncode(aadNone), aadV.expected_no_reply_hex);

  // prekey_sig_payload
  const pk = vec.prekey_sig_payload;
  const payload = buildPrekeySigPayload(
    pk.device_id,
    pk.signed_prekey_id,
    hexDecode(pk.spk_x25519_pub_hex),
    hexDecode(pk.spk_mlkem_pub_hex),
  );
  assert.equal(hexEncode(payload), pk.expected_payload_hex);
  assert.equal(hexEncode(concatBytes(PREKEY_SIG_DOMAIN, payload)), pk.expected_signing_input_hex);

  // pqxdh_sk (with and without OPK)
  const pqv = vec.pqxdh_sk;
  const dhEkSpk = await x25519DhWebCrypto(
    hexDecode(pqv.init_ek_x25519_priv_hex),
    hexDecode(pqv.resp_spk_x25519_pub_hex),
  );
  const dhIkSpk = await x25519DhWebCrypto(
    hexDecode(pqv.init_ik_x25519_priv_hex),
    hexDecode(pqv.resp_spk_x25519_pub_hex),
  );
  const dhEkOpk = await x25519DhWebCrypto(
    hexDecode(pqv.init_ek_x25519_priv_hex),
    hexDecode(pqv.resp_opk_x25519_pub_hex),
  );
  assert.equal(hexEncode(dhEkSpk), pqv.dh_ek_spk_hex);
  assert.equal(hexEncode(dhIkSpk), pqv.dh_ik_spk_hex);
  assert.equal(hexEncode(dhEkOpk), pqv.dh_ek_opk_hex);

  const skNoOpk = await derivePqxdhSk({
    dhEkSpk,
    dhIkSpk,
    kemSsSpk: hexDecode(pqv.kem_ss_spk_hex),
    dmId: pqv.dm_id,
    initDeviceId: pqv.init_device_id,
    respDeviceId: pqv.resp_device_id,
  });
  assert.equal(hexEncode(skNoOpk), pqv.expected_sk_without_opk_hex);

  const skWithOpk = await derivePqxdhSk({
    dhEkSpk,
    dhIkSpk,
    kemSsSpk: hexDecode(pqv.kem_ss_spk_hex),
    dmId: pqv.dm_id,
    initDeviceId: pqv.init_device_id,
    respDeviceId: pqv.resp_device_id,
    dhEkOpk,
    kemSsOpk: hexDecode(pqv.kem_ss_opk_hex),
  });
  assert.equal(hexEncode(skWithOpk), pqv.expected_sk_with_opk_hex);

  // spqr_dh_ratchet_step
  const sdh = vec.spqr_dh_ratchet_step;
  const dhSs = await x25519DhWebCrypto(
    hexDecode(sdh.local_x25519_priv_hex),
    hexDecode(sdh.remote_x25519_pub_hex),
  );
  assert.equal(hexEncode(dhSs), sdh.x25519_dh_hex);
  const dhStep = await stepSpqrDhRatchet(hexDecode(sdh.root_key_hex), dhSs);
  assert.equal(hexEncode(dhStep.nextRootKey), sdh.expected_next_root_key_hex);
  assert.equal(hexEncode(dhStep.newChainKey), sdh.expected_new_chain_key_hex);

  // spqr_pq_ratchet_step
  const spq = vec.spqr_pq_ratchet_step;
  const pqStep = await stepSpqrPqRatchet(
    hexDecode(spq.root_key_hex),
    hexDecode(spq.kem_ss_hex),
  );
  assert.equal(hexEncode(pqStep.nextRootKey), spq.expected_next_root_key_hex);
  assert.equal(hexEncode(pqStep.newChainKey), spq.expected_new_chain_key_hex);

  // spqr_chain_step
  const sch = vec.spqr_chain_step;
  const chainStep = await stepSpqrChain(hexDecode(sch.chain_key_hex));
  assert.equal(hexEncode(chainStep.nextChainKey), sch.expected_next_chain_key_hex);
  assert.equal(hexEncode(chainStep.messageKey), sch.expected_message_key_hex);
});

test("SenderChainRatchet forward secrecy, out-of-order, bounds, and wipe", async () => {
  const cek = Uint8Array.from({ length: 32 }, (_, i) => i);
  const chan = "11111111-2222-4333-8444-555555555555";
  const dev = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const author = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

  const sender = await SenderChainRatchet.fromCek(cek, chan, 1, dev);
  const receiver = await SenderChainRatchet.fromCek(cek, chan, 1, dev);

  const msgs = [];
  for (let i = 0; i < 5; i++) {
    msgs.push(await sender.encryptNext(`obj-${i}`, author, utf8Encode(`secret-${i}`)));
  }

  // Forward-secrecy proof: capturing live ChainKey_5 cannot decrypt 0..4.
  const stolenCk5 = sender.chainKeySnapshot();
  const m5 = await sender.encryptNext("obj-5", author, utf8Encode("future-5"));
  const attackerFrom5 = SenderChainRatchet.fromChainKey(stolenCk5, chan, 1, dev, 5);
  const attackerFrom0 = SenderChainRatchet.fromChainKey(stolenCk5, chan, 1, dev, 0);
  for (let i = 0; i < 5; i++) {
    await assert.rejects(
      attackerFrom5.decryptAt(i, `obj-${i}`, author, msgs[i].nonce, msgs[i].ciphertext),
      ReplayOrExpiredKeyError,
    );
    await assert.rejects(
      attackerFrom0.decryptAt(i, `obj-${i}`, author, msgs[i].nonce, msgs[i].ciphertext),
      RatchetError,
    );
  }
  assert.equal(
    utf8Decode(await attackerFrom5.decryptAt(5, "obj-5", author, m5.nonce, m5.ciphertext)),
    "future-5",
  );

  // Out-of-order & MAX_SKIPPED_CHAIN_KEYS = 256 boundary.
  const s2 = await SenderChainRatchet.fromCek(cek, "ooo-ch", 2, "ooo-dev");
  const r2 = await SenderChainRatchet.fromCek(cek, "ooo-ch", 2, "ooo-dev");
  const burst = [];
  for (let i = 0; i <= MAX_SKIPPED_CHAIN_KEYS + 1; i++) {
    burst.push(await s2.encryptNext(`m-${i}`, author, utf8Encode(`body-${i}`)));
  }
  const tooFar = burst[MAX_SKIPPED_CHAIN_KEYS + 1];
  await assert.rejects(
    r2.decryptAt(tooFar.chainIndex, `m-${tooFar.chainIndex}`, author, tooFar.nonce, tooFar.ciphertext),
    SkippedKeyLimitError,
  );
  assert.equal(r2.nextIndex, 0);
  assert.equal(r2.skippedKeyCount, 0);

  const edge = burst[MAX_SKIPPED_CHAIN_KEYS];
  assert.equal(
    utf8Decode(await r2.decryptAt(edge.chainIndex, `m-${edge.chainIndex}`, author, edge.nonce, edge.ciphertext)),
    `body-${MAX_SKIPPED_CHAIN_KEYS}`,
  );
  assert.equal(r2.skippedKeyCount, MAX_SKIPPED_CHAIN_KEYS);

  const restored = SenderChainRatchet.importState(r2.exportState());
  for (let i = MAX_SKIPPED_CHAIN_KEYS - 1; i >= 0; i--) {
    const m = burst[i];
    assert.equal(
      utf8Decode(await restored.decryptAt(i, `m-${i}`, author, m.nonce, m.ciphertext)),
      `body-${i}`,
    );
  }
  assert.equal(restored.skippedKeyCount, 0);

  restored.wipe();
  await assert.rejects(restored.encryptNext("x", author, utf8Encode("nope")), RatchetError);
  receiver.wipe();
});

test("PqxdhPrekeyManager offline handshake with and without OPK", async () => {
  const bobSig = crypto.sigKeygen();
  const aliceIk = await x25519KeygenWebCrypto();
  const bobMgr = new PqxdhPrekeyManager();
  await bobMgr.createAndStoreBundle("bob-dev", bobSig.privateKey, {
    signedPrekeyId: 7,
    opkCount: 2,
  });
  const upload = bobMgr.buildUploadPayload();
  assert.equal("spk_x25519_priv" in upload, false);
  assert.equal(upload.one_time_prekeys.length, 2);

  // With OPK
  const initRes = await PqxdhPrekeyManager.initiate({
    dmId: "dm-alice-bob",
    initDeviceId: "alice-dev",
    initIkX25519Priv: aliceIk.privateKey,
    remoteBundle: upload,
    respIkSigPub: bobSig.publicKey,
    useOpk: true,
  });
  assert.equal(initRes.header.oneTimePrekeyId, 1);
  const bobSk = await bobMgr.respond({
    header: initRes.header,
    initIkX25519Pub: aliceIk.publicKey,
  });
  assert.equal(hexEncode(bobSk), hexEncode(initRes.sharedSecret));

  // Replay consumed OPK fails closed.
  await assert.rejects(
    bobMgr.respond({ header: initRes.header, initIkX25519Pub: aliceIk.publicKey }),
    ReplayOrExpiredKeyError,
  );

  // Without OPK
  const initNoOpk = await PqxdhPrekeyManager.initiate({
    dmId: "dm-alice-bob",
    initDeviceId: "alice-dev",
    initIkX25519Priv: aliceIk.privateKey,
    remoteBundle: upload,
    respIkSigPub: bobSig.publicKey,
    useOpk: false,
  });
  const bobSkNoOpk = await bobMgr.respond({
    header: initNoOpk.header,
    initIkX25519Pub: aliceIk.publicKey,
  });
  assert.equal(hexEncode(bobSkNoOpk), hexEncode(initNoOpk.sharedSecret));

  // Tampered signature rejected.
  const bad = { ...upload, spk_sig_b64: b64Encode(new Uint8Array(3373)) };
  await assert.rejects(
    PqxdhPrekeyManager.initiate({
      dmId: "dm-alice-bob",
      initDeviceId: "alice-dev",
      initIkX25519Priv: aliceIk.privateKey,
      remoteBundle: bad,
      respIkSigPub: bobSig.publicKey,
    }),
    RatchetError,
  );

  // signed_prekey_id == 0 must be rejected (matches server Field(ge=1)).
  await assert.rejects(
    PqxdhPrekeyManager.generateBundle("bob-dev", bobSig.privateKey, { signedPrekeyId: 0 }),
    RatchetError,
  );
  assert.throws(
    () =>
      buildPrekeySigPayload(
        "bob-dev",
        0,
        bobMgr.currentBundle!.spkX25519Pub,
        bobMgr.currentBundle!.spkMlkemPub,
      ),
    RatchetError,
  );
  await assert.rejects(
    PqxdhPrekeyManager.verifyRemoteBundle({ ...upload, signed_prekey_id: 0 }, bobSig.publicKey),
    RatchetError,
  );

  bobMgr.wipe();
});

test("SpqrDoubleRatchet PCS self-healing and automatic sparse PQ ratchet", async () => {
  const bobSig = crypto.sigKeygen();
  const aliceIk = await x25519KeygenWebCrypto();
  const bobMgr = new PqxdhPrekeyManager();
  const bobBundle = await bobMgr.createAndStoreBundle("bob-dev", bobSig.privateKey, {
    signedPrekeyId: 1,
    opkCount: 1,
  });
  const upload = bobMgr.buildUploadPayload();

  const initRes = await PqxdhPrekeyManager.initiate({
    dmId: "dm-spqr",
    initDeviceId: "alice-dev",
    initIkX25519Priv: aliceIk.privateKey,
    remoteBundle: upload,
    respIkSigPub: bobSig.publicKey,
  });
  const bobSk = await bobMgr.respond({
    header: initRes.header,
    initIkX25519Pub: aliceIk.publicKey,
  });

  const alice = await SpqrDoubleRatchet.initAlice({
    dmId: "dm-spqr",
    sharedSecret: initRes.sharedSecret,
    remoteDhPub: bobBundle.spkX25519Pub,
    remotePqPub: bobBundle.spkMlkemPub,
    kemInterval: SPQR_KEM_INTERVAL,
  });
  const bob = SpqrDoubleRatchet.initBob({
    dmId: "dm-spqr",
    sharedSecret: bobSk,
    localDhPriv: bobBundle.spkX25519Priv,
    localDhPub: bobBundle.spkX25519Pub,
    localPqPriv: bobBundle.spkMlkemPriv,
    localPqPub: bobBundle.spkMlkemPub,
    kemInterval: SPQR_KEM_INTERVAL,
  });

  const a0 = await alice.encrypt(utf8Encode("hello 0"));
  const a1 = await alice.encrypt(utf8Encode("hello 1"));
  assert.equal(utf8Decode(await bob.decrypt(a1)), "hello 1");
  assert.equal(utf8Decode(await bob.decrypt(a0)), "hello 0");

  const b0 = await bob.encrypt(utf8Encode("hi alice"));
  assert.equal(utf8Decode(await alice.decrypt(b0)), "hi alice");

  // Steal Alice's live state BEFORE PQ rekey.
  const attacker = SpqrDoubleRatchet.importState(alice.exportState());

  // Alice executes manual ML-KEM-768 PQ ratchet step -> heals session.
  alice.rekeyPq();
  const aHealed = await alice.encrypt(utf8Encode("healed message"));
  assert.ok(aHealed.header.pqCt !== null && aHealed.header.pqCt !== undefined);
  assert.equal(aHealed.header.pqEpoch, 1);

  assert.equal(utf8Decode(await bob.decrypt(aHealed)), "healed message");
  const bAfter = await bob.encrypt(utf8Encode("bob healed reply"));
  assert.equal(utf8Decode(await alice.decrypt(bAfter)), "bob healed reply");

  // Attacker with stolen pre-rekey state CANNOT decrypt Bob's post-healing reply!
  await assert.rejects(attacker.decrypt(bAfter), RatchetError);

  // Automatic sparse ML-KEM-768 ratchet after SPQR_KEM_INTERVAL round-trips.
  let sawAutoPq = false;
  for (let turn = 0; turn < SPQR_KEM_INTERVAL * 2 + 4; turn++) {
    if (turn % 2 === 0) {
      const msg = await alice.encrypt(utf8Encode(`turn-${turn}`));
      if (msg.header.pqCt) sawAutoPq = true;
      assert.equal(utf8Decode(await bob.decrypt(msg)), `turn-${turn}`);
    } else {
      const msg = await bob.encrypt(utf8Encode(`turn-${turn}`));
      if (msg.header.pqCt) sawAutoPq = true;
      assert.equal(utf8Decode(await alice.decrypt(msg)), `turn-${turn}`);
    }
  }
  assert.equal(sawAutoPq, true);

  alice.wipe();
  bob.wipe();
  attacker.wipe();
  bobMgr.wipe();
});

test("SpqrDoubleRatchet retains prevLocalPqPriv for in-flight pqCt", async () => {
  const bobSig = crypto.sigKeygen();
  const aliceIk = await x25519KeygenWebCrypto();
  const bobMgr = new PqxdhPrekeyManager();
  const bobBundle = await bobMgr.createAndStoreBundle("bob-dev", bobSig.privateKey, {
    signedPrekeyId: 1,
    opkCount: 0,
  });
  const upload = bobMgr.buildUploadPayload();
  const initRes = await PqxdhPrekeyManager.initiate({
    dmId: "dm-inflight",
    initDeviceId: "alice-dev",
    initIkX25519Priv: aliceIk.privateKey,
    remoteBundle: upload,
    respIkSigPub: bobSig.publicKey,
    useOpk: false,
  });
  const bobSk = await bobMgr.respond({
    header: initRes.header,
    initIkX25519Pub: aliceIk.publicKey,
  });

  const alice = await SpqrDoubleRatchet.initAlice({
    dmId: "dm-inflight",
    sharedSecret: initRes.sharedSecret,
    remoteDhPub: bobBundle.spkX25519Pub,
    remotePqPub: bobBundle.spkMlkemPub,
  });
  const bob = SpqrDoubleRatchet.initBob({
    dmId: "dm-inflight",
    sharedSecret: bobSk,
    localDhPriv: bobBundle.spkX25519Priv,
    localDhPub: bobBundle.spkX25519Pub,
    localPqPriv: bobBundle.spkMlkemPriv,
    localPqPub: bobBundle.spkMlkemPub,
  });

  assert.equal(utf8Decode(await bob.decrypt(await alice.encrypt(utf8Encode("a0")))), "a0");
  assert.equal(utf8Decode(await alice.decrypt(await bob.encrypt(utf8Encode("b0")))), "b0");

  // Snapshot Alice's state right after b0 (matches Bob's pre-rekey root_key).
  const oldBobPqPub = bob.localPqPub;
  const oldBobState = bob.exportState();
  const aliceStateAfterB0 = alice.exportState();

  // Complete one more Alice -> Bob turn so Bob has a fresh DH key for bRekey.
  assert.equal(utf8Decode(await bob.decrypt(await alice.encrypt(utf8Encode("a1")))), "a1");

  bob.rekeyPq();
  const bRekey = await bob.encrypt(utf8Encode("bob rekey"));
  const bobExported = bob.exportState();
  assert.equal(bobExported.prev_local_pq_priv, oldBobState.local_pq_priv);
  assert.notEqual(hexEncode(bob.localPqPub), hexEncode(oldBobPqPub));

  const bobRestored = SpqrDoubleRatchet.importState(bobExported);
  assert.equal(bobRestored.exportState().prev_local_pq_priv, oldBobState.local_pq_priv);

  // Simulate an in-flight pqCt from Alice encapsulated to oldBobPqPub arriving
  // after Bob rotated localPqPriv (with pre-rekey DH/root state).
  const aliceInflight = SpqrDoubleRatchet.importState(aliceStateAfterB0);
  aliceInflight.rekeyPq();
  const aInflight = await aliceInflight.encrypt(utf8Encode("inflight-to-old-pq-pub"));
  assert.ok(aInflight.header.pqCt !== null && aInflight.header.pqCt !== undefined);

  const bobRotatedState = bobRestored.exportState();
  const bobCopyState = {
    ...oldBobState,
    local_pq_priv: bobRotatedState.local_pq_priv,
    local_pq_pub: bobRotatedState.local_pq_pub,
    prev_local_pq_priv: bobRotatedState.prev_local_pq_priv,
  };
  const bobCopy = SpqrDoubleRatchet.importState(bobCopyState);
  assert.equal(utf8Decode(await bobCopy.decrypt(aInflight)), "inflight-to-old-pq-pub");
  // Retained until peer confirms new pqPub.
  assert.ok(bobCopy.exportState().prev_local_pq_priv !== null);

  // Normal confirmation: Alice receives bRekey and replies with a fresh DH turn.
  assert.equal(utf8Decode(await alice.decrypt(bRekey)), "bob rekey");
  const aConfirm = await alice.encrypt(utf8Encode("confirmed new pqPub"));
  assert.equal(utf8Decode(await bobRestored.decrypt(aConfirm)), "confirmed new pqPub");
  assert.equal(bobRestored.exportState().prev_local_pq_priv, null);

  alice.wipe();
  aliceInflight.wipe();
  bob.wipe();
  bobRestored.wipe();
  bobCopy.wipe();
  bobMgr.wipe();
});

test("100-message burst benchmark (TS WebCrypto)", async () => {
  const cek = Uint8Array.from({ length: 32 }, (_, i) => i);
  const ratchet = await SenderChainRatchet.fromCek(cek, "bench-chan", 1, "bench-dev");

  let ck = await deriveSenderChainKey0(cek, "bench-chan", 1, "bench-dev");
  const t0 = performance.now();
  for (let i = 0; i < 100; i++) {
    ck = (await stepSenderChainKey(ck)).nextChainKey;
  }
  const stepMs = performance.now() - t0;

  const t1 = performance.now();
  const payload = utf8Encode("ping");
  for (let i = 0; i < 100; i++) {
    await ratchet.encryptNext(`b-${i}`, "bench-author", payload);
  }
  const encryptMs = performance.now() - t1;
  console.log(
    `[BENCH TS WebCrypto] 100x ratchet steps: ${stepMs.toFixed(3)} ms | 100x encryptNext: ${encryptMs.toFixed(3)} ms`,
  );
  assert.ok(stepMs < 150, `Expected stepMs < 150 ms, got ${stepMs}`);
  assert.ok(encryptMs < 150, `Expected encryptMs < 150 ms, got ${encryptMs}`);
  ratchet.wipe();
});

test("PHASE145_WS_EVENTS and REST contract tests", async () => {
  assert.deepEqual([...PHASE145_WS_EVENTS], ["retention_updated", "messages_expired"]);

  const ev1 = parsePhase145WsEvent({
    type: "retention_updated",
    payload: { channel_id: "CH-1", retention_mode: "disappearing", ttl_seconds: 300 },
  });
  assert.deepEqual(ev1, {
    type: "retention_updated",
    channel_id: "ch-1",
    retention_mode: "disappearing",
    ttl_seconds: 300,
  });

  const evServerOn = parsePhase145WsEvent({
    type: "retention_updated",
    payload: {
      channel_id: "CH-SRV",
      disappearing_ttl_seconds: 3600,
      actor_user_id: "USER-ADMIN-1",
    },
  });
  assert.deepEqual(evServerOn, {
    type: "retention_updated",
    channel_id: "ch-srv",
    retention_mode: "disappearing",
    ttl_seconds: 3600,
    actor_user_id: "user-admin-1",
  });

  const evServerOff = parsePhase145WsEvent({
    type: "retention_updated",
    payload: {
      channel_id: "CH-SRV",
      disappearing_ttl_seconds: null,
      actor_user_id: "USER-ADMIN-1",
    },
  });
  assert.deepEqual(evServerOff, {
    type: "retention_updated",
    channel_id: "ch-srv",
    retention_mode: "persistent",
    ttl_seconds: null,
    actor_user_id: "user-admin-1",
  });

  const ev2 = parsePhase145WsEvent({
    type: "messages_expired",
    payload: { dm_id: "DM-1", message_ids: ["M-1", "M-2"], expired_count: 2 },
  });
  assert.deepEqual(ev2, {
    type: "messages_expired",
    dm_id: "dm-1",
    message_ids: ["m-1", "m-2"],
    expired_count: 2,
  });
  assert.equal(parsePhase145WsEvent({ type: "unrelated" }), null);

  const calls: Array<{ method: string; url: string; body: any }> = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    calls.push({ method, url, body });
    if (url.endsWith("/api/v1/keys/prekeys")) {
      return new Response(
        JSON.stringify({ device_id: "dev-1", signed_prekey_id: 1, opk_added: 0, opk_remaining: 8 }),
        { status: 200 },
      );
    }
    if (url.endsWith("/api/v1/keys/prekeys/me/count")) {
      return new Response(
        JSON.stringify({ device_id: "dev-1", opk_remaining: 8, has_signed_prekey: true }),
        { status: 200 },
      );
    }
    if (url.endsWith("/api/v1/keys/prekeys/bob")) {
      return new Response(JSON.stringify({ user_id: "bob", bundles: [] }), { status: 200 });
    }
    if (url.endsWith("/api/v1/channels/chan-1/retention")) {
      return new Response(
        JSON.stringify({ channel_id: "chan-1", disappearing_ttl_seconds: 3600 }),
        { status: 200 },
      );
    }
    if (url.endsWith("/api/v1/dms/dm-1/retention")) {
      return new Response(
        JSON.stringify({ channel_id: "dm-1", disappearing_ttl_seconds: null }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;

  try {
    const client = new CampfireClient("https://campfire.test", { token: "tok" });
    const r1 = await client.uploadPrekeys({
      device_id: "dev-1",
      signed_prekey_id: 1,
      spk_x25519_pub_b64: "aa",
      spk_mlkem_pub_b64: "bb",
      spk_sig_b64: "cc",
      one_time_prekeys: [],
    });
    assert.equal(r1.opk_remaining, 8);

    const r2 = await client.getMyPrekeyCount();
    assert.equal(r2.opk_remaining, 8);
    assert.equal(r2.has_signed_prekey, true);

    const r3 = await client.claimUserPrekeys("BOB");
    assert.equal(r3.user_id, "bob");

    const r4 = await client.setChannelRetention("CHAN-1", 3600);
    assert.equal(r4.disappearing_ttl_seconds, 3600);

    const r5 = await client.setDmRetention("DM-1", null);
    assert.equal(r5.disappearing_ttl_seconds, null);

    await assert.rejects(client.setChannelRetention("chan-1", 60), RangeError);
    await assert.rejects(client.setDmRetention("dm-1", 2_592_001), RangeError);
  } finally {
    globalThis.fetch = origFetch;
  }

  assert.equal(calls.length, 5);
  assert.deepEqual(
    calls.map((c) => c.method),
    ["POST", "GET", "GET", "PUT", "PUT"],
  );
  assert.ok(calls[0].url.endsWith("/api/v1/keys/prekeys"));
  assert.ok(calls[1].url.endsWith("/api/v1/keys/prekeys/me/count"));
  assert.ok(calls[2].url.endsWith("/api/v1/keys/prekeys/bob"));
  assert.ok(calls[3].url.endsWith("/api/v1/channels/chan-1/retention"));
  assert.deepEqual(calls[3].body, { disappearing_ttl_seconds: 3600 });
  assert.ok(calls[4].url.endsWith("/api/v1/dms/dm-1/retention"));
  assert.deepEqual(calls[4].body, { disappearing_ttl_seconds: null });
});
