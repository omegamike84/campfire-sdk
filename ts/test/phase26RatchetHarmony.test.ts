import assert from "node:assert/strict";
import test from "node:test";
import {
  generatePortablePrekeyBundle,
  initiatePortablePqxdh,
  normalizePqxdhInitMetadata,
  PortableSpqrDoubleRatchet,
  respondPortablePqxdh,
  type PortableMlkemProvider,
} from "../src/portable_ratchet.ts";
import {
  pqxdhInitHeaderFromDict,
  pqxdhInitHeaderToDict,
  PqxdhPrekeyManager,
  SpqrDoubleRatchet,
  x25519KeygenWebCrypto,
} from "../src/ratchet.ts";
import {
  mlkem768Decapsulate,
  mlkem768Encapsulate,
  mlkem768Keygen,
  sigKeygen,
  sigSign,
  sigVerify,
} from "../src/crypto.ts";
import { b64Encode, utf8Decode, utf8Encode } from "../src/bytes.ts";

const nodeMlkem: PortableMlkemProvider = {
  async mlkemKeygen() {
    const kp = mlkem768Keygen();
    return { publicKey: new Uint8Array(kp.publicKey), privateKey: new Uint8Array(kp.privateKey) };
  },
  async mlkemEncapsulate(pub) {
    const res = mlkem768Encapsulate(pub);
    return { ciphertext: new Uint8Array(res.ciphertext), sharedSecret: new Uint8Array(res.sharedSecret) };
  },
  async mlkemDecapsulate(priv, ct) {
    return new Uint8Array(mlkem768Decapsulate(priv, ct));
  },
};

const nodeRatchetPq = {
  mlkemKeygen: () => nodeMlkem.mlkemKeygen(),
  mlkemEncapsulate: (pub: Uint8Array) => nodeMlkem.mlkemEncapsulate(pub),
  mlkemDecapsulate: (priv: Uint8Array, ct: Uint8Array) => nodeMlkem.mlkemDecapsulate(priv, ct),
  hybridSign: async (priv: Uint8Array, msg: Uint8Array, domain: Uint8Array) =>
    new Uint8Array(sigSign(priv, msg, domain)),
  hybridVerify: async (pub: Uint8Array, msg: Uint8Array, sig: Uint8Array, domain: Uint8Array) =>
    sigVerify(pub, msg, sig, domain),
};

test("PortableSpqrDoubleRatchet wipes prevLocalPqPriv immediately on confirmed PQ epoch or DH turn", async () => {
  const bobSig = sigKeygen();
  const bobBundle = await generatePortablePrekeyBundle({
    deviceId: "bob-dev-1",
    ikSigPriv: new Uint8Array(bobSig.privateKey),
    hybridSign: async (priv, domain, msg) => new Uint8Array(sigSign(priv, msg, domain)),
    mlkem: nodeMlkem,
    signedPrekeyId: 1,
    opkCount: 1,
  });
  const opk = bobBundle.uploadPayload.one_time_prekeys[0];
  const init = await initiatePortablePqxdh({
    dmId: "dm-wipe-test",
    initDeviceId: "alice-dev-1",
    respBundle: {
      device_id: "bob-dev-1",
      signed_prekey_id: 1,
      spk_x25519_pub_b64: bobBundle.uploadPayload.spk_x25519_pub_b64,
      spk_mlkem_pub_b64: bobBundle.uploadPayload.spk_mlkem_pub_b64,
      spk_sig_b64: bobBundle.uploadPayload.spk_sig_b64,
      one_time_prekey: opk,
    },
    respIkSigPub: new Uint8Array(bobSig.publicKey),
    hybridVerify: async (pub, domain, msg, sig) => sigVerify(pub, msg, sig, domain),
    mlkem: nodeMlkem,
  });
  const alice = init.ratchet;
  const resp = await respondPortablePqxdh({
    dmId: "dm-wipe-test",
    localPrekeyState: bobBundle.localState,
    pqxdhInit: init.initMetadata,
    mlkem: nodeMlkem,
  });
  const bob = resp.ratchet;

  // Exchange turn 0 so Bob is initialized with Alice's remote DH & PQ pubs.
  const f0 = await alice.encrypt(utf8Encode("hi bob"));
  assert.equal(utf8Decode(await bob.decrypt(f0)), "hi bob");

  // Force Bob to rotate his local PQ keypair on his next send (retaining prev_local_pq_priv).
  const bobState = bob.exportState();
  bobState.turns_since_pq = bobState.kem_interval;
  const bobRekey = PortableSpqrDoubleRatchet.fromState(bobState, nodeMlkem);
  const f1 = await bobRekey.encrypt(utf8Encode("bob rekey"));
  assert.ok(bobRekey.exportState().prev_local_pq_priv !== null);

  // Alice replies under the new rootKey/PQ epoch (not using prevLocalPqPriv).
  assert.equal(utf8Decode(await alice.decrypt(f1)), "bob rekey");
  const f2 = await alice.encrypt(utf8Encode("alice confirms"));
  assert.equal(utf8Decode(await bobRekey.decrypt(f2)), "alice confirms");

  // prev_local_pq_priv MUST be wiped immediately once peer confirms the turn.
  assert.equal(bobRekey.exportState().prev_local_pq_priv, null);
  // And combined DH+PQ step keeps turns_since_pq === 0.
  assert.equal(alice.exportState().turns_since_pq, 0);
});

test("PortableSpqrDoubleRatchet does NOT retry prevLocalPqPriv on non-AEAD replay/bounds errors", async () => {
  const bobSig = sigKeygen();
  const bobBundle = await generatePortablePrekeyBundle({
    deviceId: "bob-dev-2",
    ikSigPriv: new Uint8Array(bobSig.privateKey),
    hybridSign: async (priv, domain, msg) => new Uint8Array(sigSign(priv, msg, domain)),
    mlkem: nodeMlkem,
    signedPrekeyId: 1,
    opkCount: 0,
  });
  const init = await initiatePortablePqxdh({
    dmId: "dm-narrow-fallback",
    initDeviceId: "alice-dev-2",
    respBundle: {
      device_id: "bob-dev-2",
      signed_prekey_id: 1,
      spk_x25519_pub_b64: bobBundle.uploadPayload.spk_x25519_pub_b64,
      spk_mlkem_pub_b64: bobBundle.uploadPayload.spk_mlkem_pub_b64,
      spk_sig_b64: bobBundle.uploadPayload.spk_sig_b64,
    },
    respIkSigPub: new Uint8Array(bobSig.publicKey),
    hybridVerify: async (pub, domain, msg, sig) => sigVerify(pub, msg, sig, domain),
    mlkem: nodeMlkem,
  });
  const alice = init.ratchet;
  const { ratchet: bob } = await respondPortablePqxdh({
    dmId: "dm-narrow-fallback",
    localPrekeyState: bobBundle.localState,
    pqxdhInit: init.initMetadata,
    mlkem: nodeMlkem,
  });

  const f0 = await alice.encrypt(utf8Encode("m0"));
  assert.equal(utf8Decode(await bob.decrypt(f0)), "m0");
  const f1 = await bob.encrypt(utf8Encode("b0"));
  assert.equal(utf8Decode(await alice.decrypt(f1)), "b0");

  // Attach a fake prevLocalPqPriv and count decapsulate calls.
  let decapCalls = 0;
  const countingMlkem: PortableMlkemProvider = {
    ...nodeMlkem,
    async mlkemDecapsulate(priv, ct) {
      decapCalls += 1;
      return nodeMlkem.mlkemDecapsulate(priv, ct);
    },
  };
  const fakePrev = await nodeMlkem.mlkemKeygen();
  const st = alice.exportState();
  st.prev_local_pq_priv = b64Encode(fakePrev.privateKey);
  const aliceWithPrev = PortableSpqrDoubleRatchet.fromState(st, countingMlkem);

  // Send a replayed PQ epoch (pqEpoch === 0 <= remotePqEpoch === 0) with pqCt present.
  const replayed = await bob.encrypt(utf8Encode("b1"));
  const badFrame = {
    ...replayed,
    header: {
      ...replayed.header,
      pqCt: new Uint8Array(1088),
      pqEpoch: 0,
    },
  };
  await assert.rejects(() => aliceWithPrev.decrypt(badFrame), /Replayed PQ epoch/);
  assert.equal(decapCalls, 0);
});

test("Dual-schema PqxdhInitMetadata <-> PqxdhInitHeader round-trips and rejects conflicts", async () => {
  const bobSig = sigKeygen();
  const aliceIkX = await x25519KeygenWebCrypto();
  const bobBundle = await PqxdhPrekeyManager.generateBundle("bob-dual", new Uint8Array(bobSig.privateKey), {
    signedPrekeyId: 5,
    opkCount: 1,
    pqProvider: nodeRatchetPq,
  });
  const opk1 = bobBundle.oneTimePrekeys.get(1)!;
  const wireBundle = {
    device_id: bobBundle.deviceId,
    signed_prekey_id: bobBundle.signedPrekeyId,
    spk_x25519_pub_b64: b64Encode(bobBundle.spkX25519Pub),
    spk_mlkem_pub_b64: b64Encode(bobBundle.spkMlkemPub),
    spk_sig_b64: b64Encode(bobBundle.signedPrekeySig),
    one_time_prekey: {
      opk_id: opk1.opkId,
      opk_x25519_pub_b64: b64Encode(opk1.x25519Pub),
      opk_mlkem_pub_b64: b64Encode(opk1.mlkemPub),
    },
  };

  // Standard header -> Portable metadata reader
  const initRes = await PqxdhPrekeyManager.initiate({
    dmId: "dm-dual",
    initDeviceId: "alice-dual",
    initIkX25519Priv: aliceIkX.privateKey,
    remoteBundle: wireBundle,
    respIkSigPub: new Uint8Array(bobSig.publicKey),
    pqProvider: nodeRatchetPq,
  });
  const hdrDict = pqxdhInitHeaderToDict(initRes.header);
  assert.ok(hdrDict.ik_x25519_pub);

  const normalized = normalizePqxdhInitMetadata(hdrDict);
  assert.equal(normalized.opk_id, 1);
  assert.equal(normalized.ek_x25519_pub_b64, hdrDict.ek_x25519_pub);
  assert.equal(normalized.spk_kem_ct_b64, hdrDict.kem_ct_spk);
  assert.equal(normalized.opk_kem_ct_b64, hdrDict.kem_ct_opk);

  // Portable metadata -> Standard header reader
  const back = pqxdhInitHeaderFromDict(normalized);
  assert.equal(back.oneTimePrekeyId, 1);
  assert.ok(back.ikX25519Pub);

  // Standard respond() works using header.ikX25519Pub fallback without explicit initIkX25519Pub
  const mgr = new PqxdhPrekeyManager(bobBundle, nodeRatchetPq);
  const respSk = await mgr.respond({ header: back });
  assert.deepEqual(respSk, initRes.sharedSecret);

  // Conflicting duplicate keys rejected
  assert.throws(
    () => normalizePqxdhInitMetadata({ ...hdrDict, opk_id: 2 }),
    /Conflicting/,
  );
  assert.throws(
    () => pqxdhInitHeaderFromDict({ ...hdrDict, spk_kem_ct_b64: b64Encode(new Uint8Array(10)) }),
    /Conflicting/,
  );
});

test("SpqrDoubleRatchet (ratchet.ts) keeps turnsSincePq === 0 on combined DH+PQ step", async () => {
  const bobSig = sigKeygen();
  const aliceIkX = await x25519KeygenWebCrypto();
  const bobBundle = await PqxdhPrekeyManager.generateBundle("bob-t", new Uint8Array(bobSig.privateKey), {
    signedPrekeyId: 1,
    opkCount: 0,
    pqProvider: nodeRatchetPq,
  });
  const wireBundle = {
    device_id: bobBundle.deviceId,
    signed_prekey_id: bobBundle.signedPrekeyId,
    spk_x25519_pub_b64: b64Encode(bobBundle.spkX25519Pub),
    spk_mlkem_pub_b64: b64Encode(bobBundle.spkMlkemPub),
    spk_sig_b64: b64Encode(bobBundle.signedPrekeySig),
  };
  const initRes = await PqxdhPrekeyManager.initiate({
    dmId: "dm-turns",
    initDeviceId: "alice-t",
    initIkX25519Priv: aliceIkX.privateKey,
    remoteBundle: wireBundle,
    respIkSigPub: new Uint8Array(bobSig.publicKey),
    pqProvider: nodeRatchetPq,
  });
  const alice = await SpqrDoubleRatchet.initAlice({
    dmId: "dm-turns",
    sharedSecret: initRes.sharedSecret,
    remoteDhPub: bobBundle.spkX25519Pub,
    remotePqPub: bobBundle.spkMlkemPub,
    kemInterval: 2,
    pqProvider: nodeRatchetPq,
  });
  const bobSk = await new PqxdhPrekeyManager(bobBundle, nodeRatchetPq).respond({
    header: initRes.header,
  });
  const bob = await SpqrDoubleRatchet.initBob({
    dmId: "dm-turns",
    sharedSecret: bobSk,
    localDhPriv: bobBundle.spkX25519Priv,
    localDhPub: bobBundle.spkX25519Pub,
    localPqPriv: bobBundle.spkMlkemPriv,
    localPqPub: bobBundle.spkMlkemPub,
    kemInterval: 2,
    pqProvider: nodeRatchetPq,
  });

  // Drive enough turns to trigger a combined DH+PQ step.
  for (let i = 0; i < 4; i++) {
    const fa = await alice.encrypt(utf8Encode(`a${i}`));
    assert.equal(utf8Decode(await bob.decrypt(fa)), `a${i}`);
    const fb = await bob.encrypt(utf8Encode(`b${i}`));
    assert.equal(utf8Decode(await alice.decrypt(fb)), `b${i}`);
    if (fa.header.pqCt) {
      assert.equal(bob.exportState().turns_since_pq, 0);
    }
    if (fb.header.pqCt) {
      assert.equal(alice.exportState().turns_since_pq, 0);
    }
  }
});
