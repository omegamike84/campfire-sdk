import assert from "node:assert/strict";
import test from "node:test";

import {
  b64Encode,
  generatePortablePrekeyBundle,
  initiatePortablePqxdh,
  respondPortablePqxdh,
  PortableSpqrDoubleRatchet,
  utf8Decode,
  utf8Encode,
  type PortableMlkemProvider,
} from "../src/browser.ts";
import {
  mlkem768Decapsulate,
  mlkem768Encapsulate,
  mlkem768Keygen,
  sigKeygen,
  sigSign,
  sigVerify,
} from "../src/crypto.ts";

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

test("Phase 20 R1: two-sided pqxdh_init -> initBob handshake, reply clears pendingPqxdhInit, OPK replay rejected", async () => {
  const bobSig = sigKeygen();
  const bobBundle = await generatePortablePrekeyBundle({
    deviceId: "bob-dev-1",
    ikSigPriv: new Uint8Array(bobSig.privateKey),
    hybridSign: async (priv, domain, msg) => new Uint8Array(sigSign(priv, msg, domain)),
    mlkem: nodeMlkem,
    signedPrekeyId: 7,
    opkCount: 2,
    startOpkId: 10,
  });
  const opk10 = bobBundle.uploadPayload.one_time_prekeys[0];
  assert.ok(bobBundle.localState.one_time_prekeys["10"]);

  const { ratchet: alice, initMetadata } = await initiatePortablePqxdh({
    dmId: "dm-r1-test",
    initDeviceId: "alice-dev-1",
    respBundle: {
      device_id: "bob-dev-1",
      signed_prekey_id: 7,
      spk_x25519_pub_b64: bobBundle.uploadPayload.spk_x25519_pub_b64,
      spk_mlkem_pub_b64: bobBundle.uploadPayload.spk_mlkem_pub_b64,
      spk_sig_b64: bobBundle.uploadPayload.spk_sig_b64,
      one_time_prekey: opk10,
    },
    respIkSigPub: new Uint8Array(bobSig.publicKey),
    hybridVerify: async (pub, domain, msg, sig) => sigVerify(pub, msg, sig, domain),
    mlkem: nodeMlkem,
  });
  assert.deepEqual(alice.pendingPqxdhInit, initMetadata);

  // Round-trip pendingPqxdhInit through state export/import.
  const aliceRestored = PortableSpqrDoubleRatchet.fromState(alice.exportState(), nodeMlkem);
  assert.deepEqual(aliceRestored.pendingPqxdhInit, initMetadata);

  const msg1 = await aliceRestored.encrypt(utf8Encode("hello bob via pqxdh"));

  const { ratchet: bob, consumedOpkId } = await respondPortablePqxdh({
    dmId: "dm-r1-test",
    localPrekeyState: bobBundle.localState,
    pqxdhInit: initMetadata,
    mlkem: nodeMlkem,
  });
  assert.equal(consumedOpkId, 10);
  assert.equal(bobBundle.localState.one_time_prekeys["10"], undefined);

  const pt1 = await bob.decrypt(msg1);
  assert.equal(utf8Decode(pt1), "hello bob via pqxdh");

  // Replaying same OPK must fail closed.
  await assert.rejects(
    () =>
      respondPortablePqxdh({
        dmId: "dm-r1-test",
        localPrekeyState: bobBundle.localState,
        pqxdhInit: initMetadata,
        mlkem: nodeMlkem,
      }),
    /missing or already consumed/i,
  );

  // Bob replies -> Alice decrypts -> Alice clears pendingPqxdhInit.
  const reply = await bob.encrypt(utf8Encode("hi alice!"));
  const pt2 = await aliceRestored.decrypt(reply);
  assert.equal(utf8Decode(pt2), "hi alice!");
  assert.equal(aliceRestored.pendingPqxdhInit, null);
  void b64Encode;
});
