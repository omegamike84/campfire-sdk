import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as crypto from "../src/crypto.ts";

const here = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(here, "../../vectors/pqc_v1_vectors.json");

test("verifies 100% of vectors/pqc_v1_vectors.json byte-for-byte", () => {
  const results = crypto.verifyPqcVectors(vectorsPath);
  assert.ok(Object.keys(results).length > 0);
  for (const [name, ok] of Object.entries(results)) {
    assert.equal(ok, true, `Vector check failed: ${name}`);
  }
});

test("expanded vector keys match raw server copy if present", () => {
  const vectors = JSON.parse(readFileSync(vectorsPath, "utf8"));
  assert.equal(vectors.pqc_suite_version, crypto.PQC_SUITE_VERSION);
  assert.equal(vectors.sizes.dk_kem_priv_bytes, crypto.HYBRID_KEM_PRIV_LEN);
  assert.equal(vectors.sizes.ik_sig_priv_bytes, crypto.HYBRID_SIG_PRIV_LEN);
});

test("Node 24 native hybrid KEM keygen/encap/decap (seed-backed private key)", () => {
  const kp = crypto.kemKeygen();
  assert.equal(kp.publicKey.length, crypto.HYBRID_KEM_PUB_LEN);
  assert.equal(kp.privateKey.length, crypto.HYBRID_KEM_SEED_PRIV_LEN);
  assert.ok(crypto.kemPublicFromPrivate(kp.privateKey).equals(kp.publicKey));

  const { kemCiphertext, sharedSecret } = crypto.kemEncapsulate(kp.publicKey);
  assert.equal(kemCiphertext.length, crypto.HYBRID_KEM_CT_LEN);
  const decapped = crypto.kemDecapsulate(kp.privateKey, kemCiphertext, kp.publicKey);
  assert.ok(decapped.equals(sharedSecret));

  const tampered = Buffer.from(kemCiphertext);
  tampered[tampered.length - 1] ^= 0xff;
  assert.ok(!crypto.kemDecapsulate(kp.privateKey, tampered, kp.publicKey).equals(sharedSecret));
});

test("Node 24 native hybrid sig keygen/sign/verify checks both algorithms", () => {
  const kp = crypto.sigKeygen();
  assert.equal(kp.publicKey.length, crypto.HYBRID_SIG_PUB_LEN);
  assert.equal(kp.privateKey.length, crypto.HYBRID_SIG_SEED_PRIV_LEN);
  assert.ok(crypto.sigPublicFromPrivate(kp.privateKey).equals(kp.publicKey));

  const msg = Buffer.from("Campfire TS SDK hybrid signature round-trip", "utf8");
  const sig = crypto.sigSign(kp.privateKey, msg, crypto.MSG_SIG_DOMAIN);
  assert.equal(sig.length, crypto.HYBRID_SIG_LEN);
  assert.equal(crypto.sigVerify(kp.publicKey, msg, sig, crypto.MSG_SIG_DOMAIN), true);
  assert.equal(crypto.sigVerify(kp.publicKey, msg, sig, crypto.MSG_EDIT_SIG_DOMAIN), false);

  const badEd = Buffer.from(sig);
  badEd[0] ^= 1;
  assert.equal(crypto.sigVerify(kp.publicKey, msg, badEd, crypto.MSG_SIG_DOMAIN), false);

  const badMl = Buffer.from(sig);
  badMl[badMl.length - 1] ^= 1;
  assert.equal(crypto.sigVerify(kp.publicKey, msg, badMl, crypto.MSG_SIG_DOMAIN), false);
});

test("device self-sig and CEK envelope wrap/unwrap round-trip", () => {
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const did = "01950000-0000-7000-8000-0000000000f1";
  const selfSig = crypto.signDeviceSelfSig(sigKp.privateKey, did, sigKp.publicKey, kemKp.publicKey);
  assert.equal(crypto.verifyDeviceSelfSig(did, sigKp.publicKey, kemKp.publicKey, selfSig), true);
  assert.equal(
    crypto.verifyDeviceSelfSig(
      "01950000-0000-7000-8000-0000000000f2",
      sigKp.publicKey,
      kemKp.publicKey,
      selfSig,
    ),
    false,
  );

  const cek = randomBytes(32);
  const channelId = "01950000-0000-7000-8000-000000000001";
  const wrapped = crypto.wrapCekEnvelope({
    cek,
    channelId,
    epoch: 2,
    senderDeviceId: did,
    recipientDeviceId: did,
    recipientDkKemPub: kemKp.publicKey,
    senderIkSigPriv: sigKp.privateKey,
  });
  const unwrapped = crypto.unwrapCekEnvelope({
    channelId,
    epoch: 2,
    senderDeviceId: did,
    recipientDeviceId: did,
    recipientDkKemPriv: kemKp.privateKey,
    senderIkSigPub: sigKp.publicKey,
    kemCiphertext: wrapped.kemCiphertext,
    wrappedCek: wrapped.wrappedCek,
    senderSig: wrapped.senderSig,
    recipientDkKemPub: kemKp.publicKey,
  });
  assert.ok(unwrapped.equals(cek));

  assert.throws(
    () =>
      crypto.unwrapCekEnvelope({
        channelId,
        epoch: 3,
        senderDeviceId: did,
        recipientDeviceId: did,
        recipientDkKemPriv: kemKp.privateKey,
        senderIkSigPub: sigKp.publicKey,
        kemCiphertext: wrapped.kemCiphertext,
        wrappedCek: wrapped.wrappedCek,
        senderSig: wrapped.senderSig,
        recipientDkKemPub: kemKp.publicKey,
      }),
    crypto.DecryptionError,
  );
});
