import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CONSTELLATION_MESH_SYNC_SIG_DOMAIN,
  CONSTELLATION_ROSTER_SIG_DOMAIN,
  CONSTELLATION_VOUCHER_SIG_DOMAIN,
  ConstellationVerificationError,
  canonicalJsonCompactAscii,
  defaultSha384Hex,
  verifyConstellationMeshRoster,
  verifyConstellationVoucher,
  verifyMeshSyncPayload,
  type ConstellationVerifierDeps,
} from "../src/constellation.ts";
import { b64Decode, utf8Decode } from "../src/bytes.ts";
import { sigVerify } from "../src/crypto.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(__dirname, "../../vectors/pqc_constellation_v1_vectors.json");

const deps: ConstellationVerifierDeps = {
  verifyHybridSignature: (pubKey, message, signature, domainPrefix) =>
    sigVerify(pubKey, message, signature, domainPrefix),
  sha384Hex: defaultSha384Hex,
};

test("Phase 19 constellation domain constants match vectors", () => {
  const v = JSON.parse(readFileSync(vectorsPath, "utf8"));
  assert.equal(utf8Decode(CONSTELLATION_VOUCHER_SIG_DOMAIN), v.domains.voucher);
  assert.equal(utf8Decode(CONSTELLATION_ROSTER_SIG_DOMAIN), v.domains.roster);
  assert.equal(utf8Decode(CONSTELLATION_MESH_SYNC_SIG_DOMAIN), v.domains.mesh_sync);
});

test("Phase 19 voucher vector verifies valid and rejects tampered/expired", async () => {
  const v = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const issuerPub = b64Decode(v.issuer.nexus_sig_pub_b64);
  const validEnv = v.voucher_valid.envelope;
  assert.equal(utf8Decode(canonicalJsonCompactAscii(validEnv.voucher)), v.voucher_valid.canonical_json);
  const verified = await verifyConstellationVoucher(validEnv, issuerPub, deps, { now: v.now });
  assert.equal(verified.domain, "alpha.campfire.test");
  await assert.rejects(
    () => verifyConstellationVoucher(v.voucher_tampered.envelope, issuerPub, deps, { now: v.now }),
    ConstellationVerificationError,
  );
  await assert.rejects(
    () => verifyConstellationVoucher(validEnv, issuerPub, deps, { now: v.now + 30000 }),
    ConstellationVerificationError,
  );
});

test("Phase 19 roster vector verifies valid and rejects tampered", async () => {
  const v = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const issuerPub = b64Decode(v.issuer.nexus_sig_pub_b64);
  const validEnv = v.roster_valid.envelope;
  assert.equal(utf8Decode(canonicalJsonCompactAscii(validEnv.roster)), v.roster_valid.canonical_json);
  const verified = await verifyConstellationMeshRoster(validEnv, issuerPub, deps, { now: v.now });
  assert.equal((verified.peers as unknown[]).length, 1);
  await assert.rejects(
    () => verifyConstellationMeshRoster(v.roster_tampered.envelope, issuerPub, deps, { now: v.now }),
    ConstellationVerificationError,
  );
});

test("Phase 19 mesh sync vector verifies valid and rejects tampered", async () => {
  const v = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const peerPub = b64Decode(v.peer.nexus_sig_pub_b64);
  const validEnv = v.mesh_sync_valid.envelope;
  assert.equal(utf8Decode(canonicalJsonCompactAscii(validEnv.payload)), v.mesh_sync_valid.canonical_json);
  const verified = await verifyMeshSyncPayload(validEnv.payload, validEnv.signature, peerPub, deps, {
    now: v.now,
  });
  assert.equal(verified.sender_nexus_id, v.peer.nexus_id);
  await assert.rejects(
    () =>
      verifyMeshSyncPayload(
        v.mesh_sync_tampered.envelope.payload,
        v.mesh_sync_tampered.envelope.signature,
        peerPub,
        deps,
        { now: v.now },
      ),
    ConstellationVerificationError,
  );
});
