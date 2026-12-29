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
  isNonPeeredFederatedDm,
  parseContactCardInput,
  selectSafeIceConfig,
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

test("Phase 19 selectSafeIceConfig protects IP privacy on non-peered DMs", () => {
  const servers = [
    { urls: "stun:stun.example.org:3478" },
    { urls: ["stun:s2.example.org:3478", "turns:turn.example.org:5349"], username: "u", credential: "p" },
  ];
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "local", is_peered_domain: true }), false);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "peered", is_peered_domain: true }), false);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "constellation", is_peered_domain: false }), true);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "lease" }), true);
  // Fail-closed on missing, empty, or ambiguous DM metadata.
  assert.equal(isNonPeeredFederatedDm(null), true);
  assert.equal(isNonPeeredFederatedDm(undefined), true);
  assert.equal(isNonPeeredFederatedDm({}), true);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "unknown" }), true);

  const blockedMissing = selectSafeIceConfig([{ urls: "stun:stun.example.org:3478" }], undefined);
  assert.equal(blockedMissing.mode, "blocked_no_turn");
  assert.equal(blockedMissing.rtcConfig, null);
  const blockedEmpty = selectSafeIceConfig([{ urls: "stun:stun.example.org:3478" }], {});
  assert.equal(blockedEmpty.mode, "blocked_no_turn");
  assert.equal(blockedEmpty.rtcConfig, null);

  const direct = selectSafeIceConfig(servers, { peer_trust_tier: "peered", is_peered_domain: true });
  assert.equal(direct.mode, "direct");
  assert.equal(direct.rtcConfig?.iceTransportPolicy, "all");
  assert.equal(direct.rtcConfig?.iceServers.length, 2);

  const relay = selectSafeIceConfig(servers, { peer_trust_tier: "constellation", is_peered_domain: false });
  assert.equal(relay.mode, "relay_only");
  assert.equal(relay.rtcConfig?.iceTransportPolicy, "relay");
  assert.deepEqual(relay.rtcConfig?.iceServers[0].urls, ["turns:turn.example.org:5349"]);

  const blocked = selectSafeIceConfig([{ urls: "stun:stun.example.org:3478" }], {
    peer_trust_tier: "lease",
    is_peered_domain: false,
  });
  assert.equal(blocked.mode, "blocked_no_turn");
  assert.equal(blocked.rtcConfig, null);
  assert.equal(blocked.fallbackReason, "non_peered_dm_requires_turn_relay");
});

test("H2 parseContactCardInput preserves intro_token case and rejects bad URIs", () => {
  const plain = parseContactCardInput("  Alice@Example.ORG ");
  assert.deepEqual(plain, {
    handle: "alice@example.org",
    introToken: null,
    fingerprintSha384: null,
  });

  const fp = "ab".repeat(48);
  const parsed = parseContactCardInput(
    `campfire://contact/Alice@Beta.Test?fp=${fp.toUpperCase()}&intro=AbCdEf_123-XyZ`,
  );
  assert.equal(parsed.handle, "alice@beta.test");
  assert.equal(parsed.introToken, "AbCdEf_123-XyZ");
  assert.equal(parsed.fingerprintSha384, fp);

  assert.throws(() => parseContactCardInput("campfire://contact/not-a-federated-handle?intro=tok"));
  assert.throws(() => parseContactCardInput("campfire://contact/alice@b.test?fp=bad&intro=tok"));
});
