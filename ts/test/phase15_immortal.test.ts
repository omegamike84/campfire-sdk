import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ALLOWED_REPLICATION_ENTRY_TYPES,
  CampfireClient,
  CampfireClientError,
  COMMUNITY_MIGRATION_SIG_DOMAIN,
  COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
  COMMUNITY_ROOT_DOMAIN,
  MAX_COMMUNITY_STEWARDS,
  PHASE15_WS_EVENTS,
  REPLICATION_LOG_GENESIS_PREV_HASH,
  REPLICATION_LOG_SIG_DOMAIN,
  buildMigrationCertPayload,
  computeCommunityId,
  computeReplicationEntryHash,
  parseCommunityRootInfo,
  parseKeeperStatus,
  parsePhase15WsEvent,
  signMigrationCert,
  verifyMigrationCert,
  verifyQuorumUpdate,
  verifyReplicationLogChain,
} from "../src/index.ts";
import { CampfireCryptoError, b64Decode, sigKeygen } from "../src/crypto.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(__dirname, "../../vectors/pqc_immortal_v1_vectors.json");

function loadVectors(): Record<string, any> {
  return JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
}

function activeStewardMap(vec: Record<string, any>): Record<string, Uint8Array> {
  const out: Record<string, Uint8Array> = {};
  for (const s of vec.stewards) {
    out[s.steward_sig_fp] = b64Decode(s.steward_sig_pub_b64);
  }
  return out;
}

test("immortal vectors constants and computeCommunityId match Python byte-for-byte", () => {
  const vec = loadVectors();
  const c = vec.constants;
  assert.equal(vec.protocol, "campfire-pqc-immortal-v1");
  assert.equal(c.community_root_domain_utf8, COMMUNITY_ROOT_DOMAIN.toString("utf8"));
  assert.equal(
    c.community_migration_sig_domain_utf8,
    COMMUNITY_MIGRATION_SIG_DOMAIN.toString("utf8"),
  );
  assert.equal(
    c.community_quorum_update_sig_domain_utf8,
    COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN.toString("utf8"),
  );
  assert.equal(c.replication_log_sig_domain_utf8, REPLICATION_LOG_SIG_DOMAIN.toString("utf8"));
  assert.equal(c.replication_log_genesis_prev_hash, REPLICATION_LOG_GENESIS_PREV_HASH);
  assert.equal(c.max_community_stewards, MAX_COMMUNITY_STEWARDS);
  assert.deepEqual(
    new Set(c.allowed_replication_entry_types),
    ALLOWED_REPLICATION_ENTRY_TYPES,
  );

  const fps: string[] = vec.stewards.map((s: any) => s.steward_sig_fp);
  const pubs: Uint8Array[] = vec.stewards.map((s: any) => b64Decode(s.steward_sig_pub_b64));

  assert.equal(computeCommunityId(2, fps), vec.community_id);
  assert.equal(computeCommunityId(2, [...fps].reverse()), vec.community_id);
  assert.equal(
    computeCommunityId(
      2,
      fps.map((f) => f.toUpperCase()),
    ),
    vec.community_id,
  );
  assert.equal(computeCommunityId(2, pubs), vec.community_id);

  assert.throws(() => computeCommunityId(2, [fps[0]!, fps[0]!, fps[1]!]), CampfireCryptoError);
  assert.throws(() => computeCommunityId(0, fps), CampfireCryptoError);
  assert.throws(() => computeCommunityId(4, fps), CampfireCryptoError);
});

test("migration cert vectors verify and tampered/invalid certs fail", () => {
  const vec = loadVectors();
  const activeMap = activeStewardMap(vec);

  const verified = verifyMigrationCert(vec.migration_cert_valid, activeMap, {
    expectedThreshold: vec.threshold,
    expectedCommunityId: vec.community_id,
    expectedOldDomain: "old.campfire.example",
    prevSeq: 0,
  });
  assert.equal(verified.valid, true);
  assert.equal(verified.new_domain, "new.campfire.example");
  assert.equal(verified.valid_signers.length, 2);

  for (const key of [
    "migration_cert_tampered_payload",
    "migration_cert_insufficient_quorum",
    "migration_cert_duplicate_steward",
  ]) {
    assert.throws(() => verifyMigrationCert(vec[key], activeMap), CampfireCryptoError);
  }

  assert.throws(
    () => verifyMigrationCert(vec.migration_cert_valid, activeMap, { prevSeq: 1 }),
    CampfireCryptoError,
  );

  for (const badUrl of [
    "http://new.campfire.example",
    "https://new.campfire.example?a=1",
    "https://new.campfire.example#frag",
    "https://user:pass@new.campfire.example",
  ]) {
    assert.throws(
      () =>
        buildMigrationCertPayload({
          community_id: vec.community_id,
          old_domain: "old.campfire.example",
          new_domain: "new.campfire.example",
          new_api_base_url: badUrl,
          new_server_sig_pub: vec.new_server.new_server_sig_pub_b64,
          monotonic_seq: 2,
          threshold: 2,
          issued_at: 1767225601,
        }),
      CampfireCryptoError,
    );
  }

  const outsider = sigKeygen();
  const badCert = structuredClone(vec.migration_cert_valid);
  badCert.quorum_sigs = [badCert.quorum_sigs[0], signMigrationCert(badCert, outsider.privateKey)];
  assert.throws(() => verifyMigrationCert(badCert, activeMap), CampfireCryptoError);
});

test("quorum update vector verifies and rejects invalid variants", () => {
  const vec = loadVectors();
  const activeMap = activeStewardMap(vec);
  const qu = vec.quorum_update_valid;

  const verified = verifyQuorumUpdate(qu, activeMap, vec.threshold, {
    prevQuorumSeq: 0,
    expectedCommunityId: vec.community_id,
  });
  assert.equal(verified.valid, true);
  assert.equal(verified.quorum_seq, 1);

  assert.throws(
    () => verifyQuorumUpdate(qu, activeMap, vec.threshold, { prevQuorumSeq: 1 }),
    CampfireCryptoError,
  );

  const short = structuredClone(qu);
  short.quorum_sigs = short.quorum_sigs.slice(0, 1);
  assert.throws(() => verifyQuorumUpdate(short, activeMap, vec.threshold), CampfireCryptoError);

  const unsorted = structuredClone(qu);
  unsorted.new_stewards = [...unsorted.new_stewards].reverse();
  assert.throws(() => verifyQuorumUpdate(unsorted, activeMap, vec.threshold), CampfireCryptoError);
});

test("replication log hash chain verifies UTF-8 payloads and rejects tampering", () => {
  const vec = loadVectors();
  const entries = vec.replication_log;
  const serverPub = vec.server_identity.server_sig_pub_b64;

  const res = verifyReplicationLogChain(entries, serverPub);
  assert.equal(res.valid, true);
  assert.equal(res.count, 3);
  assert.equal(res.last_seq, 3);
  assert.equal(res.last_entry_hash, entries[entries.length - 1].entry_hash);

  const tampered = structuredClone(entries);
  tampered[1].payload_json.epoch = 99;
  assert.throws(() => verifyReplicationLogChain(tampered, serverPub), CampfireCryptoError);

  const broken = structuredClone(entries);
  broken[2].prev_entry_hash = "a".repeat(96);
  assert.throws(() => verifyReplicationLogChain(broken, serverPub), CampfireCryptoError);

  const gap = structuredClone(entries);
  gap[1].seq = 5;
  assert.throws(() => verifyReplicationLogChain(gap, serverPub), CampfireCryptoError);

  assert.throws(
    () => computeReplicationEntryHash(REPLICATION_LOG_GENESIS_PREV_HASH, 1, "bad_type", "e1", {}),
    CampfireCryptoError,
  );
});

test("Phase 15 REST client methods and WS parser work end-to-end", async () => {
  const vec = loadVectors();
  const blobBytes = Buffer.from("encrypted-blob-ts-check");
  const blobSha = createHash("sha384").update(blobBytes).digest("hex");
  let tamperBlob = false;

  const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);

    if (method === "GET" && url.pathname === "/api/v1/community/root") {
      assert.equal(headers.has("authorization"), false);
      return new Response(
        JSON.stringify({
          community_id: vec.community_id,
          threshold: 2,
          quorum_seq: 1,
          stewards: vec.stewards,
          latest_migration_cert: vec.migration_cert_valid,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "PUT" && url.pathname === "/api/v1/admin/community/quorum") {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (method === "POST" && url.pathname === "/api/v1/admin/community/migration-cert") {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (method === "POST" && url.pathname === "/api/v1/keeper/register") {
      return new Response(JSON.stringify({ registered: true, keeper_id: "k1" }), { status: 200 });
    }
    if (method === "GET" && url.pathname === "/api/v1/keeper/status") {
      return new Response(JSON.stringify({ registered: true, keeper_id: "k1", last_seq: 3 }), {
        status: 200,
      });
    }
    if (method === "DELETE" && url.pathname === "/api/v1/keeper/register") {
      return new Response(JSON.stringify({ deleted: true }), { status: 200 });
    }
    if (method === "POST" && url.pathname === "/api/v1/keeper/snapshot") {
      return new Response(JSON.stringify({ snapshot_seq: 3 }), { status: 200 });
    }
    if (method === "GET" && url.pathname === "/api/v1/keeper/log") {
      assert.equal(url.searchParams.get("after_seq"), "0");
      return new Response(JSON.stringify({ entries: vec.replication_log, has_more: false }), {
        status: 200,
      });
    }
    if (method === "GET" && url.pathname === "/api/v1/keeper/blobs/blob-1") {
      const body = tamperBlob ? Buffer.from("corrupted") : blobBytes;
      return new Response(body, {
        status: 200,
        headers: { "X-Campfire-Blob-Sha384": blobSha },
      });
    }
    if (method === "POST" && url.pathname === "/api/v1/admin/community/repitch") {
      return new Response(JSON.stringify({ restored: true }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const client = new CampfireClient("https://old.campfire.example", {
    accessToken: "tok",
    fetchImpl: mockFetch,
  });

  const root = parseCommunityRootInfo(await client.getCommunityRoot());
  assert.equal(root.community_id, vec.community_id);
  assert.equal(root.latest_migration_cert?.new_domain, "new.campfire.example");

  assert.equal((await client.updateCommunityQuorum(vec.quorum_update_valid)).ok, true);
  assert.equal((await client.publishMigrationCert(vec.migration_cert_valid)).ok, true);
  assert.equal((await client.registerKeeper({ label: "nas" })).keeper_id, "k1");

  const status = parseKeeperStatus(await client.getKeeperStatus());
  assert.equal(status.registered, true);
  assert.equal(status.last_seq, 3);

  assert.equal((await client.triggerKeeperSnapshot()).snapshot_seq, 3);
  const logPage = await client.getKeeperLog({ afterSeq: 0, limit: 100 });
  assert.equal(logPage.entries.length, 3);

  const dl = await client.downloadKeeperBlob("blob-1", { expectedSha384: blobSha });
  assert.deepEqual(dl.bytes, blobBytes);
  assert.equal(dl.sha384, blobSha);

  tamperBlob = true;
  await assert.rejects(() => client.downloadKeeperBlob("blob-1"), CampfireClientError);
  tamperBlob = false;

  assert.equal((await client.repitchCommunity({ entries: [] })).restored, true);
  assert.equal((await client.unregisterKeeper({ keeperId: "k1" })).deleted, true);

  assert.ok(PHASE15_WS_EVENTS.includes("community_migration_announced"));
  const ev = parsePhase15WsEvent({
    type: "community_migration_announced",
    payload: { migration_cert: vec.migration_cert_valid },
  });
  assert.ok(ev !== null);
  assert.equal(ev.type, "community_migration_announced");
  assert.equal(ev.new_domain, "new.campfire.example");
  assert.equal(ev.monotonic_seq, 1);
  assert.equal(parsePhase15WsEvent({ type: "other" }), null);
});
