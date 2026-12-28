import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CARTRIDGE_PACK_SIG_DOMAIN,
  CampfireClient,
  RNG_COMMIT_PREFIX,
  RNG_SEED_PREFIX,
  TABLETOP_WS_EVENTS,
  TABLE_SLICE_AAD_PREFIX,
  TABLE_SLICE_SIG_DOMAIN,
  TABLE_STATE_AAD_PREFIX,
  TABLE_STATE_SIG_DOMAIN,
  buildCartridgePackSigPayload,
  buildTableSliceAad,
  buildTableStateAad,
  computeRngCommit,
  deriveRngRoundSeed,
  deriveRngU32,
  parseTablePrivateSlice,
  parseTableSession,
  parseTableStateEnvelope,
  parseTabletopWsEvent,
  verifyRngCommit,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(__dirname, "../../vectors/pqc_tabletop_v1_vectors.json");

const CH_ID = "11111111-2222-4333-8444-555555555555";
const TABLE_ID = "Table_Hearth_01";
const CART_ID = "tavern_liars_dice";
const DEV_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const DEV_B = "99999999-8888-4777-8666-555555555555";
const USER_A = "22222222-2222-4222-8222-222222222222";

function sampleSessionDict(overrides: Record<string, unknown> = {}) {
  return {
    table_id: TABLE_ID,
    table_epoch: 2,
    cartridge_id: CART_ID,
    cartridge_sha384: "ab".repeat(48),
    max_seats: 4,
    host_user_id: USER_A,
    seats: { "0": USER_A },
    seq: 5,
    open: true,
    ...overrides,
  };
}

function sampleEnvelopeDict(overrides: Record<string, unknown> = {}) {
  return {
    channel_id: CH_ID,
    table_id: TABLE_ID,
    table_epoch: 2,
    seq: 6,
    envelope_kind: "state",
    sender_user_id: USER_A,
    sender_device_id: DEV_A,
    sender_ik_sig_pub_b64: "PPPP",
    nonce_b64: "AAAA",
    ciphertext_b64: "BBBB",
    sender_sig_b64: "CCCC",
    created_at: "2026-12-27T23:01:00Z",
    ...overrides,
  };
}

function sampleSliceDict(overrides: Record<string, unknown> = {}) {
  return {
    channel_id: CH_ID,
    table_id: TABLE_ID,
    table_epoch: 2,
    seat_index: 0,
    sender_user_id: USER_A,
    sender_device_id: DEV_A,
    sender_ik_sig_pub_b64: "PPPP",
    recipient_user_id: USER_A,
    recipient_device_id: DEV_B,
    kem_ciphertext_b64: "KKKK",
    wrapped_slice_b64: "WWWW",
    sender_sig_b64: "SSSS",
    created_at: "2026-12-27T23:01:00Z",
    ...overrides,
  };
}

test("phase13 domain constants and exports", () => {
  assert.equal(CARTRIDGE_PACK_SIG_DOMAIN.toString("utf8"), "campfire-cartridge-pack-sig-v1|");
  assert.equal(TABLE_STATE_AAD_PREFIX.toString("utf8"), "campfire-table-state-v1|");
  assert.equal(TABLE_STATE_SIG_DOMAIN.toString("utf8"), "campfire-table-sig-v1|");
  assert.equal(TABLE_SLICE_AAD_PREFIX.toString("utf8"), "campfire-table-slice-v1|");
  assert.equal(TABLE_SLICE_SIG_DOMAIN.toString("utf8"), "campfire-table-slice-sig-v1|");
  assert.equal(RNG_COMMIT_PREFIX.toString("utf8"), "campfire-table-rng-commit-v1|");
  assert.equal(RNG_SEED_PREFIX.toString("utf8"), "campfire-table-rng-seed-v1|");
  assert.deepEqual(
    [...TABLETOP_WS_EVENTS].sort(),
    ["table_private_slice", "table_session_updated", "table_state_updated"],
  );
});

test("phase13 cross-language vectors match byte-for-byte", () => {
  const vec = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
  assert.equal(vec.protocol, "campfire-tabletop-v1");

  const p = vec.cartridge_pack_sig_payload;
  const packPayload = buildCartridgePackSigPayload(
    p.cartridge_id,
    p.version,
    p.wasm_sha384,
    p.manifest_sha384,
  );
  assert.equal(packPayload.toString("utf8"), p.expected_utf8);
  assert.equal(packPayload.toString("hex"), p.expected_hex);

  const st = vec.table_state_aad;
  const stateAad = buildTableStateAad(
    st.channel_id,
    st.table_id,
    st.cartridge_id,
    st.table_epoch,
    st.seq,
    st.sender_device_id,
  );
  assert.equal(stateAad.toString("utf8"), st.expected_utf8);
  assert.equal(stateAad.toString("hex"), st.expected_hex);
  assert.ok(stateAad.toString("utf8").includes("Table_Hearth_01"));

  const sl = vec.table_slice_aad;
  const sliceAad = buildTableSliceAad(
    sl.channel_id,
    sl.table_id,
    sl.table_epoch,
    sl.seat_index,
    sl.sender_device_id,
    sl.recipient_device_id,
  );
  assert.equal(sliceAad.toString("utf8"), sl.expected_utf8);
  assert.equal(sliceAad.toString("hex"), sl.expected_hex);
  assert.ok(sliceAad.toString("utf8").includes("Table_Hearth_01"));

  const rc = vec.rng_commit;
  const salt = Buffer.from(rc.salt_32b_hex, "hex");
  const seed = Buffer.from(rc.seed_32b_hex, "hex");
  const commit = computeRngCommit(
    rc.channel_id,
    rc.table_id,
    rc.round_id,
    rc.seat_index,
    salt,
    seed,
  );
  assert.equal(commit.toString("hex"), rc.expected_hex);
  assert.equal(
    verifyRngCommit(rc.channel_id, rc.table_id, rc.round_id, rc.seat_index, salt, seed, commit),
    true,
  );
  const tampered = Buffer.from(commit);
  tampered[0] ^= 0x01;
  assert.equal(
    verifyRngCommit(rc.channel_id, rc.table_id, rc.round_id, rc.seat_index, salt, seed, tampered),
    false,
  );

  const rs = vec.rng_round_seed;
  const entries = rs.seat_seeds_unordered.map(
    (item: { seat_index: number; seed_32b_hex: string }) =>
      [item.seat_index, Buffer.from(item.seed_32b_hex, "hex")] as const,
  );
  const roundSeed = deriveRngRoundSeed(rs.channel_id, rs.table_id, rs.round_id, entries);
  assert.equal(roundSeed.toString("hex"), rs.expected_hex);

  // Order independence via Record input
  const asRecord: Record<number, Uint8Array> = {};
  for (const [seat, s] of [...entries].reverse()) {
    asRecord[seat] = s;
  }
  assert.equal(
    deriveRngRoundSeed(rs.channel_id, rs.table_id, rs.round_id, asRecord).toString("hex"),
    rs.expected_hex,
  );

  for (const [idxStr, expectedU32] of Object.entries(rs.expected_u32)) {
    assert.equal(deriveRngU32(roundSeed, Number(idxStr)), expectedU32);
  }
});

test("phase13 validation rejects bad inputs", () => {
  const goodSha = "a".repeat(96);
  assert.throws(() => buildCartridgePackSigPayload("bad|id", "1.0.0", goodSha, goodSha));
  assert.throws(() => buildCartridgePackSigPayload("bad\nid", "1.0.0", goodSha, goodSha));
  assert.throws(() => buildCartridgePackSigPayload("ok", "1.0.0", "abcd", goodSha));
  assert.throws(() => buildTableStateAad(CH_ID, "Table|1", CART_ID, 1, 0, DEV_A));
  assert.throws(() => buildTableSliceAad(CH_ID, TABLE_ID, 1, 8, DEV_A, DEV_B));
  assert.throws(() => buildTableSliceAad(CH_ID, TABLE_ID, 1, -1, DEV_A, DEV_B));
  assert.throws(() =>
    deriveRngRoundSeed(CH_ID, TABLE_ID, 1, [
      [0, Buffer.alloc(32, 1)],
      [0, Buffer.alloc(32, 2)],
    ]),
  );
  assert.throws(() => deriveRngRoundSeed(CH_ID, TABLE_ID, 1, []));
});

test("phase13 models and WS event parsing", () => {
  const sessionDict = sampleSessionDict();
  assert.deepEqual(parseTableSession(sessionDict), sessionDict);

  // seq == -1 on freshly opened tables, empty cartridge on closed tables
  const freshDict = sampleSessionDict({ seq: -1 });
  assert.equal(parseTableSession(freshDict).seq, -1);
  const closedDict = sampleSessionDict({
    cartridge_id: "",
    cartridge_sha384: "",
    host_user_id: null,
    seats: {},
    seq: -1,
    open: false,
  });
  assert.deepEqual(parseTableSession(closedDict), closedDict);

  const envDict = sampleEnvelopeDict();
  assert.deepEqual(parseTableStateEnvelope(envDict), envDict);

  const sliceDict = sampleSliceDict();
  assert.deepEqual(parseTablePrivateSlice(sliceDict), sliceDict);

  const ev1 = parseTabletopWsEvent({
    type: "table_session_updated",
    payload: { channel_id: CH_ID, table: sessionDict, actor_user_id: USER_A },
  });
  assert.equal(ev1?.type, "table_session_updated");
  assert.equal(ev1?.type === "table_session_updated" && ev1.table.table_id, TABLE_ID);
  assert.equal(ev1?.type === "table_session_updated" && ev1.actor_user_id, USER_A);

  const ev2 = parseTabletopWsEvent({
    type: "table_state_updated",
    payload: envDict,
  });
  assert.equal(ev2?.type, "table_state_updated");
  assert.equal(ev2?.type === "table_state_updated" && ev2.envelope.seq, 6);

  const ev3 = parseTabletopWsEvent({
    type: "table_private_slice",
    payload: sliceDict,
  });
  assert.equal(ev3?.type, "table_private_slice");
  assert.equal(ev3?.type === "table_private_slice" && ev3.slice.seat_index, 0);

  assert.equal(parseTabletopWsEvent({ type: "message_created", payload: {} }), null);
});

test("phase13 REST tabletop endpoints", async () => {
  const recorded: Array<{ method: string; url: string; body: unknown }> = [];
  const closedDict = sampleSessionDict({
    cartridge_id: "",
    cartridge_sha384: "",
    host_user_id: null,
    seats: {},
    seq: -1,
    open: false,
  });
  const fakeFetch: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    recorded.push({ method, url: `${url.pathname}${url.search}`, body });

    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/tables`) {
      return new Response(
        JSON.stringify({ channel_id: CH_ID, tables: [sampleSessionDict({ seq: -1 })] }),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/open`) {
      return new Response(
        JSON.stringify({ channel_id: CH_ID, table: sampleSessionDict({ seq: -1 }) }),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/seat`) {
      return new Response(JSON.stringify({ channel_id: CH_ID, table: sampleSessionDict() }), {
        status: 200,
      });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/close`) {
      return new Response(JSON.stringify({ channel_id: CH_ID, table: closedDict }), {
        status: 200,
      });
    }
    if (
      method === "POST" &&
      url.pathname === `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/envelope`
    ) {
      return new Response(JSON.stringify(sampleEnvelopeDict({ envelope_kind: "rng_commit" })), {
        status: 200,
      });
    }
    if (
      method === "POST" &&
      url.pathname === `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/slices`
    ) {
      return new Response(
        JSON.stringify({
          channel_id: CH_ID,
          table_id: TABLE_ID,
          table_epoch: 2,
          seat_index: 0,
          stored_count: 1,
        }),
        { status: 201 },
      );
    }
    if (
      method === "GET" &&
      url.pathname === `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/slices`
    ) {
      return new Response(JSON.stringify([sampleSliceDict()]), { status: 200 });
    }
    return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
  };

  const client = new CampfireClient("https://campfire.example", {
    accessToken: "tok-test",
    fetchImpl: fakeFetch,
  });

  const tables = await client.listTables(CH_ID.toUpperCase());
  assert.equal(tables.length, 1);
  assert.equal(tables[0].table_id, TABLE_ID);
  assert.equal(tables[0].seq, -1);

  const opened = await client.openTable(CH_ID, TABLE_ID, CART_ID, "AB".repeat(48), 4);
  assert.equal(opened.table_id, TABLE_ID);
  assert.equal(opened.open, true);
  assert.equal(opened.seq, -1);

  const seated = await client.seatTable(CH_ID, TABLE_ID, "join", 0);
  assert.equal(seated.table_epoch, 2);
  assert.deepEqual(seated.seats, { "0": USER_A });

  const closed = await client.closeTable(CH_ID, TABLE_ID);
  assert.equal(closed.open, false);
  assert.equal(closed.seq, -1);
  assert.deepEqual(closed.seats, {});

  const env = await client.postTableEnvelope(CH_ID, TABLE_ID, {
    tableEpoch: 2,
    seq: 6,
    envelopeKind: "rng_commit",
    senderDeviceId: DEV_A,
    nonceB64: "AAAA",
    ciphertextB64: "BBBB",
    senderSigB64: "CCCC",
  });
  assert.equal(env.seq, 6);
  assert.equal(env.envelope_kind, "rng_commit");

  const slResp = await client.postTableSlices(CH_ID, TABLE_ID, {
    tableEpoch: 2,
    seatIndex: 0,
    senderDeviceId: DEV_A,
    envelopes: [
      {
        recipient_user_id: USER_A,
        recipient_device_id: DEV_B,
        kem_ciphertext_b64: "KKKK",
        wrapped_slice_b64: "WWWW",
        sender_sig_b64: "SSSS",
      },
    ],
  });
  assert.equal(slResp.stored_count, 1);
  assert.equal(slResp.seat_index, 0);

  const gotSlices = await client.getTableSlices(CH_ID, TABLE_ID, 2, DEV_B.toUpperCase());
  assert.equal(gotSlices.length, 1);
  assert.equal(gotSlices[0].recipient_device_id, DEV_B);
  assert.equal(gotSlices[0].wrapped_slice_b64, "WWWW");

  assert.equal(recorded.length, 7);
  assert.equal(recorded[1].url, `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/open`);
  assert.deepEqual(recorded[2].body, { action: "join", seat_index: 0 });
  assert.deepEqual(recorded[4].body, {
    table_epoch: 2,
    seq: 6,
    envelope_kind: "rng_commit",
    nonce_b64: "AAAA",
    ciphertext_b64: "BBBB",
    sender_device_id: DEV_A,
    sender_sig_b64: "CCCC",
  });
  assert.deepEqual(recorded[5].body, {
    table_epoch: 2,
    seat_index: 0,
    sender_device_id: DEV_A,
    envelopes: [
      {
        recipient_user_id: USER_A,
        recipient_device_id: DEV_B,
        kem_ciphertext_b64: "KKKK",
        wrapped_slice_b64: "WWWW",
        sender_sig_b64: "SSSS",
      },
    ],
  });
  assert.equal(
    recorded[6].url,
    `/api/v1/channels/${CH_ID}/tables/${TABLE_ID}/slices?epoch=2&device_id=${DEV_B}`,
  );
});
