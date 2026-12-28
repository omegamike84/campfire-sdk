import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

import {
  BOOTH_KEY_AAD_PREFIX,
  BOOTH_KEY_SIG_DOMAIN,
  BOOTH_MEK_INFO_PREFIX,
  CampfireClient,
  CampfirePortableClient,
  VALID_POSTURES,
  buildBoothKeyAad,
  crypto,
  deriveBoothMek,
  parseBoothState,
  unwrapBoothKey,
  wrapBoothKey,
  type BoothKeyEnvelope,
} from "../src/index.ts";

const CH_ID = "11111111-1111-4111-8111-111111111111";
const SENDER_DEV_ID = "22222222-2222-4222-8222-222222222222";
const RECIP_DEV_ID = "33333333-3333-4333-8333-333333333333";
const BOOTH_ID = "AudioZone_table_01";

function flipByte(buf: Uint8Array, index: number): Buffer {
  const copy = Buffer.from(buf);
  copy[index] = copy[index]! ^ 0x01;
  return copy;
}

test("phase11 wave1 exports and constants match canonical domain labels", () => {
  assert.equal(BOOTH_KEY_AAD_PREFIX.toString("utf8"), "campfire-booth-key-v1|");
  assert.equal(BOOTH_KEY_SIG_DOMAIN.toString("utf8"), "campfire-booth-key-sig-v1|");
  assert.equal(BOOTH_MEK_INFO_PREFIX.toString("utf8"), "campfire-booth-mek-v1|");
  assert.deepEqual([...VALID_POSTURES].sort(), ["heads_down", "listening", "open"]);
  assert.equal(crypto.BOOTH_KEY_AAD_PREFIX.toString("utf8"), "campfire-booth-key-v1|");
  assert.equal(crypto.BOOTH_KEY_SIG_DOMAIN.toString("utf8"), "campfire-booth-key-sig-v1|");
  assert.equal(crypto.BOOTH_MEK_INFO_PREFIX.toString("utf8"), "campfire-booth-mek-v1|");
});

test("buildBoothKeyAad preserves mixed-case booth_id and lowercases UUIDs", () => {
  const aad = buildBoothKeyAad(
    `  ${CH_ID.toUpperCase()}  `,
    `  ${BOOTH_ID}  `,
    7,
    ` ${SENDER_DEV_ID.toUpperCase()} `,
    ` ${RECIP_DEV_ID.toUpperCase()} `,
  );
  assert.equal(
    aad.toString("utf8"),
    `campfire-booth-key-v1|${CH_ID}|AudioZone_table_01|7|${SENDER_DEV_ID}|${RECIP_DEV_ID}`,
  );
  assert.notEqual(
    buildBoothKeyAad(CH_ID, BOOTH_ID.toLowerCase(), 7, SENDER_DEV_ID, RECIP_DEV_ID).toString("utf8"),
    aad.toString("utf8"),
  );

  for (const badEpoch of [0, -1, 1.5, NaN]) {
    assert.throws(() => buildBoothKeyAad(CH_ID, BOOTH_ID, badEpoch, SENDER_DEV_ID, RECIP_DEV_ID));
  }
  for (const bad of ["", "   ", "foo|bar"]) {
    assert.throws(() => buildBoothKeyAad(bad, BOOTH_ID, 1, SENDER_DEV_ID, RECIP_DEV_ID));
    assert.throws(() => buildBoothKeyAad(CH_ID, bad, 1, SENDER_DEV_ID, RECIP_DEV_ID));
    assert.throws(() => buildBoothKeyAad(CH_ID, BOOTH_ID, 1, bad, RECIP_DEV_ID));
    assert.throws(() => buildBoothKeyAad(CH_ID, BOOTH_ID, 1, SENDER_DEV_ID, bad));
  }
});

test("wrapBoothKey / unwrapBoothKey roundtrip and tamper rejection", () => {
  const senderSig = crypto.sigKeygen();
  const recipKem = crypto.kemKeygen();
  const otherSig = crypto.sigKeygen();
  const boothSecret = randomBytes(32);

  const wrapped = wrapBoothKey({
    boothSecret,
    channelId: CH_ID.toUpperCase(),
    boothId: BOOTH_ID,
    boothEpoch: 5,
    senderDeviceId: SENDER_DEV_ID.toUpperCase(),
    recipientDeviceId: RECIP_DEV_ID.toUpperCase(),
    recipientDkKemPub: recipKem.publicKey,
    senderIkSigPriv: senderSig.privateKey,
  });

  assert.equal(wrapped.kemCiphertext.length, 1120);
  assert.equal(wrapped.wrappedBoothKey.length, 60);
  assert.equal(wrapped.senderSig.length, 3373);

  const unwrapped = unwrapBoothKey({
    channelId: CH_ID,
    boothId: BOOTH_ID,
    boothEpoch: 5,
    senderDeviceId: SENDER_DEV_ID,
    recipientDeviceId: RECIP_DEV_ID,
    recipientDkKemPriv: recipKem.privateKey,
    senderIkSigPub: senderSig.publicKey,
    kemCiphertext: wrapped.kemCiphertext,
    wrappedBoothKey: wrapped.wrappedBoothKey,
    senderSig: wrapped.senderSig,
  });
  assert.deepEqual(unwrapped, boothSecret);

  const tamperCases: Array<Partial<Parameters<typeof unwrapBoothKey>[0]>> = [
    { senderSig: flipByte(wrapped.senderSig, 0) },
    { senderSig: flipByte(wrapped.senderSig, 100) },
    { kemCiphertext: flipByte(wrapped.kemCiphertext, 0) },
    { wrappedBoothKey: flipByte(wrapped.wrappedBoothKey, 18) },
    { boothEpoch: 6 },
    { boothId: BOOTH_ID.toLowerCase() },
    { senderDeviceId: "44444444-4444-4444-8444-444444444444" },
    { recipientDeviceId: "55555555-5555-4555-8555-555555555555" },
    { channelId: "66666666-6666-4666-8666-666666666666" },
    { senderIkSigPub: otherSig.publicKey },
  ];

  for (const overrides of tamperCases) {
    assert.throws(
      () =>
        unwrapBoothKey({
          channelId: CH_ID,
          boothId: BOOTH_ID,
          boothEpoch: 5,
          senderDeviceId: SENDER_DEV_ID,
          recipientDeviceId: RECIP_DEV_ID,
          recipientDkKemPriv: recipKem.privateKey,
          senderIkSigPub: senderSig.publicKey,
          kemCiphertext: wrapped.kemCiphertext,
          wrappedBoothKey: wrapped.wrappedBoothKey,
          senderSig: wrapped.senderSig,
          ...overrides,
        }),
      crypto.DecryptionError,
    );
  }

  assert.throws(
    () =>
      unwrapBoothKey({
        channelId: CH_ID,
        boothId: BOOTH_ID,
        boothEpoch: 5,
        senderDeviceId: SENDER_DEV_ID,
        recipientDeviceId: RECIP_DEV_ID,
        recipientDkKemPriv: recipKem.privateKey,
        senderIkSigPub: senderSig.publicKey,
        kemCiphertext: wrapped.kemCiphertext,
        wrappedBoothKey: Buffer.alloc(10),
        senderSig: wrapped.senderSig,
      }),
    crypto.DecryptionError,
  );
});

test("deriveBoothMek isolates MEK_booth from MEK_room, wrong case, and next epoch", () => {
  const secretN = randomBytes(32);
  const secretN1 = randomBytes(32);

  const mekRoom = crypto.deriveMek(secretN, CH_ID, 5);
  const mekBoothN = deriveBoothMek(secretN, CH_ID.toUpperCase(), ` ${BOOTH_ID} `, 5);
  const mekBoothNextSameSecret = deriveBoothMek(secretN, CH_ID, BOOTH_ID, 6);
  const mekBoothNextFreshSecret = deriveBoothMek(secretN1, CH_ID, BOOTH_ID, 6);
  const mekBoothLower = deriveBoothMek(secretN, CH_ID, BOOTH_ID.toLowerCase(), 5);

  const uniqueHex = new Set([
    mekRoom.toString("hex"),
    mekBoothN.toString("hex"),
    mekBoothNextSameSecret.toString("hex"),
    mekBoothNextFreshSecret.toString("hex"),
    mekBoothLower.toString("hex"),
  ]);
  assert.equal(uniqueHex.size, 5);

  const nonce = randomBytes(12);
  const aad = Buffer.from("sframe-booth-audio-frame", "utf8");
  const pt = Buffer.from("private booth audio", "utf8");
  const ct = crypto.aeadEncrypt(mekBoothN, nonce, pt, aad);

  assert.deepEqual(crypto.aeadDecrypt(mekBoothN, nonce, ct, aad), pt);
  for (const wrong of [mekRoom, mekBoothNextSameSecret, mekBoothNextFreshSecret, mekBoothLower]) {
    assert.throws(() => crypto.aeadDecrypt(wrong, nonce, ct, aad), crypto.DecryptionError);
  }
});

function makeMockFetch(seen: Array<{ method: string; url: string; body: unknown }>) {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const urlStr = String(input);
    const parsedUrl = new URL(urlStr);
    const method = (init?.method ?? "GET").toUpperCase();
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : null;
    seen.push({ method, url: `${parsedUrl.pathname}${parsedUrl.search}`, body });

    if (method === "POST" && parsedUrl.pathname.endsWith(`/booths/${BOOTH_ID}/enter`)) {
      return new Response(
        JSON.stringify({
          channel_id: CH_ID,
          booth_id: BOOTH_ID,
          booth_epoch: 2,
          occupant_ids: [SENDER_DEV_ID, RECIP_DEV_ID],
          key_leader_user_id: SENDER_DEV_ID,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "POST" && parsedUrl.pathname.endsWith("/booths/leave")) {
      return new Response(
        JSON.stringify({
          channel_id: CH_ID,
          left: true,
          booth_id: null,
          booth_epoch: 2,
          occupant_ids: [],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "POST" && parsedUrl.pathname.endsWith(`/booths/${BOOTH_ID}/envelopes`)) {
      return new Response(JSON.stringify({ stored: 1, booth_epoch: 2 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (method === "GET" && parsedUrl.pathname.endsWith(`/booths/${BOOTH_ID}/envelopes`)) {
      return new Response(
        JSON.stringify([
          {
            channel_id: CH_ID,
            booth_id: BOOTH_ID,
            booth_epoch: 2,
            sender_user_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            sender_device_id: SENDER_DEV_ID,
            recipient_device_id: RECIP_DEV_ID,
            kem_ciphertext: "KEM==",
            wrapped_booth_key: "KEY==",
            sender_sig: "SIG==",
          },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "PUT" && parsedUrl.pathname.endsWith("/posture")) {
      return new Response(
        JSON.stringify({ channel_id: CH_ID, posture: (body as Record<string, string>).posture }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("not found", { status: 404 });
  };
}

test("CampfireClient and CampfirePortableClient booth & posture REST + WS parity", async () => {
  const sampleEnv: BoothKeyEnvelope = {
    recipient_device_id: RECIP_DEV_ID,
    kem_ciphertext: "KEM==",
    wrapped_booth_key: "KEY==",
    sender_sig: "SIG==",
  };

  const nodeSeen: Array<{ method: string; url: string; body: unknown }> = [];
  const nodeClient = new CampfireClient("https://campfire.example", {
    accessToken: "tok_test",
    deviceId: SENDER_DEV_ID,
    fetchImpl: makeMockFetch(nodeSeen),
  });

  const portableSeen: Array<{ method: string; url: string; body: unknown }> = [];
  const portableClient = new CampfirePortableClient("https://campfire.example", {
    cryptoProvider: {} as never,
    accessToken: "tok_test",
    deviceId: SENDER_DEV_ID,
    fetchImpl: makeMockFetch(portableSeen),
  });

  for (const [label, client, seen] of [
    ["node", nodeClient, nodeSeen],
    ["portable", portableClient, portableSeen],
  ] as const) {
    const entered = await client.enterBooth(CH_ID.toUpperCase(), BOOTH_ID, {
      position: [1, 2.5, -3],
    });
    assert.equal(entered.booth_id, BOOTH_ID, label);
    assert.equal(entered.booth_epoch, 2, label);
    assert.deepEqual(entered.members, [SENDER_DEV_ID, RECIP_DEV_ID], label);
    assert.equal(entered.key_leader_user_id, SENDER_DEV_ID, label);

    const left = await client.leaveBooth(CH_ID);
    assert.equal(left.booth_id, null, label);
    assert.deepEqual(left.members, [], label);
    assert.equal(left.key_leader_user_id, null, label);

    const up = await client.uploadBoothEnvelopes(CH_ID, BOOTH_ID, 2, [sampleEnv]);
    assert.equal(up.stored, 1, label);

    const fetched = await client.getBoothEnvelopes(CH_ID, BOOTH_ID, {
      epoch: 2,
      deviceId: RECIP_DEV_ID,
    });
    assert.equal(fetched.length, 1, label);
    assert.equal(fetched[0]!.booth_id, BOOTH_ID, label);
    assert.equal(fetched[0]!.wrapped_booth_key, "KEY==", label);

    const postureRes = await client.setRoomPosture(CH_ID, "listening");
    assert.equal(postureRes.posture, "listening", label);

    await assert.rejects(() => client.setRoomPosture(CH_ID, "invalid" as never));
    await assert.rejects(() =>
      client.enterBooth(CH_ID, BOOTH_ID, { position: [1, Number.NaN, 3] }),
    );
    await assert.rejects(() => client.uploadBoothEnvelopes(CH_ID, BOOTH_ID, 0, [sampleEnv]));
    await assert.rejects(() => client.getBoothEnvelopes(CH_ID, BOOTH_ID, { epoch: 0 }));

    assert.deepEqual(seen, [
      {
        method: "POST",
        url: `/api/v1/channels/${CH_ID}/booths/${BOOTH_ID}/enter`,
        body: { position: [1, 2.5, -3] },
      },
      {
        method: "POST",
        url: `/api/v1/channels/${CH_ID}/booths/leave`,
        body: {},
      },
      {
        method: "POST",
        url: `/api/v1/channels/${CH_ID}/booths/${BOOTH_ID}/envelopes`,
        body: {
          booth_epoch: 2,
          sender_device_id: SENDER_DEV_ID,
          envelopes: [sampleEnv],
        },
      },
      {
        method: "GET",
        url: `/api/v1/channels/${CH_ID}/booths/${BOOTH_ID}/envelopes?epoch=2&device_id=${RECIP_DEV_ID}`,
        body: null,
      },
      {
        method: "PUT",
        url: `/api/v1/channels/${CH_ID}/posture`,
        body: { posture: "listening" },
      },
    ]);

    const sentFrames: unknown[] = [];
    const fakeWs = {
      readyState: WebSocket.OPEN,
      send(raw: string) {
        sentFrames.push(JSON.parse(raw));
      },
      addEventListener() {},
      close() {},
    };
    client.sendWsPosture(CH_ID.toUpperCase(), "heads_down", fakeWs as never);
    assert.deepEqual(sentFrames, [
      { type: "set_posture", channel_id: CH_ID, posture: "heads_down" },
    ]);
    assert.throws(() => client.sendWsPosture(CH_ID, "invalid" as never, fakeWs as never));
  }
});

test("parseBoothState reads server occupant_ids and key_leader_user_id with fallbacks", () => {
  const serverState = parseBoothState({
    channel_id: CH_ID,
    booth_id: BOOTH_ID,
    booth_epoch: 5,
    occupant_ids: ["user_a", "user_b"],
    members: ["stale_member"],
    key_leader_user_id: "user_a",
  });
  assert.equal(serverState.channel_id, CH_ID);
  assert.equal(serverState.booth_id, BOOTH_ID);
  assert.equal(serverState.booth_epoch, 5);
  assert.deepEqual(serverState.members, ["user_a", "user_b"]);
  assert.equal(serverState.key_leader_user_id, "user_a");

  const emptyOcc = parseBoothState(
    {
      booth_id: BOOTH_ID,
      booth_epoch: 6,
      occupant_ids: [],
      members: ["should_not_be_used"],
    },
    CH_ID,
  );
  assert.equal(emptyOcc.channel_id, CH_ID);
  assert.deepEqual(emptyOcc.members, []);
  assert.equal(emptyOcc.key_leader_user_id, null);

  for (const key of ["members", "member_ids", "user_ids"] as const) {
    const fallback = parseBoothState({
      channel_id: CH_ID,
      booth_id: BOOTH_ID,
      booth_epoch: 1,
      [key]: ["u1", "u2"],
    });
    assert.deepEqual(fallback.members, ["u1", "u2"]);
    assert.equal(fallback.key_leader_user_id, null);
  }
});
