import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

import {
  CampfireClient,
  CampfirePortableClient,
  SPARK_NOTE_AAD_PREFIX,
  SPARK_SIG_DOMAIN,
  buildSparkNoteAad,
  createNodeCryptoProvider,
  crypto,
  decryptSparkNote,
  encryptSparkNote,
} from "../src/index.ts";
import { b64Encode } from "../src/bytes.ts";

test("spark note constants and canonical AAD validation", () => {
  assert.deepEqual(SPARK_NOTE_AAD_PREFIX, Buffer.from("campfire-spark-note-v1|", "utf8"));
  assert.deepEqual(SPARK_SIG_DOMAIN, Buffer.from("campfire-spark-sig-v1|", "utf8"));
  assert.deepEqual(crypto.SPARK_NOTE_AAD_PREFIX, SPARK_NOTE_AAD_PREFIX);
  assert.deepEqual(crypto.SPARK_SIG_DOMAIN, SPARK_SIG_DOMAIN);

  const ch = "11111111-1111-4111-8111-111111111111";
  const sid = "22222222-2222-4222-8222-222222222222";
  const uid = "33333333-3333-4333-8333-333333333333";

  const aad = buildSparkNoteAad(ch.toUpperCase(), sid.toUpperCase(), uid.toUpperCase(), 7);
  assert.deepEqual(aad, Buffer.from(`campfire-spark-note-v1|${ch}|${sid}|${uid}|7`, "utf8"));

  assert.throws(() => buildSparkNoteAad(ch, sid, uid, 0));
  assert.throws(() => buildSparkNoteAad(ch, sid, uid, -2));
  assert.throws(() => buildSparkNoteAad(ch, sid, uid, 1.5));

  for (const bad of ["", "a|b"]) {
    assert.throws(() => buildSparkNoteAad(bad, sid, uid, 1));
    assert.throws(() => buildSparkNoteAad(ch, bad, uid, 1));
    assert.throws(() => buildSparkNoteAad(ch, sid, bad, 1));
  }
});

test("spark note E2EE round-trip, wire contract, and tamper rejection", () => {
  const sigKp = crypto.sigKeygen();
  const otherKp = crypto.sigKeygen();
  const cek = randomBytes(32);
  const nonce = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  const ch = "11111111-1111-4111-8111-111111111111";
  const sid = "22222222-2222-4222-8222-222222222222";
  const uid = "33333333-3333-4333-8333-333333333333";
  const note = "Down to hang in ~20m 🔥☕";

  const enc = encryptSparkNote({
    cek,
    channelId: ch.toUpperCase(),
    sparkId: sid.toUpperCase(),
    userId: uid.toUpperCase(),
    epoch: 3,
    noteText: note,
    senderIkSigPriv: sigKp.privateKey,
    nonce,
  });

  assert.deepEqual(enc.nonce, nonce);
  assert.deepEqual(enc.aad, Buffer.from(`campfire-spark-note-v1|${ch}|${sid}|${uid}|3`, "utf8"));
  assert.equal(enc.senderSig.length, crypto.HYBRID_SIG_LEN);

  // Confirm raw primitive wire layout
  const kObj = crypto.deriveObjectKey(cek, nonce, sid);
  const rawPt = crypto.aeadDecrypt(kObj, nonce, enc.ciphertext, enc.aad);
  assert.deepEqual(rawPt, Buffer.from(JSON.stringify({ v: 1, note }), "utf8"));
  assert.equal(
    crypto.sigVerify(
      sigKp.publicKey,
      Buffer.concat([enc.aad, Buffer.from("|", "ascii"), enc.nonce, enc.ciphertext]),
      enc.senderSig,
      SPARK_SIG_DOMAIN,
    ),
    true,
  );

  const decrypted = decryptSparkNote({
    cek,
    channelId: ch,
    sparkId: sid.toUpperCase(),
    userId: uid,
    epoch: 3,
    nonce: enc.nonce,
    ciphertext: enc.ciphertext,
    senderSig: enc.senderSig,
    senderIkSigPub: sigKp.publicKey,
  });
  assert.equal(decrypted, note);

  // Empty note string round-trip
  const encEmpty = encryptSparkNote({
    cek,
    channelId: ch,
    sparkId: sid,
    userId: uid,
    epoch: 1,
    noteText: "",
    senderIkSigPriv: sigKp.privateKey,
  });
  assert.equal(
    decryptSparkNote({
      cek,
      channelId: ch,
      sparkId: sid,
      userId: uid,
      epoch: 1,
      nonce: encEmpty.nonce,
      ciphertext: encEmpty.ciphertext,
      senderSig: encEmpty.senderSig,
      senderIkSigPub: sigKp.publicKey,
    }),
    "",
  );

  // Tamper signature
  const badSig = Buffer.from(enc.senderSig);
  badSig[badSig.length - 1] ^= 0x01;
  assert.throws(
    () =>
      decryptSparkNote({
        cek,
        channelId: ch,
        sparkId: sid,
        userId: uid,
        epoch: 3,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        senderSig: badSig,
        senderIkSigPub: sigKp.publicKey,
      }),
    /sender_sig/,
  );

  // Tamper ciphertext (rejected at signature check before AEAD decrypt)
  const badCt = Buffer.from(enc.ciphertext);
  badCt[0] ^= 0x80;
  assert.throws(
    () =>
      decryptSparkNote({
        cek,
        channelId: ch,
        sparkId: sid,
        userId: uid,
        epoch: 3,
        nonce: enc.nonce,
        ciphertext: badCt,
        senderSig: enc.senderSig,
        senderIkSigPub: sigKp.publicKey,
      }),
    /sender_sig/,
  );

  // Wrong signer pubkey
  assert.throws(
    () =>
      decryptSparkNote({
        cek,
        channelId: ch,
        sparkId: sid,
        userId: uid,
        epoch: 3,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        senderSig: enc.senderSig,
        senderIkSigPub: otherKp.publicKey,
      }),
    /sender_sig/,
  );

  // Wrong epoch (AAD mismatch caught by signature verification)
  assert.throws(
    () =>
      decryptSparkNote({
        cek,
        channelId: ch,
        sparkId: sid,
        userId: uid,
        epoch: 4,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        senderSig: enc.senderSig,
        senderIkSigPub: sigKp.publicKey,
      }),
    /sender_sig/,
  );

  // Wrong CEK fails GCM decrypt
  assert.throws(() =>
    decryptSparkNote({
      cek: randomBytes(32),
      channelId: ch,
      sparkId: sid,
      userId: uid,
      epoch: 3,
      nonce: enc.nonce,
      ciphertext: enc.ciphertext,
      senderSig: enc.senderSig,
      senderIkSigPub: sigKp.publicKey,
    }),
  );

  // Signed invalid schema {"v":2,"note":"nope"} fails closed
  const aad = buildSparkNoteAad(ch, sid, uid, 3);
  const badPtCt = crypto.aeadEncrypt(kObj, nonce, Buffer.from('{"v":2,"note":"nope"}', "utf8"), aad);
  const badPtSig = crypto.sigSign(
    sigKp.privateKey,
    Buffer.concat([aad, Buffer.from("|", "ascii"), nonce, badPtCt]),
    SPARK_SIG_DOMAIN,
  );
  assert.throws(
    () =>
      decryptSparkNote({
        cek,
        channelId: ch,
        sparkId: sid,
        userId: uid,
        epoch: 3,
        nonce,
        ciphertext: badPtCt,
        senderSig: badPtSig,
        senderIkSigPub: sigKp.publicKey,
      }),
    /v=1/,
  );

  // Length rejections
  assert.throws(() =>
    decryptSparkNote({
      cek,
      channelId: ch,
      sparkId: sid,
      userId: uid,
      epoch: 3,
      nonce: Buffer.from("short"),
      ciphertext: enc.ciphertext,
      senderSig: enc.senderSig,
      senderIkSigPub: sigKp.publicKey,
    }),
  );
  assert.throws(() =>
    decryptSparkNote({
      cek,
      channelId: ch,
      sparkId: sid,
      userId: uid,
      epoch: 3,
      nonce: enc.nonce,
      ciphertext: Buffer.from("tiny"),
      senderSig: enc.senderSig,
      senderIkSigPub: sigKp.publicKey,
    }),
  );
});

function createMockHearthPushFetch(seen) {
  const chId = "11111111-1111-4111-8111-111111111111";
  const sparkId = "22222222-2222-4222-8222-222222222222";
  const userId = "33333333-3333-4333-8333-333333333333";
  const devId = "44444444-4444-4444-8444-444444444444";
  const subId = "sub/with spaces";

  const sparkRow = {
    spark_id: sparkId,
    user_id: userId,
    channel_id: chId,
    sender_device_id: devId,
    epoch: 4,
    note_nonce: b64Encode(new Uint8Array(12).fill(1)),
    note_ciphertext: b64Encode(new Uint8Array(24).fill(2)),
    sender_sig: b64Encode(new Uint8Array(32).fill(3)),
    expires_at: "2026-12-27T20:20:00Z",
    created_at: "2026-12-27T20:00:00Z",
  };
  const prefsRow = {
    push_enabled: true,
    sparks_enabled: true,
    campfire_lit_enabled: false,
    quiet_hours_start: "22:00",
    quiet_hours_end: "07:30",
    timezone: "America/New_York",
    updated_at: "2026-12-27T20:00:00Z",
  };
  const subRow = {
    subscription_id: subId,
    endpoint: "https://push.example/wp/abc",
    transport: "webpush",
    device_id: devId,
    created_at: "2026-12-27T20:00:00Z",
    last_used_at: null,
  };

  return {
    chId,
    sparkId,
    devId,
    subId,
    sparkRow,
    subRow,
    fetchImpl: async (input, init = {}) => {
      const url = new URL(typeof input === "string" ? input : input.url);
      const method = String(init.method ?? "GET").toUpperCase();
      const body = init.body ? JSON.parse(String(init.body)) : null;
      seen.push({ method, path: url.pathname, body });

      if (method === "GET" && url.pathname === "/api/v1/hearth/status") {
        return new Response(
          JSON.stringify({
            sparks: [sparkRow],
            lit_channels: [
              {
                channel_id: chId,
                spark_count: 2,
                participant_count: 3,
                is_lit: true,
                ember_warmth: 0.85,
                lit_since: "2026-12-27T19:50:00Z",
              },
            ],
            lit_threshold: 2,
            my_spark: sparkRow,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (method === "POST" && url.pathname === "/api/v1/hearth/sparks") {
        return new Response(JSON.stringify(sparkRow), {
          status: 201,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "DELETE" && url.pathname === "/api/v1/hearth/sparks/me") {
        return new Response(null, { status: 204 });
      }
      if (method === "GET" && url.pathname === "/api/v1/push/vapid-public-key") {
        return new Response(JSON.stringify({ vapid_public_key: "BEl62iUYgUivxIkv69yViEuiBI" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "GET" && url.pathname === "/api/v1/notifications/preferences") {
        return new Response(JSON.stringify(prefsRow), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "PATCH" && url.pathname === "/api/v1/notifications/preferences") {
        return new Response(JSON.stringify({ ...prefsRow, ...(body ?? {}) }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "GET" && url.pathname === "/api/v1/push/subscriptions") {
        return new Response(JSON.stringify([subRow]), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "POST" && url.pathname === "/api/v1/push/subscriptions") {
        return new Response(JSON.stringify({ ...subRow, ...(body ?? {}) }), {
          status: 201,
          headers: { "content-type": "application/json" },
        });
      }
      if (method === "DELETE" && url.pathname.startsWith("/api/v1/push/subscriptions/")) {
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify({ detail: `unhandled ${method} ${url.pathname}` }), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    },
  };
}

async function exerciseHearthAndPushClient(client, ctx, seen) {
  const status = await client.getHearthStatus();
  assert.equal(status.lit_threshold, 2);
  assert.deepEqual(status.my_spark, ctx.sparkRow);
  assert.equal(status.lit_channels.length, 1);
  assert.equal(status.lit_channels[0].is_lit, true);
  assert.equal(status.lit_channels[0].ember_warmth, 0.85);

  const noteNonce = b64Encode(new Uint8Array(12).fill(1));
  const noteCiphertext = b64Encode(new Uint8Array(24).fill(2));
  const senderSig = b64Encode(new Uint8Array(32).fill(3));

  const spark = await client.lightSpark(ctx.chId, {
    ttlMinutes: 30,
    sparkId: ctx.sparkId,
    epoch: 4,
    noteNonce,
    noteCiphertext,
    senderSig,
  });
  assert.equal(spark.spark_id, ctx.sparkId);
  assert.deepEqual(seen.at(-1), {
    method: "POST",
    path: "/api/v1/hearth/sparks",
    body: {
      channel_id: ctx.chId,
      ttl_minutes: 30,
      spark_id: ctx.sparkId,
      epoch: 4,
      note_nonce: noteNonce,
      note_ciphertext: noteCiphertext,
      sender_sig: senderSig,
      sender_device_id: ctx.devId,
    },
  });

  await client.lightSpark(ctx.chId);
  assert.deepEqual(seen.at(-1), {
    method: "POST",
    path: "/api/v1/hearth/sparks",
    body: { channel_id: ctx.chId, ttl_minutes: 20 },
  });

  await assert.rejects(() => client.lightSpark(ctx.chId, { noteNonce }), /together/);
  await assert.rejects(
    () => client.lightSpark(ctx.chId, { epoch: 1, noteNonce: "a", noteCiphertext: "b", senderSig: "c" }),
    /sparkId/,
  );
  await assert.rejects(
    () =>
      client.lightSpark(ctx.chId, {
        sparkId: ctx.sparkId,
        noteNonce: "a",
        noteCiphertext: "b",
        senderSig: "c",
      }),
    /epoch/,
  );

  await client.extinguishSpark();
  assert.deepEqual(seen.at(-1), { method: "DELETE", path: "/api/v1/hearth/sparks/me", body: null });

  const vapid = await client.getVapidPublicKey();
  assert.equal(vapid, "BEl62iUYgUivxIkv69yViEuiBI");

  const prefs = await client.getNotificationPreferences();
  assert.equal(prefs.push_enabled, true);
  assert.equal(prefs.campfire_lit_enabled, false);

  const updated = await client.updateNotificationPreferences({
    campfireLitEnabled: true,
    quietHoursStart: null,
  });
  assert.equal(updated.campfire_lit_enabled, true);
  assert.equal(updated.quiet_hours_start, null);
  assert.deepEqual(seen.at(-1), {
    method: "PATCH",
    path: "/api/v1/notifications/preferences",
    body: { campfire_lit_enabled: true, quiet_hours_start: null },
  });

  const subs = await client.listPushSubscriptions();
  assert.deepEqual(subs, [ctx.subRow]);

  const wp = await client.registerPushSubscription("https://push.example/wp/abc", {
    transport: "webpush",
    p256dh: "p256dh-key",
    auth: "auth-secret",
  });
  assert.equal(wp.transport, "webpush");
  assert.deepEqual(seen.at(-1), {
    method: "POST",
    path: "/api/v1/push/subscriptions",
    body: {
      endpoint: "https://push.example/wp/abc",
      transport: "webpush",
      p256dh: "p256dh-key",
      auth: "auth-secret",
      device_id: ctx.devId,
    },
  });

  const up = await client.registerPushSubscription("https://ntfy.example/up/xyz", {
    transport: "unifiedpush",
  });
  assert.equal(up.transport, "unifiedpush");
  assert.deepEqual(seen.at(-1), {
    method: "POST",
    path: "/api/v1/push/subscriptions",
    body: {
      endpoint: "https://ntfy.example/up/xyz",
      transport: "unifiedpush",
      device_id: ctx.devId,
    },
  });

  await assert.rejects(() => client.registerPushSubscription("https://push.example/wp/missing"), /p256dh/);
  await assert.rejects(
    () => client.registerPushSubscription("https://push.example/x", { transport: "fcm" }),
    /transport/,
  );
  await assert.rejects(() => client.registerPushSubscription("   "), /endpoint/);

  await client.deletePushSubscription(ctx.subId);
  assert.deepEqual(seen.at(-1), {
    method: "DELETE",
    path: "/api/v1/push/subscriptions/sub%2Fwith%20spaces",
    body: null,
  });
}

test("CampfireClient hearth and push REST methods", async () => {
  const seen = [];
  const ctx = createMockHearthPushFetch(seen);
  const client = new CampfireClient("https://fam.example", {
    accessToken: "jwt-token",
    deviceId: ctx.devId,
    fetchImpl: ctx.fetchImpl,
  });
  await exerciseHearthAndPushClient(client, ctx, seen);
});

test("CampfirePortableClient hearth and push REST methods", async () => {
  const seen = [];
  const ctx = createMockHearthPushFetch(seen);
  const client = new CampfirePortableClient("https://fam.example", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "jwt-token",
    deviceId: ctx.devId,
    fetchImpl: ctx.fetchImpl,
  });
  await exerciseHearthAndPushClient(client, ctx, seen);
});
