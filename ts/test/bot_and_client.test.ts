import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";

import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  CampfireBot,
  CampfireClient,
  TofuKeyMismatchError,
  TofuPinStore,
  buildCommandEnvelope,
  buildEmbedEnvelope,
  crypto,
  encodeEnvelope,
  loadOrGenerateBotKeys,
  parseMessageEnvelope,
  validateWsUrl,
} from "../src/index.ts";
import { parseDiceExpression, register as registerDice, rollDice } from "../../examples/ts/dice_roller_bot.ts";
import {
  ReminderStore,
  parseDurationSeconds,
  register as registerReminders,
  sanitizeReminderText,
} from "../../examples/ts/reminders_bot.ts";

test("rejects query-string tokens on WebSocket URLs", () => {
  assert.equal(validateWsUrl("wss://chat.example/api/v1/ws"), "wss://chat.example/api/v1/ws");
  for (const bad of [
    "wss://chat.example/api/v1/ws?token=abc",
    "wss://chat.example/api/v1/ws?access_token=abc",
    "ws://localhost:8000/api/v1/ws?jwt=abc",
    "ws://localhost:8000/api/v1/ws?auth=abc",
  ]) {
    assert.throws(() => validateWsUrl(bad), /forbidden/i);
  }
});

test("embed envelope serialization and unknown kind fallback", () => {
  const env = buildEmbedEnvelope({
    title: "Dice",
    description: "4d6kh3+2",
    color: "#f59e0b",
    buttons: [{ custom_id: "roll_again:4d6kh3+2", label: "Roll Again", style: "primary" }],
  });
  const encoded = encodeEnvelope(env);
  const wire = JSON.parse(encoded.toString("utf8"));
  assert.deepEqual(wire.embed.buttons[0], {
    id: "roll_again:4d6kh3+2",
    label: "Roll Again",
    style: "accent",
  });
  const parsed = parseMessageEnvelope(encoded);
  assert.equal(parsed.kind, "embed");
  assert.equal(parsed.embed?.title, "Dice");
  assert.equal(parsed.buttons?.[0]?.id, "roll_again:4d6kh3+2");
  assert.equal(parsed.buttons?.[0]?.style, "accent");

  const cmdEnv = buildCommandEnvelope("roll", "2d6+3");
  const parsedCmd = parseMessageEnvelope(encodeEnvelope(cmdEnv));
  assert.equal(parsedCmd.command, "roll");
  assert.equal(parsedCmd.args, "2d6+3");

  const fallback = parseMessageEnvelope(Buffer.from('{"v":1,"kind":"future","body":"plain ok"}'));
  assert.equal(fallback.kind, "future");
  assert.equal(fallback.body, "plain ok");
});

test("TOFU pin store verifies device_self_sig and rejects key change", () => {
  const store = new TofuPinStore();
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const did = randomUUID();
  const dk = {
    user_id: randomUUID(),
    username: "alice",
    device_id: did,
    ik_sig_pub: sigKp.publicKey,
    dk_kem_pub: kemKp.publicKey,
    device_self_sig: crypto.signDeviceSelfSig(sigKp.privateKey, did, sigKp.publicKey, kemKp.publicKey),
    fingerprint_sha384: crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex"),
  };
  store.verifyDeviceKey(dk);

  const sigKp2 = crypto.sigKeygen();
  const dkChanged = {
    ...dk,
    ik_sig_pub: sigKp2.publicKey,
    device_self_sig: crypto.signDeviceSelfSig(sigKp2.privateKey, did, sigKp2.publicKey, kemKp.publicKey),
    fingerprint_sha384: crypto.sigFingerprintSha384(sigKp2.publicKey).toString("hex"),
  };
  assert.throws(() => store.verifyDeviceKey(dkChanged), TofuKeyMismatchError);
});

test("dice roller parser bounds (no eval) and reminders bounds/sanitization", () => {
  const spec = parseDiceExpression("4d6kh3+2");
  assert.equal(spec.canonical, "4d6kh3+2");
  const r = rollDice("4d6kh3+2");
  assert.equal(r.rolls.length, 4);
  assert.equal(r.kept.length, 3);
  assert.ok(r.total >= 5 && r.total <= 20);
  assert.equal(parseDiceExpression("d20").canonical, "1d20");
  for (const bad of ["0d6", "101d6", "2d1", "2d1001", "2d6kh3", "process.exit(1)"]) {
    assert.throws(() => parseDiceExpression(bad));
  }

  assert.equal(parseDurationSeconds("10s"), 10);
  assert.equal(parseDurationSeconds("30d"), 30 * 86400);
  for (const bad of ["9s", "31d", "0m", "abc"]) {
    assert.throws(() => parseDurationSeconds(bad));
  }
  assert.equal(sanitizeReminderText("  hi\x00world\n"), "hi world");
  assert.throws(() => sanitizeReminderText("a".repeat(241)));

  const rStore = new ReminderStore(20);
  const created = Array.from({ length: 20 }, (_, i) =>
    rStore.create({ userId: "u1", channelId: "c1", epoch: 1, durationSeconds: 60, text: `r${i}` }),
  );
  assert.throws(() =>
    rStore.create({ userId: "u1", channelId: "c1", epoch: 1, durationSeconds: 60, text: "overflow" }),
  );
  assert.equal(rStore.cancel(created[0].id, "u2"), false);
  assert.equal(rStore.cancel(created[0].id, "u1"), true);
});

test("CampfireBot syncs commands and dispatches E2EE /roll + /remind + buttons", async () => {
  const botSig = crypto.sigKeygen();
  const botKem = crypto.kemKeygen();
  const aliceSig = crypto.sigKeygen();
  const aliceKem = crypto.kemKeygen();
  const channelId = randomUUID();
  const botUserId = randomUUID();
  const aliceId = randomUUID();
  const aliceDev = randomUUID();
  const aliceSelfSig = crypto.signDeviceSelfSig(
    aliceSig.privateKey,
    aliceDev,
    aliceSig.publicKey,
    aliceKem.publicKey,
  );
  const aliceFp = crypto.sigFingerprintSha384(aliceSig.publicKey).toString("hex");
  const cek = randomBytes(32);

  const synced: any[] = [];
  const sent: any[] = [];
  let keyFetches = 0;

  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    if (method === "PUT" && url.pathname === "/api/v1/bots/me/commands") {
      const body = JSON.parse(String(init?.body));
      synced.push(...body.commands);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${channelId}/keys`) {
      keyFetches += 1;
      return new Response(
        JSON.stringify([
          {
            user_id: aliceId,
            username: "alice",
            device_id: aliceDev,
            ik_sig_pub: crypto.b64Encode(aliceSig.publicKey),
            dk_kem_pub: crypto.b64Encode(aliceKem.publicKey),
            device_self_sig: crypto.b64Encode(aliceSelfSig),
            fingerprint_sha384: aliceFp,
          },
        ]),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${channelId}/messages`) {
      const body = JSON.parse(String(init?.body));
      assert.equal("body" in body, false);
      assert.equal("content" in body, false);
      assert.equal("text" in body, false);
      sent.push(body);
      return new Response(JSON.stringify(body), { status: 201 });
    }
    return new Response("not found", { status: 404 });
  };

  const client = new CampfireClient("https://campfire.test", {
    botToken: "cfb_ts_test",
    userId: botUserId,
    sigKeypair: botSig,
    kemKeypair: botKem,
    fetchImpl: mockFetch,
  });
  client.setChannelCek(channelId, 1, cek);

  const bot = new CampfireBot(client);
  registerDice(bot);
  const store = registerReminders(bot);

  assert.equal(await bot.syncCommands(), true);
  assert.deepEqual(
    new Set(synced.map((c) => c.name)),
    new Set(["roll", "remind", "reminders"]),
  );
  for (const c of synced) {
    assert.equal("options" in c, false);
    assert.equal(typeof c.args_schema, "object");
    assert.ok(Array.isArray(c.args_schema.options));
  }

  const msgId = randomUUID();
  const enc = crypto.encryptMessage({
    cek,
    channelId,
    objUuid: msgId,
    authorId: aliceId,
    epoch: 1,
    plaintext: Buffer.from('{"v":1,"kind":"command","command":"roll","body":"/roll 3d6+1"}'),
  });
  const sig = crypto.signMessage(aliceSig.privateKey, enc.aad, enc.nonce, enc.ciphertext);
  await bot.handleEvent({
    type: "message_created",
    payload: {
      id: msgId,
      channel_id: channelId,
      author_id: aliceId,
      sender_device_id: aliceDev,
      epoch: 1,
      nonce: crypto.b64Encode(enc.nonce),
      ciphertext: crypto.b64Encode(enc.ciphertext),
      sender_sig: crypto.b64Encode(sig),
    },
  });
  assert.equal(keyFetches, 1);
  assert.equal(sent.length, 1);

  // Forged message from unknown device must be dropped without spamming /keys
  const evilSig = crypto.sigKeygen();
  const forgedId = randomUUID();
  const forgedEnc = crypto.encryptMessage({
    cek,
    channelId,
    objUuid: forgedId,
    authorId: aliceId,
    epoch: 1,
    plaintext: Buffer.from('{"v":1,"kind":"text","body":"/roll 1d20"}'),
  });
  const forgedSignature = crypto.signMessage(
    evilSig.privateKey,
    forgedEnc.aad,
    forgedEnc.nonce,
    forgedEnc.ciphertext,
  );
  await bot.handleEvent({
    type: "message_created",
    payload: {
      id: forgedId,
      channel_id: channelId,
      author_id: aliceId,
      sender_device_id: randomUUID(),
      epoch: 1,
      nonce: crypto.b64Encode(forgedEnc.nonce),
      ciphertext: crypto.b64Encode(forgedEnc.ciphertext),
      sender_sig: crypto.b64Encode(forgedSignature),
    },
  });
  assert.equal(keyFetches, 1);
  assert.equal(sent.length, 1);

  const reply = sent[0];
  const replyAad = crypto.buildMessageAad(channelId, reply.id, botUserId, 1, reply.reply_to_id);
  const replyNonce = crypto.b64Decode(reply.nonce);
  const replyCt = crypto.b64Decode(reply.ciphertext);
  const replySig = crypto.b64Decode(reply.sender_sig);
  assert.equal(crypto.verifyMessageSig(botSig.publicKey, replyAad, replyNonce, replyCt, replySig), true);
  const parsed = parseMessageEnvelope(
    crypto.decryptMessage({
      cek,
      channelId,
      objUuid: reply.id,
      authorId: botUserId,
      epoch: 1,
      nonce: replyNonce,
      ciphertext: replyCt,
      replyToId: reply.reply_to_id,
    }),
  );
  assert.equal(parsed.kind, "embed");
  assert.equal(parsed.embed?.buttons?.[0]?.id, "roll_again:3d6+1");
  assert.equal(parsed.embed?.buttons?.[0]?.style, "accent");

  // Dispatch E2EE kind=="interactive" reply
  const interId = randomUUID();
  const interEnc = crypto.encryptMessage({
    cek,
    channelId,
    objUuid: interId,
    authorId: aliceId,
    epoch: 1,
    plaintext: Buffer.from(
      JSON.stringify({
        v: 1,
        kind: "interactive",
        body: "Roll Again",
        interaction: {
          action_id: "roll_again:3d6+1",
          target_message_id: reply.id,
        },
      }),
    ),
  });
  const interSig = crypto.signMessage(
    aliceSig.privateKey,
    interEnc.aad,
    interEnc.nonce,
    interEnc.ciphertext,
  );
  await bot.handleEvent({
    type: "message_created",
    payload: {
      id: interId,
      channel_id: channelId,
      author_id: aliceId,
      sender_device_id: aliceDev,
      epoch: 1,
      nonce: crypto.b64Encode(interEnc.nonce),
      ciphertext: crypto.b64Encode(interEnc.ciphertext),
      sender_sig: crypto.b64Encode(interSig),
    },
  });
  assert.equal(sent.length, 2);

  await bot.handleEvent({
    type: "bot_command",
    payload: {
      command: "remind",
      channel_id: channelId,
      user_id: aliceId,
      epoch: 1,
      args: { duration: "1h", text: "Test alert" },
    },
  });
  const active = store.listForUser(aliceId);
  assert.equal(active.length, 1);
  assert.equal(active[0].id.length, 36);
  await bot.handleEvent({
    type: "bot_interaction",
    payload: {
      interaction_id: "i1",
      custom_id: `cancel_reminder:${active[0].id}`,
      channel_id: channelId,
      user_id: aliceId,
      epoch: 1,
    },
  });
  assert.equal(store.listForUser(aliceId).length, 0);
});

test("loadOrGenerateBotKeys writes 0600 file and fetchAndUnwrapEnvelopes refuses unverified sender", async () => {
  const dir = mkdtempSync(join(tmpdir(), "campfire-sdk-"));
  try {
    const keyFile = join(dir, "bot_keys.json");
    const devId = randomUUID();
    const keys = loadOrGenerateBotKeys(keyFile, devId);
    assert.equal(existsSync(keyFile), true);
    if (process.platform !== "win32") {
      assert.equal(statSync(keyFile).mode & 0o777, 0o600);
    }
    const reloaded = loadOrGenerateBotKeys(keyFile);
    assert.equal(reloaded.deviceId, devId);
    assert.deepEqual(reloaded.sigKeypair.publicKey, keys.sigKeypair.publicKey);
    assert.deepEqual(reloaded.kemKeypair.publicKey, keys.kemKeypair.publicKey);

    const channelId = randomUUID();
    const senderSig = crypto.sigKeygen();
    const senderDev = randomUUID();
    const wrapped = crypto.wrapCekEnvelope({
      cek: randomBytes(32),
      channelId,
      epoch: 1,
      senderDeviceId: senderDev,
      recipientDeviceId: devId,
      recipientDkKemPub: keys.kemKeypair.publicKey,
      senderIkSigPriv: senderSig.privateKey,
    });
    const client = new CampfireClient("https://campfire.test", {
      botToken: "cfb_tok",
      deviceId: devId,
      sigKeypair: keys.sigKeypair,
      kemKeypair: keys.kemKeypair,
      fetchImpl: async (input) => {
        const url = new URL(String(input));
        if (url.pathname === `/api/v1/channels/${channelId}/envelopes/me`) {
          return new Response(
            JSON.stringify([
              {
                channel_id: channelId,
                epoch: 1,
                sender_user_id: randomUUID(),
                sender_device_id: senderDev,
                sender_ik_sig_pub: crypto.b64Encode(senderSig.publicKey),
                recipient_device_id: devId,
                kem_ciphertext: crypto.b64Encode(wrapped.kemCiphertext),
                wrapped_cek: crypto.b64Encode(wrapped.wrappedCek),
                sender_sig: crypto.b64Encode(wrapped.senderSig),
              },
            ]),
            { status: 200 },
          );
        }
        if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        if (url.pathname === "/api/v1/users/me") {
          return new Response(JSON.stringify({ id: "bot-1", is_bot: true }), { status: 200 });
        }
        return new Response("nf", { status: 404 });
      },
    });
    await client.getMe();
    assert.equal(client.userId, "bot-1");
    await assert.rejects(() => client.fetchAndUnwrapEnvelopes(channelId), TofuKeyMismatchError);
    assert.equal(client.tofu.get(`device:${senderDev.toLowerCase()}`), undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
