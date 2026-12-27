import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  CEK_ENVELOPE_UPLOAD_BATCH_SIZE,
  CampfireBot,
  CampfireClient,
  CampfireClientError,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_WS_FRAME_BYTES,
  TofuKeyMismatchError,
  TofuPinStore,
  crypto,
  type DeviceKey,
  type ServerInfo,
} from "../src/index.ts";

function makeDeviceRow(
  sigKp: crypto.HybridSigKeypair,
  kemKp: crypto.HybridKemKeypair,
  opts: { deviceId?: string; userId?: string } = {},
) {
  const deviceId = opts.deviceId ?? randomUUID();
  const userId = opts.userId ?? randomUUID();
  const selfSig = crypto.signDeviceSelfSig(sigKp.privateKey, deviceId, sigKp.publicKey, kemKp.publicKey);
  return {
    user_id: userId,
    username: "peer",
    device_id: deviceId,
    ik_sig_pub: crypto.b64Encode(sigKp.publicKey),
    dk_kem_pub: crypto.b64Encode(kemKp.publicKey),
    device_self_sig: crypto.b64Encode(selfSig),
    fingerprint_sha384: crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex"),
  };
}

function makeDeviceKey(sigKp: crypto.HybridSigKeypair, kemKp: crypto.HybridKemKeypair): DeviceKey {
  const deviceId = randomUUID();
  return {
    user_id: randomUUID(),
    username: "peer",
    device_id: deviceId,
    ik_sig_pub: sigKp.publicKey,
    dk_kem_pub: kemKp.publicKey,
    device_self_sig: crypto.signDeviceSelfSig(
      sigKp.privateKey,
      deviceId,
      sigKp.publicKey,
      kemKp.publicKey,
    ),
    fingerprint_sha384: crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex"),
  };
}

test("CampfireBot handles cek_envelope_available + alias with since_epoch = max_cached + 1", async () => {
  const botSig = crypto.sigKeygen();
  const botKem = crypto.kemKeygen();
  const senderSig = crypto.sigKeygen();
  const senderKem = crypto.kemKeygen();
  const senderDev = randomUUID();
  const botDev = randomUUID();
  const channelId = randomUUID();
  const cek2 = randomBytes(32);
  const cek3 = randomBytes(32);
  const cek4 = randomBytes(32);
  const senderSelfSig = crypto.signDeviceSelfSig(
    senderSig.privateKey,
    senderDev,
    senderSig.publicKey,
    senderKem.publicKey,
  );
  const seenSince: number[] = [];

  const envFor = (epoch: number, cek: Buffer) => {
    const wrapped = crypto.wrapCekEnvelope({
      cek,
      channelId,
      epoch,
      senderDeviceId: senderDev,
      recipientDeviceId: botDev,
      recipientDkKemPub: botKem.publicKey,
      senderIkSigPriv: senderSig.privateKey,
    });
    return {
      channel_id: channelId,
      epoch,
      sender_user_id: randomUUID(),
      sender_device_id: senderDev,
      sender_ik_sig_pub: crypto.b64Encode(senderSig.publicKey),
      sender_dk_kem_pub: crypto.b64Encode(senderKem.publicKey),
      sender_device_self_sig: crypto.b64Encode(senderSelfSig),
      recipient_device_id: botDev,
      kem_ciphertext: crypto.b64Encode(wrapped.kemCiphertext),
      wrapped_cek: crypto.b64Encode(wrapped.wrappedCek),
      sender_sig: crypto.b64Encode(wrapped.senderSig),
    };
  };

  const client = new CampfireClient("https://campfire.test", {
    botToken: "cfb_tok",
    deviceId: botDev,
    sigKeypair: botSig,
    kemKeypair: botKem,
    fetchImpl: async (input) => {
      const url = new URL(String(input));
      if (url.pathname === `/api/v1/channels/${channelId}/envelopes/me`) {
        const since = Number(url.searchParams.get("since_epoch"));
        seenSince.push(since);
        if (since === 3) return new Response(JSON.stringify([envFor(3, cek3)]), { status: 200 });
        if (since === 4) return new Response(JSON.stringify([envFor(4, cek4)]), { status: 200 });
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response("nf", { status: 404 });
    },
  });
  const bot = new CampfireBot(client);
  client.setChannelCek(channelId, 2, cek2);

  await bot.handleEvent({
    type: "cek_envelope_available",
    payload: { channel_id: channelId, epoch: 3 },
  });
  assert.deepEqual(seenSince, [3]);
  assert.deepEqual(client.getChannelCek(channelId, 3), cek3);

  await bot.handleEvent({
    type: "cek_envelope_created",
    payload: { channel_id: channelId, epoch: 4 },
  });
  assert.deepEqual(seenSince, [3, 4]);
  assert.deepEqual(client.getChannelCek(channelId, 4), cek4);

  // Cache miss on epoch 5 -> since_epoch = max_cached + 1 (5)
  const msgId = randomUUID();
  const enc = crypto.encryptMessage({
    cek: randomBytes(32),
    channelId,
    objUuid: msgId,
    authorId: randomUUID(),
    epoch: 5,
    plaintext: Buffer.from('{"v":1,"kind":"text","body":"future"}'),
  });
  await assert.rejects(() =>
    client.decryptMessagePayload({
      id: msgId,
      channel_id: channelId,
      author_id: randomUUID(),
      sender_device_id: senderDev,
      epoch: 5,
      nonce: crypto.b64Encode(enc.nonce),
      ciphertext: crypto.b64Encode(enc.ciphertext),
      sender_sig: "",
    }),
  );
  assert.deepEqual(seenSince, [3, 4, 5]);
});

test("wrapAndUploadCek chunks <=200, honors 429 Retry-After, verifies once, and batches TOFU flush", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cf-p91-"));
  const origSetTimeout = globalThis.setTimeout;
  const delays: number[] = [];
  globalThis.setTimeout = ((fn: (...args: any[]) => void, ms?: number, ...args: any[]) => {
    delays.push(ms ?? 0);
    return origSetTimeout(() => fn(...args), 0);
  }) as typeof setTimeout;

  try {
    const botSig = crypto.sigKeygen();
    const botKem = crypto.kemKeygen();
    const peerSig = crypto.sigKeygen();
    const peerKem = crypto.kemKeygen();
    const channelId = randomUUID();
    const rows = Array.from({ length: 250 }, () => makeDeviceRow(peerSig, peerKem));
    const batchSizes: number[] = [];
    let postAttempts = 0;

    const tofu = new TofuPinStore(join(dir, "tofu.json"));
    let verifyCalls = 0;
    const origVerify = tofu.verifyDeviceKey.bind(tofu);
    tofu.verifyDeviceKey = (dk: DeviceKey) => {
      verifyCalls += 1;
      origVerify(dk);
    };
    let saveCalls = 0;
    const origSave = (tofu as any).save.bind(tofu);
    (tofu as any).save = () => {
      saveCalls += 1;
      origSave();
    };

    const client = new CampfireClient("https://campfire.test", {
      botToken: "cfb_tok",
      sigKeypair: botSig,
      kemKeypair: botKem,
      tofuStore: tofu,
      fetchImpl: async (input, init) => {
        const url = new URL(String(input));
        if (init?.method === "GET" && url.pathname === `/api/v1/channels/${channelId}/keys`) {
          return new Response(JSON.stringify(rows), { status: 200 });
        }
        if (init?.method === "POST" && url.pathname === `/api/v1/channels/${channelId}/envelopes`) {
          postAttempts += 1;
          if (postAttempts === 1) {
            return new Response(null, { status: 429, headers: { "Retry-After": "1.5" } });
          }
          if (postAttempts === 2) {
            return new Response(null, { status: 429, headers: { "Retry-After": "invalid" } });
          }
          if (postAttempts === 3) {
            return new Response(null, { status: 429, headers: { "Retry-After": "9999" } });
          }
          const body = JSON.parse(String(init.body));
          batchSizes.push(body.envelopes.length);
          return new Response(JSON.stringify({ stored_count: body.envelopes.length }), {
            status: 201,
          });
        }
        return new Response("nf", { status: 404 });
      },
    });

    await client.wrapAndUploadCek(channelId, 1);

    assert.equal(CEK_ENVELOPE_UPLOAD_BATCH_SIZE, 200);
    assert.deepEqual(batchSizes, [200, 50]);
    assert.equal(verifyCalls, 250);
    assert.equal(saveCalls, 1);
    assert.deepEqual(delays, [1500, 1000, 30_000]);

    // Also verify recipients option path verifies once and flushes once
    verifyCalls = 0;
    saveCalls = 0;
    batchSizes.length = 0;
    const recipients = Array.from({ length: 4 }, () => makeDeviceKey(peerSig, peerKem));
    await client.wrapAndUploadCek(channelId, 2, undefined, { recipients });
    assert.equal(verifyCalls, 4);
    assert.equal(saveCalls, 1);
    assert.deepEqual(batchSizes, [4]);
  } finally {
    globalThis.setTimeout = origSetTimeout;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("decryptMessagePayload fails closed on invalid or missing PQ signature", async () => {
  const aliceSig = crypto.sigKeygen();
  const aliceKem = crypto.kemKeygen();
  const evilSig = crypto.sigKeygen();
  const channelId = randomUUID();
  const aliceId = randomUUID();
  const aliceDev = randomUUID();
  const aliceRow = makeDeviceRow(aliceSig, aliceKem, { deviceId: aliceDev, userId: aliceId });
  const cek = randomBytes(32);

  const msgId = randomUUID();
  const enc = crypto.encryptMessage({
    cek,
    channelId,
    objUuid: msgId,
    authorId: aliceId,
    epoch: 1,
    plaintext: Buffer.from('{"v":1,"kind":"text","body":"secret"}'),
  });
  const badSig = crypto.signMessage(evilSig.privateKey, enc.aad, enc.nonce, enc.ciphertext);
  const goodSig = crypto.signMessage(aliceSig.privateKey, enc.aad, enc.nonce, enc.ciphertext);

  const client = new CampfireClient("https://campfire.test", {
    botToken: "cfb_tok",
    fetchImpl: async (input) => {
      const url = new URL(String(input));
      if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
        return new Response(JSON.stringify([aliceRow]), { status: 200 });
      }
      return new Response("nf", { status: 404 });
    },
  });
  client.setChannelCek(channelId, 1, cek);

  const base = {
    id: msgId,
    channel_id: channelId,
    author_id: aliceId,
    sender_device_id: aliceDev,
    epoch: 1,
    nonce: crypto.b64Encode(enc.nonce),
    ciphertext: crypto.b64Encode(enc.ciphertext),
  };

  // Corrupted ciphertext wouldn't even be reached if sig check fails first!
  const badCt = Buffer.from("not-valid-gcm");
  await assert.rejects(
    () =>
      client.decryptMessagePayload({
        ...base,
        ciphertext: crypto.b64Encode(badCt),
        sender_sig: crypto.b64Encode(badSig),
      }),
    (err: unknown) =>
      err instanceof crypto.CampfireCryptoError && !(err instanceof crypto.DecryptionError),
  );
  await assert.rejects(
    () => client.decryptMessagePayload({ ...base, sender_sig: "" }),
    crypto.CampfireCryptoError,
  );
  await assert.rejects(() => client.decryptMessagePayload(base), crypto.CampfireCryptoError);

  const optOut = await client.decryptMessagePayload(
    { ...base, sender_sig: crypto.b64Encode(badSig) },
    { requireValidSignature: false },
  );
  assert.equal(optOut.signature_valid, false);
  assert.equal(optOut.envelope.body, "secret");

  const ok = await client.decryptMessagePayload({
    ...base,
    sender_sig: crypto.b64Encode(goodSig),
  });
  assert.equal(ok.signature_valid, true);
  assert.equal(ok.envelope.body, "secret");
});

test("decryptMessagePayload wraps malformed base64 sender_sig in CampfireCryptoError", async () => {
  const aliceSig = crypto.sigKeygen();
  const aliceKem = crypto.kemKeygen();
  const channelId = randomUUID();
  const aliceId = randomUUID();
  const aliceDev = randomUUID();
  const aliceRow = makeDeviceRow(aliceSig, aliceKem, { deviceId: aliceDev, userId: aliceId });
  const cek = randomBytes(32);

  const msgId = randomUUID();
  const enc = crypto.encryptMessage({
    cek,
    channelId,
    objUuid: msgId,
    authorId: aliceId,
    epoch: 1,
    plaintext: Buffer.from('{"v":1,"kind":"text","body":"secret"}'),
  });

  const client = new CampfireClient("https://campfire.test", {
    botToken: "cfb_tok",
    fetchImpl: async (input) => {
      const url = new URL(String(input));
      if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
        return new Response(JSON.stringify([aliceRow]), { status: 200 });
      }
      return new Response("nf", { status: 404 });
    },
  });
  client.setChannelCek(channelId, 1, cek);

  const malformed = {
    id: msgId,
    channel_id: channelId,
    author_id: aliceId,
    sender_device_id: aliceDev,
    epoch: 1,
    nonce: crypto.b64Encode(enc.nonce),
    ciphertext: crypto.b64Encode(enc.ciphertext),
    sender_sig: "!!!not-base64!!!",
  };

  await assert.rejects(
    () => client.decryptMessagePayload(malformed),
    (err: unknown) =>
      err instanceof crypto.CampfireCryptoError &&
      err.message.includes(`Malformed sender_sig on message ${msgId}`),
  );

  const optOut = await client.decryptMessagePayload(malformed, {
    requireValidSignature: false,
  });
  assert.equal(optOut.signature_valid, false);
  assert.equal(optOut.envelope.body, "secret");
});

test("VaultManager aligned AADs, legacy b'' fallback, and encrypted bot device labels", async () => {
  const key = randomBytes(32);
  const devId = randomUUID().toUpperCase();
  const plain = Buffer.from('{"v":1,"secret":"vault-data"}', "utf8");

  assert.equal(crypto.VAULT_AAD_PASSWORD.toString("utf8"), "campfire-vault-wrap-v1|password");
  assert.equal(crypto.VAULT_AAD_RECOVERY.toString("utf8"), "campfire-vault-wrap-v1|recovery");
  assert.equal(crypto.DEVICE_LABEL_AAD_PREFIX.toString("utf8"), "campfire-device-label-v1|");
  assert.equal(
    crypto.VaultManager.buildDeviceLabelAad(devId).toString("utf8"),
    `campfire-device-label-v1|${devId.toLowerCase()}`,
  );

  const pwBlob = crypto.VaultManager.wrapVault(key, plain, crypto.VAULT_AAD_PASSWORD);
  assert.deepEqual(crypto.VaultManager.unwrapVault(key, pwBlob, crypto.VAULT_AAD_PASSWORD), plain);
  assert.throws(
    () => crypto.VaultManager.unwrapVault(key, pwBlob, crypto.VAULT_AAD_RECOVERY, false),
    crypto.DecryptionError,
  );

  const legacyNonce = randomBytes(crypto.AES256GCM_NONCE_LEN);
  const legacyBlob = Buffer.concat([legacyNonce, crypto.aeadEncrypt(key, legacyNonce, plain)]);
  assert.deepEqual(
    crypto.VaultManager.unwrapVault(key, legacyBlob, crypto.VAULT_AAD_PASSWORD),
    plain,
  );
  assert.throws(
    () => crypto.VaultManager.unwrapVault(key, legacyBlob, crypto.VAULT_AAD_PASSWORD, false),
    crypto.DecryptionError,
  );

  const lblBlob = crypto.VaultManager.encryptDeviceLabel(key, devId, "Work Laptop");
  assert.equal(crypto.VaultManager.decryptDeviceLabel(key, devId.toLowerCase(), lblBlob), "Work Laptop");
  assert.throws(() => crypto.VaultManager.decryptDeviceLabel(key, randomUUID(), lblBlob));

  // Bot device registration encrypts device_label_ciphertext
  const botSig = crypto.sigKeygen();
  const botKem = crypto.kemKeygen();
  const botDev = randomUUID();
  let captured: Record<string, any> = {};
  const client = new CampfireClient("https://campfire.test", {
    botToken: "cfb_tok",
    deviceId: botDev,
    sigKeypair: botSig,
    kemKeypair: botKem,
    fetchImpl: async (input, init) => {
      const url = new URL(String(input));
      if (init?.method === "GET" && url.pathname === "/api/v1/keys/devices/me") {
        return new Response("[]", { status: 200 });
      }
      if (init?.method === "POST" && url.pathname === "/api/v1/keys/devices") {
        captured = JSON.parse(String(init.body));
        return new Response(JSON.stringify(captured), { status: 201 });
      }
      return new Response("nf", { status: 404 });
    },
  });
  await client.ensureBotDeviceRegistered(botDev, "dice-bot-ts");
  const rawCt = crypto.b64Decode(String(captured.device_label_ciphertext));
  assert.equal(rawCt.includes(Buffer.from("dice-bot-ts", "utf8")), false);
  const labelKey = crypto.deriveBotDeviceLabelKey(botKem.privateKey);
  assert.equal(crypto.VaultManager.decryptDeviceLabel(labelKey, botDev, rawCt, false), "dice-bot-ts");
});

test("TofuPinStore scopes server pins by base_url and migrates legacy server:identity", () => {
  const dir = mkdtempSync(join(tmpdir(), "cf-tofu-"));
  try {
    const sigA = crypto.sigKeygen();
    const sigB = crypto.sigKeygen();
    const fpA = crypto.sigFingerprintSha384(sigA.publicKey).toString("hex");
    const fpB = crypto.sigFingerprintSha384(sigB.publicKey).toString("hex");

    const infoA: ServerInfo = {
      server_version: "1.0",
      api_version: "v1",
      pqc_suite_version: crypto.PQC_SUITE_VERSION,
      server_sig_public_key: crypto.b64Encode(sigA.publicKey),
      server_sig_fingerprint_sha384: fpA,
      community_name: "A",
      require_invite: true,
    };
    const infoB: ServerInfo = {
      ...infoA,
      server_sig_public_key: crypto.b64Encode(sigB.publicKey),
      server_sig_fingerprint_sha384: fpB,
      community_name: "B",
    };

    const tofuPath = join(dir, "tofu.json");
    writeFileSync(tofuPath, JSON.stringify({ "server:identity": fpA }), "utf8");
    const store = new TofuPinStore(tofuPath);

    assert.throws(() => store.verifyServerInfo(infoB, "https://alpha.example/"), TofuKeyMismatchError);

    store.verifyServerInfo(infoA, "https://alpha.example/");
    assert.equal(store.get("server:https://alpha.example"), fpA);
    assert.equal(store.get("server:identity"), undefined);

    store.verifyServerInfo(infoB, "https://beta.example");
    assert.equal(store.get("server:https://beta.example"), fpB);

    const persisted = JSON.parse(readFileSync(tofuPath, "utf8")) as Record<string, string>;
    assert.equal(persisted["server:https://alpha.example"], fpA);
    assert.equal(persisted["server:https://beta.example"], fpB);
    assert.equal("server:identity" in persisted, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("enforces 2 MiB HTTP response read cap and 256 KiB WS frame cap", async () => {
  assert.equal(MAX_HTTP_RESPONSE_BYTES, 2_097_152);
  assert.equal(MAX_WS_FRAME_BYTES, 262_144);

  const client = new CampfireClient("https://campfire.test", {
    fetchImpl: async (input) => {
      const url = new URL(String(input));
      if (url.pathname === "/api/v1/info") {
        return new Response("x".repeat(MAX_HTTP_RESPONSE_BYTES + 1), {
          status: 200,
          headers: { "Content-Length": String(MAX_HTTP_RESPONSE_BYTES + 1) },
        });
      }
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const chunk = new Uint8Array(512 * 1024);
          for (let i = 0; i < 5; i += 1) controller.enqueue(chunk);
          controller.close();
        },
      });
      return new Response(stream, { status: 200 });
    },
  });

  await assert.rejects(() => client.getInfo(false), CampfireClientError);
  await assert.rejects(
    () => client.fetchNexusDirectory("https://nexus.test"),
    CampfireClientError,
  );

  // Mock WebSocket to verify >256 KiB frames close with 1009 and are never delivered
  const OrigWebSocket = globalThis.WebSocket;
  let closedCode: number | undefined;
  let delivered = 0;
  const listeners = new Map<string, Array<(ev: any) => void>>();

  class FakeWebSocket {
    constructor(_url: string) {}
    addEventListener(type: string, cb: (ev: any) => void) {
      const list = listeners.get(type) ?? [];
      list.push(cb);
      listeners.set(type, list);
    }
    send(_data: string) {}
    close(code?: number) {
      closedCode = code;
    }
  }

  globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  try {
    const wsClient = new CampfireClient("https://campfire.test", { botToken: "cfb_tok" });
    wsClient.connectWs(() => {
      delivered += 1;
    });
    const oversized = JSON.stringify({ type: "message_created", payload: { blob: "a".repeat(300_000) } });
    for (const cb of listeners.get("message") ?? []) {
      cb({ data: oversized });
    }
    assert.equal(closedCode, 1009);
    assert.equal(delivered, 0);
  } finally {
    globalThis.WebSocket = OrigWebSocket;
  }
});
