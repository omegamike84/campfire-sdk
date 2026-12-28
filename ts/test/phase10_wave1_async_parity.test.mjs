import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  CampfireClient,
  CampfirePortableClient,
  PortableTofuPinStore,
  TofuPinStore,
  createNodeCryptoProvider,
  crypto,
  derivePasswordKeysAsync,
  deriveRecoveryKeysAsync,
  loadOrCreateDeviceIdentityAsync,
} from "../src/index.ts";
import { b64Encode } from "../src/bytes.ts";
import { encodeEnvelope } from "../src/models.ts";

function buildSignedMessageRow(params) {
  const enc = crypto.encryptMessage({
    cek: params.cek,
    channelId: params.channelId,
    objUuid: params.id,
    authorId: params.authorId,
    epoch: params.epoch,
    plaintext: encodeEnvelope({ v: 1, kind: "text", body: params.body }),
  });
  const sig = crypto.signMessage(params.sigPriv, enc.aad, enc.nonce, enc.ciphertext);
  return {
    id: params.id,
    channel_id: params.channelId,
    author_id: params.authorId,
    sender_device_id: params.deviceId,
    epoch: params.epoch,
    reply_to_id: null,
    message_type: "default",
    nonce: b64Encode(enc.nonce),
    ciphertext: b64Encode(enc.ciphertext),
    sender_sig: b64Encode(sig),
    created_at: params.createdAt,
    edited_at: null,
    deleted_at: params.deletedAt ?? null,
  };
}

function makeDeviceRow(params) {
  return {
    user_id: params.userId,
    username: params.username,
    device_id: params.deviceId,
    ik_sig_pub: b64Encode(params.sigPub),
    dk_kem_pub: b64Encode(params.kemPub),
    device_self_sig: b64Encode(
      crypto.signDeviceSelfSig(params.sigPriv, params.deviceId, params.sigPub, params.kemPub),
    ),
    fingerprint_sha384: crypto.sigFingerprintSha384(params.sigPub).toString("hex"),
    is_bot: false,
    is_guest: false,
    home_domain: "fam.test",
  };
}

test("derivePasswordKeysAsync and deriveRecoveryKeysAsync match sync byte-for-byte", async () => {
  assert.equal(derivePasswordKeysAsync, crypto.derivePasswordKeysAsync);
  assert.equal(deriveRecoveryKeysAsync, crypto.deriveRecoveryKeysAsync);

  const salt = Buffer.alloc(crypto.ARGON2_SALT_LEN, 0x42);
  const password = Buffer.from("correct-horse-battery-staple", "utf8");
  const recovery = Buffer.from("recovery-phrase-bytes-123456", "utf8");

  const pwSync = crypto.derivePasswordKeys(password, salt);
  const pwAsync = await derivePasswordKeysAsync(password, salt);
  assert.deepEqual(pwAsync.master, pwSync.master);
  assert.deepEqual(pwAsync.authSecret, pwSync.authSecret);
  assert.deepEqual(pwAsync.vaultKey, pwSync.vaultKey);

  const recSync = crypto.deriveRecoveryKeys(recovery, salt);
  const recAsync = await deriveRecoveryKeysAsync(recovery, salt);
  assert.deepEqual(recAsync.master, recSync.master);
  assert.deepEqual(recAsync.recoveryAuthSecret, recSync.recoveryAuthSecret);
  assert.deepEqual(recAsync.recoveryVaultKey, recSync.recoveryVaultKey);

  const [p1, p2] = await Promise.all([
    derivePasswordKeysAsync(password, salt),
    deriveRecoveryKeysAsync(recovery, salt),
  ]);
  assert.deepEqual(p1.authSecret, pwSync.authSecret);
  assert.deepEqual(p2.recoveryAuthSecret, recSync.recoveryAuthSecret);

  const provider = createNodeCryptoProvider();
  const provPw = await provider.derivePasswordKeys(password, salt);
  const provRec = await provider.deriveRecoveryKeys(recovery, salt);
  assert.deepEqual(Buffer.from(provPw.authSecret), pwSync.authSecret);
  assert.deepEqual(Buffer.from(provRec.recoveryAuthSecret), recSync.recoveryAuthSecret);
});

test("TofuPinStore loadAsync/saveAsync and loadOrCreateDeviceIdentityAsync use atomic 0600 files", async () => {
  const dir = await mkdtemp(join(tmpdir(), "cf-wave1-"));
  try {
    const pinPath = join(dir, "nested", "tofu.json");
    const store1 = new TofuPinStore(pinPath);
    await store1.loadAsync(); // missing file is a no-op
    await store1.runInBatchAsync(async () => {
      store1.verifyAndPin("device:abc", "aa".repeat(48));
    });
    const pinStat = await stat(pinPath);
    assert.equal(pinStat.mode & 0o777, 0o600);

    const store2 = new TofuPinStore(pinPath);
    await store2.loadAsync();
    assert.equal(store2.get("device:abc"), "aa".repeat(48));

    const idPath = join(dir, "keys", "device.json");
    const created = await loadOrCreateDeviceIdentityAsync(idPath, "dev-001");
    const idStat = await stat(idPath);
    assert.equal(idStat.mode & 0o777, 0o600);
    const savedJson = JSON.parse(await readFile(idPath, "utf8"));
    assert.equal(savedJson.device_id, "dev-001");

    const reloaded = await loadOrCreateDeviceIdentityAsync(idPath);
    assert.equal(reloaded.deviceId, "dev-001");
    assert.deepEqual(reloaded.sigKeypair.publicKey, created.sigKeypair.publicKey);
    assert.deepEqual(reloaded.kemKeypair.publicKey, created.kemKeypair.publicKey);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("CampfireClient login/register use async Argon2id with KDF params object", async () => {
  const salt = Buffer.alloc(crypto.ARGON2_SALT_LEN, 0x77);
  const password = "pw-async-login-test";
  const expected = crypto.derivePasswordKeys(Buffer.from(password, "utf8"), salt, {
    memoryKib: 65536,
    timeCost: 3,
    parallelism: 2,
  });
  let receivedAuthSecret = "";
  const fakeFetch = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname === "/api/v1/auth/login-challenge") {
      return new Response(
        JSON.stringify({
          auth_salt: b64Encode(salt),
          kdf_params_json: { alg: "argon2id", memory_kib: 65536, time_cost: 3, parallelism: 2 },
        }),
        { status: 200 },
      );
    }
    if (url.pathname === "/api/v1/auth/login") {
      const body = JSON.parse(String(init.body));
      receivedAuthSecret = body.auth_secret_b64;
      return new Response(
        JSON.stringify({
          access_token: "acc",
          refresh_token: "ref",
          device_id: "dev-1",
          user: { id: "user-1" },
        }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const client = new CampfireClient("https://fam.test", { fetchImpl: fakeFetch });
  await client.login({ username: "alice", password });
  assert.equal(receivedAuthSecret, b64Encode(expected.authSecret));
});

test("Node CampfireClient listMessages(paginated), editMessage (GAP-007), edited_at decrypt, and deleteMessage", async () => {
  const channelId = "01950000-0000-7000-8000-00000000c201";
  const authorId = "01950000-0000-7000-8000-00000000a201";
  const deviceId = "01950000-0000-7000-8000-00000000d201";
  const msgId = "01950000-0000-7000-8000-00000000m201";
  const sig = crypto.sigKeygen();
  const kem = crypto.kemKeygen();
  const cek = Buffer.alloc(32, 0x55);

  let patchPayload = null;
  let deleteCalled = false;
  let lastMessagesQuery = "";

  const fakeFetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
      return new Response(
        JSON.stringify([
          makeDeviceRow({
            userId: authorId,
            username: "alice",
            deviceId,
            sigPub: sig.publicKey,
            sigPriv: sig.privateKey,
            kemPub: kem.publicKey,
          }),
        ]),
        { status: 200 },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/messages/${msgId}` && method === "PATCH") {
      patchPayload = JSON.parse(String(init.body));
      return new Response(
        JSON.stringify({
          id: msgId,
          channel_id: channelId,
          author_id: authorId,
          sender_device_id: deviceId,
          epoch: patchPayload.epoch,
          reply_to_id: null,
          message_type: "default",
          nonce: patchPayload.nonce,
          ciphertext: patchPayload.ciphertext,
          sender_sig: patchPayload.sender_sig,
          created_at: "2026-12-27T12:00:00Z",
          edited_at: "2026-12-27T12:01:00Z",
          deleted_at: null,
        }),
        { status: 200 },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/messages/${msgId}` && method === "DELETE") {
      deleteCalled = true;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === `/api/v1/channels/${channelId}/messages` && method === "GET") {
      lastMessagesQuery = url.search;
      return new Response(
        JSON.stringify({
          messages: [
            {
              id: msgId,
              channel_id: channelId,
              author_id: authorId,
              sender_device_id: deviceId,
              epoch: patchPayload.epoch,
              reply_to_id: null,
              message_type: "default",
              nonce: patchPayload.nonce,
              ciphertext: patchPayload.ciphertext,
              sender_sig: patchPayload.sender_sig,
              created_at: "2026-12-27T12:00:00Z",
              edited_at: "2026-12-27T12:01:00Z",
              deleted_at: null,
            },
          ],
          has_more: true,
          next_before_id: msgId,
          next_before_created_at: "2026-12-27T12:00:00Z",
        }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const client = new CampfireClient("https://fam.test", {
    accessToken: "tok",
    userId: authorId,
    deviceId,
    sigKeypair: sig,
    kemKeypair: kem,
    tofuStore: new TofuPinStore(),
    fetchImpl: fakeFetch,
  });
  client.setChannelCek(channelId, 2, cek);

  const patched = await client.editMessage(channelId, msgId, "edited via node client", 2);
  assert.equal(patchPayload.epoch, 2);
  assert.equal(patched.edited_at, "2026-12-27T12:01:00Z");

  // Verify GAP-007 edit AAD and edit signature domain directly.
  const editAad = crypto.buildMessageEditAad(channelId, msgId, authorId, 2);
  const nonce = crypto.b64Decode(patchPayload.nonce);
  const ct = crypto.b64Decode(patchPayload.ciphertext);
  const editSig = crypto.b64Decode(patchPayload.sender_sig);
  const sigInput = Buffer.concat([editAad, Buffer.from("|", "utf8"), nonce, ct]);
  assert.equal(
    crypto.sigVerify(sig.publicKey, sigInput, editSig, crypto.MSG_EDIT_SIG_DOMAIN),
    true,
  );
  assert.equal(
    crypto.sigVerify(sig.publicKey, sigInput, editSig, crypto.MSG_SIG_DOMAIN),
    false,
  );

  // Decrypt edited message via listMessages with paginated: true + cursor options.
  const page = await client.listMessages(channelId, {
    paginated: true,
    limit: 10,
    beforeCreatedAt: "2026-12-27T12:05:00Z",
    beforeId: "cursor-1",
  });
  assert.ok(lastMessagesQuery.includes("paginated=true"));
  assert.ok(lastMessagesQuery.includes("limit=10"));
  assert.ok(lastMessagesQuery.includes("before_id=cursor-1"));
  assert.ok(lastMessagesQuery.includes("before_created_at=2026-12-27T12%3A05%3A00Z"));
  assert.equal(page.has_more, true);
  assert.equal(page.messages.length, 1);
  assert.equal(page.messages[0].envelope.body, "edited via node client");
  assert.equal(page.messages[0].signature_valid, true);
  assert.equal(page.messages[0].edited_at, "2026-12-27T12:01:00Z");

  // Verify listMessages without paginated returns flat array.
  const flat = await client.listMessages(channelId, { limit: 10 });
  assert.equal(Array.isArray(flat), true);
  assert.equal(flat[0].envelope.body, "edited via node client");

  // Verify deleteMessage hits DELETE endpoint.
  await client.deleteMessage(channelId, msgId);
  assert.equal(deleteCalled, true);
});

test("iterMessages and iterUsers work on both Node CampfireClient and CampfirePortableClient", async () => {
  const channelId = "01950000-0000-7000-8000-00000000c301";
  const authorId = "01950000-0000-7000-8000-00000000a301";
  const deviceId = "01950000-0000-7000-8000-00000000d301";
  const sig = crypto.sigKeygen();
  const kem = crypto.kemKeygen();
  const cek = Buffer.alloc(32, 0x66);

  const rows = [4, 3, 2, 1].map((idx) =>
    buildSignedMessageRow({
      id: `01950000-0000-7000-8000-00000000m30${idx}`,
      channelId,
      authorId,
      deviceId,
      epoch: 1,
      cek,
      sigPriv: sig.privateKey,
      body: `msg-${idx}`,
      createdAt: `2026-12-27T12:0${idx}:00Z`,
    }),
  );
  const deletedRow = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000m399",
    channelId,
    authorId,
    deviceId,
    epoch: 1,
    cek,
    sigPriv: sig.privateKey,
    body: "deleted",
    createdAt: "2026-12-27T12:02:30Z",
    deletedAt: "2026-12-27T12:02:40Z",
  });
  const users = [1, 2, 3, 4].map((idx) => ({
    id: `01950000-0000-7000-8000-00000000u30${idx}`,
    username: `user${idx}`,
    handle: `@user${idx}@fam.test`,
    display_name: `User ${idx}`,
    has_avatar: false,
    avatar_sha256: null,
    presence: "online",
    is_bot: false,
    is_guest: false,
  }));

  const fakeFetch = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
      return new Response(
        JSON.stringify([
          makeDeviceRow({
            userId: authorId,
            username: "alice",
            deviceId,
            sigPub: sig.publicKey,
            sigPriv: sig.privateKey,
            kemPub: kem.publicKey,
          }),
        ]),
        { status: 200 },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/messages`) {
      const beforeId = url.searchParams.get("before_id");
      if (!beforeId) {
        return new Response(
          JSON.stringify({
            messages: [rows[0], rows[1]],
            has_more: true,
            next_before_id: rows[1].id,
            next_before_created_at: rows[1].created_at,
          }),
          { status: 200 },
        );
      }
      if (beforeId === rows[1].id) {
        return new Response(
          JSON.stringify({
            messages: [deletedRow],
            has_more: true,
            next_before_id: deletedRow.id,
            next_before_created_at: deletedRow.created_at,
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          messages: [rows[2], rows[3]],
          has_more: false,
          next_before_id: null,
          next_before_created_at: null,
        }),
        { status: 200 },
      );
    }
    if (url.pathname === "/api/v1/users") {
      const afterId = url.searchParams.get("after_id");
      if (!afterId) {
        return new Response(
          JSON.stringify({ items: users.slice(0, 2), has_more: true, next_cursor: users[1].id }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ items: users.slice(2), has_more: false, next_cursor: null }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  };

  // Node CampfireClient
  const nodeClient = new CampfireClient("https://fam.test", {
    accessToken: "tok",
    deviceId,
    tofuStore: new TofuPinStore(),
    fetchImpl: fakeFetch,
  });
  nodeClient.setChannelCek(channelId, 1, cek);

  const nodeMsgs = [];
  for await (const m of nodeClient.iterMessages(channelId, { pageSize: 2 })) {
    nodeMsgs.push(m.envelope.body);
  }
  assert.deepEqual(nodeMsgs, ["msg-4", "msg-3", "msg-2", "msg-1"]);

  const nodeMsgsCap = [];
  for await (const m of nodeClient.iterMessages(channelId, { pageSize: 2, maxMessages: 3 })) {
    nodeMsgsCap.push(m.envelope.body);
  }
  assert.deepEqual(nodeMsgsCap, ["msg-4", "msg-3", "msg-2"]);

  const nodeUsers = [];
  for await (const u of nodeClient.iterUsers({ pageSize: 2 })) {
    nodeUsers.push(u.username);
  }
  assert.deepEqual(nodeUsers, ["user1", "user2", "user3", "user4"]);

  const nodeUsersCap = [];
  for await (const u of nodeClient.iterUsers({ pageSize: 2, maxUsers: 3 })) {
    nodeUsersCap.push(u.username);
  }
  assert.deepEqual(nodeUsersCap, ["user1", "user2", "user3"]);

  // CampfirePortableClient
  const provider = createNodeCryptoProvider();
  let pins = {};
  const portableClient = new CampfirePortableClient("https://fam.test", {
    cryptoProvider: provider,
    fetchImpl: fakeFetch,
    accessToken: "tok",
    deviceId,
    tofuStore: new PortableTofuPinStore(provider, {
      load: async () => ({ ...pins }),
      save: async (next) => {
        pins = { ...next };
      },
    }),
  });
  portableClient.setChannelCek(channelId, 1, cek);

  const pMsgs = [];
  for await (const m of portableClient.iterMessages(channelId, { pageSize: 2 })) {
    pMsgs.push(m.envelope.body);
  }
  assert.deepEqual(pMsgs, ["msg-4", "msg-3", "msg-2", "msg-1"]);

  const pUsers = [];
  for await (const u of portableClient.iterUsers({ pageSize: 2 })) {
    pUsers.push(u.username);
  }
  assert.deepEqual(pUsers, ["user1", "user2", "user3", "user4"]);

  const pUsersCap = [];
  for await (const u of portableClient.iterUsers({ pageSize: 2, maxUsers: 1 })) {
    pUsersCap.push(u.username);
  }
  assert.deepEqual(pUsersCap, ["user1"]);
});
