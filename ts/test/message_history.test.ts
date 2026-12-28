import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CampfireClient,
  CampfirePortableClient,
  MissingChannelKeyError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  PortableTofuPinStore,
  TofuKeyMismatchError,
  TofuPinStore,
  createNodeCryptoProvider,
  crypto,
} from "../src/index.ts";
import { b64Encode, utf8Encode } from "../src/bytes.ts";
import { encodeEnvelope } from "../src/models.ts";

function buildSignedMessageRow(params: {
  id: string;
  channelId: string;
  authorId: string;
  deviceId: string;
  epoch: number;
  cek: Buffer;
  sigPriv: Buffer;
  body: string;
  createdAt: string;
}) {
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
    deleted_at: null,
  };
}

function makeDeviceRow(params: {
  userId: string;
  username: string;
  deviceId: string;
  sigPub: Buffer;
  sigPriv: Buffer;
  kemPub: Buffer;
}) {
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

test("CampfirePortableClient.listMessagesPage skips missing epochs, fetches envelopes once, paginates, and fails closed on TOFU mismatch", async () => {
  const provider = createNodeCryptoProvider();
  const channelId = "01950000-0000-7000-8000-00000000c001";
  const authorId = "01950000-0000-7000-8000-00000000a001";
  const deviceId = "01950000-0000-7000-8000-00000000d001";
  const sig = crypto.sigKeygen();
  const kem = crypto.kemKeygen();
  const cek1 = Buffer.alloc(32, 0x11);
  const cek2 = Buffer.alloc(32, 0x22);

  const msgEp2 = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000m003",
    channelId,
    authorId,
    deviceId,
    epoch: 2,
    cek: cek2,
    sigPriv: sig.privateKey,
    body: "epoch 2 hello",
    createdAt: "2026-12-27T12:03:00Z",
  });
  const msgEp1a = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000m002",
    channelId,
    authorId,
    deviceId,
    epoch: 1,
    cek: cek1,
    sigPriv: sig.privateKey,
    body: "epoch 1 old a",
    createdAt: "2026-12-27T12:02:00Z",
  });
  const msgEp1b = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000m001",
    channelId,
    authorId,
    deviceId,
    epoch: 1,
    cek: cek1,
    sigPriv: sig.privateKey,
    body: "epoch 1 old b",
    createdAt: "2026-12-27T12:01:00Z",
  });

  let envFetchCalls = 0;
  let lastQuery = "";
  let serveSwappedKey = false;
  const swappedSig = crypto.sigKeygen();
  const swappedKem = crypto.kemKeygen();

  const fakeFetch: typeof fetch = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === `/api/v1/channels/${channelId}/messages`) {
      lastQuery = url.search;
      return new Response(
        JSON.stringify({
          messages: [msgEp2, msgEp1a, msgEp1b],
          has_more: true,
          next_before_id: msgEp1b.id,
          next_before_created_at: msgEp1b.created_at,
        }),
        { status: 200 },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/envelopes/me`) {
      envFetchCalls += 1;
      return new Response(JSON.stringify([]), { status: 200 });
    }
    if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
      const k = serveSwappedKey
        ? makeDeviceRow({
            userId: authorId,
            username: "alice",
            deviceId,
            sigPub: swappedSig.publicKey,
            sigPriv: swappedSig.privateKey,
            kemPub: swappedKem.publicKey,
          })
        : makeDeviceRow({
            userId: authorId,
            username: "alice",
            deviceId,
            sigPub: sig.publicKey,
            sigPriv: sig.privateKey,
            kemPub: kem.publicKey,
          });
      return new Response(JSON.stringify([k]), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  let pins: Record<string, string> = {};
  const tofuStore = new PortableTofuPinStore(provider, {
    load: async () => ({ ...pins }),
    save: async (next) => {
      pins = { ...next };
    },
  });
  const client = new CampfirePortableClient("https://fam.test", {
    cryptoProvider: provider,
    fetchImpl: fakeFetch,
    accessToken: "tok",
    userId: authorId,
    deviceId: "01950000-0000-7000-8000-00000000d999",
    kemKeypair: { publicKey: kem.publicKey, privateKey: kem.privateKey },
    tofuStore,
  });
  client.setChannelCek(channelId, 2, cek2);

  // 1. Mixed-epoch page succeeds with skipped metadata & single envelope fetch
  const page = await client.listMessagesPage(channelId, {
    limit: 25,
    beforeId: "cursor-id",
    beforeCreatedAt: "2026-12-27T12:10:00Z",
  });
  assert.equal(lastQuery, "?paginated=true&limit=25&before_id=cursor-id&before_created_at=2026-12-27T12%3A10%3A00Z");
  assert.equal(page.messages.length, 1);
  assert.equal(page.messages[0].envelope.body, "epoch 2 hello");
  assert.equal(page.skipped.length, 2);
  assert.deepEqual(
    page.skipped.map((s) => s.reason),
    ["missing_key", "missing_key"],
  );
  assert.deepEqual(page.missing_epochs, [1]);
  assert.equal(page.has_more, true);
  assert.equal(page.next_before_id, msgEp1b.id);
  assert.equal(page.next_before_created_at, msgEp1b.created_at);
  assert.equal(envFetchCalls, 1);

  // 2. Backward-compatible listMessages(channelId, limit)
  const msgs = await client.listMessages(channelId, 50);
  assert.equal(msgs.length, 1);
  assert.equal(msgs[0].id, msgEp2.id);

  // 3. skipUndecryptable: false rethrows missing key error
  await assert.rejects(
    () => client.listMessagesPage(channelId, { skipUndecryptable: false, autoFetchEnvelopes: false }),
    PortableMissingKeyError,
  );

  // 4. TOFU mismatch is NEVER swallowed even when skipUndecryptable is true
  serveSwappedKey = true;
  const freshClient = new CampfirePortableClient("https://fam.test", {
    cryptoProvider: provider,
    fetchImpl: fakeFetch,
    accessToken: "tok",
    userId: authorId,
    deviceId: "01950000-0000-7000-8000-00000000d999",
    kemKeypair: { publicKey: kem.publicKey, privateKey: kem.privateKey },
    tofuStore,
  });
  freshClient.setChannelCek(channelId, 2, cek2);
  await assert.rejects(
    () => freshClient.listMessagesPage(channelId, { skipUndecryptable: true, autoFetchEnvelopes: false }),
    PortableTofuMismatchError,
  );
});

test("CampfireClient (Node).listMessagesPage skips missing epochs, fetches envelopes once, paginates, and fails closed on TOFU mismatch", async () => {
  const channelId = "01950000-0000-7000-8000-00000000c002";
  const authorId = "01950000-0000-7000-8000-00000000a002";
  const deviceId = "01950000-0000-7000-8000-00000000d002";
  const sig = crypto.sigKeygen();
  const kem = crypto.kemKeygen();
  const swappedSig = crypto.sigKeygen();
  const swappedKem = crypto.kemKeygen();
  const cek1 = Buffer.alloc(32, 0x33);
  const cek2 = Buffer.alloc(32, 0x44);

  const msgEp2 = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000n003",
    channelId,
    authorId,
    deviceId,
    epoch: 2,
    cek: cek2,
    sigPriv: sig.privateKey,
    body: "node epoch 2 ok",
    createdAt: "2026-12-27T12:03:00Z",
  });
  const msgEp1a = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000n002",
    channelId,
    authorId,
    deviceId,
    epoch: 1,
    cek: cek1,
    sigPriv: sig.privateKey,
    body: "node epoch 1 old a",
    createdAt: "2026-12-27T12:02:00Z",
  });
  const msgEp1b = buildSignedMessageRow({
    id: "01950000-0000-7000-8000-00000000n001",
    channelId,
    authorId,
    deviceId,
    epoch: 1,
    cek: cek1,
    sigPriv: sig.privateKey,
    body: "node epoch 1 old b",
    createdAt: "2026-12-27T12:01:00Z",
  });

  let envFetchCalls = 0;
  let lastQuery = "";
  let serveSwappedKey = false;
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: any) => {
    const url = new URL(String(input));
    if (url.pathname === `/api/v1/channels/${channelId}/messages`) {
      lastQuery = url.search;
      return new Response(
        JSON.stringify({
          messages: [msgEp2, msgEp1a, msgEp1b],
          has_more: true,
          next_before_id: msgEp1b.id,
          next_before_created_at: msgEp1b.created_at,
        }),
        { status: 200 },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/envelopes/me`) {
      envFetchCalls += 1;
      return new Response(JSON.stringify([]), { status: 200 });
    }
    if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
      const k = serveSwappedKey
        ? makeDeviceRow({
            userId: authorId,
            username: "bob",
            deviceId,
            sigPub: swappedSig.publicKey,
            sigPriv: swappedSig.privateKey,
            kemPub: swappedKem.publicKey,
          })
        : makeDeviceRow({
            userId: authorId,
            username: "bob",
            deviceId,
            sigPub: sig.publicKey,
            sigPriv: sig.privateKey,
            kemPub: kem.publicKey,
          });
      return new Response(JSON.stringify([k]), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;

  try {
    const tofu = new TofuPinStore();
    const client = new CampfireClient("https://fam.test", {
      accessToken: "tok",
      userId: authorId,
      deviceId: "01950000-0000-7000-8000-00000000d998",
      kemKeypair: kem,
      tofuStore: tofu,
    });
    client.setChannelCek(channelId, 2, cek2);

    const page = await client.listMessagesPage(channelId, {
      limit: 25,
      beforeId: "cursor-2",
      beforeCreatedAt: "2026-12-27T12:10:00Z",
    });
    assert.equal(lastQuery, "?paginated=true&limit=25&before_id=cursor-2&before_created_at=2026-12-27T12%3A10%3A00Z");
    assert.equal(page.messages.length, 1);
    assert.equal(page.messages[0].envelope.body, "node epoch 2 ok");
    assert.equal(page.skipped.length, 2);
    assert.deepEqual(page.missing_epochs, [1]);
    assert.equal(page.has_more, true);
    assert.equal(envFetchCalls, 1);

    const listOnly = await client.listMessages(channelId, 50);
    assert.equal(listOnly.length, 1);
    assert.equal(listOnly[0].id, msgEp2.id);

    await assert.rejects(
      () => client.listMessagesPage(channelId, { skipUndecryptable: false, autoFetchEnvelopes: false }),
      MissingChannelKeyError,
    );

    serveSwappedKey = true;
    const freshClient = new CampfireClient("https://fam.test", {
      accessToken: "tok",
      userId: authorId,
      deviceId: "01950000-0000-7000-8000-00000000d998",
      kemKeypair: kem,
      tofuStore: tofu,
    });
    freshClient.setChannelCek(channelId, 2, cek2);
    await assert.rejects(
      () => freshClient.listMessagesPage(channelId, { skipUndecryptable: true, autoFetchEnvelopes: false }),
      TofuKeyMismatchError,
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

// Keep utf8Encode imported check satisfied if future edits add plaintext tests
void utf8Encode;
