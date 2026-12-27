import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import test from "node:test";

import {
  buildTextEnvelope,
  CampfireClient,
  CampfirePortableClient,
  createNodeCryptoProvider,
  crypto,
  encodeEnvelope,
  parseMessageEnvelope,
  resolveArchivedOrigin,
  type ArchivedOrigin,
} from "../src/index.ts";

test("archived_origin envelope roundtrip and anti-spoofing gate", () => {
  const origin: ArchivedOrigin = {
    source: "discord",
    original_author: "alice#1234",
    original_author_name: "Alice",
    original_timestamp: "2024-06-15T18:42:10Z",
    original_message_id: "1234567890123456789",
  };
  const env = buildTextEnvelope("Original message body...", {
    archived_origin: origin,
    attachments: [],
  });
  const encoded = encodeEnvelope(env);
  const jsonObj = JSON.parse(Buffer.from(encoded).toString("utf8"));
  assert.equal(jsonObj.v, 1);
  assert.equal(jsonObj.kind, "text");
  assert.deepEqual(jsonObj.archived_origin, origin);
  assert.deepEqual(jsonObj.attachments, []);

  const parsed = parseMessageEnvelope(encoded);
  assert.deepEqual(parsed.archived_origin, origin);
  assert.deepEqual(resolveArchivedOrigin(parsed, true), origin);
  assert.equal(resolveArchivedOrigin(parsed, false), null);
});

test("Node CampfireClient createChannel/updateChannel/importMessagesBatch zero-plaintext parity", async () => {
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const userId = randomUUID();
  const deviceId = randomUUID();
  const channelId = randomUUID();
  const msgId = randomUUID();
  const cek = randomBytes(32);
  const selfSig = crypto.signDeviceSelfSig(
    sigKp.privateKey,
    deviceId,
    sigKp.publicKey,
    kemKp.publicKey,
  );
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex");

  const capturedBodies: string[] = [];
  let storedRow: Record<string, unknown> | null = null;
  let capturedCreateBody: Record<string, unknown> | null = null;
  let capturedPatchBody: Record<string, unknown> | null = null;

  const mockFetch = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const method = (init?.method ?? "GET").toUpperCase();
    const bodyText = typeof init?.body === "string" ? init.body : "";
    if (bodyText) capturedBodies.push(bodyText);

    if (method === "POST" && url.pathname === "/api/v1/channels") {
      capturedCreateBody = JSON.parse(bodyText);
      return new Response(
        JSON.stringify({
          id: channelId,
          name: capturedCreateBody!.name,
          type: "text",
          position: 0,
          is_private: false,
          is_archived: true,
          current_key_epoch: 1,
          max_occupants: 16,
          occupant_count: 0,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "PATCH" && url.pathname === `/api/v1/channels/${channelId}`) {
      capturedPatchBody = JSON.parse(bodyText);
      return new Response(
        JSON.stringify({
          id: channelId,
          name: capturedPatchBody!.name ?? "[Archived] lore",
          type: "text",
          position: 0,
          is_private: false,
          is_archived: Boolean(capturedPatchBody!.is_archived),
          current_key_epoch: 1,
          max_occupants: 16,
          occupant_count: 0,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "GET" && url.pathname === "/api/v1/channels") {
      return new Response(
        JSON.stringify([
          {
            id: channelId,
            name: "[Archived] lore",
            type: "text",
            position: 0,
            is_private: false,
            is_archived: true,
            current_key_epoch: 1,
            max_occupants: 16,
            occupant_count: 0,
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${channelId}/keys`) {
      return new Response(
        JSON.stringify([
          {
            user_id: userId,
            username: "importer",
            device_id: deviceId,
            ik_sig_pub: crypto.b64Encode(sigKp.publicKey),
            dk_kem_pub: crypto.b64Encode(kemKp.publicKey),
            device_self_sig: crypto.b64Encode(selfSig),
            fingerprint_sha384: fp,
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${channelId}/messages/import-batch`) {
      const payload = JSON.parse(bodyText);
      assert.deepEqual(Object.keys(payload).sort(), ["messages", "sender_device_id"]);
      assert.equal(payload.sender_device_id, deviceId);
      const m = payload.messages[0];
      assert.equal(m.id, msgId);
      assert.equal(m.created_at, "2024-06-15T18:42:10Z");
      assert.ok(!("body" in m));
      assert.ok(!("archived_origin" in m));
      storedRow = { ...m, channel_id: channelId, author_id: userId, sender_device_id: deviceId };
      return new Response(
        JSON.stringify({
          channel_id: channelId,
          imported_count: 1,
          skipped_duplicate_count: 0,
          imported_ids: [msgId],
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
  };

  const client = new CampfireClient("https://campfire.test", {
    accessToken: "tok",
    userId,
    deviceId,
    sigKeypair: sigKp,
    kemKeypair: kemKp,
    fetchImpl: mockFetch as typeof fetch,
  });

  const created = await client.createChannel({ name: "[Archived] lore", is_archived: true });
  assert.equal(created.is_archived, true);
  assert.equal(capturedCreateBody?.is_archived, true);

  const listed = await client.listChannels();
  assert.equal(listed[0].is_archived, true);

  const updated = await client.updateChannel(channelId, { is_archived: false });
  assert.equal(updated.is_archived, false);
  assert.equal(capturedPatchBody?.is_archived, false);

  client.setChannelCek(channelId, 1, cek);
  const res = await client.importMessagesBatch(channelId, {
    epoch: 1,
    items: [
      {
        id: msgId,
        body: "TOP_SECRET_ARCHIVE_BODY",
        archived_origin: {
          source: "matrix",
          original_author: "@alice:example.org",
          original_author_name: "Alice",
          original_timestamp: "2024-06-15T18:42:10Z",
          original_message_id: "$ev42",
        },
        created_at: "2024-06-15T18:42:10Z",
        attachments: [],
        attachment_ids: [],
      },
    ],
  });
  assert.equal(res.imported_count, 1);

  const batchRaw = capturedBodies[capturedBodies.length - 1];
  for (const forbidden of [
    "TOP_SECRET_ARCHIVE_BODY",
    "@alice:example.org",
    "archived_origin",
    "original_author",
    "$ev42",
  ]) {
    assert.ok(!batchRaw.includes(forbidden), `Plaintext leak: ${forbidden}`);
  }

  assert.ok(storedRow);
  const decArchived = await client.decryptMessagePayload(storedRow, {
    requireValidSignature: true,
    channelIsArchived: true,
  });
  assert.equal(decArchived.signature_valid, true);
  assert.equal(decArchived.archived_origin?.source, "matrix");
  assert.equal(decArchived.archived_origin?.original_author, "@alice:example.org");

  const decLive = await client.decryptMessagePayload(storedRow, {
    requireValidSignature: true,
    channelIsArchived: false,
  });
  assert.equal(decLive.archived_origin, null);
});

test("CampfirePortableClient createChannel/updateChannel/importMessagesBatch parity", async () => {
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const userId = randomUUID();
  const deviceId = randomUUID();
  const channelId = randomUUID();
  const msgId = randomUUID();
  const cek = randomBytes(32);
  const selfSig = crypto.signDeviceSelfSig(
    sigKp.privateKey,
    deviceId,
    sigKp.publicKey,
    kemKp.publicKey,
  );
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex");
  let capturedImportBody = "";
  let storedRow: Record<string, unknown> | null = null;

  const mockFetch = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const method = (init?.method ?? "GET").toUpperCase();
    const bodyText = typeof init?.body === "string" ? init.body : "";
    if (method === "POST" && url.pathname === "/api/v1/channels") {
      return new Response(
        JSON.stringify({
          id: channelId,
          name: "[Archived] portable",
          type: "text",
          position: 0,
          is_private: false,
          is_archived: true,
          current_key_epoch: 1,
          max_occupants: 16,
          occupant_count: 0,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "PATCH" && url.pathname === `/api/v1/channels/${channelId}`) {
      return new Response(
        JSON.stringify({
          id: channelId,
          name: "[Archived] portable",
          type: "text",
          position: 0,
          is_private: true,
          is_archived: true,
          current_key_epoch: 1,
          max_occupants: 16,
          occupant_count: 0,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${channelId}/keys`) {
      return new Response(
        JSON.stringify([
          {
            user_id: userId,
            username: "importer",
            device_id: deviceId,
            ik_sig_pub: crypto.b64Encode(sigKp.publicKey),
            dk_kem_pub: crypto.b64Encode(kemKp.publicKey),
            device_self_sig: crypto.b64Encode(selfSig),
            fingerprint_sha384: fp,
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${channelId}/messages/import-batch`) {
      capturedImportBody = bodyText;
      const payload = JSON.parse(bodyText);
      const m = payload.messages[0];
      storedRow = { ...m, channel_id: channelId, author_id: userId, sender_device_id: deviceId };
      return new Response(
        JSON.stringify({
          channel_id: channelId,
          imported_count: 1,
          skipped_duplicate_count: 0,
          imported_ids: [msgId],
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
  };

  const client = new CampfirePortableClient("https://campfire.test", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl: mockFetch as typeof fetch,
    accessToken: "tok",
    userId,
    deviceId,
    sigKeypair: sigKp,
    kemKeypair: kemKp,
  });
  const ch = await client.createChannel({ name: "[Archived] portable", is_archived: true });
  assert.equal(ch.is_archived, true);
  const patched = await client.updateChannel(channelId, { is_private: true });
  assert.equal(patched.is_private, true);
  assert.equal(patched.is_archived, true);

  client.setChannelCek(channelId, 1, cek);
  const res = await client.importMessagesBatch(channelId, {
    epoch: 1,
    items: [
      {
        id: msgId,
        body: "PORTABLE_SECRET_BODY",
        archived_origin: {
          source: "discord",
          original_author: "bob#0001",
          original_timestamp: "2024-06-15T18:42:10Z",
          original_message_id: "999",
        },
        created_at: "2024-06-15T18:42:10Z",
      },
    ],
  });
  assert.equal(res.imported_count, 1);
  assert.ok(!capturedImportBody.includes("PORTABLE_SECRET_BODY"));
  assert.ok(!capturedImportBody.includes("bob#0001"));
  assert.ok(!capturedImportBody.includes("archived_origin"));

  assert.ok(storedRow);
  const dec = await client.decryptMessagePayload(storedRow, {
    requireValidSignature: true,
    channelIsArchived: true,
  });
  assert.equal(dec.signature_valid, true);
  assert.equal(dec.archived_origin?.original_author, "bob#0001");
  const decSpoof = await client.decryptMessagePayload(storedRow, {
    requireValidSignature: true,
    channelIsArchived: false,
  });
  assert.equal(decSpoof.archived_origin, null);
});
