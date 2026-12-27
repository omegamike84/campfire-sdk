import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";

import {
  CampfireClient,
  CampfirePortableClient,
  TRACE_AUDIO_MAX_DURATION_MS,
  TRACE_BLOB_AAD_PREFIX,
  TRACE_META_AAD_PREFIX,
  TRACE_META_MAX_CIPHERTEXT_LEN,
  TRACE_META_MIN_CIPHERTEXT_LEN,
  TRACE_SIG_DOMAIN,
  VALID_TRACE_KINDS,
  buildTraceBlobAad,
  buildTraceMetaAad,
  createNodeCryptoProvider,
  crypto,
  decryptTraceBlob,
  decryptTraceMeta,
  encryptTrace,
} from "../src/index.ts";
import { b64Decode, b64Encode } from "../src/bytes.ts";

const CH_ID = "11111111-1111-4111-8111-111111111111";
const TRACE_ID = "22222222-2222-4222-8222-222222222222";
const SURFACE_ID = "campfire-table-north";
const AUTHOR_ID = "33333333-3333-4333-8333-333333333333";
const DEVICE_ID = "44444444-4444-4444-8444-444444444444";

test("trace constants and canonical AAD validation", () => {
  assert.deepEqual(TRACE_META_AAD_PREFIX, Buffer.from("campfire-trace-meta-v1|", "utf8"));
  assert.deepEqual(TRACE_BLOB_AAD_PREFIX, Buffer.from("campfire-trace-blob-v1|", "utf8"));
  assert.deepEqual(TRACE_SIG_DOMAIN, Buffer.from("campfire-trace-sig-v1|", "utf8"));
  assert.equal(TRACE_META_MIN_CIPHERTEXT_LEN, 16);
  assert.equal(TRACE_META_MAX_CIPHERTEXT_LEN, 4096);
  assert.equal(TRACE_AUDIO_MAX_DURATION_MS, 15000);
  assert.deepEqual([...VALID_TRACE_KINDS].sort(), ["audio_postcard", "pin_image", "pin_note"]);

  assert.deepEqual(
    buildTraceMetaAad(CH_ID.toUpperCase(), TRACE_ID.toUpperCase(), "CAMPFIRE-Table-North", AUTHOR_ID.toUpperCase(), 5),
    Buffer.from(`campfire-trace-meta-v1|${CH_ID}|${TRACE_ID}|campfire-table-north|${AUTHOR_ID}|5`, "utf8"),
  );
  assert.deepEqual(
    buildTraceBlobAad(CH_ID.toUpperCase(), TRACE_ID.toUpperCase(), "CAMPFIRE-Table-North"),
    Buffer.from(`campfire-trace-blob-v1|${CH_ID}|${TRACE_ID}|campfire-table-north`, "utf8"),
  );

  for (const badEpoch of [0, -1, 1.5]) {
    assert.throws(() => buildTraceMetaAad(CH_ID, TRACE_ID, SURFACE_ID, AUTHOR_ID, badEpoch));
  }
  for (const bad of ["", "a|b"]) {
    assert.throws(() => buildTraceMetaAad(bad, TRACE_ID, SURFACE_ID, AUTHOR_ID, 1));
    assert.throws(() => buildTraceMetaAad(CH_ID, bad, SURFACE_ID, AUTHOR_ID, 1));
    assert.throws(() => buildTraceMetaAad(CH_ID, TRACE_ID, bad, AUTHOR_ID, 1));
    assert.throws(() => buildTraceMetaAad(CH_ID, TRACE_ID, SURFACE_ID, bad, 1));
    assert.throws(() => buildTraceBlobAad(bad, TRACE_ID, SURFACE_ID));
    assert.throws(() => buildTraceBlobAad(CH_ID, bad, SURFACE_ID));
    assert.throws(() => buildTraceBlobAad(CH_ID, TRACE_ID, bad));
  }
});

test("trace E2EE round-trips for pin_note, pin_image, and audio_postcard", () => {
  const sigKp = crypto.sigKeygen();
  const cek = randomBytes(32);

  // 1. pin_note (no blob)
  const noteMeta = { v: 1, kind: "pin_note", text: "Saved a seat by the log!", x: 0.4, y: 0.7 };
  const noteNonce = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  const noteEnc = encryptTrace({
    cek,
    channelId: CH_ID.toUpperCase(),
    traceId: TRACE_ID.toUpperCase(),
    surfaceId: SURFACE_ID.toUpperCase(),
    authorId: AUTHOR_ID.toUpperCase(),
    epoch: 3,
    meta: noteMeta,
    senderIkSigPriv: sigKp.privateKey,
    metaNonce: noteNonce,
  });
  assert.equal(noteEnc.expectedBlobBytes, 0);
  assert.equal(noteEnc.blobCiphertext, null);
  assert.equal(noteEnc.fek, null);
  assert.equal(noteEnc.senderSig.length, crypto.HYBRID_SIG_LEN);
  const sigInput = Buffer.concat([
    noteEnc.metaAad,
    Buffer.from("|", "ascii"),
    noteEnc.metaNonce,
    noteEnc.metaCiphertext,
    Buffer.from("|0", "ascii"),
  ]);
  assert.equal(
    crypto.sigVerify(sigKp.publicKey, sigInput, noteEnc.senderSig, TRACE_SIG_DOMAIN),
    true,
  );
  assert.deepEqual(
    decryptTraceMeta({
      cek,
      channelId: CH_ID,
      traceId: TRACE_ID,
      surfaceId: SURFACE_ID,
      authorId: AUTHOR_ID,
      epoch: 3,
      metaNonce: noteEnc.metaNonce,
      metaCiphertext: noteEnc.metaCiphertext,
      senderSig: noteEnc.senderSig,
      expectedBlobBytes: 0,
      senderIkSigPub: sigKp.publicKey,
    }),
    noteMeta,
  );

  // 2. pin_image & audio_postcard (including boundary 15000ms)
  const cases = [
    { kind: "pin_image", media: Buffer.concat([Buffer.from("\x89PNG"), randomBytes(128)]), extra: { mime: "image/png" } },
    { kind: "audio_postcard", media: Buffer.concat([Buffer.from("OggS"), randomBytes(256)]), extra: { mime: "audio/ogg", duration_ms: 4200 } },
    { kind: "audio_postcard", media: Buffer.concat([Buffer.from("OggS"), randomBytes(64)]), extra: { mime: "audio/ogg", duration_ms: 15000 } },
  ];
  for (const c of cases) {
    const enc = encryptTrace({
      cek,
      channelId: CH_ID,
      traceId: TRACE_ID,
      surfaceId: SURFACE_ID,
      authorId: AUTHOR_ID,
      epoch: 2,
      meta: { v: 1, kind: c.kind, ...c.extra },
      rawMedia: c.media,
      senderIkSigPriv: sigKp.privateKey,
    });
    assert.ok(enc.blobCiphertext);
    assert.equal(enc.expectedBlobBytes, c.media.length + 16);
    assert.equal(enc.blobSha384, createHash("sha384").update(c.media).digest("hex"));

    const meta = decryptTraceMeta({
      cek,
      channelId: CH_ID,
      traceId: TRACE_ID,
      surfaceId: SURFACE_ID,
      authorId: AUTHOR_ID,
      epoch: 2,
      metaNonce: enc.metaNonce,
      metaCiphertext: enc.metaCiphertext,
      senderSig: enc.senderSig,
      expectedBlobBytes: enc.expectedBlobBytes,
      senderIkSigPub: sigKp.publicKey,
    });
    assert.equal(meta.kind, c.kind);
    assert.equal(meta.blob_bytes, enc.expectedBlobBytes);

    const mediaOut = decryptTraceBlob({
      channelId: CH_ID,
      traceId: TRACE_ID,
      surfaceId: SURFACE_ID,
      fek: b64Decode(String(meta.fek)),
      blobNonce: b64Decode(String(meta.blob_nonce)),
      blobCiphertext: enc.blobCiphertext,
      expectedSha384: String(meta.blob_sha384),
      expectedBlobBytes: enc.expectedBlobBytes,
      durationMs: typeof meta.duration_ms === "number" ? meta.duration_ms : undefined,
    });
    assert.deepEqual(mediaOut, c.media);
  }
});

test("trace tamper rejections and size/duration bounds", () => {
  const sigKp = crypto.sigKeygen();
  const otherKp = crypto.sigKeygen();
  const cek = randomBytes(32);
  const rawMedia = Buffer.from("OggS-audio-postcard-bytes");
  const enc = encryptTrace({
    cek,
    channelId: CH_ID,
    traceId: TRACE_ID,
    surfaceId: SURFACE_ID,
    authorId: AUTHOR_ID,
    epoch: 4,
    meta: { v: 1, kind: "audio_postcard", duration_ms: 3000 },
    rawMedia,
    senderIkSigPriv: sigKp.privateKey,
  });
  assert.ok(enc.blobCiphertext && enc.blobNonce && enc.fek && enc.blobSha384);

  const badSig = Buffer.from(enc.senderSig);
  badSig[badSig.length - 1] ^= 0x01;
  assert.throws(
    () =>
      decryptTraceMeta({
        cek,
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        authorId: AUTHOR_ID,
        epoch: 4,
        metaNonce: enc.metaNonce,
        metaCiphertext: enc.metaCiphertext,
        senderSig: badSig,
        expectedBlobBytes: enc.expectedBlobBytes,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );
  assert.throws(
    () =>
      decryptTraceMeta({
        cek,
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        authorId: AUTHOR_ID,
        epoch: 4,
        metaNonce: enc.metaNonce,
        metaCiphertext: enc.metaCiphertext,
        senderSig: enc.senderSig,
        expectedBlobBytes: enc.expectedBlobBytes + 1,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );
  assert.throws(
    () =>
      decryptTraceMeta({
        cek,
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        authorId: AUTHOR_ID,
        epoch: 4,
        metaNonce: enc.metaNonce,
        metaCiphertext: enc.metaCiphertext,
        senderSig: enc.senderSig,
        expectedBlobBytes: enc.expectedBlobBytes,
        senderIkSigPub: otherKp.publicKey,
      }),
    crypto.DecryptionError,
  );
  assert.throws(
    () =>
      decryptTraceMeta({
        cek: randomBytes(32),
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        authorId: AUTHOR_ID,
        epoch: 4,
        metaNonce: enc.metaNonce,
        metaCiphertext: enc.metaCiphertext,
        senderSig: enc.senderSig,
        expectedBlobBytes: enc.expectedBlobBytes,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );

  // Meta ciphertext bounds 16..4096
  assert.throws(() =>
    encryptTrace({
      cek,
      channelId: CH_ID,
      traceId: TRACE_ID,
      surfaceId: SURFACE_ID,
      authorId: AUTHOR_ID,
      epoch: 1,
      meta: { v: 1, kind: "pin_note", text: "x".repeat(4100) },
      senderIkSigPriv: sigKp.privateKey,
    }),
  );
  for (const badCt of [Buffer.from("short"), Buffer.alloc(4097, 1)]) {
    assert.throws(
      () =>
        decryptTraceMeta({
          cek,
          channelId: CH_ID,
          traceId: TRACE_ID,
          surfaceId: SURFACE_ID,
          authorId: AUTHOR_ID,
          epoch: 1,
          metaNonce: enc.metaNonce,
          metaCiphertext: badCt,
          senderSig: enc.senderSig,
          expectedBlobBytes: 0,
          senderIkSigPub: sigKp.publicKey,
        }),
      crypto.DecryptionError,
    );
  }

  // Audio duration checks
  for (const badDur of [15001, -1, 12.5]) {
    assert.throws(() =>
      encryptTrace({
        cek,
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        authorId: AUTHOR_ID,
        epoch: 1,
        meta: { v: 1, kind: "audio_postcard", duration_ms: badDur },
        senderIkSigPriv: sigKp.privateKey,
      }),
    );
    assert.throws(
      () =>
        decryptTraceBlob({
          channelId: CH_ID,
          traceId: TRACE_ID,
          surfaceId: SURFACE_ID,
          fek: enc.fek,
          blobNonce: enc.blobNonce,
          blobCiphertext: enc.blobCiphertext,
          expectedSha384: enc.blobSha384,
          durationMs: badDur,
        }),
      crypto.DecryptionError,
    );
  }

  // Signed meta with duration_ms=15001 fails decryptTraceMeta
  const badNonce = randomBytes(12);
  const badMetaAad = buildTraceMetaAad(CH_ID, TRACE_ID, SURFACE_ID, AUTHOR_ID, 1);
  const badMetaKey = crypto.deriveObjectKey(cek, badNonce, TRACE_ID);
  const badMetaCt = crypto.aeadEncrypt(
    badMetaKey,
    badNonce,
    Buffer.from(JSON.stringify({ v: 1, kind: "audio_postcard", duration_ms: 15001 }), "utf8"),
    badMetaAad,
  );
  const badMetaSig = crypto.sigSign(
    sigKp.privateKey,
    Buffer.concat([badMetaAad, Buffer.from("|"), badNonce, badMetaCt, Buffer.from("|0")]),
    TRACE_SIG_DOMAIN,
  );
  assert.throws(
    () =>
      decryptTraceMeta({
        cek,
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        authorId: AUTHOR_ID,
        epoch: 1,
        metaNonce: badNonce,
        metaCiphertext: badMetaCt,
        senderSig: badMetaSig,
        expectedBlobBytes: 0,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );

  // Blob tamper, wrong SHA-384, wrong expectedBlobBytes
  const badBlob = Buffer.from(enc.blobCiphertext);
  badBlob[0] ^= 0xff;
  assert.throws(
    () =>
      decryptTraceBlob({
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        fek: enc.fek,
        blobNonce: enc.blobNonce,
        blobCiphertext: badBlob,
        expectedSha384: enc.blobSha384,
      }),
    crypto.DecryptionError,
  );
  assert.throws(
    () =>
      decryptTraceBlob({
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        fek: enc.fek,
        blobNonce: enc.blobNonce,
        blobCiphertext: enc.blobCiphertext,
        expectedSha384: "0".repeat(96),
      }),
    crypto.DecryptionError,
  );
  assert.throws(
    () =>
      decryptTraceBlob({
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        fek: enc.fek,
        blobNonce: enc.blobNonce,
        blobCiphertext: enc.blobCiphertext,
        expectedSha384: enc.blobSha384,
        expectedBlobBytes: enc.expectedBlobBytes + 4,
      }),
    crypto.DecryptionError,
  );
});

function makeTraceFetch(seen, blobBytes) {
  return async (input, init = {}) => {
    const url = new URL(String(input));
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    seen.push({ method, path: url.pathname, contentType: headers.get("content-type") });

    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/traces`) {
      return new Response(
        JSON.stringify({
          channel_id: CH_ID,
          ember_warmth: 0.72,
          ember_tier: "warm",
          traces: [
            {
              id: TRACE_ID,
              channel_id: CH_ID,
              surface_id: SURFACE_ID,
              author_id: AUTHOR_ID,
              trace_kind: "audio_postcard",
              epoch: 2,
              sender_device_id: DEVICE_ID,
              ttl_hours: 48,
              meta_nonce: "AA==",
              meta_ciphertext: "BB==",
              sender_sig: "CC==",
              expected_blob_bytes: blobBytes.byteLength,
              blob_uploaded: true,
              expires_at: "2026-12-29T20:00:00Z",
              created_at: "2026-12-27T20:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/traces`) {
      const body = JSON.parse(String(init.body));
      assert.deepEqual(body, {
        id: TRACE_ID,
        surface_id: SURFACE_ID,
        trace_kind: "audio_postcard",
        epoch: 2,
        sender_device_id: DEVICE_ID,
        ttl_hours: 48,
        meta_nonce: "AA==",
        meta_ciphertext: "BB==",
        sender_sig: "CC==",
        expected_blob_bytes: blobBytes.byteLength,
      });
      return new Response(
        JSON.stringify({
          ...body,
          channel_id: CH_ID,
          author_id: AUTHOR_ID,
          blob_uploaded: false,
          expires_at: "2026-12-29T20:00:00Z",
          created_at: "2026-12-27T20:00:00Z",
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "PUT" && url.pathname === `/api/v1/channels/${CH_ID}/traces/${TRACE_ID}/blob`) {
      assert.equal(headers.get("content-type"), "application/octet-stream");
      assert.deepEqual(new Uint8Array(init.body), blobBytes);
      return new Response(
        JSON.stringify({ id: TRACE_ID, blob_uploaded: true, blob_bytes: blobBytes.byteLength }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/traces/${TRACE_ID}/blob`) {
      return new Response(blobBytes, {
        status: 200,
        headers: { "content-type": "application/octet-stream" },
      });
    }
    if (method === "DELETE" && url.pathname === `/api/v1/channels/${CH_ID}/traces/${TRACE_ID}`) {
      return new Response(null, { status: 204 });
    }
    return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
  };
}

for (const mode of ["node", "portable"]) {
  test(`trace REST endpoints (${mode} client)`, async () => {
    const seen = [];
    const blobBytes = new Uint8Array([1, 2, 3, 4, 255, 0]);
    const fetchImpl = makeTraceFetch(seen, blobBytes);
    const client =
      mode === "node"
        ? new CampfireClient("https://campfire.example", {
            accessToken: "tok_test",
            deviceId: DEVICE_ID,
            fetchImpl,
          })
        : new CampfirePortableClient("https://campfire.example", {
            crypto: createNodeCryptoProvider(),
            accessToken: "tok_test",
            deviceId: DEVICE_ID,
            fetchImpl,
          });

    const listed = await client.listChannelTraces(CH_ID);
    assert.equal(listed.channel_id, CH_ID);
    assert.equal(listed.ember_warmth, 0.72);
    assert.equal(listed.ember_tier, "warm");
    assert.equal(listed.traces.length, 1);
    assert.equal(listed.traces[0].trace_id, TRACE_ID);
    assert.equal(listed.traces[0].blob_uploaded, true);

    const created = await client.createChannelTrace(CH_ID, {
      traceId: TRACE_ID,
      surfaceId: SURFACE_ID,
      traceKind: "audio_postcard",
      epoch: 2,
      metaNonce: "AA==",
      metaCiphertext: "BB==",
      senderSig: "CC==",
      expectedBlobBytes: blobBytes.byteLength,
      ttlHours: 48,
    });
    assert.equal(created.trace_id, TRACE_ID);
    assert.equal(created.expected_blob_bytes, blobBytes.byteLength);
    assert.equal(created.blob_uploaded, false);

    const up = await client.uploadTraceBlob(CH_ID, TRACE_ID, blobBytes);
    assert.equal(up.blob_uploaded, true);

    const dl = await client.downloadTraceBlob(CH_ID, TRACE_ID);
    assert.deepEqual(new Uint8Array(dl), blobBytes);

    await assert.rejects(() => client.downloadTraceBlob(CH_ID, TRACE_ID, { maxBytes: 3 }));

    await client.deleteChannelTrace(CH_ID, TRACE_ID);

    await assert.rejects(() =>
      client.createChannelTrace(CH_ID, {
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        traceKind: "invalid",
        epoch: 1,
        metaNonce: "AA==",
        metaCiphertext: "BB==",
        senderSig: "CC==",
      }),
    );
    await assert.rejects(() =>
      client.createChannelTrace(CH_ID, {
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID,
        traceKind: "pin_note",
        epoch: 1,
        metaNonce: "AA==",
        metaCiphertext: "BB==",
        senderSig: "CC==",
        expectedBlobBytes: -1,
      }),
    );

    assert.deepEqual(
      seen.map((s) => `${s.method} ${s.path}`),
      [
        `GET /api/v1/channels/${CH_ID}/traces`,
        `POST /api/v1/channels/${CH_ID}/traces`,
        `PUT /api/v1/channels/${CH_ID}/traces/${TRACE_ID}/blob`,
        `GET /api/v1/channels/${CH_ID}/traces/${TRACE_ID}/blob`,
        `GET /api/v1/channels/${CH_ID}/traces/${TRACE_ID}/blob`,
        `DELETE /api/v1/channels/${CH_ID}/traces/${TRACE_ID}`,
      ],
    );
  });
}
