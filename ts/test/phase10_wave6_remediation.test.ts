import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

import {
  buildTraceBlobAad,
  buildTraceMetaAad,
  crypto,
  decryptTraceBlob,
  decryptTraceMeta,
  encryptTrace,
} from "../src/index.ts";
import { b64Decode } from "../src/bytes.ts";

const CH_ID = "11111111-1111-4111-8111-111111111111";
const TRACE_ID = "22222222-2222-4222-8222-222222222222";
const AUTHOR_ID = "33333333-3333-4333-8333-333333333333";
const SURFACE_ID = "Trace_noticeboard_01";

test("trace AAD preserves surface_id case and trims whitespace", () => {
  assert.deepEqual(
    buildTraceMetaAad(CH_ID.toUpperCase(), TRACE_ID.toUpperCase(), `  ${SURFACE_ID}  `, AUTHOR_ID.toUpperCase(), 7),
    Buffer.from(`campfire-trace-meta-v1|${CH_ID}|${TRACE_ID}|${SURFACE_ID}|${AUTHOR_ID}|7`, "utf8"),
  );
  assert.deepEqual(
    buildTraceBlobAad(CH_ID.toUpperCase(), TRACE_ID.toUpperCase(), ` ${SURFACE_ID} `),
    Buffer.from(`campfire-trace-blob-v1|${CH_ID}|${TRACE_ID}|${SURFACE_ID}`, "utf8"),
  );
});

test("trace encrypt emits canonical fek_b64 and blob_nonce_b64 and rejects wrong surface_id case", () => {
  const sigKp = crypto.sigKeygen();
  const cek = randomBytes(32);
  const rawMedia = Buffer.from("OggS-noticeboard-media");

  const enc = encryptTrace({
    cek,
    channelId: CH_ID,
    traceId: TRACE_ID,
    surfaceId: SURFACE_ID,
    authorId: AUTHOR_ID,
    epoch: 7,
    meta: { v: 1, kind: "audio_postcard", duration_ms: 2500 },
    rawMedia,
    senderIkSigPriv: sigKp.privateKey,
  });
  assert.ok(enc.blobCiphertext);

  const meta = decryptTraceMeta({
    cek,
    channelId: CH_ID,
    traceId: TRACE_ID,
    surfaceId: SURFACE_ID,
    authorId: AUTHOR_ID,
    epoch: 7,
    metaNonce: enc.metaNonce,
    metaCiphertext: enc.metaCiphertext,
    senderSig: enc.senderSig,
    expectedBlobBytes: enc.expectedBlobBytes,
    senderIkSigPub: sigKp.publicKey,
  });
  assert.ok("fek_b64" in meta);
  assert.ok("blob_nonce_b64" in meta);
  assert.equal("fek" in meta, false);
  assert.equal("blob_nonce" in meta, false);

  assert.throws(
    () =>
      decryptTraceMeta({
        cek,
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID.toLowerCase(),
        authorId: AUTHOR_ID,
        epoch: 7,
        metaNonce: enc.metaNonce,
        metaCiphertext: enc.metaCiphertext,
        senderSig: enc.senderSig,
        expectedBlobBytes: enc.expectedBlobBytes,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );

  const plaintext = decryptTraceBlob({
    channelId: CH_ID,
    traceId: TRACE_ID,
    surfaceId: SURFACE_ID,
    fek: b64Decode(String(meta.fek_b64)),
    blobNonce: b64Decode(String(meta.blob_nonce_b64)),
    blobCiphertext: enc.blobCiphertext,
    expectedSha384: String(meta.blob_sha384),
    expectedBlobBytes: enc.expectedBlobBytes,
  });
  assert.deepEqual(plaintext, rawMedia);

  assert.throws(
    () =>
      decryptTraceBlob({
        channelId: CH_ID,
        traceId: TRACE_ID,
        surfaceId: SURFACE_ID.toLowerCase(),
        fek: b64Decode(String(meta.fek_b64)),
        blobNonce: b64Decode(String(meta.blob_nonce_b64)),
        blobCiphertext: enc.blobCiphertext,
        expectedSha384: String(meta.blob_sha384),
        expectedBlobBytes: enc.expectedBlobBytes,
      }),
    crypto.DecryptionError,
  );
});
