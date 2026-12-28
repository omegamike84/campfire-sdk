import assert from "node:assert/strict";
import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ATTACHMENT_BLOCK_SIZE,
  ATTACHMENT_SMALL_BUCKETS,
  CF_PAD_HEADER_LEN,
  CF_PAD_MAGIC,
  CF_PAD_VERSION,
  CampfireClient,
  MAX_MESSAGE_PAD_PLAINTEXT,
  MESSAGE_PAD_BUCKETS,
  crypto,
  padAttachmentPayload,
  padMessagePayload,
  parseMessageEnvelope,
  parsePhase165WsEvent,
  unpadAttachmentPayload,
  unpadMessagePayload,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(__dirname, "../../vectors/pqc_privacy_v1_vectors.json");

function loadVectors(): Record<string, any> {
  return JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
}

test("pqc_privacy_v1_vectors message padding & legacy passthrough", () => {
  const vec = loadVectors();
  const c = vec.constants;
  assert.equal(Buffer.from(CF_PAD_MAGIC).toString("hex"), c.cf_pad_magic_hex);
  assert.equal(CF_PAD_HEADER_LEN, c.cf_pad_header_len);
  assert.equal(CF_PAD_VERSION, c.cf_pad_version);
  assert.deepEqual([...MESSAGE_PAD_BUCKETS], c.message_pad_buckets);
  assert.equal(MAX_MESSAGE_PAD_PLAINTEXT, c.max_message_pad_plaintext);
  assert.deepEqual([...ATTACHMENT_SMALL_BUCKETS], c.attachment_small_buckets);
  assert.equal(ATTACHMENT_BLOCK_SIZE, c.attachment_block_size);

  for (const item of vec.message_pad_cases) {
    const raw = item.raw_hex
      ? Buffer.from(item.raw_hex, "hex")
      : Buffer.alloc(item.raw_len, "m");
    const padded = padMessagePayload(raw);
    assert.equal(padded.byteLength, item.bucket_len);
    assert.equal(nodeCrypto.createHash("sha384").update(raw).digest("hex"), item.raw_sha384);
    assert.equal(nodeCrypto.createHash("sha384").update(padded).digest("hex"), item.padded_sha384);
    if (item.padded_hex) {
      assert.equal(Buffer.from(padded).toString("hex"), item.padded_hex);
    }
    assert.deepEqual(Buffer.from(unpadMessagePayload(padded)), Buffer.from(raw));
  }

  assert.throws(() => padMessagePayload(new Uint8Array(MAX_MESSAGE_PAD_PLAINTEXT + 1)));

  const legacy = Buffer.from(vec.legacy_passthrough_hex, "hex");
  assert.deepEqual(Buffer.from(unpadMessagePayload(legacy)), legacy);
  assert.equal(parseMessageEnvelope(legacy).body, "legacy");
});

test("pqc_privacy_v1_vectors malformed padding rejected", () => {
  const vec = loadVectors();
  for (const bad of vec.malformed_message_pad_cases) {
    assert.throws(() => unpadMessagePayload(Buffer.from(bad.hex, "hex")));
  }
});

test("pqc_privacy_v1_vectors attachment padding & roundtrip", () => {
  const vec = loadVectors();
  const fillMap: Record<string, string> = {
    empty: "",
    exact_4096: "A",
    spill_16384: "B",
    exact_65536: "C",
    spill_131072: "D",
    clamped_max: "E",
  };
  for (const item of vec.attachment_pad_cases) {
    const fill = fillMap[item.label];
    const raw = fill ? Buffer.alloc(item.raw_len, fill) : Buffer.alloc(0);
    const padded = padAttachmentPayload(raw, item.max_plaintext_bytes);
    assert.equal(padded.byteLength, item.bucket_len);
    assert.equal(nodeCrypto.createHash("sha384").update(raw).digest("hex"), item.raw_sha384);
    assert.equal(nodeCrypto.createHash("sha384").update(padded).digest("hex"), item.padded_sha384);
    assert.deepEqual(
      Buffer.from(unpadAttachmentPayload(padded, item.max_plaintext_bytes)),
      raw,
    );
  }

  const rt = vec.attachment_pad_roundtrip;
  const raw = Buffer.from(rt.raw_hex, "hex");
  const enc = crypto.encryptAttachmentBlob({
    plaintext: raw,
    channelId: rt.channel_id,
    attachmentId: rt.attachment_id,
    fileKey: Buffer.from(rt.file_key_hex, "hex"),
    nonce: Buffer.from(rt.nonce_hex, "hex"),
    pad: true,
  });
  assert.equal(enc.padV, 1);
  assert.equal(enc.sha384, rt.raw_sha384);
  assert.equal(enc.aad.toString("utf8"), rt.aad_utf8);
  assert.equal(enc.ciphertext.toString("hex"), rt.ciphertext_hex);

  const dec = crypto.decryptAttachmentBlob({
    ciphertext: enc.ciphertext,
    channelId: rt.channel_id,
    attachmentId: rt.attachment_id,
    fileKey: enc.fileKey,
    nonce: enc.nonce,
    expectedSha384: enc.sha384,
    padV: 1,
  });
  assert.deepEqual(dec, raw);
  assert.throws(() =>
    crypto.decryptAttachmentBlob({
      ciphertext: enc.ciphertext,
      channelId: rt.channel_id,
      attachmentId: rt.attachment_id,
      fileKey: enc.fileKey,
      nonce: enc.nonce,
      expectedSha384: enc.sha384,
      padV: 2,
    }),
  );
});

test("pqc_privacy_v1_vectors deniable DM envelope", () => {
  const vec = loadVectors();
  const dm = vec.deniable_dm_envelope;
  const cek = Buffer.from(dm.cek_hex, "hex");
  const nonce = Buffer.from(dm.nonce_hex, "hex");
  const rawPt = Buffer.from(dm.raw_plaintext_utf8, "utf8");
  const enc = crypto.encryptMessage({
    cek,
    channelId: dm.channel_id,
    objUuid: dm.message_id,
    authorId: dm.author_id,
    epoch: dm.epoch,
    plaintext: rawPt,
    nonce,
    pad: true,
  });
  assert.equal(enc.aad.toString("utf8"), dm.aad_utf8);
  assert.equal(enc.ciphertext.toString("hex"), dm.ciphertext_hex);
  const dec = crypto.decryptMessage({
    cek,
    channelId: dm.channel_id,
    objUuid: dm.message_id,
    authorId: dm.author_id,
    epoch: dm.epoch,
    nonce,
    ciphertext: enc.ciphertext,
  });
  assert.deepEqual(dec, rawPt);
  assert.equal(parseMessageEnvelope(dec).body, "deniable secret hello");
});

test("CampfireClient deniable send, fail-closed decrypt, retention & ack", async () => {
  const cek = Buffer.alloc(32, 0x55);
  const dmId = "01950000-0000-7000-8000-00000000d901";
  const userId = "01950000-0000-7000-8000-00000000u001";
  const deviceId = "01950000-0000-7000-8000-00000000dev1";
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const selfSig = crypto.signDeviceSelfSig(
    sigKp.privateKey,
    deviceId,
    sigKp.publicKey,
    kemKp.publicKey,
  );

  const fetchMock: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (url.pathname.endsWith("/messages")) {
      return new Response(JSON.stringify({ ...body, channel_id: dmId, author_id: userId }), {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.pathname.endsWith("/keys")) {
      return new Response(
        JSON.stringify([
          {
            device_id: deviceId,
            user_id: userId,
            ik_sig_pub: crypto.b64Encode(sigKp.publicKey),
            dk_kem_pub: crypto.b64Encode(kemKp.publicKey),
            device_self_sig: crypto.b64Encode(selfSig),
            fingerprint_sha384: crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex"),
          },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.pathname.endsWith("/retention")) {
      return new Response(
        JSON.stringify({
          channel_id: dmId,
          disappearing_ttl_seconds: body.disappearing_ttl_seconds ?? null,
          retention_mode: body.retention_mode ?? "archive",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.pathname.endsWith("/acks")) {
      return new Response(
        JSON.stringify({
          dm_id: dmId,
          acked_count: (body.message_ids ?? []).length,
          purged_message_ids: body.message_ids ?? [],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
  };

  const client = new CampfireClient("https://campfire.example", {
    accessToken: "tok",
    userId,
    deviceId,
    sigKeypair: sigKp,
    fetchImpl: fetchMock,
  });
  client.setChannelCek(dmId, 1, cek);

  // Phase 16.6: deniable_dm_v1 strictly requires an active SPQR ratchet session.
  await assert.rejects(
    () => client.sendMessage(dmId, "private ping", { deniable: true, pad: true }),
    /SPQR ratchet/,
  );

  const { SpqrDoubleRatchet } = await import("../src/ratchet.ts");
  const bobDhKp = await globalThis.crypto.subtle.generateKey("X25519", true, ["deriveBits"]);
  const bobDhPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", bobDhKp.publicKey));
  const bobDhPkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", bobDhKp.privateKey));
  const bobDhPriv = bobDhPkcs8.subarray(bobDhPkcs8.byteLength - 32);
  const bobPqKp = crypto.mlkem768Keygen();
  const shared = new Uint8Array(32).fill(0x42);
  const aliceR = await SpqrDoubleRatchet.initAlice({
    dmId,
    sharedSecret: shared,
    remoteDhPub: bobDhPub,
    remotePqPub: bobPqKp.publicKey,
  });
  const bobR = SpqrDoubleRatchet.initBob({
    dmId,
    sharedSecret: shared,
    localDhPriv: bobDhPriv,
    localDhPub: bobDhPub,
    localPqPriv: bobPqKp.privateKey,
    localPqPub: bobPqKp.publicKey,
  });
  client.setDmRatchet(dmId, aliceR);

  const sent = await client.sendMessage(dmId, "private ping", { deniable: true, pad: true });
  assert.equal(sent.sender_sig, null);
  assert.ok(sent.ratchet_header);
  const ptLen = crypto.b64Decode(String(sent.ciphertext)).length - crypto.AES256GCM_TAG_LEN;
  assert.ok(MESSAGE_PAD_BUCKETS.includes(ptLen));

  client.setDmRatchet(dmId, bobR);
  await assert.rejects(() => client.decryptMessagePayload(sent, { allowDeniable1to1: false }));
  const dec = await client.decryptMessagePayload(
    { ...sent, requires_delivery_ack: true },
    { allowDeniable1to1: true },
  );
  assert.equal(dec.envelope.body, "private ping");
  assert.equal(dec.signature_valid, false);
  assert.equal(dec.deniable, true);
  assert.equal(dec.requires_delivery_ack, true);

  // Empty-string sender_sig must be rejected fail-closed even on 1:1 DM
  await assert.rejects(() =>
    client.decryptMessagePayload({ ...sent, sender_sig: "" }, { allowDeniable1to1: true }),
  );

  const ret = await client.setDmRetention(dmId, null, "delete_on_delivery");
  assert.equal(ret.retention_mode, "delete_on_delivery");

  const ack = await client.ackDmMessages(dmId, [String(sent.id)]);
  assert.equal(ack.acked_count, 1);

  assert.deepEqual(
    parsePhase165WsEvent({
      type: "dm_server_purged",
      payload: { channel_id: "DM-1", message_ids: ["MSG-A"] },
    }),
    { type: "dm_server_purged", channel_id: "dm-1", message_ids: ["msg-a"] },
  );
});
