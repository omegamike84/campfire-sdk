import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { CampfireClient, CampfireClientError, crypto, validateP2pFileOffer } from "../src/index.ts";

const here = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(here, "../../vectors/p2p_file_v1_vectors.json");

const DM_ID = "01950000-0000-7000-8000-000000000d01";
const CALL_ID = "01950000-0000-7000-8000-00000000c001";
const TX_ID = "01950000-0000-7000-8000-00000000f101";
const ATT_ID = "01950000-0000-7000-8000-00000000e201";
const ALICE_ID = "01950000-0000-7000-8000-00000000a001";
const BOB_ID = "01950000-0000-7000-8000-00000000b002";
const ALICE_DEV = "01950000-0000-7000-8000-00000000da01";
const BOB_DEV = "01950000-0000-7000-8000-00000000db02";

function sampleCall(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    call_id: CALL_ID,
    dm_id: DM_ID,
    initiator_id: ALICE_ID,
    initiator_handle: "alice@home.example",
    call_type: "video",
    status: "ringing",
    host_domain: "home.example",
    host_api_base_url: "https://home.example",
    is_federated: false,
    is_group: false,
    ring_expires_in_seconds: 38.5,
    ringing_user_ids: [BOB_ID],
    accepted_user_ids: [ALICE_ID],
    declined_user_ids: [],
    created_at: "2026-12-27T14:00:00Z",
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

test("verifies 100% of vectors/p2p_file_v1_vectors.json byte-for-byte", () => {
  const results = crypto.verifyP2pFileVectors(vectorsPath);
  assert.ok(Object.keys(results).length > 0);
  for (const [name, ok] of Object.entries(results)) {
    assert.equal(ok, true, `P2P vector check failed: ${name}`);
  }
});

test("P2P signaling round-trip and fail-closed signature rejection", () => {
  const cek = randomBytes(32);
  const sigKp = crypto.sigKeygen();
  const pt = Buffer.from('{"transfer_id":"tx-1","filename":"big.iso","size_bytes":100}', "utf8");

  const enc = crypto.encryptP2pSignal({
    cek,
    dmId: DM_ID,
    transferId: TX_ID,
    senderUserId: ALICE_ID,
    epoch: 2,
    plaintext: pt,
    senderIkSigPriv: sigKp.privateKey,
  });
  assert.equal(enc.nonce.length, 12);
  assert.equal(enc.senderSig.length, crypto.HYBRID_SIG_LEN);

  const dec = crypto.decryptP2pSignal({
    cek,
    dmId: DM_ID,
    transferId: TX_ID,
    senderUserId: ALICE_ID,
    epoch: 2,
    nonce: enc.nonce,
    ciphertext: enc.ciphertext,
    senderSig: enc.senderSig,
    senderIkSigPub: sigKp.publicKey,
  });
  assert.ok(dec.equals(pt));

  const badEd = Buffer.from(enc.senderSig);
  badEd[0] ^= 1;
  assert.throws(
    () =>
      crypto.decryptP2pSignal({
        cek,
        dmId: DM_ID,
        transferId: TX_ID,
        senderUserId: ALICE_ID,
        epoch: 2,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        senderSig: badEd,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );

  const badMl = Buffer.from(enc.senderSig);
  badMl[badMl.length - 1] ^= 1;
  assert.throws(
    () =>
      crypto.decryptP2pSignal({
        cek,
        dmId: DM_ID,
        transferId: TX_ID,
        senderUserId: ALICE_ID,
        epoch: 2,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        senderSig: badMl,
        senderIkSigPub: sigKp.publicKey,
      }),
    crypto.DecryptionError,
  );

  assert.throws(
    () =>
      crypto.encryptP2pSignal({
        cek,
        dmId: DM_ID,
        transferId: TX_ID,
        senderUserId: ALICE_ID,
        epoch: 1,
        plaintext: Buffer.alloc(crypto.P2P_MAX_CIPHERTEXT_LEN),
        senderIkSigPriv: sigKp.privateKey,
      }),
    /maximum/,
  );
});

test("CFP2 streaming transfer handles multi-chunk, 0-byte, and strict rejections", () => {
  const fileKey = randomBytes(32);
  const data = randomBytes(crypto.P2P_DEFAULT_CHUNK_SIZE * 2 + 1234);
  const expectedSha = createHash("sha384").update(data).digest("hex");

  const sender = new crypto.P2pFileTransferSender({
    transferId: TX_ID,
    fileKey,
    sizeBytes: data.length,
  });
  const frames = sender.encryptAllChunks(data);
  assert.equal(frames.length, 3);
  assert.equal(sender.isDone, true);
  assert.equal(sender.sha384Hex, expectedSha);

  const receiver = new crypto.P2pFileTransferReceiver({
    transferId: TX_ID,
    fileKey,
    sizeBytes: data.length,
    expectedSha384: expectedSha,
  });
  const chunks: Buffer[] = [];
  for (let i = 0; i < frames.length; i += 1) {
    const { plaintext, isFinal } = receiver.receiveChunk(frames[i]);
    assert.equal(isFinal, i === frames.length - 1);
    chunks.push(plaintext);
  }
  assert.ok(Buffer.concat(chunks).equals(data));
  assert.equal(receiver.isDone, true);

  // Frame after FLAG_FINAL rejected
  assert.throws(() => receiver.receiveChunk(frames[frames.length - 1]), crypto.DecryptionError);

  // 0-byte file
  const zSha = createHash("sha384").update(Buffer.alloc(0)).digest("hex");
  const zSender = new crypto.P2pFileTransferSender({
    transferId: TX_ID,
    fileKey,
    sizeBytes: 0,
  });
  const zFrames = zSender.encryptAllChunks(Buffer.alloc(0));
  assert.equal(zFrames.length, 1);
  const zRecv = new crypto.P2pFileTransferReceiver({
    transferId: TX_ID,
    fileKey,
    sizeBytes: 0,
    expectedSha384: zSha,
  });
  const zDec = zRecv.receiveChunk(zFrames[0]);
  assert.equal(zDec.plaintext.length, 0);
  assert.equal(zDec.isFinal, true);

  // Out-of-order chunk rejected
  const rOoo = new crypto.P2pFileTransferReceiver({
    transferId: TX_ID,
    fileKey,
    sizeBytes: data.length,
    expectedSha384: expectedSha,
  });
  assert.throws(() => rOoo.receiveChunk(frames[1]), crypto.DecryptionError);
  assert.equal(rOoo.isFailed, true);

  // Bad magic & bad flags
  const badMagic = Buffer.from(frames[0]);
  Buffer.from("NOPE").copy(badMagic, 0);
  assert.throws(
    () => crypto.decryptP2pChunk({ fileKey, transferId: TX_ID, frame: badMagic }),
    crypto.DecryptionError,
  );
  const badFlags = Buffer.from(frames[0]);
  badFlags[4] = 2;
  assert.throws(
    () => crypto.decryptP2pChunk({ fileKey, transferId: TX_ID, frame: badFlags }),
    crypto.DecryptionError,
  );

  // SHA-384 mismatch rejected on final chunk
  const rBadSha = new crypto.P2pFileTransferReceiver({
    transferId: TX_ID,
    fileKey,
    sizeBytes: data.length,
    expectedSha384: "0".repeat(96),
  });
  assert.throws(() => {
    for (const f of frames) rBadSha.receiveChunk(f);
  }, crypto.DecryptionError);
  assert.equal(rBadSha.isFailed, true);
});

test("attachment crypto AAD and SHA-384 verification + offer validation", () => {
  const pt = Buffer.from("secret DM photo bytes", "utf8");
  const enc = crypto.encryptAttachmentBlob({
    plaintext: pt,
    channelId: DM_ID,
    attachmentId: ATT_ID,
  });
  assert.equal(enc.aad.toString("utf8"), `campfire-file-v1|${DM_ID}|${ATT_ID}`);
  const dec = crypto.decryptAttachmentBlob({
    ciphertext: enc.ciphertext,
    channelId: DM_ID,
    attachmentId: ATT_ID,
    fileKey: enc.fileKey,
    nonce: enc.nonce,
    expectedSha384: enc.sha384,
  });
  assert.ok(dec.equals(pt));

  assert.throws(
    () =>
      crypto.decryptAttachmentBlob({
        ciphertext: enc.ciphertext,
        channelId: DM_ID,
        attachmentId: ATT_ID,
        fileKey: enc.fileKey,
        nonce: enc.nonce,
        isPreview: true,
      }),
    crypto.DecryptionError,
  );

  assert.throws(
    () =>
      crypto.decryptAttachmentBlob({
        ciphertext: enc.ciphertext,
        channelId: DM_ID,
        attachmentId: ATT_ID,
        fileKey: enc.fileKey,
        nonce: enc.nonce,
        expectedSha384: "f".repeat(96),
      }),
    crypto.DecryptionError,
  );

  validateP2pFileOffer({
    transfer_id: TX_ID,
    filename: "ok.bin",
    size_bytes: 12,
    sha384: "a".repeat(96),
    file_key_b64: crypto.b64Encode(randomBytes(32)),
    mime: "application/octet-stream",
    chunk_size: 65536,
  });
  assert.throws(
    () =>
      validateP2pFileOffer({
        transfer_id: TX_ID,
        filename: "bad.bin",
        size_bytes: 1,
        sha384: "A".repeat(96),
        file_key_b64: "AAAA",
        mime: "application/octet-stream",
        chunk_size: 65536,
      }),
    /96 lowercase/,
  );
});

test("DM calling local + federated join enforces strict cross-origin token isolation", async () => {
  const cek = randomBytes(32);
  let remoteCalls = 0;

  const homeFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    if (method === "GET" && url.pathname === `/api/v1/dms/${DM_ID}/call`) {
      return jsonResponse(null);
    }
    if (method === "POST" && url.pathname === `/api/v1/dms/${DM_ID}/call/ring`) {
      assert.deepEqual(JSON.parse(String(init?.body)), { call_type: "video" });
      return jsonResponse(sampleCall());
    }
    if (method === "POST" && url.pathname === `/api/v1/dms/${DM_ID}/call/accept`) {
      return jsonResponse({
        call: sampleCall({
          status: "active",
          is_federated: true,
          host_domain: "peer.example",
          host_api_base_url: "https://peer.example",
        }),
        federated_join: {
          host_domain: "peer.example",
          host_api_base_url: "https://peer.example",
          passport: "cfp1.hdr.pay.sig",
          dm_id: DM_ID,
        },
      });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${DM_ID}/join`) {
      return jsonResponse({
        livekit_url: "wss://lk.home.example",
        token: "lk-local-jwt",
        room_name: `cf-${DM_ID}`,
        expires_in_seconds: 600,
        reservation_expires_in_seconds: 120,
        current_key_epoch: 2,
        room_snapshot: {},
      });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${DM_ID}/streams/start`) {
      return jsonResponse({ channel_id: DM_ID, effective_preset: "720p30" });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${DM_ID}/streams/stop`) {
      return jsonResponse({ channel_id: DM_ID, stopped: true });
    }
    if (method === "POST" && url.pathname === `/api/v1/dms/${DM_ID}/call/decline`) {
      return jsonResponse({ call: sampleCall({ status: "active" }), ended: true, reason: "busy" });
    }
    if (method === "POST" && url.pathname === `/api/v1/dms/${DM_ID}/call/end`) {
      return jsonResponse({ call: sampleCall({ status: "active" }), ended: true, reason: "ended" });
    }
    return jsonResponse({ detail: "not found" }, 404);
  };

  const remoteFetch: typeof fetch = async (input, init) => {
    remoteCalls += 1;
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    const auth = headers.get("authorization");
    assert.notEqual(auth, "Bearer HOME_SECRET_TOKEN");
    if (url.pathname === "/api/v1/federation/guest/exchange") {
      assert.equal(auth, null);
      return jsonResponse({
        access_token: "REMOTE_GUEST_JWT",
        expires_in_seconds: 300,
        device_id: BOB_DEV,
        peer_domain: "home.example",
        allow_stream_broadcast: false,
        accessible_channels: [],
        user: {
          id: BOB_ID,
          username: "bob",
          display_name: "Bob",
          home_domain: "home.example",
          handle: "bob@home.example",
          role: "guest",
          is_remote: true,
        },
      });
    }
    if (url.pathname === `/api/v1/channels/${DM_ID}/join`) {
      assert.equal(auth, "Bearer REMOTE_GUEST_JWT");
      return jsonResponse({
        livekit_url: "wss://lk.peer.example",
        token: "lk-fed-jwt",
        room_name: `cf-${DM_ID}`,
        expires_in_seconds: 600,
        reservation_expires_in_seconds: 120,
        current_key_epoch: 2,
        room_snapshot: {},
      });
    }
    return jsonResponse({}, 404);
  };

  const client = new CampfireClient("https://home.example", {
    accessToken: "HOME_SECRET_TOKEN",
    fetchImpl: homeFetch,
  });
  client.setChannelCek(DM_ID, 2, cek);

  assert.equal(await client.getDmCall(DM_ID), null);
  const ring = await client.ringDmCall(DM_ID, "video");
  assert.equal(ring.call_id, CALL_ID);

  const accepted = await client.acceptDmCall(DM_ID, CALL_ID);
  assert.ok(accepted.federated_join);

  const localJoin = await client.joinDmCall(DM_ID);
  assert.equal(localJoin.is_federated, false);
  assert.ok(localJoin.mek?.equals(crypto.deriveMek(cek, DM_ID, 2)));

  const fedJoin = await client.joinDmCall(DM_ID, {
    federatedJoin: accepted.federated_join,
    hostFetchImpl: remoteFetch,
  });
  assert.equal(fedJoin.is_federated, true);
  assert.equal(fedJoin.host_domain, "peer.example");
  assert.ok(fedJoin.mek?.equals(crypto.deriveMek(cek, DM_ID, 2)));
  assert.equal(remoteCalls, 2);

  await assert.rejects(
    () =>
      client.joinDmCall(DM_ID, {
        federatedJoin: {
          host_domain: "evil.example",
          host_api_base_url: "http://evil.example",
          passport: "cfp1.a.b.c",
          dm_id: DM_ID,
        },
      }),
    CampfireClientError,
  );

  assert.equal((await client.startStream(DM_ID)).effective_preset, "720p30");
  assert.equal((await client.stopStream(DM_ID)).stopped, true);
  assert.equal((await client.declineDmCall(DM_ID, CALL_ID, { reason: "busy" })).ended, true);
  assert.equal((await client.endDmCall(DM_ID, { callId: CALL_ID })).ended, true);
});

test("attachments, ICE config, and fail-closed P2P signal client flows", async () => {
  const cek = randomBytes(32);
  const aliceSig = crypto.sigKeygen();
  const aliceKem = crypto.kemKeygen();
  const selfSig = crypto.signDeviceSelfSig(
    aliceSig.privateKey,
    ALICE_DEV,
    aliceSig.publicKey,
    aliceKem.publicKey,
  );
  const blob = Buffer.from([1, 2, 3, 4, 5, 6]);
  const prev = Buffer.from([7, 8, 9, 10]);
  let capturedSignal: Record<string, any> = {};

  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);
    if (method === "POST" && url.pathname === `/api/v1/channels/${DM_ID}/attachments`) {
      assert.equal(headers.get("content-type"), "application/octet-stream");
      assert.equal(headers.get("x-attachment-id"), ATT_ID);
      assert.ok(Buffer.from(init?.body as Uint8Array).equals(blob));
      return jsonResponse({ attachment_id: ATT_ID, ciphertext_byte_size: blob.length }, 201);
    }
    if (method === "POST" && url.pathname === `/api/v1/attachments/${ATT_ID}/preview`) {
      return jsonResponse({ attachment_id: ATT_ID, has_preview: true }, 201);
    }
    if (method === "GET" && url.pathname === `/api/v1/attachments/${ATT_ID}`) {
      return new Response(blob, { status: 200 });
    }
    if (method === "GET" && url.pathname === `/api/v1/attachments/${ATT_ID}/preview`) {
      return new Response(prev, { status: 200 });
    }
    if (method === "GET" && url.pathname === "/api/v1/p2p/ice-servers") {
      return jsonResponse({
        ice_servers: [
          { urls: ["stun:stun.example:3478"] },
          { urls: ["turns:turn.example:5349"], username: "12345:u", credential: "hmac" },
        ],
      });
    }
    if (method === "POST" && url.pathname === `/api/v1/dms/${DM_ID}/p2p-signal`) {
      capturedSignal = JSON.parse(String(init?.body));
      return jsonResponse({ ok: true, relayed: "local" });
    }
    if (method === "GET" && url.pathname === `/api/v1/dms/${DM_ID}/keys`) {
      return jsonResponse([
        {
          user_id: ALICE_ID,
          username: "alice",
          device_id: ALICE_DEV,
          ik_sig_pub: crypto.b64Encode(aliceSig.publicKey),
          dk_kem_pub: crypto.b64Encode(aliceKem.publicKey),
          device_self_sig: crypto.b64Encode(selfSig),
          fingerprint_sha384: crypto.sigFingerprintSha384(aliceSig.publicKey).toString("hex"),
        },
      ]);
    }
    return jsonResponse({}, 404);
  };

  const client = new CampfireClient("https://home.example", {
    accessToken: "TOKEN",
    userId: ALICE_ID,
    deviceId: ALICE_DEV,
    sigKeypair: aliceSig,
    fetchImpl: mockFetch,
  });
  client.setChannelCek(DM_ID, 2, cek);

  const up = await client.uploadAttachment(DM_ID, blob, { attachmentId: ATT_ID });
  assert.equal(up.attachment_id, ATT_ID);
  assert.equal((await client.uploadAttachmentPreview(ATT_ID, prev)).has_preview, true);
  assert.ok((await client.downloadAttachment(ATT_ID)).equals(blob));
  assert.ok((await client.downloadAttachmentPreview(ATT_ID)).equals(prev));

  const ice = await client.getIceServers();
  assert.equal(ice.length, 2);
  assert.deepEqual(ice[0].urls, ["stun:stun.example:3478"]);
  assert.equal(ice[1].username, "12345:u");

  const relay = await client.sendP2pSignalEncrypted({
    dmId: DM_ID,
    transferId: TX_ID,
    targetUserId: BOB_ID,
    signalType: "offer",
    epoch: 2,
    payload: { transfer_id: TX_ID, size_bytes: 42 },
  });
  assert.deepEqual(relay, { ok: true, relayed: "local" });

  const wsEvent = { ...capturedSignal, dm_id: DM_ID, sender_user_id: ALICE_ID };
  const dec = await client.decryptP2pSignalEvent(wsEvent);
  assert.deepEqual(JSON.parse(dec.toString("utf8")), { transfer_id: TX_ID, size_bytes: 42 });

  // Fail-closed: tampered sender_sig rejected before AES decrypt (even with wrong CEK)
  const badSig = Buffer.from(crypto.b64Decode(wsEvent.sender_sig));
  badSig[badSig.length - 1] ^= 1;
  await assert.rejects(
    () =>
      client.decryptP2pSignalEvent(
        { ...wsEvent, sender_sig: crypto.b64Encode(badSig) },
        { cek: randomBytes(32) },
      ),
    crypto.DecryptionError,
  );
});
