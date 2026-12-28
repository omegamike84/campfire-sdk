import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import test from "node:test";
import {
  CampfireClient,
  CampfirePortableClient,
  createNodeCryptoProvider,
  crypto,
} from "../src/index.ts";

test("custom emojis list, download, verify-before-decrypt (node & portable)", async () => {
  const sigKp = crypto.sigKeygen();
  const emojiKey = Buffer.alloc(32, 0x42);
  const fek = Buffer.alloc(32, 0x24);
  const fekNonce = Buffer.alloc(12, 0x11);
  const blobNonce = Buffer.alloc(12, 0x22);
  const emojiId = "01950000-0000-7000-8000-00000000e101";
  const devId = "01950000-0000-7000-8000-00000000d101";
  const shortcode = "fire_cat";
  const epoch = 1;
  const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from("px")]);

  const blobAad = crypto.buildEmojiBlobAad(emojiId, shortcode, epoch);
  const fekAad = crypto.buildEmojiFekAad(emojiId, shortcode, devId, epoch);
  const blobCt = crypto.aeadEncrypt(fek, blobNonce, png, blobAad);
  const blobPacked = Buffer.concat([blobNonce, blobCt]);
  const wrappedFek = crypto.aeadEncrypt(emojiKey, fekNonce, fek, fekAad);
  const blobSha = nodeCrypto.createHash("sha384").update(blobPacked).digest();
  const sigPayload = crypto.buildEmojiSigPayload(emojiId, shortcode, devId, epoch, fekNonce, wrappedFek, blobSha);
  const senderSig = crypto.sigSign(sigKp.privateKey, sigPayload, crypto.EMOJI_SIG_DOMAIN);

  const meta = {
    id: emojiId,
    shortcode,
    epoch,
    wrapped_fek_b64: wrappedFek.toString("base64"),
    nonce_b64: fekNonce.toString("base64"),
    sender_device_id: devId,
    sender_sig_b64: senderSig.toString("base64"),
    created_by: "u-1",
    created_at: "2026-12-27T00:00:00Z",
  };

  const mockFetch = (async (input: RequestInfo | URL): Promise<Response> => {
    const p = new URL(String(input)).pathname;
    if (p === "/api/v1/emojis") {
      return new Response(JSON.stringify([meta]), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (p === `/api/v1/emojis/${emojiId}/blob`) {
      return new Response(blobPacked, { status: 200 });
    }
    return new Response("nf", { status: 404 });
  }) as typeof fetch;

  const client = new CampfireClient("https://fam.test", { accessToken: "tok", fetchImpl: mockFetch });
  const list = await client.listCustomEmojis();
  assert.equal(list[0].shortcode, "fire_cat");
  const blob = await client.downloadCustomEmojiBlob(emojiId);
  const plain = crypto.decryptCustomEmoji({
    emojiKey,
    emojiId,
    shortcode,
    senderDeviceId: devId,
    epoch,
    fekNonce,
    wrappedFek,
    senderSig,
    blobBytes: blob,
    senderIkSigPub: sigKp.publicKey,
  });
  assert.deepEqual(plain, png);

  const portable = new CampfirePortableClient("https://fam.test", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "tok",
    fetchImpl: mockFetch,
  });
  const pPlain = await portable.decryptCustomEmoji({
    emojiKey,
    emoji: list[0],
    blobBytes: blob,
    senderIkSigPub: sigKp.publicKey,
  });
  assert.deepEqual(Buffer.from(pPlain), png);

  const badBlob = Buffer.from(blob);
  badBlob[badBlob.length - 1] ^= 0xff;
  await assert.rejects(
    portable.decryptCustomEmoji({
      emojiKey,
      emoji: list[0],
      blobBytes: badBlob,
      senderIkSigPub: sigKp.publicKey,
    }),
    /signature/i,
  );
});
