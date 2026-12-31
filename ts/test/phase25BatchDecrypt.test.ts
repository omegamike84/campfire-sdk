import assert from "node:assert/strict";
import test from "node:test";
import { b64Encode, CampfirePortableClient, hexEncode, padMessagePayload, utf8Encode } from "../src/browser.ts";
import { createNodeCryptoProvider } from "../src/client_node_helpers.ts";

test("RM-3: listMessagesPage uses batchDecryptMessages fast path, isolates failures, and enforces signatures", async () => {
  const baseCrypto = createNodeCryptoProvider();
  const sigKp = await baseCrypto.sigKeygen();
  const kemKp = await baseCrypto.kemKeygen();
  const cek = await baseCrypto.randomBytes(32);
  const channelId = "chan-batch-1";
  const authorId = "user-alice";
  const senderDeviceId = "dev-alice-1";
  const selfSig = await baseCrypto.signDeviceSelfSig(
    sigKp.privateKey,
    senderDeviceId,
    sigKp.publicKey,
    kemKp.publicKey,
  );

  const makeMsg = async (id: string, text: string, opts?: { tamperCt?: boolean; tamperSig?: boolean }) => {
    const body = padMessagePayload(utf8Encode(JSON.stringify({ body: text })));
    const enc = await baseCrypto.encryptMessage({
      cek,
      channelId,
      objUuid: id,
      authorId,
      epoch: 1,
      plaintext: body,
    });
    const sig = await baseCrypto.signMessage(sigKp.privateKey, enc.aad, enc.nonce, enc.ciphertext);
    const ct = new Uint8Array(enc.ciphertext);
    if (opts?.tamperCt) ct[ct.length - 1]! ^= 0xff;
    const finalSig = new Uint8Array(sig);
    if (opts?.tamperSig) finalSig[finalSig.length - 1]! ^= 0xff;
    return {
      id,
      channel_id: channelId,
      author_id: authorId,
      sender_device_id: senderDeviceId,
      epoch: 1,
      nonce: b64Encode(enc.nonce),
      ciphertext: b64Encode(ct),
      sender_sig: b64Encode(finalSig),
      message_type: "default",
      created_at: "2026-12-31T00:00:00Z",
    };
  };

  const rows = [
    await makeMsg("m-1", "hello batch 1"),
    await makeMsg("m-2", "tampered ciphertext", { tamperCt: true }),
    await makeMsg("m-3", "tampered signature", { tamperSig: true }),
    await makeMsg("m-4", "hello batch 4"),
  ];

  let batchDecryptCalls = 0;
  let singleDecryptCalls = 0;

  const instrumentedCrypto = {
    ...baseCrypto,
    async decryptMessage(params: Parameters<typeof baseCrypto.decryptMessage>[0]) {
      singleDecryptCalls += 1;
      return baseCrypto.decryptMessage(params);
    },
    async batchDecryptMessages(
      items: Array<{
        cek: Uint8Array;
        channelId: string;
        objUuid: string;
        authorId: string;
        epoch: number;
        nonce: Uint8Array;
        ciphertext: Uint8Array;
        replyToId?: string | null;
      }>,
    ) {
      batchDecryptCalls += 1;
      const out: Array<{ ok: true; plaintext: Uint8Array } | { ok: false; error: string }> = [];
      for (const it of items) {
        try {
          const pt = await baseCrypto.decryptMessage(it);
          out.push({ ok: true, plaintext: pt });
        } catch (err) {
          out.push({ ok: false, error: err instanceof Error ? err.message : String(err) });
        }
      }
      return out;
    },
  };

  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes("/messages")) {
      return new Response(JSON.stringify({ messages: rows, has_more: false }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/keys")) {
      const fp = hexEncode(await baseCrypto.sigFingerprintSha384(sigKp.publicKey));
      return new Response(
        JSON.stringify([
          {
            device_id: senderDeviceId,
            user_id: authorId,
            username: "alice",
            ik_sig_pub: b64Encode(sigKp.publicKey),
            dk_kem_pub: b64Encode(kemKp.publicKey),
            device_self_sig: b64Encode(selfSig),
            fingerprint_sha384: fp,
          },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({}), { status: 404 });
  };

  const client = new CampfirePortableClient("https://cf.example", {
    cryptoProvider: instrumentedCrypto,
    fetchImpl: mockFetch,
  });
  client.setChannelCek(channelId, 1, cek);

  const page = await client.listMessagesPage(channelId, {
    skipUndecryptable: true,
    requireValidSignature: true,
  });

  assert.equal(batchDecryptCalls, 1, "Expected exactly 1 batched decrypt call for the page");
  assert.equal(page.messages.length, 2);
  assert.deepEqual(
    page.messages.map((m) => m.id),
    ["m-1", "m-4"],
  );
  assert.equal(page.messages[0]!.envelope.body, "hello batch 1");
  assert.equal(page.messages[1]!.envelope.body, "hello batch 4");
  assert.equal(page.skipped.length, 2);
  // Both tampered ciphertext (m-2) and tampered signature (m-3) fail signature verification before decrypt.
  assert.equal(singleDecryptCalls, 0);
  assert.ok(page.skipped.some((s) => s.id === "m-2" && s.reason === "invalid_signature"));
  assert.ok(page.skipped.some((s) => s.id === "m-3" && s.reason === "invalid_signature"));
});
