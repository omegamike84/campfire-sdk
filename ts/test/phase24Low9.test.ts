import assert from "node:assert/strict";
import test from "node:test";
import { b64Encode, CampfirePortableClient } from "../src/browser.ts";
import { createNodeCryptoProvider } from "../src/client_node_helpers.ts";

test("LOW-9: unknown sender_device_id triggers at most one /keys fetch per cooldown window", async () => {
  let keyFetches = 0;
  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes("/keys")) {
      keyFetches += 1;
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  };

  const client = new CampfirePortableClient("https://cf.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl: mockFetch,
    channelKeyRefreshCooldownMs: 60_000,
  });

  const channelId = "chan-burst-1";
  client.setChannelCek(channelId, 1, new Uint8Array(32).fill(7));
  const dummyPayload = (i: number) => ({
    id: `msg-${i}`,
    channel_id: channelId,
    author_id: "user-1",
    sender_device_id: "revoked-dev-99",
    epoch: 1,
    nonce: b64Encode(new Uint8Array(12)),
    ciphertext: b64Encode(new Uint8Array(32)),
    sender_sig: b64Encode(new Uint8Array(64)),
    message_type: "default",
    created_at: new Date().toISOString(),
  });

  for (let i = 0; i < 5; i += 1) {
    try {
      await client.decryptMessagePayload(dummyPayload(i), channelId, {
        requireValidSignature: false,
      });
    } catch {
      // Expected AEAD/sig failure on dummy ciphertext; we are asserting /keys fetch count.
    }
  }

  assert.equal(keyFetches, 1, `Expected 1 /keys fetch within cooldown, got ${keyFetches}`);
});
