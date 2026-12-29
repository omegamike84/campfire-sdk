import test from "node:test";
import assert from "node:assert/strict";
import { CampfirePortableClient } from "../src/portable_client.ts";
import type { PortableCryptoProvider } from "../src/portable_crypto_ops.ts";

test("R3 TS joinDmCall uses home WS relay and never fetches remote host", async () => {
  const fetches: string[] = [];
  const fakeCrypto = {
    deriveMek: async () => new Uint8Array(32).fill(5),
  } as unknown as PortableCryptoProvider;
  const client = new CampfirePortableClient("https://alpha.example.test", {
    cryptoProvider: fakeCrypto,
    fetchImpl: (async (url: string) => {
      fetches.push(String(url));
      throw new Error(`Unexpected fetch: ${url}`);
    }) as typeof fetch,
  });
  const res = await client.joinDmCall("dm-123", {
    federatedJoin: {
      host_domain: "beta.example.test",
      host_api_base_url: "https://beta.example.test",
      dm_id: "dm-123",
      relay_only: true,
      proxied_ws_path: "/api/v1/dms/dm-123/call/ws-relay/ticket-1",
      relay_ice_servers: [
        { urls: ["turns:turn.alpha.example.test:5349"], username: "u", credential: "c" },
      ],
      proxied_join: {
        livekit_url: "",
        token: "lk-token-1",
        room_name: "dm-123",
        expires_in_seconds: 600,
        reservation_expires_in_seconds: 30,
        current_key_epoch: 1,
        room_snapshot: {},
      },
    },
  });
  assert.deepEqual(fetches, []);
  assert.equal(res.livekit_url, "wss://alpha.example.test/api/v1/dms/dm-123/call/ws-relay/ticket-1");
  assert.equal(res.token, "lk-token-1");
  assert.equal(res.is_federated, true);
  assert.equal(res.relay_only, true);
  assert.equal(res.relay_ice_servers?.length, 1);
});
