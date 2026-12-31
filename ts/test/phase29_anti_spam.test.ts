import assert from "node:assert/strict";
import test from "node:test";
import { CampfirePortableClient } from "../src/browser.ts";

test("Phase 29 TS SDK: blockUser reportSpam, reachability quarantine & spam signal admin calls", async () => {
  const calls: Array<{ method: string; path: string; body: unknown }> = [];
  const client = new CampfirePortableClient("https://server.example", {} as any) as any;
  client.requestJson = async (method: string, path: string, opts?: { body?: unknown }) => {
    calls.push({ method, path, body: opts?.body });
    if (path === "/api/v1/friends") {
      return [
        {
          id: "f1",
          peer_user_id: "u1",
          peer_handle: "spam@evil.example",
          peer_domain: "evil.example",
          status: "pending_in",
          intro_trust_tier: "constellation",
          is_quarantined: true,
          issuer_nexus_id: "aa".repeat(48),
        },
      ];
    }
    if (path === "/api/v1/admin/federation/spam-signals") {
      return [{ origin_domain: "evil.example", unique_reporters_24h: 3, is_blocked: true }];
    }
    return { ok: true };
  };

  const friends = await client.listFriends();
  assert.equal(friends[0].is_quarantined, true);
  assert.equal(friends[0].intro_trust_tier, "constellation");
  assert.equal(friends[0].issuer_nexus_id, "aa".repeat(48));

  await client.blockUser("u1");
  assert.equal(calls.at(-1)?.body, undefined);

  await client.blockUser("u1", { reportSpam: true });
  assert.deepEqual(calls.at(-1)?.body, { report_spam: true });

  await client.setReachability("constellation_servers", { quarantineUnpeeredRequests: false });
  assert.deepEqual(calls.at(-1)?.body, {
    inbound_reachability: "constellation_servers",
    quarantine_unpeered_requests: false,
  });

  const signals = await client.listFederationSpamSignals();
  assert.equal(signals[0].origin_domain, "evil.example");

  await client.reportSpamDomainToNexus("evil.example", { reason: "spam" });
  assert.equal(calls.at(-1)?.path, "/api/v1/admin/federation/spam-signals/evil.example/report-nexus");
  assert.deepEqual(calls.at(-1)?.body, { reason: "spam", details: "" });
});
