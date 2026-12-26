import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";

import { CampfireClient, CampfireClientError, crypto } from "../src/index.ts";

// Shared cross-language canonical JSON vector (identical to python/tests/test_discovery.py).
const CANONICAL_PARITY_OBJ = {
  z: 1,
  a: "hello",
  ctrl: "\u0000\u001f\u007f",
  emoji: "Campfire 🔥🌲✨",
  accent: "café naïve — résumé",
  nested: { b: [true, false, null, 0, 42], a: 'line1\nline2\t"quoted"\\' },
  "\ue000_pua": "bmp_high",
  "🔥_key": "astral",
};
const CANONICAL_PARITY_EXPECTED =
  '{"a":"hello","accent":"caf\\u00e9 na\\u00efve \\u2014 r\\u00e9sum\\u00e9",' +
  '"ctrl":"\\u0000\\u001f\\u007f",' +
  '"emoji":"Campfire \\ud83d\\udd25\\ud83c\\udf32\\u2728",' +
  '"nested":{"a":"line1\\nline2\\t\\"quoted\\"\\\\","b":[true,false,null,0,42]},' +
  '"z":1,"\\ue000_pua":"bmp_high","\\ud83d\\udd25_key":"astral"}';

function utcIso(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function makeSignedServerCard(
  sigKp: crypto.HybridSigKeypair,
  options: {
    domain?: string;
    apiBaseUrl?: string;
    communityName?: string;
    description?: string;
    tags?: string[];
    publicLink?: string | null;
    requireInvite?: boolean;
    listedRooms?: Array<Record<string, unknown>>;
    linkedPortals?: string[];
    issuedAt?: Date;
    expiresAt?: Date;
    ttlSeconds?: number;
    domainPrefix?: Buffer;
    cardOverrides?: Record<string, unknown>;
  } = {},
): { card: Record<string, unknown>; signature: string } {
  const domain = options.domain ?? "alpha.example";
  const iat = options.issuedAt ?? new Date();
  const exp = options.expiresAt ?? new Date(iat.getTime() + (options.ttlSeconds ?? 3600) * 1000);
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex").toLowerCase();
  const rooms = options.listedRooms ?? [
    {
      channel_id: randomUUID(),
      name: "hearth",
      type: "campfire",
      scene_id: "retro_forest_camp_2d_v1",
      theme_tag: "forest",
      federation_access: "federated_public",
      occupant_count: 2,
      max_occupants: 16,
    },
  ];
  const card: Record<string, unknown> = {
    schema_version: 1,
    domain,
    api_base_url: options.apiBaseUrl ?? `https://${domain}`,
    community_name: options.communityName ?? "Alpha Campfire 🔥",
    description: options.description ?? "Cozy café & late-night retro chats.",
    tags: options.tags ?? ["cozy", "retro-gaming"],
    public_link: options.publicLink === undefined ? "https://alpha.example/welcome" : options.publicLink,
    require_invite: options.requireInvite ?? true,
    server_sig_public_key: crypto.b64Encode(sigKp.publicKey),
    server_sig_fingerprint_sha384: fp,
    listed_rooms: rooms,
    linked_portals: options.linkedPortals ?? ["beta.example"],
    issued_at: utcIso(iat),
    expires_at: utcIso(exp),
    ...(options.cardOverrides ?? {}),
  };
  const canonicalBytes = Buffer.from(crypto.canonicalJsonCompact(card), "utf8");
  const sig = crypto.sigSign(
    sigKp.privateKey,
    canonicalBytes,
    options.domainPrefix ?? crypto.SERVER_CARD_SIG_DOMAIN,
  );
  return { card, signature: crypto.b64Encode(sig) };
}

test("discovery constants and byte-for-byte canonicalJsonCompact parity", () => {
  assert.equal(crypto.SERVER_CARD_SIG_DOMAIN.toString("utf8"), "campfire-server-card-v1|");
  assert.equal(crypto.SERVER_CARD_SCHEMA_VERSION, 1);
  assert.equal(crypto.SERVER_CARD_MAX_TTL_SECONDS, 86400);
  assert.equal(crypto.DISCOVERY_MAX_HOP_DISTANCE, 2);

  assert.equal(crypto.canonicalJsonCompact(CANONICAL_PARITY_OBJ), CANONICAL_PARITY_EXPECTED);
});

test("verifyServerCardEnvelope accepts valid emoji card and rejects invalid envelopes", () => {
  const kp = crypto.sigKeygen();
  const otherKp = crypto.sigKeygen();
  const fp = crypto.sigFingerprintSha384(kp.publicKey).toString("hex").toLowerCase();
  const otherFp = crypto.sigFingerprintSha384(otherKp.publicKey).toString("hex").toLowerCase();

  const valid = makeSignedServerCard(kp);
  const verified = crypto.verifyServerCardEnvelope(valid, {
    expectedDomain: "ALPHA.EXAMPLE",
    expectedFingerprint: fp.toUpperCase(),
  });
  assert.equal(verified.domain, "alpha.example");
  assert.equal(verified.fingerprint_sha384, fp);
  assert.equal(verified.signature_verified, true);
  assert.equal(verified.card.community_name, "Alpha Campfire 🔥");
  assert.equal(verified.card.listed_rooms.length, 1);

  // Tampered description
  const tampered = makeSignedServerCard(kp);
  tampered.card.description = "Tampered!";
  assert.throws(() => crypto.verifyServerCardEnvelope(tampered), /signature/);

  // Wrong signature domain label
  const wrongDomainSig = makeSignedServerCard(kp, {
    domainPrefix: crypto.FED_S2S_SIG_DOMAIN,
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(wrongDomainSig), /signature/);

  // Expired card
  const now = new Date();
  const expired = makeSignedServerCard(kp, {
    issuedAt: new Date(now.getTime() - 7200 * 1000),
    expiresAt: new Date(now.getTime() - 10 * 1000),
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(expired, { now }), /expired/);

  // TTL > 86400s
  const longTtl = makeSignedServerCard(kp, { ttlSeconds: 86401 });
  assert.throws(() => crypto.verifyServerCardEnvelope(longTtl), /TTL/);

  // Future issued_at > 300s
  const future = makeSignedServerCard(kp, {
    issuedAt: new Date(now.getTime() + 360 * 1000),
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(future, { now }), /future/);

  // Cross-origin api_base_url mismatch
  const crossOrigin = makeSignedServerCard(kp, {
    domain: "alpha.example",
    apiBaseUrl: "https://evil.example",
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(crossOrigin), /does not match domain/);

  // expectedDomain mismatch
  assert.throws(
    () => crypto.verifyServerCardEnvelope(valid, { expectedDomain: "beta.example" }),
    /domain mismatch/,
  );

  // Fingerprint mismatch
  const badFp = makeSignedServerCard(kp, {
    cardOverrides: { server_sig_fingerprint_sha384: otherFp },
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(badFp), /fingerprint/);
  assert.throws(
    () => crypto.verifyServerCardEnvelope(valid, { expectedFingerprint: otherFp }),
    /expected fingerprint/,
  );

  // Insecure http:// api_base_url rejected unless allowlisted
  const httpCard = makeSignedServerCard(kp, {
    domain: "alpha.example",
    apiBaseUrl: "http://alpha.example",
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(httpCard), /https:\/\//);
  const verifiedAllow = crypto.verifyServerCardEnvelope(httpCard, {
    allowlistHosts: ["alpha.example"],
  });
  assert.equal(verifiedAllow.domain, "alpha.example");

  // Bad public_link & local_only room
  const badLink = makeSignedServerCard(kp, {
    publicLink: "http://alpha.example/welcome",
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(badLink), /https:\/\//);

  const badRoom = makeSignedServerCard(kp, {
    listedRooms: [
      {
        channel_id: randomUUID(),
        name: "secret",
        type: "text",
        scene_id: null,
        theme_tag: null,
        federation_access: "local_only",
        occupant_count: 0,
        max_occupants: 16,
      },
    ],
  });
  assert.throws(() => crypto.verifyServerCardEnvelope(badRoom), /federation_access/);
});

test("CampfireClient discovery methods enforce HTTPS & Nexus Bearer token isolation", async () => {
  const kpA = crypto.sigKeygen();
  const kpB = crypto.sigKeygen();
  const kpC = crypto.sigKeygen();
  const cardA = makeSignedServerCard(kpA, {
    domain: "alpha.example",
    linkedPortals: ["beta.example"],
  });
  const cardB = makeSignedServerCard(kpB, {
    domain: "beta.example",
    linkedPortals: ["alpha.example"],
  });
  const cardCTampered = makeSignedServerCard(kpC, { domain: "gamma.example" });
  cardCTampered.card.community_name = "TAMPERED";

  const seenAuth = new Map<string, string | null>();
  const seenFetchInit = new Map<string, RequestInit | undefined>();
  const generatedAtIso = "2026-12-26T21:00:00Z";
  const mockFetch: typeof fetch = async (input, init) => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headers = new Headers(init?.headers);
    seenAuth.set(urlStr, headers.get("authorization"));
    seenFetchInit.set(urlStr, init);
    const url = new URL(urlStr);

    if (url.pathname === "/api/v1/federation/card") {
      return new Response(JSON.stringify(cardA), { status: 200 });
    }
    if (url.pathname === "/api/v1/federation/directory") {
      return new Response(
        JSON.stringify({
          local_card: cardA,
          cards: [
            { hop_distance: 1, ...cardB },
            { hop_distance: 2, ...cardCTampered },
            { hop_distance: 3, ...cardB },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.hostname === "nexus.example" && url.pathname === "/api/v1/nexus/directory") {
      return new Response(
        JSON.stringify({
          cards: [cardA, cardB, cardCTampered],
          edges: [{ source: "alpha.example", target: "beta.example" }],
          total: 2,
          generated_at: generatedAtIso,
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ detail: "not_found" }), { status: 404 });
  };

  const client = new CampfireClient("https://alpha.example", {
    accessToken: "secret-home-bearer-token",
    fetchImpl: mockFetch,
  });

  // 1. Server card
  const gotCard = await client.getServerCard();
  assert.equal(gotCard.domain, "alpha.example");
  assert.equal(gotCard.card.community_name, "Alpha Campfire 🔥");

  // 2. Federation directory filters out tampered card & hop_distance > 2
  const dir = await client.getFederationDirectory();
  assert.equal(dir.local_card?.domain, "alpha.example");
  assert.equal(dir.cards.length, 1);
  assert.equal(dir.cards[0]?.hop_distance, 1);
  assert.equal(dir.cards[0]?.card.domain, "beta.example");
  assert.equal(
    seenAuth.get("https://alpha.example/api/v1/federation/directory"),
    "Bearer secret-home-bearer-token",
  );

  // 3. Nexus directory rejects non-HTTPS non-loopback URLs
  await assert.rejects(
    () => client.fetchNexusDirectory("http://nexus.example"),
    (err: unknown) => err instanceof CampfireClientError && /https:\/\//.test(err.message),
  );

  // 4. Nexus directory NEVER sends home Bearer token & skips tampered cards
  const nexus = await client.fetchNexusDirectory("https://nexus.example", {
    q: "alpha",
    tag: "cozy",
    theme: "forest",
    minOpenSeats: 1,
    limit: 25,
    offset: 0,
  });
  assert.deepEqual(
    nexus.cards.map((c) => c.domain),
    ["alpha.example", "beta.example"],
  );
  assert.equal(nexus.cards.every((c) => c.signature_verified === true), true);
  assert.deepEqual(nexus.edges, [{ source: "alpha.example", target: "beta.example" }]);
  assert.equal(nexus.total, 2);
  assert.equal(nexus.generated_at, generatedAtIso);

  const nexusKeys = [...seenAuth.keys()].filter((k) => k.startsWith("https://nexus.example/"));
  assert.equal(nexusKeys.length, 1);
  assert.equal(seenAuth.get(nexusKeys[0]!), null);
  assert.equal(seenFetchInit.get(nexusKeys[0]!)?.credentials, "omit");
  assert.equal(seenFetchInit.get(nexusKeys[0]!)?.redirect, "manual");

  // 5. verifyCards: false explicitly marks cards as signature_verified: false
  const unverifiedNexus = await client.fetchNexusDirectory("https://nexus.example", {
    verifyCards: false,
  });
  assert.equal(unverifiedNexus.cards.length, 3);
  assert.equal(unverifiedNexus.cards.every((c) => c.signature_verified === false), true);

  const unverifiedDir = await client.getFederationDirectory({ verify: false });
  assert.equal(unverifiedDir.local_card?.signature_verified, false);

  // 6. Reject non-ISO generated_at from Nexus directory
  await assert.rejects(
    () =>
      client.fetchNexusDirectory("https://nexus.example", {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ cards: [], edges: [], total: 0, generated_at: 1766782800 }),
            { status: 200 },
          ),
      }),
    (err: unknown) => err instanceof CampfireClientError && /generated_at/.test(err.message),
  );
});
