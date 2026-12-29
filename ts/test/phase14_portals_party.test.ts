import assert from "node:assert/strict";
import test from "node:test";

import * as crypto from "../src/crypto.ts";
import {
  CampfireClient,
  MAX_PARTY_SIZE,
  MIN_PARTY_SIZE,
  PARTY_WHISPER_AAD_PREFIX,
  PARTY_WHISPER_SIG_DOMAIN,
  PHASE14_WS_EVENTS,
  VALID_FEDERATION_ACCESS_VALUES,
  VALID_REACHABILITY_TIERS,
  VALID_WARMTH_STATUSES,
  VISIT_KEY_AAD_PREFIX,
  VISIT_KEY_SIG_DOMAIN,
  buildContactCardUri,
  buildPartyWhisperAad,
  buildVisitKeyAad,
  parseContactCard,
  parseContactCardUri,
  parsePartyState,
  parsePartyWhisperEnvelope,
  parsePhase14WsEvent,
  parsePortalBinding,
  parseVisitKeyEnvelope,
} from "../src/index.ts";

const CH_ID = "11111111-2222-4333-8444-555555555555";
const PORTAL_ROW_ID = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
const PORTAL_ID = "Portal_North_01";
const PARTY_ID = "33333333-4444-4555-8666-777777777777";
const CARD_ID = "44444444-5555-4666-8777-888888888888";
const TARGET_CH_ID = "66666666-6666-4666-8666-666666666666";
const USER_A = "22222222-2222-4222-8222-222222222222";
const USER_B = "55555555-5555-4555-8555-555555555555";
const DEV_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const DEV_B = "99999999-8888-4777-8666-555555555555";
const FP_HEX = "ab".repeat(48);
const INTRO_TOKEN = "AbC123_def-456XYZ";

function samplePortal(overrides: Record<string, unknown> = {}) {
  return {
    id: PORTAL_ROW_ID,
    channel_id: CH_ID,
    portal_id: PORTAL_ID,
    target_domain: "pine.example.com",
    target_channel_id: TARGET_CH_ID,
    display_label: "Pine Ridge Trail",
    warmth_status: "warm",
    occupant_count: 3,
    max_occupants: 12,
    open_seats: 9,
    ...overrides,
  };
}

function sampleParty(overrides: Record<string, unknown> = {}) {
  return {
    party_id: PARTY_ID,
    channel_id: CH_ID,
    leader_user_id: USER_A,
    member_ids: [USER_A, USER_B],
    party_size: 2,
    target_domain: "pine.example.com",
    target_channel_id: TARGET_CH_ID,
    party_epoch: 2,
    created_at: "2026-12-27T23:46:00+00:00",
    ...overrides,
  };
}

function sampleContactCard(created = false, overrides: Record<string, unknown> = {}) {
  return {
    id: CARD_ID,
    label: "Conference QR",
    max_uses: 5,
    uses_count: 1,
    expires_at: "2027-01-27T00:00:00+00:00",
    revoked_at: null,
    created_at: "2026-12-27T23:45:00+00:00",
    ...(created
      ? {
          contact_uri: buildContactCardUri("alice@hearth.example", FP_HEX, INTRO_TOKEN),
          intro_token: INTRO_TOKEN,
        }
      : {}),
    ...overrides,
  };
}

function sampleVisitKey(overrides: Record<string, unknown> = {}) {
  return {
    channel_id: CH_ID,
    visit_epoch: 3,
    sender_user_id: USER_A,
    sender_device_id: DEV_A,
    sender_ik_sig_pub: "PPPP",
    recipient_device_id: DEV_B,
    kem_ciphertext: "KKKK",
    wrapped_key: "WWWW",
    sender_sig: "SSSS",
    created_at: "2026-12-27T23:47:00+00:00",
    ...overrides,
  };
}

function sampleWhisperEnvelope(overrides: Record<string, unknown> = {}) {
  return {
    channel_id: CH_ID,
    party_id: PARTY_ID,
    party_epoch: 2,
    sender_user_id: USER_A,
    sender_device_id: DEV_A,
    sender_ik_sig_pub: "PPPP",
    recipient_user_id: USER_B,
    recipient_device_id: DEV_B,
    kem_ciphertext: "KKKK",
    wrapped_key: "WWWW",
    sender_sig: "SSSS",
    created_at: "2026-12-27T23:47:00+00:00",
    ...overrides,
  };
}

function makeSignedCard(options: {
  domain?: string;
  apiBaseUrl?: string;
  federationAccess?: string;
}) {
  const domain = options.domain ?? "alpha.example";
  const kp = crypto.sigKeygen();
  const fp = crypto.sigFingerprintSha384(kp.publicKey).toString("hex");
  const now = new Date();
  now.setMilliseconds(0);
  const exp = new Date(now.getTime() + 3600 * 1000);
  const card = {
    schema_version: 1,
    domain,
    api_base_url: options.apiBaseUrl ?? `https://${domain}`,
    community_name: "Alpha Campfire",
    description: "Delegated domain card test.",
    tags: ["cozy"],
    public_link: `https://${domain}/welcome`,
    require_invite: false,
    listed_rooms: [
      {
        channel_id: CH_ID,
        name: "hearth",
        type: "campfire",
        scene_id: "retro_forest_camp_2d_v1",
        theme_tag: "forest",
        federation_access: options.federationAccess ?? "open_guests",
        occupant_count: 2,
        max_occupants: 16,
      },
    ],
    linked_portals: [],
    server_sig_public_key: crypto.b64Encode(kp.publicKey),
    server_sig_fingerprint_sha384: fp,
    issued_at: now.toISOString(),
    expires_at: exp.toISOString(),
  };
  const payload = Buffer.from(crypto.canonicalJsonCompact(card), "utf8");
  const sig = crypto.sigSign(kp.privateKey, payload, crypto.SERVER_CARD_SIG_DOMAIN);
  return { card, signature: crypto.b64Encode(sig) };
}

test("Phase 14 domain constants and sets", () => {
  assert.equal(PARTY_WHISPER_AAD_PREFIX.toString("utf8"), "campfire-party-whisper-v1|");
  assert.equal(PARTY_WHISPER_SIG_DOMAIN.toString("utf8"), "campfire-party-whisper-sig-v1|");
  assert.equal(VISIT_KEY_AAD_PREFIX.toString("utf8"), "campfire-visit-key-v1|");
  assert.equal(VISIT_KEY_SIG_DOMAIN.toString("utf8"), "campfire-visit-key-sig-v1|");
  assert.deepEqual(
    [...PHASE14_WS_EVENTS].sort(),
    ["party_updated", "party_whisper_envelope", "portal_updated", "visit_key_available"],
  );
  assert.deepEqual(
    [...VALID_REACHABILITY_TIERS].sort(),
    ["constellation_servers", "contact_card_only", "friends_only", "message_requests", "peered_servers"],
  );
  assert.deepEqual(
    [...VALID_FEDERATION_ACCESS_VALUES].sort(),
    ["local_only", "open_guests", "peered_only"],
  );
  assert.deepEqual([...VALID_WARMTH_STATUSES].sort(), ["full", "offline", "warm"]);
  assert.equal(MIN_PARTY_SIZE, 2);
  assert.equal(MAX_PARTY_SIZE, 6);
});

test("buildPartyWhisperAad and buildVisitKeyAad canonical format & validation", () => {
  assert.equal(
    buildPartyWhisperAad(
      CH_ID.toUpperCase(),
      PARTY_ID.toUpperCase(),
      2,
      DEV_A.toUpperCase(),
      DEV_B.toUpperCase(),
    ).toString("utf8"),
    `campfire-party-whisper-v1|${CH_ID}|${PARTY_ID}|2|${DEV_A}|${DEV_B}`,
  );
  assert.equal(
    buildVisitKeyAad(CH_ID.toUpperCase(), 7, DEV_A.toUpperCase(), DEV_B.toUpperCase()).toString("utf8"),
    `campfire-visit-key-v1|${CH_ID}|7|${DEV_A}|${DEV_B}`,
  );
  assert.throws(() => buildPartyWhisperAad(CH_ID, PARTY_ID, 0, DEV_A, DEV_B));
  assert.throws(() => buildPartyWhisperAad("bad|cid", PARTY_ID, 1, DEV_A, DEV_B));
  assert.throws(() => buildPartyWhisperAad(CH_ID, "bad|id", 1, DEV_A, DEV_B));
  assert.throws(() => buildVisitKeyAad(CH_ID, 0, DEV_A, DEV_B));
  assert.throws(() => buildVisitKeyAad(CH_ID, 1, "dev\n1", DEV_B));
});

test("Server card validator allows peered_only, open_guests, and subdomain api_base_url", () => {
  for (const access of ["peered_only", "open_guests"]) {
    const env = makeSignedCard({
      domain: "example.org",
      apiBaseUrl: "https://campfire.example.org",
      federationAccess: access,
    });
    const verified = crypto.verifyServerCardEnvelope(env, { expectedDomain: "example.org" });
    assert.equal(verified.domain, "example.org");
    assert.equal(verified.card.api_base_url, "https://campfire.example.org");
    assert.equal(verified.card.listed_rooms[0].federation_access, access);
  }

  const spoof = makeSignedCard({
    domain: "example.org",
    apiBaseUrl: "https://evilexample.org",
    federationAccess: "open_guests",
  });
  assert.throws(
    () => crypto.verifyServerCardEnvelope(spoof, { expectedDomain: "example.org" }),
    /does not match domain/,
  );
});

test("buildContactCardUri and strict parseContactCardUri", () => {
  const uri = buildContactCardUri("Alice@Hearth.EXAMPLE", FP_HEX.toUpperCase(), INTRO_TOKEN);
  assert.equal(uri, `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}`);
  assert.deepEqual(parseContactCardUri(uri), {
    handle: "alice@hearth.example",
    fp_sha384: FP_HEX,
    intro_token: INTRO_TOKEN,
  });

  const revUri = `campfire://contact/alice@hearth.example?intro=${INTRO_TOKEN}&fp=${FP_HEX.toUpperCase()}`;
  assert.deepEqual(parseContactCardUri(revUri), {
    handle: "alice@hearth.example",
    fp_sha384: FP_HEX,
    intro_token: INTRO_TOKEN,
  });

  const badUris = [
    "",
    `http://contact/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    `campfire://other/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example/?fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example/extra?fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}#frag`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}`,
    `campfire://contact/alice@hearth.example?intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}&extra=1`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}&`,
    `campfire://contact/alice@hearth.example?fp=${"ab".repeat(47)}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example?fp=${"zz".repeat(48)}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=short`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=bad+token/here=`,
    `campfire://contact/no-at-domain?fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    ` campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=${INTRO_TOKEN}`,
    `campfire://contact/alice@hearth.example?fp=${FP_HEX}&intro=${"a".repeat(257)}`,
  ];
  for (const bad of badUris) {
    assert.throws(() => parseContactCardUri(bad));
  }
});

test("Phase 14 models and WS event parsing", () => {
  const portal = parsePortalBinding(samplePortal());
  assert.equal(portal.portal_id, PORTAL_ID);
  assert.equal(portal.warmth_status, "warm");
  assert.equal(portal.open_seats, 9);

  const party = parsePartyState(sampleParty());
  assert.equal(party.party_size, 2);
  assert.deepEqual(party.member_ids, [USER_A, USER_B]);

  const solo = parsePartyState(sampleParty({ member_ids: [USER_A], party_size: 1 }));
  assert.equal(solo.party_size, 1);

  const cardPub = parseContactCard(sampleContactCard(false));
  assert.equal(cardPub.contact_uri, undefined);
  assert.equal(cardPub.intro_token, undefined);

  const cardCreated = parseContactCard(sampleContactCard(true));
  assert.equal(cardCreated.intro_token, INTRO_TOKEN);
  assert.ok(cardCreated.contact_uri);

  const vke = parseVisitKeyEnvelope(sampleVisitKey());
  assert.equal(vke.visit_epoch, 3);
  assert.equal(vke.kem_ciphertext, "KKKK");

  const pwe = parsePartyWhisperEnvelope(sampleWhisperEnvelope());
  assert.equal(pwe.party_id, PARTY_ID);

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "portal_updated",
      payload: {
        channel_id: CH_ID,
        portal_id: PORTAL_ID,
        action: "upsert",
        portal: samplePortal(),
      },
    }),
    {
      type: "portal_updated",
      channel_id: CH_ID,
      portal_id: PORTAL_ID,
      action: "upsert",
      portal,
    },
  );

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "portal_updated",
      payload: {
        channel_id: CH_ID,
        portal_id: PORTAL_ID,
        action: "delete",
        portal: null,
      },
    }),
    {
      type: "portal_updated",
      channel_id: CH_ID,
      portal_id: PORTAL_ID,
      action: "delete",
      portal: null,
    },
  );

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "party_updated",
      payload: { action: "gather", party: sampleParty() },
    }),
    { type: "party_updated", action: "gather", party },
  );

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "party_updated",
      payload: { action: "leave", party: { party_id: PARTY_ID, disbanded: true } },
    }),
    {
      type: "party_updated",
      action: "leave",
      party: { party_id: PARTY_ID, disbanded: true },
    },
  );

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "party_updated",
      payload: { action: "return_home", party: null, visit_epoch: 4 },
    }),
    { type: "party_updated", action: "return_home", party: null, visit_epoch: 4 },
  );

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "party_whisper_envelope",
      payload: {
        channel_id: CH_ID,
        party_id: PARTY_ID,
        party_epoch: 2,
        recipient_device_id: DEV_B,
      },
    }),
    {
      type: "party_whisper_envelope",
      channel_id: CH_ID,
      party_id: PARTY_ID,
      party_epoch: 2,
      recipient_device_id: DEV_B,
    },
  );

  assert.deepEqual(
    parsePhase14WsEvent({
      type: "visit_key_available",
      payload: {
        channel_id: CH_ID,
        visit_epoch: 3,
        recipient_device_id: DEV_B,
      },
    }),
    {
      type: "visit_key_available",
      channel_id: CH_ID,
      visit_epoch: 3,
      recipient_device_id: DEV_B,
    },
  );

  assert.equal(parsePhase14WsEvent({ type: "unknown_event" }), null);

  assert.throws(() => parsePartyState(sampleParty({ party_size: 7 })));
  assert.throws(() => parsePortalBinding(samplePortal({ portal_id: "Portal|Bad" })));
  assert.throws(() => parsePortalBinding(samplePortal({ warmth_status: "hot" })));
  assert.throws(() => parseVisitKeyEnvelope(sampleVisitKey({ visit_epoch: 0 })));
});

test("Phase 14 REST methods end-to-end", async () => {
  const calls: Array<{ method: string; path: string; body: unknown }> = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    calls.push({ method, path: url.pathname, body });

    const json = (status: number, data: unknown) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json" },
      });

    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/portals`) {
      return json(200, [samplePortal()]);
    }
    if (method === "PUT" && url.pathname === `/api/v1/admin/channels/${CH_ID}/portals/${PORTAL_ID}`) {
      assert.deepEqual(Object.keys(body ?? {}).sort(), [
        "display_label",
        "target_channel_id",
        "target_domain",
      ]);
      return json(200, samplePortal());
    }
    if (method === "DELETE" && url.pathname === `/api/v1/admin/channels/${CH_ID}/portals/${PORTAL_ID}`) {
      return json(200, { ok: true, channel_id: CH_ID, portal_id: PORTAL_ID });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/party/gather`) {
      assert.deepEqual(body, { target_domain: "pine.example.com", target_channel_id: TARGET_CH_ID });
      return json(200, sampleParty());
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/party/join`) {
      assert.deepEqual(body, { party_id: PARTY_ID });
      return json(200, sampleParty());
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/party/leave`) {
      assert.deepEqual(body, { party_id: PARTY_ID });
      return json(200, { party_id: PARTY_ID, disbanded: true });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/party/depart`) {
      assert.deepEqual(body, {
        party_id: PARTY_ID,
        target_domain: "pine.example.com",
        target_channel_id: TARGET_CH_ID,
        ttl_seconds: 120,
      });
      return json(200, {
        party: sampleParty(),
        passports: [],
        reservation: { reserved: true },
      });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/party/return-home`) {
      assert.deepEqual(body, { party_id: PARTY_ID });
      return json(200, { ok: true, channel_id: CH_ID, revoked_count: 2, visit_epoch: 4 });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/party/whisper-envelopes`) {
      assert.equal(body?.party_id, PARTY_ID);
      assert.equal(body?.party_epoch, 2);
      assert.equal(body?.sender_device_id, DEV_A);
      return json(200, { ok: true, stored_count: 1 });
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/party/whisper-envelopes`) {
      assert.equal(url.searchParams.get("party_id"), PARTY_ID);
      assert.equal(url.searchParams.get("epoch"), "2");
      assert.equal(url.searchParams.get("device_id"), DEV_B);
      return json(200, [sampleWhisperEnvelope()]);
    }
    if (method === "PUT" && url.pathname === "/api/v1/users/me/reachability") {
      assert.deepEqual(body, { inbound_reachability: "contact_card_only" });
      return json(200, { inbound_reachability: "contact_card_only" });
    }
    if (method === "GET" && url.pathname === "/api/v1/users/me/contact-cards") {
      return json(200, [sampleContactCard(false)]);
    }
    if (method === "POST" && url.pathname === "/api/v1/users/me/contact-cards") {
      assert.deepEqual(body, { label: "Conference QR", max_uses: 5, expires_in_hours: 24 });
      return json(201, sampleContactCard(true));
    }
    if (method === "DELETE" && url.pathname === `/api/v1/users/me/contact-cards/${CARD_ID}`) {
      return json(200, { ok: true, id: CARD_ID, revoked: true });
    }
    if (method === "PUT" && url.pathname === `/api/v1/admin/channels/${CH_ID}/federation-access`) {
      assert.deepEqual(body, { federation_access: "open_guests" });
      return json(200, { channel_id: CH_ID, federation_access: "open_guests", is_listed: true });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/visit-keys`) {
      assert.equal(body?.visit_epoch, 3);
      assert.equal(body?.sender_device_id, DEV_A);
      return json(200, { ok: true, visit_epoch: 3, stored_count: 1 });
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/visit-keys`) {
      assert.equal(url.searchParams.get("epoch"), "3");
      assert.equal(url.searchParams.get("device_id"), DEV_B);
      return json(200, [sampleVisitKey()]);
    }
    return json(404, { detail: `unhandled ${method} ${url.pathname}` });
  }) as typeof fetch;

  try {
    const client = new CampfireClient("https://camp.example");
    (client as unknown as { accessToken: string }).accessToken = "tok";

    const portals = await client.listPortals(CH_ID);
    assert.equal(portals.length, 1);
    assert.equal(portals[0].portal_id, PORTAL_ID);

    const bound = await client.putAdminPortal(CH_ID, PORTAL_ID, {
      targetDomain: "PINE.EXAMPLE.COM",
      targetChannelId: TARGET_CH_ID,
      displayLabel: "Pine Ridge Trail",
    });
    assert.equal(bound.target_domain, "pine.example.com");
    assert.equal(bound.display_label, "Pine Ridge Trail");

    const delRes = await client.deleteAdminPortal(CH_ID, PORTAL_ID);
    assert.equal(delRes.ok, true);

    const party = await client.partyGather(CH_ID, {
      targetDomain: "pine.example.com",
      targetChannelId: TARGET_CH_ID,
    });
    assert.equal(party.party_id, PARTY_ID);
    assert.equal((await client.partyJoin(CH_ID, PARTY_ID)).party_size, 2);
    const left = await client.partyLeave(CH_ID, PARTY_ID);
    assert.equal("disbanded" in left && left.disbanded, true);

    const departed = await client.partyDepart(CH_ID, PARTY_ID, {
      targetDomain: "pine.example.com",
      targetChannelId: TARGET_CH_ID,
      ttlSeconds: 120,
    });
    assert.equal((departed.reservation as Record<string, unknown>).reserved, true);
    const returned = await client.partyReturnHome(CH_ID, PARTY_ID);
    assert.equal(returned.visit_epoch, 4);

    const wRes = await client.postPartyWhisperEnvelopes(CH_ID, PARTY_ID, {
      partyEpoch: 2,
      senderDeviceId: DEV_A,
      envelopes: [
        {
          recipient_user_id: USER_B,
          recipient_device_id: DEV_B,
          kem_ciphertext: "KKKK",
          wrapped_key: "WWWW",
          sender_sig: "SSSS",
        },
      ],
    });
    assert.equal(wRes.stored_count, 1);
    const wList = await client.getPartyWhisperEnvelopes(CH_ID, PARTY_ID, {
      deviceId: DEV_B,
      epoch: 2,
    });
    assert.equal(wList.length, 1);
    assert.equal(wList[0].party_id, PARTY_ID);

    const reach = await client.setReachability("contact_card_only");
    assert.equal(reach.inbound_reachability, "contact_card_only");

    const cards = await client.listContactCards();
    assert.equal(cards.length, 1);
    const created = await client.createContactCard({
      label: "Conference QR",
      maxUses: 5,
      expiresInHours: 24,
    });
    assert.equal(created.intro_token, INTRO_TOKEN);
    const revoked = await client.deleteContactCard(CARD_ID);
    assert.equal(revoked.revoked, true);

    const fed = await client.setChannelFederationAccess(CH_ID, "open_guests");
    assert.deepEqual(fed, {
      channel_id: CH_ID,
      federation_access: "open_guests",
      is_listed: true,
    });

    const vkRes = await client.postVisitKeys(CH_ID, {
      visitEpoch: 3,
      senderDeviceId: DEV_A,
      envelopes: [
        {
          recipient_device_id: DEV_B,
          kem_ciphertext: "KKKK",
          wrapped_key: "WWWW",
          sender_sig: "SSSS",
        },
      ],
    });
    assert.equal(vkRes.stored_count, 1);
    const vks = await client.getVisitKeys(CH_ID, { deviceId: DEV_B, epoch: 3 });
    assert.equal(vks.length, 1);
    assert.equal(vks[0].visit_epoch, 3);

    await assert.rejects(() => client.setReachability("invalid" as never));
    await assert.rejects(() => client.setChannelFederationAccess(CH_ID, "world_open" as never));
    await assert.rejects(() =>
      client.partyDepart(CH_ID, PARTY_ID, {
        targetDomain: "pine.example.com",
        targetChannelId: TARGET_CH_ID,
        ttlSeconds: 29,
      }),
    );
    await assert.rejects(() =>
      client.partyDepart(CH_ID, PARTY_ID, {
        targetDomain: "pine.example.com",
        targetChannelId: TARGET_CH_ID,
        ttlSeconds: 301,
      }),
    );
  } finally {
    globalThis.fetch = origFetch;
  }
  assert.equal(calls.length, 17);
});
