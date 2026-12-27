import assert from "node:assert/strict";
import test from "node:test";

import {
  CampfireClient,
  MAX_PARTY_SIZE,
  MIN_PARTY_SIZE,
  PARTY_WHISPER_AAD_PREFIX,
  PARTY_WHISPER_SIG_DOMAIN,
  PHASE14_WS_EVENTS,
  VALID_FEDERATION_ACCESS_VALUES,
  VALID_REACHABILITY_TIERS,
  VISIT_KEY_AAD_PREFIX,
  VISIT_KEY_SIG_DOMAIN,
  buildContactCardUri,
  buildPartyWhisperAad,
  buildVisitKeyAad,
  parseContactCard,
  parseContactCardUri,
  parsePartyState,
  parsePhase14WsEvent,
  parsePortalBinding,
  parseVisitKeyEnvelope,
} from "../src/index.ts";

const CH_ID = "11111111-2222-4333-8444-555555555555";
const PORTAL_ID = "Portal_North_01";
const PARTY_ID = "33333333-4444-4555-8666-777777777777";
const CARD_ID = "44444444-5555-4666-8777-888888888888";
const USER_A = "22222222-2222-4222-8222-222222222222";
const USER_B = "55555555-5555-4555-8555-555555555555";
const DEV_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const DEV_B = "99999999-8888-4777-8666-555555555555";
const FP_HEX = "ab".repeat(48);
const INTRO_TOKEN = "AbC123_def-456XYZ";

function samplePortal(overrides: Record<string, unknown> = {}) {
  return {
    portal_id: PORTAL_ID,
    channel_id: CH_ID,
    target_domain: "pine.example.com",
    target_channel_id: "66666666-6666-4666-8666-666666666666",
    label: "Pine Ridge Trail",
    active: true,
    updated_at: "2026-12-27T23:45:00Z",
    ...overrides,
  };
}

function sampleParty(overrides: Record<string, unknown> = {}) {
  return {
    party_id: PARTY_ID,
    leader_user_id: USER_A,
    member_user_ids: [USER_A, USER_B],
    channel_id: CH_ID,
    portal_id: PORTAL_ID,
    max_size: 4,
    status: "gathering",
    destination_domain: "pine.example.com",
    destination_channel_id: "66666666-6666-4666-8666-666666666666",
    party_epoch: 2,
    updated_at: "2026-12-27T23:46:00Z",
    ...overrides,
  };
}

function sampleContactCard(overrides: Record<string, unknown> = {}) {
  return {
    id: CARD_ID,
    handle: "alice@hearth.example",
    fp_sha384: FP_HEX,
    intro_token: INTRO_TOKEN,
    uri: buildContactCardUri("alice@hearth.example", FP_HEX, INTRO_TOKEN),
    label: "Conference QR",
    max_uses: 5,
    uses_count: 1,
    expires_at: "2027-01-27T00:00:00Z",
    created_at: "2026-12-27T23:45:00Z",
    revoked: false,
    ...overrides,
  };
}

function sampleVisitKey(overrides: Record<string, unknown> = {}) {
  return {
    channel_id: CH_ID,
    visit_epoch: 3,
    sender_user_id: USER_A,
    sender_device_id: DEV_A,
    sender_ik_sig_pub_b64: "PPPP",
    recipient_user_id: USER_B,
    recipient_device_id: DEV_B,
    kem_ciphertext_b64: "KKKK",
    wrapped_key_b64: "WWWW",
    sender_sig_b64: "SSSS",
    created_at: "2026-12-27T23:47:00Z",
    ...overrides,
  };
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
    ["contact_card_only", "friends_only", "message_requests", "peered_servers"],
  );
  assert.deepEqual(
    [...VALID_FEDERATION_ACCESS_VALUES].sort(),
    ["local_only", "open_guests", "peered_only"],
  );
  assert.equal(MIN_PARTY_SIZE, 2);
  assert.equal(MAX_PARTY_SIZE, 6);
});

test("buildPartyWhisperAad and buildVisitKeyAad canonical format & validation", () => {
  assert.equal(
    buildPartyWhisperAad(PARTY_ID.toUpperCase(), 2, DEV_A.toUpperCase(), DEV_B.toUpperCase()).toString("utf8"),
    `campfire-party-whisper-v1|${PARTY_ID}|2|${DEV_A}|${DEV_B}`,
  );
  assert.equal(
    buildVisitKeyAad(CH_ID.toUpperCase(), 7, DEV_A.toUpperCase(), DEV_B.toUpperCase()).toString("utf8"),
    `campfire-visit-key-v1|${CH_ID}|7|${DEV_A}|${DEV_B}`,
  );
  assert.throws(() => buildPartyWhisperAad(PARTY_ID, 0, DEV_A, DEV_B));
  assert.throws(() => buildPartyWhisperAad("bad|id", 1, DEV_A, DEV_B));
  assert.throws(() => buildVisitKeyAad(CH_ID, 0, DEV_A, DEV_B));
  assert.throws(() => buildVisitKeyAad(CH_ID, 1, "dev\n1", DEV_B));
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
  const party = parsePartyState(sampleParty());
  assert.equal(party.max_size, 4);
  const card = parseContactCard(sampleContactCard());
  assert.equal(card.fp_sha384, FP_HEX);
  const vke = parseVisitKeyEnvelope(sampleVisitKey());
  assert.equal(vke.visit_epoch, 3);

  assert.deepEqual(parsePhase14WsEvent({ type: "portal_updated", portal: samplePortal() }), {
    type: "portal_updated",
    portal,
  });
  assert.deepEqual(parsePhase14WsEvent({ type: "party_updated", party: sampleParty() }), {
    type: "party_updated",
    party,
  });
  const whisperEv = parsePhase14WsEvent({
    type: "party_whisper_envelope",
    payload: { party_id: PARTY_ID, wrapped_key_b64: "AAAA" },
  });
  assert.equal(whisperEv?.type, "party_whisper_envelope");
  if (whisperEv?.type === "party_whisper_envelope") {
    assert.equal(whisperEv.party_id, PARTY_ID);
  }
  assert.deepEqual(parsePhase14WsEvent({ type: "visit_key_available", payload: sampleVisitKey() }), {
    type: "visit_key_available",
    channel_id: CH_ID,
    envelope: vke,
  });
  assert.equal(parsePhase14WsEvent({ type: "unknown_event" }), null);

  assert.throws(() => parsePartyState(sampleParty({ max_size: 1 })));
  assert.throws(() => parsePartyState(sampleParty({ max_size: 7 })));
  assert.throws(() => parsePortalBinding(samplePortal({ portal_id: "Portal|Bad" })));
  assert.throws(() => parseVisitKeyEnvelope(sampleVisitKey({ visit_epoch: 0 })));
});

test("Phase 14 REST methods end-to-end", async () => {
  const calls: Array<{ method: string; path: string; body: unknown }> = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path: url.pathname, body });

    const json = (status: number, data: unknown) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json" },
      });

    if (method === "GET" && url.pathname === "/api/v1/portals") {
      assert.equal(url.searchParams.get("channel_id"), CH_ID);
      return json(200, { portals: [samplePortal()] });
    }
    if (method === "PUT" && url.pathname === `/api/v1/admin/channels/${CH_ID}/portals/${PORTAL_ID}`) {
      return json(200, { portal: samplePortal() });
    }
    if (method === "DELETE" && url.pathname === `/api/v1/admin/channels/${CH_ID}/portals/${PORTAL_ID}`) {
      return new Response(null, { status: 204 });
    }
    if (method === "POST" && url.pathname === "/api/v1/parties/gather") {
      return json(201, { party: sampleParty() });
    }
    if (method === "POST" && url.pathname === `/api/v1/parties/${PARTY_ID}/join`) {
      return json(200, { party: sampleParty() });
    }
    if (method === "POST" && url.pathname === `/api/v1/parties/${PARTY_ID}/leave`) {
      return json(200, { party: sampleParty({ member_user_ids: [USER_A] }) });
    }
    if (method === "POST" && url.pathname === `/api/v1/parties/${PARTY_ID}/depart`) {
      return json(200, { party: sampleParty({ status: "visiting" }) });
    }
    if (method === "POST" && url.pathname === `/api/v1/parties/${PARTY_ID}/return-home`) {
      return json(200, { party: sampleParty({ status: "gathering" }) });
    }
    if (method === "POST" && url.pathname === `/api/v1/parties/${PARTY_ID}/whisper/envelopes`) {
      return json(201, { stored_count: 1 });
    }
    if (method === "GET" && url.pathname === `/api/v1/parties/${PARTY_ID}/whisper/envelopes`) {
      assert.equal(url.searchParams.get("party_epoch"), "2");
      assert.equal(url.searchParams.get("device_id"), DEV_B);
      return json(200, { envelopes: [{ recipient_device_id: DEV_B }] });
    }
    if (method === "PUT" && url.pathname === "/api/v1/users/me/reachability") {
      return json(200, { reachability_tier: (body as Record<string, unknown>).reachability_tier });
    }
    if (method === "GET" && url.pathname === "/api/v1/users/me/contact-cards") {
      return json(200, { contact_cards: [sampleContactCard()] });
    }
    if (method === "POST" && url.pathname === "/api/v1/users/me/contact-cards") {
      return json(201, { contact_card: sampleContactCard() });
    }
    if (method === "DELETE" && url.pathname === `/api/v1/users/me/contact-cards/${CARD_ID}`) {
      return new Response(null, { status: 204 });
    }
    if (method === "PUT" && url.pathname === `/api/v1/channels/${CH_ID}/federation-access`) {
      return json(200, {
        id: CH_ID,
        name: "hearth",
        type: "campfire",
        position: 0,
        is_private: false,
        federation_access: (body as Record<string, unknown>).federation_access,
        current_key_epoch: 1,
        max_occupants: 12,
        occupant_count: 1,
      });
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${CH_ID}/visit-keys`) {
      return json(201, { stored_count: 1 });
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${CH_ID}/visit-keys`) {
      assert.equal(url.searchParams.get("visit_epoch"), "3");
      assert.equal(url.searchParams.get("device_id"), DEV_B);
      return json(200, { envelopes: [sampleVisitKey()] });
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
      targetChannelId: "66666666-6666-4666-8666-666666666666",
      label: "Pine Ridge Trail",
      active: true,
    });
    assert.equal(bound.target_domain, "pine.example.com");

    await client.deleteAdminPortal(CH_ID, PORTAL_ID);

    const party = await client.partyGather(CH_ID, PORTAL_ID, { maxSize: 4 });
    assert.equal(party.party_id, PARTY_ID);
    assert.equal((await client.partyJoin(PARTY_ID)).status, "gathering");
    assert.equal((await client.partyLeave(PARTY_ID)).member_user_ids.length, 1);
    assert.equal((await client.partyDepart(PARTY_ID, { ttlSeconds: 120 })).status, "visiting");
    assert.equal((await client.partyReturnHome(PARTY_ID)).status, "gathering");

    const wRes = await client.postPartyWhisperEnvelopes(PARTY_ID, {
      partyEpoch: 2,
      senderDeviceId: DEV_A,
      envelopes: [{ recipient_device_id: DEV_B, wrapped_key_b64: "WWWW" }],
    });
    assert.equal(wRes.stored_count, 1);
    const wList = await client.getPartyWhisperEnvelopes(PARTY_ID, {
      partyEpoch: 2,
      deviceId: DEV_B,
    });
    assert.equal(wList.length, 1);

    const reach = await client.setReachability("contact_card_only");
    assert.equal(reach.reachability_tier, "contact_card_only");

    const cards = await client.listContactCards();
    assert.equal(cards.length, 1);
    const created = await client.createContactCard({
      label: "Conference QR",
      maxUses: 5,
      ttlSeconds: 3600,
    });
    assert.equal(created.handle, "alice@hearth.example");
    await client.deleteContactCard(CARD_ID);

    const ch = await client.setChannelFederationAccess(CH_ID, "open_guests");
    assert.equal(ch.federation_access, "open_guests");

    const vkRes = await client.postVisitKeys(CH_ID, {
      visitEpoch: 3,
      senderDeviceId: DEV_A,
      envelopes: [parseVisitKeyEnvelope(sampleVisitKey())],
    });
    assert.equal(vkRes.stored_count, 1);
    const vks = await client.getVisitKeys(CH_ID, { visitEpoch: 3, deviceId: DEV_B });
    assert.equal(vks.length, 1);
    assert.equal(vks[0].visit_epoch, 3);

    await assert.rejects(() => client.setReachability("invalid" as never));
    await assert.rejects(() => client.setChannelFederationAccess(CH_ID, "world_open" as never));
    await assert.rejects(() => client.partyGather(CH_ID, PORTAL_ID, { maxSize: 1 }));
    await assert.rejects(() => client.partyDepart(PARTY_ID, { ttlSeconds: 301 }));
  } finally {
    globalThis.fetch = origFetch;
  }
  assert.equal(calls.length, 17);
});
