import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";

import { CampfireClient, CampfireClientError, crypto } from "../src/index.ts";

function makeSignedPassport(
  sigKp: crypto.HybridSigKeypair,
  options: {
    iss?: string;
    aud?: string;
    ttlSeconds?: number;
    headerOverrides?: Record<string, unknown>;
    payloadOverrides?: Record<string, unknown>;
    domainPrefix?: Buffer;
  } = {},
): { token: string; nowTs: number } {
  const iss = options.iss ?? "camp-a.example";
  const aud = options.aud ?? "camp-b.example";
  const ttlSeconds = options.ttlSeconds ?? 120;
  const nowTs = Math.floor(Date.now() / 1000);
  const expTs = nowTs + ttlSeconds;
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex").toLowerCase();

  const devSig = crypto.sigKeygen();
  const devKem = crypto.kemKeygen();
  const deviceId = randomUUID();
  const selfSig = crypto.signDeviceSelfSig(
    devSig.privateKey,
    deviceId,
    devSig.publicKey,
    devKem.publicKey,
  );

  const header: Record<string, unknown> = {
    alg: crypto.PASSPORT_ALG,
    typ: crypto.PASSPORT_TYP,
    kid: fp,
    ...(options.headerOverrides ?? {}),
  };
  const payload: Record<string, unknown> = {
    iss,
    aud,
    sub: randomUUID(),
    username: "alice",
    handle: `alice@${iss}`,
    display_name: "Alice",
    device_id: deviceId,
    ik_sig_pub: crypto.b64Encode(devSig.publicKey),
    dk_kem_pub: crypto.b64Encode(devKem.publicKey),
    device_self_sig: crypto.b64Encode(selfSig),
    fingerprint_sha384: crypto.sigFingerprintSha384(devSig.publicKey).toString("hex").toLowerCase(),
    iat: nowTs,
    exp: expTs,
    jti: randomUUID(),
    ...(options.payloadOverrides ?? {}),
  };

  const hdrB64 = crypto.b64urlEncode(Buffer.from(JSON.stringify(header), "utf8"));
  const pldB64 = crypto.b64urlEncode(Buffer.from(JSON.stringify(payload), "utf8"));
  const signingInput = Buffer.from(`${hdrB64}.${pldB64}`, "ascii");
  const sig = crypto.sigSign(
    sigKp.privateKey,
    signingInput,
    options.domainPrefix ?? crypto.GUEST_PASSPORT_SIG_DOMAIN,
  );
  const sigB64 = crypto.b64urlEncode(sig);
  return { token: `${crypto.PASSPORT_PREFIX}.${hdrB64}.${pldB64}.${sigB64}`, nowTs };
}

test("federation constants match PROTOCOL.md v0.10", () => {
  assert.equal(crypto.FED_S2S_SIG_DOMAIN.toString("utf8"), "campfire-fed-s2s-v1|");
  assert.equal(crypto.GUEST_PASSPORT_SIG_DOMAIN.toString("utf8"), "campfire-guest-passport-v1|");
  assert.equal(crypto.FEDERATED_DM_NAMESPACE_UUID, "6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f");
  assert.equal(crypto.PASSPORT_PREFIX, "cfp1");
  assert.equal(crypto.PASSPORT_MAX_TTL_SECONDS, 300);
  assert.equal(crypto.PASSPORT_ALG, "Ed25519+ML-DSA-65");
  assert.equal(crypto.PASSPORT_TYP, "cf-passport+jwt");
  assert.equal(crypto.S2S_HEADER_ORIGIN, "X-Campfire-Origin-Domain");
  assert.equal(crypto.S2S_HEADER_TARGET, "X-Campfire-Target-Domain");
  assert.equal(crypto.S2S_HEADER_TIMESTAMP, "X-Campfire-Timestamp");
  assert.equal(crypto.S2S_HEADER_NONCE, "X-Campfire-Nonce");
  assert.equal(crypto.S2S_HEADER_KEY_ID, "X-Campfire-Key-Id");
  assert.equal(crypto.S2S_HEADER_SIGNATURE, "X-Campfire-Signature");
});

test("deriveFederatedDmId is symmetric, normalized, and UUIDv5", () => {
  const idAb = crypto.deriveFederatedDmId("alice@camp-a.example", "bob@camp-b.example");
  const idBa = crypto.deriveFederatedDmId("bob@camp-b.example", "alice@camp-a.example");
  const idMixed = crypto.deriveFederatedDmId("  ALICE@Camp-A.Example ", "BOB@CAMP-B.EXAMPLE  ");
  assert.equal(idAb, idBa);
  assert.equal(idAb, idMixed);
  // RFC 4122 UUID version nibble = '5'
  assert.equal(idAb[14], "5");
  assert.throws(() => crypto.deriveFederatedDmId("  ", "bob@camp-b.example"));
});

test("buildS2sCanonicalMessage and verifyS2sSignature", () => {
  const kp = crypto.sigKeygen();
  const body = Buffer.from('{"hello":"world"}', "utf8");
  const canonical = crypto.buildS2sCanonicalMessage({
    method: "post",
    pathWithQuery: "/api/v1/federation/dm/deliver?v=1",
    originDomain: "  Camp-A.Example ",
    targetDomain: "CAMP-B.EXAMPLE",
    timestamp: 1700000000,
    nonce: "abc123nonce",
    rawBody: body,
  });
  const bodyHash = createHash("sha384").update(body).digest("hex");
  assert.equal(
    canonical.toString("utf8"),
    `POST|/api/v1/federation/dm/deliver?v=1|camp-a.example|camp-b.example|1700000000|abc123nonce|${bodyHash}`,
  );

  const sig = crypto.sigSign(kp.privateKey, canonical, crypto.FED_S2S_SIG_DOMAIN);
  assert.equal(crypto.verifyS2sSignature(kp.publicKey, canonical, sig), true);

  const tampered = crypto.buildS2sCanonicalMessage({
    method: "post",
    pathWithQuery: "/api/v1/federation/dm/deliver?v=1",
    originDomain: "camp-a.example",
    targetDomain: "camp-b.example",
    timestamp: 1700000000,
    nonce: "abc123nonce",
    rawBody: Buffer.from('{"hello":"evil"}', "utf8"),
  });
  assert.equal(crypto.verifyS2sSignature(kp.publicKey, tampered, sig), false);

  const wrongDomainSig = crypto.sigSign(
    kp.privateKey,
    canonical,
    crypto.GUEST_PASSPORT_SIG_DOMAIN,
  );
  assert.equal(crypto.verifyS2sSignature(kp.publicKey, canonical, wrongDomainSig), false);
});

test("verifyGuestPassport accepts valid tokens and rejects tampering/expiry/mismatch", () => {
  const serverKp = crypto.sigKeygen();
  const fp = crypto.sigFingerprintSha384(serverKp.publicKey).toString("hex").toLowerCase();

  const { token, nowTs } = makeSignedPassport(serverKp, {
    iss: "camp-a.example",
    aud: "camp-b.example",
    ttlSeconds: 120,
  });
  const claims = crypto.verifyGuestPassport(token, serverKp.publicKey, {
    expectedAud: "CAMP-B.EXAMPLE",
    expectedKid: fp,
    nowTs,
  });
  assert.equal(claims.iss, "camp-a.example");
  assert.equal(claims.aud, "camp-b.example");
  assert.equal(claims.handle, "alice@camp-a.example");

  assert.throws(() => crypto.verifyGuestPassport("bad.token", serverKp.publicKey));
  assert.throws(() => crypto.verifyGuestPassport(`${token}=`, serverKp.publicKey));
  assert.throws(
    () =>
      crypto.verifyGuestPassport(token, serverKp.publicKey, {
        expectedAud: "other.example",
        nowTs,
      }),
    /audience/,
  );
  assert.throws(
    () =>
      crypto.verifyGuestPassport(token, serverKp.publicKey, {
        expectedKid: "00".repeat(48),
        nowTs,
      }),
    /fingerprint/,
  );

  const badAlg = makeSignedPassport(serverKp, { headerOverrides: { alg: "Ed25519" } });
  assert.throws(
    () => crypto.verifyGuestPassport(badAlg.token, serverKp.publicKey, { nowTs: badAlg.nowTs }),
    /algorithm/,
  );

  const wrongDom = makeSignedPassport(serverKp, {
    domainPrefix: crypto.FED_S2S_SIG_DOMAIN,
  });
  assert.throws(
    () => crypto.verifyGuestPassport(wrongDom.token, serverKp.publicKey, { nowTs: wrongDom.nowTs }),
    /signature/,
  );

  const tooLong = makeSignedPassport(serverKp, { ttlSeconds: 301 });
  assert.throws(
    () => crypto.verifyGuestPassport(tooLong.token, serverKp.publicKey, { nowTs: tooLong.nowTs }),
    /300/,
  );

  const expired = makeSignedPassport(serverKp, { ttlSeconds: 60 });
  assert.throws(
    () =>
      crypto.verifyGuestPassport(expired.token, serverKp.publicKey, { nowTs: expired.nowTs + 61 }),
    /expired/,
  );

  const noJti = makeSignedPassport(serverKp, { payloadOverrides: { jti: "" } });
  assert.throws(
    () => crypto.verifyGuestPassport(noJti.token, serverKp.publicKey, { nowTs: noJti.nowTs }),
    /jti/,
  );

  const parts = token.split(".");
  const tamperedPayload = JSON.parse(crypto.b64urlDecode(parts[2]!).toString("utf8")) as Record<
    string,
    unknown
  >;
  tamperedPayload.username = "mallory";
  parts[2] = crypto.b64urlEncode(Buffer.from(JSON.stringify(tamperedPayload), "utf8"));
  assert.throws(
    () => crypto.verifyGuestPassport(parts.join("."), serverKp.publicKey, { nowTs }),
    /signature/,
  );
});

test("CampfireClient federation and guest passport REST contracts", async () => {
  const calls: Array<{ method: string; url: string; body?: unknown; auth?: string }> = [];
  const devSig = crypto.sigKeygen();
  const devKem = crypto.kemKeygen();
  const devId = randomUUID();
  const devSelfSig = crypto.signDeviceSelfSig(
    devSig.privateKey,
    devId,
    devSig.publicKey,
    devKem.publicKey,
  );
  const devFp = crypto.sigFingerprintSha384(devSig.publicKey).toString("hex");

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method, url, body, auth: headers.authorization });

    if (url.endsWith("/.well-known/campfire-server")) {
      return new Response(
        JSON.stringify({
          domain: "beta.example",
          api_base_url: "https://beta.example",
          api_version: "v1",
          pqc_suite_version: crypto.PQC_SUITE_VERSION,
          server_sig_fingerprint_sha384: "aa".repeat(48),
          federation_enabled: true,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/federation/peers")) {
      return new Response(
        JSON.stringify([
          {
            domain: "beta.example",
            community_name: "Beta",
            fingerprint_sha384: "aa".repeat(48),
            status: "peered",
            allow_campfires: true,
            allow_text_channels: true,
            allow_stream_broadcast: false,
            max_concurrent_guests: 4,
          },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/federation/passports")) {
      return new Response(
        JSON.stringify({
          passport: "cfp1.h.p.s",
          target_domain: "beta.example",
          expires_in_seconds: 120,
          exp: 1800000000,
          jti: "jti-1",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/federation/guest/exchange")) {
      return new Response(
        JSON.stringify({
          access_token: "guest-jwt-123",
          expires_in_seconds: 900,
          user: {
            id: "guest-user-1",
            username: "alice",
            display_name: "Alice",
            home_domain: "alpha.example",
            handle: "alice@alpha.example",
            role: "guest",
            is_bot: false,
            is_remote: true,
            has_avatar: false,
            avatar_sha256: null,
            mfa_enabled: false,
            default_avatar_preset_id: null,
          },
          device_id: devId,
          peer_domain: "alpha.example",
          accessible_channels: [],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/channels/ch-1/guest/enter")) {
      return new Response(
        JSON.stringify({
          channel_id: "ch-1",
          min_epoch: 3,
          current_key_epoch: 2,
          cek_rotation_required: true,
          expires_at: "2026-12-26T21:00:00Z",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/channels/ch-1/guest/leave")) {
      return new Response(
        JSON.stringify({
          channel_id: "ch-1",
          left: true,
          cek_rotation_required: true,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/channels/ch-1/keys")) {
      return new Response(
        JSON.stringify([
          {
            user_id: "guest-user-1",
            username: "alice",
            device_id: devId,
            ik_sig_pub: crypto.b64Encode(devSig.publicKey),
            dk_kem_pub: crypto.b64Encode(devKem.publicKey),
            device_self_sig: crypto.b64Encode(devSelfSig),
            fingerprint_sha384: devFp,
            is_bot: false,
            home_domain: "alpha.example",
            is_guest: true,
          },
        ]),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/friends/request")) {
      return new Response(JSON.stringify({ ok: true, status: "pending_out" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/api/v1/dms")) {
      return new Response(
        JSON.stringify({
          dm_id: crypto.deriveFederatedDmId("alice@alpha.example", "bob@beta.example"),
          channel_id: crypto.deriveFederatedDmId("alice@alpha.example", "bob@beta.example"),
          peer: {
            id: "u-bob",
            username: "bob",
            handle: "bob@beta.example",
            display_name: "Bob",
          },
          current_key_epoch: 1,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const client = new CampfireClient("https://alpha.example", {
    accessToken: "home-token",
    fetchImpl: mockFetch,
  });

  const wk = await client.discoverWellKnown("https://beta.example/");
  assert.equal(wk.domain, "beta.example");
  assert.equal(calls.at(-1)?.url, "https://beta.example/.well-known/campfire-server");

  const peers = await client.listFederationPeers();
  assert.equal(peers.length, 1);
  assert.equal(peers[0]?.domain, "beta.example");

  const minted = await client.mintGuestPassport("BETA.EXAMPLE", {
    channelId: "ch-1",
    ttlSeconds: 120,
  });
  assert.equal(minted.passport, "cfp1.h.p.s");
  assert.deepEqual(calls.at(-1)?.body, {
    target_domain: "beta.example",
    channel_id: "ch-1",
    ttl_seconds: 120,
  });

  await assert.rejects(() => client.mintGuestPassport("beta.example", { ttlSeconds: 301 }));

  const keys = await client.getChannelKeys("ch-1");
  assert.equal(keys[0]?.home_domain, "alpha.example");
  assert.equal(keys[0]?.is_guest, true);

  await client.sendFriendRequest("  Bob@Beta.Example ");
  assert.deepEqual(calls.at(-1)?.body, { handle: "bob@beta.example" });

  const dm = await client.createDm({ peerHandle: "  Bob@Beta.Example " });
  assert.equal(dm.dm_id, crypto.deriveFederatedDmId("alice@alpha.example", "bob@beta.example"));

  const guest = new CampfireClient("https://beta.example", { fetchImpl: mockFetch });
  const exchanged = await guest.exchangeGuestPassport("cfp1.h.p.s");
  assert.equal(exchanged.user.is_remote, true);
  assert.equal(guest.userId, "guest-user-1");

  const entered = await guest.guestEnterChannel("ch-1");
  assert.equal(entered.min_epoch, 3);
  assert.equal(entered.cek_rotation_required, true);
  assert.equal(calls.at(-1)?.auth, "Bearer guest-jwt-123");

  const left = await guest.guestLeaveChannel("ch-1");
  assert.equal(left.left, true);
  assert.equal(left.cek_rotation_required, true);
  assert.equal(exchanged.allow_stream_broadcast, false);
});

test("discoverWellKnown validates scheme, origin, domain, and federation_enabled", async () => {
  const basePayload = {
    domain: "beta.example",
    api_base_url: "https://beta.example",
    api_version: "v1",
    pqc_suite_version: crypto.PQC_SUITE_VERSION,
    server_sig_fingerprint_sha384: "aa".repeat(48),
    federation_enabled: true,
  };

  const clientFor = (baseUrl: string, payload: Record<string, unknown>) =>
    new CampfireClient(baseUrl, {
      fetchImpl: async () =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });

  // Valid HTTPS matching queried host
  const valid = await clientFor("https://beta.example", basePayload).discoverWellKnown();
  assert.equal(valid.api_base_url, "https://beta.example");

  // Loopback HTTP allowed for localhost, 127.0.0.1, [::1]
  for (const [host, url] of [
    ["localhost", "http://localhost:8000"],
    ["127.0.0.1", "http://127.0.0.1:8000"],
    ["[::1]", "http://[::1]:8000"],
  ] as const) {
    const wk = await clientFor(url, {
      ...basePayload,
      domain: host,
      api_base_url: url,
    }).discoverWellKnown();
    assert.equal(wk.api_base_url, url);
  }

  // Insecure http:// rejected on non-loopback host
  await assert.rejects(
    () =>
      clientFor("https://beta.example", {
        ...basePayload,
        api_base_url: "http://beta.example",
      }).discoverWellKnown(),
    (err) => err instanceof CampfireClientError && /Insecure/.test(err.message),
  );

  // Unsupported scheme rejected
  await assert.rejects(
    () =>
      clientFor("https://beta.example", {
        ...basePayload,
        api_base_url: "ftp://beta.example",
      }).discoverWellKnown(),
    (err) => err instanceof CampfireClientError && /Unsupported/.test(err.message),
  );

  // Cross-origin api_base_url rejected
  await assert.rejects(
    () =>
      clientFor("https://beta.example", {
        ...basePayload,
        api_base_url: "https://evil.example",
      }).discoverWellKnown(),
    (err) => err instanceof CampfireClientError && /does not match/.test(err.message),
  );

  // Spoofed domain field rejected
  await assert.rejects(
    () =>
      clientFor("https://beta.example", {
        ...basePayload,
        domain: "evil.example",
      }).discoverWellKnown(),
    (err) => err instanceof CampfireClientError && /does not match/.test(err.message),
  );

  // federation_enabled=false allowed by default, rejected when strict option is set
  const disabledClient = clientFor("https://beta.example", {
    ...basePayload,
    federation_enabled: false,
  });
  const disabledInfo = await disabledClient.discoverWellKnown();
  assert.equal(disabledInfo.federation_enabled, false);
  await assert.rejects(
    () => disabledClient.discoverWellKnown(undefined, { requireFederationEnabled: true }),
    (err) => err instanceof CampfireClientError && /disabled/.test(err.message),
  );
});

test("exchangeGuestPassport parses allow_stream_broadcast", async () => {
  const exchange = async (flag?: boolean) => {
    const payload: Record<string, unknown> = {
      access_token: "guest-jwt-1",
      expires_in_seconds: 900,
      user: {
        id: "guest-1",
        username: "alice",
        display_name: "Alice",
        home_domain: "alpha.example",
        handle: "alice@alpha.example",
        role: "guest",
        is_bot: false,
        is_remote: true,
        has_avatar: false,
        avatar_sha256: null,
        mfa_enabled: false,
        default_avatar_preset_id: null,
      },
      device_id: "dev-1",
      peer_domain: "alpha.example",
      accessible_channels: [],
    };
    if (flag !== undefined) payload.allow_stream_broadcast = flag;
    const c = new CampfireClient("https://beta.example", {
      fetchImpl: async () =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    return c.exchangeGuestPassport("cfp1.h.p.s");
  };

  assert.equal((await exchange(undefined)).allow_stream_broadcast, false);
  assert.equal((await exchange(true)).allow_stream_broadcast, true);
  assert.equal((await exchange(false)).allow_stream_broadcast, false);
});
