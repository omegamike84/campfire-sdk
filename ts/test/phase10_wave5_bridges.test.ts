import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import test from "node:test";

import {
  buildTextEnvelope,
  CampfireClient,
  CampfirePortableClient,
  createNodeCryptoProvider,
  crypto,
  encodeEnvelope,
  parseMessageEnvelope,
  resolveBridgedAuthor,
  validateBridgedAuthor,
  type BridgeBadge,
  type BridgedAuthor,
} from "../src/index.ts";

test("bridged_author sanitization, bounds, and envelope roundtrip", () => {
  const ba: BridgedAuthor = validateBridgedAuthor({
    external_network: "matrix",
    external_handle: "  @alice\x00:matrix.org\n ",
    display_name: "  Alice\x07 (Matrix)\r\n ",
    external_message_id: " $event\x1f123 ",
  });
  assert.equal(ba.external_handle, "@alice:matrix.org");
  assert.equal(ba.display_name, "Alice (Matrix)");
  assert.equal(ba.external_message_id, "$event123");

  const env = buildTextEnvelope("Hello from Matrix!", {
    bridged_author: ba,
    attachments: [],
  });
  const encoded = encodeEnvelope(env);
  const jsonObj = JSON.parse(Buffer.from(encoded).toString("utf8"));
  assert.equal(jsonObj.v, 1);
  assert.equal(jsonObj.kind, "text");
  assert.deepEqual(jsonObj.bridged_author, {
    external_network: "matrix",
    external_handle: "@alice:matrix.org",
    display_name: "Alice (Matrix)",
    external_message_id: "$event123",
  });
  assert.deepEqual(jsonObj.attachments, []);

  const parsed = parseMessageEnvelope(encoded);
  assert.deepEqual(parsed.bridged_author, ba);

  assert.throws(() =>
    validateBridgedAuthor({
      external_network: "irc",
      external_handle: "x".repeat(129),
      display_name: "Alice",
    }),
  );
  assert.throws(() =>
    validateBridgedAuthor({
      external_network: "irc",
      external_handle: "alice",
      display_name: "x".repeat(65),
    }),
  );
  assert.throws(() =>
    validateBridgedAuthor({
      external_network: "irc",
      external_handle: "alice",
      display_name: "Alice",
      external_message_id: "m".repeat(129),
    }),
  );
});

test("resolveBridgedAuthor full anti-spoofing matrix", () => {
  const botMatrix = randomUUID();
  const botXmpp = randomUUID();
  const botDiscord = randomUUID();
  const botIrc = randomUUID();
  const humanId = randomUUID();
  const otherBotId = randomUUID();

  const badges: BridgeBadge[] = [
    {
      bot_user_id: botMatrix,
      username: "mx_bridge",
      display_name: "Matrix Bridge",
      network: "matrix",
      network_label: "Matrix",
    },
    {
      bot_user_id: botXmpp,
      username: "xm_bridge",
      display_name: "XMPP Bridge",
      network: "xmpp",
      network_label: "XMPP",
    },
    {
      bot_user_id: botDiscord,
      username: "dc_bridge",
      display_name: "Discord Bridge",
      network: "discord",
      network_label: "Discord",
    },
    {
      bot_user_id: botIrc,
      username: "irc_bridge",
      display_name: "IRC Bridge",
      network: "irc",
      network_label: "IRC",
    },
  ];
  const opts = {
    activeBridges: badges,
    knownCampfireHandles: ["alice@campfire.example", "bob@peer.example"],
    localHomeDomain: "campfire.example",
  };

  // Valid for all 4 networks
  assert.ok(
    resolveBridgedAuthor(
      botMatrix.toUpperCase(),
      {
        external_network: "matrix",
        external_handle: "@carol:matrix.org",
        display_name: "Carol (Matrix)",
        external_message_id: "$e1",
      },
      opts,
    ),
  );
  assert.ok(
    resolveBridgedAuthor(
      botXmpp,
      {
        external_network: "xmpp",
        external_handle: "carol@jabber.org/Laptop",
        display_name: "Carol",
      },
      opts,
    ),
  );
  assert.ok(
    resolveBridgedAuthor(
      botDiscord,
      {
        external_network: "discord",
        external_handle: "carol_dc",
        display_name: "Carol",
      },
      opts,
    ),
  );
  assert.ok(
    resolveBridgedAuthor(
      botIrc,
      {
        external_network: "irc",
        external_handle: "carol",
        display_name: "Carol",
      },
      opts,
    ),
  );

  // Human & non-bridge bot rejected
  assert.equal(
    resolveBridgedAuthor(
      humanId,
      { external_network: "matrix", external_handle: "@carol:matrix.org", display_name: "Carol" },
      opts,
    ),
    null,
  );
  assert.equal(
    resolveBridgedAuthor(
      otherBotId,
      { external_network: "irc", external_handle: "carol", display_name: "Carol" },
      opts,
    ),
    null,
  );

  // Network mismatch rejected
  assert.equal(
    resolveBridgedAuthor(
      botMatrix,
      { external_network: "discord", external_handle: "carol", display_name: "Carol" },
      opts,
    ),
    null,
  );

  // Malformed Matrix/XMPP handles rejected
  assert.equal(
    resolveBridgedAuthor(
      botMatrix,
      { external_network: "matrix", external_handle: "carol@matrix.org", display_name: "Carol" },
      opts,
    ),
    null,
  );
  assert.equal(
    resolveBridgedAuthor(
      botXmpp,
      { external_network: "xmpp", external_handle: "@carol:jabber.org", display_name: "Carol" },
      opts,
    ),
    null,
  );

  // Spoofed local home domain & known federated handles rejected
  assert.equal(
    resolveBridgedAuthor(
      botMatrix,
      { external_network: "matrix", external_handle: "@eve:campfire.example", display_name: "Eve" },
      opts,
    ),
    null,
  );
  assert.equal(
    resolveBridgedAuthor(
      botXmpp,
      {
        external_network: "xmpp",
        external_handle: "eve@campfire.example/mobile",
        display_name: "Eve",
      },
      opts,
    ),
    null,
  );
  assert.equal(
    resolveBridgedAuthor(
      botMatrix,
      { external_network: "matrix", external_handle: "@bob:peer.example", display_name: "Bob" },
      opts,
    ),
    null,
  );
  assert.equal(
    resolveBridgedAuthor(
      botXmpp,
      { external_network: "xmpp", external_handle: "bob@peer.example/desk", display_name: "Bob" },
      opts,
    ),
    null,
  );
  assert.equal(
    resolveBridgedAuthor(
      botIrc,
      {
        external_network: "irc",
        external_handle: "randomnick",
        display_name: "@alice@campfire.example",
      },
      opts,
    ),
    null,
  );
});

test("CampfireClient & CampfirePortableClient sendMessage with bridgedAuthor zero-plaintext", async () => {
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const botId = randomUUID();
  const deviceId = randomUUID();
  const channelId = randomUUID();
  const cek = randomBytes(32);
  const selfSig = crypto.signDeviceSelfSig(
    sigKp.privateKey,
    deviceId,
    sigKp.publicKey,
    kemKp.publicKey,
  );
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex");
  const badge: BridgeBadge = {
    bot_user_id: botId,
    username: "mx_bridge",
    display_name: "Matrix Bridge",
    network: "matrix",
    network_label: "Matrix",
  };
  const ba: BridgedAuthor = {
    external_network: "matrix",
    external_handle: "@carol:matrix.org",
    display_name: "Carol (Matrix)",
    external_message_id: "$mx99",
  };

  let capturedWireBody = "";
  let storedRow: Record<string, unknown> | null = null;

  const mockFetch = async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    if (url.pathname === "/api/v1/users/me") {
      return new Response(JSON.stringify({ id: botId, username: "mx_bridge", is_bot: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.pathname === "/api/v1/channels") {
      return new Response(
        JSON.stringify([
          {
            id: channelId,
            name: "fire",
            type: "text",
            position: 0,
            is_private: false,
            current_key_epoch: 1,
            max_occupants: 16,
            occupant_count: 1,
            scene_id: null,
            theme_tag: null,
            active_bridges: [badge],
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/keys`) {
      return new Response(
        JSON.stringify([
          {
            user_id: botId,
            username: "mx_bridge",
            device_id: deviceId,
            ik_sig_pub: crypto.b64Encode(sigKp.publicKey),
            dk_kem_pub: crypto.b64Encode(kemKp.publicKey),
            device_self_sig: crypto.b64Encode(selfSig),
            fingerprint_sha384: fp,
            is_bot: true,
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.pathname === `/api/v1/channels/${channelId}/messages` && init?.method === "POST") {
      capturedWireBody = String(init.body ?? "");
      const parsed = JSON.parse(capturedWireBody);
      storedRow = { ...parsed, channel_id: channelId, author_id: botId };
      return new Response(JSON.stringify({ id: parsed.id }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  // Node CampfireClient
  const client = new CampfireClient("http://127.0.0.1:8000", {
    botToken: "tok",
    sigKeypair: sigKp,
    kemKeypair: kemKp,
    deviceId,
    userId: botId,
    fetchImpl: mockFetch as typeof fetch,
  });
  client.setChannelCek(channelId, 1, cek);

  const channels = await client.listChannels();
  assert.deepEqual(channels[0].active_bridges, [badge]);

  await client.sendMessage(channelId, "Secret bridged text", {
    bridgedAuthor: ba,
    attachments: [],
  });
  assert.ok(!capturedWireBody.includes("Secret bridged text"));
  assert.ok(!capturedWireBody.includes("@carol:matrix.org"));
  assert.ok(storedRow);

  const dec = await client.decryptMessagePayload(storedRow, {
    activeBridges: [badge],
    knownCampfireHandles: ["alice@campfire.example"],
    localHomeDomain: "campfire.example",
  });
  assert.equal(dec.signature_valid, true);
  assert.equal(dec.envelope.body, "Secret bridged text");
  assert.deepEqual(dec.bridged_author, ba);

  // Without active_bridges, anti-spoofing gate returns null
  const decSpoof = await client.decryptMessagePayload(storedRow);
  assert.equal(decSpoof.bridged_author, null);

  // CampfirePortableClient parity
  const provider = createNodeCryptoProvider();
  const portable = new CampfirePortableClient("http://127.0.0.1:8000", {
    cryptoProvider: provider,
    accessToken: "tok",
    sigKeypair: {
      publicKey: new Uint8Array(sigKp.publicKey),
      privateKey: new Uint8Array(sigKp.privateKey),
    },
    kemKeypair: {
      publicKey: new Uint8Array(kemKp.publicKey),
      privateKey: new Uint8Array(kemKp.privateKey),
    },
    deviceId,
    userId: botId,
    fetchImpl: mockFetch as typeof fetch,
  });
  portable.setChannelCek(channelId, 1, new Uint8Array(cek));

  const pChannels = await portable.listChannels();
  assert.deepEqual(pChannels[0].active_bridges, [badge]);

  capturedWireBody = "";
  storedRow = null;
  await portable.sendMessage(channelId, "Portable secret bridged text", {
    bridgedAuthor: ba,
    attachments: [],
  });
  assert.ok(!capturedWireBody.includes("Portable secret bridged text"));
  assert.ok(!capturedWireBody.includes("@carol:matrix.org"));
  assert.ok(storedRow);

  const pDec = await portable.decryptMessagePayload(storedRow, {
    activeBridges: [badge],
    knownCampfireHandles: ["alice@campfire.example"],
    localHomeDomain: "campfire.example",
  });
  assert.equal(pDec.signature_valid, true);
  assert.equal(pDec.envelope.body, "Portable secret bridged text");
  assert.deepEqual(pDec.bridged_author, ba);
});
