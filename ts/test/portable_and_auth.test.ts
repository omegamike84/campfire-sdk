import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CampfirePortableClient,
  PortableMfaRequiredError,
  bip39,
  createNodeCryptoProvider,
  crypto,
} from "../src/index.ts";
import { b64Decode, b64Encode, utf8Decode, utf8Encode } from "../src/bytes.ts";
import type { WsLike } from "../src/provider.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC_DIR = join(__dirname, "..", "src");

test("browser/portable SDK modules contain zero node:* imports and zero Buffer references", () => {
  for (const name of [
    "browser.ts",
    "portable_client.ts",
    "provider.ts",
    "bytes.ts",
    "bip39.ts",
    "models.ts",
  ]) {
    const raw = readFileSync(join(SRC_DIR, name), "utf8");
    const src = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.equal(
      /from\s+["']node:/.test(src),
      false,
      `${name} must not import node:* modules`,
    );
    assert.equal(
      /\bBuffer\b/.test(src),
      false,
      `${name} must not reference Node Buffer`,
    );
  }
});

test("BIP-39 24-word generation, validation, normalization, and spot-check indices", async () => {
  assert.equal(bip39.BIP39_WORDLIST.length, 2048);
  const mnemonic = await bip39.generateMnemonic24();
  assert.equal(mnemonic.split(" ").length, 24);
  assert.equal(await bip39.validateMnemonic24(mnemonic), true);
  assert.equal(await bip39.validateMnemonic24(`  ${mnemonic.toUpperCase()}  `), true);

  const tampered = mnemonic.split(" ");
  tampered[0] = tampered[0] === "abandon" ? "ability" : "abandon";
  assert.equal(await bip39.validateMnemonic24(tampered.join(" ")), false);
  assert.equal(await bip39.validateMnemonic24("not twenty four words"), false);

  const indices = bip39.pickSpotCheckIndices(3);
  assert.equal(indices.length, 3);
  assert.equal(new Set(indices).size, 3);
  assert.ok(indices[0] < indices[1] && indices[1] < indices[2]);
  assert.ok(indices.every((i) => i >= 0 && i < 24));
});

test("CampfirePortableClient runs human onboarding, MFA login, E2EE chat, and WS controls", async () => {
  const provider = createNodeCryptoProvider();
  const recoveryKey = await bip39.generateMnemonic24();
  let storedSalt = "";
  let storedKdf: Record<string, unknown> = {};
  let storedPwVault = "";
  let registeredBody: Record<string, any> | null = null;
  let claimedBody: Record<string, any> | null = null;
  let loginAttempts = 0;
  let storedMsg: Record<string, any> | null = null;
  const userId = "01950000-0000-7000-8000-000000000001";
  const channelId = "01950000-0000-7000-8000-0000000000aa";
  const serverSig = crypto.sigKeygen();
  const serverFp = crypto.sigFingerprintSha384(serverSig.publicKey).toString("hex");

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : null;

    if (method === "GET" && url.pathname === "/api/v1/info") {
      return new Response(
        JSON.stringify({
          server_version: "0.9.8",
          api_version: "v1",
          min_client_version: "0.1.0",
          pqc_suite_version: "mlkem768-mldsa65-aes256gcm-v1",
          server_sig_public_key: b64Encode(serverSig.publicKey),
          server_sig_fingerprint_sha384: serverFp,
          community_name: "Pager Test Camp",
          require_invite: true,
          capabilities: ["e2ee_pqc_v1"],
          scene_ids: [],
        }),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === "/api/v1/auth/register") {
      registeredBody = body;
      storedSalt = body.auth_salt;
      storedKdf = body.key_backup.kdf_params_json;
      storedPwVault = body.key_backup.password_wrapped_vault;
      return new Response(
        JSON.stringify({
          access_token: "jwt-reg",
          refresh_token: "rt-reg",
          device_id: body.device_id,
          user: { id: userId, username: body.username },
          key_backup: body.key_backup,
        }),
        { status: 201 },
      );
    }
    if (method === "POST" && url.pathname === "/api/v1/auth/login-challenge") {
      return new Response(
        JSON.stringify({ auth_salt: storedSalt, kdf_params_json: storedKdf }),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === "/api/v1/auth/login") {
      loginAttempts += 1;
      if (!body.totp_code && !body.backup_code) {
        return new Response(
          JSON.stringify({ mfa_required: true, detail: "mfa_required" }),
          { status: 401 },
        );
      }
      assert.ok(body.ik_sig_pub && body.dk_kem_pub && body.device_self_sig);
      return new Response(
        JSON.stringify({
          access_token: "jwt-login",
          refresh_token: "rt-login",
          device_id: body.device_id,
          user: { id: userId, username: body.username },
          key_backup: { password_wrapped_vault: storedPwVault },
        }),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === "/api/v1/auth/claim-account") {
      claimedBody = body;
      return new Response(
        JSON.stringify({
          access_token: "jwt-claim",
          refresh_token: "rt-claim",
          device_id: body.device_id,
          user: { id: userId, username: "claimed" },
          key_backup: body.key_backup,
        }),
        { status: 200 },
      );
    }
    if (method === "GET" && url.pathname === `/api/v1/channels/${channelId}/keys`) {
      const regPub = registeredBody!.ik_sig_pub;
      const regKem = registeredBody!.dk_kem_pub;
      const regSelfSig = registeredBody!.device_self_sig;
      const fp = crypto.sigFingerprintSha384(b64Decode(regPub)).toString("hex");
      return new Response(
        JSON.stringify([
          {
            user_id: userId,
            username: "alice",
            device_id: registeredBody!.device_id,
            ik_sig_pub: regPub,
            dk_kem_pub: regKem,
            device_self_sig: regSelfSig,
            fingerprint_sha384: fp,
          },
        ]),
        { status: 200 },
      );
    }
    if (method === "POST" && url.pathname === `/api/v1/channels/${channelId}/messages`) {
      storedMsg = { ...body, channel_id: channelId, author_id: userId };
      return new Response(JSON.stringify(storedMsg), { status: 201 });
    }
    return new Response("not found", { status: 404 });
  };

  const wsSent: unknown[] = [];
  const wsListeners = new Map<string, Array<(ev: any) => void>>();
  const fakeWs: WsLike = {
    readyState: 1,
    send(data) {
      wsSent.push(JSON.parse(data));
    },
    close() {},
    addEventListener(type, listener) {
      const arr = wsListeners.get(type) ?? [];
      arr.push(listener);
      wsListeners.set(type, arr);
    },
  };

  const regClient = new CampfirePortableClient("https://pager.test", {
    cryptoProvider: provider,
    fetchImpl: fakeFetch,
    wsFactory: () => fakeWs,
  });

  const info = await regClient.getInfo(true);
  assert.equal(info.community_name, "Pager Test Camp");

  await regClient.register({
    username: "alice",
    displayName: "Alice",
    password: "correct-horse-battery-staple",
    recoveryKey,
    inviteCode: "INV-1234",
    serverPassword: "srv-pw",
    deviceLabel: "Campfire Pager",
  });
  assert.equal(registeredBody?.invite_code, "INV-1234");
  assert.equal(registeredBody?.server_password, "srv-pw");

  // E2EE message roundtrip via portable client
  const cek = await provider.randomBytes(32);
  regClient.setChannelCek(channelId, 1, cek);
  await regClient.sendMessage(channelId, "hello **portable** __world__");
  assert.ok(storedMsg);
  const dec = await regClient.decryptMessagePayload(storedMsg!);
  assert.equal(dec.envelope.body, "hello **portable** __world__");
  assert.equal(dec.signature_valid, true);

  // WS first-frame auth + outbound control frames
  regClient.connectWs(() => {});
  for (const fn of wsListeners.get("open") ?? []) fn({});
  regClient.setPresence("idle");
  regClient.reauthWs("jwt-rotated");
  regClient.sendWsPing();
  assert.deepEqual(wsSent, [
    { type: "auth", token: "jwt-reg" },
    { type: "presence", status: "idle" },
    { type: "reauth", token: "jwt-rotated" },
    { type: "ping" },
  ]);

  // Second device login hits MfaRequiredError then succeeds with TOTP + new-device bundle
  const dev2 = new CampfirePortableClient("https://pager.test", {
    cryptoProvider: provider,
    fetchImpl: fakeFetch,
  });
  await assert.rejects(
    () =>
      dev2.login({
        username: "alice",
        password: "correct-horse-battery-staple",
        registerDeviceIfNew: true,
        deviceLabel: "Campfire Pager #2",
      }),
    PortableMfaRequiredError,
  );
  assert.equal(loginAttempts, 1);

  await dev2.login({
    username: "alice",
    password: "correct-horse-battery-staple",
    totpCode: "123456",
    registerDeviceIfNew: true,
    deviceLabel: "Campfire Pager #2",
  });
  assert.equal(dev2.getAccessToken(), "jwt-login");
  assert.ok(dev2.sigKeypair && dev2.kemKeypair);

  // Claim account flow
  const claimClient = new CampfirePortableClient("https://pager.test", {
    cryptoProvider: provider,
    fetchImpl: fakeFetch,
  });
  await claimClient.claimAccount({
    claimToken: "claim-tok-0123456789abcdef",
    password: "new-claimed-password-2026",
    recoveryKey,
    deviceLabel: "Campfire Pager Claim",
  });
  assert.equal(claimedBody?.claim_token, "claim-tok-0123456789abcdef");
  assert.equal(claimClient.getAccessToken(), "jwt-claim");

  // Confirm bytes helper UTF-8 roundtrip
  assert.equal(utf8Decode(utf8Encode("🔥 Campfire")), "🔥 Campfire");
});
