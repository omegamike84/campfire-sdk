import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import {
  CampfirePortableClient,
  PortableSpqrDoubleRatchet,
  b64Decode,
  b64Encode,
  deserializePortableTreeKemState,
  generatePortablePrekeyBundle,
  initiatePortablePqxdh,
  isOpaqueKeyHandle,
  serializePortableTreeKemState,
  type CampfireCryptoProvider,
  type PortableMlkemProvider,
} from "../src/browser.ts";
import * as cryptoNode from "../src/crypto.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC_DIR = resolve(__dirname, "../src");

function createNodeCryptoProvider(): CampfireCryptoProvider {
  return {
    async randomBytes(n) {
      return new Uint8Array(cryptoNode.randomBytes(n));
    },
    async sha384(data) {
      return new Uint8Array(cryptoNode.sha384(data));
    },
    async aeadEncrypt(key, nonce, pt, aad) {
      return new Uint8Array(cryptoNode.aeadEncrypt(key, nonce, pt, aad));
    },
    async aeadDecrypt(key, nonce, ct, aad) {
      return new Uint8Array(cryptoNode.aeadDecrypt(key, nonce, ct, aad));
    },
    async sigKeygen() {
      const kp = cryptoNode.sigKeygen();
      return { publicKey: new Uint8Array(kp.publicKey), privateKey: new Uint8Array(kp.privateKey) };
    },
    async sigPublicFromPrivate(priv) {
      return new Uint8Array(cryptoNode.sigPublicFromPrivate(priv));
    },
    async kemKeygen() {
      const kp = cryptoNode.kemKeygen();
      return { publicKey: new Uint8Array(kp.publicKey), privateKey: new Uint8Array(kp.privateKey) };
    },
    async kemPublicFromPrivate(priv) {
      return new Uint8Array(cryptoNode.kemPublicFromPrivate(priv));
    },
    async kemEncapsulate(pub) {
      const res = cryptoNode.kemEncapsulate(pub);
      return {
        ciphertext: new Uint8Array(res.ciphertext),
        sharedSecret: new Uint8Array(res.sharedSecret),
      };
    },
    async kemDecapsulate(priv, ct) {
      return new Uint8Array(cryptoNode.kemDecapsulate(priv, ct));
    },
    async hybridSign(priv, domain, msg) {
      return new Uint8Array(cryptoNode.sigSign(priv, msg, domain));
    },
    async hybridVerify(pub, domain, msg, sig) {
      return cryptoNode.sigVerify(pub, msg, sig, domain);
    },
    async sigFingerprintSha384(pub) {
      return new Uint8Array(cryptoNode.sha384(pub));
    },
    async derivePasswordKeys(pw, salt, params) {
      const res = await cryptoNode.derivePasswordKeysAsync(pw, salt, params);
      return {
        master: new Uint8Array(res.master),
        authSecret: new Uint8Array(res.authSecret),
        vaultKey: new Uint8Array(res.vaultKey),
      };
    },
    async deriveRecoveryKeys(rk, salt, params) {
      const res = await cryptoNode.deriveRecoveryKeysAsync(rk, salt, params);
      return {
        master: new Uint8Array(res.master),
        recoveryAuthSecret: new Uint8Array(res.recoveryAuthSecret),
        recoveryVaultKey: new Uint8Array(res.recoveryVaultKey),
      };
    },
    async signDeviceSelfSig(priv, did, sigPub, kemPub) {
      const msg = new TextEncoder().encode(`${did.toLowerCase()}|`);
      const full = new Uint8Array(msg.length + sigPub.length + 1 + kemPub.length);
      full.set(msg, 0);
      full.set(sigPub, msg.length);
      full[msg.length + sigPub.length] = 0x7c;
      full.set(kemPub, msg.length + sigPub.length + 1);
      return new Uint8Array(cryptoNode.sigSign(priv, full, new TextEncoder().encode("campfire-device-sig-v1|")));
    },
    async verifyDeviceSelfSig() {
      return true;
    },
    async wrapCekEnvelope() {
      throw new Error("unused");
    },
    async unwrapCekEnvelope() {
      throw new Error("unused");
    },
    async encryptMessage() {
      throw new Error("unused");
    },
    async decryptMessage() {
      throw new Error("unused");
    },
    async signMessage() {
      throw new Error("unused");
    },
    async verifyMessageSignature() {
      throw new Error("unused");
    },
    async deriveMek() {
      throw new Error("unused");
    },
    async encryptAttachmentBlob() {
      throw new Error("unused");
    },
    async decryptAttachmentBlob() {
      throw new Error("unused");
    },
    async encryptP2pSignal() {
      throw new Error("unused");
    },
    async decryptP2pSignal() {
      throw new Error("unused");
    },
    async wrapVault() {
      throw new Error("unused");
    },
    async unwrapVault() {
      throw new Error("unused");
    },
    async encryptDeviceLabel() {
      throw new Error("unused");
    },
    async decryptDeviceLabel() {
      throw new Error("unused");
    },
    async encodeP2pChunk() {
      throw new Error("unused");
    },
    async decodeP2pChunk() {
      throw new Error("unused");
    },
  };
}

function createNodeMlkemProvider(): PortableMlkemProvider {
  return {
    async mlkemKeygen() {
      const kp = cryptoNode.mlkem768Keygen();
      return { publicKey: new Uint8Array(kp.publicKey), privateKey: new Uint8Array(kp.privateKey) };
    },
    async mlkemEncapsulate(pub) {
      const res = cryptoNode.mlkem768Encapsulate(pub);
      return {
        ciphertext: new Uint8Array(res.ciphertext),
        sharedSecret: new Uint8Array(res.sharedSecret),
      };
    },
    async mlkemDecapsulate(priv, ct) {
      return new Uint8Array(cryptoNode.mlkem768Decapsulate(priv, ct));
    },
  };
}

test("recoveryParams sends unauthenticated POST and listChannelMembers/createInvite match Python defaults", async () => {
  const seen: Array<{ method: string; url: string; auth: string | null; body: any }> = [];
  const client = new CampfirePortableClient("https://campfire.test", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "jwt-123",
    fetchImpl: async (url, init) => {
      const headers = new Headers(init?.headers);
      seen.push({
        method: init?.method ?? "GET",
        url: String(url),
        auth: headers.get("authorization"),
        body: init?.body ? JSON.parse(String(init.body)) : null,
      });
      if (String(url).endsWith("/api/v1/auth/recovery/params")) {
        return new Response(
          JSON.stringify({
            recovery_salt: "AAAAAAAAAAAAAAAAAAAAAA==",
            kdf_params_json: { alg: "argon2id", memory_kib: 65536, time_cost: 3, parallelism: 4 },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (String(url).includes("/members")) {
        return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({ id: "inv-1" }), {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    },
  });

  const rp = await client.recoveryParams("alice");
  assert.equal(rp.recovery_salt, "AAAAAAAAAAAAAAAAAAAAAA==");
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[0].auth, null);
  assert.deepEqual(seen[0].body, { username: "alice" });

  await client.listChannelMembers("chan-1");
  assert.match(seen[1].url, /\/channels\/chan-1\/members\?limit=200$/);

  await client.createInvite();
  assert.deepEqual(seen[2].body, { grants_role: "member", expires_in_hours: 72, max_uses: 1 });

  await client.createInvite({ expires_in_hours: null, max_uses: null });
  assert.deepEqual(seen[3].body, { grants_role: "member", expires_in_hours: null, max_uses: null });
});

test("TreeKEM state serialization round-trips, rejects invalid input, and wipes on zeroizeSecrets", () => {
  const priv0 = new Uint8Array([1, 2, 3, 4]);
  const priv1 = new Uint8Array([5, 6, 7, 8]);
  const state = {
    channelId: "Chan-ABC",
    epoch: 3,
    leafCount: 4,
    ownLeafIdx: 1,
    nodePrivs: new Map<number, Uint8Array>([
      [0, priv0],
      [4, priv1],
    ]),
  };
  const ser = serializePortableTreeKemState(state);
  assert.equal(ser.version, 1);
  assert.equal(ser.channel_id, "chan-abc");
  const de = deserializePortableTreeKemState(ser);
  assert.equal(de.epoch, 3);
  assert.deepEqual(de.nodePrivs.get(4), priv1);

  assert.throws(() => deserializePortableTreeKemState({ ...ser, version: 2 }));
  assert.throws(() => deserializePortableTreeKemState({ ...ser, own_leaf_idx: 4 }));
  assert.throws(() => deserializePortableTreeKemState({ ...ser, node_privs: { "-1": "AQ==" } }));

  const client = new CampfirePortableClient("https://campfire.test", {
    cryptoProvider: createNodeCryptoProvider(),
  });
  const imported = client.importTreekemStates({
    "chan-abc": ser,
    "corrupted": { version: 999 },
  });
  assert.equal(imported, 1);
  const exported = client.exportTreekemStates();
  assert.ok(exported["chan-abc"]);
  const livePriv = client.getTreekemState("chan-abc")!.nodePrivs.get(4)!;
  client.zeroizeSecrets();
  assert.equal(client.getTreekemState("chan-abc"), undefined);
  assert.deepEqual(livePriv, new Uint8Array([0, 0, 0, 0]));
});

test("Portable PQXDH bundle generation and initiator ratchet creation succeed", async () => {
  const crypto = createNodeCryptoProvider();
  const mlkem = createNodeMlkemProvider();
  const bobSig = await crypto.sigKeygen();
  const bundle = await generatePortablePrekeyBundle({
    deviceId: "11111111-1111-4111-8111-111111111111",
    ikSigPriv: bobSig.privateKey,
    hybridSign: (priv, domain, msg) => crypto.hybridSign(priv, domain, msg),
    mlkem,
    opkCount: 2,
  });
  assert.equal(bundle.uploadPayload.one_time_prekeys.length, 2);
  const res = await initiatePortablePqxdh({
    dmId: "dm-1",
    initDeviceId: "22222222-2222-4222-8222-222222222222",
    respBundle: bundle.uploadPayload,
    respIkSigPub: bobSig.publicKey,
    hybridVerify: (pub, domain, msg, sig) => crypto.hybridVerify(pub, domain, msg, sig),
    mlkem,
  });
  assert.ok(res.ratchet instanceof PortableSpqrDoubleRatchet);
  assert.equal(res.initMetadata.opk_id, 1);
  assert.ok(typeof res.initMetadata.spk_kem_ct_b64 === "string");
  assert.ok(typeof res.initMetadata.opk_kem_ct_b64 === "string");

  // Tampered SPK signature must be rejected.
  const tamperedSig = b64Decode(bundle.uploadPayload.spk_sig_b64);
  tamperedSig[0] ^= 0xff;
  await assert.rejects(() =>
    initiatePortablePqxdh({
      dmId: "dm-1",
      initDeviceId: "22222222-2222-4222-8222-222222222222",
      respBundle: { ...bundle.uploadPayload, spk_sig_b64: b64Encode(tamperedSig) },
      respIkSigPub: bobSig.publicKey,
      hybridVerify: (pub, domain, msg, sig) => crypto.hybridVerify(pub, domain, msg, sig),
      mlkem,
    }),
  );
  assert.equal(isOpaqueKeyHandle(new Uint8Array(32)), false);
});

test("browser.ts import graph contains ZERO node:* imports and ZERO Buffer identifiers", () => {
  const visited = new Set<string>();
  const queue = [resolve(SRC_DIR, "browser.ts")];
  const importRe = /(?:from|import)\s+["'](\.[^"']+)["']/g;

  while (queue.length > 0) {
    const file = queue.pop()!;
    if (visited.has(file) || !existsSync(file)) continue;
    visited.add(file);
    const code = readFileSync(file, "utf8");
    const rel = file.slice(SRC_DIR.length + 1);
    assert.doesNotMatch(code, /from\s+["']node:/, `Found node:* import in ${rel}`);
    assert.doesNotMatch(code, /require\(["']node:/, `Found node:* require in ${rel}`);
    // Strip comments and string literals before checking standalone Buffer references.
    const stripped = code
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "")
      .replace(/`[^`]*`/g, '""')
      .replace(/"(?:\\.|[^"\\])*"/g, '""')
      .replace(/'(?:\\.|[^'\\])*'/g, "''");
    assert.doesNotMatch(stripped, /\bBuffer\b/, `Found Buffer reference in ${rel}`);
    for (const match of code.matchAll(importRe)) {
      const next = resolve(dirname(file), match[1]);
      if (!visited.has(next)) queue.push(next);
    }
  }
  assert.ok(visited.size >= 8, `Expected full browser import graph scan, got ${visited.size} files`);
});
