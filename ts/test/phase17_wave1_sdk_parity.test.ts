/**
 * Phase 17 Wave 1 TypeScript SDK Parity, Security Hardening & Contract Tests.
 *
 * Covers:
 * - CampfireClient extends CampfirePortableClient + unified error hierarchy & aliases
 * - Hardened PortableTofuPinStore.verifyServerInfo (suite version, pubkey length, fp, legacy pin mismatch)
 * - Streaming response byte cap (Content-Length + chunked stream cancel) & 429 retry/backoff
 * - batchVerifyMessageSignatures fast path in listMessagesPage
 * - Static import walk from src/browser.ts ensuring ZERO node:* imports and ZERO Buffer references
 * - Request/response contract tests for all new Phase 17 route groups:
 *   - Account / MFA / Recovery / Email / Devices (18 routes + getMe stays /api/v1/users/me)
 *   - Channels / Members / Epochs / Attachments / Server Icon / Polls / Reactions / Emojis / Commands / Rooms (20 routes)
 *   - Admin / Invites / Bots / Bridges / AI / Discovery / Federation / Custom Rooms / Jukebox (68 routes)
 * - Ported base capabilities (cache eviction stats, device_revoked/member_deleted/identity_reset/peer_suspended, prekeys, retention, streams, media-sync, tabletop, portals, party, contact cards, visit keys)
 */

import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as browserEntry from "../src/browser.ts";
import {
  CampfireClient,
  CampfireClientError,
  MAX_CUSTOM_ROOM_BLOB_BYTES,
  MAX_JUKEBOX_BLOB_BYTES,
  MAX_SERVER_ICON_BYTES,
  MfaRequiredError,
  MissingChannelKeyError,
  PortableClientError,
  PortableMfaRequiredError,
  PortableMissingKeyError,
  PortableTofuMismatchError,
  TofuKeyMismatchError,
  TofuPinStore,
  UPLOAD_MAX_RETRIES,
  createNodeCryptoProvider,
} from "../src/client.ts";
import * as crypto from "../src/crypto.ts";
import {
  CampfirePortableClient,
  PortableTofuPinStore,
  readResponseBytesCapped,
} from "../src/browser.ts";
import { b64Encode, hexEncode, utf8Decode, utf8Encode } from "../src/bytes.ts";
import { PQC_SUITE_VERSION } from "../src/provider.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC_DIR = resolve(__dirname, "../src");

interface RecordedCall {
  method: string;
  url: string;
  headers: Record<string, string>;
  bodyText: string | null;
  bodyBytes: Uint8Array | null;
}

function makeMockFetch(
  handler: (call: RecordedCall, index: number) => Response | Promise<Response>,
): { fetchImpl: typeof fetch; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetchImpl: typeof fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};
    if (init.headers) {
      if (init.headers instanceof Headers) {
        init.headers.forEach((v, k) => {
          headers[k.toLowerCase()] = v;
        });
      } else if (Array.isArray(init.headers)) {
        for (const [k, v] of init.headers) headers[k.toLowerCase()] = v;
      } else {
        for (const [k, v] of Object.entries(init.headers)) headers[k.toLowerCase()] = String(v);
      }
    }
    let bodyText: string | null = null;
    let bodyBytes: Uint8Array | null = null;
    if (typeof init.body === "string") {
      bodyText = init.body;
    } else if (init.body instanceof Uint8Array) {
      bodyBytes = init.body;
    }
    const call: RecordedCall = { method, url, headers, bodyText, bodyBytes };
    calls.push(call);
    return handler(call, calls.length - 1);
  };
  return { fetchImpl, calls };
}

function jsonResp(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  if (status === 204 || status === 304) {
    return new Response(null, { status, headers: extraHeaders });
  }
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

test("CampfireClient extends CampfirePortableClient and shares unified error hierarchy", () => {
  const node = new CampfireClient("https://camp.example", { accessToken: "tok" });
  assert.ok(node instanceof CampfirePortableClient);
  assert.ok(node instanceof CampfireClient);

  // Exact class identity between canonical and Portable* aliases
  assert.equal(PortableClientError, CampfireClientError);
  assert.equal(PortableTofuMismatchError, TofuKeyMismatchError);
  assert.equal(PortableMissingKeyError, MissingChannelKeyError);
  assert.equal(PortableMfaRequiredError, MfaRequiredError);

  const errBase = new CampfireClientError("boom", 418);
  assert.ok(errBase instanceof PortableClientError);
  assert.equal(errBase.status, 418);

  const errTofu = new TofuKeyMismatchError("mismatch");
  assert.ok(errTofu instanceof PortableTofuMismatchError);
  assert.ok(errTofu instanceof CampfireClientError);

  const errKey = new MissingChannelKeyError("missing");
  assert.ok(errKey instanceof PortableMissingKeyError);
  assert.ok(errKey instanceof CampfireClientError);

  const errMfa = new MfaRequiredError();
  assert.ok(errMfa instanceof PortableMfaRequiredError);
  assert.ok(errMfa instanceof CampfireClientError);
  assert.equal(errMfa.status, 401);
  assert.equal(errMfa.mfaRequired, true);

  // Browser entrypoint re-exports all unified errors
  assert.equal(browserEntry.CampfireClientError, CampfireClientError);
  assert.equal(browserEntry.TofuKeyMismatchError, TofuKeyMismatchError);
  assert.equal(browserEntry.MissingChannelKeyError, MissingChannelKeyError);
  assert.equal(browserEntry.MfaRequiredError, MfaRequiredError);
});

test("Hardened PortableTofuPinStore.verifyServerInfo validates suite, pubkey len, fp, and legacy pins", async () => {
  const provider = createNodeCryptoProvider();
  const kp = crypto.sigKeygen();
  const validFp = crypto.sigFingerprintSha384(kp.publicKey).toString("hex").toLowerCase();
  const otherKp = crypto.sigKeygen();
  const otherFp = crypto.sigFingerprintSha384(otherKp.publicKey).toString("hex").toLowerCase();

  const makeInfo = (overrides: Record<string, any> = {}) => ({
    api_version: "v1",
    pqc_suite_version: PQC_SUITE_VERSION,
    server_sig_public_key: b64Encode(kp.publicKey),
    server_sig_fingerprint_sha384: validFp,
    community_name: "Camp",
    require_invite: false,
    ...overrides,
  });

  // 1. Wrong suite version rejected
  const store1 = new PortableTofuPinStore(provider);
  await assert.rejects(
    () => store1.verifyServerInfo(makeInfo({ pqc_suite_version: "bad-suite" }) as any, "https://a.example"),
    (err: unknown) => err instanceof CampfireClientError,
  );

  // 2. Wrong public key length (!= 1984) rejected
  const store2 = new PortableTofuPinStore(provider);
  await assert.rejects(
    () =>
      store2.verifyServerInfo(
        makeInfo({ server_sig_public_key: b64Encode(new Uint8Array(100)) }) as any,
        "https://a.example",
      ),
    (err: unknown) => err instanceof TofuKeyMismatchError,
  );

  // 3. Tampered fingerprint rejected
  const store3 = new PortableTofuPinStore(provider);
  await assert.rejects(
    () => store3.verifyServerInfo(makeInfo({ server_sig_fingerprint_sha384: otherFp }) as any, "https://a.example"),
    (err: unknown) => err instanceof TofuKeyMismatchError,
  );

  // 4. Legacy server:identity mismatch MUST throw (never silently fall through!)
  const legacyPins: Record<string, string> = { "server:identity": otherFp };
  const store4 = new PortableTofuPinStore(provider, {
    load: () => ({ ...legacyPins }),
    save: (p) => {
      for (const k of Object.keys(legacyPins)) delete legacyPins[k];
      Object.assign(legacyPins, p);
    },
  });
  await assert.rejects(
    () => store4.verifyServerInfo(makeInfo() as any, "https://a.example"),
    (err: unknown) => err instanceof TofuKeyMismatchError,
  );
  assert.equal(legacyPins["server:https://a.example"], undefined);

  // 5. Legacy server:identity match migrates to scoped key
  const legacyMatchPins: Record<string, string> = { "server:identity": validFp };
  const store5 = new PortableTofuPinStore(provider, {
    load: () => ({ ...legacyMatchPins }),
    save: (p) => {
      for (const k of Object.keys(legacyMatchPins)) delete legacyMatchPins[k];
      Object.assign(legacyMatchPins, p);
    },
  });
  await store5.verifyServerInfo(makeInfo() as any, "https://a.example");
  assert.equal(legacyMatchPins["server:https://a.example"], validFp);
  assert.equal(legacyMatchPins["server:identity"], undefined);
});

test("readResponseBytesCapped cancels streaming bodies on overflow and handles Content-Length", async () => {
  // Content-Length overflow cancels immediately
  let clCancelled = false;
  const clStream = new ReadableStream<Uint8Array>({
    start(ctrl) {
      ctrl.enqueue(new Uint8Array(64));
    },
    cancel() {
      clCancelled = true;
    },
  });
  const clResp = new Response(clStream, { headers: { "content-length": "9999" } });
  await assert.rejects(
    () => readResponseBytesCapped(clResp, 128),
    (err: unknown) => err instanceof CampfireClientError,
  );
  assert.equal(clCancelled, true);

  // Chunked stream overflow cancels mid-stream
  let chunkCancelled = false;
  let emitted = 0;
  const chunkStream = new ReadableStream<Uint8Array>({
    pull(ctrl) {
      emitted += 1;
      ctrl.enqueue(new Uint8Array(60));
      if (emitted >= 10) ctrl.close();
    },
    cancel() {
      chunkCancelled = true;
    },
  });
  const chunkResp = new Response(chunkStream);
  await assert.rejects(
    () => readResponseBytesCapped(chunkResp, 100),
    (err: unknown) => err instanceof CampfireClientError,
  );
  assert.equal(chunkCancelled, true);
  assert.ok(emitted < 10);

  // Valid body passes
  const okResp = new Response(new Uint8Array([1, 2, 3, 4]));
  const bytes = await readResponseBytesCapped(okResp, 16);
  assert.deepEqual([...bytes], [1, 2, 3, 4]);
});

test("Portable client retries 429 with Retry-After on uploads", async () => {
  const { fetchImpl, calls } = makeMockFetch((call, idx) => {
    if (idx < 2) {
      return new Response("slow down", { status: 429, headers: { "retry-after": "0" } });
    }
    return jsonResp({ attachment_id: "att-1", ok: true }, 201);
  });
  const client = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl,
    accessToken: "tok",
  });
  const res = await client.uploadAttachment("chan-1", new Uint8Array([9, 8, 7]), "att-1");
  assert.equal(res.attachment_id, "att-1");
  assert.equal(calls.length, 3);
  assert.equal(calls[0]!.headers["x-attachment-id"], "att-1");

  // Also retries on uploadAttachmentPreview
  const prevMock = makeMockFetch((_c, idx) =>
    idx === 0
      ? new Response("rate limited", { status: 429, headers: { "retry-after": "0" } })
      : jsonResp({ attachment_id: "att-1", has_preview: true }, 201),
  );
  const client2 = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl: prevMock.fetchImpl,
    accessToken: "tok",
  });
  const prevRes = await client2.uploadAttachmentPreview("att-1", new Uint8Array([1, 2, 3]));
  assert.equal(prevRes.has_preview, true);
  assert.equal(prevMock.calls.length, 2);
});

test("listMessagesPage uses batchVerifyMessageSignatures fast path when provided", async () => {
  const baseProvider = createNodeCryptoProvider();
  let batchCalls = 0;
  let singleVerifyCalls = 0;
  const provider = {
    ...baseProvider,
    async verifyMessageSignature(...args: Parameters<typeof baseProvider.verifyMessageSignature>) {
      singleVerifyCalls += 1;
      return baseProvider.verifyMessageSignature(...args);
    },
    async batchVerifyMessageSignatures(
      items: Parameters<NonNullable<typeof baseProvider.batchVerifyMessageSignatures>>[0],
    ) {
      batchCalls += 1;
      const results: boolean[] = [];
      for (const it of items) {
        results.push(
          await baseProvider.verifyMessageSignature(
            it.ikSigPub,
            it.aad,
            it.nonce,
            it.ciphertext,
            it.signature,
          ),
        );
      }
      return results;
    },
  };

  const chanId = randomUUID();
  const userId = randomUUID();
  const devId = randomUUID();
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const cek = randomBytes(32);
  const selfSig = crypto.signDeviceSelfSig(sigKp.privateKey, devId, sigKp.publicKey, kemKp.publicKey);
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex");

  const makeWireMsg = (text: string) => {
    const msgId = randomUUID();
    const rawPt = utf8Encode(JSON.stringify({ v: 1, type: "text", body: text }));
    const enc = crypto.encryptMessage({
      cek,
      channelId: chanId,
      objUuid: msgId,
      authorId: userId,
      epoch: 1,
      plaintext: rawPt,
      replyToId: null,
    });
    const sig = crypto.signMessage(sigKp.privateKey, enc.aad, enc.nonce, enc.ciphertext);
    return {
      id: msgId,
      channel_id: chanId,
      author_id: userId,
      sender_device_id: devId,
      epoch: 1,
      reply_to_id: null,
      nonce: b64Encode(enc.nonce),
      ciphertext: b64Encode(enc.ciphertext),
      sender_sig: b64Encode(sig),
      message_type: "default",
      created_at: "2026-12-28T00:00:00Z",
      edited_at: null,
    };
  };

  const wireMsgs = [makeWireMsg("first"), makeWireMsg("second"), makeWireMsg("third")];
  const { fetchImpl } = makeMockFetch((call) => {
    if (call.url.endsWith(`/channels/${chanId}/keys`)) {
      return jsonResp([
        {
          user_id: userId,
          username: "alice",
          device_id: devId,
          ik_sig_pub: b64Encode(sigKp.publicKey),
          dk_kem_pub: b64Encode(kemKp.publicKey),
          device_self_sig: b64Encode(selfSig),
          fingerprint_sha384: fp,
          is_bot: false,
          is_guest: false,
          home_domain: "camp.example",
        },
      ]);
    }
    if (call.url.includes(`/channels/${chanId}/messages`)) {
      return jsonResp({
        messages: wireMsgs,
        has_more: false,
        next_before_id: null,
        next_before_created_at: null,
      });
    }
    return jsonResp({}, 404);
  });

  const client = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: provider,
    fetchImpl,
    accessToken: "tok",
    deviceId: devId,
    userId,
  });
  client.setChannelCek(chanId, 1, cek);

  const page = await client.listMessagesPage(chanId, { limit: 10 });
  assert.equal(page.messages.length, 3);
  assert.equal(batchCalls, 1);
  assert.equal(singleVerifyCalls, 0);
  assert.deepEqual(
    page.messages.map((m) => m.envelope.body),
    ["first", "second", "third"],
  );
});

test("Static import walk from src/browser.ts has ZERO node:* imports and ZERO Buffer references", () => {
  const visited = new Set<string>();
  const queue = [resolve(SRC_DIR, "browser.ts")];
  const importRe = /(?:from|import)\s+["'](\.[^"']+)["']/g;

  while (queue.length > 0) {
    const file = queue.shift()!;
    if (visited.has(file)) continue;
    visited.add(file);
    const src = readFileSync(file, "utf8");
    const rel = file.slice(SRC_DIR.length + 1);

    // Zero node:* imports
    assert.equal(
      /["']node:[^"']+["']/.test(src),
      false,
      `Found forbidden node:* import in browser-reachable module ${rel}`,
    );

    // Zero Buffer references (strip comments first to avoid prose mentions)
    const stripped = src
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    assert.equal(
      /\bBuffer\b/.test(stripped),
      false,
      `Found forbidden Buffer reference in browser-reachable module ${rel}`,
    );

    let m: RegExpExecArray | null;
    importRe.lastIndex = 0;
    while ((m = importRe.exec(src)) !== null) {
      queue.push(resolve(dirname(file), m[1]!));
    }
  }
  assert.ok(visited.size >= 10, `Expected >= 10 browser modules walked, got ${visited.size}`);
});

test("handleWsCacheEvent handles device_revoked, member_deleted, identity_reset, peer_suspended", () => {
  const client = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: createNodeCryptoProvider(),
    userId: "u-self",
    deviceId: "d-self",
  });
  client.setChannelCek("c-1", 1, new Uint8Array(32));
  const statsRev = client.handleWsCacheEvent({
    type: "device_revoked",
    payload: { device_id: "d-self" },
  });
  assert.equal(statsRev.ceksEvicted, 1);
  assert.equal(client.getChannelCek("c-1", 1), undefined);

  client.setChannelCek("c-2", 1, new Uint8Array(32));
  const statsDel = client.handleWsCacheEvent({
    type: "member_deleted",
    payload: { user_id: "u-self" },
  });
  assert.equal(statsDel.ceksEvicted, 1);

  client.setChannelCek("c-3", 1, new Uint8Array(32));
  const statsReset = client.handleWsCacheEvent({
    type: "identity_reset",
    payload: { user_id: "u-self" },
  });
  assert.equal(statsReset.ceksEvicted, 1);

  const statsPeer = client.handleWsCacheEvent({
    type: "peer_suspended",
    payload: { peer_domain: "peer.example", channel_id: "c-4" },
  });
  assert.equal(typeof statsPeer.devicesEvicted, "number");
  assert.equal(typeof statsPeer.ceksEvicted, "number");
  assert.equal(typeof statsPeer.cooldownsCleared, "number");
});

test("Phase 17 account, MFA, recovery, email, and device route contracts (18 routes + getMe)", async () => {
  const { fetchImpl, calls } = makeMockFetch((call) => {
    const p = new URL(call.url).pathname;
    if (p.endsWith("/api/v1/server-icon")) return new Response(new Uint8Array([1, 2]), { status: 200 });
    if (call.method === "DELETE" && (p === "/api/v1/auth/email" || p.startsWith("/api/v1/keys/devices/"))) {
      return new Response(null, { status: 204 });
    }
    return jsonResp({ ok: true });
  });
  const c = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl,
    accessToken: "tok",
  });

  await c.getMe(); // MUST stay /api/v1/users/me
  await c.getAuthMe(); // MUST hit /api/v1/auth/me
  await c.deleteAccount({ auth_secret_b64: "s", confirm_username: "alice", totp_code: "123456" });
  await c.recoveryChallenge({ username: "alice", recovery_auth_secret_b64: "r" });
  await c.recoveryComplete({
    challenge_id: "ch1",
    device_id: "d1",
    new_auth_salt_b64: "salt",
    new_auth_secret_b64: "sec",
    new_password_wrapped_vault: "v",
    kdf_params_json: {},
    signature_b64: "sig",
  });
  const resetBody = {
    reset_token: "rt",
    auth_salt: "s",
    auth_secret_b64: "a",
    recovery_salt: "rs",
    recovery_auth_secret_b64: "ra",
    device_id: "d1",
    device_label_ciphertext: "l",
    ik_sig_pub: "i",
    dk_kem_pub: "k",
    device_self_sig: "sig",
    key_backup: {},
  };
  await c.completeAdminReset(resetBody);
  await c.completeTokenReset(resetBody);
  await c.enrollMfa();
  await c.confirmMfa("tok_pending", "123456");
  await c.disableMfa({ auth_secret_b64: "a", totp_code: "123456" });
  await c.regenerateMfaBackupCodes("123456");
  await c.getMfaStatus();
  await c.setAccountEmail({ email: "a@b.co", auth_secret_b64: "a" });
  const delEmailRes = await c.deleteAccountEmail({ auth_secret_b64: "a" });
  assert.equal(delEmailRes, undefined);
  await c.requestSmtpReset("a@b.co");
  await c.listAllDevices(true);
  await c.revokeDevice("dev-1");
  const delDevRes = await c.deleteDevice("dev-1");
  assert.equal(delDevRes, undefined);
  await c.getUserKeys("u-1", true);

  const got = calls.map((x) => `${x.method} ${new URL(x.url).pathname}${new URL(x.url).search}`);
  assert.deepEqual(got, [
    "GET /api/v1/users/me",
    "GET /api/v1/auth/me",
    "DELETE /api/v1/auth/me",
    "POST /api/v1/auth/recovery/challenge",
    "POST /api/v1/auth/recovery/complete",
    "POST /api/v1/auth/admin-reset",
    "POST /api/v1/auth/token-reset/complete",
    "POST /api/v1/auth/mfa/enroll",
    "POST /api/v1/auth/mfa/confirm",
    "POST /api/v1/auth/mfa/disable",
    "POST /api/v1/auth/mfa/backup-codes/regenerate",
    "GET /api/v1/auth/mfa/status",
    "PUT /api/v1/auth/email",
    "DELETE /api/v1/auth/email",
    "POST /api/v1/auth/smtp-reset/request",
    "GET /api/v1/keys/devices?include_revoked=true",
    "POST /api/v1/keys/devices/dev-1/revoke",
    "DELETE /api/v1/keys/devices/dev-1",
    "GET /api/v1/users/u-1/keys?include_revoked=true",
  ]);
  // Auth-less endpoints omit Bearer token
  assert.equal(calls[3]!.headers.authorization, undefined);
  assert.equal(calls[14]!.headers.authorization, undefined);
  // confirmMfa body field matches server schema
  assert.deepEqual(JSON.parse(calls[8]!.bodyText!), {
    pending_enrollment_token: "tok_pending",
    totp_code: "123456",
  });
});

test("Phase 17 social, polls, reactions, emojis, commands, and rooms (20 routes + joinChannel MEK)", async () => {
  const cek = new Uint8Array(32).fill(7);
  const chanId = "c-1";
  const { fetchImpl, calls } = makeMockFetch((call) => {
    const p = new URL(call.url).pathname;
    if (p === "/api/v1/server-icon") {
      if (call.headers["if-none-match"] === '"abc"') {
        return new Response(null, { status: 304, headers: { etag: '"abc"' } });
      }
      return new Response(new Uint8Array([9, 8, 7]), {
        status: 200,
        headers: { etag: '"abc"', "content-type": "image/png" },
      });
    }
    if (p.endsWith("/join")) {
      return jsonResp({
        livekit_url: "wss://lk.example",
        token: "lk-tok",
        room_name: "r1",
        expires_in_seconds: 300,
        reservation_expires_in_seconds: 30,
        current_key_epoch: 2,
        room_snapshot: {},
      });
    }
    if (call.method === "DELETE" && (p.includes("/channels/c-1/members/") || p.endsWith("/channels/c-1") || p.includes("/attachments/") || p.includes("/emojis/"))) {
      return jsonResp(null, 204);
    }
    return jsonResp({ ok: true });
  });
  const provider = createNodeCryptoProvider();
  const c = new CampfireClient("https://camp.example", { fetchImpl, accessToken: "tok" });
  c.setChannelCek(chanId, 2, cek);

  await c.getChannel(chanId);
  await c.deleteChannel(chanId);
  await c.listChannelMembers(chanId, { paginated: true, limit: 50, afterId: "u-0" });
  await c.addChannelMember(chanId, "u-1");
  await c.removeChannelMember(chanId, "u-1");
  await c.listChannelEpochs(chanId);
  await c.deleteAttachment("att-1");
  const icon1 = await c.getServerIcon();
  assert.equal(icon1.notModified, false);
  assert.equal(icon1.etag, '"abc"');
  const icon2 = await c.getServerIcon({ ifNoneMatch: '"abc"' });
  assert.equal(icon2.notModified, true);
  await c.createPoll(chanId, {
    id: "p1",
    message_id: "m1",
    sender_device_id: "d1",
    epoch: 2,
    question_ciphertext: "qc",
    question_nonce: "qn",
    sender_sig: "s",
    options: [
      { id: "o1", position: 0, label_ciphertext: "a", label_nonce: "n1" },
      { id: "o2", position: 1, label_ciphertext: "b", label_nonce: "n2" },
    ],
  });
  await c.votePoll("p1", "o1");
  await c.closePoll("p1");
  await c.addReaction(chanId, "m1", {
    reaction_slot_id: "slot-1",
    ciphertext_emoji: "ce",
    nonce: "n",
    epoch: 2,
  });
  await c.removeReaction(chanId, "m1", "slot-1");
  await c.createCustomEmoji({
    id: "e1",
    shortcode: "fire",
    epoch: 2,
    wrapped_fek_b64: "wf",
    nonce_b64: "n",
    sender_device_id: "d1",
    sender_sig_b64: "s",
    blob_b64: "b",
  });
  await c.deleteCustomEmoji("e1");
  await c.listChannelCommands(chanId);
  const joined = await c.joinChannel(chanId);
  assert.ok(joined.mek instanceof Uint8Array);
  const expectedMek = await provider.deriveMek(cek, chanId, 2);
  assert.equal(hexEncode(joined.mek!), hexEncode(expectedMek));
  await c.leaveChannel(chanId);
  await c.kickFromChannel(chanId, { target_user_id: "u-2", ban: true });
  await c.muteInChannel(chanId, { target_user_id: "u-2", muted: true });

  const paths = calls.map((x) => `${x.method} ${new URL(x.url).pathname}${new URL(x.url).search}`);
  assert.ok(paths.includes("GET /api/v1/channels/c-1"));
  assert.ok(paths.includes("DELETE /api/v1/channels/c-1"));
  assert.ok(paths.includes("GET /api/v1/channels/c-1/members?paginated=true&limit=50&after_id=u-0"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/members"));
  assert.ok(paths.includes("DELETE /api/v1/channels/c-1/members/u-1"));
  assert.ok(paths.includes("GET /api/v1/channels/c-1/epochs"));
  assert.ok(paths.includes("DELETE /api/v1/attachments/att-1"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/polls"));
  assert.ok(paths.includes("POST /api/v1/polls/p1/vote"));
  assert.ok(paths.includes("POST /api/v1/polls/p1/close"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/messages/m1/reactions"));
  assert.ok(paths.includes("DELETE /api/v1/channels/c-1/messages/m1/reactions/slot-1"));
  assert.ok(paths.includes("POST /api/v1/emojis"));
  assert.ok(paths.includes("DELETE /api/v1/emojis/e1"));
  assert.ok(paths.includes("GET /api/v1/channels/c-1/commands"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/join"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/leave"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/moderation/kick"));
  assert.ok(paths.includes("POST /api/v1/channels/c-1/moderation/mute"));
});

test("Phase 17 admin, invites, bots, AI, discovery, federation, custom rooms, and jukebox (68 routes)", async () => {
  const { fetchImpl, calls } = makeMockFetch((call) => {
    const p = new URL(call.url).pathname;
    if (p.endsWith("/blob") && call.method === "GET") {
      return new Response(new Uint8Array([1, 2, 3, 4]), { status: 200 });
    }
    if (call.method === "DELETE" && !p.includes("/ban") && !p.includes("server-icon") && !p.includes("memories/me")) {
      return jsonResp(null, 204);
    }
    return jsonResp({ ok: true });
  });
  const c = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl,
    accessToken: "admin-tok",
  });

  // Admin Core & Invites (17)
  await c.listAdminUsers({ q: "al", role: "member", status: "active", limit: 10, offset: 0 });
  await c.setAdminUserRole("u1", "admin", "promo");
  await c.listAdminBans({ limit: 5, offset: 0 });
  await c.banUser("u1", "spam");
  await c.unbanUser("u1", "appeal");
  await c.listAuditLogs({ action: "ban", targetUserId: "u1", limit: 20, offset: 0 });
  await c.provisionUser({ username: "bob", display_name: "Bob" });
  await c.adminResetUserMfa("u1", { reason: "lost", revoke_sessions: true });
  await c.adminIssueResetToken("u1", { reason: "forgot", expires_in_hours: 12 });
  await c.getAdminSettings();
  await c.updateAdminSettings({ community_name: "Hearth" });
  await c.uploadServerIcon(new Uint8Array([1, 2, 3]));
  await c.deleteServerIcon();
  await c.getAdminHealth();
  await c.createInvite({ grants_role: "member", max_uses: 5 });
  await c.listInvites();
  await c.revokeInvite("inv-1");

  // Bots, Bridges & AI Agents (20)
  await c.createBot({ username: "b1", display_name: "Bot 1" });
  await c.listBots();
  await c.deleteBot("b1");
  await c.upsertBotBridge("b1", { network: "discord", network_label: "Discord" });
  await c.deleteBotBridge("b1");
  await c.mintBotToken("b1", { label: "ci" });
  await c.revokeBotToken("b1", "t1");
  await c.grantBotChannel("b1", "c1");
  await c.revokeBotChannel("b1", "c1");
  await c.listAiAgents();
  await c.createAiAgent({ username: "ai1", display_name: "AI", provider_kind: "local", model_name: "m" });
  await c.updateAiAgent("ai1", { enabled: true });
  await c.deleteAiAgent("ai1");
  await c.testAiAgentHandshake("ai1");
  await c.listMyAiMemories("ai1", true);
  await c.forgetMyAiMemories("ai1");
  await c.getBotAiConfig();
  await c.reportBotAiUsage(42);
  await c.listBotMemoryRequests();
  await c.fulfillBotMemoryRequest("req-1", { memories: [] });

  // Admin Federation & Discovery (21)
  await c.getAdminDiscoverySettings();
  await c.updateAdminDiscoverySettings({ discovery_gossip_enabled: true });
  await c.triggerGossipSync();
  await c.triggerNexusCheckin();
  await c.getAdminFederationSettings();
  await c.updateAdminFederationSettings({ federation_enabled: true });
  await c.listAdminFederationPeers();
  await c.addAdminFederationPeer({ domain: "peer.example" });
  await c.updateAdminFederationPeer("peer.example", { allow_campfires: true });
  await c.deleteAdminFederationPeer("peer.example");
  await c.suspendAdminFederationPeer("peer.example");
  await c.unsuspendAdminFederationPeer("peer.example");
  await c.listFederationDomainRules();
  await c.upsertFederationDomainRule("bad.example", { rule: "block" });
  await c.deleteFederationDomainRule("bad.example");
  await c.getChannelFederationPeers("c1");
  await c.setChannelFederationPeers("c1", ["peer.example"]);
  await c.banFederatedGuest("g@peer.example");
  await c.unbanFederatedGuest("g@peer.example");
  await c.listFederationOutbox();
  await c.retryFederationOutbox(true);

  // Custom Rooms & Jukebox (10)
  await c.listCustomRooms();
  const roomBlob = await c.downloadCustomRoomBlob("my_room");
  assert.deepEqual([...roomBlob], [1, 2, 3, 4]);
  await c.createCustomRoom({ scene_id: "my_room" });
  await c.uploadCustomRoomBlob("my_room", new Uint8Array([5, 6]));
  await c.deleteCustomRoom("my_room");
  await c.listJukeboxTracks("c1");
  const trackBlob = await c.downloadJukeboxTrackBlob("tr-1");
  assert.deepEqual([...trackBlob], [1, 2, 3, 4]);
  await c.createJukeboxTrack({ id: "tr-1" });
  await c.uploadJukeboxTrackBlob("tr-1", new Uint8Array([7, 8]));
  await c.deleteJukeboxTrack("tr-1");

  assert.equal(calls.length, 68);
});

test("Download blob caps match server and Python SDK limits", () => {
  assert.equal(MAX_CUSTOM_ROOM_BLOB_BYTES, 32 * 1024 * 1024);
  assert.equal(MAX_JUKEBOX_BLOB_BYTES, 15 * 1024 * 1024);
  assert.equal(MAX_SERVER_ICON_BYTES, 512 * 1024);
  assert.equal(browserEntry.MAX_CUSTOM_ROOM_BLOB_BYTES, 32 * 1024 * 1024);
  assert.equal(browserEntry.MAX_JUKEBOX_BLOB_BYTES, 15 * 1024 * 1024);
  assert.equal(browserEntry.MAX_SERVER_ICON_BYTES, 512 * 1024);
});

test("listMessagesPage batchVerifyMessageSignatures handles mixed cases, canonical AAD, pipe rejection, and throwing provider", async () => {
  const baseProvider = createNodeCryptoProvider();
  const chanId = randomUUID();
  const userId = randomUUID();
  const devId = randomUUID();
  const unknownDevId = randomUUID();
  const sigKp = crypto.sigKeygen();
  const kemKp = crypto.kemKeygen();
  const cek = randomBytes(32);
  const selfSig = crypto.signDeviceSelfSig(sigKp.privateKey, devId, sigKp.publicKey, kemKp.publicKey);
  const fp = crypto.sigFingerprintSha384(sigKp.publicKey).toString("hex");

  const makeMsg = (opts: {
    text: string;
    msgId?: string;
    authorId?: string;
    channelId?: string;
    replyToId?: string | null;
    epoch?: number;
    senderDevId?: string;
    tamperSig?: boolean;
    edited?: boolean;
    ratchet?: boolean;
    signWithLowercaseAad?: boolean;
  }) => {
    const msgId = opts.msgId ?? randomUUID();
    const authorId = opts.authorId ?? userId;
    const msgChanId = opts.channelId ?? chanId;
    const replyToId = opts.replyToId ?? null;
    const epoch = opts.epoch ?? 1;
    const rawPt = utf8Encode(JSON.stringify({ v: 1, type: "text", body: opts.text }));
    if (opts.edited) {
      const nonce = randomBytes(12);
      const editAad = crypto.buildMessageEditAad(msgChanId, msgId, authorId, epoch);
      const kObj = crypto.deriveObjectKey(cek, nonce, msgId);
      const ciphertext = crypto.aeadEncrypt(kObj, nonce, rawPt, editAad);
      const sigPayload = Buffer.concat([editAad, Buffer.from("|", "utf8"), nonce, ciphertext]);
      const sig = crypto.sigSign(sigKp.privateKey, sigPayload, crypto.MSG_EDIT_SIG_DOMAIN);
      return {
        id: msgId,
        channel_id: msgChanId,
        author_id: authorId,
        sender_device_id: opts.senderDevId ?? devId,
        epoch,
        reply_to_id: replyToId,
        nonce: b64Encode(nonce),
        ciphertext: b64Encode(ciphertext),
        sender_sig: b64Encode(sig),
        message_type: "default",
        created_at: "2026-12-28T00:00:00Z",
        edited_at: "2026-12-28T00:01:00Z",
      };
    }
    const enc = crypto.encryptMessage({
      cek,
      channelId: msgChanId,
      objUuid: msgId,
      authorId,
      epoch,
      plaintext: rawPt,
      replyToId,
    });
    const sigAad = opts.signWithLowercaseAad
      ? utf8Encode(
          `campfire-msg-aad-v1|${msgChanId.toLowerCase()}|${msgId.toLowerCase()}|${authorId.toLowerCase()}|${epoch}|${(replyToId ?? "").toLowerCase()}`,
        )
      : enc.aad;
    const sig = Buffer.from(crypto.signMessage(sigKp.privateKey, sigAad, enc.nonce, enc.ciphertext));
    if (opts.tamperSig) sig[0] = (sig[0]! ^ 0xff) & 0xff;
    return {
      id: msgId,
      channel_id: msgChanId,
      author_id: authorId,
      sender_device_id: opts.senderDevId ?? devId,
      epoch,
      reply_to_id: replyToId,
      nonce: b64Encode(enc.nonce),
      ciphertext: b64Encode(enc.ciphertext),
      sender_sig: b64Encode(sig),
      message_type: "default",
      created_at: "2026-12-28T00:00:00Z",
      edited_at: null,
      ...(opts.ratchet ? { chain_index: 0, ratchet_header: {} } : {}),
    };
  };

  const upperReplyId = randomUUID().toUpperCase();
  const validMsg = makeMsg({ text: "valid" });
  const invalidMsg = makeMsg({ text: "invalid", tamperSig: true });
  const missingKeyMsg = makeMsg({ text: "missing-key", epoch: 2 });
  const unknownDevMsg = makeMsg({ text: "unknown-dev", senderDevId: unknownDevId });
  const editedMsg = makeMsg({ text: "edited", edited: true });
  const ratchetMsg = makeMsg({ text: "ratchet", ratchet: true });
  const upperMsg = makeMsg({
    text: "upper-uuid",
    msgId: randomUUID().toUpperCase(),
    authorId: userId.toUpperCase(),
    replyToId: upperReplyId,
    signWithLowercaseAad: true,
  });
  const pipeMsg = {
    ...validMsg,
    id: "bad|msg-id",
  };

  const wireMsgs = [
    validMsg,
    invalidMsg,
    missingKeyMsg,
    unknownDevMsg,
    editedMsg,
    ratchetMsg,
    upperMsg,
    pipeMsg,
  ];

  const deviceKeysPayload = [
    {
      user_id: userId,
      username: "alice",
      device_id: devId,
      ik_sig_pub: b64Encode(sigKp.publicKey),
      dk_kem_pub: b64Encode(kemKp.publicKey),
      device_self_sig: b64Encode(selfSig),
      fingerprint_sha384: fp,
      is_bot: false,
      is_guest: false,
      home_domain: "camp.example",
    },
  ];

  const makeMockFor = (rows: any[]) =>
    makeMockFetch((call) => {
      if (call.url.endsWith(`/channels/${chanId}/keys`)) return jsonResp(deviceKeysPayload);
      if (call.url.includes(`/channels/${chanId}/messages`)) {
        return jsonResp({
          messages: rows,
          has_more: false,
          next_before_id: null,
          next_before_created_at: null,
        });
      }
      return jsonResp({}, 404);
    });

  // Case 1: Mixed valid + invalid + missing-key + unknown-device + edited + ratchet + uppercase-UUID + pipe-ID
  const seenAads: string[] = [];
  let batchCalls = 0;
  let singleVerifyCalls = 0;
  const mixedProvider = {
    ...baseProvider,
    async verifyMessageSignature(...args: Parameters<typeof baseProvider.verifyMessageSignature>) {
      singleVerifyCalls += 1;
      return baseProvider.verifyMessageSignature(...args);
    },
    async batchVerifyMessageSignatures(
      items: Parameters<NonNullable<typeof baseProvider.batchVerifyMessageSignatures>>[0],
    ) {
      batchCalls += 1;
      const results: boolean[] = [];
      for (const it of items) {
        seenAads.push(utf8Decode(it.aad));
        results.push(
          await baseProvider.verifyMessageSignature(
            it.ikSigPub,
            it.aad,
            it.nonce,
            it.ciphertext,
            it.signature,
          ),
        );
      }
      return results;
    },
  };

  const client = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: mixedProvider,
    fetchImpl: makeMockFor(wireMsgs).fetchImpl,
    accessToken: "tok",
    deviceId: devId,
    userId,
  });
  client.setChannelCek(chanId, 1, cek);

  const page = await client.listMessagesPage(chanId, { limit: 20, autoFetchEnvelopes: false });
  assert.equal(batchCalls, 1);
  // Only valid, invalid, upperMsg, and pipe-excluded -> wait: valid, invalid, upperMsg (3 items)
  assert.equal(seenAads.length, 3);
  // Uppercase UUIDs must be lowercased in batch AAD (matching Rust build_message_aad)
  assert.ok(
    seenAads.includes(
      `campfire-msg-aad-v1|${chanId.toLowerCase()}|${upperMsg.id.toLowerCase()}|${userId.toLowerCase()}|1|${upperReplyId.toLowerCase()}`,
    ),
  );
  // Pipe-containing ID must not enter batchVerifyMessageSignatures
  assert.ok(seenAads.every((a) => !a.includes("bad|msg-id")));
  // pipeMsg falls through to per-message verifyMessageSignature (1 call)
  assert.equal(singleVerifyCalls, 1);

  assert.deepEqual(
    page.messages.map((m) => m.envelope.body).sort(),
    ["edited", "upper-uuid", "valid"],
  );
  const byId = new Map(page.skipped.map((s) => [s.id, s.reason]));
  assert.equal(byId.get(invalidMsg.id), "invalid_signature");
  assert.equal(byId.get(missingKeyMsg.id), "missing_key");
  assert.equal(byId.get(unknownDevMsg.id), "unknown_device");
  assert.equal(byId.get(ratchetMsg.id), "decrypt_failed");
  assert.equal(byId.get(pipeMsg.id), "invalid_signature");
  assert.deepEqual(page.missing_epochs, [2]);

  // Case 2: Throwing batchVerifyMessageSignatures falls back cleanly to per-message verifyMessageSignature
  let throwBatchCalls = 0;
  let fallbackSingleCalls = 0;
  const throwingProvider = {
    ...baseProvider,
    async verifyMessageSignature(...args: Parameters<typeof baseProvider.verifyMessageSignature>) {
      fallbackSingleCalls += 1;
      return baseProvider.verifyMessageSignature(...args);
    },
    async batchVerifyMessageSignatures() {
      throwBatchCalls += 1;
      throw new Error("simulated batch failure");
    },
  };
  const origWarn = console.warn;
  console.warn = () => {};
  try {
    const client2 = new CampfirePortableClient("https://camp.example", {
      cryptoProvider: throwingProvider,
      fetchImpl: makeMockFor([validMsg, invalidMsg, missingKeyMsg]).fetchImpl,
      accessToken: "tok",
      deviceId: devId,
      userId,
    });
    client2.setChannelCek(chanId, 1, cek);
    const page2 = await client2.listMessagesPage(chanId, {
      limit: 10,
      autoFetchEnvelopes: false,
      skipUndecryptable: true,
    });
    assert.equal(throwBatchCalls, 1);
    assert.equal(fallbackSingleCalls, 2);
    assert.deepEqual(
      page2.messages.map((m) => m.envelope.body),
      ["valid"],
    );
    const byId2 = new Map(page2.skipped.map((s) => [s.id, s.reason]));
    assert.equal(byId2.get(invalidMsg.id), "invalid_signature");
    assert.equal(byId2.get(missingKeyMsg.id), "missing_key");
  } finally {
    console.warn = origWarn;
  }
});

test("requestRaw and requestJson clamp maxRetries to [0, UPLOAD_MAX_RETRIES]", async () => {
  const cases: Array<{ input: number; expectedCalls: number }> = [
    { input: Infinity, expectedCalls: UPLOAD_MAX_RETRIES + 1 },
    { input: 99999, expectedCalls: UPLOAD_MAX_RETRIES + 1 },
    { input: -Infinity, expectedCalls: 1 },
    { input: Number.NaN, expectedCalls: 1 },
    { input: -5, expectedCalls: 1 },
    { input: 1, expectedCalls: 2 },
  ];

  for (const tc of cases) {
    // requestRaw
    const rawMock = makeMockFetch(() => new Response("slow", { status: 429, headers: { "retry-after": "0" } }));
    const rawClient = new CampfirePortableClient("https://camp.example", {
      cryptoProvider: createNodeCryptoProvider(),
      fetchImpl: rawMock.fetchImpl,
      accessToken: "tok",
    });
    await assert.rejects(() =>
      (rawClient as any).requestRaw("POST", "/api/v1/test", { retryOn429: true, maxRetries: tc.input }),
    );
    assert.equal(rawMock.calls.length, tc.expectedCalls, `requestRaw maxRetries=${String(tc.input)}`);

    // requestJson
    const jsonMock = makeMockFetch(() => new Response("slow", { status: 429, headers: { "retry-after": "0" } }));
    const jsonClient = new CampfirePortableClient("https://camp.example", {
      cryptoProvider: createNodeCryptoProvider(),
      fetchImpl: jsonMock.fetchImpl,
      accessToken: "tok",
    });
    await assert.rejects(() =>
      (jsonClient as any).requestJson("POST", "/api/v1/test", {
        body: {},
        retryOn429: true,
        maxRetries: tc.input,
      }),
    );
    assert.equal(jsonMock.calls.length, tc.expectedCalls, `requestJson maxRetries=${String(tc.input)}`);
  }
});

test("CampfireClient keeps client.tofu and _portableTofu synchronized (no split-brain)", async () => {
  const nodeTofu = new TofuPinStore();
  const client = new CampfireClient("https://camp.example", {
    accessToken: "tok",
    tofuStore: nodeTofu,
  });
  const portableTofu = (client as any)._portableTofu as PortableTofuPinStore;
  const fpA = "aa".repeat(48);
  const fpB = "bb".repeat(48);

  // Prime portableTofu cache first so any stale caching bug would show up immediately.
  assert.equal(await portableTofu.get("device:dev-a"), undefined);

  // Write via client.tofu -> immediately visible to _portableTofu
  client.tofu.verifyAndPin("device:dev-a", fpA);
  assert.equal(await portableTofu.get("device:dev-a"), fpA);

  // Repin via client.tofu -> immediately visible to _portableTofu
  client.tofu.repinKey("device:dev-a", fpB);
  assert.equal(await portableTofu.get("device:dev-a"), fpB);

  // Forget via client.tofu -> immediately visible to _portableTofu
  assert.equal(client.tofu.forgetPin("device:dev-a"), true);
  assert.equal(await portableTofu.get("device:dev-a"), undefined);

  // Write via _portableTofu -> immediately visible to client.tofu
  await portableTofu.verifyAndPin("device:dev-b", fpA);
  assert.equal(client.tofu.get("device:dev-b"), fpA);

  // Repin via _portableTofu -> immediately visible to client.tofu
  await portableTofu.repinKey("device:dev-b", fpB);
  assert.equal(client.tofu.get("device:dev-b"), fpB);

  // Forget via _portableTofu -> immediately visible to client.tofu
  assert.equal(await portableTofu.forgetPin("device:dev-b"), true);
  assert.equal(client.tofu.get("device:dev-b"), undefined);
});

test("Node CampfireClient.handleWsCacheEvent inherits device_revoked, member_deleted, identity_reset, user_banned, and dm_id/user_id fallbacks", () => {
  const client = new CampfireClient("https://camp.example", {
    userId: "u-self",
    deviceId: "d-self",
  });
  const seedKey = (deviceId: string, userId: string) => {
    (client as any).cacheDeviceKey({
      user_id: userId,
      username: userId,
      device_id: deviceId,
      ik_sig_pub: new Uint8Array(1984),
      dk_kem_pub: new Uint8Array(1216),
      device_self_sig: new Uint8Array(3373),
      fingerprint_sha384: "aa".repeat(48),
      is_bot: false,
      is_guest: false,
      home_domain: "camp.example",
    });
  };

  // device_revoked (self via excluded_device_id fallback)
  client.setChannelCek("c-rev", 1, new Uint8Array(32).fill(1));
  seedKey("d-self", "u-self");
  const sRev = client.handleWsCacheEvent({
    type: "device_revoked",
    payload: { excluded_device_id: "d-self" },
  });
  assert.equal(sRev.devicesEvicted, 1);
  assert.equal(sRev.ceksEvicted, 1);
  assert.equal(client.getChannelCek("c-rev", 1), undefined);

  // member_deleted (self)
  client.setChannelCek("c-del", 1, new Uint8Array(32).fill(2));
  seedKey("d-del", "u-self");
  const sDel = client.handleWsCacheEvent({
    type: "member_deleted",
    payload: { user_id: "u-self" },
  });
  assert.equal(sDel.devicesEvicted, 1);
  assert.equal(sDel.ceksEvicted, 1);

  // identity_reset (target_user_id fallback)
  client.setChannelCek("c-rst", 1, new Uint8Array(32).fill(3));
  seedKey("d-rst", "u-self");
  const sRst = client.handleWsCacheEvent({
    type: "identity_reset",
    payload: { target_user_id: "u-self" },
  });
  assert.equal(sRst.devicesEvicted, 1);
  assert.equal(sRst.ceksEvicted, 1);

  // user_banned (other user)
  client.setChannelCek("c-keep", 1, new Uint8Array(32).fill(4));
  seedKey("d-bad", "u-bad");
  const sBan = client.handleWsCacheEvent({
    type: "user_banned",
    payload: { user_id: "u-bad" },
  });
  assert.equal(sBan.devicesEvicted, 1);
  assert.equal(sBan.ceksEvicted, 0);
  assert.ok(client.getChannelCek("c-keep", 1));

  // dm_removed with dm_id fallback
  client.setChannelCek("dm-fallback", 1, new Uint8Array(32).fill(5));
  const sDm = client.handleWsCacheEvent({
    type: "dm_removed",
    payload: { dm_id: "DM-FALLBACK" },
  });
  assert.equal(sDm.ceksEvicted, 1);
  assert.equal(client.getChannelCek("dm-fallback", 1), undefined);

  // member_kicked with user_id fallback
  client.setChannelCek("c-kick", 1, new Uint8Array(32).fill(6));
  const sKick = client.handleWsCacheEvent({
    type: "member_kicked",
    payload: { channel_id: "c-kick", user_id: "u-self" },
  });
  assert.equal(sKick.ceksEvicted, 1);
  assert.equal(client.getChannelCek("c-kick", 1), undefined);
});

test("CampfirePortableClient Merkle-batch CEK unwrap interoperates with canonical scale_pq.ts", async () => {
  const { buildMerkleEnvelopeBatch } = await import("../src/scale_pq.ts");
  const chanId = randomUUID();
  const senderUser = randomUUID();
  const senderDev = randomUUID();
  const recDev = randomUUID();
  const otherDev = randomUUID();

  const senderSigKp = crypto.sigKeygen();
  const senderKemKp = crypto.kemKeygen();
  const recSigKp = crypto.sigKeygen();
  const recKemKp = crypto.kemKeygen();
  const otherKemKp = crypto.kemKeygen();
  const cek = randomBytes(32);

  const senderSelfSig = crypto.signDeviceSelfSig(
    senderSigKp.privateKey,
    senderDev,
    senderSigKp.publicKey,
    senderKemKp.publicKey,
  );
  const senderFp = crypto.sigFingerprintSha384(senderSigKp.publicKey).toString("hex");

  const envRec = crypto.wrapCekEnvelope({
    cek,
    channelId: chanId,
    epoch: 3,
    senderDeviceId: senderDev,
    recipientDeviceId: recDev,
    recipientDkKemPub: recKemKp.publicKey,
    senderIkSigPriv: senderSigKp.privateKey,
  });
  const envOther = crypto.wrapCekEnvelope({
    cek,
    channelId: chanId,
    epoch: 3,
    senderDeviceId: senderDev,
    recipientDeviceId: otherDev,
    recipientDkKemPub: otherKemKp.publicKey,
    senderIkSigPriv: senderSigKp.privateKey,
  });

  const batch = buildMerkleEnvelopeBatch({
    channelId: chanId,
    epoch: 3,
    senderDeviceId: senderDev,
    senderIkSigPriv: senderSigKp.privateKey,
    envelopes: [
      {
        recipient_device_id: recDev,
        kem_ciphertext: envRec.kemCiphertext,
        wrapped_cek: envRec.wrappedCek,
      },
      {
        recipient_device_id: otherDev,
        kem_ciphertext: envOther.kemCiphertext,
        wrapped_cek: envOther.wrappedCek,
      },
    ],
  });

  const recOut = batch.envelopes.find((e) => e.recipient_device_id === recDev.toLowerCase())!;
  const rootB64 = b64Encode(Buffer.from(batch.merkle_root_hex, "hex"));

  const makeClientWithEnvelope = (envRow: Record<string, any>) => {
    const { fetchImpl } = makeMockFetch((call) => {
      if (call.url.includes(`/channels/${chanId}/keys`)) {
        return jsonResp([
          {
            user_id: senderUser,
            username: "sender",
            device_id: senderDev,
            ik_sig_pub: b64Encode(senderSigKp.publicKey),
            dk_kem_pub: b64Encode(senderKemKp.publicKey),
            device_self_sig: b64Encode(senderSelfSig),
            fingerprint_sha384: senderFp,
            is_bot: false,
            is_guest: false,
            home_domain: "camp.example",
          },
        ]);
      }
      if (call.url.includes(`/channels/${chanId}/envelopes/me`)) {
        return jsonResp([envRow]);
      }
      return jsonResp({}, 404);
    });
    return new CampfirePortableClient("https://camp.example", {
      cryptoProvider: createNodeCryptoProvider(),
      fetchImpl,
      accessToken: "tok",
      deviceId: recDev,
      sigKeypair: recSigKp,
      kemKeypair: recKemKp,
    });
  };

  // Base64 merkle_root (server wire format)
  const cB64 = makeClientWithEnvelope({
    epoch: 3,
    sender_device_id: senderDev,
    recipient_device_id: recDev,
    kem_ciphertext: recOut.kem_ciphertext_b64,
    wrapped_cek: recOut.wrapped_cek_b64,
    sender_sig: batch.batch_sig_b64,
    merkle_root: rootB64,
    merkle_leaf_count: batch.leaf_count,
    merkle_proof: recOut.merkle_proof,
  });
  assert.equal(await cB64.fetchAndUnwrapEnvelopes(chanId, 1), 1);
  assert.deepEqual([...cB64.getChannelCek(chanId, 3)!], [...cek]);

  // Hex96 merkle_root also accepted
  const cHex = makeClientWithEnvelope({
    epoch: 3,
    sender_device_id: senderDev,
    recipient_device_id: recDev,
    kem_ciphertext: recOut.kem_ciphertext_b64,
    wrapped_cek: recOut.wrapped_cek_b64,
    sender_sig: batch.batch_sig_b64,
    merkle_root: batch.merkle_root_hex,
    merkle_leaf_count: batch.leaf_count,
    merkle_proof: recOut.merkle_proof,
  });
  assert.equal(await cHex.fetchAndUnwrapEnvelopes(chanId, 1), 1);
  assert.deepEqual([...cHex.getChannelCek(chanId, 3)!], [...cek]);

  // Tampered proof MUST fail closed
  const cBadProof = makeClientWithEnvelope({
    epoch: 3,
    sender_device_id: senderDev,
    recipient_device_id: recDev,
    kem_ciphertext: recOut.kem_ciphertext_b64,
    wrapped_cek: recOut.wrapped_cek_b64,
    sender_sig: batch.batch_sig_b64,
    merkle_root: rootB64,
    merkle_leaf_count: batch.leaf_count,
    merkle_proof: [{ hash: "00".repeat(48), side: recOut.merkle_proof[0]!.side }],
  });
  await assert.rejects(
    () => cBadProof.fetchAndUnwrapEnvelopes(chanId, 1),
    /inclusion proof/i,
  );
});

test("zeroizeSecrets wipes treekemStates nodePrivs, dmRatchets keys, and closes activeWs", () => {
  const sigPriv = new Uint8Array(64).fill(0x11);
  const kemPriv = new Uint8Array(64).fill(0x22);
  const cek = new Uint8Array(32).fill(0x33);
  const nodePriv0 = new Uint8Array(32).fill(0x44);
  const nodePriv1 = new Uint8Array(32).fill(0x55);
  const rootKey = new Uint8Array(32).fill(0x66);
  const skippedKey = new Uint8Array(32).fill(0x77);
  let wsClosed = false;
  let wipeCalled = false;

  const client = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "secret-access",
    refreshToken: "secret-refresh",
    sigKeypair: { publicKey: new Uint8Array(1984), privateKey: sigPriv },
    kemKeypair: { publicKey: new Uint8Array(1216), privateKey: kemPriv },
  });
  client.setChannelCek("c-1", 1, cek);
  client.setTreekemState("c-1", {
    channelId: "c-1",
    epoch: 1,
    leafCount: 2,
    ownLeafIdx: 0,
    nodePrivs: new Map([
      [0, nodePriv0],
      [1, nodePriv1],
    ]),
  });
  client.setDmRatchet("dm-1", {
    rootKey,
    skippedKeys: new Map([[1, skippedKey]]),
    wipe() {
      wipeCalled = true;
    },
  });
  (client as any).activeWs = {
    close() {
      wsClosed = true;
    },
  };

  client.zeroizeSecrets();

  assert.ok(sigPriv.every((b) => b === 0));
  assert.ok(kemPriv.every((b) => b === 0));
  assert.ok(nodePriv0.every((b) => b === 0));
  assert.ok(nodePriv1.every((b) => b === 0));
  assert.ok(rootKey.every((b) => b === 0));
  assert.ok(skippedKey.every((b) => b === 0));
  assert.equal(wipeCalled, true);
  assert.equal(wsClosed, true);
  assert.equal((client as any).activeWs, null);
  assert.equal(client.getTreekemState("c-1"), undefined);
  assert.equal(client.hasDmRatchet("dm-1"), false);
  assert.equal(client.getAccessToken(), undefined);
  assert.equal(client.getRefreshToken(), undefined);
});

test("register/claimAccount accept explicit recoverySalt, return recovery_salt_b64, and loginChallenge preserves recovery_salt", async () => {
  const explicitSalt = new Uint8Array(16).fill(0xab);
  const expectedB64 = b64Encode(explicitSalt);
  const baseProvider = createNodeCryptoProvider();
  const fastProvider = {
    ...baseProvider,
    async derivePasswordKeys() {
      return {
        master: new Uint8Array(32).fill(1),
        authSecret: new Uint8Array(32).fill(2),
        vaultKey: new Uint8Array(32).fill(3),
      };
    },
    async deriveRecoveryKeys() {
      return {
        master: new Uint8Array(32).fill(4),
        recoveryAuthSecret: new Uint8Array(32).fill(5),
        recoveryVaultKey: new Uint8Array(32).fill(6),
      };
    },
  };

  const { fetchImpl, calls } = makeMockFetch((call) => {
    const p = new URL(call.url).pathname;
    if (p === "/api/v1/auth/login-challenge") {
      return jsonResp({
        auth_salt: b64Encode(new Uint8Array(16).fill(9)),
        recovery_salt: expectedB64,
        kdf_params_json: { alg: "argon2id", memory_kib: 65536, time_cost: 3, parallelism: 4 },
      });
    }
    return jsonResp({
      access_token: "acc",
      refresh_token: "ref",
      device_id: "dev-1",
      user: { id: "u-1" },
    });
  });

  const portable = new CampfirePortableClient("https://camp.example", {
    cryptoProvider: fastProvider,
    fetchImpl,
  });

  await assert.rejects(
    () =>
      portable.register({
        username: "alice",
        displayName: "Alice",
        password: "pw",
        recoveryKey: "rk",
        recoverySalt: new Uint8Array(15),
      }),
    RangeError,
  );

  const reg = await portable.register({
    username: "alice",
    displayName: "Alice",
    password: "pw",
    recoveryKey: "rk",
    recoverySalt: explicitSalt,
  });
  assert.equal(reg.recovery_salt_b64, expectedB64);
  assert.equal(JSON.parse(calls[0]!.bodyText!).recovery_salt, expectedB64);

  const claimed = await portable.claimAccount({
    claimToken: "tok",
    password: "pw",
    recoveryKey: "rk",
    recoverySalt: explicitSalt,
  });
  assert.equal(claimed.recovery_salt_b64, expectedB64);
  assert.equal(JSON.parse(calls[1]!.bodyText!).recovery_salt, expectedB64);

  const challenge = await portable.loginChallenge("alice");
  assert.equal(challenge.recovery_salt, expectedB64);

  // Node CampfireClient also validates recoverySalt length and returns recovery_salt_b64
  const nodeClient = new CampfireClient("https://camp.example", { fetchImpl });
  await assert.rejects(
    () =>
      nodeClient.register({
        username: "bob",
        displayName: "Bob",
        password: "pw",
        recoveryKey: "rk",
        recoverySalt: new Uint8Array(8),
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      nodeClient.claimAccount({
        claimToken: "tok",
        password: "pw",
        recoveryKey: "rk",
        recoverySalt: new Uint8Array(8),
      }),
    RangeError,
  );
  const nodeChallenge = await nodeClient.loginChallenge("alice");
  assert.equal(nodeChallenge.recovery_salt, expectedB64);
});

test("CampfirePortableClient.joinDmCall validates host_api_base_url and getUserAvatar enforces streaming cap", async () => {
  const badUrls = [
    "http://peer.example",
    "https://evil.example",
    "https://user:pass@peer.example",
    "https://peer.example?foo=bar",
    "https://peer.example#frag",
  ];
  for (const hostUrl of badUrls) {
    const { fetchImpl, calls } = makeMockFetch(() => jsonResp({}, 500));
    const c = new CampfirePortableClient("https://home.example", {
      cryptoProvider: createNodeCryptoProvider(),
      fetchImpl,
      accessToken: "home-tok",
    });
    await assert.rejects(
      () =>
        c.joinDmCall("dm-1", {
          federatedJoin: {
            host_domain: "peer.example",
            host_api_base_url: hostUrl,
            passport: "cfp1.a.b.c",
            dm_id: "dm-1",
          },
        }),
      CampfireClientError,
      `Expected rejection for host_api_base_url=${hostUrl}`,
    );
    assert.equal(calls.length, 0);
  }

  // Valid case-insensitive HTTPS host succeeds and does not leak home Bearer token
  const { fetchImpl: okFetch, calls: okCalls } = makeMockFetch((call) => {
    if (call.url.endsWith("/api/v1/federation/guest/exchange")) {
      return jsonResp({ access_token: "guest-tok" });
    }
    return jsonResp({
      livekit_url: "wss://lk.peer.example",
      token: "lk-tok",
      room_name: "dm-room",
      current_key_epoch: 1,
    });
  });
  const okClient = new CampfirePortableClient("https://home.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl: okFetch,
    accessToken: "home-secret",
  });
  const joined = await okClient.joinDmCall("dm-1", {
    federatedJoin: {
      host_domain: "PEER.EXAMPLE",
      host_api_base_url: "https://peer.example/",
      passport: "cfp1.a.b.c",
      dm_id: "dm-1",
    },
  });
  assert.equal(joined.is_federated, true);
  assert.equal(okCalls[0]!.headers.authorization, undefined);
  assert.equal(okCalls[1]!.headers.authorization, "Bearer guest-tok");

  // getUserAvatar cancels streaming body on overflow
  let avatarCancelled = false;
  const avatarMock = makeMockFetch(() => {
    const stream = new ReadableStream<Uint8Array>({
      pull(ctrl) {
        ctrl.enqueue(new Uint8Array(100));
      },
      cancel() {
        avatarCancelled = true;
      },
    });
    return new Response(stream, { status: 200, headers: { "content-type": "image/png" } });
  });
  const avClient = new CampfirePortableClient("https://home.example", {
    cryptoProvider: createNodeCryptoProvider(),
    fetchImpl: avatarMock.fetchImpl,
    accessToken: "tok",
  });
  await assert.rejects(
    () => avClient.getUserAvatar("u-1", { maxBytes: 150 }),
    CampfireClientError,
  );
  assert.equal(avatarCancelled, true);
});
