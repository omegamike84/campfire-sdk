import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CampfireBot,
  CampfireClient,
  DEFAULT_MAX_CEK_CACHE_SIZE,
  DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
  DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
  type DeviceKey,
} from "../src/index.ts";

function dummyDk(
  deviceId: string,
  userId: string,
  opts: { homeDomain?: string | null; isGuest?: boolean } = {},
): DeviceKey {
  return {
    user_id: userId,
    username: `u-${userId}`,
    device_id: deviceId,
    ik_sig_pub: Buffer.alloc(32, 1),
    dk_kem_pub: Buffer.alloc(32, 2),
    device_self_sig: Buffer.alloc(32, 3),
    fingerprint_sha384: "aa".repeat(48),
    home_domain: opts.homeDomain === undefined ? "local.example" : opts.homeDomain,
    is_guest: opts.isGuest ?? false,
  };
}

function cekBytes(val: number): Buffer {
  return Buffer.alloc(32, val & 0xff);
}

function makeClient(opts: ConstructorParameters<typeof CampfireClient>[1] = {}): CampfireClient {
  return new CampfireClient("https://campfire.test", {
    userId: "user-self",
    deviceId: "dev-self",
    ...opts,
  });
}

test("default constants and constructor validation", () => {
  assert.equal(DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE, 4096);
  assert.equal(DEFAULT_MAX_CEK_CACHE_SIZE, 2048);
  assert.equal(DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE, 2048);

  for (const bad of [0, -1, -100, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => makeClient({ maxDeviceKeyCacheSize: bad }), RangeError);
    assert.throws(() => makeClient({ maxCekCacheSize: bad }), RangeError);
    assert.throws(() => makeClient({ maxChannelFetchTsCacheSize: bad }), RangeError);
  }
});

test("setChannelCek enforces strict positive integer epoch", () => {
  const client = makeClient();
  for (const bad of [
    0,
    -1,
    -42,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    true,
    false,
    "1",
    null,
  ]) {
    assert.throws(() => client.setChannelCek("ch-1", bad as unknown as number, cekBytes(1)), RangeError);
  }
  client.setChannelCek("ch-1", 1, cekBytes(7));
  assert.deepEqual(client.getChannelCek("ch-1", 1), cekBytes(7));
});

test("CEK LRU ordering, read + latest promotion, and evicted Buffer not zeroed", () => {
  const client = makeClient({ maxCekCacheSize: 3 });
  client.setChannelCek("ch-a", 1, cekBytes(1));
  client.setChannelCek("ch-b", 1, cekBytes(2));
  client.setChannelCek("ch-c", 1, cekBytes(3));

  // Keep a reference to ch-b:1's Buffer; eviction MUST NOT fill(0) it in-place.
  const heldRef = client.getChannelCek("ch-b", 1);
  assert.ok(heldRef);

  // Promote ch-c:1 and ch-a:1 so ch-b:1 is LRU (order: ch-b:1, ch-c:1, ch-a:1).
  assert.deepEqual(client.getChannelCek("ch-c", 1), cekBytes(3));
  assert.deepEqual(client.getChannelCek("CH-A", 1), cekBytes(1));

  client.setChannelCek("ch-d", 1, cekBytes(4));
  assert.equal(client.getChannelCek("ch-b", 1), undefined);
  assert.deepEqual(heldRef, cekBytes(2));
  assert.deepEqual(client.getChannelCek("ch-c", 1), cekBytes(3));
  assert.deepEqual(client.getChannelCek("ch-a", 1), cekBytes(1));
  assert.deepEqual(client.getChannelCek("ch-d", 1), cekBytes(4));

  // Order is now ch-c:1 (LRU), ch-a:1, ch-d:1 (MRU).
  const latest = client.getLatestChannelCek("CH-C");
  assert.equal(latest?.epoch, 1);
  assert.deepEqual(latest?.cek, cekBytes(3));

  client.setChannelCek("ch-e", 1, cekBytes(5));
  assert.equal(client.getChannelCek("ch-a", 1), undefined);
  assert.deepEqual(client.getChannelCek("ch-c", 1), cekBytes(3));
});

test("device key LRU ordering and eviction", () => {
  const client = makeClient({ maxDeviceKeyCacheSize: 2 });
  const internal = client as unknown as {
    cacheDeviceKey(dk: DeviceKey): void;
    getCachedDeviceKey(deviceId: string): DeviceKey | undefined;
  };
  const d1 = dummyDk("DEV-1", "u1");
  const d2 = dummyDk("DEV-2", "u2");
  const d3 = dummyDk("DEV-3", "u3");

  internal.cacheDeviceKey(d1);
  internal.cacheDeviceKey(d2);
  assert.equal(internal.getCachedDeviceKey("dev-1"), d1);

  internal.cacheDeviceKey(d3);
  assert.equal(internal.getCachedDeviceKey("dev-2"), undefined);
  assert.equal(internal.getCachedDeviceKey("dev-1"), d1);
  assert.equal(internal.getCachedDeviceKey("dev-3"), d3);
});

test("channelKeyFetchTs bounded LRU and cooldown clearing", async () => {
  const fetches: string[] = [];
  const client = makeClient({
    channelKeyRefreshCooldownMs: 60_000,
    maxChannelFetchTsCacheSize: 2,
    fetchImpl: async (input) => {
      fetches.push(String(input));
      return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  const internal = client as unknown as {
    channelKeyFetchTs: Map<string, number>;
    fetchChannelKeysRateLimited(channelId: string, verifyTofu?: boolean): Promise<DeviceKey[]>;
  };

  await internal.fetchChannelKeysRateLimited("CH-1", false);
  await internal.fetchChannelKeysRateLimited("CH-2", false);
  assert.equal(internal.channelKeyFetchTs.size, 2);

  // Cooldown hit promotes ch-1 to MRU without HTTP fetch.
  await internal.fetchChannelKeysRateLimited("ch-1", false);
  assert.equal(fetches.length, 2);

  // Inserting ch-3 evicts ch-2 (LRU).
  await internal.fetchChannelKeysRateLimited("CH-3", false);
  assert.equal(internal.channelKeyFetchTs.has("ch-2"), false);
  assert.equal(internal.channelKeyFetchTs.has("ch-1"), true);
  assert.equal(internal.channelKeyFetchTs.has("ch-3"), true);

  assert.equal(client.clearChannelKeyFetchCooldown("CH-1"), 1);
  assert.equal(client.clearChannelKeyFetchCooldown("ch-1"), 0);
  await internal.fetchChannelKeysRateLimited("ch-1", false);
  assert.equal(fetches.length, 4);
});

test("cek_rotation_required other vs self, bot_removed, and TOFU preservation", () => {
  const client = makeClient({ userId: "USER-SELF", deviceId: "DEV-SELF" });
  const internal = client as unknown as {
    cacheDeviceKey(dk: DeviceKey): void;
    getCachedDeviceKey(deviceId: string): DeviceKey | undefined;
    channelKeyFetchTs: Map<string, number>;
  };

  client.tofu.verifyAndPin("device:dev-other", "ab".repeat(48));
  internal.cacheDeviceKey(dummyDk("DEV-OTHER", "USER-OTHER"));
  internal.cacheDeviceKey(dummyDk("DEV-OTHER-2", "USER-OTHER"));
  internal.cacheDeviceKey(dummyDk("DEV-SELF", "USER-SELF"));
  client.setChannelCek("CH-1", 1, cekBytes(11));
  client.setChannelCek("CH-2", 1, cekBytes(22));
  internal.channelKeyFetchTs.set("ch-1", 100);
  internal.channelKeyFetchTs.set("ch-2", 100);

  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "cek_rotation_required",
      payload: {
        channel_id: "CH-1",
        reason: "DEVICE_REVOKED",
        excluded_user_id: "USER-OTHER",
        excluded_device_id: "DEV-OTHER",
      },
    }),
    { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 2 },
  );
  assert.equal(internal.getCachedDeviceKey("dev-other"), undefined);
  assert.ok(internal.getCachedDeviceKey("dev-other-2"));
  assert.deepEqual(client.getChannelCek("ch-1", 1), cekBytes(11));
  assert.equal(client.tofu.get("device:dev-other"), "ab".repeat(48));

  // Idempotent re-delivery.
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "cek_rotation_required",
      payload: {
        channel_id: "ch-1",
        reason: "device_revoked",
        excluded_user_id: "user-other",
        excluded_device_id: "dev-other",
      },
    }),
    { devicesEvicted: 0, ceksEvicted: 0, cooldownsCleared: 0 },
  );

  // Scoped bot_removed with channel_id clears only ch-1 CEK.
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "cek_rotation_required",
      payload: {
        channel_id: "CH-1",
        reason: "bot_removed",
        excluded_user_id: "USER-SELF",
        excluded_device_id: null,
      },
    }),
    { devicesEvicted: 1, ceksEvicted: 1, cooldownsCleared: 0 },
  );
  assert.equal(client.getChannelCek("ch-1", 1), undefined);
  assert.deepEqual(client.getChannelCek("ch-2", 1), cekBytes(22));

  // Global bot_removed without channel_id clears all remaining CEKs.
  internal.cacheDeviceKey(dummyDk("DEV-SELF", "USER-SELF"));
  client.setChannelCek("ch-3", 1, cekBytes(33));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "cek_rotation_required",
      payload: {
        channel_id: "",
        reason: "bot_removed",
        excluded_user_id: "user-self",
        excluded_device_id: null,
      },
    }),
    { devicesEvicted: 1, ceksEvicted: 2, cooldownsCleared: 0 },
  );

  // Self device_revoked clears all CEKs across channels and clears all cooldowns.
  internal.cacheDeviceKey(dummyDk("DEV-SELF", "USER-SELF"));
  client.setChannelCek("ch-1", 2, cekBytes(12));
  client.setChannelCek("ch-2", 2, cekBytes(23));
  internal.channelKeyFetchTs.set("ch-1", 100);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "cek_rotation_required",
      payload: {
        channel_id: "ch-1",
        reason: "device_revoked",
        excluded_user_id: "user-self",
        excluded_device_id: "DEV-SELF",
      },
    }),
    { devicesEvicted: 1, ceksEvicted: 2, cooldownsCleared: 1 },
  );
  assert.equal(client.tofu.get("device:dev-other"), "ab".repeat(48));
});

test("channel_deleted, dm_removed, member_kicked, member_updated, identity, guest_left, peer_suspended", () => {
  const client = makeClient({ userId: "self", deviceId: "self-dev" });
  const internal = client as unknown as {
    cacheDeviceKey(dk: DeviceKey): void;
    getCachedDeviceKey(deviceId: string): DeviceKey | undefined;
    channelKeyFetchTs: Map<string, number>;
  };

  client.setChannelCek("ch-del", 1, cekBytes(1));
  client.setChannelCek("ch-del", 2, cekBytes(2));
  client.setChannelCek("ch-dm", 1, cekBytes(3));
  client.setChannelCek("ch-keep", 1, cekBytes(4));
  internal.channelKeyFetchTs.set("ch-del", 1);
  internal.channelKeyFetchTs.set("ch-dm", 1);
  internal.channelKeyFetchTs.set("ch-keep", 1);

  assert.deepEqual(
    client.handleWsCacheEvent({ type: "channel_deleted", payload: { channel_id: "CH-DEL" } }),
    { devicesEvicted: 0, ceksEvicted: 2, cooldownsCleared: 1 },
  );
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "dm_removed",
      payload: { dm_id: "dm-1", channel_id: "CH-DM" },
    }),
    { devicesEvicted: 0, ceksEvicted: 1, cooldownsCleared: 1 },
  );

  // member_kicked non-ban vs ban
  internal.cacheDeviceKey(dummyDk("bob-d1", "bob"));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_kicked",
      payload: { channel_id: "CH-KEEP", target_user_id: "BOB", banned: false },
    }),
    { devicesEvicted: 0, ceksEvicted: 0, cooldownsCleared: 1 },
  );
  internal.channelKeyFetchTs.set("ch-keep", 1);
  internal.channelKeyFetchTs.set("ch-other", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_kicked",
      payload: { channel_id: "ch-keep", target_user_id: "bob", banned: true },
    }),
    { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 2 },
  );

  // member_updated harmless role_changed, removed, disabled
  internal.cacheDeviceKey(dummyDk("alice-1", "alice"));
  internal.cacheDeviceKey(dummyDk("alice-2", "alice"));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_updated",
      payload: {
        user_id: "alice",
        role: "moderator",
        status: "active",
        is_banned: false,
        channel_id: null,
        action: "role_changed",
      },
    }),
    { devicesEvicted: 0, ceksEvicted: 0, cooldownsCleared: 0 },
  );
  internal.channelKeyFetchTs.set("ch-1", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_updated",
      payload: {
        user_id: "alice",
        status: "active",
        is_banned: false,
        channel_id: "CH-1",
        action: "removed",
      },
    }),
    { devicesEvicted: 0, ceksEvicted: 0, cooldownsCleared: 1 },
  );
  internal.channelKeyFetchTs.set("ch-1", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_updated",
      payload: { user_id: "ALICE", status: "disabled", is_banned: false },
    }),
    { devicesEvicted: 2, ceksEvicted: 0, cooldownsCleared: 1 },
  );

  // member_identity_changed
  internal.cacheDeviceKey(dummyDk("self-dev", "self"));
  internal.cacheDeviceKey(dummyDk("self-old", "self"));
  internal.channelKeyFetchTs.set("ch-1", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_identity_changed",
      payload: { user_id: "SELF", device_id: "SELF-DEV", fingerprint_sha384: "ff" },
    }),
    { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 1 },
  );
  assert.ok(internal.getCachedDeviceKey("self-dev"));
  assert.equal(internal.getCachedDeviceKey("self-old"), undefined);

  // guest_left & peer_suspended
  internal.cacheDeviceKey(dummyDk("guest-1", "guest-u", { homeDomain: "peer.example", isGuest: true }));
  internal.cacheDeviceKey(dummyDk("peer-1", "peer-u", { homeDomain: "PEER.EXAMPLE", isGuest: true }));
  internal.cacheDeviceKey(dummyDk("safe-1", "safe-u", { homeDomain: "other.example", isGuest: true }));
  internal.channelKeyFetchTs.set("ch-1", 1);
  internal.channelKeyFetchTs.set("ch-2", 1);

  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "guest_left",
      payload: {
        channel_id: "CH-1",
        user_id: "GUEST-U",
        handle: "g@peer.example",
        home_domain: "peer.example",
      },
    }),
    { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 1 },
  );
  internal.channelKeyFetchTs.set("ch-1", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "peer_suspended",
      payload: { channel_id: "CH-1", peer_domain: "peer.example" },
    }),
    { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 1 },
  );
  assert.equal(internal.getCachedDeviceKey("peer-1"), undefined);
  assert.ok(internal.getCachedDeviceKey("safe-1"));
  assert.equal(internal.channelKeyFetchTs.has("ch-2"), true);
});

test("CampfireBot.handleEvent triggers eviction and malformed events do not throw", async () => {
  const client = makeClient({ userId: "bot-u", deviceId: "bot-d" });
  const bot = new CampfireBot(client);
  client.setChannelCek("ch-1", 1, cekBytes(9));

  for (const bad of [
    null,
    undefined,
    {},
    { type: "cek_rotation_required" },
    { type: "cek_rotation_required", payload: "bad" },
    { type: "member_updated", payload: { user_id: 123, status: null } },
  ]) {
    assert.deepEqual(client.handleWsCacheEvent(bad as Record<string, any>), {
      devicesEvicted: 0,
      ceksEvicted: 0,
      cooldownsCleared: 0,
    });
  }

  await bot.handleEvent({ type: "channel_deleted", payload: { channel_id: "CH-1" } });
  assert.equal(client.getChannelCek("ch-1", 1), undefined);
});

test("connectWs evicts stale state before invoking onEvent callback", () => {
  const OrigWebSocket = globalThis.WebSocket;
  const listeners = new Map<string, Array<(ev: any) => void>>();

  class FakeWebSocket {
    constructor(_url: string) {}
    addEventListener(type: string, cb: (ev: any) => void) {
      const list = listeners.get(type) ?? [];
      list.push(cb);
      listeners.set(type, list);
    }
    send(_data: string) {}
    close() {}
  }

  globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  try {
    const wsClient = new CampfireClient("https://campfire.test", {
      botToken: "cfb_test",
      userId: "bot-u",
      deviceId: "bot-d",
    });
    const internal = wsClient as unknown as { channelKeyFetchTs: Map<string, number> };
    wsClient.setChannelCek("ch-ws", 1, cekBytes(42));
    internal.channelKeyFetchTs.set("ch-ws", 100);

    let sawFrame = false;
    wsClient.connectWs((frame) => {
      if (frame.type === "channel_deleted") {
        // Must ALREADY be evicted before callback runs.
        assert.equal(wsClient.getChannelCek("ch-ws", 1), undefined);
        assert.equal(internal.channelKeyFetchTs.has("ch-ws"), false);
        sawFrame = true;
      }
    });

    const msg = JSON.stringify({ type: "channel_deleted", payload: { channel_id: "CH-WS" } });
    for (const cb of listeners.get("message") ?? []) {
      cb({ data: msg });
    }
    assert.equal(sawFrame, true);
  } finally {
    globalThis.WebSocket = OrigWebSocket;
  }
});

test("in-flight getChannelKeys revocation race does not cache stale device key", async () => {
  let resolveFetch!: (resp: Response) => void;
  let fetchStarted!: () => void;
  let startedPromise = new Promise<void>((r) => {
    fetchStarted = r;
  });

  const makeResp = () =>
    new Response(
      JSON.stringify([
        {
          user_id: "user-old",
          username: "old",
          device_id: "dev-old",
          ik_sig_pub: Buffer.alloc(32, 1).toString("base64"),
          dk_kem_pub: Buffer.alloc(32, 2).toString("base64"),
          device_self_sig: Buffer.alloc(32, 3).toString("base64"),
          fingerprint_sha384: "aa".repeat(48),
          is_bot: false,
          home_domain: "local.example",
          is_guest: false,
        },
      ]),
      { status: 200, headers: { "content-type": "application/json" } },
    );

  let delayNext = true;
  const client = makeClient({
    channelKeyRefreshCooldownMs: 60_000,
    fetchImpl: async () => {
      if (!delayNext) return makeResp();
      fetchStarted();
      return new Promise<Response>((resolve) => {
        resolveFetch = resolve;
      });
    },
  });
  const internal = client as unknown as {
    getCachedDeviceKey(deviceId: string): DeviceKey | undefined;
    channelKeyFetchTs: Map<string, number>;
    fetchChannelKeysRateLimited(channelId: string, verifyTofu?: boolean): Promise<DeviceKey[]>;
  };

  // 1. Direct getChannelKeys race with cek_rotation_required (key not cached yet).
  const p1 = client.getChannelKeys("ch-race", false);
  await startedPromise;
  client.handleWsCacheEvent({
    type: "cek_rotation_required",
    payload: {
      channel_id: "ch-race",
      reason: "device_revoked",
      excluded_user_id: "user-old",
      excluded_device_id: "dev-old",
    },
  });
  resolveFetch(makeResp());
  await p1;
  assert.equal(internal.getCachedDeviceKey("dev-old"), undefined);

  // 2. Rate-limited fetch race with manual evictDeviceKey removes stale fetch timestamp.
  startedPromise = new Promise<void>((r) => {
    fetchStarted = r;
  });
  const p2 = internal.fetchChannelKeysRateLimited("ch-rl", false);
  await startedPromise;
  client.evictDeviceKey("dev-old");
  resolveFetch(makeResp());
  await p2;
  assert.equal(internal.getCachedDeviceKey("dev-old"), undefined);
  assert.equal(internal.channelKeyFetchTs.has("ch-rl"), false);

  // 3. Clean fetch with no mid-flight eviction caches normally.
  delayNext = false;
  await client.getChannelKeys("ch-clean", false);
  assert.ok(internal.getCachedDeviceKey("dev-old"));
});

test("Wave 3 coverage gaps and edge cases", () => {
  const client = makeClient({ userId: "self", deviceId: "self-dev" });
  const internal = client as unknown as {
    cacheDeviceKey(dk: DeviceKey): void;
    getCachedDeviceKey(deviceId: string): DeviceKey | undefined;
    channelKeyFetchTs: Map<string, number>;
    cacheEvictionGen: number;
  };

  // cek_rotation_required: bot_removed with excluded_device_id === self-dev -> global CEK wipe
  client.setChannelCek("ch-1", 1, cekBytes(1));
  client.setChannelCek("ch-2", 1, cekBytes(2));
  internal.channelKeyFetchTs.set("ch-1", 1);
  internal.channelKeyFetchTs.set("ch-2", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "cek_rotation_required",
      payload: {
        channel_id: "ch-1",
        reason: "bot_removed",
        excluded_user_id: "self",
        excluded_device_id: "SELF-DEV",
      },
    }),
    { devicesEvicted: 0, ceksEvicted: 2, cooldownsCleared: 1 },
  );
  assert.equal(internal.channelKeyFetchTs.has("ch-2"), true);
  client.clearChannelKeyFetchCooldown();

  // cek_rotation_required: global reasons ban, member_deleted, identity_reset
  for (const reason of ["ban", "member_deleted", "identity_reset"]) {
    internal.cacheDeviceKey(dummyDk("self-dev", "self"));
    client.setChannelCek("ch-a", 1, cekBytes(10));
    client.setChannelCek("ch-b", 1, cekBytes(11));
    internal.channelKeyFetchTs.set("ch-a", 1);
    internal.channelKeyFetchTs.set("ch-b", 1);
    const genBefore = internal.cacheEvictionGen;
    assert.deepEqual(
      client.handleWsCacheEvent({
        type: "cek_rotation_required",
        payload: {
          channel_id: "ch-a",
          reason,
          excluded_user_id: "self",
          excluded_device_id: null,
        },
      }),
      { devicesEvicted: 1, ceksEvicted: 2, cooldownsCleared: 2 },
    );
    assert.ok(internal.cacheEvictionGen > genBefore);
  }

  // member_kicked for self (non-ban and ban)
  client.setChannelCek("ch-k1", 1, cekBytes(1));
  client.setChannelCek("ch-k2", 1, cekBytes(2));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_kicked",
      payload: { channel_id: "CH-K1", target_user_id: "SELF", banned: false },
    }),
    { devicesEvicted: 0, ceksEvicted: 1, cooldownsCleared: 0 },
  );
  assert.equal(client.getChannelCek("ch-k1", 1), undefined);
  assert.deepEqual(client.getChannelCek("ch-k2", 1), cekBytes(2));

  internal.cacheDeviceKey(dummyDk("self-dev", "self"));
  client.setChannelCek("ch-k3", 1, cekBytes(3));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_kicked",
      payload: { channel_id: "CH-K2", target_user_id: "self", banned: true },
    }),
    { devicesEvicted: 1, ceksEvicted: 2, cooldownsCleared: 0 },
  );
  assert.equal(client.getChannelCek("ch-k2", 1), undefined);
  assert.equal(client.getChannelCek("ch-k3", 1), undefined);

  // member_updated: is_banned=true, action="ban", status="banned", status="suspended"
  for (const extra of [
    { is_banned: true, status: "active" },
    { action: "ban", status: "active" },
    { status: "banned", is_banned: false },
    { status: "suspended", is_banned: false },
  ]) {
    internal.cacheDeviceKey(dummyDk("u1-d1", "u1"));
    internal.channelKeyFetchTs.set("ch-1", 1);
    const genBefore = internal.cacheEvictionGen;
    assert.deepEqual(
      client.handleWsCacheEvent({
        type: "member_updated",
        payload: { user_id: "u1", ...extra },
      }),
      { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 1 },
    );
    assert.ok(internal.cacheEvictionGen > genBefore);
  }

  // member_updated: status="suspended" for self wipes all CEKs
  client.setChannelCek("ch-1", 1, cekBytes(1));
  client.setChannelCek("ch-2", 1, cekBytes(2));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_updated",
      payload: { user_id: "SELF", status: "suspended", is_banned: false },
    }),
    { devicesEvicted: 0, ceksEvicted: 2, cooldownsCleared: 0 },
  );

  // member_updated: is_self + action="removed" wipes only channel CEKs
  client.setChannelCek("ch-1", 1, cekBytes(1));
  client.setChannelCek("ch-2", 1, cekBytes(2));
  internal.channelKeyFetchTs.set("ch-1", 1);
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "member_updated",
      payload: {
        user_id: "self",
        status: "active",
        is_banned: false,
        channel_id: "CH-1",
        action: "removed",
      },
    }),
    { devicesEvicted: 0, ceksEvicted: 1, cooldownsCleared: 1 },
  );
  assert.equal(client.getChannelCek("ch-1", 1), undefined);
  assert.deepEqual(client.getChannelCek("ch-2", 1), cekBytes(2));

  // guest_left for self evicts self device keys, channel cooldown, and channel CEKs
  internal.cacheDeviceKey(dummyDk("self-dev", "self"));
  internal.channelKeyFetchTs.set("ch-2", 1);
  client.setChannelCek("ch-3", 1, cekBytes(3));
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "guest_left",
      payload: { channel_id: "CH-2", user_id: "SELF" },
    }),
    { devicesEvicted: 1, ceksEvicted: 1, cooldownsCleared: 1 },
  );
  assert.equal(client.getChannelCek("ch-2", 1), undefined);
  assert.deepEqual(client.getChannelCek("ch-3", 1), cekBytes(3));

  // peer_suspended with empty channel_id clears ALL cooldowns and ignores home_domain: null
  internal.channelKeyFetchTs.set("ch-a", 1);
  internal.channelKeyFetchTs.set("ch-b", 1);
  internal.cacheDeviceKey(dummyDk("p1", "pu1", { homeDomain: "bad.example" }));
  internal.cacheDeviceKey(dummyDk("null-dom", "nu1", { homeDomain: null }));
  let genBefore = internal.cacheEvictionGen;
  assert.deepEqual(
    client.handleWsCacheEvent({
      type: "peer_suspended",
      payload: { channel_id: "", peer_domain: "bad.example" },
    }),
    { devicesEvicted: 1, ceksEvicted: 0, cooldownsCleared: 2 },
  );
  assert.ok(internal.cacheEvictionGen > genBefore);
  assert.ok(internal.getCachedDeviceKey("null-dom"));
  assert.equal(client.evictPeerDomainDeviceKeys("other.example"), 0);
  assert.ok(internal.getCachedDeviceKey("null-dom"));

  // evictUserDeviceKeys with whitespace-only keepDeviceId evicts all user devices
  internal.cacheDeviceKey(dummyDk("w-1", "w-user"));
  internal.cacheDeviceKey(dummyDk("w-2", "w-user"));
  assert.equal(client.evictUserDeviceKeys("w-user", "   "), 2);
  assert.equal(internal.getCachedDeviceKey("w-1"), undefined);
  assert.equal(internal.getCachedDeviceKey("w-2"), undefined);

  // Eviction gen bumps even when no device was cached yet
  genBefore = internal.cacheEvictionGen;
  client.handleWsCacheEvent({
    type: "member_identity_changed",
    payload: { user_id: "uncached-user", device_id: "new-d" },
  });
  assert.ok(internal.cacheEvictionGen > genBefore);

  genBefore = internal.cacheEvictionGen;
  client.handleWsCacheEvent({
    type: "peer_suspended",
    payload: { channel_id: "", peer_domain: "uncached.example" },
  });
  assert.ok(internal.cacheEvictionGen > genBefore);
});
