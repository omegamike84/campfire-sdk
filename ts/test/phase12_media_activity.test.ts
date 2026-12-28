import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CampfireClient,
  CampfireClientError,
  MEDIA_ACTIVITY_WS_EVENTS,
  VALID_ACTIVITY_VISIBILITIES,
  VALID_BARD_SOURCE_KINDS,
  VALID_BARD_TRANSPORT_ACTIONS,
  VALID_COWATCH_HANDOFF_ACTIONS,
  VALID_COWATCH_TRANSPORT_ACTIONS,
  parseActivityStatus,
  parseBardQueueItem,
  parseBardState,
  parseCoWatchState,
  parseMediaActivityWsEvent,
  parseMediaSyncSnapshot,
  type ActivityStatus,
} from "../src/index.ts";

const CH_ID = "11111111-1111-4111-8111-111111111111";
const USER_ID = "22222222-2222-4222-8222-222222222222";
const OTHER_USER_ID = "33333333-3333-4333-8333-333333333333";
const ITEM_ID = "44444444-4444-4444-8444-444444444444";

function sampleBard() {
  return {
    enabled: true,
    controller_user_id: USER_ID,
    queue: [
      {
        item_id: ITEM_ID,
        source_kind: "jukebox" as const,
        jukebox_track_id: "track-01",
        title_ciphertext: "base64ciphertext==",
        duration_ms: 185000,
        queued_by_user_id: USER_ID,
        queued_at_ms: 1700000001000,
      },
    ],
    current_index: 0,
    playing: true,
    position_ms: 12000,
    updated_at_ms: 1700000013000,
  };
}

function sampleCowatch() {
  return {
    active: true,
    presenter_user_id: USER_ID,
    surface_id: "Screen_main",
    playing: true,
    position_ms: 45000,
    playback_rate: 1.25,
    max_bitrate_kbps: 4500,
    updated_at_ms: 1700000045000,
    pending_handoff_to_user_id: OTHER_USER_ID,
  };
}

class FakeWs {
  readyState = WebSocket.OPEN;
  sent: Array<Record<string, unknown>> = [];

  send(data: string): void {
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }
}

test("phase12 wave1 enum constants and model parsers match canonical wire contract", () => {
  assert.deepEqual([...VALID_BARD_SOURCE_KINDS].sort(), ["jukebox", "local_stream"]);
  assert.deepEqual([...VALID_BARD_TRANSPORT_ACTIONS].sort(), [
    "claim_aux",
    "clear",
    "disable",
    "enable",
    "next",
    "pause",
    "play",
    "prev",
    "seek",
  ]);
  assert.deepEqual([...VALID_COWATCH_TRANSPORT_ACTIONS].sort(), [
    "pause",
    "play",
    "seek",
    "start",
    "stop",
  ]);
  assert.deepEqual([...VALID_COWATCH_HANDOFF_ACTIONS].sort(), [
    "accept",
    "cancel",
    "decline",
    "offer",
  ]);
  assert.deepEqual([...VALID_ACTIVITY_VISIBILITIES].sort(), [
    "all_communities",
    "friends_only",
  ]);
  assert.deepEqual([...MEDIA_ACTIVITY_WS_EVENTS].sort(), [
    "activity_updated",
    "bard_state_updated",
    "cowatch_state_updated",
  ]);

  const bardRaw = sampleBard();
  const cowatchRaw = sampleCowatch();
  assert.deepEqual(parseBardQueueItem(bardRaw.queue[0]!), bardRaw.queue[0]);
  assert.deepEqual(parseBardState(bardRaw), bardRaw);
  assert.deepEqual(parseCoWatchState(cowatchRaw), cowatchRaw);
  assert.equal(parseCoWatchState({ active: false, surface_id: null }).surface_id, null);
  assert.equal(parseCoWatchState({ active: false }).surface_id, null);
  assert.deepEqual(
    parseMediaSyncSnapshot({ channel_id: CH_ID, bard: bardRaw, cowatch: cowatchRaw }),
    { channel_id: CH_ID, bard: bardRaw, cowatch: cowatchRaw },
  );

  const act: ActivityStatus = {
    title: "Hollow Knight",
    app_id: 1091500,
    started_at: "2026-12-27T21:00:00Z",
  };
  assert.deepEqual(parseActivityStatus(act), act);
  assert.deepEqual(parseActivityStatus({ app_id: 570 }), {
    title: null,
    app_id: 570,
    started_at: null,
  });
  assert.equal(
    parseActivityStatus({ title: "  Dota\x00 2\x1f\x7f\x85\x9b  ", app_id: 570 }).title,
    "Dota 2",
  );
  for (const badAppId of ["570", "steam:367520", true, false, null, undefined, 0, -1, 2_147_483_648, 570.5]) {
    assert.throws(() => parseActivityStatus({ title: "Bad", app_id: badAppId }), TypeError);
  }

  assert.throws(() => parseBardQueueItem({ ...bardRaw.queue[0]!, source_kind: "youtube" }));
  assert.throws(() => parseBardQueueItem({ ...bardRaw.queue[0]!, item_id: "  " }));
  assert.throws(() => parseBardQueueItem({ ...bardRaw.queue[0]!, duration_ms: -1 }));
});

test("phase12 wave1 REST media sync methods send canonical paths, methods, and bodies", async () => {
  const recorded: Array<{ method: string; path: string; body: unknown }> = [];

  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    recorded.push({ method, path: url.pathname, body });

    if (method === "GET" && url.pathname.endsWith("/media-sync")) {
      return new Response(
        JSON.stringify({ channel_id: CH_ID, bard: sampleBard(), cowatch: sampleCowatch() }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (method === "POST" && url.pathname.endsWith("/bard/queue")) {
      return new Response(JSON.stringify({ bard: sampleBard() }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (method === "DELETE" && url.pathname.endsWith(`/bard/queue/${ITEM_ID}`)) {
      return new Response(JSON.stringify({ ...sampleBard(), queue: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (method === "PUT" && url.pathname.endsWith("/bard/transport")) {
      return new Response(JSON.stringify(sampleBard()), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (method === "PUT" && url.pathname.endsWith("/cowatch/transport")) {
      return new Response(JSON.stringify({ cowatch: sampleCowatch() }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (method === "POST" && url.pathname.endsWith("/cowatch/handoff")) {
      return new Response(JSON.stringify(sampleCowatch()), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response("unexpected", { status: 404 });
  }) as typeof fetch;

  try {
    const client = new CampfireClient("https://campfire.example", { accessToken: "tok-test" });

    const snap = await client.getMediaSync(`  ${CH_ID.toUpperCase()}  `);
    assert.equal(snap.channel_id, CH_ID);
    assert.equal(snap.bard.enabled, true);
    assert.equal(snap.cowatch.active, true);

    const bard = await client.bardEnqueue(CH_ID, "jukebox", {
      jukeboxTrackId: "track-01",
      titleCiphertext: "base64ciphertext==",
      durationMs: 185000,
    });
    assert.equal(bard.queue[0]?.item_id, ITEM_ID);

    const removed = await client.bardRemove(CH_ID, ` ${ITEM_ID} `);
    assert.deepEqual(removed.queue, []);

    const moved = await client.bardTransport(CH_ID, "seek", {
      positionMs: 12000,
      queueIndex: 0,
    });
    assert.equal(moved.position_ms, 12000);

    const cw = await client.cowatchTransport(CH_ID, "play", {
      surfaceId: "Screen_main",
      positionMs: 45000,
      playbackRate: 1.25,
      requestedBitrateKbps: 4500,
    });
    assert.equal(cw.playback_rate, 1.25);
    assert.equal(cw.max_bitrate_kbps, 4500);

    const handoff = await client.cowatchHandoff(CH_ID, "offer", {
      targetUserId: OTHER_USER_ID,
    });
    assert.equal(handoff.pending_handoff_to_user_id, OTHER_USER_ID);

    await assert.rejects(
      () => client.bardEnqueue(CH_ID, "spotify" as any),
      /sourceKind/,
    );
    await assert.rejects(
      () => client.bardEnqueue(CH_ID, "local_stream", { durationMs: -5 }),
      /durationMs/,
    );
    await assert.rejects(
      () => client.bardTransport(CH_ID, "shuffle" as any),
      /action/,
    );
    await assert.rejects(
      () => client.cowatchTransport(CH_ID, "rewind" as any),
      /action/,
    );
    await assert.rejects(
      () => client.cowatchTransport(CH_ID, "play", { playbackRate: 0 }),
      /playbackRate/,
    );
    await assert.rejects(
      () => client.cowatchTransport(CH_ID, "play", { requestedBitrateKbps: 0 }),
      /requestedBitrateKbps/,
    );
    await assert.rejects(
      () => client.cowatchHandoff(CH_ID, "steal" as any),
      /action/,
    );
  } finally {
    globalThis.fetch = origFetch;
  }

  assert.deepEqual(recorded, [
    { method: "GET", path: `/api/v1/channels/${CH_ID}/media-sync`, body: null },
    {
      method: "POST",
      path: `/api/v1/channels/${CH_ID}/bard/queue`,
      body: {
        source_kind: "jukebox",
        duration_ms: 185000,
        jukebox_track_id: "track-01",
        title_ciphertext: "base64ciphertext==",
      },
    },
    { method: "DELETE", path: `/api/v1/channels/${CH_ID}/bard/queue/${ITEM_ID}`, body: null },
    {
      method: "PUT",
      path: `/api/v1/channels/${CH_ID}/bard/transport`,
      body: { action: "seek", position_ms: 12000, queue_index: 0 },
    },
    {
      method: "PUT",
      path: `/api/v1/channels/${CH_ID}/cowatch/transport`,
      body: {
        action: "play",
        surface_id: "Screen_main",
        position_ms: 45000,
        playback_rate: 1.25,
        requested_bitrate_kbps: 4500,
      },
    },
    {
      method: "POST",
      path: `/api/v1/channels/${CH_ID}/cowatch/handoff`,
      body: { action: "offer", target_user_id: OTHER_USER_ID },
    },
  ]);
});

test("phase12 wave1 WS activity helpers and event parsing", () => {
  const client = new CampfireClient("https://campfire.example", { accessToken: "tok" });
  const act: ActivityStatus = {
    title: "Blender",
    app_id: 1091500,
    started_at: "2026-12-27T21:15:00Z",
  };

  assert.throws(() => client.sendActivity(act), CampfireClientError);

  const fakeWs = new FakeWs();
  client.sendActivity(act, "all_communities", fakeWs as unknown as WebSocket);
  client.sendActivity({ title: "Music", app_id: 570, started_at: null }, undefined, fakeWs as unknown as WebSocket);
  client.clearActivity(fakeWs as unknown as WebSocket);
  assert.throws(
    () => client.sendActivity(act, "public" as any, fakeWs as unknown as WebSocket),
    /visibility/,
  );
  for (const badAppId of ["570", true, false, null, undefined, 0, -5, 2_147_483_648, 1.5]) {
    assert.throws(
      () =>
        client.sendActivity(
          { title: "Bad", app_id: badAppId as any, started_at: null },
          undefined,
          fakeWs as unknown as WebSocket,
        ),
      TypeError,
    );
  }

  assert.deepEqual(fakeWs.sent, [
    { type: "set_activity", activity: act, visibility: "all_communities" },
    {
      type: "set_activity",
      activity: { title: "Music", app_id: 570, started_at: null },
      visibility: "friends_only",
    },
    { type: "set_activity", activity: null, visibility: "friends_only" },
  ]);

  const bardEvt = parseMediaActivityWsEvent({
    type: "bard_state_updated",
    payload: { channel_id: CH_ID, bard: sampleBard(), actor_user_id: OTHER_USER_ID },
  });
  assert.ok(bardEvt && bardEvt.type === "bard_state_updated");
  assert.equal(bardEvt.channel_id, CH_ID);
  assert.equal(bardEvt.actor_user_id, OTHER_USER_ID);
  assert.deepEqual(bardEvt.bard, sampleBard());

  const cowatchEvt = parseMediaActivityWsEvent({
    type: "cowatch_state_updated",
    channel_id: CH_ID,
    actor_user_id: USER_ID,
    ...sampleCowatch(),
  });
  assert.ok(cowatchEvt && cowatchEvt.type === "cowatch_state_updated");
  assert.equal(cowatchEvt.channel_id, CH_ID);
  assert.equal(cowatchEvt.actor_user_id, USER_ID);
  assert.deepEqual(cowatchEvt.cowatch, sampleCowatch());

  const actEvt = parseMediaActivityWsEvent({
    type: "activity_updated",
    payload: {
      user_id: USER_ID,
      activity: { title: "Godot", app_id: 570, started_at: "2026-12-27T22:00:00Z" },
      visibility: "all_communities",
    },
  });
  assert.ok(actEvt && actEvt.type === "activity_updated");
  assert.equal(actEvt.user_id, USER_ID);
  assert.equal(actEvt.activity?.title, "Godot");
  assert.equal(actEvt.activity?.app_id, 570);
  assert.equal(actEvt.visibility, "all_communities");

  const clearedEvt = parseMediaActivityWsEvent({
    type: "activity_updated",
    payload: { user_id: USER_ID, activity: null },
  });
  assert.ok(clearedEvt && clearedEvt.type === "activity_updated");
  assert.equal(clearedEvt.activity, null);
  assert.equal(clearedEvt.visibility, undefined);

  assert.equal(parseMediaActivityWsEvent({ type: "message_created", payload: {} }), null);
});
