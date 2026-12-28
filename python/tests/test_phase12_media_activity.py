"""Phase 12 Wave 1 tests: Bard & Co-Watch media sync and rich activity presence."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

import campfire_sdk
from campfire_sdk import (
    MEDIA_ACTIVITY_WS_EVENTS,
    VALID_ACTIVITY_VISIBILITIES,
    VALID_BARD_SOURCE_KINDS,
    VALID_BARD_TRANSPORT_ACTIONS,
    VALID_COWATCH_HANDOFF_ACTIONS,
    VALID_COWATCH_TRANSPORT_ACTIONS,
    ActivityStatus,
    BardQueueItem,
    BardState,
    CampfireClient,
    CampfireClientError,
    CoWatchState,
    MediaSyncSnapshot,
    parse_media_activity_ws_event,
)

CH_ID = "11111111-1111-4111-8111-111111111111"
USER_ID = "22222222-2222-4222-8222-222222222222"
OTHER_USER_ID = "33333333-3333-4333-8333-333333333333"
ITEM_ID = "44444444-4444-4444-8444-444444444444"


def _sample_bard_dict() -> dict[str, Any]:
    return {
        "enabled": True,
        "controller_user_id": USER_ID,
        "queue": [
            {
                "item_id": ITEM_ID,
                "source_kind": "jukebox",
                "jukebox_track_id": "track-01",
                "title_ciphertext": "base64ciphertext==",
                "duration_ms": 185000,
                "queued_by_user_id": USER_ID,
                "queued_at_ms": 1700000001000,
            }
        ],
        "current_index": 0,
        "playing": True,
        "position_ms": 12000,
        "updated_at_ms": 1700000013000,
    }


def _sample_cowatch_dict() -> dict[str, Any]:
    return {
        "active": True,
        "presenter_user_id": USER_ID,
        "surface_id": "Screen_main",
        "playing": True,
        "position_ms": 45000,
        "playback_rate": 1.25,
        "max_bitrate_kbps": 4500,
        "updated_at_ms": 1700000045000,
        "pending_handoff_to_user_id": OTHER_USER_ID,
    }


class _FakeWs:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    async def send(self, payload: str) -> None:
        self.sent.append(json.loads(payload))


def test_exports_and_enums() -> None:
    assert frozenset({"jukebox", "local_stream"}) == VALID_BARD_SOURCE_KINDS
    assert (
        frozenset(
            {"enable", "disable", "play", "pause", "seek", "next", "prev", "clear", "claim_aux"}
        )
        == VALID_BARD_TRANSPORT_ACTIONS
    )
    assert (
        frozenset({"start", "stop", "play", "pause", "seek"})
        == VALID_COWATCH_TRANSPORT_ACTIONS
    )
    assert (
        frozenset({"offer", "accept", "decline", "cancel"})
        == VALID_COWATCH_HANDOFF_ACTIONS
    )
    assert frozenset({"friends_only", "all_communities"}) == VALID_ACTIVITY_VISIBILITIES
    assert (
        frozenset({"bard_state_updated", "cowatch_state_updated", "activity_updated"})
        == MEDIA_ACTIVITY_WS_EVENTS
    )
    for name in (
        "BardSourceKind",
        "BardTransportAction",
        "CoWatchTransportAction",
        "CoWatchHandoffAction",
        "ActivityVisibility",
        "MediaActivityWsEventType",
        "BardQueueItem",
        "BardState",
        "CoWatchState",
        "MediaSyncSnapshot",
        "ActivityStatus",
        "parse_media_activity_ws_event",
    ):
        assert hasattr(campfire_sdk, name), f"Missing export {name}"


def test_models_roundtrip_and_validation() -> None:
    item_dict = _sample_bard_dict()["queue"][0]
    item = BardQueueItem.from_dict(item_dict)
    assert item.to_dict() == item_dict

    with pytest.raises(ValueError, match="source_kind"):
        BardQueueItem.from_dict({**item_dict, "source_kind": "youtube"})

    with pytest.raises(ValueError, match="item_id"):
        BardQueueItem(item_id="  ", source_kind="local_stream")

    with pytest.raises(ValueError, match="duration_ms"):
        BardQueueItem(item_id=ITEM_ID, source_kind="local_stream", duration_ms=-1)

    bard_dict = _sample_bard_dict()
    bard = BardState.from_dict(bard_dict)
    assert bard.to_dict() == bard_dict
    assert len(bard.queue) == 1
    assert bard.queue[0].source_kind == "jukebox"

    cowatch_dict = _sample_cowatch_dict()
    cowatch = CoWatchState.from_dict(cowatch_dict)
    assert cowatch.to_dict() == cowatch_dict

    inactive_cowatch = CoWatchState.from_dict({"active": False, "surface_id": None})
    assert inactive_cowatch.surface_id is None
    assert CoWatchState().surface_id is None

    snapshot_dict = {
        "channel_id": CH_ID,
        "bard": bard_dict,
        "cowatch": cowatch_dict,
    }
    snapshot = MediaSyncSnapshot.from_dict(snapshot_dict)
    assert snapshot.to_dict() == snapshot_dict

    activity_dict = {
        "title": "Hollow Knight",
        "app_id": 1091500,
        "started_at": "2026-12-27T21:00:00Z",
    }
    activity = ActivityStatus.from_dict(activity_dict)
    assert activity.to_dict() == activity_dict
    assert ActivityStatus.from_dict({"app_id": 570}).to_dict() == {
        "title": None,
        "app_id": 570,
        "started_at": None,
    }
    # Strip ASCII and C1 control characters from title
    sanitized = ActivityStatus.from_dict(
        {"title": "  Dota\x00 2\x1f\x7f\x85\x9b  ", "app_id": 570}
    )
    assert sanitized.title == "Dota 2"

    for bad_app_id in ("570", "steam:367520", True, False, None, 0, -1, 2_147_483_648, 570.5):
        with pytest.raises(ValueError, match="app_id"):
            ActivityStatus.from_dict({"title": "Bad", "app_id": bad_app_id})
        with pytest.raises(ValueError, match="app_id"):
            ActivityStatus(app_id=bad_app_id, title="Bad")  # type: ignore[arg-type]


def test_rest_media_sync_endpoints() -> None:
    recorded: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.path, body))

        if request.method == "GET" and request.url.path.endswith("/media-sync"):
            return httpx.Response(
                200,
                json={
                    "channel_id": CH_ID,
                    "bard": _sample_bard_dict(),
                    "cowatch": _sample_cowatch_dict(),
                },
            )
        if request.url.path.endswith("/bard/queue") and request.method == "POST":
            return httpx.Response(200, json={"bard": _sample_bard_dict()})
        if request.url.path.endswith(f"/bard/queue/{ITEM_ID}") and request.method == "DELETE":
            empty_bard = {**_sample_bard_dict(), "queue": []}
            return httpx.Response(200, json=empty_bard)
        if request.url.path.endswith("/bard/transport") and request.method == "PUT":
            return httpx.Response(200, json=_sample_bard_dict())
        if request.url.path.endswith("/cowatch/transport") and request.method == "PUT":
            return httpx.Response(200, json={"cowatch": _sample_cowatch_dict()})
        if request.url.path.endswith("/cowatch/handoff") and request.method == "POST":
            return httpx.Response(200, json=_sample_cowatch_dict())
        return httpx.Response(404, json={"detail": "unexpected"})

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with CampfireClient(
            "https://campfire.example",
            access_token="tok-test",
            transport=transport,
        ) as client:
            snap = await client.get_media_sync(f"  {CH_ID.upper()}  ")
            assert isinstance(snap, MediaSyncSnapshot)
            assert snap.channel_id == CH_ID
            assert snap.bard.enabled is True
            assert snap.cowatch.active is True

            bard = await client.bard_enqueue(
                CH_ID,
                "jukebox",
                jukebox_track_id="track-01",
                title_ciphertext="base64ciphertext==",
                duration_ms=185000,
            )
            assert isinstance(bard, BardState)
            assert bard.queue[0].item_id == ITEM_ID

            removed = await client.bard_remove(CH_ID, f" {ITEM_ID} ")
            assert removed.queue == ()

            moved = await client.bard_transport(
                CH_ID,
                "seek",
                position_ms=12000,
                queue_index=0,
            )
            assert moved.position_ms == 12000

            cw = await client.cowatch_transport(
                CH_ID,
                "play",
                surface_id="Screen_main",
                position_ms=45000,
                playback_rate=1.25,
                requested_bitrate_kbps=4500,
            )
            assert isinstance(cw, CoWatchState)
            assert cw.playback_rate == 1.25
            assert cw.max_bitrate_kbps == 4500

            handoff = await client.cowatch_handoff(
                CH_ID,
                "offer",
                target_user_id=OTHER_USER_ID,
            )
            assert handoff.pending_handoff_to_user_id == OTHER_USER_ID

            # Validation guards
            with pytest.raises(ValueError, match="source_kind"):
                await client.bard_enqueue(CH_ID, "spotify")  # type: ignore[arg-type]
            with pytest.raises(ValueError, match="duration_ms"):
                await client.bard_enqueue(CH_ID, "local_stream", duration_ms=-5)
            with pytest.raises(ValueError, match="Bard transport action"):
                await client.bard_transport(CH_ID, "shuffle")  # type: ignore[arg-type]
            with pytest.raises(ValueError, match="Co-Watch transport action"):
                await client.cowatch_transport(CH_ID, "rewind")  # type: ignore[arg-type]
            with pytest.raises(ValueError, match="playback_rate"):
                await client.cowatch_transport(CH_ID, "play", playback_rate=0)
            with pytest.raises(ValueError, match="requested_bitrate_kbps"):
                await client.cowatch_transport(CH_ID, "play", requested_bitrate_kbps=0)
            with pytest.raises(ValueError, match="Co-Watch handoff action"):
                await client.cowatch_handoff(CH_ID, "steal")  # type: ignore[arg-type]

    asyncio.run(run())

    assert recorded == [
        ("GET", f"/api/v1/channels/{CH_ID}/media-sync", None),
        (
            "POST",
            f"/api/v1/channels/{CH_ID}/bard/queue",
            {
                "source_kind": "jukebox",
                "duration_ms": 185000,
                "jukebox_track_id": "track-01",
                "title_ciphertext": "base64ciphertext==",
            },
        ),
        ("DELETE", f"/api/v1/channels/{CH_ID}/bard/queue/{ITEM_ID}", None),
        (
            "PUT",
            f"/api/v1/channels/{CH_ID}/bard/transport",
            {"action": "seek", "position_ms": 12000, "queue_index": 0},
        ),
        (
            "PUT",
            f"/api/v1/channels/{CH_ID}/cowatch/transport",
            {
                "action": "play",
                "surface_id": "Screen_main",
                "position_ms": 45000,
                "playback_rate": 1.25,
                "requested_bitrate_kbps": 4500,
            },
        ),
        (
            "POST",
            f"/api/v1/channels/{CH_ID}/cowatch/handoff",
            {"action": "offer", "target_user_id": OTHER_USER_ID},
        ),
    ]


def test_ws_activity_helpers_and_event_parsing() -> None:
    async def run() -> None:
        async with CampfireClient("https://campfire.example", access_token="tok") as client:
            with pytest.raises(CampfireClientError, match="No active WebSocket"):
                await client.send_activity(ActivityStatus(app_id=570, title="Chess"))

            ws = _FakeWs()
            client._active_ws = ws

            act = ActivityStatus(
                title="Blender",
                app_id=1091500,
                started_at="2026-12-27T21:15:00Z",
            )
            await client.send_activity(act, visibility="all_communities")
            await client.send_activity(
                {"title": "Music", "app_id": 570},
            )
            await client.clear_activity()

            with pytest.raises(ValueError, match="visibility"):
                await client.send_activity(act, visibility="public")  # type: ignore[arg-type]

            for bad_app_id in ("570", True, False, None, 0, -5, 2_147_483_648):
                with pytest.raises(ValueError, match="app_id"):
                    await client.send_activity({"title": "Bad", "app_id": bad_app_id})

            assert ws.sent == [
                {
                    "type": "set_activity",
                    "activity": act.to_dict(),
                    "visibility": "all_communities",
                },
                {
                    "type": "set_activity",
                    "activity": {"title": "Music", "app_id": 570, "started_at": None},
                    "visibility": "friends_only",
                },
                {
                    "type": "set_activity",
                    "activity": None,
                    "visibility": "friends_only",
                },
            ]

    asyncio.run(run())

    # Server -> client WS event recognition
    bard_evt = parse_media_activity_ws_event(
        {
            "type": "bard_state_updated",
            "payload": {
                "channel_id": CH_ID,
                "bard": _sample_bard_dict(),
                "actor_user_id": OTHER_USER_ID,
            },
        }
    )
    assert bard_evt is not None
    assert bard_evt["type"] == "bard_state_updated"
    assert bard_evt["channel_id"] == CH_ID
    assert bard_evt["actor_user_id"] == OTHER_USER_ID
    assert isinstance(bard_evt["bard"], BardState)

    cowatch_evt = parse_media_activity_ws_event(
        {
            "type": "cowatch_state_updated",
            "channel_id": CH_ID,
            "actor_user_id": USER_ID,
            **_sample_cowatch_dict(),
        }
    )
    assert cowatch_evt is not None
    assert cowatch_evt["type"] == "cowatch_state_updated"
    assert cowatch_evt["channel_id"] == CH_ID
    assert cowatch_evt["actor_user_id"] == USER_ID
    assert isinstance(cowatch_evt["cowatch"], CoWatchState)

    activity_evt = parse_media_activity_ws_event(
        {
            "type": "activity_updated",
            "payload": {
                "user_id": USER_ID,
                "activity": {
                    "title": "Godot",
                    "app_id": 570,
                    "started_at": "2026-12-27T22:00:00Z",
                },
                "visibility": "all_communities",
            },
        }
    )
    assert activity_evt is not None
    assert activity_evt["type"] == "activity_updated"
    assert activity_evt["user_id"] == USER_ID
    assert isinstance(activity_evt["activity"], ActivityStatus)
    assert activity_evt["activity"].app_id == 570
    assert activity_evt["visibility"] == "all_communities"

    cleared_evt = parse_media_activity_ws_event(
        {
            "type": "activity_updated",
            "payload": {"user_id": USER_ID, "activity": None},
        }
    )
    assert cleared_evt is not None
    assert cleared_evt["activity"] is None
    assert cleared_evt["visibility"] is None

    assert parse_media_activity_ws_event({"type": "message_created", "payload": {}}) is None
