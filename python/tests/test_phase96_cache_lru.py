"""Unit tests for Phase 9.6 bounded LRU caches & WS revocation/departure eviction."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
import websockets

from campfire_sdk import CampfireBot, CampfireClient, DeviceKey, crypto
from campfire_sdk.client import (
    DEFAULT_MAX_CEK_CACHE_SIZE,
    DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
    DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
)


def _dummy_dk(
    device_id: str,
    user_id: str,
    *,
    home_domain: str | None = "local.example",
    is_guest: bool = False,
) -> DeviceKey:
    return DeviceKey(
        user_id=user_id,
        username=f"u-{user_id}",
        device_id=device_id,
        ik_sig_pub=b"\x01" * 32,
        dk_kem_pub=b"\x02" * 32,
        device_self_sig=b"\x03" * 32,
        fingerprint_sha384="aa" * 48,
        home_domain=home_domain,
        is_guest=is_guest,
    )


def _cek(byte_val: int) -> bytes:
    return bytes([byte_val & 0xFF]) * crypto.AES256GCM_KEY_LEN


def _make_client(**kwargs: Any) -> CampfireClient:
    return CampfireClient(
        "https://campfire.test",
        user_id=kwargs.pop("user_id", "user-self"),
        device_id=kwargs.pop("device_id", "dev-self"),
        **kwargs,
    )


def test_default_constants_and_constructor_validation() -> None:
    assert DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE == 4096
    assert DEFAULT_MAX_CEK_CACHE_SIZE == 2048
    assert DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE == 2048

    for bad in (0, -1, -100, True, False, 1.5):
        with pytest.raises(ValueError):
            _make_client(max_device_key_cache_size=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _make_client(max_cek_cache_size=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _make_client(max_channel_fetch_ts_cache_size=bad)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_set_channel_cek_strict_epoch_validation() -> None:
    client = _make_client()
    try:
        for bad_epoch in (0, -1, -42, True, False, 1.0, 1.5, float("nan"), float("inf")):
            with pytest.raises(ValueError):
                client.set_channel_cek("ch-1", bad_epoch, _cek(1))  # type: ignore[arg-type]
        client.set_channel_cek("ch-1", 1, _cek(7))
        assert client.get_channel_cek("ch-1", 1) == _cek(7)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_cek_lru_ordering_read_and_latest_promotion() -> None:
    client = _make_client(max_cek_cache_size=3)
    try:
        client.set_channel_cek("ch-a", 1, _cek(1))
        client.set_channel_cek("ch-b", 1, _cek(2))
        client.set_channel_cek("ch-c", 1, _cek(3))

        # Read ch-a:1 so it becomes MRU; ch-b:1 becomes LRU.
        assert client.get_channel_cek("CH-A", 1) == _cek(1)

        client.set_channel_cek("ch-d", 1, _cek(4))
        assert client.get_channel_cek("ch-b", 1) is None
        assert client.get_channel_cek("ch-a", 1) == _cek(1)
        assert client.get_channel_cek("ch-c", 1) == _cek(3)
        assert client.get_channel_cek("ch-d", 1) == _cek(4)

        # Now order is: ch-a:1 (LRU), ch-c:1, ch-d:1 (MRU).
        # Promote ch-a:1 via get_latest_channel_cek; ch-c:1 becomes LRU.
        latest = client.get_latest_channel_cek("CH-A")
        assert latest == (1, _cek(1))
        client.set_channel_cek("ch-e", 1, _cek(5))
        assert client.get_channel_cek("ch-c", 1) is None
        assert client.get_channel_cek("ch-a", 1) == _cek(1)
        assert client.get_channel_cek("ch-d", 1) == _cek(4)
        assert client.get_channel_cek("ch-e", 1) == _cek(5)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_device_key_lru_ordering_and_eviction() -> None:
    client = _make_client(max_device_key_cache_size=2)
    try:
        d1 = _dummy_dk("DEV-1", "u1")
        d2 = _dummy_dk("DEV-2", "u2")
        d3 = _dummy_dk("DEV-3", "u3")

        client._cache_device_key(d1)
        client._cache_device_key(d2)
        # Promote dev-1 via read.
        assert client._get_cached_device_key("dev-1") is d1

        # Inserting dev-3 must evict dev-2 (LRU), keeping dev-1.
        client._cache_device_key(d3)
        assert client._get_cached_device_key("dev-2") is None
        assert client._get_cached_device_key("dev-1") is d1
        assert client._get_cached_device_key("dev-3") is d3
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_channel_key_fetch_ts_bounded_lru_and_cooldown_clear() -> None:
    fetches: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        fetches.append(request.url.path)
        return httpx.Response(200, json=[])

    client = _make_client(
        transport=httpx.MockTransport(handler),
        channel_key_refresh_cooldown=60.0,
        max_channel_fetch_ts_cache_size=2,
    )
    try:
        await client._fetch_channel_keys_rate_limited("CH-1", verify_tofu=False)
        await client._fetch_channel_keys_rate_limited("CH-2", verify_tofu=False)
        assert len(client._channel_key_fetch_ts) == 2

        # Access CH-1 while in cooldown -> promoted to MRU, no HTTP fetch.
        await client._fetch_channel_keys_rate_limited("ch-1", verify_tofu=False)
        assert len(fetches) == 2

        # Adding CH-3 evicts CH-2 (LRU), keeping CH-1 in cooldown.
        await client._fetch_channel_keys_rate_limited("CH-3", verify_tofu=False)
        assert "ch-2" not in client._channel_key_fetch_ts
        assert "ch-1" in client._channel_key_fetch_ts
        assert "ch-3" in client._channel_key_fetch_ts

        # Clearing CH-1 cooldown allows immediate re-fetch.
        assert client.clear_channel_key_fetch_cooldown("CH-1") == 1
        assert client.clear_channel_key_fetch_cooldown("ch-1") == 0
        await client._fetch_channel_keys_rate_limited("ch-1", verify_tofu=False)
        assert len(fetches) == 4
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_cek_rotation_required_other_vs_self_and_tofu_preserved() -> None:
    client = _make_client(user_id="USER-SELF", device_id="DEV-SELF")
    try:
        # Pin a real device in TOFU store and ensure revocation never removes it.
        client.tofu.verify_and_pin("device:dev-other", "ab" * 48)
        client._cache_device_key(_dummy_dk("DEV-OTHER", "USER-OTHER"))
        client._cache_device_key(_dummy_dk("DEV-OTHER-2", "USER-OTHER"))
        client._cache_device_key(_dummy_dk("DEV-SELF", "USER-SELF"))
        client.set_channel_cek("CH-1", 1, _cek(11))
        client.set_channel_cek("CH-2", 1, _cek(22))
        client._channel_key_fetch_ts["ch-1"] = 100.0
        client._channel_key_fetch_ts["ch-2"] = 100.0

        # Other device revoked: evicts that device key, preserves CEKs & TOFU, clears all cooldowns.
        stats = client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "CH-1",
                    "current_epoch": 1,
                    "next_epoch": 2,
                    "reason": "DEVICE_REVOKED",
                    "excluded_user_id": "USER-OTHER",
                    "excluded_device_id": "DEV-OTHER",
                },
            }
        )
        assert stats == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 2}
        assert client._get_cached_device_key("dev-other") is None
        assert client._get_cached_device_key("dev-other-2") is not None
        assert client.get_channel_cek("ch-1", 1) == _cek(11)
        assert client.get_channel_cek("ch-2", 1) == _cek(22)
        assert client.tofu.get("device:dev-other") == "ab" * 48

        # Idempotent re-delivery.
        assert client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "ch-1",
                    "reason": "device_revoked",
                    "excluded_user_id": "user-other",
                    "excluded_device_id": "dev-other",
                },
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 0, "cooldowns_cleared": 0}

        # Other user kicked (no excluded_device_id): evict all remaining devices, keep CEKs.
        client._channel_key_fetch_ts["ch-1"] = 100.0
        client._channel_key_fetch_ts["ch-2"] = 100.0
        stats = client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "ch-1",
                    "reason": "kick",
                    "excluded_user_id": "USER-OTHER",
                    "excluded_device_id": None,
                },
            }
        )
        assert stats == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 1}
        assert client._get_cached_device_key("dev-other-2") is None
        assert client.get_channel_cek("ch-1", 1) == _cek(11)
        assert "ch-2" in client._channel_key_fetch_ts

        # Self bot_removed scoped to channel_id: clears only ch-1 CEKs.
        stats = client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "CH-1",
                    "reason": "bot_removed",
                    "excluded_user_id": "USER-SELF",
                    "excluded_device_id": None,
                },
            }
        )
        assert stats == {"devices_evicted": 1, "ceks_evicted": 1, "cooldowns_cleared": 0}
        assert client.get_channel_cek("ch-1", 1) is None
        assert client.get_channel_cek("ch-2", 1) == _cek(22)

        # Self bot_removed WITHOUT channel_id: clears all remaining CEKs.
        client._cache_device_key(_dummy_dk("DEV-SELF", "USER-SELF"))
        client.set_channel_cek("ch-3", 1, _cek(33))
        stats = client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "",
                    "reason": "bot_removed",
                    "excluded_user_id": "user-self",
                    "excluded_device_id": None,
                },
            }
        )
        assert stats == {"devices_evicted": 1, "ceks_evicted": 2, "cooldowns_cleared": 1}
        assert client.get_channel_cek("ch-2", 1) is None
        assert client.get_channel_cek("ch-3", 1) is None

        # Self device_revoked clears ALL CEKs across channels.
        client._cache_device_key(_dummy_dk("DEV-SELF", "USER-SELF"))
        client.set_channel_cek("ch-1", 2, _cek(12))
        client.set_channel_cek("ch-2", 2, _cek(23))
        client._channel_key_fetch_ts["ch-1"] = 100.0
        stats = client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "ch-1",
                    "reason": "device_revoked",
                    "excluded_user_id": "user-self",
                    "excluded_device_id": "DEV-SELF",
                },
            }
        )
        assert stats == {"devices_evicted": 1, "ceks_evicted": 2, "cooldowns_cleared": 1}
        assert client.tofu.get("device:dev-other") == "ab" * 48
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_channel_deleted_dm_removed_and_member_kicked() -> None:
    client = _make_client(user_id="self", device_id="self-dev")
    try:
        client.set_channel_cek("ch-del", 1, _cek(1))
        client.set_channel_cek("ch-del", 2, _cek(2))
        client.set_channel_cek("ch-dm", 1, _cek(3))
        client.set_channel_cek("ch-keep", 1, _cek(4))
        client._channel_key_fetch_ts["ch-del"] = 1.0
        client._channel_key_fetch_ts["ch-dm"] = 1.0
        client._channel_key_fetch_ts["ch-keep"] = 1.0

        assert client.handle_ws_cache_event(
            {"type": "channel_deleted", "payload": {"channel_id": "CH-DEL"}}
        ) == {"devices_evicted": 0, "ceks_evicted": 2, "cooldowns_cleared": 1}
        assert client.get_channel_cek("ch-del", 1) is None
        assert "ch-del" not in client._channel_key_fetch_ts

        assert client.handle_ws_cache_event(
            {"type": "dm_removed", "payload": {"dm_id": "dm-1", "channel_id": "CH-DM"}}
        ) == {"devices_evicted": 0, "ceks_evicted": 1, "cooldowns_cleared": 1}
        assert client.get_channel_cek("ch-dm", 1) is None
        assert client.get_channel_cek("ch-keep", 1) == _cek(4)

        # member_kicked non-ban for other user: only clears channel cooldown.
        client._cache_device_key(_dummy_dk("bob-d1", "bob"))
        assert client.handle_ws_cache_event(
            {
                "type": "member_kicked",
                "payload": {"channel_id": "CH-KEEP", "target_user_id": "BOB", "banned": False},
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 0, "cooldowns_cleared": 1}
        assert client._get_cached_device_key("bob-d1") is not None
        assert client.get_channel_cek("ch-keep", 1) == _cek(4)

        # member_kicked ban for other user: evicts device keys, clears all cooldowns, keeps CEK.
        client._channel_key_fetch_ts["ch-keep"] = 1.0
        client._channel_key_fetch_ts["ch-other"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "member_kicked",
                "payload": {"channel_id": "ch-keep", "target_user_id": "bob", "banned": True},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 2}
        assert client._get_cached_device_key("bob-d1") is None
        assert client.get_channel_cek("ch-keep", 1) == _cek(4)

        # member_kicked non-ban for self: evicts channel CEKs only.
        client.set_channel_cek("ch-keep-2", 1, _cek(5))
        assert client.handle_ws_cache_event(
            {
                "type": "member_kicked",
                "payload": {"channel_id": "CH-KEEP", "target_user_id": "SELF", "banned": False},
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 1, "cooldowns_cleared": 0}
        assert client.get_channel_cek("ch-keep", 1) is None
        assert client.get_channel_cek("ch-keep-2", 1) == _cek(5)

        # member_kicked ban for self: evicts all CEKs.
        client._cache_device_key(_dummy_dk("self-dev", "self"))
        assert client.handle_ws_cache_event(
            {
                "type": "member_kicked",
                "payload": {"channel_id": "ch-keep-2", "target_user_id": "self", "banned": True},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 1, "cooldowns_cleared": 0}
        assert client.get_channel_cek("ch-keep-2", 1) is None
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_member_updated_identity_guest_and_peer_suspended() -> None:
    client = _make_client(user_id="self", device_id="self-dev")
    try:
        client._cache_device_key(_dummy_dk("alice-1", "alice", home_domain="home.example"))
        client._cache_device_key(_dummy_dk("alice-2", "alice", home_domain="home.example"))
        client._cache_device_key(
            _dummy_dk("guest-1", "guest-u", home_domain="peer.example", is_guest=True)
        )
        client._cache_device_key(
            _dummy_dk("peer-1", "peer-u", home_domain="PEER.EXAMPLE", is_guest=True)
        )
        client._cache_device_key(
            _dummy_dk("safe-peer", "safe-u", home_domain="other.example", is_guest=True)
        )
        client._channel_key_fetch_ts["ch-1"] = 1.0
        client._channel_key_fetch_ts["ch-2"] = 1.0
        client.set_channel_cek("ch-1", 1, _cek(1))
        client.set_channel_cek("ch-2", 1, _cek(2))

        # Harmless role_changed does nothing.
        assert client.handle_ws_cache_event(
            {
                "type": "member_updated",
                "payload": {
                    "user_id": "alice",
                    "role": "moderator",
                    "status": "active",
                    "is_banned": False,
                    "channel_id": None,
                    "action": "role_changed",
                },
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 0, "cooldowns_cleared": 0}

        # member_updated action=removed for other clears channel cooldown.
        assert client.handle_ws_cache_event(
            {
                "type": "member_updated",
                "payload": {
                    "user_id": "alice",
                    "status": "active",
                    "is_banned": False,
                    "channel_id": "CH-1",
                    "action": "removed",
                },
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 0, "cooldowns_cleared": 1}

        # member_updated status=disabled evicts user devices & clears all cooldowns.
        assert client.handle_ws_cache_event(
            {
                "type": "member_updated",
                "payload": {
                    "user_id": "ALICE",
                    "status": "disabled",
                    "is_banned": False,
                    "channel_id": None,
                    "action": None,
                },
            }
        ) == {"devices_evicted": 2, "ceks_evicted": 0, "cooldowns_cleared": 1}

        # member_identity_changed for self preserves matching self-dev, evicts old self device.
        client._cache_device_key(_dummy_dk("self-dev", "self"))
        client._cache_device_key(_dummy_dk("self-old", "self"))
        client._channel_key_fetch_ts["ch-1"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "member_identity_changed",
                "payload": {"user_id": "SELF", "device_id": "SELF-DEV", "fingerprint_sha384": "ff"},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 1}
        assert client._get_cached_device_key("self-dev") is not None
        assert client._get_cached_device_key("self-old") is None

        # member_identity_changed for another user evicts all their devices and clears cooldowns.
        client._cache_device_key(_dummy_dk("bob-old", "bob"))
        client._cache_device_key(_dummy_dk("bob-new", "bob"))
        client._channel_key_fetch_ts["ch-2"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "member_identity_changed",
                "payload": {"user_id": "BOB", "device_id": "bob-new", "fingerprint_sha384": "ee"},
            }
        ) == {"devices_evicted": 2, "ceks_evicted": 0, "cooldowns_cleared": 1}

        # guest_left evicts guest's device key & clears channel cooldown.
        client._channel_key_fetch_ts["ch-1"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "guest_left",
                "payload": {
                    "channel_id": "CH-1",
                    "user_id": "GUEST-U",
                    "handle": "g@peer.example",
                    "home_domain": "peer.example",
                },
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 1}
        assert client._get_cached_device_key("guest-1") is None

        # peer_suspended evicts only matching domain device keys.
        client._channel_key_fetch_ts["ch-1"] = 1.0
        client._channel_key_fetch_ts["ch-2"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "peer_suspended",
                "payload": {"channel_id": "CH-1", "peer_domain": "peer.example"},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 1}
        assert client._get_cached_device_key("peer-1") is None
        assert client._get_cached_device_key("safe-peer") is not None
        assert "ch-2" in client._channel_key_fetch_ts

        # member_updated status=deleted for self clears all CEKs.
        assert client.handle_ws_cache_event(
            {
                "type": "member_updated",
                "payload": {"user_id": "self", "status": "deleted", "is_banned": False},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 2, "cooldowns_cleared": 1}
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_bot_handle_event_and_malformed_payload_resilience() -> None:
    client = _make_client(user_id="bot-user", device_id="bot-dev")
    bot = CampfireBot(client)
    try:
        client.set_channel_cek("ch-1", 1, _cek(9))
        client._channel_key_fetch_ts["ch-1"] = 1.0

        for bad_event in (
            None,
            {},
            {"type": "cek_rotation_required"},
            {"type": "cek_rotation_required", "payload": "bad"},
            {"type": "member_updated", "payload": {"user_id": 123, "status": None}},
            {"type": "unknown_event", "payload": {"channel_id": "ch-1"}},
        ):
            assert client.handle_ws_cache_event(bad_event) == {  # type: ignore[arg-type]
                "devices_evicted": 0,
                "ceks_evicted": 0,
                "cooldowns_cleared": 0,
            }

        await bot.handle_event({"type": "channel_deleted", "payload": {"channel_id": "CH-1"}})
        assert client.get_channel_cek("ch-1", 1) is None
        assert "ch-1" not in client._channel_key_fetch_ts
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_listen_ws_evicts_before_yielding() -> None:
    async def ws_handler(conn: Any) -> None:
        auth = json.loads(await conn.recv())
        assert auth["type"] == "auth"
        await conn.send(
            json.dumps({"type": "auth_ok", "user_id": "bot-u", "device_id": "bot-d"})
        )
        await conn.send(
            json.dumps({"type": "channel_deleted", "payload": {"channel_id": "CH-WS"}})
        )

    async with websockets.serve(ws_handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        client = CampfireClient(f"http://127.0.0.1:{port}", bot_token="cfb_test")
        client.set_channel_cek("ch-ws", 1, _cek(42))
        client._channel_key_fetch_ts["ch-ws"] = 1.0
        try:
            events: list[dict[str, Any]] = []
            async for frame in client.listen_ws():
                events.append(frame)
                if frame.get("type") == "channel_deleted":
                    # Must ALREADY be evicted before the frame is yielded to caller.
                    assert client.get_channel_cek("ch-ws", 1) is None
                    assert "ch-ws" not in client._channel_key_fetch_ts
                    break
            assert len(events) == 2
        finally:
            await client.close()


@pytest.mark.asyncio
async def test_inflight_get_channel_keys_revocation_race() -> None:
    req_started = asyncio.Event()
    allow_resp = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        req_started.set()
        await allow_resp.wait()
        return httpx.Response(
            200,
            json=[
                {
                    "user_id": "user-old",
                    "username": "old",
                    "device_id": "dev-old",
                    "ik_sig_pub": crypto.b64_encode(b"\x01" * 32),
                    "dk_kem_pub": crypto.b64_encode(b"\x02" * 32),
                    "device_self_sig": crypto.b64_encode(b"\x03" * 32),
                    "fingerprint_sha384": "aa" * 48,
                    "is_bot": False,
                    "home_domain": "local.example",
                    "is_guest": False,
                }
            ],
        )

    client = _make_client(
        transport=httpx.MockTransport(handler),
        channel_key_refresh_cooldown=60.0,
    )
    try:
        # 1. Direct get_channel_keys race with cek_rotation_required (key not cached yet).
        fetch_task = asyncio.create_task(client.get_channel_keys("ch-race", verify_tofu=False))
        await req_started.wait()
        client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "ch-race",
                    "reason": "device_revoked",
                    "excluded_user_id": "user-old",
                    "excluded_device_id": "dev-old",
                },
            }
        )
        allow_resp.set()
        await fetch_task
        assert client._get_cached_device_key("dev-old") is None

        # 2. Rate-limited fetch race with manual evict_device_key clears stale fetch timestamp.
        req_started.clear()
        allow_resp.clear()
        rl_task = asyncio.create_task(
            client._fetch_channel_keys_rate_limited("ch-rl", verify_tofu=False)
        )
        await req_started.wait()
        client.evict_device_key("dev-old")
        allow_resp.set()
        await rl_task
        assert client._get_cached_device_key("dev-old") is None
        assert "ch-rl" not in client._channel_key_fetch_ts

        # 3. Subsequent clean fetch (no eviction mid-flight) caches normally.
        await client.get_channel_keys("ch-clean", verify_tofu=False)
        assert client._get_cached_device_key("dev-old") is not None
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_wave3_coverage_gaps_and_edge_cases() -> None:
    client = _make_client(user_id="self", device_id="self-dev")
    try:
        # cek_rotation_required: bot_removed with excluded_device_id == self_dev -> global CEK wipe
        client.set_channel_cek("ch-1", 1, _cek(1))
        client.set_channel_cek("ch-2", 1, _cek(2))
        client._channel_key_fetch_ts["ch-1"] = 1.0
        client._channel_key_fetch_ts["ch-2"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": "ch-1",
                    "reason": "bot_removed",
                    "excluded_user_id": "self",
                    "excluded_device_id": "SELF-DEV",
                },
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 2, "cooldowns_cleared": 1}
        assert client.get_channel_cek("ch-1", 1) is None
        assert client.get_channel_cek("ch-2", 1) is None
        assert "ch-2" in client._channel_key_fetch_ts
        client.clear_channel_key_fetch_cooldown()

        # cek_rotation_required: global reasons ban, member_deleted, identity_reset
        for reason in ("ban", "member_deleted", "identity_reset"):
            client._cache_device_key(_dummy_dk("self-dev", "self"))
            client.set_channel_cek("ch-a", 1, _cek(10))
            client.set_channel_cek("ch-b", 1, _cek(11))
            client._channel_key_fetch_ts["ch-a"] = 1.0
            client._channel_key_fetch_ts["ch-b"] = 1.0
            gen_before = client._cache_eviction_gen
            assert client.handle_ws_cache_event(
                {
                    "type": "cek_rotation_required",
                    "payload": {
                        "channel_id": "ch-a",
                        "reason": reason,
                        "excluded_user_id": "self",
                        "excluded_device_id": None,
                    },
                }
            ) == {"devices_evicted": 1, "ceks_evicted": 2, "cooldowns_cleared": 2}
            assert client._cache_eviction_gen > gen_before

        # member_updated: is_banned=True, action="ban", status="banned", status="suspended"
        for extra in (
            {"is_banned": True, "status": "active"},
            {"action": "ban", "status": "active"},
            {"status": "banned", "is_banned": False},
            {"status": "suspended", "is_banned": False},
        ):
            client._cache_device_key(_dummy_dk("u1-d1", "u1"))
            client._channel_key_fetch_ts["ch-1"] = 1.0
            gen_before = client._cache_eviction_gen
            assert client.handle_ws_cache_event(
                {
                    "type": "member_updated",
                    "payload": {"user_id": "u1", **extra},
                }
            ) == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 1}
            assert client._cache_eviction_gen > gen_before

        # member_updated: status="suspended" for self wipes all CEKs
        client.set_channel_cek("ch-1", 1, _cek(1))
        client.set_channel_cek("ch-2", 1, _cek(2))
        assert client.handle_ws_cache_event(
            {
                "type": "member_updated",
                "payload": {"user_id": "SELF", "status": "suspended", "is_banned": False},
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 2, "cooldowns_cleared": 0}

        # member_updated: is_self + action="removed" wipes only channel CEKs
        client.set_channel_cek("ch-1", 1, _cek(1))
        client.set_channel_cek("ch-2", 1, _cek(2))
        client._channel_key_fetch_ts["ch-1"] = 1.0
        assert client.handle_ws_cache_event(
            {
                "type": "member_updated",
                "payload": {
                    "user_id": "self",
                    "status": "active",
                    "is_banned": False,
                    "channel_id": "CH-1",
                    "action": "removed",
                },
            }
        ) == {"devices_evicted": 0, "ceks_evicted": 1, "cooldowns_cleared": 1}
        assert client.get_channel_cek("ch-1", 1) is None
        assert client.get_channel_cek("ch-2", 1) == _cek(2)

        # guest_left for self evicts self devices, channel cooldown, and channel CEKs
        client._cache_device_key(_dummy_dk("self-dev", "self"))
        client._channel_key_fetch_ts["ch-2"] = 1.0
        client.set_channel_cek("ch-3", 1, _cek(3))
        assert client.handle_ws_cache_event(
            {
                "type": "guest_left",
                "payload": {"channel_id": "CH-2", "user_id": "SELF"},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 1, "cooldowns_cleared": 1}
        assert client.get_channel_cek("ch-2", 1) is None
        assert client.get_channel_cek("ch-3", 1) == _cek(3)

        # peer_suspended with empty channel_id clears ALL cooldowns and bumps eviction gen
        client._channel_key_fetch_ts["ch-a"] = 1.0
        client._channel_key_fetch_ts["ch-b"] = 1.0
        client._cache_device_key(_dummy_dk("p1", "pu1", home_domain="bad.example"))
        client._cache_device_key(_dummy_dk("null-dom", "nu1", home_domain=None))
        gen_before = client._cache_eviction_gen
        assert client.handle_ws_cache_event(
            {
                "type": "peer_suspended",
                "payload": {"channel_id": "", "peer_domain": "bad.example"},
            }
        ) == {"devices_evicted": 1, "ceks_evicted": 0, "cooldowns_cleared": 2}
        assert client._cache_eviction_gen > gen_before
        assert client._get_cached_device_key("null-dom") is not None

        # evict_peer_domain_device_keys ignores home_domain=None safely
        assert client.evict_peer_domain_device_keys("other.example") == 0
        assert client._get_cached_device_key("null-dom") is not None

        # evict_user_device_keys with whitespace-only keep_device_id evicts all user devices
        client._cache_device_key(_dummy_dk("w-1", "w-user"))
        client._cache_device_key(_dummy_dk("w-2", "w-user"))
        assert client.evict_user_device_keys("w-user", keep_device_id="   ") == 2
        assert client._get_cached_device_key("w-1") is None
        assert client._get_cached_device_key("w-2") is None

        # Eviction gen bumps even when no device was cached yet
        gen_before = client._cache_eviction_gen
        client.handle_ws_cache_event(
            {
                "type": "member_identity_changed",
                "payload": {"user_id": "uncached-user", "device_id": "new-d"},
            }
        )
        assert client._cache_eviction_gen > gen_before

        gen_before = client._cache_eviction_gen
        client.handle_ws_cache_event(
            {
                "type": "peer_suspended",
                "payload": {"channel_id": "", "peer_domain": "uncached.example"},
            }
        )
        assert client._cache_eviction_gen > gen_before
    finally:
        await client.close()
