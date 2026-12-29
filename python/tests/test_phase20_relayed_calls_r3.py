"""Phase 20 R3: Python SDK relayed federated DM call join (zero cross-origin requests)."""

from __future__ import annotations

import pytest

from campfire_sdk.client import CampfireClient
from campfire_sdk.models import FederatedCallJoinInfo


@pytest.mark.asyncio
async def test_join_dm_call_relayed_uses_home_ws_without_cross_origin_requests() -> None:
    called_urls: list[str] = []

    class _FailTransport:
        async def handle_async_request(self, request):  # pragma: no cover
            called_urls.append(str(request.url))
            raise AssertionError(f"Unexpected cross-origin/network call: {request.url}")

    client = CampfireClient("https://alpha.example.test")
    try:
        fj = FederatedCallJoinInfo.from_dict(
            {
                "host_domain": "beta.example.test",
                "host_api_base_url": "https://beta.example.test",
                "dm_id": "dm-123",
                "passport": "",
                "relay_only": True,
                "proxied_ws_path": "/api/v1/dms/dm-123/call/ws-relay/ticket-1",
                "relay_ice_servers": [
                    {
                        "urls": ["turns:turn.alpha.example.test:5349"],
                        "username": "u",
                        "credential": "c",
                    }
                ],
                "proxied_join": {
                    "livekit_url": "",
                    "token": "lk-token-1",
                    "room_name": "dm-123",
                    "expires_in_seconds": 600,
                    "reservation_expires_in_seconds": 30,
                    "current_key_epoch": 1,
                    "room_snapshot": {"occupants": []},
                },
            }
        )
        res = await client.join_dm_call(
            "dm-123",
            federated_join=fj,
            host_transport=_FailTransport(),  # type: ignore[arg-type]
        )
        assert called_urls == []
        assert res.livekit_url == "wss://alpha.example.test/api/v1/dms/dm-123/call/ws-relay/ticket-1"
        assert res.token == "lk-token-1"
        assert res.is_federated is True
        assert res.relay_only is True
        assert res.relay_ice_servers == (
            {"urls": ["turns:turn.alpha.example.test:5349"], "username": "u", "credential": "c"},
        )
    finally:
        await client.close()
