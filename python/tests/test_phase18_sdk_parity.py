"""Phase 18 Python SDK parity tests: recovery_params, list_channel_members, create_invite."""

from __future__ import annotations

import asyncio
import json

import httpx

from campfire_sdk import CampfireClient


def _make_client(captured: list[httpx.Request]) -> CampfireClient:
    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if request.url.path == "/api/v1/auth/recovery/params":
            return httpx.Response(
                200,
                json={
                    "recovery_salt": "AAAAAAAAAAAAAAAAAAAAAA==",
                    "kdf_params_json": {
                        "alg": "argon2id",
                        "memory_kib": 65536,
                        "time_cost": 3,
                        "parallelism": 4,
                    },
                },
            )
        if request.url.path.endswith("/members"):
            return httpx.Response(200, json=[])
        if request.url.path == "/api/v1/invites":
            return httpx.Response(201, json={"id": "inv-1", "code": "cf_inv"})
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    client = CampfireClient("https://campfire.test", access_token="jwt-token")
    client._http = httpx.AsyncClient(base_url="https://campfire.test", transport=transport)
    return client


def test_recovery_params_sends_unauthenticated_post() -> None:
    async def run() -> None:
        captured: list[httpx.Request] = []
        client = _make_client(captured)
        try:
            res = await client.recovery_params("alice")
            assert res["recovery_salt"] == "AAAAAAAAAAAAAAAAAAAAAA=="
            assert len(captured) == 1
            req = captured[0]
            assert req.method == "POST"
            assert req.url.path == "/api/v1/auth/recovery/params"
            assert "authorization" not in {k.lower() for k in req.headers}
            assert json.loads(req.content) == {"username": "alice"}
        finally:
            await client.close()

    asyncio.run(run())


def test_parity_defaults_list_channel_members_and_create_invite() -> None:
    async def run() -> None:
        captured: list[httpx.Request] = []
        client = _make_client(captured)
        try:
            await client.list_channel_members("chan-1")
            assert captured[-1].url.params.get("limit") == "200"
            assert captured[-1].url.params.get("paginated") is None

            await client.create_invite()
            assert json.loads(captured[-1].content) == {
                "grants_role": "member",
                "expires_in_hours": 72,
                "max_uses": 1,
            }

            await client.create_invite(expires_in_hours=None, max_uses=None)
            assert json.loads(captured[-1].content) == {
                "grants_role": "member",
                "expires_in_hours": None,
                "max_uses": None,
            }
        finally:
            await client.close()

    asyncio.run(run())
