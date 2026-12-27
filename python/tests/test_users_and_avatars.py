"""Unit tests for user directory & avatar endpoints (GAP-003)."""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from campfire_sdk import AvatarResult, CampfireClient, UserDirectoryEntry, UserDirectoryPage


@pytest.mark.asyncio
async def test_list_users_and_avatar_etag_roundtrip() -> None:
    sample_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    base_entry = {
        "id": "u-1",
        "username": "alice",
        "home_domain": "fam.test",
        "handle": "alice@fam.test",
        "display_name": "Alice",
        "role": "admin",
        "has_avatar": True,
        "avatar_sha256": "abc123",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/v1/users":
            entry = {**base_entry, "presence": "online"}
            if request.url.params.get("paginated") == "true":
                return httpx.Response(
                    200,
                    json={"items": [entry], "has_more": False, "next_cursor": None},
                )
            return httpx.Response(200, json=[entry])
        if request.method == "GET" and request.url.path == "/api/v1/users/u-1/avatar":
            if request.headers.get("if-none-match") == '"abc123"':
                return httpx.Response(304, headers={"ETag": '"abc123"'})
            return httpx.Response(
                200,
                content=sample_png,
                headers={"ETag": '"abc123"', "Content-Type": "image/png"},
            )
        if request.method == "PUT" and request.url.path == "/api/v1/users/me/avatar":
            body = json.loads(request.content.decode("utf-8"))
            assert base64.b64decode(body["image_b64"]) == sample_png
            return httpx.Response(200, json=base_entry)
        if request.method == "DELETE" and request.url.path == "/api/v1/users/me/avatar":
            return httpx.Response(
                200,
                json={**base_entry, "has_avatar": False, "avatar_sha256": None},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=transport
    ) as client:
        users = await client.list_users()
        assert isinstance(users, list) and isinstance(users[0], UserDirectoryEntry)
        assert users[0].presence == "online"

        page = await client.list_users(paginated=True, limit=50)
        assert isinstance(page, UserDirectoryPage) and len(page.items) == 1

        av = await client.get_user_avatar("u-1")
        assert isinstance(av, AvatarResult) and not av.not_modified and av.data == sample_png

        av304 = await client.get_user_avatar("u-1", if_none_match='"abc123"')
        assert av304.not_modified and av304.data is None

        up = await client.upload_avatar(sample_png)
        assert up.has_avatar

        rm = await client.delete_avatar()
        assert not rm.has_avatar
