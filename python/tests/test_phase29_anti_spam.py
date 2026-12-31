"""Phase 29 Python SDK parity tests: report_spam, quarantine toggle & spam signal admin API."""

from __future__ import annotations

import asyncio
from typing import Any

from campfire_sdk.client import CampfireClient


class _DummyResp:
    def __init__(self, data: Any) -> None:
        self._data = data
        self.content = b"{}"

    def json(self) -> Any:
        return self._data


def test_python_sdk_phase29_methods() -> None:
    calls: list[tuple[str, str, Any]] = []
    client = CampfireClient("https://server.example")

    async def _fake_request(method: str, path: str, **kwargs: Any) -> _DummyResp:
        calls.append((method, path, kwargs.get("json_body")))
        if path == "/api/v1/admin/federation/spam-signals":
            return _DummyResp([{"origin_domain": "evil.example", "unique_reporters_24h": 3}])
        return _DummyResp({"ok": True})

    client._request = _fake_request  # type: ignore[method-assign]

    asyncio.run(client.block_user("u1"))
    assert calls[-1] == ("POST", "/api/v1/friends/u1/block", None)

    asyncio.run(client.block_user("u1", report_spam=True))
    assert calls[-1] == ("POST", "/api/v1/friends/u1/block", {"report_spam": True})

    asyncio.run(
        client.set_reachability("constellation_servers", quarantine_unpeered_requests=False)
    )
    assert calls[-1] == (
        "PUT",
        "/api/v1/users/me/reachability",
        {"inbound_reachability": "constellation_servers", "quarantine_unpeered_requests": False},
    )

    sigs = asyncio.run(client.list_federation_spam_signals())
    assert sigs[0]["origin_domain"] == "evil.example"

    asyncio.run(client.report_spam_domain_to_nexus("evil.example", reason="spam"))
    assert calls[-1] == (
        "POST",
        "/api/v1/admin/federation/spam-signals/evil.example/report-nexus",
        {"reason": "spam", "details": ""},
    )
