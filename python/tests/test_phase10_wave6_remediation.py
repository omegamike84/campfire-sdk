"""Phase 10 Wave 6 audit remediation regression tests (Python SDK)."""

from __future__ import annotations

import base64
import ipaddress
import os
import socket
from typing import Any
from unittest.mock import MagicMock

import httpcore
import httpx
import pytest

from campfire_sdk import (
    build_trace_blob_aad,
    build_trace_meta_aad,
    crypto,
    decrypt_trace_blob,
    decrypt_trace_meta,
    encrypt_trace,
)
from campfire_sdk.bridge import (
    BridgeConfig,
    BridgeError,
    BridgeRunner,
    ChannelBridgeMapping,
    DiscordBridgeAdapter,
    ExternalAttachment,
    MatrixBridgeAdapter,
    download_external_attachment,
    is_ip_disallowed_for_ssrf,
    validate_and_resolve_external_url,
    validate_external_url,
)
from campfire_sdk.bridge.base import _PinnedAsyncNetworkBackend

CH_ID = "11111111-1111-4111-8111-111111111111"
TRACE_ID = "22222222-2222-4222-8222-222222222222"
AUTHOR_ID = "33333333-3333-4333-8333-333333333333"
SURFACE_ID = "Trace_noticeboard_01"


def _b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


# ---------------------------------------------------------------------------
# QA #1 & #2: Hearth Trace surface_id case preservation & canonical meta keys
# ---------------------------------------------------------------------------


def test_trace_surface_id_case_preserved_and_canonical_keys() -> None:
    meta_aad = build_trace_meta_aad(
        CH_ID.upper(), TRACE_ID.upper(), f"  {SURFACE_ID}  ", AUTHOR_ID.upper(), 7
    )
    assert meta_aad == (
        f"campfire-trace-meta-v1|{CH_ID}|{TRACE_ID}|{SURFACE_ID}|{AUTHOR_ID}|7".encode()
    )
    blob_aad = build_trace_blob_aad(CH_ID.upper(), TRACE_ID.upper(), f" {SURFACE_ID} ")
    assert blob_aad == f"campfire-trace-blob-v1|{CH_ID}|{TRACE_ID}|{SURFACE_ID}".encode()

    sig_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    raw_media = b"OggS-noticeboard-media"
    enc = encrypt_trace(
        cek=cek,
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=7,
        meta={"v": 1, "kind": "audio_postcard", "duration_ms": 2500},
        raw_media=raw_media,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    assert enc.blob_ciphertext is not None

    dec_meta = decrypt_trace_meta(
        cek=cek,
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=7,
        meta_nonce=enc.meta_nonce,
        meta_ciphertext=enc.meta_ciphertext,
        sender_sig=enc.sender_sig,
        expected_blob_bytes=enc.expected_blob_bytes,
        sender_ik_sig_pub=sig_kp.public_key,
    )
    # Canonical keys MUST be emitted; legacy keys MUST NOT be emitted.
    assert "fek_b64" in dec_meta
    assert "blob_nonce_b64" in dec_meta
    assert "fek" not in dec_meta
    assert "blob_nonce" not in dec_meta

    # Wrong case for surface_id MUST fail verification/decryption.
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID.lower(),
            author_id=AUTHOR_ID,
            epoch=7,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=enc.expected_blob_bytes,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    plaintext = decrypt_trace_blob(
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        fek=_b64d(dec_meta["fek_b64"]),
        blob_nonce=_b64d(dec_meta["blob_nonce_b64"]),
        blob_ciphertext=enc.blob_ciphertext,
        expected_sha384=dec_meta["blob_sha384"],
        expected_blob_bytes=enc.expected_blob_bytes,
    )
    assert plaintext == raw_media

    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_blob(
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID.lower(),
            fek=_b64d(dec_meta["fek_b64"]),
            blob_nonce=_b64d(dec_meta["blob_nonce_b64"]),
            blob_ciphertext=enc.blob_ciphertext,
            expected_sha384=dec_meta["blob_sha384"],
            expected_blob_bytes=enc.expected_blob_bytes,
        )


# ---------------------------------------------------------------------------
# Security H1: SSRF blocklist hardening & DNS pinning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip_str", "allow_private", "expected_blocked"),
    [
        ("169.254.169.254", False, True),
        ("169.254.169.254", True, True),
        ("169.254.10.20", True, True),
        ("fd00:ec2::254", True, True),
        ("fe80::1", True, True),
        ("0.0.0.0", True, True),
        ("0.1.2.3", True, True),
        ("::", True, True),
        ("100.64.0.1", False, True),
        ("100.127.255.254", False, True),
        ("64:ff9b::169.254.169.254", True, True),
        ("64:ff9b:1::1", True, True),
        ("2001:0000:4136:e378:8000:63bf:3fff:fdd2", True, True),
        ("2002:7f00:0001::", True, True),
        ("::ffff:169.254.169.254", True, True),
        ("::ffff:127.0.0.1", False, True),
        ("::ffff:127.0.0.1", True, False),
        ("127.0.0.1", False, True),
        ("127.0.0.1", True, False),
        ("93.184.216.34", False, False),
    ],
)
def test_ssrf_ip_blocklist(ip_str: str, allow_private: bool, expected_blocked: bool) -> None:
    addr = ipaddress.ip_address(ip_str)
    assert is_ip_disallowed_for_ssrf(addr, allow_private=allow_private) is expected_blocked


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://2130706433/secret",  # decimal 127.0.0.1
        "http://0177.0.0.1/secret",  # octal 127.0.0.1
        "http://0x7f000001/secret",  # hex 127.0.0.1
        "http://127.1/secret",  # short form 127.0.0.1
        "http://2852039166/latest/meta-data/",  # decimal 169.254.169.254
        "http://100.64.0.1/internal",  # CGNAT
        "http://0.0.0.0/",  # unspecified
        "http://[fe80::1%25eth0]/",  # IPv6 zone ID
        "http://[fe80::1%eth0]/",  # raw IPv6 zone ID
        "http://[64:ff9b::7f00:1]/",  # NAT64
        "http://[2001::1]/",  # Teredo
        "http://[2002:a9fe:a9fe::]/",  # 6to4
        "http://user:pass@93.184.216.34/a",  # embedded credentials
        "https://93.184.216.34/a#frag",  # fragment
    ],
)
def test_validate_external_url_rejects_obfuscated_and_blocked(bad_url: str) -> None:
    with pytest.raises(BridgeError):
        validate_external_url(bad_url)


def test_validate_external_url_blocks_metadata_even_with_allow_private() -> None:
    for meta_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://[fd00:ec2::254]/",
        "http://[fe80::1]/",
        "http://0.0.0.0/",
        "http://[::]/",
        "http://[::ffff:169.254.169.254]/",
    ):
        with pytest.raises(BridgeError):
            validate_external_url(meta_url, allow_private=True)


def test_validate_and_resolve_returns_pinned_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: int, **kwargs: Any) -> list[Any]:
        assert host == "cdn.example.org"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    validated, pinned = validate_and_resolve_external_url("https://cdn.example.org/file.png")
    assert validated == "https://cdn.example.org/file.png"
    assert pinned == ("93.184.216.34", "93.184.216.35")


@pytest.mark.asyncio
async def test_pinned_network_backend_connects_only_to_pinned_ip() -> None:
    backend = _PinnedAsyncNetworkBackend("cdn.example.org", ("93.184.216.34",))
    captured: list[tuple[str, int]] = []

    async def fake_connect_tcp(host: str, port: int, **kwargs: Any) -> Any:
        captured.append((host, port))
        return MagicMock()

    backend._delegate.connect_tcp = fake_connect_tcp  # type: ignore[method-assign]
    await backend.connect_tcp("cdn.example.org", 443)
    assert captured == [("93.184.216.34", 443)]

    with pytest.raises(httpcore.ConnectError, match="DNS-pinning guard"):
        await backend.connect_tcp("evil.example.org", 443)

    with pytest.raises(httpcore.ConnectError, match="Unix sockets"):
        await backend.connect_unix_socket("/var/run/docker.sock")


# ---------------------------------------------------------------------------
# Security H2: Cross-origin redirect header stripping & Matrix origin check
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cross_origin_redirect_strips_auth_and_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_headers: list[tuple[str, dict[str, str]]] = []

    def fake_getaddrinfo(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(
            (str(request.url), {k.lower(): v for k, v in request.headers.items()})
        )
        if request.url.host == "origin-a.example":
            if request.url.path == "/start":
                return httpx.Response(302, headers={"Location": "/same-origin"})
            if request.url.path == "/same-origin":
                return httpx.Response(302, headers={"Location": "https://origin-b.example/final"})
        if request.url.host == "origin-b.example":
            return httpx.Response(200, content=b"ok-bytes")
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        data = await download_external_attachment(
            "https://origin-a.example/start",
            client=http,
            headers={
                "Authorization": "Bearer super-secret",
                "Cookie": "sid=top-secret",
                "Accept": "*/*",
            },
        )
    assert data == b"ok-bytes"
    assert len(seen_headers) == 3
    # Same-origin hop keeps headers
    assert seen_headers[0][1].get("authorization") == "Bearer super-secret"
    assert seen_headers[1][1].get("authorization") == "Bearer super-secret"
    assert seen_headers[1][1].get("cookie") == "sid=top-secret"
    # Cross-origin hop MUST strip Authorization and Cookie
    assert "authorization" not in seen_headers[2][1]
    assert "cookie" not in seen_headers[2][1]
    assert seen_headers[2][1].get("accept") == "*/*"


@pytest.mark.asyncio
async def test_matrix_download_attachment_only_sends_token_same_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, str | None]] = []

    def fake_getaddrinfo(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("authorization")))
        return httpx.Response(200, content=b"media")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapter = MatrixBridgeAdapter(
            "https://matrix.example.org",
            access_token="mx-secret-token",
            http_client=http,
        )
        # Same-origin download sends Bearer token
        await adapter.download_attachment(
            ExternalAttachment(
                filename="a.png",
                content_type="image/png",
                url="https://matrix.example.org/_matrix/media/v3/download/matrix.example.org/id1",
            )
        )
        # Cross-origin download MUST NOT send Bearer token
        await adapter.download_attachment(
            ExternalAttachment(
                filename="b.png",
                content_type="image/png",
                url="https://evil.example.org/steal-token.png",
            )
        )
        # Different port MUST NOT send Bearer token
        await adapter.download_attachment(
            ExternalAttachment(
                filename="c.png",
                content_type="image/png",
                url="https://matrix.example.org:8448/other-port.png",
            )
        )

    assert seen[0][1] == "Bearer mx-secret-token"
    assert seen[1][1] is None
    assert seen[2][1] is None


# ---------------------------------------------------------------------------
# Security M2: Global device revocation deactivates ALL bridge channels
# ---------------------------------------------------------------------------


def test_bridge_global_device_revocation_deactivates_all_channels() -> None:
    ch1 = "11111111-1111-4111-8111-111111111111"
    ch2 = "22222222-2222-4222-8222-222222222222"
    bot_uid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    bot_dev = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    def make_runner() -> tuple[BridgeRunner, MagicMock]:
        client = MagicMock()
        client.user_id = bot_uid
        client.device_id = bot_dev
        client.evict_all_ceks.return_value = 2
        client.evict_channel_ceks.return_value = 1
        adapter = MagicMock()
        adapter.network = "discord"
        cfg = BridgeConfig(
            campfire_url="https://campfire.example",
            network="discord",
            mappings=(
                ChannelBridgeMapping(ch1, "123456789012345678"),
                ChannelBridgeMapping(ch2, "987654321098765432"),
            ),
        )
        runner = BridgeRunner(client, adapter, cfg)
        runner._active_channels.update({ch1, ch2})
        return runner, client

    # Case 1: excluded_device_id == self_dev WITH channel_id set to a mapped channel
    runner1, client1 = make_runner()
    revoked1 = runner1.handle_control_event(
        {
            "type": "cek_rotation_required",
            "payload": {
                "channel_id": ch1,
                "reason": "device_revoked",
                "excluded_device_id": bot_dev,
            },
        }
    )
    assert revoked1 is True
    assert runner1.active_channels == frozenset()
    assert runner1.revoked_channels == frozenset({ch1, ch2})
    client1.evict_all_ceks.assert_called_once()
    client1.evict_channel_ceks.assert_not_called()

    # Case 2: excluded_user_id == self_user with reason == "user_banned" and channel_id set
    runner2, client2 = make_runner()
    revoked2 = runner2.handle_control_event(
        {
            "type": "cek_rotation_required",
            "payload": {
                "channel_id": ch1,
                "reason": "user_banned",
                "excluded_user_id": bot_uid,
            },
        }
    )
    assert revoked2 is True
    assert runner2.active_channels == frozenset()
    assert runner2.revoked_channels == frozenset({ch1, ch2})
    client2.evict_all_ceks.assert_called_once()
    client2.evict_channel_ceks.assert_not_called()


# ---------------------------------------------------------------------------
# Security M6: Discord room_id snowflake validation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_room_id",
    [
        "",
        "12345",
        "12345678901234",  # 14 digits (too short)
        "12345678901234567890123",  # 23 digits (too long)
        "../webhooks/999",
        "123456789012345678/messages?x=1",
        "12345678901234567a",
    ],
)
async def test_discord_rejects_invalid_room_id_snowflake(bad_room_id: str) -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"id": "1"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapter = DiscordBridgeAdapter("tok", http_client=http)
        with pytest.raises(BridgeError, match="snowflake"):
            await adapter.send_to_external(bad_room_id, "Alice", "hello")
    assert called is False
