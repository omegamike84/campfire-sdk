# SPDX-License-Identifier: Apache-2.0
"""Phase 26 Wave 26.1B Part 3 regression tests: Python Bridge Adapters audit."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk.bridge import (
    BridgeConfig,
    BridgeError,
    ChannelBridgeMapping,
    DiscordBridgeAdapter,
    ExternalAttachment,
    ExternalMessage,
    IrcBridgeAdapter,
    MatrixBridgeAdapter,
    XmppBridgeAdapter,
    download_external_attachment,
    is_ip_disallowed_for_ssrf,
    load_bridge_config,
    neutralize_mass_mentions,
    validate_external_url,
)
from campfire_sdk.bridge.base import (
    MAX_ATTACHMENTS_PER_MESSAGE,
    _normalize_hostname,
    sanitize_attachment_filename,
    sanitize_content_type,
    validate_tls_endpoint_url,
)
from campfire_sdk.bridge.cli import _build_adapter


def test_sanitizers_and_mass_mentions() -> None:
    # Filename sanitization
    assert sanitize_attachment_filename("../../etc/passwd") == "passwd"
    assert sanitize_attachment_filename("C:\\Users\\evil\\shell.exe\r\n") == "shell.exe"
    assert sanitize_attachment_filename('..hidden"name.png') == "hiddenname.png"
    assert sanitize_attachment_filename("...") == "attachment"
    assert len(sanitize_attachment_filename("a" * 200 + ".png")) <= 128
    assert sanitize_attachment_filename("a" * 200 + ".png").endswith(".png")

    # MIME sanitization
    assert sanitize_content_type("image/png; charset=utf-8") == "image/png"
    assert sanitize_content_type("image/png\r\nX-Injected: 1") == "application/octet-stream"
    assert sanitize_content_type("not-a-mime") == "application/octet-stream"

    # Mass mentions include @room
    assert neutralize_mass_mentions("ping @everyone @here @ROOM") == "ping [at]everyone [at]here [at]room"


def test_ssrf_metadata_sitelocal_idna_and_tls_endpoint() -> None:
    # Alibaba Cloud metadata & IPv6 site-local fec0::/10
    assert is_ip_disallowed_for_ssrf(ipaddress.ip_address("100.100.100.200"), allow_private=True)
    assert is_ip_disallowed_for_ssrf(ipaddress.ip_address("fec0::1"), allow_private=True)

    # IDNA punycode normalization
    assert _normalize_hostname("münchen.example") == "xn--mnchen-3ya.example"

    # TLS enforcement & credential rejection
    assert validate_tls_endpoint_url("https://matrix.example.org") == "https://matrix.example.org"
    assert validate_tls_endpoint_url("http://127.0.0.1:8008") == "http://127.0.0.1:8008"
    with pytest.raises(BridgeError):
        validate_tls_endpoint_url("http://matrix.example.org")
    with pytest.raises(BridgeError):
        validate_tls_endpoint_url("https://user:pass@matrix.example.org")
    with pytest.raises(BridgeError):
        validate_tls_endpoint_url("https://matrix.example.org/?foo=bar")


def test_download_rejects_non_identity_encoding_and_uses_raw_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "campfire_sdk.bridge.base.socket.getaddrinfo",
        lambda *_a, **_kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    seen_headers: dict[str, str] = {}

    class _RawStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"compressed-bomb"

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_headers.update(dict(request.headers))
        return httpx.Response(
            200,
            headers={"Content-Encoding": "gzip"},
            stream=_RawStream(),
        )

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            with pytest.raises(BridgeError, match="Content-Encoding"):
                await download_external_attachment(
                    "https://example.com/file.bin",
                    client=client,
                    max_bytes=1024,
                )

    asyncio.run(_run())
    assert seen_headers.get("accept-encoding") == "identity"


def test_config_strict_bools_secrets_creds_and_case_insensitive_rooms(tmp_path: Path) -> None:
    # Reject plaintext secret keys
    for key in ("secret", "token", "sig_priv_b64", "kem_priv_b64", "private_key"):
        cfg_file = tmp_path / f"{key}.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "campfire_url": "https://cf.example.org",
                    "network": "irc",
                    "mappings": [{"campfire_channel_id": "ch1", "external_room_id": "#room"}],
                    key: "super-secret-value",
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="secret"):
            load_bridge_config(cfg_file)

    # Reject string "false" for boolean field
    bad_bool = tmp_path / "bad_bool.json"
    bad_bool.write_text(
        json.dumps(
            {
                "campfire_url": "https://cf.example.org",
                "network": "irc",
                "allow_private_attachment_urls": "false",
                "mappings": [{"campfire_channel_id": "ch1", "external_room_id": "#room"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="boolean"):
        load_bridge_config(bad_bool)

    # Reject embedded creds without echoing them
    with pytest.raises(ValueError) as exc_info:
        BridgeConfig(
            campfire_url="https://alice:hunter2@cf.example.org",
            network="matrix",
            mappings=(ChannelBridgeMapping("ch1", "!abc:example.org"),),
        )
    assert "hunter2" not in str(exc_info.value)

    # Reject case-duplicate IRC room mappings
    with pytest.raises(ValueError, match="Duplicate"):
        BridgeConfig(
            campfire_url="https://cf.example.org",
            network="irc",
            mappings=(
                ChannelBridgeMapping("ch1", "#Lobby"),
                ChannelBridgeMapping("ch2", "#lobby"),
            ),
        )

    # Strict boolean check in CLI _build_adapter
    cfg = BridgeConfig(
        campfire_url="https://cf.example.org",
        network="irc",
        mappings=(ChannelBridgeMapping("ch1", "#lobby"),),
        adapter_options={"host": "127.0.0.1", "use_tls": "false"},
    )
    with pytest.raises(BridgeError, match="boolean"):
        _build_adapter(cfg)


def test_matrix_adapter_hardening() -> None:
    with pytest.raises(BridgeError):
        MatrixBridgeAdapter("http://matrix.example.org")

    adapter = MatrixBridgeAdapter("https://matrix.example.org")
    assert adapter.mxc_to_download_url("mxc://../evil/id") is None
    assert adapter.mxc_to_download_url("mxc://matrix.org/..") is None
    assert adapter.mxc_to_download_url("mxc://matrix.org/abc_123") is not None

    async def _bad_room() -> None:
        with pytest.raises(BridgeError):
            await adapter.send_to_external("../admin:matrix.org", "alice", "hi")

    asyncio.run(_bad_room())

    sent_payloads: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            sent_payloads.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"event_id": "$evt1"})
        return httpx.Response(404)

    async def _send_ok() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            a = MatrixBridgeAdapter("https://matrix.example.org", http_client=client)
            await a.send_to_external("!room:matrix.org", "@room alice", "hello")

    asyncio.run(_send_ok())
    assert sent_payloads[0]["m.mentions"] == {}
    assert "[at]room" in sent_payloads[0]["body"]


def test_discord_adapter_hardening() -> None:
    with pytest.raises(BridgeError):
        DiscordBridgeAdapter("tok", api_base_url="http://discord.com/api/v10")
    with pytest.raises(BridgeError):
        DiscordBridgeAdapter("tok", gateway_url="ws://gateway.discord.gg/?v=10&encoding=json")

    sent: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"id": "123456789012345678"})

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            d = DiscordBridgeAdapter("tok", http_client=client)
            await d.send_to_external("123456789012345678", "*@everyone*", "hi")

    asyncio.run(_run())
    assert "[at]everyone" in sent[0]["content"]
    assert "\\*" in sent[0]["content"]


def test_irc_adapter_hardening() -> None:
    with pytest.raises(BridgeError):
        IrcBridgeAdapter("irc.libera.chat", use_tls=False)
    with pytest.raises(ValueError):
        IrcBridgeAdapter("127.0.0.1", use_tls=False, channels=["notachannel"])
    with pytest.raises(ValueError):
        IrcBridgeAdapter("127.0.0.1", use_tls=False, nick="bad nick")
    with pytest.raises(ValueError):
        IrcBridgeAdapter("127.0.0.1", use_tls=False, channels=["0"])

    irc = IrcBridgeAdapter("irc.example.org", use_tls=True, channels=["#test"])
    lines = irc.format_privmsg_lines("#test", "@room\x01bob", "A" * 5000)
    assert len(lines) <= 8
    for line in lines:
        assert len(line.encode("utf-8")) <= 510
        assert "\x01" not in line
        assert "@room" not in line


def test_xmpp_adapter_hardening_and_incremental_stream() -> None:
    with pytest.raises(BridgeError):
        XmppBridgeAdapter("xmpp.example.org", use_tls=False)

    xmpp = XmppBridgeAdapter("xmpp.example.org", use_tls=True, room_jids=["room@conf.example.org"])

    # Outbound OOB rejects javascript: URLs and caps attachments
    atts = [ExternalAttachment(filename=f"f{i}.png", url="javascript:alert(1)") for i in range(3)]
    atts.extend(
        ExternalAttachment(filename=f"ok{i}.png", url=f"https://example.com/ok{i}.png")
        for i in range(MAX_ATTACHMENTS_PER_MESSAGE + 4)
    )
    stanza = xmpp.build_muc_message_stanza("room@conf.example.org", "@room bob", "hi", attachments=atts)
    assert "javascript:" not in stanza
    assert stanza.count("<url>") == MAX_ATTACHMENTS_PER_MESSAGE
    assert "@room" not in stanza

    # Incremental UTF-8 multi-byte chunk splitting + non-message stanza discarded
    payload = (
        "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'>"
        "<presence from='room@conf.example.org/alice'/>"
        "<message type='groupchat' id='m1' from='room@conf.example.org/alice'>"
        "<body>Hello café 🔥</body>"
        "</message>"
        "</stream:stream>"
    ).encode("utf-8")

    received: list[ExternalMessage] = []

    async def _feed_and_listen() -> None:
        reader = asyncio.StreamReader()

        # Feed 7 bytes at a time to force splits inside UTF-8 multibyte chars.
        async def _writer() -> None:
            for i in range(0, len(payload), 7):
                reader.feed_data(payload[i : i + 7])
                await asyncio.sleep(0)
            reader.feed_eof()

        xmpp._reader = reader
        task = asyncio.create_task(_writer())
        await xmpp.listen(lambda m: _collect(m))
        await task

    async def _collect(m: ExternalMessage) -> None:
        received.append(m)

    asyncio.run(_feed_and_listen())
    assert len(received) == 1
    assert received[0].body == "Hello café 🔥"
    assert received[0].external_message_id == "m1"
