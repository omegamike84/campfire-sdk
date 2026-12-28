"""Phase 10 Wave 5 tests: bridged_author anti-spoofing, adapters, BridgeRunner E2EE relay, CLI."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    BridgeBadge,
    BridgedAuthor,
    CampfireClient,
    Channel,
    build_text_envelope,
    crypto,
    parse_message_envelope,
    resolve_bridged_author,
)
from campfire_sdk.bridge import (
    BoundedEchoDeduplicator,
    BridgeAdapter,
    BridgeConfig,
    BridgeError,
    BridgeRunner,
    ChannelBridgeMapping,
    DiscordBridgeAdapter,
    ExternalAttachment,
    ExternalMessage,
    IrcBridgeAdapter,
    MatrixBridgeAdapter,
    XmppBridgeAdapter,
    format_bridged_body,
    load_bridge_config,
    validate_external_url,
)
from campfire_sdk.cli import main as cli_main


def _make_keypair_bundle(
    device_id: str,
) -> tuple[crypto.HybridSigKeypair, crypto.HybridKemKeypair, dict[str, Any]]:
    sig_kp = crypto.sig_keygen()
    kem_kp = crypto.kem_keygen()
    self_sig = crypto.sign_device_self_sig(
        sig_kp.private_key, device_id, sig_kp.public_key, kem_kp.public_key
    )
    fp = crypto.sig_fingerprint_sha384(sig_kp.public_key).hex()
    key_row = {
        "device_id": device_id,
        "ik_sig_pub": crypto.b64_encode(sig_kp.public_key),
        "dk_kem_pub": crypto.b64_encode(kem_kp.public_key),
        "device_self_sig": crypto.b64_encode(self_sig),
        "fingerprint_sha384": fp,
        "is_bot": True,
    }
    return sig_kp, kem_kp, key_row


class _FakeAdapter(BridgeAdapter):
    def __init__(self, network: str = "matrix") -> None:
        super().__init__(allow_private_attachment_urls=True)
        self.network = network  # type: ignore[assignment]
        self.sent: list[dict[str, Any]] = []

    async def listen(self, on_message, *, stop_event=None) -> None:  # type: ignore[no-untyped-def]
        if stop_event:
            await stop_event.wait()

    async def send_to_external(
        self,
        room_id: str,
        sender_display: str,
        body: str,
        *,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str | None:
        self.sent.append(
            {
                "room_id": room_id,
                "sender_display": sender_display,
                "body": body,
                "attachments": list(attachments),
            }
        )
        return f"ext-{len(self.sent)}"


# ---------------------------------------------------------------------------
# BridgedAuthor Validation & Full Anti-Spoofing Matrix
# ---------------------------------------------------------------------------


def test_bridged_author_sanitization_and_envelope_roundtrip() -> None:
    ba = BridgedAuthor(
        external_network="matrix",
        external_handle="  @alice\x00:matrix.org\n  ",
        display_name="  Alice\x07 (Matrix)\r\n ",
        external_message_id=" $evt\x1f123 ",
    )
    assert ba.external_handle == "@alice:matrix.org"
    assert ba.display_name == "Alice (Matrix)"
    assert ba.external_message_id == "$evt123"

    env = build_text_envelope("Hello from Matrix!", bridged_author=ba, attachments=[])
    raw = env.to_bytes()
    obj = json.loads(raw.decode("utf-8"))
    assert obj["v"] == 1
    assert obj["kind"] == "text"
    assert obj["bridged_author"] == {
        "external_network": "matrix",
        "external_handle": "@alice:matrix.org",
        "display_name": "Alice (Matrix)",
        "external_message_id": "$evt123",
    }
    assert obj["attachments"] == []

    parsed = parse_message_envelope(raw)
    assert parsed.bridged_author == ba

    # Bounds enforcement
    with pytest.raises(ValueError):
        BridgedAuthor(external_network="invalid", external_handle="a", display_name="b")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        BridgedAuthor(external_network="irc", external_handle="x" * 129, display_name="b")
    with pytest.raises(ValueError):
        BridgedAuthor(external_network="irc", external_handle="alice", display_name="x" * 65)
    with pytest.raises(ValueError):
        BridgedAuthor(
            external_network="irc",
            external_handle="alice",
            display_name="Alice",
            external_message_id="m" * 129,
        )
    with pytest.raises(ValueError):
        BridgedAuthor(external_network="irc", external_handle="\x00\x01", display_name="Alice")


def test_resolve_bridged_author_anti_spoofing_matrix() -> None:
    bot_matrix = str(uuid.uuid4())
    bot_xmpp = str(uuid.uuid4())
    bot_discord = str(uuid.uuid4())
    bot_irc = str(uuid.uuid4())
    other_human = str(uuid.uuid4())
    other_bot = str(uuid.uuid4())

    badges = (
        BridgeBadge(bot_matrix, "mx_bridge", "Matrix Bridge", "matrix", "Matrix"),
        BridgeBadge(bot_xmpp, "xm_bridge", "XMPP Bridge", "xmpp", "XMPP"),
        BridgeBadge(bot_discord, "dc_bridge", "Discord Bridge", "discord", "Discord"),
        BridgeBadge(bot_irc, "irc_bridge", "IRC Bridge", "irc", "IRC"),
    )
    known = ("alice@campfire.example", "bob@peer.example")
    home = "campfire.example"

    # Valid for all 4 networks
    assert (
        resolve_bridged_author(
            bot_matrix.upper(),
            {
                "external_network": "matrix",
                "external_handle": "@carol:matrix.org",
                "display_name": "Carol (Matrix)",
                "external_message_id": "$event123",
            },
            active_bridges=badges,
            known_campfire_handles=known,
            local_home_domain=home,
        )
        is not None
    )
    assert (
        resolve_bridged_author(
            bot_xmpp,
            {
                "external_network": "xmpp",
                "external_handle": "carol@jabber.org/Laptop",
                "display_name": "Carol",
            },
            active_bridges=badges,
            known_campfire_handles=known,
            local_home_domain=home,
        )
        is not None
    )
    assert (
        resolve_bridged_author(
            bot_discord,
            {
                "external_network": "discord",
                "external_handle": "carol_dc",
                "display_name": "Carol",
            },
            active_bridges=badges,
            known_campfire_handles=known,
            local_home_domain=home,
        )
        is not None
    )
    assert (
        resolve_bridged_author(
            bot_irc,
            {
                "external_network": "irc",
                "external_handle": "carol",
                "display_name": "Carol",
            },
            active_bridges=badges,
            known_campfire_handles=known,
            local_home_domain=home,
        )
        is not None
    )

    # Human rejected
    assert (
        resolve_bridged_author(
            other_human,
            {
                "external_network": "matrix",
                "external_handle": "@carol:matrix.org",
                "display_name": "Carol",
            },
            active_bridges=badges,
        )
        is None
    )
    # Non-bridge bot rejected
    assert (
        resolve_bridged_author(
            other_bot,
            {"external_network": "irc", "external_handle": "carol", "display_name": "Carol"},
            active_bridges=badges,
        )
        is None
    )
    # Network mismatch rejected
    assert (
        resolve_bridged_author(
            bot_matrix,
            {"external_network": "discord", "external_handle": "carol", "display_name": "Carol"},
            active_bridges=badges,
        )
        is None
    )
    # Malformed Matrix handle rejected
    assert (
        resolve_bridged_author(
            bot_matrix,
            {
                "external_network": "matrix",
                "external_handle": "alice@matrix.org",
                "display_name": "Alice",
            },
            active_bridges=badges,
        )
        is None
    )
    # Malformed XMPP JID rejected
    assert (
        resolve_bridged_author(
            bot_xmpp,
            {
                "external_network": "xmpp",
                "external_handle": "@alice:jabber.org",
                "display_name": "Alice",
            },
            active_bridges=badges,
        )
        is None
    )
    # Spoofed local home domain via Matrix :home_domain
    assert (
        resolve_bridged_author(
            bot_matrix,
            {
                "external_network": "matrix",
                "external_handle": "@eve:campfire.example",
                "display_name": "Eve",
            },
            active_bridges=badges,
            local_home_domain=home,
        )
        is None
    )
    # Spoofed local home domain via XMPP @home_domain/resource
    assert (
        resolve_bridged_author(
            bot_xmpp,
            {
                "external_network": "xmpp",
                "external_handle": "eve@campfire.example/phone",
                "display_name": "Eve",
            },
            active_bridges=badges,
            local_home_domain=home,
        )
        is None
    )
    # Spoofed known federated handle via Matrix equivalent (bob:peer.example -> bob@peer.example)
    assert (
        resolve_bridged_author(
            bot_matrix,
            {
                "external_network": "matrix",
                "external_handle": "@bob:peer.example",
                "display_name": "Real Bob",
            },
            active_bridges=badges,
            known_campfire_handles=known,
        )
        is None
    )
    # Spoofed known federated handle via XMPP bare JID
    assert (
        resolve_bridged_author(
            bot_xmpp,
            {
                "external_network": "xmpp",
                "external_handle": "bob@peer.example/desktop",
                "display_name": "Real Bob",
            },
            active_bridges=badges,
            known_campfire_handles=known,
        )
        is None
    )
    # Spoofed known handle inside display_name
    assert (
        resolve_bridged_author(
            bot_irc,
            {
                "external_network": "irc",
                "external_handle": "randomnick",
                "display_name": "@alice@campfire.example",
            },
            active_bridges=badges,
            known_campfire_handles=known,
        )
        is None
    )


def test_channel_from_dict_parses_active_bridges() -> None:
    bot_id = str(uuid.uuid4())
    ch = Channel.from_dict(
        {
            "id": str(uuid.uuid4()),
            "name": "general",
            "type": "text",
            "position": 0,
            "is_private": False,
            "current_key_epoch": 1,
            "active_bridges": [
                {
                    "bot_user_id": bot_id,
                    "username": "mx_bridge",
                    "display_name": "Matrix",
                    "network": "matrix",
                    "network_label": "Matrix",
                },
                {"bot_user_id": "bad", "network": "unknown_net"},
            ],
        }
    )
    assert len(ch.active_bridges) == 1
    assert ch.active_bridges[0].bot_user_id == bot_id
    assert ch.active_bridges[0].network == "matrix"


# ---------------------------------------------------------------------------
# Base helpers: SSRF guard, mention neutralization, LRU dedup
# ---------------------------------------------------------------------------


def test_base_helpers_ssrf_and_sanitization() -> None:
    assert format_bridged_body("hi @everyone and @HERE!\x00") == "hi [at]everyone and [at]here!"
    assert len(format_bridged_body("a" * 5000)) == 4000

    dedup = BoundedEchoDeduplicator(max_size=2)
    assert dedup.mark_seen("a") is True
    assert dedup.mark_seen("b") is True
    assert dedup.mark_seen("a") is False  # refreshes "a"
    assert dedup.mark_seen("c") is True  # evicts "b"
    assert dedup.is_seen("b") is False
    assert dedup.is_seen("a") is True

    with pytest.raises(BridgeError):
        validate_external_url("http://127.0.0.1:8000/secret")
    with pytest.raises(BridgeError):
        validate_external_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(BridgeError):
        validate_external_url("http://10.0.0.5/file.png")
    with pytest.raises(BridgeError):
        validate_external_url("file:///etc/passwd")
    assert validate_external_url("http://127.0.0.1:8000/x", allow_private=True) == "http://127.0.0.1:8000/x"


# ---------------------------------------------------------------------------
# Adapters: Matrix, XMPP, Discord, IRC
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_matrix_adapter_sync_send_and_appservice_auth() -> None:
    sent_requests: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sync"):
            return httpx.Response(
                200,
                json={
                    "next_batch": "s42",
                    "rooms": {
                        "join": {
                            "!room:matrix.org": {
                                "timeline": {
                                    "events": [
                                        {
                                            "type": "m.room.message",
                                            "event_id": "$e1",
                                            "sender": "@bridge:matrix.org",
                                            "content": {"msgtype": "m.text", "body": "self echo"},
                                        },
                                        {
                                            "type": "m.room.message",
                                            "event_id": "$e2",
                                            "sender": "@carol:matrix.org",
                                            "content": {"msgtype": "m.text", "body": "hello sync"},
                                        },
                                    ]
                                }
                            }
                        }
                    },
                },
            )
        if "/send/m.room.message/" in request.url.path:
            sent_requests.append((request.method, request.url.path, json.loads(request.content)))
            return httpx.Response(200, json={"event_id": "$sent1"})
        if request.url.path.endswith("/upload"):
            sent_requests.append((request.method, request.url.path, request.content))
            return httpx.Response(200, json={"content_uri": "mxc://matrix.org/abc123"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapter = MatrixBridgeAdapter(
            "https://matrix.org",
            access_token="mx-tok",
            hs_token="super-secret-hs-token",
            bot_user_id="@bridge:matrix.org",
            room_ids=["!room:matrix.org"],
            http_client=http,
        )
        msgs = await adapter.sync_once()
        assert len(msgs) == 1
        assert msgs[0].external_handle == "@carol:matrix.org"
        assert msgs[0].body == "hello sync"

        ev_id = await adapter.send_to_external(
            "!room:matrix.org",
            "Alice",
            "Hi from Campfire",
            attachments=[
                ExternalAttachment(filename="hi.txt", content_type="text/plain", data=b"ok")
            ],
        )
        assert ev_id == "$sent1"
        assert any("/upload" in p for _, p, _ in sent_requests)

        # AppService auth verification (constant-time)
        received: list[ExternalMessage] = []

        async def on_msg(m: ExternalMessage) -> None:
            received.append(m)

        with pytest.raises(PermissionError):
            await adapter.handle_appservice_transaction(
                "txn1", {"events": []}, provided_hs_token="wrong-token", on_message=on_msg
            )

        count = await adapter.handle_appservice_transaction(
            "txn1",
            {
                "events": [
                    {
                        "type": "m.room.message",
                        "room_id": "!room:matrix.org",
                        "event_id": "$e3",
                        "sender": "@dave:matrix.org",
                        "content": {
                            "msgtype": "m.image",
                            "body": "camp.png",
                            "url": "mxc://matrix.org/img99",
                            "info": {"mimetype": "image/png", "size": 4},
                        },
                    }
                ]
            },
            provided_hs_token="super-secret-hs-token",
            on_message=on_msg,
        )
        assert count == 1
        assert received[0].external_handle == "@dave:matrix.org"
        assert received[0].attachments[0].url == "https://matrix.org/_matrix/media/v3/download/matrix.org/img99"

        # Duplicate txn_id ignored
        dup = await adapter.handle_appservice_transaction(
            "txn1", {"events": []}, provided_hs_token="super-secret-hs-token", on_message=on_msg
        )
        assert dup == 0


def test_xmpp_adapter_muc_parse_build_and_xxe_rejection() -> None:
    adapter = XmppBridgeAdapter(
        "xmpp.example.org",
        component_jid="bridge.xmpp.example.org",
        nick="campfire-bridge",
        room_jids=["fire@conference.xmpp.example.org"],
    )
    msg = adapter.parse_muc_message_stanza(
        "<message type='groupchat' from='fire@conference.xmpp.example.org/carol' id='m1'>"
        "<body>Hello XMPP!</body>"
        "<x xmlns='jabber:x:oob'><url>https://files.example.org/a.png</url><desc>a.png</desc></x>"
        "</message>"
    )
    assert msg is not None
    assert msg.external_handle == "fire@conference.xmpp.example.org/carol"
    assert msg.display_name == "carol"
    assert msg.body == "Hello XMPP!"
    assert msg.attachments[0].url == "https://files.example.org/a.png"

    # Self echo ignored
    assert (
        adapter.parse_muc_message_stanza(
            "<message type='groupchat' "
            "from='fire@conference.xmpp.example.org/campfire-bridge' id='m2'>"
            "<body>echo</body></message>"
        )
        is None
    )

    # Built stanza escapes XML cleanly
    out_xml = adapter.build_muc_message_stanza(
        "fire@conference.xmpp.example.org",
        "Alice",
        "a < b & c > d",
        stanza_id="out1",
        attachments=[ExternalAttachment(filename="doc.pdf", url="https://files.example.org/doc.pdf")],
    )
    assert "&lt; b &amp; c &gt;" in out_xml
    assert "jabber:x:oob" in out_xml

    # XXE / billion-laughs rejected BEFORE parsing
    with pytest.raises(BridgeError, match="DOCTYPE|ENTITY"):
        adapter.parse_muc_message_stanza(
            "<?xml version='1.0'?>"
            "<!DOCTYPE lolz [<!ENTITY lol 'lol'>]>"
            "<message from='fire@conference.xmpp.example.org/eve'><body>&lol;</body></message>"
        )
    with pytest.raises(BridgeError, match="DOCTYPE|ENTITY"):
        adapter.parse_muc_message_stanza(
            "<!entity xxe SYSTEM 'file:///etc/passwd'><message/>"
        )


@pytest.mark.asyncio
async def test_discord_adapter_parse_loop_filter_and_send() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "999"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapter = DiscordBridgeAdapter(
            "disc-token",
            bot_user_id="111",
            channel_ids=["222"],
            http_client=http,
        )
        # Self ignored
        assert (
            adapter.parse_gateway_dispatch(
                "MESSAGE_CREATE",
                {
                    "id": "1",
                    "channel_id": "222",
                    "author": {"id": "111", "username": "me"},
                    "content": "x",
                },
            )
            is None
        )
        # Other bot ignored
        assert (
            adapter.parse_gateway_dispatch(
                "MESSAGE_CREATE",
                {
                    "id": "2",
                    "channel_id": "222",
                    "author": {"id": "333", "username": "b", "bot": True},
                    "content": "x",
                },
            )
            is None
        )
        # Valid user message with attachment
        msg = adapter.parse_gateway_dispatch(
            "MESSAGE_CREATE",
            {
                "id": "3",
                "channel_id": "222",
                "author": {"id": "444", "username": "carol", "global_name": "Carol"},
                "content": "hi from discord",
                "attachments": [
                    {
                        "filename": "pic.png",
                        "content_type": "image/png",
                        "url": "https://cdn.example/pic.png",
                        "size": 12,
                    }
                ],
            },
        )
        assert msg is not None
        assert msg.external_handle == "carol"
        assert msg.attachments[0].filename == "pic.png"

        sent_id = await adapter.send_to_external("123456789012345678", "Alice", "hello @everyone")
        assert sent_id == "999"
        assert captured[0]["allowed_mentions"] == {"parse": []}
        assert "[at]everyone" in captured[0]["content"]


def test_irc_adapter_parse_chunking_and_injection_rejection() -> None:
    adapter = IrcBridgeAdapter("irc.libera.chat", 6697, nick="campfire", channels=["#fire"])
    msg = adapter.parse_irc_line("@msgid=abc123 :carol!carol@host PRIVMSG #fire :hello IRC")
    assert msg is not None
    assert msg.external_handle == "carol"
    assert msg.external_message_id == "abc123"
    assert msg.body == "hello IRC"

    # Self echo ignored
    assert adapter.parse_irc_line(":campfire!c@h PRIVMSG #fire :echo") is None

    # Duplicate msgid ignored
    assert adapter.parse_irc_line("@msgid=abc123 :carol!carol@host PRIVMSG #fire :dup") is None

    # Multiline chunking obeys RFC 1459 510-byte cap
    lines = adapter.format_privmsg_lines("#fire", "Alice", "line1\n" + "x" * 900)
    assert len(lines) >= 3
    assert all(len(line.encode("utf-8")) <= 510 for line in lines)

    # Strict CRLF/NUL injection prevention
    with pytest.raises(ValueError, match="CR, LF, or NUL"):
        adapter.format_privmsg_lines("#fire\r\nQUIT", "Alice", "hi")
    with pytest.raises(ValueError, match="CR, LF, or NUL"):
        IrcBridgeAdapter("irc.libera.chat", nick="bot\nJOIN #evil")
    with pytest.raises(ValueError, match="CR, LF, or NUL"):
        asyncio.run(adapter.send_raw_line("PRIVMSG #fire :hi\r\nOPER x y"))


# ---------------------------------------------------------------------------
# End-to-End BridgeRunner Bidirectional Relay + Revocation Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("network", "room_id", "ext_handle"),
    [
        ("matrix", "!fire:matrix.org", "@carol:matrix.org"),
        ("xmpp", "fire@conference.xmpp.org", "carol@xmpp.org/laptop"),
    ],
)
async def test_bridge_runner_bidirectional_e2ee_and_revocation(
    network: str,
    room_id: str,
    ext_handle: str,
) -> None:
    bot_uid = str(uuid.uuid4())
    bot_dev = str(uuid.uuid4())
    alice_uid = str(uuid.uuid4())
    alice_dev = str(uuid.uuid4())
    channel_id = str(uuid.uuid4())
    cek = os.urandom(32)

    bot_sig, bot_kem, bot_key_row = _make_keypair_bundle(bot_dev)
    alice_sig, _alice_kem, alice_key_row = _make_keypair_bundle(alice_dev)
    bot_key_row["user_id"] = bot_uid
    bot_key_row["username"] = "bridge_bot"
    alice_key_row["user_id"] = alice_uid
    alice_key_row["username"] = "alice"
    alice_key_row["is_bot"] = False

    posted_messages: list[dict[str, Any]] = []
    uploaded_blobs: dict[str, bytes] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/users/me":
            return httpx.Response(
                200,
                json={
                    "id": bot_uid,
                    "username": "bridge_bot",
                    "display_name": "Bridge Bot",
                    "is_bot": True,
                },
            )
        if path == "/api/v1/channels":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": channel_id,
                        "name": "fire",
                        "type": "text",
                        "position": 0,
                        "is_private": False,
                        "current_key_epoch": 1,
                        "active_bridges": [
                            {
                                "bot_user_id": bot_uid,
                                "username": "bridge_bot",
                                "display_name": "Bridge Bot",
                                "network": network,
                                "network_label": network.capitalize(),
                            }
                        ],
                    }
                ],
            )
        if path == f"/api/v1/channels/{channel_id}/keys":
            return httpx.Response(200, json=[bot_key_row, alice_key_row])
        if path == f"/api/v1/channels/{channel_id}/envelopes":
            return httpx.Response(200, json=[])
        if path == f"/api/v1/channels/{channel_id}/attachments" and request.method == "POST":
            att_id = request.headers.get("X-Attachment-Id") or str(uuid.uuid4())
            uploaded_blobs[att_id] = request.content
            return httpx.Response(200, json={"attachment_id": att_id})
        if path.startswith("/api/v1/attachments/") and request.method == "GET":
            att_id = path.rsplit("/", 1)[-1]
            return httpx.Response(200, content=uploaded_blobs[att_id])
        if path == f"/api/v1/channels/{channel_id}/messages" and request.method == "POST":
            raw_json = json.loads(request.content)
            posted_messages.append(raw_json)
            return httpx.Response(200, json={"id": raw_json["id"]})
        return httpx.Response(404)

    config = BridgeConfig(
        campfire_url="http://127.0.0.1:8000",
        network=network,  # type: ignore[arg-type]
        mappings=(ChannelBridgeMapping(channel_id, room_id),),
        known_campfire_handles=("alice@campfire.example",),
        local_home_domain="campfire.example",
        allow_private_attachment_urls=True,
    )
    adapter = _FakeAdapter(network=network)

    async with CampfireClient(
        "http://127.0.0.1:8000",
        bot_token="bot-secret",
        sig_keypair=bot_sig,
        kem_keypair=bot_kem,
        device_id=bot_dev,
        user_id=bot_uid,
        transport=httpx.MockTransport(handler),
    ) as client:
        client.set_channel_cek(channel_id, 1, cek)
        runner = BridgeRunner(client, adapter, config)
        runner.register_user_display_name(alice_uid, "Alice")

        activated = await runner.verify_bot_and_channels(unwrap_ceks=False)
        assert activated == [channel_id]

        # External -> Campfire (text + attachment)
        secret_body = "Secret external message @everyone!"
        secret_file = b"super-secret-attachment-bytes"
        ext_msg = ExternalMessage(
            network=network,  # type: ignore[arg-type]
            external_room_id=room_id,
            external_handle=ext_handle,
            display_name="Carol",
            body=secret_body,
            external_message_id="ext-msg-1",
            attachments=(
                ExternalAttachment(
                    filename="secret.txt", content_type="text/plain", data=secret_file
                ),
            ),
        )
        res = await runner.relay_external_to_campfire(ext_msg)
        assert res is not None
        assert len(posted_messages) == 1
        wire = posted_messages[0]
        # Zero plaintext sent to server!
        wire_str = json.dumps(wire)
        assert "Secret external message" not in wire_str
        assert ext_handle not in wire_str
        assert "secret.txt" not in wire_str
        assert secret_file not in next(iter(uploaded_blobs.values()))

        # Loop prevention: duplicate external_message_id dropped
        assert await runner.relay_external_to_campfire(ext_msg) is None
        assert len(posted_messages) == 1

        # Decrypt and verify bridged_author + attachment roundtrip
        wire_row = {
            **wire,
            "channel_id": channel_id,
            "author_id": bot_uid,
        }
        badge = BridgeBadge(bot_uid, "bridge_bot", "Bridge Bot", network, network.capitalize())  # type: ignore[arg-type]
        dec = await client.decrypt_message_payload(
            wire_row,
            active_bridges=(badge,),
            known_campfire_handles=("alice@campfire.example",),
            local_home_domain="campfire.example",
        )
        assert dec.signature_valid is True
        assert dec.envelope.body == "Secret external message [at]everyone!"
        assert dec.bridged_author is not None
        assert dec.bridged_author.external_handle == ext_handle
        assert dec.envelope.attachments is not None
        att_meta = dec.envelope.attachments[0]
        att_plain = crypto.decrypt_attachment_blob(
            ciphertext=uploaded_blobs[att_meta["attachment_id"]],
            channel_id=channel_id,
            attachment_id=att_meta["attachment_id"],
            file_key=crypto.b64_decode(att_meta["file_key_b64"]),
            nonce=crypto.b64_decode(att_meta["nonce_b64"]),
            expected_sha384=att_meta["sha384"],
        )
        assert att_plain == secret_file

        # Campfire -> External (with E2EE attachment!)
        cf_msg_id = str(uuid.uuid4())
        cf_att_id = str(uuid.uuid4())
        cf_att_plain = b"campfire-to-external-file"
        enc_cf_att = crypto.encrypt_attachment_blob(
            plaintext=cf_att_plain,
            channel_id=channel_id,
            attachment_id=cf_att_id,
        )
        uploaded_blobs[cf_att_id] = enc_cf_att.ciphertext
        cf_env = build_text_envelope(
            "Hello back from Campfire!",
            attachments=[
                {
                    "attachment_id": cf_att_id,
                    "filename": "reply.bin",
                    "content_type": "application/octet-stream",
                    "file_key_b64": crypto.b64_encode(enc_cf_att.file_key),
                    "nonce_b64": crypto.b64_encode(enc_cf_att.nonce),
                    "sha384": enc_cf_att.sha384,
                }
            ],
        )
        enc_cf_msg = crypto.encrypt_message(
            cek=cek,
            channel_id=channel_id,
            obj_uuid=cf_msg_id,
            author_id=alice_uid,
            epoch=1,
            plaintext=cf_env.to_bytes(),
        )
        cf_sig = crypto.sign_message(
            alice_sig.private_key, enc_cf_msg.aad, enc_cf_msg.nonce, enc_cf_msg.ciphertext
        )
        await runner.relay_campfire_event(
            {
                "type": "message_created",
                "payload": {
                    "id": cf_msg_id,
                    "channel_id": channel_id,
                    "author_id": alice_uid,
                    "sender_device_id": alice_dev,
                    "epoch": 1,
                    "nonce": crypto.b64_encode(enc_cf_msg.nonce),
                    "ciphertext": crypto.b64_encode(enc_cf_msg.ciphertext),
                    "sender_sig": crypto.b64_encode(cf_sig),
                },
            }
        )
        assert len(adapter.sent) == 1
        assert adapter.sent[0]["sender_display"] == "Alice"
        assert adapter.sent[0]["body"] == "Hello back from Campfire!"
        assert adapter.sent[0]["attachments"][0].data == cf_att_plain

        # Immediate CEK eviction & stop relay on cek_rotation_required(reason="bot_removed")
        revoked = runner.handle_control_event(
            {
                "type": "cek_rotation_required",
                "payload": {
                    "channel_id": channel_id,
                    "reason": "bot_removed",
                    "excluded_user_id": bot_uid,
                },
            }
        )
        assert revoked is True
        assert client.get_channel_cek(channel_id, 1) is None
        assert channel_id.lower() not in runner.active_channels
        assert (
            await runner.relay_external_to_campfire(
                ExternalMessage(
                    network=network,  # type: ignore[arg-type]
                    external_room_id=room_id,
                    external_handle=ext_handle,
                    display_name="Carol",
                    body="should NOT relay after removal",
                    external_message_id="ext-msg-after-remove",
                )
            )
            is None
        )


@pytest.mark.asyncio
async def test_bridge_runner_rejects_ungranted_channel() -> None:
    bot_uid = str(uuid.uuid4())
    granted_ch = str(uuid.uuid4())
    ungranted_ch = str(uuid.uuid4())

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/users/me":
            return httpx.Response(200, json={"id": bot_uid, "username": "b", "is_bot": True})
        if request.url.path == "/api/v1/channels":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": granted_ch,
                        "name": "ok",
                        "type": "text",
                        "position": 0,
                        "is_private": False,
                        "current_key_epoch": 1,
                    }
                ],
            )
        return httpx.Response(404)

    config = BridgeConfig(
        campfire_url="http://127.0.0.1:8000",
        network="irc",
        mappings=(ChannelBridgeMapping(ungranted_ch, "#secret"),),
    )
    async with CampfireClient(
        "http://127.0.0.1:8000",
        bot_token="tok",
        transport=httpx.MockTransport(handler),
    ) as client:
        runner = BridgeRunner(client, _FakeAdapter("irc"), config)
        with pytest.raises(BridgeError, match="not granted"):
            await runner.verify_bot_and_channels(unwrap_ceks=False)


# ---------------------------------------------------------------------------
# Config & CLI validation
# ---------------------------------------------------------------------------


def test_bridge_config_and_cli_validate_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "bridge.json"
    cfg_path.write_text(
        json.dumps(
            {
                "campfire_url": "https://camp.example.org",
                "network": "matrix",
                "mappings": [
                    {
                        "campfire_channel_id": str(uuid.uuid4()),
                        "external_room_id": "!fire:matrix.org",
                    }
                ],
                "adapter_options": {"homeserver_url": "https://matrix.org"},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_bridge_config(cfg_path)
    assert cfg.network == "matrix"

    rc = cli_main(["bridge-run", "--config", str(cfg_path), "--validate-only"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
    assert out["network"] == "matrix"
    assert out["mapping_count"] == 1

    # Plaintext secrets in config JSON rejected
    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "campfire_url": "https://camp.example.org",
                "network": "matrix",
                "bot_token": "should-never-be-in-json",
                "mappings": [
                    {"campfire_channel_id": str(uuid.uuid4()), "external_room_id": "!a:b"}
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Refusing plaintext secret"):
        load_bridge_config(bad_cfg)
