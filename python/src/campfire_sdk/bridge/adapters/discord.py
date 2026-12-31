"""Discord Gateway v10 & REST v10 bridge adapter (zero extra deps)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
import websockets

from campfire_sdk.bridge.base import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_PER_MESSAGE,
    BridgeAdapter,
    BridgeError,
    MessageCallback,
    format_bridged_body,
    neutralize_mass_mentions,
    sanitize_attachment_filename,
    sanitize_bridge_text,
    sanitize_content_type,
    validate_tls_endpoint_url,
)
from campfire_sdk.bridge.types import ExternalAttachment, ExternalMessage
from campfire_sdk.models import BridgeNetwork

DEFAULT_DISCORD_API_BASE = "https://discord.com/api/v10"
DEFAULT_DISCORD_GATEWAY_URL = "wss://gateway.discord.gg/?v=10&encoding=json"
DISCORD_MAX_CONTENT_LEN = 2000
DISCORD_INTENTS_GUILD_MESSAGES = (1 << 9) | (1 << 15)  # GUILD_MESSAGES | MESSAGE_CONTENT
_DISCORD_SNOWFLAKE_RE = re.compile(r"^[0-9]{15,22}$")
_DISCORD_MD_ESCAPE_RE = re.compile(r"([\\*_~`|>]|\|\|)")


def _escape_discord_markdown(text: str) -> str:
    return _DISCORD_MD_ESCAPE_RE.sub(lambda m: "\\" + m.group(0), text)


class DiscordBridgeAdapter(BridgeAdapter):
    """Bridges Campfire channels to Discord channels via Gateway v10 + REST v10."""

    network: BridgeNetwork = "discord"

    def __init__(
        self,
        bot_token: str | None = None,
        *,
        bot_user_id: str | None = None,
        channel_ids: Sequence[str] = (),
        api_base_url: str = DEFAULT_DISCORD_API_BASE,
        gateway_url: str = DEFAULT_DISCORD_GATEWAY_URL,
        intents: int = DISCORD_INTENTS_GUILD_MESSAGES,
        ignore_bots: bool = True,
        http_client: httpx.AsyncClient | None = None,
        dedup_max_size: int = 2048,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        allow_private_attachment_urls: bool = False,
    ) -> None:
        super().__init__(
            dedup_max_size=dedup_max_size,
            max_attachment_bytes=max_attachment_bytes,
            allow_private_attachment_urls=allow_private_attachment_urls,
        )
        self._bot_token = bot_token.strip() if bot_token else None
        self.bot_user_id = bot_user_id.strip() if bot_user_id else None
        self._channel_ids = {c.strip() for c in channel_ids if c.strip()}
        self.api_base_url = validate_tls_endpoint_url(
            api_base_url,
            allowed_tls_schemes=("https",),
            allowed_loopback_schemes=("https", "http"),
            label="Discord api_base_url",
        )
        # Gateway URL may carry ?v=10&encoding=json; validate scheme/host/credentials directly.
        from urllib.parse import urlsplit as _urlsplit

        gw_stripped = gateway_url.strip()
        gw_parsed = _urlsplit(gw_stripped)
        if gw_parsed.username is not None or gw_parsed.password is not None or "@" in gw_parsed.netloc:
            raise BridgeError("Rejected Discord gateway_url containing embedded credentials")
        gw_base = f"{gw_parsed.scheme}://{gw_parsed.netloc}{gw_parsed.path or '/'}"
        validate_tls_endpoint_url(
            gw_base,
            allowed_tls_schemes=("wss",),
            allowed_loopback_schemes=("wss", "ws"),
            label="Discord gateway_url",
        )
        self.gateway_url = gw_stripped
        self.intents = int(intents)
        self.ignore_bots = bool(ignore_bots)
        self._http = http_client
        self._owns_http = http_client is None
        self._seq: int | None = None

    def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=20.0,
                follow_redirects=False,
                trust_env=False,
            )
        return self._http

    def _auth_headers(self) -> dict[str, str]:
        if not self._bot_token:
            return {}
        return {"Authorization": f"Bot {self._bot_token}"}

    async def stop(self) -> None:
        if self._owns_http and self._http is not None:
            await self._http.aclose()
            self._http = None

    def parse_gateway_dispatch(
        self,
        event_type: str,
        data: Mapping[str, Any],
    ) -> ExternalMessage | None:
        """Parse a Discord Gateway v10 ``MESSAGE_CREATE`` dispatch payload."""
        if event_type != "MESSAGE_CREATE":
            return None
        channel_id = str(data.get("channel_id") or "").strip()
        if not channel_id:
            return None
        if self._channel_ids and channel_id not in self._channel_ids:
            return None

        msg_id = str(data.get("id") or "").strip() or None
        if msg_id and not self.deduplicator.mark_seen(f"discord:msg:{msg_id}"):
            return None

        if data.get("webhook_id"):
            return None
        author = data.get("author")
        if not isinstance(author, Mapping):
            return None
        author_id = str(author.get("id") or "").strip()
        if self.bot_user_id and author_id == self.bot_user_id:
            return None
        if self.ignore_bots and bool(author.get("bot", False)):
            return None

        username = str(author.get("username") or "").strip()
        global_name = str(author.get("global_name") or "").strip()
        if not username and not author_id:
            return None
        handle = sanitize_bridge_text(username or author_id, max_chars=128)
        display_name = sanitize_bridge_text(global_name or username or "Discord User", max_chars=64)
        content = str(data.get("content") or "")

        attachments: list[ExternalAttachment] = []
        raw_atts = data.get("attachments")
        if isinstance(raw_atts, list):
            for att in raw_atts[:MAX_ATTACHMENTS_PER_MESSAGE]:
                if not isinstance(att, Mapping):
                    continue
                url = att.get("url")
                filename = sanitize_attachment_filename(
                    att.get("filename") if isinstance(att.get("filename"), str) else None,
                    fallback="attachment",
                )
                ctype = sanitize_content_type(
                    att.get("content_type") if isinstance(att.get("content_type"), str) else None
                )
                raw_size = att.get("size")
                size_bytes = int(raw_size) if isinstance(raw_size, int) and raw_size >= 0 else None
                if isinstance(url, str) and url.strip():
                    attachments.append(
                        ExternalAttachment(
                            filename=filename,
                            content_type=ctype,
                            url=url.strip(),
                            size_bytes=size_bytes,
                        )
                    )

        if not content.strip() and not attachments:
            return None

        return ExternalMessage(
            network="discord",
            external_room_id=channel_id,
            external_handle=handle,
            display_name=display_name,
            body=content,
            external_message_id=msg_id,
            attachments=tuple(attachments),
            is_bot_echo=False,
        )

    async def listen(
        self,
        on_message: MessageCallback,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        if not self._bot_token:
            raise BridgeError("Discord bot_token is required to connect to Gateway v10")
        async with websockets.connect(self.gateway_url, max_size=2 * 1024 * 1024) as ws:
            try:
                hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=15.0))
            except (json.JSONDecodeError, UnicodeDecodeError, TypeError, TimeoutError) as exc:
                raise BridgeError(f"Invalid Discord Gateway HELLO frame: {exc}") from exc
            if not isinstance(hello, Mapping):
                raise BridgeError("Invalid Discord Gateway HELLO frame: expected object")
            hello_d = hello.get("d")
            raw_interval = hello_d.get("heartbeat_interval", 41_250) if isinstance(hello_d, Mapping) else 41_250
            if isinstance(raw_interval, bool) or not isinstance(raw_interval, (int, float)):
                raise BridgeError("Invalid Discord Gateway heartbeat_interval")
            interval_ms = max(1000, int(raw_interval))
            identify = {
                "op": 2,
                "d": {
                    "token": self._bot_token,
                    "intents": self.intents,
                    "properties": {
                        "os": "linux",
                        "browser": "campfire-bridge",
                        "device": "campfire-bridge",
                    },
                },
            }
            await ws.send(json.dumps(identify))

            async def _heartbeat() -> None:
                while stop_event is None or not stop_event.is_set():
                    await asyncio.sleep(max(1.0, interval_ms / 1000.0))
                    await ws.send(json.dumps({"op": 1, "d": self._seq}))

            hb_task = asyncio.create_task(_heartbeat())
            try:
                while stop_event is None or not stop_event.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
                    except TimeoutError:
                        continue
                    try:
                        frame = json.loads(raw)
                    except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
                        continue
                    if not isinstance(frame, Mapping):
                        continue
                    if isinstance(frame.get("s"), int) and not isinstance(frame.get("s"), bool):
                        self._seq = frame["s"]
                    op = frame.get("op")
                    if op == 0:
                        t = frame.get("t")
                        d = frame.get("d")
                        if t == "READY" and isinstance(d, Mapping):
                            user = d.get("user")
                            if isinstance(user, Mapping) and isinstance(user.get("id"), str):
                                self.bot_user_id = user["id"]
                        elif isinstance(t, str) and isinstance(d, Mapping):
                            msg = self.parse_gateway_dispatch(t, d)
                            if msg is not None:
                                await on_message(msg)
            finally:
                hb_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await hb_task

    async def send_to_external(
        self,
        room_id: str,
        sender_display: str,
        body: str,
        *,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str | None:
        raw_sender = neutralize_mass_mentions(
            sanitize_bridge_text(sender_display, max_chars=64) or "Campfire"
        )
        clean_sender = _escape_discord_markdown(raw_sender)
        clean_body = format_bridged_body(body, max_chars=DISCORD_MAX_CONTENT_LEN - 80)
        content = f"**<{clean_sender}>** {clean_body}".strip() if clean_body else ""
        if len(content) > DISCORD_MAX_CONTENT_LEN:
            content = content[:DISCORD_MAX_CONTENT_LEN]

        if not isinstance(room_id, str) or not _DISCORD_SNOWFLAKE_RE.fullmatch(room_id):
            raise BridgeError(f"Invalid Discord room_id snowflake: {room_id!r}")
        url = f"{self.api_base_url}/channels/{room_id}/messages"
        payload: dict[str, Any] = {
            "content": content,
            "allowed_mentions": {"parse": []},
        }

        inline_files = [a for a in attachments if a.data is not None]
        if inline_files:
            files_arg: dict[str, tuple[str, bytes, str]] = {}
            for idx, att in enumerate(inline_files[:MAX_ATTACHMENTS_PER_MESSAGE]):
                assert att.data is not None
                if len(att.data) > self.max_attachment_bytes:
                    raise BridgeError(f"Discord attachment exceeds {self.max_attachment_bytes} B")
                files_arg[f"files[{idx}]"] = (
                    sanitize_attachment_filename(att.filename, fallback=f"file_{idx}"),
                    att.data,
                    sanitize_content_type(att.content_type),
                )
            resp = await self._client().post(
                url,
                headers=self._auth_headers(),
                data={"payload_json": json.dumps(payload)},
                files=files_arg,
            )
        else:
            resp = await self._client().post(
                url,
                headers=self._auth_headers(),
                json=payload,
            )
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, Mapping) and isinstance(data.get("id"), str):
            return data["id"]
        return None
