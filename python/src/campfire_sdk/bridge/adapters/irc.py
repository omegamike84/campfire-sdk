"""RFC 1459 / IRCv3 TLS bridge adapter with strict CRLF/NUL injection prevention."""

from __future__ import annotations

import asyncio
import contextlib
import re
import ssl
from collections.abc import Sequence

from campfire_sdk.bridge.base import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    BridgeAdapter,
    BridgeError,
    MessageCallback,
    neutralize_mass_mentions,
    sanitize_bridge_text,
)
from campfire_sdk.bridge.types import ExternalAttachment, ExternalMessage
from campfire_sdk.models import BridgeNetwork

IRC_MAX_LINE_BYTES = 510  # 512 bytes minus trailing CRLF
_PREFIX_RE = re.compile(
    r"^(?:@(?P<tags>\S+)\s+)?(?::(?P<prefix>\S+)\s+)?(?P<cmd>[A-Za-z0-9]+)(?:\s+(?P<rest>.*))?$"
)


def _assert_no_irc_injection(value: str, field_name: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"IRC {field_name} must not contain CR, LF, or NUL bytes")
    return value


class IrcBridgeAdapter(BridgeAdapter):
    """Bridges Campfire channels to IRC channels over TLS asyncio streams."""

    network: BridgeNetwork = "irc"

    def __init__(
        self,
        host: str,
        port: int = 6697,
        *,
        nick: str = "campfire-bridge",
        username: str = "campfire",
        realname: str = "Campfire Bridge",
        password: str | None = None,
        channels: Sequence[str] = (),
        use_tls: bool = True,
        dedup_max_size: int = 2048,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        allow_private_attachment_urls: bool = False,
    ) -> None:
        super().__init__(
            dedup_max_size=dedup_max_size,
            max_attachment_bytes=max_attachment_bytes,
            allow_private_attachment_urls=allow_private_attachment_urls,
        )
        _assert_no_irc_injection(host, "host")
        _assert_no_irc_injection(nick, "nick")
        _assert_no_irc_injection(username, "username")
        _assert_no_irc_injection(realname, "realname")
        if password is not None:
            _assert_no_irc_injection(password, "password")
        if not host.strip():
            raise BridgeError("IRC host must be non-empty")
        if not (1 <= int(port) <= 65535):
            raise BridgeError(f"Invalid IRC port: {port}")
        self.host = host.strip()
        self.port = int(port)
        self.nick = nick.strip()
        self.username = username.strip()
        self.realname = realname.strip()
        self._password = password
        self._channels = [
            _assert_no_irc_injection(c.strip(), "channel") for c in channels if c.strip()
        ]
        self.use_tls = bool(use_tls)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    async def start(self) -> None:
        ssl_ctx = ssl.create_default_context() if self.use_tls else None
        self._reader, self._writer = await asyncio.open_connection(
            self.host,
            self.port,
            ssl=ssl_ctx,
            limit=8192,
        )
        if self._password:
            await self.send_raw_line(f"PASS {self._password}")
        await self.send_raw_line(f"NICK {self.nick}")
        await self.send_raw_line(f"USER {self.username} 0 * :{self.realname}")
        for chan in self._channels:
            await self.send_raw_line(f"JOIN {chan}")

    async def stop(self) -> None:
        if self._writer is not None:
            with contextlib.suppress(OSError, ValueError):
                await self.send_raw_line("QUIT :Campfire bridge shutting down")
            self._writer.close()
            with contextlib.suppress(OSError):
                await self._writer.wait_closed()
            self._writer = None
        self._reader = None

    async def send_raw_line(self, line: str) -> None:
        """Write a single RFC 1459 line, rejecting CR/LF/NUL injection."""
        _assert_no_irc_injection(line, "line")
        encoded = line.encode("utf-8")
        if len(encoded) > IRC_MAX_LINE_BYTES:
            raise ValueError(f"IRC line exceeds {IRC_MAX_LINE_BYTES} UTF-8 bytes")
        if self._writer is None:
            raise BridgeError("IRC connection is not started")
        self._writer.write(encoded + b"\r\n")
        await self._writer.drain()

    def parse_irc_line(self, raw_line: str) -> ExternalMessage | None:
        """Parse an IRC/IRCv3 ``PRIVMSG`` line into a normalized ``ExternalMessage``."""
        line = raw_line.rstrip("\r\n")
        if not line or "\x00" in line:
            return None
        match = _PREFIX_RE.match(line)
        if not match:
            return None
        cmd = match.group("cmd").upper()
        if cmd != "PRIVMSG":
            return None

        tags_raw = match.group("tags") or ""
        tags: dict[str, str] = {}
        if tags_raw:
            for item in tags_raw.split(";"):
                if "=" in item:
                    k, v = item.split("=", 1)
                    tags[k] = v

        prefix = match.group("prefix") or ""
        nick = prefix.split("!", 1)[0].strip()
        if not nick or nick.lower() == self.nick.lower():
            return None

        rest = match.group("rest") or ""
        if " :" in rest:
            target, text = rest.split(" :", 1)
        else:
            parts = rest.split(" ", 1)
            if len(parts) != 2:
                return None
            target, text = parts
        target = target.strip()
        if not target:
            return None
        if self._channels and target.lower() not in {c.lower() for c in self._channels}:
            return None

        msg_id = sanitize_bridge_text(tags.get("msgid", ""), max_chars=128) or None
        if msg_id and not self.deduplicator.mark_seen(f"irc:msgid:{msg_id}"):
            return None

        # Handle CTCP ACTION safely
        if text.startswith("\x01ACTION ") and text.endswith("\x01"):
            text = f"* {text[8:-1]}"
        clean_body = text.replace("\x00", "")
        if not clean_body.strip():
            return None

        handle = sanitize_bridge_text(nick, max_chars=128)
        display_name = sanitize_bridge_text(nick, max_chars=64)
        return ExternalMessage(
            network="irc",
            external_room_id=target,
            external_handle=handle,
            display_name=display_name,
            body=clean_body,
            external_message_id=msg_id,
            is_bot_echo=False,
        )

    def format_privmsg_lines(
        self,
        target: str,
        sender_display: str,
        body: str,
    ) -> list[str]:
        """Sanitize and chunk *body* into safe RFC 1459 ``PRIVMSG`` lines."""
        _assert_no_irc_injection(target, "target")
        clean_target = target.strip()
        if not clean_target:
            raise ValueError("IRC target must be non-empty")
        clean_sender = sanitize_bridge_text(sender_display, max_chars=64) or "Campfire"
        prefix = f"PRIVMSG {clean_target} :<{clean_sender}> "
        prefix_bytes = len(prefix.encode("utf-8"))
        max_chunk_bytes = max(32, IRC_MAX_LINE_BYTES - prefix_bytes)

        cleaned = neutralize_mass_mentions(body.replace("\x00", "").replace("\r", "\n"))
        raw_lines = [seg.strip() for seg in cleaned.split("\n") if seg.strip()]
        out: list[str] = []
        for seg in raw_lines:
            current = ""
            current_bytes = 0
            for ch in seg:
                ch_bytes = len(ch.encode("utf-8"))
                if current and current_bytes + ch_bytes > max_chunk_bytes:
                    out.append(prefix + current)
                    current = ch
                    current_bytes = ch_bytes
                else:
                    current += ch
                    current_bytes += ch_bytes
            if current:
                out.append(prefix + current)
        return out

    async def listen(
        self,
        on_message: MessageCallback,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        if self._reader is None:
            raise BridgeError("IRC connection is not started")
        while stop_event is None or not stop_event.is_set():
            raw_bytes = await self._reader.readline()
            if not raw_bytes:
                break
            line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
            if line.startswith("PING "):
                token = line[5:].replace("\r", "").replace("\n", "").replace("\x00", "")
                await self.send_raw_line(f"PONG {token}")
                continue
            msg = self.parse_irc_line(line)
            if msg is not None:
                await on_message(msg)

    async def send_to_external(
        self,
        room_id: str,
        sender_display: str,
        body: str,
        *,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str | None:
        lines = self.format_privmsg_lines(room_id, sender_display, body)
        for line in lines:
            await self.send_raw_line(line)
        for att in attachments:
            note = f"[attachment: {sanitize_bridge_text(att.filename, max_chars=128)}]"
            for line in self.format_privmsg_lines(room_id, sender_display, note):
                await self.send_raw_line(line)
        return None
