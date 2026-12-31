"""RFC 1459 / IRCv3 TLS bridge adapter with strict CRLF/NUL injection prevention."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import ssl
from collections.abc import Sequence

from campfire_sdk.bridge.base import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_PER_MESSAGE,
    BridgeAdapter,
    BridgeError,
    MessageCallback,
    neutralize_mass_mentions,
    sanitize_attachment_filename,
    sanitize_bridge_text,
)
from campfire_sdk.bridge.types import ExternalAttachment, ExternalMessage
from campfire_sdk.models import BridgeNetwork

IRC_MAX_LINE_BYTES = 510  # 512 bytes minus trailing CRLF
_IRC_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_IRC_CHANNEL_PREFIXES = ("#", "&", "+", "!")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PREFIX_RE = re.compile(
    r"^(?:@(?P<tags>\S+)\s+)?(?::(?P<prefix>\S+)\s+)?(?P<cmd>[A-Za-z0-9]+)(?:\s+(?P<rest>.*))?$"
)


def _assert_no_irc_injection(value: str, field_name: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"IRC {field_name} must not contain CR, LF, or NUL bytes")
    return value


def _assert_safe_irc_token(value: str, field_name: str, *, is_channel: bool = False) -> str:
    _assert_no_irc_injection(value, field_name)
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"IRC {field_name} must be non-empty")
    if (
        any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
        or "," in cleaned
        or ":" in cleaned
    ):
        raise ValueError(f"IRC {field_name} contains forbidden separator or control characters")
    if is_channel:
        if cleaned == "0" or not cleaned.startswith(_IRC_CHANNEL_PREFIXES):
            raise ValueError(f"IRC channel {cleaned!r} must start with #, &, +, or !")
    return cleaned


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _is_loopback_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]").rstrip(".")
    if norm in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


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
        self.use_tls = bool(use_tls)
        if not self.use_tls and not _is_loopback_host(self.host):
            raise BridgeError("IRC connections to non-loopback hosts must use TLS (use_tls=True)")
        self.nick = _assert_safe_irc_token(nick, "nick")
        self.username = _assert_safe_irc_token(username, "username")
        self.realname = realname.strip()
        self._password = password
        self._channels = [
            _assert_safe_irc_token(c, "channel", is_channel=True) for c in channels if c.strip()
        ]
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
        *,
        max_lines: int = 8,
    ) -> list[str]:
        """Sanitize and chunk *body* into safe RFC 1459 ``PRIVMSG`` lines."""
        clean_target = _assert_safe_irc_token(target, "target")
        raw_sender = _IRC_CTRL_RE.sub(
            "",
            sanitize_bridge_text(neutralize_mass_mentions(sender_display), max_chars=96),
        )
        raw_sender = neutralize_mass_mentions(raw_sender)
        clean_sender = _truncate_utf8_bytes(raw_sender or "Campfire", 96)
        prefix = f"PRIVMSG {clean_target} :<{clean_sender}> "
        prefix_bytes = len(prefix.encode("utf-8"))
        max_chunk_bytes = IRC_MAX_LINE_BYTES - prefix_bytes
        if max_chunk_bytes < 32:
            raise ValueError("IRC target/sender header leaves fewer than 32 payload bytes")

        cleaned = neutralize_mass_mentions(
            _IRC_CTRL_RE.sub("", body.replace("\r", "\n"))
        )
        raw_lines = [seg.strip() for seg in cleaned.split("\n") if seg.strip()]
        out: list[str] = []
        for seg in raw_lines:
            if len(out) >= max_lines:
                break
            current = ""
            current_bytes = 0
            for ch in seg:
                ch_bytes = len(ch.encode("utf-8"))
                if current and current_bytes + ch_bytes > max_chunk_bytes:
                    out.append(prefix + current)
                    if len(out) >= max_lines:
                        current = ""
                        break
                    current = ch
                    current_bytes = ch_bytes
                else:
                    current += ch
                    current_bytes += ch_bytes
            if current and len(out) < max_lines:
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
            try:
                raw_bytes = await asyncio.wait_for(self._reader.readline(), timeout=5.0)
            except TimeoutError:
                continue
            except ValueError:
                # Overlong line exceeded StreamReader limit; drain until newline.
                while True:
                    chunk = await self._reader.read(4096)
                    if not chunk or b"\n" in chunk:
                        break
                continue
            if not raw_bytes:
                break
            line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
            if line.startswith("PING "):
                raw_token = line[5:].replace("\r", "").replace("\n", "")
                token = _truncate_utf8_bytes(_IRC_CTRL_RE.sub("", raw_token), 500)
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
        for att in attachments[:MAX_ATTACHMENTS_PER_MESSAGE]:
            note = f"[attachment: {sanitize_attachment_filename(att.filename, fallback='attachment')}]"
            for line in self.format_privmsg_lines(room_id, sender_display, note):
                await self.send_raw_line(line)
        return None
