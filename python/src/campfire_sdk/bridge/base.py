"""Base adapter interface, sanitizers, echo deduplicator, and SSRF-safe fetcher."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from urllib.parse import urljoin, urlsplit

import httpx

from campfire_sdk.bridge.types import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    ExternalAttachment,
    ExternalMessage,
)
from campfire_sdk.models import BridgeNetwork

MAX_BRIDGE_BODY_CHARS = 4000
MAX_SSRF_REDIRECTS = 3

_SINGLELINE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTILINE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MASS_MENTION_EVERYONE_RE = re.compile(r"(?<!\w)@everyone\b", re.IGNORECASE)
_MASS_MENTION_HERE_RE = re.compile(r"(?<!\w)@here\b", re.IGNORECASE)


class BridgeError(RuntimeError):
    """Raised on bridge configuration, protocol, or security invariant failures."""


def sanitize_bridge_text(
    text: str,
    *,
    preserve_newlines: bool = False,
    max_chars: int | None = None,
) -> str:
    """Strip ASCII control chars and trim text."""
    pattern = _MULTILINE_CTRL_RE if preserve_newlines else _SINGLELINE_CTRL_RE
    cleaned = pattern.sub("", text).strip()
    if max_chars is not None and len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    return cleaned


def neutralize_mass_mentions(text: str) -> str:
    """Defang ``@everyone`` and ``@here`` pings across bridged networks."""
    out = _MASS_MENTION_EVERYONE_RE.sub("[at]everyone", text)
    return _MASS_MENTION_HERE_RE.sub("[at]here", out)


def format_bridged_body(text: str, *, max_chars: int = MAX_BRIDGE_BODY_CHARS) -> str:
    """Sanitize control chars, neutralize mass mentions, and enforce body cap."""
    cleaned = _MULTILINE_CTRL_RE.sub("", text).strip()
    cleaned = neutralize_mass_mentions(cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    return cleaned


class BoundedEchoDeduplicator:
    """Bounded LRU deduplicator preventing echo loops between Campfire and external rooms."""

    def __init__(self, max_size: int = 2048) -> None:
        if max_size < 1:
            raise ValueError("max_size must be >= 1")
        self._max_size = max_size
        self._seen: OrderedDict[str, None] = OrderedDict()

    def is_seen(self, key: str) -> bool:
        if key in self._seen:
            self._seen.move_to_end(key)
            return True
        return False

    def mark_seen(self, key: str) -> bool:
        """Record *key* and return ``True`` if newly seen, ``False`` if duplicate."""
        if not key:
            return True
        if key in self._seen:
            self._seen.move_to_end(key)
            return False
        self._seen[key] = None
        while len(self._seen) > self._max_size:
            self._seen.popitem(last=False)
        return True

    def clear(self) -> None:
        self._seen.clear()

    def __len__(self) -> int:
        return len(self._seen)


def is_ip_disallowed_for_ssrf(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return ``True`` for private, loopback, link-local, metadata, or reserved IPs."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_external_url(url: str, *, allow_private: bool = False) -> str:
    """Validate URL scheme and reject private/loopback/link-local/metadata destinations."""
    if not isinstance(url, str) or not url.strip():
        raise BridgeError("Attachment URL must be non-empty")
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise BridgeError(f"Rejected unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise BridgeError("Rejected URL containing embedded credentials")
    host = parsed.hostname
    if not host:
        raise BridgeError("Attachment URL missing hostname")

    if allow_private:
        return cleaned

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        if is_ip_disallowed_for_ssrf(literal):
            raise BridgeError(f"Rejected disallowed IP address for attachment download: {host}")
        return cleaned

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise BridgeError(f"Failed to resolve attachment host {host!r}: {exc}") from exc

    if not infos:
        raise BridgeError(f"No IP addresses resolved for attachment host {host!r}")

    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise BridgeError(f"Invalid resolved IP {ip_str!r}") from exc
        if is_ip_disallowed_for_ssrf(addr):
            raise BridgeError(
                f"Rejected attachment host {host!r} resolving to disallowed IP {ip_str}"
            )
    return cleaned


async def download_external_attachment(
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    max_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
    allow_private: bool = False,
    headers: Mapping[str, str] | None = None,
    timeout: float = 15.0,
) -> bytes:
    """SSRF-safe bounded attachment downloader (streams chunks and checks redirects)."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)
    current_url = url
    try:
        for _ in range(MAX_SSRF_REDIRECTS + 1):
            validated = validate_external_url(current_url, allow_private=allow_private)
            async with http.stream(
                "GET",
                validated,
                headers=dict(headers) if headers else None,
                follow_redirects=False,
            ) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location")
                    if not location:
                        raise BridgeError("Redirect response missing Location header")
                    current_url = urljoin(validated, location)
                    continue
                resp.raise_for_status()
                content_len = resp.headers.get("Content-Length")
                if content_len is not None:
                    try:
                        if int(content_len) > max_bytes:
                            raise BridgeError(
                                f"Attachment Content-Length {content_len} exceeds {max_bytes}"
                            )
                    except ValueError:
                        pass
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise BridgeError(f"Attachment download exceeded {max_bytes} bytes")
                    chunks.append(chunk)
                return b"".join(chunks)
        raise BridgeError("Too many redirects while downloading attachment")
    finally:
        if owns_client:
            await http.aclose()


MessageCallback = Callable[[ExternalMessage], Awaitable[None]]


class BridgeAdapter(ABC):
    """Abstract transport adapter for a single external chat network."""

    network: BridgeNetwork

    def __init__(
        self,
        *,
        dedup_max_size: int = 2048,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        allow_private_attachment_urls: bool = False,
    ) -> None:
        self.deduplicator = BoundedEchoDeduplicator(max_size=dedup_max_size)
        self.max_attachment_bytes = max_attachment_bytes
        self.allow_private_attachment_urls = allow_private_attachment_urls

    async def start(self) -> None:  # noqa: B027
        """Optional lifecycle hook called before ``listen``."""

    async def stop(self) -> None:  # noqa: B027
        """Optional lifecycle hook called during shutdown."""

    @abstractmethod
    async def listen(
        self,
        on_message: MessageCallback,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        """Consume external events and invoke *on_message* for each normalized message."""

    @abstractmethod
    async def send_to_external(
        self,
        room_id: str,
        sender_display: str,
        body: str,
        *,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str | None:
        """Send a Campfire message into the external room and return its external ID."""

    async def download_attachment(
        self,
        attachment: ExternalAttachment,
        *,
        max_bytes: int | None = None,
    ) -> bytes | None:
        """Return attachment bytes either inline or via SSRF-safe HTTP download."""
        limit = max_bytes if max_bytes is not None else self.max_attachment_bytes
        if attachment.data is not None:
            if len(attachment.data) > limit:
                raise BridgeError(f"Inline attachment exceeds {limit} bytes")
            return attachment.data
        if attachment.url:
            return await download_external_attachment(
                attachment.url,
                max_bytes=limit,
                allow_private=self.allow_private_attachment_urls,
            )
        return None
