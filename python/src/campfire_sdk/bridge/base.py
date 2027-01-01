"""Base adapter interface, sanitizers, echo deduplicator, and SSRF-safe fetcher."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from campfire_sdk.bridge.types import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    ExternalAttachment,
    ExternalMessage,
)
from campfire_sdk.models import BridgeNetwork

MAX_BRIDGE_BODY_CHARS = 4000
MAX_SSRF_REDIRECTS = 3
MAX_ATTACHMENTS_PER_MESSAGE = 10

_SINGLELINE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTILINE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MASS_MENTION_EVERYONE_RE = re.compile(r"(?<!\w)@everyone\b", re.IGNORECASE)
_MASS_MENTION_HERE_RE = re.compile(r"(?<!\w)@here\b", re.IGNORECASE)
_MASS_MENTION_ROOM_RE = re.compile(r"(?<!\w)@room\b", re.IGNORECASE)
_RFC9110_MIME_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_LOOPBACK_ENDPOINT_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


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


def sanitize_attachment_filename(
    name: str | None,
    fallback: str = "attachment",
    max_chars: int = 128,
) -> str:
    """Sanitize untrusted attachment filenames against path/control/header injection."""
    if not isinstance(name, str):
        return fallback
    cleaned = _SINGLELINE_CTRL_RE.sub("", name).strip()
    if not cleaned:
        return fallback
    # Split on both POSIX and Windows separators and take the last non-empty segment.
    parts = [p for p in re.split(r"[/\\]+", cleaned) if p]
    if not parts:
        return fallback
    leaf = parts[-1].replace('"', "").replace("'", "").strip()
    while leaf.startswith("."):
        leaf = leaf[1:]
    if _WIN_DRIVE_RE.match(leaf):
        leaf = leaf[2:].lstrip(".")
    leaf = leaf.strip()
    if not leaf or leaf in (".", ".."):
        return fallback
    if len(leaf) > max_chars:
        if "." in leaf and not leaf.endswith("."):
            stem, ext = leaf.rsplit(".", 1)
            ext_part = f".{ext}" if len(ext) <= 12 else ""
            keep = max(1, max_chars - len(ext_part))
            leaf = stem[:keep] + ext_part
        else:
            leaf = leaf[:max_chars]
    return leaf or fallback


def sanitize_content_type(content_type: str | None) -> str:
    """Validate and normalize an RFC 9110 ``type/subtype`` MIME type."""
    if not isinstance(content_type, str):
        return "application/octet-stream"
    if _SINGLELINE_CTRL_RE.search(content_type):
        return "application/octet-stream"
    base = content_type.split(";", 1)[0].strip().lower()
    if not _RFC9110_MIME_RE.fullmatch(base):
        return "application/octet-stream"
    return base


def neutralize_mass_mentions(text: str) -> str:
    """Defang ``@everyone``, ``@here``, and ``@room`` pings across bridged networks."""
    out = _MASS_MENTION_EVERYONE_RE.sub("[at]everyone", text)
    out = _MASS_MENTION_HERE_RE.sub("[at]here", out)
    return _MASS_MENTION_ROOM_RE.sub("[at]room", out)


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


_UNSPECIFIED_V4_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")
_TEREDO_NETWORK = ipaddress.ip_network("2001:0000::/32")
_SIXTOFOUR_NETWORK = ipaddress.ip_network("2002::/16")
_OBFUSCATED_IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "cookie"})


def _normalize_hostname(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        return ""
    if not cleaned.isascii():
        try:
            cleaned = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise BridgeError(f"Invalid internationalized hostname: {host!r}") from exc
    return cleaned


def validate_tls_endpoint_url(
    url: str,
    *,
    allowed_tls_schemes: tuple[str, ...] = ("https",),
    allowed_loopback_schemes: tuple[str, ...] = ("https", "http"),
    label: str = "endpoint",
) -> str:
    """Validate an external service endpoint URL, requiring TLS for non-loopback hosts."""
    if not isinstance(url, str) or not url.strip():
        raise BridgeError(f"Invalid {label} URL: must be non-empty")
    cleaned = url.strip()
    if _has_control_or_whitespace(cleaned):
        raise BridgeError(f"Rejected {label} URL containing control characters or whitespace")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise BridgeError(f"Malformed {label} URL: {exc}") from exc
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BridgeError(f"Rejected {label} URL containing embedded credentials")
    if parsed.query or parsed.fragment:
        raise BridgeError(f"Rejected {label} URL containing query or fragment")
    raw_host = parsed.hostname
    if not raw_host:
        raise BridgeError(f"Invalid {label} URL: missing hostname")
    host = _normalize_hostname(raw_host)
    scheme = parsed.scheme.lower()
    is_loopback = host in _LOOPBACK_ENDPOINT_HOSTS
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if is_loopback:
        if scheme not in allowed_loopback_schemes:
            raise BridgeError(
                f"Unsupported {label} URL scheme {parsed.scheme!r} for loopback host"
            )
    elif scheme not in allowed_tls_schemes:
        raise BridgeError(
            f"{label} URL must use {'/'.join(allowed_tls_schemes)}:// for non-loopback hosts"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise BridgeError(f"Invalid port in {label} URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise BridgeError(f"Invalid port in {label} URL")
    return cleaned.rstrip("/")


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _origin_tuple(url: str) -> tuple[str, str, int]:
    """Return normalized ``(scheme, host, port)`` origin tuple for strict comparison."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = _normalize_hostname(parsed.hostname or "")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _strip_cross_origin_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    if not headers:
        return headers
    return {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_REDIRECT_HEADERS}


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
        if addr in _NAT64_WELL_KNOWN_NETWORK:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        if addr.teredo is not None:
            return addr.teredo[1]
    return addr


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse POSIX ``inet_aton``-style obfuscated IPv4 literals (decimal, octal, hex, short)."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    if not all(_OBFUSCATED_IPV4_PART_RE.fullmatch(part) for part in parts):
        return None

    values: list[int] = []
    for part in parts:
        if part.startswith(("0x", "0X")):
            values.append(int(part, 16))
        elif len(part) > 1 and part.startswith("0"):
            values.append(int(part, 8))
        else:
            values.append(int(part, 10))

    if len(values) == 1:
        if not (0 <= values[0] <= 0xFFFFFFFF):
            return None
        packed = values[0]
    elif len(values) == 2:
        if not (0 <= values[0] <= 0xFF and 0 <= values[1] <= 0xFFFFFF):
            return None
        packed = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if not (0 <= values[0] <= 0xFF and 0 <= values[1] <= 0xFF and 0 <= values[2] <= 0xFFFF):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if not all(0 <= val <= 0xFF for val in values):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]

    return ipaddress.IPv4Address(packed)


def _parse_literal_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if "%" in host:
        raise BridgeError("Rejected attachment URL containing IPv6 zone identifier (%)")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_obfuscated_ipv4(host)


def is_ip_disallowed_for_ssrf(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool = False,
) -> bool:
    """Return ``True`` for metadata, link-local, unspecified, transition, or private IPs.

    Cloud metadata, link-local (``169.254.0.0/16``, ``fe80::/10``), unspecified
    (``0.0.0.0/8``, ``::/128``), multicast, reserved, NAT64, Teredo, and 6to4
    addresses remain blocked even when ``allow_private=True``.
    """
    if isinstance(addr, ipaddress.IPv6Address) and (
        addr in _NAT64_WELL_KNOWN_NETWORK
        or addr in _NAT64_LOCAL_USE_NETWORK
        or addr in _TEREDO_NETWORK
        or addr in _SIXTOFOUR_NETWORK
    ):
        return True

    unwrapped = _unwrap_ip(addr)
    if (
        unwrapped in _CLOUD_METADATA_IPS
        or unwrapped.is_link_local
        or (isinstance(unwrapped, ipaddress.IPv6Address) and unwrapped.is_site_local)
        or unwrapped.is_multicast
        or unwrapped.is_reserved
        or unwrapped.is_unspecified
        or (isinstance(unwrapped, ipaddress.IPv4Address) and unwrapped in _UNSPECIFIED_V4_NETWORK)
    ):
        return True

    if allow_private:
        return False

    return (
        unwrapped.is_loopback
        or (isinstance(unwrapped, ipaddress.IPv4Address) and unwrapped in _CGNAT_NETWORK)
        or unwrapped.is_private
    )


def validate_and_resolve_external_url(
    url: str,
    *,
    allow_private: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Validate URL against SSRF policy and return ``(url, pinned_ips)``.

    Callers performing outbound HTTP requests should pin TCP connections to
    ``pinned_ips`` while preserving the original hostname for ``Host`` and TLS SNI.
    """
    if not isinstance(url, str) or not url.strip():
        raise BridgeError("Attachment URL must be non-empty")
    cleaned = url.strip()
    if _has_control_or_whitespace(cleaned):
        raise BridgeError("Rejected attachment URL containing control characters or whitespace")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise BridgeError(f"Malformed attachment URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise BridgeError(f"Rejected unsupported URL scheme: {parsed.scheme!r}")
    if parsed.fragment:
        raise BridgeError("Rejected attachment URL containing fragment (#)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BridgeError("Rejected URL containing embedded credentials")
    raw_host = parsed.hostname
    if not raw_host:
        raise BridgeError("Attachment URL missing hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise BridgeError("Rejected attachment URL with invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise BridgeError("Rejected attachment URL with invalid port")
    norm_host = _normalize_hostname(raw_host)
    if not norm_host:
        raise BridgeError("Attachment URL missing hostname")
    if "%" in norm_host:
        raise BridgeError("Rejected attachment URL containing IPv6 zone identifier (%)")

    literal = _parse_literal_ip(norm_host)
    if literal is not None:
        if is_ip_disallowed_for_ssrf(literal, allow_private=allow_private):
            raise BridgeError(f"Rejected disallowed IP address for attachment download: {raw_host}")
        return cleaned, (str(_unwrap_ip(literal)),)

    lookup_port = port if port is not None else (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(norm_host, lookup_port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BridgeError(f"Failed to resolve attachment host {raw_host!r}: {exc}") from exc

    if not infos:
        raise BridgeError(f"No IP addresses resolved for attachment host {raw_host!r}")

    pinned_ips: list[str] = []
    seen_ips: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        base_ip = ip_str.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(base_ip)
        except ValueError as exc:
            raise BridgeError(f"Invalid resolved IP {ip_str!r}") from exc
        if is_ip_disallowed_for_ssrf(addr, allow_private=allow_private):
            raise BridgeError(
                f"Rejected attachment host {raw_host!r} resolving to disallowed IP {ip_str}"
            )
        canon = str(_unwrap_ip(addr))
        if canon not in seen_ips:
            seen_ips.add(canon)
            pinned_ips.append(canon)
    if not pinned_ips:
        raise BridgeError(f"No valid IP addresses resolved for attachment host {raw_host!r}")
    return cleaned, tuple(pinned_ips)


def validate_external_url(url: str, *, allow_private: bool = False) -> str:
    """Validate URL scheme and reject disallowed IP/metadata/obfuscated destinations."""
    validated, _ = validate_and_resolve_external_url(url, allow_private=allow_private)
    return validated


class _HttpCoreAsyncByteStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connects TCP strictly to pre-validated IPs to eliminate DNS-rebinding TOCTOU."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._expected_host = _normalize_hostname(expected_host)
        self._pinned_ips = pinned_ips
        self._delegate = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = _normalize_hostname(host)
        if norm_host != self._expected_host:
            raise httpcore.ConnectError(
                f"DNS-pinning guard refused unexpected host {host!r}"
            )
        if not self._pinned_ips:
            raise httpcore.ConnectError(
                f"DNS-pinning guard has no validated IP addresses for {host!r}"
            )
        last_exc: Exception | None = None
        for ip in self._pinned_ips:
            try:
                return await self._delegate.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets are forbidden by SSRF policy")

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


class _PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """httpx transport pinning connections to resolved IPs while preserving Host/SNI."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=True),
            network_backend=_PinnedAsyncNetworkBackend(expected_host, pinned_ips),
            max_connections=4,
            max_keepalive_connections=2,
            keepalive_expiry=10.0,
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,  # type: ignore[arg-type]
            extensions=request.extensions,
        )
        resp = await self._pool.handle_async_request(req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_HttpCoreAsyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


async def download_external_attachment(
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    max_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
    allow_private: bool = False,
    headers: Mapping[str, str] | None = None,
    timeout: float = 15.0,
    total_timeout: float | None = None,
) -> bytes:
    """SSRF-safe bounded attachment downloader with DNS pinning and redirect header stripping."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")
    overall_timeout = total_timeout if total_timeout is not None else max(timeout * 2.0, 30.0)
    current_url = url
    current_headers: dict[str, str] = dict(headers) if headers else {}
    current_headers["Accept-Encoding"] = "identity"
    try:
        async with asyncio.timeout(overall_timeout):
            for _ in range(MAX_SSRF_REDIRECTS + 1):
                try:
                    validated, pinned_ips = await asyncio.wait_for(
                        asyncio.to_thread(
                            validate_and_resolve_external_url,
                            current_url,
                            allow_private=allow_private,
                        ),
                        timeout=timeout,
                    )
                except TimeoutError as exc:
                    raise BridgeError("Timed out resolving attachment host") from exc
                parsed = urlsplit(validated)
                expected_host = _normalize_hostname(parsed.hostname or "")
                if client is not None:
                    http = client
                    owns_hop_client = False
                else:
                    http = httpx.AsyncClient(
                        transport=_PinnedAsyncTransport(expected_host, pinned_ips),
                        timeout=timeout,
                        follow_redirects=False,
                        trust_env=False,
                    )
                    owns_hop_client = True
                try:
                    async with http.stream(
                        "GET",
                        validated,
                        headers=current_headers,
                        follow_redirects=False,
                    ) as resp:
                        if resp.status_code in (301, 302, 303, 307, 308):
                            location = resp.headers.get("Location")
                            if not location:
                                raise BridgeError("Redirect response missing Location header")
                            next_url = urljoin(validated, location)
                            try:
                                same_origin = _origin_tuple(next_url) == _origin_tuple(validated)
                            except ValueError:
                                same_origin = False
                            if not same_origin:
                                current_headers = (
                                    _strip_cross_origin_headers(current_headers) or {}
                                )
                            current_headers["Accept-Encoding"] = "identity"
                            current_url = next_url
                            continue
                        resp.raise_for_status()
                        content_enc = (resp.headers.get("Content-Encoding") or "").strip().lower()
                        if content_enc and content_enc != "identity":
                            raise BridgeError(
                                f"Rejected non-identity Content-Encoding: {content_enc!r}"
                            )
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
                        if resp.is_stream_consumed:
                            data = resp.content
                            if len(data) > max_bytes:
                                raise BridgeError(f"Attachment download exceeded {max_bytes} bytes")
                            return data
                        async for chunk in resp.aiter_raw():
                            total += len(chunk)
                            if total > max_bytes:
                                raise BridgeError(f"Attachment download exceeded {max_bytes} bytes")
                            chunks.append(chunk)
                        return b"".join(chunks)
                finally:
                    if owns_hop_client:
                        await http.aclose()
    except TimeoutError as exc:
        raise BridgeError("Attachment download timed out") from exc
    raise BridgeError("Too many redirects while downloading attachment")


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
