"""Async REST & WebSocket client for Campfire (zero-knowledge, PQ-hybrid)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import math
import os
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit
from uuid import uuid4

import httpx
import websockets

from campfire_sdk import crypto
from campfire_sdk._phase17_wave1 import _Phase17Wave1Mixin
from campfire_sdk.models import (
    MAX_TABLE_SLICES_PER_BATCH,
    VALID_ACTIVITY_VISIBILITIES,
    VALID_BARD_SOURCE_KINDS,
    VALID_BARD_TRANSPORT_ACTIONS,
    VALID_COWATCH_HANDOFF_ACTIONS,
    VALID_COWATCH_TRANSPORT_ACTIONS,
    VALID_FEDERATION_ACCESS_VALUES,
    VALID_POSTURES,
    VALID_PRESENCE_STATES,
    VALID_PUSH_TRANSPORTS,
    VALID_REACHABILITY_TIERS,
    VALID_TABLE_ENVELOPE_KINDS,
    VALID_TABLE_SEAT_ACTIONS,
    VALID_TRACE_KINDS,
    ActivityStatus,
    ActivityVisibility,
    AvatarPreset,
    AvatarResult,
    BardSourceKind,
    BardState,
    BardTransportAction,
    BoothKeyEnvelope,
    BoothState,
    BridgeBadge,
    BridgedAuthor,
    CekEnvelope,
    Channel,
    ChannelTracesResponse,
    CommandSpec,
    ContactCard,
    CoWatchHandoffAction,
    CoWatchState,
    CoWatchTransportAction,
    CustomEmoji,
    DecryptedMessage,
    DeviceKey,
    DirectoryCardEntry,
    DirectoryResponse,
    DmCallAcceptResult,
    DmCallActionResult,
    DmCallJoinResult,
    DmCallState,
    DmCallType,
    DmParticipant,
    DmThread,
    Embed,
    FederatedCallJoinInfo,
    FederationAccess,
    FederationPeer,
    FriendEntry,
    GuestChannelEnterResponse,
    GuestChannelLeaveResponse,
    GuestChannelSummary,
    GuestExchangeResponse,
    GuestPassportResponse,
    HearthSpark,
    HearthStatus,
    HearthTrace,
    IceServerConfig,
    MediaSyncSnapshot,
    MessageEnvelope,
    MessageHistoryPage,
    NexusDirectoryResponse,
    NexusEdge,
    NotificationPreferences,
    PartyState,
    PartyWhisperEnvelope,
    PortalBinding,
    PresencePosture,
    PresenceStatus,
    PushSubscription,
    PushTransport,
    ReachabilityTier,
    ReadState,
    ServerCard,
    ServerInfo,
    TableEnvelopeKind,
    TablePrivateSlice,
    TableSeatAction,
    TableSession,
    TableSliceEnvelopeItem,
    TableStateEnvelope,
    ToyEvent,
    TraceKind,
    UndecryptableMessageEntry,
    UploadTableSlicesResponse,
    UserDirectoryEntry,
    UserDirectoryPage,
    UserPublic,
    VerifiedServerCard,
    VisitKeyEnvelope,
    WellKnownServerInfo,
    _validate_activity_app_id,
    _validate_portal_id,
    _validate_table_id,
    _validate_table_max_seats,
    _validate_table_seat_index,
    _validate_table_sha384,
    build_embed_envelope,
    build_text_envelope,
    build_toy_event_envelope,
    parse_message_envelope,
    resolve_archived_origin,
    resolve_bridged_author,
)

logger = logging.getLogger("campfire_sdk.client")

_FORBIDDEN_WS_QUERY_PARAMS = frozenset({"token", "access_token", "jwt", "auth"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_LEGACY_SERVER_PIN_KEY = "server:identity"

CEK_ENVELOPE_UPLOAD_BATCH_SIZE = 200
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB (2_097_152 bytes)
MAX_CHANNEL_KEYS_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB for large PQ key directories
MAX_ATTACHMENT_DOWNLOAD_BYTES = 60 * 1024 * 1024  # 60 MiB cap for encrypted attachments
MAX_ATTACHMENT_PREVIEW_BYTES = 4 * 1024 * 1024  # 4 MiB cap for encrypted previews
MAX_TRACE_BLOB_BYTES = 8 * 1024 * 1024  # 8 MiB cap for encrypted Hearth Trace blobs
MAX_WS_FRAME_BYTES = 256 * 1024  # 256 KiB (262_144 bytes)
MAX_RETRY_AFTER_SECONDS = 30.0
RETRY_BACKOFF_BASE_SECONDS = 0.5
UPLOAD_MAX_RETRIES = 4
DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE = 4096
DEFAULT_MAX_CEK_CACHE_SIZE = 2048
DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE = 2048

_GLOBAL_CEK_ROTATION_REASONS = frozenset(
    {"device_revoked", "ban", "member_deleted", "identity_reset"}
)
_UNSET: Any = object()


def _validate_positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer >= 1, got {value!r}")
    return value


def _norm_opt_str(value: Any) -> str:
    if isinstance(value, str):
        return value.strip().lower()
    return ""


def _parse_retry_after_seconds(header_value: str | None, attempt: int) -> float:
    """Honor numeric Retry-After header (capped), else exponential backoff."""
    if header_value is not None:
        raw = header_value.strip()
        if raw:
            try:
                parsed = float(raw)
            except ValueError:
                parsed = math.nan
            if math.isfinite(parsed) and parsed >= 0.0:
                return min(MAX_RETRY_AFTER_SECONDS, parsed)
    return min(MAX_RETRY_AFTER_SECONDS, RETRY_BACKOFF_BASE_SECONDS * (2**attempt))


def _normalize_server_pin_key(base_url: str | None) -> str:
    if base_url is None:
        return _LEGACY_SERVER_PIN_KEY
    cleaned = base_url.strip().rstrip("/").lower()
    if not cleaned:
        return _LEGACY_SERVER_PIN_KEY
    return f"server:{cleaned}"


async def _stream_request_capped(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    content: bytes | None = None,
    params: Mapping[str, Any] | None = None,
    max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
) -> httpx.Response:
    """Perform an HTTP request with a hard streaming response-body byte cap."""
    async with client.stream(
        method,
        url,
        json=json_body,
        content=content,
        params=params,
        headers=headers,
    ) as resp:
        raw_len = resp.headers.get("content-length")
        if raw_len is not None:
            try:
                declared = int(raw_len.strip())
            except ValueError:
                declared = -1
            if declared > max_bytes:
                raise CampfireClientError(
                    f"HTTP response exceeds maximum allowed size of {max_bytes} bytes"
                )
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise CampfireClientError(
                    f"HTTP response exceeds maximum allowed size of {max_bytes} bytes"
                )
            chunks.append(chunk)
        body = b"".join(chunks)
        cleaned_headers = [
            (k, v)
            for k, v in resp.headers.multi_items()
            if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")
        ]
        return httpx.Response(
            status_code=resp.status_code,
            headers=cleaned_headers,
            content=body,
            request=resp.request,
        )


class CampfireClientError(Exception):
    """Base client error (never embeds secrets or plaintext messages)."""


class MfaRequiredError(CampfireClientError):
    """Raised when ``POST /api/v1/auth/login`` requires a TOTP or backup MFA code."""

    mfa_required: bool = True
    status_code: int = 401


class TofuKeyMismatchError(CampfireClientError):
    """Raised when a peer device's identity key changes or fails self-signature check."""


class MissingChannelKeyError(CampfireClientError):
    """Raised when no CEK is cached for a requested (channel_id, epoch)."""


def redact_secret(value: str) -> str:
    """Redact tokens/keys for safe diagnostic formatting."""
    if not value:
        return ""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


@dataclass(frozen=True, slots=True)
class BotKeyBundle:
    """Persistent PQ-hybrid keypair bundle for a Campfire bot."""

    sig_keypair: crypto.HybridSigKeypair
    kem_keypair: crypto.HybridKemKeypair
    device_id: str | None = None

    @property
    def fingerprint_sha384(self) -> str:
        return crypto.sig_fingerprint_sha384(self.sig_keypair.public_key).hex()


def load_or_generate_bot_keys(
    path: str | Path,
    *,
    device_id: str | None = None,
) -> BotKeyBundle:
    """Load a bot's PQ-hybrid keypairs from JSON, or generate and save with ``0o600`` mode."""
    key_path = Path(path)
    if key_path.exists():
        data = json.loads(key_path.read_text(encoding="utf-8"))
        sig_priv = crypto.b64_decode(str(data["ik_sig_priv_b64"]))
        kem_priv = crypto.b64_decode(str(data["dk_kem_priv_b64"]))
        sig_kp = crypto.HybridSigKeypair(
            public_key=crypto.sig_public_from_private(sig_priv),
            private_key=sig_priv,
        )
        kem_kp = crypto.HybridKemKeypair(
            public_key=crypto.kem_public_from_private(kem_priv),
            private_key=kem_priv,
        )
        stored_device_id = str(data["device_id"]) if data.get("device_id") else None
        return BotKeyBundle(
            sig_keypair=sig_kp,
            kem_keypair=kem_kp,
            device_id=device_id or stored_device_id,
        )

    sig_kp = crypto.sig_keygen()
    kem_kp = crypto.kem_keygen()
    payload: dict[str, str] = {
        "pqc_suite_version": crypto.PQC_SUITE_VERSION,
        "ik_sig_pub_b64": crypto.b64_encode(sig_kp.public_key),
        "ik_sig_priv_b64": crypto.b64_encode(sig_kp.private_key),
        "dk_kem_pub_b64": crypto.b64_encode(kem_kp.public_key),
        "dk_kem_priv_b64": crypto.b64_encode(kem_kp.private_key),
    }
    if device_id:
        payload["device_id"] = device_id
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = key_path.with_suffix(f"{key_path.suffix}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    if os.name == "posix":
        os.chmod(tmp, 0o600)
    tmp.replace(key_path)
    return BotKeyBundle(sig_keypair=sig_kp, kem_keypair=kem_kp, device_id=device_id)


class TofuPinStore:
    """Trust-On-First-Use pin store for peer device and server PQ fingerprints."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else None
        self._pins: dict[str, str] = {}
        self._batch_depth = 0
        self._dirty = False
        if self._path is not None and self._path.exists():
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._pins = {str(k): str(v) for k, v in data.items()}

    @contextmanager
    def batch(self) -> Iterator[None]:
        """Defer disk flushes until the outermost batch completes."""
        self._batch_depth += 1
        try:
            yield
        finally:
            self._batch_depth -= 1
            if self._batch_depth == 0 and self._dirty:
                self._save()

    def get(self, key_id: str) -> str | None:
        return self._pins.get(key_id)

    def verify_and_pin(self, key_id: str, fingerprint_sha384: str) -> None:
        normalized = fingerprint_sha384.lower()
        existing = self._pins.get(key_id)
        if existing is None:
            self._pins[key_id] = normalized
            self._dirty = True
            if self._batch_depth == 0:
                self._save()
            return
        if existing != normalized:
            raise TofuKeyMismatchError(
                f"TOFU fingerprint mismatch for {key_id}: pinned={existing[:12]}... "
                f"got={normalized[:12]}..."
            )

    def verify_device_key(self, device: DeviceKey) -> None:
        """Verify SHA-384 fingerprint, hybrid device self-signature, and TOFU pin."""
        computed = crypto.sig_fingerprint_sha384(device.ik_sig_pub).hex()
        if computed != device.fingerprint_sha384.lower():
            raise TofuKeyMismatchError(
                f"Device {device.device_id} fingerprint does not match ik_sig_pub"
            )
        if not crypto.verify_device_self_sig(
            device.device_id,
            device.ik_sig_pub,
            device.dk_kem_pub,
            device.device_self_sig,
        ):
            raise TofuKeyMismatchError(
                f"Device {device.device_id} failed hybrid Ed25519+ML-DSA-65 device_self_sig"
            )
        self.verify_and_pin(f"device:{device.device_id.lower()}", computed)

    def verify_server_info(self, info: ServerInfo, base_url: str | None = None) -> None:
        """Verify server_sig_public_key length, SHA-384 fingerprint, and scoped TOFU pin.

        Pins are scoped to ``server:<normalized_base_url>`` when ``base_url`` is provided.
        If only a legacy unscoped ``server:identity`` entry exists, it is verified and
        migrated to the scoped key on match.
        """
        if info.pqc_suite_version != crypto.PQC_SUITE_VERSION:
            raise CampfireClientError(
                f"Unsupported pqc_suite_version: {info.pqc_suite_version!r}"
            )
        raw = crypto.b64_decode(info.server_sig_public_key)
        computed = crypto.sig_fingerprint_sha384(raw).hex()
        if computed != info.server_sig_fingerprint_sha384.lower():
            raise TofuKeyMismatchError(
                "Server info fingerprint does not match server_sig_public_key"
            )
        pin_key = _normalize_server_pin_key(base_url)
        if (
            pin_key != _LEGACY_SERVER_PIN_KEY
            and pin_key not in self._pins
            and _LEGACY_SERVER_PIN_KEY in self._pins
        ):
            legacy = self._pins[_LEGACY_SERVER_PIN_KEY]
            if legacy != computed:
                raise TofuKeyMismatchError(
                    f"TOFU fingerprint mismatch for {_LEGACY_SERVER_PIN_KEY}: "
                    f"pinned={legacy[:12]}... got={computed[:12]}..."
                )
            del self._pins[_LEGACY_SERVER_PIN_KEY]
            self._pins[pin_key] = computed
            self._dirty = True
            if self._batch_depth == 0:
                self._save()
            return
        self.verify_and_pin(pin_key, computed)

    def forget_pin(self, key_id: str) -> bool:
        """Remove a stored pin (e.g. after explicit user confirmation of key change)."""
        existed = key_id in self._pins
        if existed:
            del self._pins[key_id]
            self._dirty = True
            if self._batch_depth == 0:
                self._save()
        return existed

    def repin_key(self, key_id: str, fingerprint_sha384: str) -> None:
        """Replace a stored pin with a newly confirmed SHA-384 fingerprint."""
        normalized = fingerprint_sha384.strip().lower()
        self._pins[key_id] = normalized
        self._dirty = True
        if self._batch_depth == 0:
            self._save()

    def _save(self) -> None:
        self._dirty = False
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._pins, sort_keys=True, indent=2), encoding="utf-8")
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        tmp.replace(self._path)


def validate_ws_url(ws_url: str) -> str:
    """Reject any WebSocket URL containing query-string auth tokens."""
    parsed = urlsplit(ws_url)
    if parsed.scheme not in ("ws", "wss"):
        raise ValueError(f"WebSocket URL must use ws:// or wss://, got {parsed.scheme!r}")
    query_keys = {k.lower() for k in parse_qs(parsed.query)}
    forbidden = query_keys & _FORBIDDEN_WS_QUERY_PARAMS
    if forbidden:
        raise ValueError(
            f"Query-string tokens are forbidden on WebSocket URLs ({sorted(forbidden)}); "
            "use first-frame auth only"
        )
    return ws_url


def _normalize_hostname(host: str | None) -> str:
    if not host:
        return ""
    return host.strip().lower().rstrip(".").strip("[]")


def _validate_well_known_info(
    data: Mapping[str, Any],
    *,
    queried_url: str,
    require_federation_enabled: bool = False,
) -> WellKnownServerInfo:
    raw_domain = str(data["domain"])
    domain_norm = _normalize_hostname(raw_domain)
    api_base_url = str(data["api_base_url"]).strip()
    federation_enabled = bool(data["federation_enabled"])

    parsed_api = urlsplit(api_base_url)
    api_scheme = parsed_api.scheme.lower()
    api_host = _normalize_hostname(parsed_api.hostname)

    if not api_host:
        raise CampfireClientError(
            f"Invalid well-known api_base_url (missing hostname): {api_base_url!r}"
        )
    if api_scheme == "http":
        if api_host not in _LOOPBACK_HOSTS:
            raise CampfireClientError(
                f"Insecure well-known api_base_url scheme {api_scheme!r} for host {api_host!r}; "
                "https:// is required outside localhost/loopback"
            )
    elif api_scheme != "https":
        raise CampfireClientError(
            f"Unsupported well-known api_base_url scheme {api_scheme!r}; https:// is required"
        )

    parsed_target = urlsplit(queried_url)
    target_host = _normalize_hostname(parsed_target.hostname)
    if target_host and api_host != target_host:
        raise CampfireClientError(
            f"Well-known api_base_url host {api_host!r} does not match queried domain "
            f"{target_host!r}"
        )
    if domain_norm and target_host and domain_norm != target_host:
        raise CampfireClientError(
            f"Well-known domain {raw_domain!r} does not match queried domain {target_host!r}"
        )
    if require_federation_enabled and not federation_enabled:
        raise CampfireClientError(
            f"Federation is disabled on {target_host or domain_norm}"
        )

    return WellKnownServerInfo(
        domain=raw_domain,
        api_base_url=api_base_url,
        api_version=str(data["api_version"]),
        pqc_suite_version=str(data["pqc_suite_version"]),
        server_sig_fingerprint_sha384=str(data["server_sig_fingerprint_sha384"]),
        federation_enabled=federation_enabled,
    )


def _validate_nexus_relay_url(relay_url: str) -> str:
    """Validate a Nexus relay base URL: require https:// except on loopback hosts."""
    cleaned = relay_url.strip().rstrip("/")
    if not cleaned:
        raise CampfireClientError("Nexus relay_url must not be empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in cleaned):
        raise CampfireClientError("Nexus relay_url must not contain whitespace or control chars")
    if "#" in cleaned:
        raise CampfireClientError("Nexus relay_url must not contain fragments")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise CampfireClientError(f"Invalid Nexus relay_url: {relay_url!r}") from exc
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CampfireClientError("Nexus relay_url must not contain userinfo credentials")
    scheme = parsed.scheme.lower()
    host = _normalize_hostname(parsed.hostname)
    if not host:
        raise CampfireClientError(f"Nexus relay_url missing hostname: {relay_url!r}")
    if scheme == "http":
        if host not in _LOOPBACK_HOSTS:
            raise CampfireClientError(
                f"Insecure Nexus relay_url scheme {scheme!r} for host {host!r}; "
                "https:// is required outside localhost/loopback"
            )
    elif scheme != "https":
        raise CampfireClientError(
            f"Unsupported Nexus relay_url scheme {scheme!r}; https:// is required"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise CampfireClientError("Nexus relay_url contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise CampfireClientError("Nexus relay_url contains an invalid port")
    return cleaned


def _http_to_ws_url(base_url: str) -> str:
    parsed = urlsplit(base_url.rstrip("/"))
    scheme = "wss" if parsed.scheme == "https" else "ws"
    return f"{scheme}://{parsed.netloc}/api/v1/ws"


class CampfireClient(_Phase17Wave1Mixin):
    """Async zero-knowledge REST + first-frame-auth WebSocket client for Campfire."""

    def __init__(
        self,
        base_url: str,
        *,
        bot_token: str | None = None,
        access_token: str | None = None,
        refresh_token: str | None = None,
        device_id: str | None = None,
        user_id: str | None = None,
        sig_keypair: crypto.HybridSigKeypair | None = None,
        kem_keypair: crypto.HybridKemKeypair | None = None,
        tofu_store: TofuPinStore | None = None,
        timeout: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
        channel_key_refresh_cooldown: float = 15.0,
        max_device_key_cache_size: int = DEFAULT_MAX_DEVICE_KEY_CACHE_SIZE,
        max_cek_cache_size: int = DEFAULT_MAX_CEK_CACHE_SIZE,
        max_channel_fetch_ts_cache_size: int = DEFAULT_MAX_CHANNEL_FETCH_TS_CACHE_SIZE,
    ) -> None:
        self._max_device_key_cache_size = _validate_positive_int(
            "max_device_key_cache_size", max_device_key_cache_size
        )
        self._max_cek_cache_size = _validate_positive_int(
            "max_cek_cache_size", max_cek_cache_size
        )
        self._max_channel_fetch_ts_cache_size = _validate_positive_int(
            "max_channel_fetch_ts_cache_size", max_channel_fetch_ts_cache_size
        )
        self.base_url = base_url.rstrip("/")
        self._bot_token = bot_token
        self._access_token = access_token or bot_token
        self._refresh_token = refresh_token
        self.device_id = device_id or str(uuid4())
        self.user_id = user_id
        self.sig_keypair = sig_keypair
        self.kem_keypair = kem_keypair
        self.tofu = tofu_store or TofuPinStore()
        self._cek_cache: OrderedDict[tuple[str, int], bytes] = OrderedDict()
        self._device_key_cache: OrderedDict[str, DeviceKey] = OrderedDict()
        self._dm_ratchets: dict[str, Any] = {}
        self._pqxdh_responder: Any = None
        self._treekem_states: dict[str, Any] = {}
        self._pinned_community_root: dict[str, Any] | None = None
        self._migration_seq: int = 0
        self._channel_key_refresh_cooldown = channel_key_refresh_cooldown
        self._channel_key_fetch_ts: OrderedDict[str, float] = OrderedDict()
        self._channel_key_fetch_inflight: dict[str, asyncio.Task[list[DeviceKey]]] = {}
        self._cache_eviction_gen: int = 0
        self._active_ws: Any | None = None
        self._http = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
        )

    @property
    def is_bot_token(self) -> bool:
        return bool(self._bot_token and self._bot_token.startswith("cfb_"))

    def _auth_headers(self) -> dict[str, str]:
        if not self._access_token:
            return {}
        return {"Authorization": f"Bearer {self._access_token}"}

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> CampfireClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    # ------------------------------------------------------------------
    # CEK & Key Cache Management
    # ------------------------------------------------------------------

    def _cache_device_key(self, dk: DeviceKey) -> None:
        key = dk.device_id.lower()
        self._device_key_cache[key] = dk
        self._device_key_cache.move_to_end(key)
        while len(self._device_key_cache) > self._max_device_key_cache_size:
            self._device_key_cache.popitem(last=False)

    def _get_cached_device_key(self, device_id: str) -> DeviceKey | None:
        key = device_id.lower()
        dk = self._device_key_cache.get(key)
        if dk is not None:
            self._device_key_cache.move_to_end(key)
        return dk

    def set_channel_cek(self, channel_id: str, epoch: int, cek: bytes) -> None:
        if len(cek) != crypto.AES256GCM_KEY_LEN:
            raise ValueError(f"CEK must be {crypto.AES256GCM_KEY_LEN} bytes")
        _validate_positive_int("epoch", epoch)
        key = (channel_id.lower(), epoch)
        self._cek_cache[key] = cek
        self._cek_cache.move_to_end(key)
        while len(self._cek_cache) > self._max_cek_cache_size:
            self._cek_cache.popitem(last=False)

    def get_channel_cek(self, channel_id: str, epoch: int) -> bytes | None:
        key = (channel_id.lower(), epoch)
        cek = self._cek_cache.get(key)
        if cek is not None:
            self._cek_cache.move_to_end(key)
        return cek

    def get_latest_channel_cek(self, channel_id: str) -> tuple[int, bytes] | None:
        cid = channel_id.lower()
        latest: int | None = None
        for c, ep in self._cek_cache:
            if c == cid and (latest is None or ep > latest):
                latest = ep
        if latest is None:
            return None
        key = (cid, latest)
        cek = self._cek_cache[key]
        self._cek_cache.move_to_end(key)
        return latest, cek

    def evict_device_key(self, device_id: str) -> bool:
        """Evict a single cached device key (never modifies ``self.tofu``)."""
        key = device_id.strip().lower()
        if not key:
            return False
        self._cache_eviction_gen += 1
        return self._device_key_cache.pop(key, None) is not None

    def evict_user_device_keys(self, user_id: str, keep_device_id: str | None = None) -> int:
        """Evict all cached device keys for ``user_id``, optionally keeping one device."""
        uid = user_id.strip().lower()
        if not uid:
            return 0
        self._cache_eviction_gen += 1
        keep = keep_device_id.strip().lower() if keep_device_id else ""
        to_remove = [
            key
            for key, dk in self._device_key_cache.items()
            if dk.user_id.strip().lower() == uid and (not keep or key != keep)
        ]
        for key in to_remove:
            self._device_key_cache.pop(key, None)
        return len(to_remove)

    def evict_peer_domain_device_keys(self, domain: str) -> int:
        """Evict all cached device keys whose ``home_domain`` matches ``domain``."""
        target = domain.strip().lower()
        if not target:
            return 0
        self._cache_eviction_gen += 1
        to_remove = [
            key
            for key, dk in self._device_key_cache.items()
            if dk.home_domain is not None and dk.home_domain.strip().lower() == target
        ]
        for key in to_remove:
            self._device_key_cache.pop(key, None)
        return len(to_remove)

    def evict_channel_ceks(self, channel_id: str) -> int:
        """Evict all cached CEK epochs for ``channel_id``."""
        cid = channel_id.strip().lower()
        if not cid:
            return 0
        to_remove = [key for key in self._cek_cache if key[0] == cid]
        for key in to_remove:
            self._cek_cache.pop(key, None)
        return len(to_remove)

    def evict_all_ceks(self) -> int:
        """Evict every cached CEK across all channels."""
        count = len(self._cek_cache)
        self._cek_cache.clear()
        return count

    def clear_channel_key_fetch_cooldown(self, channel_id: str | None = None) -> int:
        """Clear rate-limit cooldown for one channel or all channels."""
        if channel_id is None:
            count = len(self._channel_key_fetch_ts)
            self._channel_key_fetch_ts.clear()
            return count
        cid = channel_id.strip().lower()
        if not cid:
            return 0
        return 1 if self._channel_key_fetch_ts.pop(cid, None) is not None else 0

    def handle_ws_cache_event(self, event: dict[str, Any]) -> dict[str, int]:
        """Idempotently evict stale keys/CEKs/cooldowns in response to server WS events."""
        devices_evicted = 0
        ceks_evicted = 0
        cooldowns_cleared = 0
        if not isinstance(event, Mapping):
            return {
                "devices_evicted": 0,
                "ceks_evicted": 0,
                "cooldowns_cleared": 0,
            }
        event_type = event.get("type")
        payload = event.get("payload")
        if not isinstance(event_type, str) or not isinstance(payload, Mapping):
            return {
                "devices_evicted": 0,
                "ceks_evicted": 0,
                "cooldowns_cleared": 0,
            }

        self_dev = _norm_opt_str(self.device_id)
        self_user = _norm_opt_str(self.user_id)
        start_gen = self._cache_eviction_gen
        bump_gen = False

        if event_type == "cek_rotation_required":
            bump_gen = True
            channel_id = _norm_opt_str(payload.get("channel_id"))
            reason = _norm_opt_str(payload.get("reason"))
            excl_user = _norm_opt_str(payload.get("excluded_user_id"))
            excl_dev = _norm_opt_str(payload.get("excluded_device_id"))

            if excl_dev:
                if self.evict_device_key(excl_dev):
                    devices_evicted += 1
            elif excl_user:
                devices_evicted += self.evict_user_device_keys(excl_user)

            # Never wipe channel CEKs for other members (in-flight current_epoch needs them).
            is_self_device = bool(excl_dev and self_dev and excl_dev == self_dev)
            is_self_user = bool(excl_user and self_user and excl_user == self_user)
            if is_self_device or (is_self_user and not excl_dev):
                if reason in _GLOBAL_CEK_ROTATION_REASONS:
                    ceks_evicted += self.evict_all_ceks()
                elif reason == "bot_removed":
                    if is_self_device or not channel_id:
                        ceks_evicted += self.evict_all_ceks()
                    else:
                        ceks_evicted += self.evict_channel_ceks(channel_id)
                elif channel_id:
                    ceks_evicted += self.evict_channel_ceks(channel_id)

            if reason in _GLOBAL_CEK_ROTATION_REASONS:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown()
            elif channel_id:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown(channel_id)
            elif reason == "bot_removed":
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown()

        elif event_type in ("channel_deleted", "dm_removed"):
            channel_id = _norm_opt_str(payload.get("channel_id"))
            if channel_id:
                ceks_evicted += self.evict_channel_ceks(channel_id)
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown(channel_id)

        elif event_type == "member_kicked":
            channel_id = _norm_opt_str(payload.get("channel_id"))
            target_user_id = _norm_opt_str(payload.get("target_user_id"))
            banned = bool(payload.get("banned", False))
            if channel_id:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown(channel_id)
            if banned:
                bump_gen = True
                if target_user_id:
                    devices_evicted += self.evict_user_device_keys(target_user_id)
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown()
            if target_user_id and self_user and target_user_id == self_user:
                if banned:
                    ceks_evicted += self.evict_all_ceks()
                elif channel_id:
                    ceks_evicted += self.evict_channel_ceks(channel_id)

        elif event_type == "member_updated":
            user_id = _norm_opt_str(payload.get("user_id"))
            channel_id = _norm_opt_str(payload.get("channel_id"))
            action = _norm_opt_str(payload.get("action"))
            status = _norm_opt_str(payload.get("status"))
            is_banned = bool(payload.get("is_banned", False))
            is_self = bool(user_id and self_user and user_id == self_user)
            if is_banned or action == "ban" or status in (
                "banned",
                "deleted",
                "disabled",
                "suspended",
            ):
                bump_gen = True
                if user_id:
                    devices_evicted += self.evict_user_device_keys(user_id)
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown()
                if is_self:
                    ceks_evicted += self.evict_all_ceks()
            elif action == "removed" and channel_id:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown(channel_id)
                if is_self:
                    ceks_evicted += self.evict_channel_ceks(channel_id)

        elif event_type == "member_identity_changed":
            bump_gen = True
            user_id = _norm_opt_str(payload.get("user_id"))
            new_device_id = _norm_opt_str(payload.get("device_id"))
            keep_dev: str | None = None
            if (
                user_id
                and self_user
                and user_id == self_user
                and new_device_id
                and new_device_id == self_dev
            ):
                keep_dev = self_dev
            if user_id:
                devices_evicted += self.evict_user_device_keys(user_id, keep_device_id=keep_dev)
            cooldowns_cleared += self.clear_channel_key_fetch_cooldown()

        elif event_type == "guest_left":
            channel_id = _norm_opt_str(payload.get("channel_id"))
            user_id = _norm_opt_str(payload.get("user_id"))
            if user_id:
                bump_gen = True
                devices_evicted += self.evict_user_device_keys(user_id)
            if channel_id:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown(channel_id)
            if user_id and self_user and user_id == self_user and channel_id:
                ceks_evicted += self.evict_channel_ceks(channel_id)

        elif event_type == "peer_suspended":
            bump_gen = True
            channel_id = _norm_opt_str(payload.get("channel_id"))
            peer_domain = _norm_opt_str(payload.get("peer_domain"))
            if peer_domain:
                devices_evicted += self.evict_peer_domain_device_keys(peer_domain)
            if channel_id:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown(channel_id)
            else:
                cooldowns_cleared += self.clear_channel_key_fetch_cooldown()

        if (devices_evicted > 0 or bump_gen) and self._cache_eviction_gen == start_gen:
            self._cache_eviction_gen += 1

        return {
            "devices_evicted": devices_evicted,
            "ceks_evicted": ceks_evicted,
            "cooldowns_cleared": cooldowns_cleared,
        }

    # ------------------------------------------------------------------
    # Internal Request Helper
    # ------------------------------------------------------------------

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        content: bytes | None = None,
        extra_headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        auth: bool = True,
        retry_on_429: bool = False,
        max_retries: int = UPLOAD_MAX_RETRIES,
        max_response_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    ) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        if extra_headers:
            for k, v in extra_headers.items():
                if k.lower() == "authorization" and not auth:
                    continue
                headers[k] = v
        attempt = 0
        while True:
            resp = await _stream_request_capped(
                self._http,
                method,
                path,
                headers=headers,
                json_body=json_body,
                content=content,
                params=params,
                max_bytes=max_response_bytes,
            )
            if retry_on_429 and resp.status_code == 429 and attempt < max_retries:
                delay = _parse_retry_after_seconds(resp.headers.get("retry-after"), attempt)
                await asyncio.sleep(delay)
                attempt += 1
                continue
            resp.raise_for_status()
            return resp

    # ------------------------------------------------------------------
    # Discovery & Health
    # ------------------------------------------------------------------

    async def get_info(self, *, verify_tofu: bool = True) -> ServerInfo:
        data = (await self._request("GET", "/api/v1/info", auth=False)).json()
        info = ServerInfo(
            server_version=str(data["server_version"]),
            api_version=str(data["api_version"]),
            pqc_suite_version=str(data["pqc_suite_version"]),
            server_sig_public_key=str(data["server_sig_public_key"]),
            server_sig_fingerprint_sha384=str(data["server_sig_fingerprint_sha384"]),
            community_name=str(data.get("community_name", "")),
            require_invite=bool(data.get("require_invite", True)),
            capabilities=tuple(str(c) for c in data.get("capabilities", ())),
            scene_ids=tuple(str(s) for s in data.get("scene_ids", ())),
            home_domain=str(data.get("home_domain", "campfire.local")),
            federation_enabled=bool(data.get("federation_enabled", False)),
            dm_federation_policy=str(data.get("dm_federation_policy", "peered_only")),
        )
        if verify_tofu:
            await asyncio.to_thread(self.tofu.verify_server_info, info, self.base_url)
        return info

    async def discover_well_known(
        self,
        base_url: str | None = None,
        *,
        require_federation_enabled: bool = False,
    ) -> WellKnownServerInfo:
        """Fetch and validate ``GET /.well-known/campfire-server``."""
        path = "/.well-known/campfire-server"
        if base_url is not None and base_url.strip():
            queried_base = base_url.strip().rstrip("/")
            path = f"{queried_base}{path}"
        else:
            queried_base = self.base_url
        data = (await self._request("GET", path, auth=False)).json()
        return _validate_well_known_info(
            data,
            queried_url=queried_base,
            require_federation_enabled=require_federation_enabled,
        )

    async def healthz(self) -> dict[str, Any]:
        return dict((await self._request("GET", "/healthz", auth=False)).json())

    # ------------------------------------------------------------------
    # Authentication (Zero-Knowledge Password KDF + cfb_ Bot Token)
    # ------------------------------------------------------------------

    async def login_challenge(self, username: str) -> dict[str, Any]:
        resp = await self._request(
            "POST",
            "/api/v1/auth/login-challenge",
            json_body={"username": username.strip().lower()},
            auth=False,
        )
        return dict(resp.json())

    async def register(
        self,
        *,
        username: str,
        display_name: str,
        password: str,
        recovery_key: str,
        invite_code: str | None = None,
        server_password: str | None = None,
        device_label: str = "campfire-sdk",
    ) -> dict[str, Any]:
        if self.sig_keypair is None:
            self.sig_keypair = await crypto.sig_keygen_async()
        if self.kem_keypair is None:
            self.kem_keypair = await crypto.kem_keygen_async()

        auth_salt = os.urandom(crypto.ARGON2_SALT_LEN)
        rec_salt = os.urandom(crypto.ARGON2_SALT_LEN)
        pw_keys = await crypto.derive_password_keys_async(password.encode("utf-8"), auth_salt)
        rec_keys = await crypto.derive_recovery_keys_async(recovery_key.encode("utf-8"), rec_salt)

        vault_plain = json.dumps(
            {
                "v": 1,
                "device_id": self.device_id,
                "ik_sig_priv_b64": crypto.b64_encode(self.sig_keypair.private_key),
                "dk_kem_priv_b64": crypto.b64_encode(self.kem_keypair.private_key),
            },
            separators=(",", ":"),
        ).encode("utf-8")

        pw_vault = crypto.VaultManager.wrap_vault(
            pw_keys.vault_key, vault_plain, crypto.VAULT_AAD_PASSWORD
        )
        rec_vault = crypto.VaultManager.wrap_vault(
            rec_keys.recovery_vault_key, vault_plain, crypto.VAULT_AAD_RECOVERY
        )
        label_ct = crypto.VaultManager.encrypt_device_label(
            pw_keys.vault_key, self.device_id, device_label
        )
        device_self_sig = await asyncio.to_thread(
            crypto.sign_device_self_sig,
            self.sig_keypair.private_key,
            self.device_id,
            self.sig_keypair.public_key,
            self.kem_keypair.public_key,
        )

        body: dict[str, Any] = {
            "username": username.strip().lower(),
            "display_name": display_name,
            "auth_salt": crypto.b64_encode(auth_salt),
            "auth_secret_b64": crypto.b64_encode(pw_keys.auth_secret),
            "recovery_salt": crypto.b64_encode(rec_salt),
            "recovery_auth_secret_b64": crypto.b64_encode(rec_keys.recovery_auth_secret),
            "device_id": self.device_id,
            "device_label_ciphertext": crypto.b64_encode(label_ct),
            "ik_sig_pub": crypto.b64_encode(self.sig_keypair.public_key),
            "dk_kem_pub": crypto.b64_encode(self.kem_keypair.public_key),
            "device_self_sig": crypto.b64_encode(device_self_sig),
            "key_backup": {
                "kdf_params_json": {
                    "alg": "argon2id",
                    "memory_kib": crypto.ARGON2_MEMORY_KIB,
                    "time_cost": crypto.ARGON2_TIME_COST,
                    "parallelism": crypto.ARGON2_PARALLELISM,
                },
                "password_wrapped_vault": crypto.b64_encode(pw_vault),
                "recovery_wrapped_vault": crypto.b64_encode(rec_vault),
            },
        }
        if invite_code is not None:
            body["invite_code"] = invite_code
        if server_password is not None:
            body["server_password"] = server_password

        resp = await self._request("POST", "/api/v1/auth/register", json_body=body, auth=False)
        data = dict(resp.json())
        self._apply_login_bundle(data)
        return data

    async def login(
        self,
        *,
        username: str,
        password: str,
        totp_code: str | None = None,
        backup_code: str | None = None,
        register_device_if_new: bool = False,
        device_label: str = "campfire-sdk",
    ) -> dict[str, Any]:
        challenge = await self.login_challenge(username)
        auth_salt = crypto.b64_decode(str(challenge["auth_salt"]))
        params = challenge.get("kdf_params_json") or {}
        pw_keys = await crypto.derive_password_keys_async(
            password.encode("utf-8"),
            auth_salt,
            memory_kib=int(params.get("memory_kib", crypto.ARGON2_MEMORY_KIB)),
            time_cost=int(params.get("time_cost", crypto.ARGON2_TIME_COST)),
            parallelism=int(params.get("parallelism", crypto.ARGON2_PARALLELISM)),
        )
        body: dict[str, Any] = {
            "username": username.strip().lower(),
            "auth_secret_b64": crypto.b64_encode(pw_keys.auth_secret),
            "device_id": self.device_id,
        }
        if totp_code:
            body["totp_code"] = totp_code.strip()
        if backup_code:
            body["backup_code"] = backup_code.strip()

        pending_sig: crypto.HybridSigKeypair | None = None
        pending_kem: crypto.HybridKemKeypair | None = None
        if register_device_if_new:
            pending_sig = self.sig_keypair or await crypto.sig_keygen_async()
            pending_kem = self.kem_keypair or await crypto.kem_keygen_async()
            label_ct = crypto.VaultManager.encrypt_device_label(
                pw_keys.vault_key, self.device_id, device_label
            )
            device_self_sig = await asyncio.to_thread(
                crypto.sign_device_self_sig,
                pending_sig.private_key,
                self.device_id,
                pending_sig.public_key,
                pending_kem.public_key,
            )
            body["device_label_ciphertext"] = crypto.b64_encode(label_ct)
            body["ik_sig_pub"] = crypto.b64_encode(pending_sig.public_key)
            body["dk_kem_pub"] = crypto.b64_encode(pending_kem.public_key)
            body["device_self_sig"] = crypto.b64_encode(device_self_sig)

        try:
            resp = await self._request("POST", "/api/v1/auth/login", json_body=body, auth=False)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 401:
                try:
                    err_body = exc.response.json()
                except ValueError:
                    err_body = {}
                if (
                    isinstance(err_body, dict)
                    and (
                        err_body.get("mfa_required") is True
                        or err_body.get("detail") == "mfa_required"
                    )
                ):
                    raise MfaRequiredError(
                        str(err_body.get("detail") or "Multi-factor authentication required")
                    ) from exc
            raise

        data = dict(resp.json())
        self._apply_login_bundle(data)

        if pending_sig is not None and pending_kem is not None:
            self.sig_keypair = pending_sig
            self.kem_keypair = pending_kem
        else:
            backup = data.get("key_backup")
            if (
                self.sig_keypair is None
                and isinstance(backup, dict)
                and isinstance(backup.get("password_wrapped_vault"), str)
            ):
                blob = crypto.b64_decode(backup["password_wrapped_vault"])
                if len(blob) > crypto.AES256GCM_NONCE_LEN + crypto.AES256GCM_TAG_LEN:
                    vault_bytes = crypto.VaultManager.unwrap_vault(
                        pw_keys.vault_key,
                        blob,
                        crypto.VAULT_AAD_PASSWORD,
                    )
                    vault = json.loads(vault_bytes.decode("utf-8"))
                    sig_priv = crypto.b64_decode(vault["ik_sig_priv_b64"])
                    kem_priv = crypto.b64_decode(vault["dk_kem_priv_b64"])
                    self.sig_keypair = crypto.HybridSigKeypair(
                        public_key=await asyncio.to_thread(
                            crypto.sig_public_from_private, sig_priv
                        ),
                        private_key=sig_priv,
                    )
                    self.kem_keypair = crypto.HybridKemKeypair(
                        public_key=await asyncio.to_thread(
                            crypto.kem_public_from_private, kem_priv
                        ),
                        private_key=kem_priv,
                    )
        return data

    async def claim_account(
        self,
        *,
        claim_token: str,
        password: str,
        recovery_key: str,
        device_label: str = "campfire-sdk",
    ) -> dict[str, Any]:
        """Claim an admin-provisioned ``pending_claim`` account using client-generated PQ keys."""
        if self.sig_keypair is None:
            self.sig_keypair = await crypto.sig_keygen_async()
        if self.kem_keypair is None:
            self.kem_keypair = await crypto.kem_keygen_async()

        auth_salt = os.urandom(crypto.ARGON2_SALT_LEN)
        rec_salt = os.urandom(crypto.ARGON2_SALT_LEN)
        pw_keys = await crypto.derive_password_keys_async(password.encode("utf-8"), auth_salt)
        rec_keys = await crypto.derive_recovery_keys_async(recovery_key.encode("utf-8"), rec_salt)

        vault_plain = json.dumps(
            {
                "v": 1,
                "device_id": self.device_id,
                "ik_sig_priv_b64": crypto.b64_encode(self.sig_keypair.private_key),
                "dk_kem_priv_b64": crypto.b64_encode(self.kem_keypair.private_key),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        pw_vault = crypto.VaultManager.wrap_vault(
            pw_keys.vault_key, vault_plain, crypto.VAULT_AAD_PASSWORD
        )
        rec_vault = crypto.VaultManager.wrap_vault(
            rec_keys.recovery_vault_key, vault_plain, crypto.VAULT_AAD_RECOVERY
        )
        label_ct = crypto.VaultManager.encrypt_device_label(
            pw_keys.vault_key, self.device_id, device_label
        )
        device_self_sig = await asyncio.to_thread(
            crypto.sign_device_self_sig,
            self.sig_keypair.private_key,
            self.device_id,
            self.sig_keypair.public_key,
            self.kem_keypair.public_key,
        )
        body: dict[str, Any] = {
            "claim_token": claim_token.strip(),
            "auth_salt": crypto.b64_encode(auth_salt),
            "auth_secret_b64": crypto.b64_encode(pw_keys.auth_secret),
            "recovery_salt": crypto.b64_encode(rec_salt),
            "recovery_auth_secret_b64": crypto.b64_encode(rec_keys.recovery_auth_secret),
            "device_id": self.device_id,
            "device_label_ciphertext": crypto.b64_encode(label_ct),
            "ik_sig_pub": crypto.b64_encode(self.sig_keypair.public_key),
            "dk_kem_pub": crypto.b64_encode(self.kem_keypair.public_key),
            "device_self_sig": crypto.b64_encode(device_self_sig),
            "key_backup": {
                "kdf_params_json": {
                    "alg": "argon2id",
                    "memory_kib": crypto.ARGON2_MEMORY_KIB,
                    "time_cost": crypto.ARGON2_TIME_COST,
                    "parallelism": crypto.ARGON2_PARALLELISM,
                },
                "password_wrapped_vault": crypto.b64_encode(pw_vault),
                "recovery_wrapped_vault": crypto.b64_encode(rec_vault),
            },
        }
        resp = await self._request(
            "POST", "/api/v1/auth/claim-account", json_body=body, auth=False
        )
        data = dict(resp.json())
        self._apply_login_bundle(data)
        return data

    def _apply_login_bundle(self, data: Mapping[str, Any]) -> None:
        if isinstance(data.get("access_token"), str):
            self._access_token = data["access_token"]
        if isinstance(data.get("refresh_token"), str):
            self._refresh_token = data["refresh_token"]
        if isinstance(data.get("device_id"), str):
            self.device_id = data["device_id"]
        user = data.get("user")
        if isinstance(user, Mapping) and isinstance(user.get("id"), str):
            self.user_id = user["id"]

    async def refresh_session(self) -> dict[str, Any]:
        if not self._refresh_token:
            raise CampfireClientError("No refresh_token available")
        data = dict(
            (
                await self._request(
                    "POST",
                    "/api/v1/auth/refresh",
                    json_body={"refresh_token": self._refresh_token},
                    auth=False,
                )
            ).json()
        )
        self._apply_login_bundle(data)
        return data

    async def logout(self, *, all_devices: bool = False) -> None:
        await self._request(
            "POST",
            "/api/v1/auth/logout",
            json_body={"all_devices": all_devices},
        )
        self._access_token = None
        self._refresh_token = None

    async def get_me(self) -> dict[str, Any]:
        data = dict((await self._request("GET", "/api/v1/users/me")).json())
        if isinstance(data.get("id"), str):
            self.user_id = data["id"]
        else:
            user = data.get("user")
            if isinstance(user, Mapping) and isinstance(user.get("id"), str):
                self.user_id = user["id"]
        if isinstance(data.get("device_id"), str):
            self.device_id = data["device_id"]
        return data

    async def list_users(
        self,
        *,
        paginated: bool = False,
        limit: int = 200,
        after_id: str | None = None,
    ) -> list[UserDirectoryEntry] | UserDirectoryPage:
        """List active local users on this server with live presence."""
        if paginated:
            params: dict[str, Any] = {"paginated": "true", "limit": max(1, min(200, limit))}
            if after_id:
                params["after_id"] = after_id
            data = (await self._request("GET", "/api/v1/users", params=params)).json()
            return UserDirectoryPage(
                items=tuple(UserDirectoryEntry.from_dict(r) for r in data.get("items", [])),
                has_more=bool(data.get("has_more", False)),
                next_cursor=data.get("next_cursor"),
            )
        rows = (await self._request("GET", "/api/v1/users")).json()
        return [UserDirectoryEntry.from_dict(r) for r in rows]

    async def iter_users(
        self,
        *,
        page_size: int = 100,
        max_users: int | None = None,
    ) -> AsyncIterator[UserDirectoryEntry]:
        """Yield local directory users across cursor-paginated ``GET /api/v1/users`` pages."""
        if max_users is not None and max_users <= 0:
            return
        clamped_page_size = max(1, min(200, int(page_size)))
        yielded = 0
        after_id: str | None = None
        seen_cursors: set[str] = set()
        while True:
            req_limit = clamped_page_size
            if max_users is not None:
                req_limit = min(req_limit, max_users - yielded)
            page = await self.list_users(
                paginated=True,
                limit=req_limit,
                after_id=after_id,
            )
            assert isinstance(page, UserDirectoryPage)
            for user in page.items:
                yield user
                yielded += 1
                if max_users is not None and yielded >= max_users:
                    return
            if not page.has_more or not page.next_cursor or page.next_cursor in seen_cursors:
                return
            seen_cursors.add(page.next_cursor)
            after_id = page.next_cursor

    async def get_user_avatar(
        self,
        user_id: str,
        *,
        if_none_match: str | None = None,
        max_bytes: int = 512 * 1024,
    ) -> AvatarResult:
        """Fetch a user's profile avatar with optional ETag / HTTP 304 caching."""
        headers = self._auth_headers()
        if if_none_match:
            headers["If-None-Match"] = if_none_match
        resp = await _stream_request_capped(
            self._http,
            "GET",
            f"/api/v1/users/{quote(user_id, safe='')}/avatar",
            headers=headers,
            max_bytes=max_bytes,
        )
        etag = resp.headers.get("etag")
        if resp.status_code == 304:
            return AvatarResult(not_modified=True, etag=etag)
        resp.raise_for_status()
        return AvatarResult(
            not_modified=False,
            data=resp.content,
            mime_type=resp.headers.get("content-type", "image/png"),
            etag=etag,
        )

    async def upload_avatar(self, image_bytes: bytes) -> UserDirectoryEntry:
        """Upload or replace the caller's profile avatar (PNG/WebP, 16..256 px, <= 256 KiB)."""
        data = (
            await self._request(
                "PUT",
                "/api/v1/users/me/avatar",
                json_body={"image_b64": base64.b64encode(image_bytes).decode("ascii")},
            )
        ).json()
        return UserDirectoryEntry.from_dict(data)

    async def delete_avatar(self) -> UserDirectoryEntry:
        """Clear the caller's profile avatar."""
        data = (await self._request("DELETE", "/api/v1/users/me/avatar")).json()
        return UserDirectoryEntry.from_dict(data)

    async def list_custom_emojis(self) -> list[CustomEmoji]:
        """List encrypted custom server emojis (PROTOCOL.md §3.7)."""
        rows = (await self._request("GET", "/api/v1/emojis")).json()
        return [CustomEmoji.from_dict(r) for r in rows]

    async def download_custom_emoji_blob(
        self,
        emoji_id: str,
        *,
        max_bytes: int = 512 * 1024,
    ) -> bytes:
        """Download opaque encrypted custom emoji blob (nonce || ciphertext || tag)."""
        resp = await self._request(
            "GET",
            f"/api/v1/emojis/{quote(emoji_id, safe='')}/blob",
            max_response_bytes=max_bytes,
        )
        return resp.content

    async def ensure_bot_device_registered(
        self,
        *,
        device_id: str | None = None,
        device_label: str = "campfire-bot",
        label_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Ensure this bot's assigned PQ device keypair is registered with the server."""
        if self.sig_keypair is None or self.kem_keypair is None:
            raise CampfireClientError(
                "sig_keypair and kem_keypair are required to register a bot device"
            )
        if device_id:
            self.device_id = device_id

        # Already registered bots can query /api/v1/keys/devices/me.
        try:
            existing_rows = (await self._request("GET", "/api/v1/keys/devices/me")).json()
            if isinstance(existing_rows, list):
                for row in existing_rows:
                    if row.get("revoked_at") is None and row.get("device_id"):
                        self.device_id = str(row["device_id"])
                        return dict(row)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 401:
                raise

        device_self_sig = await asyncio.to_thread(
            crypto.sign_device_self_sig,
            self.sig_keypair.private_key,
            self.device_id,
            self.sig_keypair.public_key,
            self.kem_keypair.public_key,
        )
        actual_label_key = (
            label_key
            if label_key is not None
            else crypto.derive_bot_device_label_key(self.kem_keypair.private_key)
        )
        encrypted_label = crypto.VaultManager.encrypt_device_label(
            actual_label_key, self.device_id, device_label
        )
        body = {
            "device_id": self.device_id,
            "device_label_ciphertext": crypto.b64_encode(encrypted_label),
            "ik_sig_pub": crypto.b64_encode(self.sig_keypair.public_key),
            "dk_kem_pub": crypto.b64_encode(self.kem_keypair.public_key),
            "device_self_sig": crypto.b64_encode(device_self_sig),
        }
        try:
            resp = await self._request("POST", "/api/v1/keys/devices", json_body=body)
            return dict(resp.json())
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 409:
                rows = (await self._request("GET", "/api/v1/keys/devices/me")).json()
                for row in rows:
                    if str(row.get("device_id", "")).lower() == self.device_id.lower():
                        return dict(row)
            raise

    # ------------------------------------------------------------------
    # Channels, Device Keys & CEK Envelopes
    # ------------------------------------------------------------------

    async def list_channels(self) -> list[Channel]:
        rows = (await self._request("GET", "/api/v1/channels")).json()
        return [Channel.from_dict(r) for r in rows]

    async def create_channel(
        self,
        *,
        name: str,
        type: str = "text",
        is_private: bool = False,
        is_archived: bool = False,
        is_listed: bool = False,
        position: int = 0,
        federation_access: str = "local_only",
        theme_tag: str | None = None,
        scene_id: str | None = None,
        max_occupants: int = 16,
        member_ids: Sequence[str] | None = None,
        creator_device_id: str | None = None,
    ) -> Channel:
        """Create a channel via ``POST /api/v1/channels`` (requires owner/admin)."""
        payload: dict[str, Any] = {
            "name": name,
            "type": type,
            "position": position,
            "is_private": bool(is_private),
            "is_listed": bool(is_listed),
            "federation_access": federation_access,
            "max_occupants": max_occupants,
        }
        if is_archived:
            payload["is_archived"] = True
        if theme_tag is not None:
            payload["theme_tag"] = theme_tag
        if scene_id is not None:
            payload["scene_id"] = scene_id
        if member_ids is not None:
            payload["member_ids"] = [str(mid) for mid in member_ids]
        if creator_device_id is not None:
            payload["creator_device_id"] = str(creator_device_id)
        data = (await self._request("POST", "/api/v1/channels", json_body=payload)).json()
        return Channel.from_dict(data)

    async def update_channel(
        self,
        channel_id: str,
        *,
        name: str | None = None,
        position: int | None = None,
        is_private: bool | None = None,
        is_listed: bool | None = None,
        is_archived: bool | None = None,
        federation_access: str | None = None,
        theme_tag: str | None = _UNSET,
        scene_id: str | None = _UNSET,
        max_occupants: int | None = None,
    ) -> Channel:
        """Update a channel via ``PATCH /api/v1/channels/{channel_id}`` (requires owner/admin)."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if position is not None:
            payload["position"] = position
        if is_private is not None:
            payload["is_private"] = bool(is_private)
        if is_listed is not None:
            payload["is_listed"] = bool(is_listed)
        if is_archived is not None:
            payload["is_archived"] = bool(is_archived)
        if federation_access is not None:
            payload["federation_access"] = federation_access
        if theme_tag is not _UNSET:
            payload["theme_tag"] = theme_tag
        if scene_id is not _UNSET:
            payload["scene_id"] = scene_id
        if max_occupants is not None:
            payload["max_occupants"] = max_occupants
        data = (
            await self._request(
                "PATCH",
                f"/api/v1/channels/{quote(channel_id, safe='')}",
                json_body=payload,
            )
        ).json()
        return Channel.from_dict(data)

    async def get_channel_keys(
        self, channel_id: str, *, verify_tofu: bool = True
    ) -> list[DeviceKey]:
        evict_gen = self._cache_eviction_gen
        rows = (
            await self._request(
                "GET",
                f"/api/v1/channels/{channel_id}/keys",
                max_response_bytes=MAX_CHANNEL_KEYS_RESPONSE_BYTES,
            )
        ).json()
        keys = await asyncio.to_thread(
            self._parse_and_verify_device_keys,
            rows,
            verify_tofu=verify_tofu,
            cache_keys=False,
        )
        if evict_gen == self._cache_eviction_gen:
            for dk in keys:
                self._cache_device_key(dk)
        return keys

    async def _fetch_channel_keys_rate_limited(
        self, channel_id: str, *, verify_tofu: bool = True
    ) -> list[DeviceKey]:
        cid = channel_id.lower()
        inflight = self._channel_key_fetch_inflight.get(cid)
        if inflight is not None:
            return await inflight
        now = time.monotonic()
        last = self._channel_key_fetch_ts.get(cid)
        if last is not None and (now - last) < self._channel_key_refresh_cooldown:
            self._channel_key_fetch_ts.move_to_end(cid)
            return []
        evict_gen = self._cache_eviction_gen
        self._channel_key_fetch_ts[cid] = now
        self._channel_key_fetch_ts.move_to_end(cid)
        while len(self._channel_key_fetch_ts) > self._max_channel_fetch_ts_cache_size:
            self._channel_key_fetch_ts.popitem(last=False)

        async def _do_fetch() -> list[DeviceKey]:
            try:
                return await self.get_channel_keys(channel_id, verify_tofu=verify_tofu)
            except httpx.HTTPError:
                return []
            finally:
                if (
                    evict_gen != self._cache_eviction_gen
                    and self._channel_key_fetch_ts.get(cid) == now
                ):
                    self._channel_key_fetch_ts.pop(cid, None)
                self._channel_key_fetch_inflight.pop(cid, None)

        task = asyncio.create_task(_do_fetch())
        self._channel_key_fetch_inflight[cid] = task
        return await task

    async def get_dm_keys(self, dm_id: str, *, verify_tofu: bool = True) -> list[DeviceKey]:
        evict_gen = self._cache_eviction_gen
        rows = (
            await self._request(
                "GET",
                f"/api/v1/dms/{dm_id}/keys",
                max_response_bytes=MAX_CHANNEL_KEYS_RESPONSE_BYTES,
            )
        ).json()
        keys = await asyncio.to_thread(
            self._parse_and_verify_device_keys,
            rows,
            verify_tofu=verify_tofu,
            cache_keys=False,
        )
        if evict_gen == self._cache_eviction_gen:
            for dk in keys:
                self._cache_device_key(dk)
        return keys

    def _parse_and_verify_device_keys(
        self,
        rows: list[dict[str, Any]],
        *,
        verify_tofu: bool,
        cache_keys: bool = True,
    ) -> list[DeviceKey]:
        keys: list[DeviceKey] = []
        with self.tofu.batch():
            for r in rows:
                dk = DeviceKey(
                    user_id=str(r["user_id"]),
                    username=str(r.get("username", "")),
                    device_id=str(r["device_id"]),
                    ik_sig_pub=crypto.b64_decode(str(r["ik_sig_pub"])),
                    dk_kem_pub=crypto.b64_decode(str(r["dk_kem_pub"])),
                    device_self_sig=crypto.b64_decode(str(r["device_self_sig"])),
                    fingerprint_sha384=str(r["fingerprint_sha384"]),
                    is_bot=bool(r.get("is_bot", False)),
                    home_domain=(
                        str(r["home_domain"]) if r.get("home_domain") is not None else None
                    ),
                    is_guest=bool(r.get("is_guest", False)),
                )
                if verify_tofu:
                    self.tofu.verify_device_key(dk)
                if cache_keys:
                    self._cache_device_key(dk)
                keys.append(dk)
        return keys

    async def create_epoch(
        self,
        channel_id: str,
        epoch: int,
        *,
        rotation_reason: str = "manual",
    ) -> dict[str, Any]:
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{channel_id}/epochs",
            json_body={
                "epoch": epoch,
                "sender_device_id": self.device_id,
                "rotation_reason": rotation_reason,
            },
        )
        return dict(resp.json())

    async def wrap_and_upload_cek(
        self,
        channel_id: str,
        epoch: int,
        cek: bytes | None = None,
        *,
        recipients: list[DeviceKey] | None = None,
    ) -> bytes:
        """Verify recipient device self-sigs & TOFU pins, wrap CEK, and upload envelopes."""
        if self.sig_keypair is None:
            raise CampfireClientError("sig_keypair is required to sign CEK envelopes")
        actual_cek = os.urandom(crypto.AES256GCM_KEY_LEN) if cek is None else cek
        if recipients is None:
            # get_channel_keys(verify_tofu=True) verifies each device once with batched TOFU flush.
            peer_keys = await self.get_channel_keys(channel_id, verify_tofu=True)
        else:
            peer_keys = recipients

            def _verify_recipients() -> None:
                with self.tofu.batch():
                    for dk in peer_keys:
                        # ALWAYS verify device self-sig and TOFU pin before wrapping a CEK!
                        self.tofu.verify_device_key(dk)

            await asyncio.to_thread(_verify_recipients)
        envelopes: list[dict[str, str]] = []
        sig_priv = self.sig_keypair.private_key
        for dk in peer_keys:
            wrapped = await asyncio.to_thread(
                lambda dk=dk, sig_priv=sig_priv: crypto.wrap_cek_envelope(
                    cek=actual_cek,
                    channel_id=channel_id,
                    epoch=epoch,
                    sender_device_id=self.device_id,
                    recipient_device_id=dk.device_id,
                    recipient_dk_kem_pub=dk.dk_kem_pub,
                    sender_ik_sig_priv=sig_priv,
                )
            )
            envelopes.append(
                {
                    "recipient_device_id": dk.device_id,
                    "kem_ciphertext": crypto.b64_encode(wrapped.kem_ciphertext),
                    "wrapped_cek": crypto.b64_encode(wrapped.wrapped_cek),
                    "sender_sig": crypto.b64_encode(wrapped.sender_sig),
                }
            )
        for offset in range(0, len(envelopes), CEK_ENVELOPE_UPLOAD_BATCH_SIZE):
            batch = envelopes[offset : offset + CEK_ENVELOPE_UPLOAD_BATCH_SIZE]
            await self._request(
                "POST",
                f"/api/v1/channels/{channel_id}/envelopes",
                json_body={
                    "epoch": epoch,
                    "sender_device_id": self.device_id,
                    "envelopes": batch,
                },
                retry_on_429=True,
            )
        self.set_channel_cek(channel_id, epoch, actual_cek)
        return actual_cek

    async def fetch_and_unwrap_envelopes(
        self,
        channel_id: str,
        *,
        since_epoch: int | None = None,
        verify_tofu: bool = True,
    ) -> dict[int, bytes]:
        """Fetch CEK envelopes addressed to this device, verify signatures & TOFU, and cache."""
        if self.kem_keypair is None:
            raise CampfireClientError("kem_keypair is required to unwrap CEK envelopes")
        if since_epoch is None:
            latest = self.get_latest_channel_cek(channel_id)
            effective_since = (latest[0] + 1) if latest is not None else 1
        else:
            effective_since = since_epoch
        rows = (
            await self._request(
                "GET",
                f"/api/v1/channels/{channel_id}/envelopes/me",
                params={"device_id": self.device_id, "since_epoch": effective_since},
            )
        ).json()
        unwrapped_map: dict[int, bytes] = {}
        with self.tofu.batch():
            for r in rows:
                env = CekEnvelope(
                    channel_id=str(r["channel_id"]),
                    epoch=int(r["epoch"]),
                    sender_user_id=str(r["sender_user_id"]),
                    sender_device_id=str(r["sender_device_id"]),
                    sender_ik_sig_pub=crypto.b64_decode(str(r["sender_ik_sig_pub"])),
                    recipient_device_id=str(r["recipient_device_id"]),
                    kem_ciphertext=crypto.b64_decode(str(r["kem_ciphertext"])),
                    wrapped_cek=crypto.b64_decode(str(r["wrapped_cek"])),
                    sender_sig=crypto.b64_decode(str(r["sender_sig"])),
                )
                if verify_tofu:
                    raw_dk_kem = r.get("sender_dk_kem_pub")
                    raw_self_sig = r.get("sender_device_self_sig")
                    if isinstance(raw_dk_kem, str) and isinstance(raw_self_sig, str):
                        sender_dk_kem = crypto.b64_decode(raw_dk_kem)
                        sender_self_sig = crypto.b64_decode(raw_self_sig)
                        if not await asyncio.to_thread(
                            crypto.verify_device_self_sig,
                            env.sender_device_id,
                            env.sender_ik_sig_pub,
                            sender_dk_kem,
                            sender_self_sig,
                        ):
                            raise TofuKeyMismatchError(
                                f"Envelope sender device {env.sender_device_id} failed "
                                "device_self_sig verification"
                            )
                        fp = crypto.sig_fingerprint_sha384(env.sender_ik_sig_pub).hex()
                        self.tofu.verify_and_pin(f"device:{env.sender_device_id.lower()}", fp)
                    else:
                        cached = self._get_cached_device_key(env.sender_device_id)
                        if cached is None:
                            await self._fetch_channel_keys_rate_limited(
                                env.channel_id, verify_tofu=True
                            )
                            cached = self._get_cached_device_key(env.sender_device_id)
                        if cached is None:
                            raise TofuKeyMismatchError(
                                f"Cannot verify device_self_sig for envelope sender "
                                f"{env.sender_device_id}: not present in channel keys"
                            )
                        if cached.ik_sig_pub != env.sender_ik_sig_pub:
                            raise TofuKeyMismatchError(
                                f"Envelope sender_ik_sig_pub mismatch for device "
                                f"{env.sender_device_id}"
                            )
                        fp = crypto.sig_fingerprint_sha384(env.sender_ik_sig_pub).hex()
                        self.tofu.verify_and_pin(f"device:{env.sender_device_id.lower()}", fp)
                kem_priv = self.kem_keypair.private_key
                kem_pub = self.kem_keypair.public_key
                raw_merkle_root = r.get("merkle_root")
                if raw_merkle_root is not None:
                    raw_proof = r.get("merkle_proof")
                    raw_leaf_count = r.get("merkle_leaf_count")
                    from campfire_sdk import scale_pq

                    def _unwrap_merkle(
                        env: CekEnvelope = env,
                        kem_priv: bytes = kem_priv,
                        kem_pub: bytes = kem_pub,
                        raw_merkle_root: Any = raw_merkle_root,
                        raw_proof: Any = raw_proof,
                        raw_leaf_count: Any = raw_leaf_count,
                    ) -> bytes:
                        if (
                            not isinstance(raw_leaf_count, int)
                            or isinstance(raw_leaf_count, bool)
                            or raw_leaf_count < 1
                            or not isinstance(raw_proof, list)
                        ):
                            raise crypto.DecryptionError(
                                "Malformed Merkle-batch CEK envelope metadata"
                            )
                        root_sig_payload = scale_pq.build_merkle_root_sig_payload(
                            env.channel_id,
                            env.epoch,
                            env.sender_device_id,
                            raw_merkle_root,
                            raw_leaf_count,
                        )
                        if not crypto.sig_verify(
                            env.sender_ik_sig_pub,
                            root_sig_payload,
                            env.sender_sig,
                            domain_prefix=scale_pq.CEK_MERKLE_BATCH_SIG_DOMAIN,
                        ):
                            raise crypto.DecryptionError(
                                "Merkle-batch CEK root signature verification failed"
                            )
                        env_sig_payload = crypto.build_cek_envelope_sig_payload(
                            env.channel_id,
                            env.epoch,
                            env.sender_device_id,
                            env.recipient_device_id,
                            env.kem_ciphertext,
                            env.wrapped_cek,
                        )
                        if not scale_pq.verify_merkle_envelope_proof(
                            env_sig_payload,
                            raw_proof,
                            raw_merkle_root,
                            leaf_count=raw_leaf_count,
                        ):
                            raise crypto.DecryptionError(
                                "Merkle-batch CEK inclusion proof verification failed"
                            )
                        shared_secret = crypto.kem_decapsulate(
                            kem_priv, env.kem_ciphertext, recipient_dk_kem_pub=kem_pub
                        )
                        aad = crypto.build_cek_envelope_aad(
                            env.channel_id,
                            env.epoch,
                            env.sender_device_id,
                            env.recipient_device_id,
                        )
                        return crypto.aead_decrypt(
                            shared_secret, env.wrapped_cek[:12], env.wrapped_cek[12:], aad
                        )

                    cek = await asyncio.to_thread(_unwrap_merkle)
                else:
                    cek = await asyncio.to_thread(
                        crypto.unwrap_cek_envelope,
                        channel_id=env.channel_id,
                        epoch=env.epoch,
                        sender_device_id=env.sender_device_id,
                        recipient_device_id=env.recipient_device_id,
                        recipient_dk_kem_priv=kem_priv,
                        sender_ik_sig_pub=env.sender_ik_sig_pub,
                        kem_ciphertext=env.kem_ciphertext,
                        wrapped_cek=env.wrapped_cek,
                        sender_sig=env.sender_sig,
                        recipient_dk_kem_pub=kem_pub,
                    )
                self.set_channel_cek(env.channel_id, env.epoch, cek)
                unwrapped_map[env.epoch] = cek
        return unwrapped_map

    # ------------------------------------------------------------------
    # Encrypted Messaging
    # ------------------------------------------------------------------

    async def send_message(
        self,
        channel_id: str,
        content: str | MessageEnvelope | Embed,
        *,
        epoch: int | None = None,
        reply_to_id: str | None = None,
        message_id: str | None = None,
        message_type: str = "default",
        bridged_author: BridgedAuthor | Mapping[str, Any] | None = None,
        attachments: Sequence[Mapping[str, Any]] | None = None,
        deniable: bool = False,
        pad: bool = True,
    ) -> dict[str, Any]:
        if not deniable and self.sig_keypair is None:
            raise CampfireClientError("sig_keypair is required to sign messages")
        if not self.user_id:
            await self.get_me()
        assert self.user_id is not None

        dm_ratchet = self.get_dm_ratchet(channel_id)
        if deniable and dm_ratchet is None:
            raise CampfireClientError(
                "deniable_dm_v1 requires an active SPQR ratchet session for this 1:1 DM"
            )

        if epoch is None:
            latest = self.get_latest_channel_cek(channel_id)
            if latest is None:
                await self.fetch_and_unwrap_envelopes(channel_id)
                latest = self.get_latest_channel_cek(channel_id)
            if latest is None:
                raise MissingChannelKeyError(f"No CEK cached for channel {channel_id}")
            epoch, cek = latest
        else:
            cek_opt = self.get_channel_cek(channel_id, epoch)
            if cek_opt is None:
                raise MissingChannelKeyError(
                    f"No CEK cached for channel {channel_id} epoch {epoch}"
                )
            cek = cek_opt

        resolved_ba: BridgedAuthor | None = None
        if bridged_author is not None:
            resolved_ba = (
                bridged_author
                if isinstance(bridged_author, BridgedAuthor)
                else BridgedAuthor.from_dict(bridged_author)
            )
        att_list = [dict(a) for a in attachments] if attachments is not None else None

        if isinstance(content, str):
            env = build_text_envelope(
                content,
                bridged_author=resolved_ba,
                attachments=att_list,
            )
        elif isinstance(content, Embed):
            env = build_embed_envelope(content)
            if resolved_ba is not None or att_list is not None:
                env = MessageEnvelope(
                    v=env.v,
                    kind=env.kind,
                    body=env.body,
                    embed=env.embed,
                    buttons=env.buttons,
                    command=env.command,
                    args=env.args,
                    interaction=env.interaction,
                    toy=env.toy,
                    archived_origin=env.archived_origin,
                    bridged_author=(
                        resolved_ba if resolved_ba is not None else env.bridged_author
                    ),
                    attachments=(
                        tuple(att_list) if att_list is not None else env.attachments
                    ),
                    raw=env.raw,
                )
        else:
            env = content
            if resolved_ba is not None or att_list is not None:
                env = MessageEnvelope(
                    v=env.v,
                    kind=env.kind,
                    body=env.body,
                    embed=env.embed,
                    buttons=env.buttons,
                    command=env.command,
                    args=env.args,
                    interaction=env.interaction,
                    toy=env.toy,
                    archived_origin=env.archived_origin,
                    bridged_author=(
                        resolved_ba if resolved_ba is not None else env.bridged_author
                    ),
                    attachments=(
                        tuple(att_list) if att_list is not None else env.attachments
                    ),
                    raw=env.raw,
                )

        msg_id = message_id or str(uuid4())
        chain_index: int | None = None
        ratchet_header_dict: dict[str, Any] | None = None
        if dm_ratchet is not None:
            raw_pt = env.to_bytes()
            padded_pt = crypto.pad_message_payload(raw_pt) if pad else raw_pt
            frame = await asyncio.to_thread(dm_ratchet.encrypt, padded_pt)
            enc_nonce = frame.nonce
            enc_ciphertext = frame.ciphertext
            enc_aad = frame.aad
            chain_index = int(frame.header.msg_index)
            ratchet_header_dict = frame.header.to_dict()
            pending_init = getattr(dm_ratchet, "pending_pqxdh_init", None)
            if isinstance(pending_init, Mapping):
                ratchet_header_dict["pqxdh_init"] = dict(pending_init)
        else:
            encrypted = crypto.encrypt_message(
                cek=cek,
                channel_id=channel_id,
                obj_uuid=msg_id,
                author_id=self.user_id,
                epoch=epoch,
                plaintext=env.to_bytes(),
                reply_to_id=reply_to_id,
                pad=pad,
            )
            enc_nonce = encrypted.nonce
            enc_ciphertext = encrypted.ciphertext
            enc_aad = encrypted.aad
        sender_sig_b64: str | None = None
        if not deniable:
            assert self.sig_keypair is not None
            sig = await asyncio.to_thread(
                crypto.sign_message,
                self.sig_keypair.private_key,
                enc_aad,
                enc_nonce,
                enc_ciphertext,
            )
            sender_sig_b64 = crypto.b64_encode(sig)
        msg_body: dict[str, Any] = {
            "id": msg_id,
            "sender_device_id": self.device_id,
            "epoch": epoch,
            "reply_to_id": reply_to_id,
            "message_type": message_type,
            "nonce": crypto.b64_encode(enc_nonce),
            "ciphertext": crypto.b64_encode(enc_ciphertext),
            "sender_sig": sender_sig_b64,
        }
        if chain_index is not None and ratchet_header_dict is not None:
            msg_body["chain_index"] = chain_index
            msg_body["ratchet_header"] = ratchet_header_dict
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{channel_id}/messages",
            json_body=msg_body,
        )
        return dict(resp.json())

    async def import_messages_batch(
        self,
        channel_id: str,
        *,
        epoch: int,
        items: Sequence[Mapping[str, Any]],
        cek: bytes | None = None,
    ) -> dict[str, Any]:
        """Encrypt, sign, and upload a batch (1..100) of archived messages zero-knowledge.

        All plaintext bodies, author attributions, timestamps, and attachment metadata
        are encrypted strictly inside AES-256-GCM ciphertext before transmission.
        """
        if self.sig_keypair is None:
            raise CampfireClientError("sig_keypair is required to sign imported messages")
        _validate_positive_int("epoch", epoch)
        if not items or len(items) > 100:
            raise ValueError(f"import_messages_batch requires 1..100 items, got {len(items)}")
        if not self.user_id:
            await self.get_me()
        assert self.user_id is not None

        if cek is None:
            cached = self.get_channel_cek(channel_id, epoch)
            if cached is None:
                raise MissingChannelKeyError(
                    f"No CEK cached for channel {channel_id} epoch {epoch}"
                )
            actual_cek = cached
        else:
            if len(cek) != crypto.AES256GCM_KEY_LEN:
                raise ValueError(f"CEK must be {crypto.AES256GCM_KEY_LEN} bytes")
            actual_cek = cek

        author_id = self.user_id
        sig_priv = self.sig_keypair.private_key

        def _encrypt_and_sign_item(item: Mapping[str, Any]) -> dict[str, Any]:
            raw_id = item.get("id") if item.get("id") is not None else item.get("message_id")
            msg_id = str(raw_id) if raw_id is not None else str(uuid4())
            raw_reply = item.get("reply_to_id")
            reply_to_id = str(raw_reply) if raw_reply is not None else None
            msg_type = str(item.get("message_type", "default"))
            if msg_type not in ("default", "system"):
                raise ValueError(
                    f"Invalid imported message_type: {msg_type!r}; expected 'default' or 'system'"
                )
            raw_env = item.get("envelope")
            if isinstance(raw_env, MessageEnvelope):
                env = raw_env
            elif isinstance(item.get("body"), str):
                env = build_text_envelope(
                    item["body"],
                    archived_origin=item.get("archived_origin"),
                    attachments=item.get("attachments"),
                )
            else:
                raise ValueError("Each imported item must provide 'envelope' or string 'body'")

            encrypted = crypto.encrypt_message(
                cek=actual_cek,
                channel_id=channel_id,
                obj_uuid=msg_id,
                author_id=author_id,
                epoch=epoch,
                plaintext=env.to_bytes(),
                reply_to_id=reply_to_id,
            )
            if not (16 <= len(encrypted.ciphertext) <= 65536):
                raise ValueError(
                    f"Encrypted message ciphertext length {len(encrypted.ciphertext)} "
                    "outside 16..65536 byte wire limit"
                )
            sig = crypto.sign_message(
                sig_priv,
                encrypted.aad,
                encrypted.nonce,
                encrypted.ciphertext,
            )
            att_ids_raw = item.get("attachment_ids") or ()
            att_ids = [str(aid) for aid in att_ids_raw]
            wire: dict[str, Any] = {
                "id": msg_id,
                "epoch": epoch,
                "reply_to_id": reply_to_id,
                "message_type": msg_type,
                "nonce": crypto.b64_encode(encrypted.nonce),
                "ciphertext": crypto.b64_encode(encrypted.ciphertext),
                "sender_sig": crypto.b64_encode(sig),
                "attachment_ids": att_ids,
            }
            created_at = item.get("created_at")
            if isinstance(created_at, str) and created_at.strip():
                wire["created_at"] = created_at.strip()
            return wire

        encrypted_messages = await asyncio.to_thread(
            lambda: [_encrypt_and_sign_item(it) for it in items]
        )
        # Chunk serialized JSON payloads to <= 4 MiB so padded batches never trip Caddy's 10MB cap.
        max_chunk_bytes = 4 * 1024 * 1024
        chunks: list[list[dict[str, Any]]] = []
        current: list[dict[str, Any]] = []
        current_bytes = 64
        for msg in encrypted_messages:
            msg_bytes = len(json.dumps(msg, separators=(",", ":"))) + 1
            if current and current_bytes + msg_bytes > max_chunk_bytes:
                chunks.append(current)
                current = [msg]
                current_bytes = 64 + msg_bytes
            else:
                current.append(msg)
                current_bytes += msg_bytes
        if current:
            chunks.append(current)

        total_imported = 0
        total_skipped = 0
        last_resp: dict[str, Any] = {}
        for chunk in chunks:
            resp = await self._request(
                "POST",
                f"/api/v1/channels/{quote(channel_id, safe='')}/messages/import-batch",
                json_body={
                    "sender_device_id": self.device_id,
                    "messages": chunk,
                },
                retry_on_429=True,
            )
            data = dict(resp.json())
            last_resp = data
            total_imported += int(data.get("imported", data.get("imported_count", 0)) or 0)
            total_skipped += int(data.get("skipped", data.get("skipped_count", 0)) or 0)
        if len(chunks) > 1:
            if "imported" in last_resp:
                last_resp["imported"] = total_imported
            if "imported_count" in last_resp:
                last_resp["imported_count"] = total_imported
            if "skipped" in last_resp:
                last_resp["skipped"] = total_skipped
            if "skipped_count" in last_resp:
                last_resp["skipped_count"] = total_skipped
        return last_resp

    async def send_toy_event(
        self,
        channel_id: str,
        toy_event: ToyEvent,
        *,
        epoch: int | None = None,
        reply_to_id: str | None = None,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        """Send an E2EE ``kind='toy_event'`` message signed with Hybrid PQ keys."""
        if not isinstance(toy_event, ToyEvent):
            raise TypeError("toy_event must be a ToyEvent instance")
        env = build_toy_event_envelope(toy_event)
        return await self.send_message(
            channel_id,
            env,
            epoch=epoch,
            reply_to_id=reply_to_id,
            message_id=message_id,
        )

    async def edit_message(
        self,
        channel_id: str,
        message_id: str,
        content: str | MessageEnvelope | Embed,
        *,
        epoch: int | None = None,
        deniable: bool = False,
        pad: bool = True,
    ) -> dict[str, Any]:
        if deniable:
            raise CampfireClientError(
                "deniable_dm_v1 static-CEK edits are disallowed; edits must carry sender_sig"
            )
        if not deniable and self.sig_keypair is None:
            raise CampfireClientError("sig_keypair is required to sign message edits")
        if not self.user_id:
            await self.get_me()
        assert self.user_id is not None

        if epoch is None:
            latest = self.get_latest_channel_cek(channel_id)
            if latest is None:
                raise MissingChannelKeyError(f"No CEK cached for channel {channel_id}")
            epoch, cek = latest
        else:
            cek_opt = self.get_channel_cek(channel_id, epoch)
            if cek_opt is None:
                raise MissingChannelKeyError(
                    f"No CEK cached for channel {channel_id} epoch {epoch}"
                )
            cek = cek_opt

        if isinstance(content, str):
            env = build_text_envelope(content)
        elif isinstance(content, Embed):
            env = build_embed_envelope(content)
        else:
            env = content

        encrypted = crypto.encrypt_message_edit(
            cek=cek,
            channel_id=channel_id,
            message_id=message_id,
            author_id=self.user_id,
            epoch=epoch,
            plaintext=env.to_bytes(),
            pad=pad,
        )
        sender_sig_b64: str | None = None
        if not deniable:
            assert self.sig_keypair is not None
            sig = await asyncio.to_thread(
                crypto.sign_message_edit,
                self.sig_keypair.private_key,
                encrypted.aad,
                encrypted.nonce,
                encrypted.ciphertext,
            )
            sender_sig_b64 = crypto.b64_encode(sig)
        resp = await self._request(
            "PATCH",
            f"/api/v1/channels/{channel_id}/messages/{message_id}",
            json_body={
                "sender_device_id": self.device_id,
                "epoch": epoch,
                "nonce": crypto.b64_encode(encrypted.nonce),
                "ciphertext": crypto.b64_encode(encrypted.ciphertext),
                "sender_sig": sender_sig_b64,
            },
        )
        return dict(resp.json())

    async def delete_message(self, channel_id: str, message_id: str) -> None:
        await self._request("DELETE", f"/api/v1/channels/{channel_id}/messages/{message_id}")

    async def list_messages_page(
        self,
        channel_id: str,
        *,
        limit: int = 50,
        before: str | None = None,
        before_id: str | None = None,
        before_created_at: str | None = None,
        require_valid_signature: bool = True,
        allow_deniable_1to1: bool = False,
        skip_undecryptable: bool = True,
        auto_fetch_envelopes: bool = True,
        channel_is_archived: bool = False,
        active_bridges: Sequence[BridgeBadge | Mapping[str, Any]] = (),
        known_campfire_handles: Sequence[str] | set[str] | frozenset[str] = (),
        local_home_domain: str | None = None,
    ) -> MessageHistoryPage:
        clamped_limit = max(1, min(100, int(limit)))
        params: dict[str, Any] = {"paginated": "true", "limit": clamped_limit}
        cursor_id = before_id or before
        if cursor_id:
            params["before_id"] = cursor_id
        if before_created_at:
            params["before_created_at"] = before_created_at

        raw = (
            await self._request("GET", f"/api/v1/channels/{channel_id}/messages", params=params)
        ).json()
        is_page = isinstance(raw, dict)
        rows = raw.get("messages", []) if is_page else (raw if isinstance(raw, list) else [])
        has_more = bool(raw.get("has_more", False)) if is_page else False
        next_before_id = (
            str(raw["next_before_id"]) if (is_page and raw.get("next_before_id")) else None
        )
        next_before_created_at = (
            str(raw["next_before_created_at"])
            if (is_page and raw.get("next_before_created_at"))
            else None
        )

        messages: list[DecryptedMessage] = []
        skipped: list[UndecryptableMessageEntry] = []
        missing_epochs: set[int] = set()
        attempted_envelope_fetch = False

        for r in rows:
            if r.get("deleted_at") is not None:
                continue
            epoch = int(r.get("epoch", 0))
            if self.get_channel_cek(channel_id, epoch) is None:
                if auto_fetch_envelopes and not attempted_envelope_fetch:
                    attempted_envelope_fetch = True
                    try:
                        await self.fetch_and_unwrap_envelopes(channel_id, since_epoch=1)
                    except TofuKeyMismatchError:
                        raise
                    except CampfireClientError as exc:
                        if getattr(exc, "status_code", None) == 401:
                            raise
                    except Exception:
                        pass
                if self.get_channel_cek(channel_id, epoch) is None:
                    miss_err = MissingChannelKeyError(
                        f"No CEK available for channel {channel_id} epoch {epoch}"
                    )
                    if not skip_undecryptable:
                        raise miss_err
                    if epoch > 0:
                        missing_epochs.add(epoch)
                    skipped.append(
                        UndecryptableMessageEntry(
                            id=str(r.get("id", "")),
                            channel_id=str(r.get("channel_id", channel_id)),
                            author_id=str(r.get("author_id", "")),
                            sender_device_id=str(r.get("sender_device_id", "")),
                            epoch=epoch,
                            created_at=str(r["created_at"]) if r.get("created_at") else None,
                            reason="missing_key",
                            detail=str(miss_err),
                        )
                    )
                    continue
            try:
                messages.append(
                    await self.decrypt_message_payload(
                        r,
                        require_valid_signature=require_valid_signature,
                        allow_deniable_1to1=allow_deniable_1to1,
                        channel_is_archived=channel_is_archived,
                        active_bridges=active_bridges,
                        known_campfire_handles=known_campfire_handles,
                        local_home_domain=local_home_domain,
                    )
                )
            except TofuKeyMismatchError:
                raise
            except Exception as exc:
                if not skip_undecryptable:
                    raise
                detail = str(exc)
                low = detail.lower()
                if isinstance(exc, MissingChannelKeyError):
                    reason = "missing_key"
                    if epoch > 0:
                        missing_epochs.add(epoch)
                elif "unknown sender device" in low:
                    reason = "unknown_device"
                elif "signature" in low:
                    reason = "invalid_signature"
                else:
                    reason = "decrypt_failed"
                skipped.append(
                    UndecryptableMessageEntry(
                        id=str(r.get("id", "")),
                        channel_id=str(r.get("channel_id", channel_id)),
                        author_id=str(r.get("author_id", "")),
                        sender_device_id=str(r.get("sender_device_id", "")),
                        epoch=epoch,
                        created_at=str(r["created_at"]) if r.get("created_at") else None,
                        reason=reason,
                        detail=detail,
                    )
                )

        return MessageHistoryPage(
            messages=messages,
            has_more=has_more,
            next_before_id=next_before_id,
            next_before_created_at=next_before_created_at,
            skipped=skipped,
            missing_epochs=sorted(missing_epochs),
        )

    async def list_messages(
        self,
        channel_id: str,
        *,
        before: str | None = None,
        before_id: str | None = None,
        before_created_at: str | None = None,
        limit: int = 50,
        require_valid_signature: bool = True,
        allow_deniable_1to1: bool = False,
        skip_undecryptable: bool = True,
        auto_fetch_envelopes: bool = True,
        channel_is_archived: bool = False,
        active_bridges: Sequence[BridgeBadge | Mapping[str, Any]] = (),
        known_campfire_handles: Sequence[str] | set[str] | frozenset[str] = (),
        local_home_domain: str | None = None,
    ) -> list[DecryptedMessage]:
        page = await self.list_messages_page(
            channel_id,
            limit=limit,
            before=before,
            before_id=before_id,
            before_created_at=before_created_at,
            require_valid_signature=require_valid_signature,
            allow_deniable_1to1=allow_deniable_1to1,
            skip_undecryptable=skip_undecryptable,
            auto_fetch_envelopes=auto_fetch_envelopes,
            channel_is_archived=channel_is_archived,
            active_bridges=active_bridges,
            known_campfire_handles=known_campfire_handles,
            local_home_domain=local_home_domain,
        )
        return page.messages

    async def iter_messages(
        self,
        channel_id: str,
        *,
        page_size: int = 50,
        max_messages: int | None = None,
        require_valid_signature: bool = True,
        allow_deniable_1to1: bool = False,
        skip_undecryptable: bool = True,
        auto_fetch_envelopes: bool = True,
        channel_is_archived: bool = False,
        active_bridges: Sequence[BridgeBadge | Mapping[str, Any]] = (),
        known_campfire_handles: Sequence[str] | set[str] | frozenset[str] = (),
        local_home_domain: str | None = None,
    ) -> AsyncIterator[DecryptedMessage]:
        """Yield decrypted messages from newest to oldest across paginated history."""
        if max_messages is not None and max_messages <= 0:
            return
        clamped_page_size = max(1, min(100, int(page_size)))
        yielded = 0
        before_id: str | None = None
        before_created_at: str | None = None
        seen_cursors: set[tuple[str | None, str | None]] = set()
        while True:
            req_limit = clamped_page_size
            if max_messages is not None:
                req_limit = min(req_limit, max_messages - yielded)
            page = await self.list_messages_page(
                channel_id,
                limit=req_limit,
                before_id=before_id,
                before_created_at=before_created_at,
                require_valid_signature=require_valid_signature,
                allow_deniable_1to1=allow_deniable_1to1,
                skip_undecryptable=skip_undecryptable,
                auto_fetch_envelopes=auto_fetch_envelopes,
                channel_is_archived=channel_is_archived,
                active_bridges=active_bridges,
                known_campfire_handles=known_campfire_handles,
                local_home_domain=local_home_domain,
            )
            for msg in page.messages:
                yield msg
                yielded += 1
                if max_messages is not None and yielded >= max_messages:
                    return
            if not page.has_more:
                return
            next_cursor = (page.next_before_created_at, page.next_before_id)
            if (not page.next_before_id and not page.next_before_created_at) or (
                next_cursor in seen_cursors
            ):
                return
            seen_cursors.add(next_cursor)
            before_id = page.next_before_id
            before_created_at = page.next_before_created_at

    async def decrypt_message_payload(
        self,
        row: Mapping[str, Any],
        *,
        require_valid_signature: bool = True,
        allow_deniable_1to1: bool = False,
        channel_is_archived: bool = False,
        active_bridges: Sequence[BridgeBadge | Mapping[str, Any]] = (),
        known_campfire_handles: Sequence[str] | set[str] | frozenset[str] = (),
        local_home_domain: str | None = None,
    ) -> DecryptedMessage:
        channel_id = str(row["channel_id"])
        epoch = int(row["epoch"])
        cek = self.get_channel_cek(channel_id, epoch)
        if cek is None:
            latest = self.get_latest_channel_cek(channel_id)
            since_epoch = (latest[0] + 1) if (latest is not None and epoch > latest[0]) else 1
            await self.fetch_and_unwrap_envelopes(channel_id, since_epoch=since_epoch)
            cek = self.get_channel_cek(channel_id, epoch)
        if cek is None:
            raise MissingChannelKeyError(
                f"No CEK available for channel {channel_id} epoch {epoch}"
            )
        msg_id = str(row["id"])
        raw_ratchet_hdr = row.get("ratchet_header")
        has_ratchet = row.get("chain_index") is not None or raw_ratchet_hdr is not None
        dm_ratchet = self.get_dm_ratchet(channel_id) if has_ratchet else None
        if (
            has_ratchet
            and dm_ratchet is None
            and isinstance(raw_ratchet_hdr, Mapping)
            and isinstance(raw_ratchet_hdr.get("pqxdh_init"), Mapping)
            and self._pqxdh_responder is not None
        ):
            import inspect

            init_meta = raw_ratchet_hdr["pqxdh_init"]
            resp_dev = str(init_meta.get("resp_device_id") or "").strip().lower()
            if resp_dev and self.device_id and resp_dev == self.device_id.strip().lower():
                bootstrapped = self._pqxdh_responder(channel_id, init_meta)
                if inspect.isawaitable(bootstrapped):
                    bootstrapped = await bootstrapped
                if bootstrapped is not None:
                    self.set_dm_ratchet(channel_id, bootstrapped)
                    dm_ratchet = bootstrapped
        if has_ratchet and (dm_ratchet is None or not isinstance(raw_ratchet_hdr, Mapping)):
            raise crypto.CampfireCryptoError(
                f"unsupported_ratchet_envelope: message {msg_id} uses Phase 14.5 ratchet headers"
            )
        author_id = str(row["author_id"])
        sender_device_id = str(row["sender_device_id"])
        reply_to_id = row.get("reply_to_id")
        nonce = crypto.b64_decode(str(row["nonce"]))
        ciphertext = crypto.b64_decode(str(row["ciphertext"]))
        raw_sig = row.get("sender_sig")
        if raw_sig is None:
            has_sig = False
            sender_sig = b""
        elif isinstance(raw_sig, str) and len(raw_sig) > 0:
            has_sig = True
            try:
                sender_sig = crypto.b64_decode(raw_sig)
            except Exception as exc:
                if require_valid_signature:
                    raise crypto.CampfireCryptoError(
                        f"Malformed sender_sig on message {msg_id}"
                    ) from exc
                sender_sig = b""
        else:
            if require_valid_signature:
                raise crypto.CampfireCryptoError(f"Malformed sender_sig on message {msg_id}")
            has_sig = True
            sender_sig = b""
        msg_type = str(row.get("message_type", "default"))
        deniable_accepted = (
            allow_deniable_1to1
            and not has_sig
            and msg_type == "default"
            and has_ratchet
            and dm_ratchet is not None
        )
        sig_valid = False
        sender_key = None
        if has_sig:
            sender_key = self._get_cached_device_key(sender_device_id)
            if sender_key is None:
                await self._fetch_channel_keys_rate_limited(channel_id, verify_tofu=True)
                sender_key = self._get_cached_device_key(sender_device_id)
        elif deniable_accepted:
            sender_key = self._get_cached_device_key(sender_device_id)
            if sender_key is None:
                await self._fetch_channel_keys_rate_limited(channel_id, verify_tofu=True)
                sender_key = self._get_cached_device_key(sender_device_id)
            if require_valid_signature and (
                sender_key is None
                or (
                    getattr(sender_key, "user_id", None)
                    and str(sender_key.user_id).lower() != author_id.lower()
                )
            ):
                raise crypto.CampfireCryptoError(
                    f"Deniable 1:1 DM {msg_id} sender device {sender_device_id} "
                    "is missing or does not belong to author"
                )

        if has_ratchet and dm_ratchet is not None and isinstance(raw_ratchet_hdr, Mapping):
            from campfire_sdk.ratchet import SpqrCiphertext, SpqrHeader, _build_spqr_aad

            spqr_hdr = SpqrHeader.from_dict(raw_ratchet_hdr)
            spqr_aad = _build_spqr_aad(dm_ratchet.dm_id, spqr_hdr)
            if sender_key is not None and sender_sig:
                sig_valid = await asyncio.to_thread(
                    crypto.verify_message_sig,
                    sender_key.ik_sig_pub,
                    spqr_aad,
                    nonce,
                    ciphertext,
                    sender_sig,
                )
            if require_valid_signature and not sig_valid and not deniable_accepted:
                raise crypto.CampfireCryptoError(
                    f"Message {msg_id} from device {sender_device_id} failed hybrid "
                    "Ed25519+ML-DSA-65 ratchet signature verification"
                )
            padded_pt = await asyncio.to_thread(
                dm_ratchet.decrypt,
                SpqrCiphertext(header=spqr_hdr, nonce=nonce, ciphertext=ciphertext, aad=spqr_aad),
            )
            plaintext = crypto.unpad_message_payload(padded_pt)
        elif row.get("edited_at"):
            edit_aad = crypto.build_message_edit_aad(channel_id, msg_id, author_id, epoch)
            if sender_key is not None and sender_sig:
                sig_valid = await asyncio.to_thread(
                    crypto.verify_message_edit_sig,
                    sender_key.ik_sig_pub,
                    edit_aad,
                    nonce,
                    ciphertext,
                    sender_sig,
                )
            if require_valid_signature and not sig_valid and not deniable_accepted:
                raise crypto.CampfireCryptoError(
                    f"Message {msg_id} from device {sender_device_id} failed hybrid "
                    "Ed25519+ML-DSA-65 edit signature verification"
                )
            plaintext = crypto.decrypt_message_edit(
                cek=cek,
                channel_id=channel_id,
                message_id=msg_id,
                author_id=author_id,
                epoch=epoch,
                nonce=nonce,
                ciphertext=ciphertext,
            )
        else:
            aad = crypto.build_message_aad(channel_id, msg_id, author_id, epoch, reply_to_id)
            if sender_key is not None and sender_sig:
                sig_valid = await asyncio.to_thread(
                    crypto.verify_message_sig,
                    sender_key.ik_sig_pub,
                    aad,
                    nonce,
                    ciphertext,
                    sender_sig,
                )
            if require_valid_signature and not sig_valid and not deniable_accepted:
                raise crypto.CampfireCryptoError(
                    f"Message {msg_id} from device {sender_device_id} failed hybrid "
                    "Ed25519+ML-DSA-65 signature verification"
                )
            plaintext = crypto.decrypt_message(
                cek=cek,
                channel_id=channel_id,
                obj_uuid=msg_id,
                author_id=author_id,
                epoch=epoch,
                nonce=nonce,
                ciphertext=ciphertext,
                reply_to_id=reply_to_id,
            )
        env = parse_message_envelope(plaintext, unpad=False)
        return DecryptedMessage(
            id=msg_id,
            channel_id=channel_id,
            author_id=author_id,
            sender_device_id=sender_device_id,
            epoch=epoch,
            envelope=env,
            signature_valid=sig_valid,
            reply_to_id=str(reply_to_id) if reply_to_id else None,
            message_type=str(row.get("message_type", "default")),
            created_at=str(row["created_at"]) if row.get("created_at") else None,
            edited_at=str(row["edited_at"]) if row.get("edited_at") else None,
            archived_origin=resolve_archived_origin(
                env, channel_is_archived=channel_is_archived
            ),
            bridged_author=resolve_bridged_author(
                author_id,
                env.bridged_author,
                active_bridges=tuple(active_bridges),
                known_campfire_handles=known_campfire_handles,
                local_home_domain=local_home_domain,
            ),
            deniable=deniable_accepted,
            requires_delivery_ack=bool(row.get("requires_delivery_ack", False)),
        )

    # ------------------------------------------------------------------
    # DMs, Friends & Avatars (Phase 5.1 + Phase 6 Group DMs)
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_dm_thread(r: Mapping[str, Any]) -> DmThread:
        peer = r.get("peer") if isinstance(r.get("peer"), Mapping) else None
        raw_participants = r.get("participants") or []
        participants = tuple(
            DmParticipant(
                id=str(p["id"]),
                username=str(p["username"]),
                handle=str(p["handle"]),
                display_name=str(p["display_name"]),
                has_avatar=bool(p.get("has_avatar", False)),
                avatar_sha256=p.get("avatar_sha256"),
                presence=p.get("presence"),
            )
            for p in raw_participants
            if isinstance(p, Mapping)
        )
        return DmThread(
            dm_id=str(r["dm_id"]),
            channel_id=str(r["channel_id"]),
            peer_id=str(peer["id"]) if peer is not None else "",
            peer_username=str(peer["username"]) if peer is not None else "",
            peer_handle=str(peer["handle"]) if peer is not None else "",
            peer_display_name=str(peer["display_name"]) if peer is not None else "",
            current_key_epoch=int(r.get("current_key_epoch", 1)),
            unread_count=int(r.get("unread_count", 0)),
            muted=bool(r.get("muted", False)),
            last_message_at=r.get("last_message_at"),
            is_group=bool(r.get("is_group", False)),
            owner_id=str(r["owner_id"]) if r.get("owner_id") else None,
            name_ciphertext_b64=r.get("name_ciphertext_b64"),
            name_nonce_b64=r.get("name_nonce_b64"),
            participants=participants,
            disappearing_ttl_seconds=r.get("disappearing_ttl_seconds"),
            retention_mode=str(r.get("retention_mode") or "archive"),
            peer_trust_tier=(
                str(r["peer_trust_tier"])
                if isinstance(r.get("peer_trust_tier"), str)
                else None
            ),
            is_peered_domain=(
                r["is_peered_domain"]
                if isinstance(r.get("is_peered_domain"), bool)
                else None
            ),
        )

    async def list_dms(self) -> list[DmThread]:
        rows = (await self._request("GET", "/api/v1/dms")).json()
        return [self._parse_dm_thread(r) for r in rows]

    async def create_dm(
        self, *, peer_user_id: str | None = None, peer_handle: str | None = None
    ) -> DmThread:
        """Create or fetch a 1:1 DM by local user ID or ``username`` / ``username@domain``."""
        body: dict[str, str] = {}
        if peer_user_id is not None:
            body["peer_user_id"] = peer_user_id
        if peer_handle is not None:
            body["peer_handle"] = peer_handle.strip().lower()
        r = (await self._request("POST", "/api/v1/dms", json_body=body)).json()
        return self._parse_dm_thread(r)

    async def create_group_dm(
        self,
        member_user_ids: list[str] | tuple[str, ...],
        *,
        name_ciphertext_b64: str | None = None,
        name_nonce_b64: str | None = None,
    ) -> DmThread:
        """Create a zero-plaintext E2EE Group DM (3..16 total local non-bot members)."""
        if (name_ciphertext_b64 is None) != (name_nonce_b64 is None):
            raise ValueError(
                "name_ciphertext_b64 and name_nonce_b64 must both be provided or both omitted"
            )
        body: dict[str, Any] = {"member_user_ids": list(member_user_ids)}
        if name_ciphertext_b64 is not None and name_nonce_b64 is not None:
            body["name_ciphertext_b64"] = name_ciphertext_b64
            body["name_nonce_b64"] = name_nonce_b64
        r = (await self._request("POST", "/api/v1/dms/group", json_body=body)).json()
        return self._parse_dm_thread(r)

    async def add_group_dm_member(self, dm_id: str, user_id: str) -> DmThread:
        """Add a member to an E2EE Group DM (owner only, triggers CEK rotation)."""
        r = (
            await self._request(
                "POST",
                f"/api/v1/dms/{dm_id}/members",
                json_body={"user_id": user_id},
            )
        ).json()
        return self._parse_dm_thread(r)

    async def remove_group_dm_member(self, dm_id: str, user_id: str) -> None:
        """Leave a group DM (self) or kick a member (owner only)."""
        await self._request("DELETE", f"/api/v1/dms/{dm_id}/members/{user_id}")

    async def update_group_dm_name(
        self,
        dm_id: str,
        name_ciphertext_b64: str | None,
        name_nonce_b64: str | None,
    ) -> DmThread:
        """Update the encrypted group DM name (owner only)."""
        if (name_ciphertext_b64 is None) != (name_nonce_b64 is None):
            raise ValueError(
                "name_ciphertext_b64 and name_nonce_b64 must both be provided or both omitted"
            )
        r = (
            await self._request(
                "PATCH",
                f"/api/v1/dms/{dm_id}",
                json_body={
                    "name_ciphertext_b64": name_ciphertext_b64,
                    "name_nonce_b64": name_nonce_b64,
                },
            )
        ).json()
        return self._parse_dm_thread(r)

    async def list_friends(self) -> list[FriendEntry]:
        rows = (await self._request("GET", "/api/v1/friends")).json()
        return [
            FriendEntry(
                id=str(r["id"]),
                peer_user_id=str(r["peer_user_id"]) if r.get("peer_user_id") else None,
                peer_handle=str(r["peer_handle"]),
                peer_domain=str(r["peer_domain"]),
                status=str(r["status"]),
                display_name=r.get("display_name"),
                presence=r.get("presence"),
            )
            for r in rows
        ]

    async def send_friend_request(
        self, handle: str, *, intro_token: str | None = None
    ) -> dict[str, Any]:
        """Send a friend request to a handle or ``campfire://contact/...`` URI."""
        raw = handle.strip()
        parsed_intro: str | None = None
        if raw.lower().startswith("campfire://contact/"):
            parsed_cc = crypto.parse_contact_card_uri(raw)
            norm_handle = parsed_cc.handle.strip().lower()
            parsed_intro = parsed_cc.intro_token.strip() or None
        else:
            norm_handle = raw.lower()
        eff_intro = (intro_token.strip() if intro_token else None) or parsed_intro
        body: dict[str, Any] = {"handle": norm_handle}
        if eff_intro:
            body["intro_token"] = eff_intro
        return dict(
            (await self._request("POST", "/api/v1/friends/request", json_body=body)).json()
        )

    # ------------------------------------------------------------------
    # Federation & Guest Passports (Phase 8)
    # ------------------------------------------------------------------

    async def list_federation_peers(self) -> list[FederationPeer]:
        """List peered trusted servers visible to local human members."""
        rows = (await self._request("GET", "/api/v1/federation/peers")).json()
        return [
            FederationPeer(
                domain=str(r["domain"]),
                community_name=str(r["community_name"]),
                fingerprint_sha384=str(r["fingerprint_sha384"]),
                status=str(r["status"]),
                allow_campfires=bool(r.get("allow_campfires", False)),
                allow_text_channels=bool(r.get("allow_text_channels", False)),
                allow_stream_broadcast=bool(r.get("allow_stream_broadcast", False)),
                max_concurrent_guests=int(r.get("max_concurrent_guests", 0)),
            )
            for r in rows
        ]

    async def mint_guest_passport(
        self,
        target_domain: str,
        *,
        channel_id: str | None = None,
        ttl_seconds: int = crypto.PASSPORT_MAX_TTL_SECONDS,
    ) -> GuestPassportResponse:
        """Mint a short-lived Hybrid PQ Guest Passport (``cfp1.``) for a peered server."""
        if ttl_seconds < 1 or ttl_seconds > crypto.PASSPORT_MAX_TTL_SECONDS:
            raise ValueError(
                f"ttl_seconds must be between 1 and {crypto.PASSPORT_MAX_TTL_SECONDS}"
            )
        body: dict[str, Any] = {
            "target_domain": target_domain.strip().lower(),
            "ttl_seconds": ttl_seconds,
        }
        if channel_id is not None:
            body["channel_id"] = channel_id
        data = (
            await self._request("POST", "/api/v1/federation/passports", json_body=body)
        ).json()
        return GuestPassportResponse(
            passport=str(data["passport"]),
            target_domain=str(data["target_domain"]),
            expires_in_seconds=int(data["expires_in_seconds"]),
            exp=int(data["exp"]),
            jti=str(data["jti"]),
        )

    async def exchange_guest_passport(
        self,
        passport: str,
        *,
        apply_token: bool = True,
    ) -> GuestExchangeResponse:
        """Exchange a ``cfp1.`` Guest Passport for a non-refreshable guest access token."""
        data = (
            await self._request(
                "POST",
                "/api/v1/federation/guest/exchange",
                json_body={"passport": passport.strip()},
                auth=False,
            )
        ).json()
        u = data["user"]
        user = UserPublic(
            id=str(u["id"]),
            username=str(u["username"]),
            display_name=str(u["display_name"]),
            home_domain=str(u["home_domain"]),
            handle=str(u["handle"]),
            role=str(u["role"]),
            is_bot=bool(u.get("is_bot", False)),
            is_remote=bool(u.get("is_remote", False)),
            has_avatar=bool(u.get("has_avatar", False)),
            avatar_sha256=u.get("avatar_sha256"),
            mfa_enabled=bool(u.get("mfa_enabled", False)),
            default_avatar_preset_id=(
                str(u["default_avatar_preset_id"])
                if u.get("default_avatar_preset_id") is not None
                else None
            ),
        )
        channels = tuple(
            GuestChannelSummary(
                id=str(ch["id"]),
                name=str(ch["name"]),
                type=str(ch["type"]),
                federation_access=str(ch["federation_access"]),
                current_key_epoch=int(ch["current_key_epoch"]),
                max_occupants=int(ch["max_occupants"]),
                scene_id=ch.get("scene_id"),
            )
            for ch in data.get("accessible_channels", ())
        )
        res = GuestExchangeResponse(
            access_token=str(data["access_token"]),
            expires_in_seconds=int(data["expires_in_seconds"]),
            user=user,
            device_id=str(data["device_id"]),
            peer_domain=str(data["peer_domain"]),
            accessible_channels=channels,
            allow_stream_broadcast=bool(data.get("allow_stream_broadcast", False)),
        )
        if apply_token:
            self._access_token = res.access_token
            self._refresh_token = None
            self.device_id = res.device_id
            self.user_id = res.user.id
        return res

    async def guest_enter_channel(self, channel_id: str) -> GuestChannelEnterResponse:
        """Enter a federated channel as a guest (zero-history grant)."""
        data = (
            await self._request("POST", f"/api/v1/channels/{channel_id}/guest/enter")
        ).json()
        return GuestChannelEnterResponse(
            channel_id=str(data["channel_id"]),
            min_epoch=int(data["min_epoch"]),
            current_key_epoch=int(data["current_key_epoch"]),
            cek_rotation_required=bool(data["cek_rotation_required"]),
            expires_at=str(data["expires_at"]),
        )

    async def guest_leave_channel(self, channel_id: str) -> GuestChannelLeaveResponse:
        """Leave a federated channel as a guest and revoke the guest grant."""
        data = (
            await self._request("POST", f"/api/v1/channels/{channel_id}/guest/leave")
        ).json()
        return GuestChannelLeaveResponse(
            channel_id=str(data["channel_id"]),
            left=bool(data["left"]),
            cek_rotation_required=bool(data["cek_rotation_required"]),
        )

    # ------------------------------------------------------------------
    # "The Campsite" Discovery Graph & Nexus Directory (Phase 9)
    # ------------------------------------------------------------------

    async def get_server_card(
        self,
        *,
        expected_domain: str | None = None,
        expected_fingerprint: str | None = None,
        allow_loopback_http: bool = False,
        allowlist_hosts: Sequence[str] = (),
        now: datetime | int | float | None = None,
    ) -> VerifiedServerCard:
        """Fetch and PQ-verify ``GET /api/v1/federation/card``."""
        data = (
            await self._request("GET", "/api/v1/federation/card", auth=False)
        ).json()
        target_domain = (
            expected_domain
            if expected_domain is not None
            else (_normalize_hostname(urlsplit(self.base_url).hostname) or None)
        )
        return await asyncio.to_thread(
            crypto.verify_server_card_envelope,
            data,
            expected_domain=target_domain,
            expected_fingerprint=expected_fingerprint,
            allow_loopback_http=allow_loopback_http,
            allowlist_hosts=tuple(allowlist_hosts),
            now=now,
        )

    async def get_federation_directory(
        self,
        *,
        verify: bool = True,
        allow_loopback_http: bool = False,
        allowlist_hosts: Sequence[str] = (),
        now: datetime | int | float | None = None,
    ) -> DirectoryResponse:
        """Fetch ``GET /api/v1/federation/directory`` (local auth) and verify cards."""
        data = (await self._request("GET", "/api/v1/federation/directory")).json()
        base_domain = _normalize_hostname(urlsplit(self.base_url).hostname) or None

        raw_local = data.get("local_card")
        local_card: VerifiedServerCard | None = None
        allow_hosts_tuple = tuple(allowlist_hosts)
        if isinstance(raw_local, dict):
            if verify:
                local_card = await asyncio.to_thread(
                    crypto.verify_server_card_envelope,
                    raw_local,
                    expected_domain=base_domain,
                    allow_loopback_http=allow_loopback_http,
                    allowlist_hosts=allow_hosts_tuple,
                    now=now,
                )
            else:
                card_obj = ServerCard.from_dict(raw_local["card"])
                local_card = VerifiedServerCard(
                    domain=card_obj.domain,
                    card=card_obj,
                    signature=str(raw_local["signature"]),
                    fingerprint_sha384=card_obj.server_sig_fingerprint_sha384,
                    issued_at=crypto._card_parse_utc_iso(
                        card_obj.issued_at, field_name="issued_at"
                    ),
                    expires_at=crypto._card_parse_utc_iso(
                        card_obj.expires_at, field_name="expires_at"
                    ),
                    raw_card=dict(raw_local["card"]),
                    signature_verified=False,
                )

        entries: list[DirectoryCardEntry] = []
        raw_cards_to_verify: list[tuple[int, dict[str, Any]]] = []
        for raw_entry in data.get("cards", ()):
            if not isinstance(raw_entry, dict):
                continue
            hop = raw_entry.get("hop_distance")
            if isinstance(hop, bool) or not isinstance(hop, int):
                continue
            if hop < 1 or hop > crypto.DISCOVERY_MAX_HOP_DISTANCE:
                continue
            if verify:
                raw_cards_to_verify.append((hop, raw_entry))
            else:
                raw_card = raw_entry.get("card")
                raw_sig = raw_entry.get("signature")
                if not isinstance(raw_card, dict) or not isinstance(raw_sig, str):
                    continue
                entries.append(
                    DirectoryCardEntry(
                        hop_distance=hop,
                        card=ServerCard.from_dict(raw_card),
                        signature=raw_sig,
                        verified=None,
                    )
                )

        if verify and raw_cards_to_verify:

            def _verify_dir_cards() -> list[DirectoryCardEntry]:
                verified_entries: list[DirectoryCardEntry] = []
                for hop, raw_entry in raw_cards_to_verify:
                    try:
                        verified = crypto.verify_server_card_envelope(
                            raw_entry,
                            allow_loopback_http=allow_loopback_http,
                            allowlist_hosts=allow_hosts_tuple,
                            now=now,
                        )
                    except crypto.CampfireCryptoError:
                        continue
                    verified_entries.append(
                        DirectoryCardEntry(
                            hop_distance=hop,
                            card=verified.card,
                            signature=verified.signature,
                            verified=verified,
                        )
                    )
                return verified_entries

            entries.extend(await asyncio.to_thread(_verify_dir_cards))

        return DirectoryResponse(local_card=local_card, cards=tuple(entries))

    async def fetch_nexus_directory(
        self,
        relay_url: str,
        *,
        q: str | None = None,
        tag: str | None = None,
        theme: str | None = None,
        min_open_seats: int | None = None,
        limit: int = 50,
        offset: int = 0,
        verify_cards: bool = True,
        allow_loopback_http: bool = False,
        allowlist_hosts: Sequence[str] = (),
        now: datetime | int | float | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> NexusDirectoryResponse:
        """Query an opt-in Nexus directory relay without sending home auth or cookies.

        Always uses an isolated ``httpx.AsyncClient(follow_redirects=False)`` so home-client
        headers, Bearer tokens, and cookies can never leak to an external Nexus relay.
        When ``verify_cards=False``, returned cards carry ``signature_verified=False``.
        """
        norm_relay = _validate_nexus_relay_url(relay_url)
        target_url = f"{norm_relay}/api/v1/nexus/directory"

        params: dict[str, Any] = {
            "limit": int(limit),
            "offset": int(offset),
        }
        if q is not None and q != "":
            params["q"] = q
        if tag is not None and tag != "":
            params["tag"] = tag
        if theme is not None and theme != "":
            params["theme"] = theme
        if min_open_seats is not None:
            params["min_open_seats"] = int(min_open_seats)

        # Always isolate Nexus requests in a fresh AsyncClient so home-client
        # Authorization headers, default headers, and cookies can never leak.
        async with httpx.AsyncClient(
            transport=transport,
            timeout=self._http.timeout,
            follow_redirects=False,
        ) as nexus_http:
            resp = await _stream_request_capped(
                nexus_http,
                "GET",
                target_url,
                headers={},
                params=params,
                max_bytes=MAX_HTTP_RESPONSE_BYTES,
            )
        resp.raise_for_status()
        data = resp.json()

        cards: list[VerifiedServerCard] = []
        raw_envs = [raw_env for raw_env in data.get("cards", ()) if isinstance(raw_env, dict)]
        if verify_cards and raw_envs:
            allow_hosts_tuple = tuple(allowlist_hosts)

            def _verify_nexus_cards() -> list[VerifiedServerCard]:
                verified_list: list[VerifiedServerCard] = []
                for raw_env in raw_envs:
                    try:
                        verified_list.append(
                            crypto.verify_server_card_envelope(
                                raw_env,
                                allow_loopback_http=allow_loopback_http,
                                allowlist_hosts=allow_hosts_tuple,
                                now=now,
                            )
                        )
                    except crypto.CampfireCryptoError:
                        continue
                return verified_list

            cards.extend(await asyncio.to_thread(_verify_nexus_cards))
        else:
            for raw_env in raw_envs:
                raw_card = raw_env.get("card")
                raw_sig = raw_env.get("signature")
                if not isinstance(raw_card, dict) or not isinstance(raw_sig, str):
                    continue
                card_obj = ServerCard.from_dict(raw_card)
                cards.append(
                    VerifiedServerCard(
                        domain=card_obj.domain,
                        card=card_obj,
                        signature=raw_sig,
                        fingerprint_sha384=card_obj.server_sig_fingerprint_sha384,
                        issued_at=crypto._card_parse_utc_iso(
                            card_obj.issued_at, field_name="issued_at"
                        ),
                        expires_at=crypto._card_parse_utc_iso(
                            card_obj.expires_at, field_name="expires_at"
                        ),
                        raw_card=dict(raw_card),
                        signature_verified=False,
                    )
                )

        edges = tuple(
            NexusEdge(source=str(e["source"]), target=str(e["target"]))
            for e in data.get("edges", ())
            if isinstance(e, dict) and "source" in e and "target" in e
        )
        raw_generated_at = data.get("generated_at")
        if not isinstance(raw_generated_at, str) or not raw_generated_at.strip():
            raise CampfireClientError(
                "Nexus directory response missing ISO-8601 UTC generated_at string"
            )
        generated_at = raw_generated_at.strip()
        try:
            crypto._card_parse_utc_iso(generated_at, field_name="generated_at")
        except crypto.CampfireCryptoError as exc:
            raise CampfireClientError(str(exc)) from exc
        return NexusDirectoryResponse(
            cards=tuple(cards),
            edges=edges,
            total=int(data.get("total", len(cards))),
            generated_at=generated_at,
        )

    async def accept_friend_request(self, peer_user_id: str) -> dict[str, Any]:
        return dict(
            (
                await self._request(
                    "POST", f"/api/v1/friends/{quote(peer_user_id, safe='')}/accept"
                )
            ).json()
        )

    async def remove_friend(self, peer_user_id: str) -> None:
        """Remove an accepted friendship or decline/cancel a pending friend request."""
        await self._request("DELETE", f"/api/v1/friends/{quote(peer_user_id, safe='')}")

    async def block_user(
        self,
        peer_user_id: str,
        *,
        report_spam: bool = False,
    ) -> dict[str, Any]:
        """Block a user (replaces caller's friendship row with ``blocked``)."""
        kwargs: dict[str, Any] = {}
        if report_spam:
            kwargs["json_body"] = {"report_spam": True}
        return dict(
            (
                await self._request(
                    "POST",
                    f"/api/v1/friends/{quote(peer_user_id, safe='')}/block",
                    **kwargs,
                )
            ).json()
        )

    async def unblock_user(self, peer_user_id: str) -> None:
        """Remove the caller's block entry for ``peer_user_id``."""
        await self._request("DELETE", f"/api/v1/friends/{quote(peer_user_id, safe='')}/block")

    # ------------------------------------------------------------------
    # Read States & Mute Controls
    # ------------------------------------------------------------------

    async def list_read_states(self) -> list[ReadState]:
        """Return read states for all visible non-DM channels.

        DM ``unread_count`` and ``muted`` values are returned by ``list_dms()``,
        while ``mark_channel_read`` and ``set_channel_mute`` work on both regular
        channels and DM channels.
        """
        rows = (await self._request("GET", "/api/v1/read-states")).json()
        return [ReadState.from_dict(r) for r in rows]

    async def mark_channel_read(
        self,
        channel_id: str,
        *,
        last_read_message_id: str | None = None,
        muted: bool | None = None,
    ) -> ReadState:
        """Reset unread count and update ``last_read_message_id`` for a channel or DM."""
        body: dict[str, Any] = {"last_read_message_id": last_read_message_id}
        if muted is not None:
            body["muted"] = bool(muted)
        data = (
            await self._request(
                "POST",
                f"/api/v1/channels/{quote(channel_id, safe='')}/read",
                json_body=body,
            )
        ).json()
        return ReadState.from_dict(data)

    async def set_channel_mute(self, channel_id: str, muted: bool) -> ReadState:
        """Toggle mute state for a regular channel or DM channel."""
        data = (
            await self._request(
                "PATCH",
                f"/api/v1/channels/{quote(channel_id, safe='')}/mute",
                json_body={"muted": bool(muted)},
            )
        ).json()
        return ReadState.from_dict(data)

    async def list_avatar_presets(self) -> list[AvatarPreset]:
        rows = (await self._request("GET", "/api/v1/avatars/presets")).json()
        return [
            AvatarPreset(
                id=str(r["id"]),
                name=str(r["name"]),
                recipe_json=dict(r.get("recipe_json", {})),
                theme_tag=r.get("theme_tag"),
                is_default=bool(r.get("is_default", False)),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Bot Slash Commands (Phase 5.5)
    # ------------------------------------------------------------------

    async def register_bot_commands(self, commands: list[CommandSpec]) -> dict[str, Any]:
        resp = await self._request(
            "PUT",
            "/api/v1/bots/me/commands",
            json_body={"commands": [c.to_dict() for c in commands]},
        )
        return dict(resp.json())

    # ------------------------------------------------------------------
    # Phase 9.8: DM Calling, Attachments & P2P File Signaling
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_cross_origin_host_url(
        host_api_base_url: str,
        host_domain: str,
        *,
        allow_loopback_http: bool = False,
        allowlist_hosts: Sequence[str] = (),
    ) -> str:
        cleaned = host_api_base_url.strip().rstrip("/")
        if not cleaned or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
            raise CampfireClientError("Invalid host_api_base_url")
        if "#" in cleaned:
            raise CampfireClientError("host_api_base_url must not contain fragments")
        parsed = urlsplit(cleaned)
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise CampfireClientError("host_api_base_url must not contain userinfo credentials")
        host = (parsed.hostname or "").strip().rstrip(".").lower()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        expected = host_domain.strip().rstrip(".").lower()
        if not host or not expected or host != expected:
            raise CampfireClientError(
                f"host_api_base_url host {host!r} does not match host_domain {expected!r}"
            )
        allow_set = {h.strip().rstrip(".").lower() for h in allowlist_hosts if h and h.strip()}
        scheme = parsed.scheme.lower()
        if scheme == "http":
            if not (allow_loopback_http and host in _LOOPBACK_HOSTS) and host not in allow_set:
                raise CampfireClientError(
                    f"Insecure host_api_base_url scheme {scheme!r} for host {host!r}; "
                    "https:// is required"
                )
        elif scheme != "https":
            raise CampfireClientError(
                f"Unsupported host_api_base_url scheme {scheme!r}; https:// is required"
            )
        try:
            port = parsed.port
        except ValueError as exc:
            raise CampfireClientError("host_api_base_url contains an invalid port") from exc
        if port is not None and not (1 <= port <= 65535):
            raise CampfireClientError("host_api_base_url contains an invalid port")
        return cleaned

    async def get_dm_call(self, dm_id: str) -> DmCallState | None:
        """Fetch current ringing/active call state for a DM thread, or ``None``."""
        data = (await self._request("GET", f"/api/v1/dms/{quote(dm_id, safe='')}/call")).json()
        if data is None:
            return None
        return DmCallState.from_dict(data)

    async def ring_dm_call(
        self,
        dm_id: str,
        *,
        call_type: DmCallType = "audio",
    ) -> DmCallState:
        """Start ringing a 1:1 (local or federated) or Group DM call."""
        if call_type not in ("audio", "video"):
            raise ValueError(f"call_type must be 'audio' or 'video', got {call_type!r}")
        data = (
            await self._request(
                "POST",
                f"/api/v1/dms/{quote(dm_id, safe='')}/call/ring",
                json_body={"call_type": call_type},
            )
        ).json()
        return DmCallState.from_dict(data)

    async def accept_dm_call(self, dm_id: str, call_id: str) -> DmCallAcceptResult:
        """Accept an incoming DM call; returns ``federated_join`` if remote-hosted."""
        data = (
            await self._request(
                "POST",
                f"/api/v1/dms/{quote(dm_id, safe='')}/call/accept",
                json_body={"call_id": call_id},
            )
        ).json()
        fed_raw = data.get("federated_join")
        fed = FederatedCallJoinInfo.from_dict(fed_raw) if isinstance(fed_raw, dict) else None
        return DmCallAcceptResult(call=DmCallState.from_dict(data["call"]), federated_join=fed)

    async def decline_dm_call(
        self,
        dm_id: str,
        call_id: str,
        *,
        reason: str | None = None,
    ) -> DmCallActionResult:
        """Decline a ringing DM call."""
        body: dict[str, Any] = {"call_id": call_id}
        if reason is not None:
            body["reason"] = reason
        data = (
            await self._request(
                "POST",
                f"/api/v1/dms/{quote(dm_id, safe='')}/call/decline",
                json_body=body,
            )
        ).json()
        return DmCallActionResult(
            call=DmCallState.from_dict(data["call"]),
            ended=bool(data.get("ended", False)),
            reason=str(data["reason"]) if data.get("reason") is not None else None,
        )

    async def end_dm_call(
        self,
        dm_id: str,
        *,
        call_id: str | None = None,
    ) -> DmCallActionResult:
        """Leave or end an active/ringing DM call."""
        body: dict[str, Any] = {}
        if call_id is not None:
            body["call_id"] = call_id
        data = (
            await self._request(
                "POST",
                f"/api/v1/dms/{quote(dm_id, safe='')}/call/end",
                json_body=body,
            )
        ).json()
        return DmCallActionResult(
            call=DmCallState.from_dict(data["call"]),
            ended=bool(data.get("ended", False)),
            reason=str(data["reason"]) if data.get("reason") is not None else None,
        )

    async def join_dm_call(
        self,
        dm_id: str,
        *,
        epoch: int | None = None,
        cek: bytes | None = None,
        federated_join: FederatedCallJoinInfo | None = None,
        allow_loopback_http: bool = False,
        allowlist_hosts: Sequence[str] = (),
        host_transport: httpx.AsyncBaseTransport | None = None,
    ) -> DmCallJoinResult:
        """Join a local or federated DM LiveKit room and derive the 256-bit ``MEK``.

        For federated calls, exchanges ``federated_join.passport`` against an isolated
        host client so the home server's bearer token is NEVER sent cross-origin.
        """
        relay_only = False
        relay_ice_servers: tuple[dict[str, Any], ...] = ()
        if federated_join is not None:
            if federated_join.dm_id.strip().lower() != dm_id.strip().lower():
                raise CampfireClientError(
                    "federated_join.dm_id does not match requested dm_id"
                )
            if federated_join.relay_only or federated_join.proxied_join is not None:
                data = dict(federated_join.proxied_join or {})
                ws_path = str(
                    federated_join.proxied_ws_path or data.get("proxied_ws_path") or ""
                ).strip()
                if not ws_path.startswith("/api/v1/dms/") or ".." in ws_path.split("/"):
                    raise CampfireClientError(
                        "Relayed federated DM call join missing valid proxied_ws_path"
                    )
                base_url = self.base_url.rstrip("/")
                if base_url.startswith("https://"):
                    ws_base = "wss://" + base_url[len("https://") :]
                elif base_url.startswith("http://"):
                    ws_base = "ws://" + base_url[len("http://") :]
                else:
                    raise CampfireClientError(
                        "Unsupported home server base_url scheme for WS relay"
                    )
                data["livekit_url"] = f"{ws_base}{ws_path}"
                target_dm_id = federated_join.dm_id
                is_fed = True
                host_domain = federated_join.host_domain.strip().lower()
                relay_only = True
                raw_ice = (
                    federated_join.relay_ice_servers
                    or data.get("relay_ice_servers")
                    or ()
                )
                relay_ice_servers = tuple(
                    dict(entry) for entry in raw_ice if isinstance(entry, dict)
                )
            else:
                host_base = self._validate_cross_origin_host_url(
                    federated_join.host_api_base_url,
                    federated_join.host_domain,
                    allow_loopback_http=allow_loopback_http,
                    allowlist_hosts=allowlist_hosts,
                )
                # Strict cross-origin isolation: fresh client with zero home credentials.
                host_client = CampfireClient(
                    host_base,
                    tofu_store=self.tofu,
                    transport=host_transport,
                )
                try:
                    await host_client.exchange_guest_passport(
                        federated_join.passport,
                        apply_token=True,
                    )
                    data = (
                        await host_client._request(
                            "POST",
                            f"/api/v1/channels/{quote(federated_join.dm_id, safe='')}/join",
                        )
                    ).json()
                finally:
                    await host_client.close()
                target_dm_id = federated_join.dm_id
                is_fed = True
                host_domain = federated_join.host_domain.strip().lower()
        else:
            data = (
                await self._request("POST", f"/api/v1/channels/{quote(dm_id, safe='')}/join")
            ).json()
            target_dm_id = dm_id
            is_fed = False
            host_domain = None
            relay_only = bool(data.get("relay_only", False))
            raw_ice = data.get("relay_ice_servers") or ()
            if isinstance(raw_ice, list | tuple):
                relay_ice_servers = tuple(
                    dict(entry) for entry in raw_ice if isinstance(entry, dict)
                )

        current_epoch = int(data["current_key_epoch"])
        mek_epoch = epoch if epoch is not None else current_epoch
        if mek_epoch < 1:
            raise ValueError(f"epoch must be >= 1, got {mek_epoch!r}")
        resolved_cek = cek if cek is not None else self.get_channel_cek(target_dm_id, mek_epoch)
        mek = (
            crypto.derive_mek(resolved_cek, target_dm_id, mek_epoch)
            if resolved_cek is not None
            else None
        )
        return DmCallJoinResult(
            livekit_url=str(data["livekit_url"]),
            token=str(data["token"]),
            room_name=str(data["room_name"]),
            expires_in_seconds=int(data["expires_in_seconds"]),
            reservation_expires_in_seconds=int(data.get("reservation_expires_in_seconds", 0)),
            current_key_epoch=current_epoch,
            mek=mek,
            is_federated=is_fed,
            host_domain=host_domain,
            room_snapshot=(
                dict(data["room_snapshot"]) if isinstance(data.get("room_snapshot"), dict) else {}
            ),
            relay_only=relay_only,
            relay_ice_servers=relay_ice_servers,
        )

    async def start_stream(
        self,
        channel_id: str,
        *,
        stream_type: str = "screen",
        preset: str = "720p30",
        has_audio: bool = False,
        surface_id: str | None = None,
    ) -> dict[str, Any]:
        """Start a stream on an active campfire or DM call (plural ``/streams/start``)."""
        body: dict[str, Any] = {
            "stream_type": stream_type,
            "preset": preset,
            "has_audio": has_audio,
        }
        if surface_id is not None:
            body["surface_id"] = surface_id
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(channel_id, safe='')}/streams/start",
            json_body=body,
        )
        return dict(resp.json())

    async def stop_stream(self, channel_id: str) -> dict[str, Any]:
        """Stop an active stream on a campfire or DM call (plural ``/streams/stop``)."""
        resp = await self._request(
            "POST", f"/api/v1/channels/{quote(channel_id, safe='')}/streams/stop"
        )
        return dict(resp.json())

    async def upload_attachment(
        self,
        channel_id: str,
        encrypted_blob: bytes,
        *,
        attachment_id: str | None = None,
    ) -> dict[str, Any]:
        """Upload raw encrypted octet-stream attachment ciphertext."""
        headers: dict[str, str] = {"Content-Type": "application/octet-stream"}
        if attachment_id is not None and attachment_id.strip():
            headers["X-Attachment-Id"] = attachment_id.strip()
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(channel_id, safe='')}/attachments",
            content=encrypted_blob,
            extra_headers=headers,
            retry_on_429=True,
        )
        return dict(resp.json())

    async def upload_attachment_preview(
        self,
        attachment_id: str,
        encrypted_preview: bytes,
    ) -> dict[str, Any]:
        """Upload raw encrypted octet-stream attachment preview ciphertext."""
        resp = await self._request(
            "POST",
            f"/api/v1/attachments/{quote(attachment_id, safe='')}/preview",
            content=encrypted_preview,
            extra_headers={"Content-Type": "application/octet-stream"},
            retry_on_429=True,
        )
        return dict(resp.json())

    async def download_attachment(
        self,
        attachment_id: str,
        *,
        max_bytes: int = MAX_ATTACHMENT_DOWNLOAD_BYTES,
    ) -> bytes:
        """Download opaque encrypted attachment bytes (local or federated DM proxy)."""
        resp = await self._request(
            "GET",
            f"/api/v1/attachments/{quote(attachment_id, safe='')}",
            max_response_bytes=max_bytes,
        )
        return resp.content

    async def download_attachment_preview(
        self,
        attachment_id: str,
        *,
        max_bytes: int = MAX_ATTACHMENT_PREVIEW_BYTES,
    ) -> bytes:
        """Download opaque encrypted attachment preview bytes (local or federated DM proxy)."""
        resp = await self._request(
            "GET",
            f"/api/v1/attachments/{quote(attachment_id, safe='')}/preview",
            max_response_bytes=max_bytes,
        )
        return resp.content

    async def get_ice_servers(self) -> list[IceServerConfig]:
        """Fetch operator-configured STUN/TURN ICE servers (empty list by default)."""
        data = (await self._request("GET", "/api/v1/p2p/ice-servers")).json()
        return [
            IceServerConfig.from_dict(item)
            for item in data.get("ice_servers", ())
            if isinstance(item, dict)
        ]

    async def send_p2p_signal(
        self,
        dm_id: str,
        *,
        transfer_id: str,
        target_user_id: str,
        signal_type: str,
        epoch: int,
        sender_device_id: str,
        nonce: str,
        ciphertext: str,
        sender_sig: str,
        target_device_id: str | None = None,
    ) -> dict[str, Any]:
        """Relay a pre-encrypted, Hybrid PQ-signed ``campfire-p2p-file-v1`` signal."""
        if signal_type not in crypto.P2P_VALID_SIGNAL_TYPES:
            raise ValueError(f"Invalid P2P signal_type: {signal_type!r}")
        _validate_positive_int("epoch", epoch)
        body: dict[str, Any] = {
            "transfer_id": transfer_id,
            "target_user_id": target_user_id,
            "signal_type": signal_type,
            "epoch": epoch,
            "sender_device_id": sender_device_id,
            "nonce": nonce,
            "ciphertext": ciphertext,
            "sender_sig": sender_sig,
        }
        if target_device_id is not None:
            body["target_device_id"] = target_device_id
        resp = await self._request(
            "POST",
            f"/api/v1/dms/{quote(dm_id, safe='')}/p2p-signal",
            json_body=body,
        )
        return dict(resp.json())

    async def send_p2p_signal_encrypted(
        self,
        dm_id: str,
        *,
        transfer_id: str,
        target_user_id: str,
        signal_type: str,
        epoch: int,
        payload: bytes | Mapping[str, Any],
        target_device_id: str | None = None,
        cek: bytes | None = None,
        sender_device_id: str | None = None,
        sender_user_id: str | None = None,
        sender_ik_sig_priv: bytes | None = None,
        nonce: bytes | None = None,
    ) -> dict[str, Any]:
        """Encrypt, Hybrid PQ-sign, and relay a ``campfire-p2p-file-v1`` signal."""
        if signal_type not in crypto.P2P_VALID_SIGNAL_TYPES:
            raise ValueError(f"Invalid P2P signal_type: {signal_type!r}")
        _validate_positive_int("epoch", epoch)
        resolved_cek = cek if cek is not None else self.get_channel_cek(dm_id, epoch)
        if resolved_cek is None:
            raise MissingChannelKeyError(f"No CEK cached for DM {dm_id} epoch {epoch}")
        resolved_sender_uid = sender_user_id or self.user_id
        if not resolved_sender_uid:
            raise CampfireClientError("sender_user_id or client.user_id is required")
        resolved_priv = sender_ik_sig_priv or (
            self.sig_keypair.private_key if self.sig_keypair is not None else None
        )
        if resolved_priv is None:
            raise CampfireClientError("sender_ik_sig_priv or client.sig_keypair is required")
        raw_pt = (
            bytes(payload)
            if isinstance(payload, (bytes, bytearray))
            else json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
        )
        enc = await asyncio.to_thread(
            crypto.encrypt_p2p_signal,
            cek=resolved_cek,
            dm_id=dm_id,
            transfer_id=transfer_id,
            sender_user_id=resolved_sender_uid,
            epoch=epoch,
            plaintext=raw_pt,
            sender_ik_sig_priv=resolved_priv,
            nonce=nonce,
        )
        return await self.send_p2p_signal(
            dm_id,
            transfer_id=transfer_id,
            target_user_id=target_user_id,
            target_device_id=target_device_id,
            signal_type=signal_type,
            epoch=epoch,
            sender_device_id=sender_device_id or self.device_id,
            nonce=crypto.b64_encode(enc.nonce),
            ciphertext=crypto.b64_encode(enc.ciphertext),
            sender_sig=crypto.b64_encode(enc.sender_sig),
        )

    async def decrypt_p2p_signal_event(
        self,
        event_payload: Mapping[str, Any],
        *,
        cek: bytes | None = None,
        sender_ik_sig_pub: bytes | None = None,
        verify_tofu: bool = True,
    ) -> bytes:
        """Fail-closed verify PQ ``sender_sig`` BEFORE decrypting a ``dm_p2p_signal`` WS event."""
        dm_id = str(event_payload["dm_id"])
        transfer_id = str(event_payload["transfer_id"])
        sender_user_id = str(event_payload["sender_user_id"])
        sender_device_id = str(event_payload["sender_device_id"])
        signal_type = str(event_payload.get("signal_type", ""))
        epoch = _validate_positive_int("epoch", int(event_payload["epoch"]))
        if signal_type not in crypto.P2P_VALID_SIGNAL_TYPES:
            raise crypto.DecryptionError(f"Invalid P2P signal_type: {signal_type!r}")

        resolved_pub = sender_ik_sig_pub
        if resolved_pub is None:
            dk = self._get_cached_device_key(sender_device_id)
            if dk is None:
                keys = await self.get_dm_keys(dm_id, verify_tofu=verify_tofu)
                dk = next(
                    (k for k in keys if k.device_id.lower() == sender_device_id.lower()),
                    None,
                )
            if dk is None:
                raise crypto.DecryptionError(
                    f"Unknown sender device {sender_device_id} for P2P signal"
                )
            resolved_pub = dk.ik_sig_pub

        nonce = crypto.b64_decode(str(event_payload["nonce"]))
        ciphertext = crypto.b64_decode(str(event_payload["ciphertext"]))
        sender_sig = crypto.b64_decode(str(event_payload["sender_sig"]))
        resolved_cek = cek if cek is not None else self.get_channel_cek(dm_id, epoch)
        if resolved_cek is None:
            raise MissingChannelKeyError(f"No CEK cached for DM {dm_id} epoch {epoch}")
        return await asyncio.to_thread(
            crypto.decrypt_p2p_signal,
            cek=resolved_cek,
            dm_id=dm_id,
            transfer_id=transfer_id,
            sender_user_id=sender_user_id,
            epoch=epoch,
            nonce=nonce,
            ciphertext=ciphertext,
            sender_sig=sender_sig,
            sender_ik_sig_pub=resolved_pub,
        )

    # ------------------------------------------------------------------
    # Phase 10 Wave 2: Hearth Rituals & Push Wakeup
    # ------------------------------------------------------------------

    async def get_hearth_status(self) -> HearthStatus:
        """Return active Hearth sparks and lit-channel ember status."""
        data = (await self._request("GET", "/api/v1/hearth/status")).json()
        return HearthStatus.from_dict(data)

    async def light_spark(
        self,
        channel_id: str,
        *,
        ttl_minutes: int = 20,
        spark_id: str | None = None,
        epoch: int | None = None,
        note_nonce: str | None = None,
        note_ciphertext: str | None = None,
        sender_sig: str | None = None,
        sender_device_id: str | None = None,
    ) -> HearthSpark:
        """Light or refresh the caller's Spark gathering signal.

        When supplying an E2EE status note, pass pre-encrypted fields produced by
        ``crypto.encrypt_spark_note(...)`` (``spark_id``, ``epoch``, ``note_nonce``,
        ``note_ciphertext``, ``sender_sig``). Plaintext notes never leave the client.
        """
        _validate_positive_int("ttl_minutes", ttl_minutes)
        body: dict[str, Any] = {
            "channel_id": channel_id,
            "ttl_minutes": ttl_minutes,
        }
        note_fields = (note_nonce, note_ciphertext, sender_sig)
        if any(f is not None for f in note_fields):
            if not all(isinstance(f, str) and f for f in note_fields):
                raise ValueError(
                    "note_nonce, note_ciphertext, and sender_sig must all be provided together"
                )
            if not spark_id:
                raise ValueError("spark_id is required when attaching an encrypted spark note")
            if epoch is None:
                raise ValueError("epoch is required when attaching an encrypted spark note")
            _validate_positive_int("epoch", epoch)
            resolved_device_id = sender_device_id or self.device_id
            body["id"] = spark_id
            body["epoch"] = epoch
            body["note_nonce"] = note_nonce
            body["note_ciphertext"] = note_ciphertext
            body["sender_sig"] = sender_sig
            if resolved_device_id:
                body["sender_device_id"] = resolved_device_id
        elif spark_id is not None:
            body["id"] = spark_id
        data = (
            await self._request("POST", "/api/v1/sparks", json_body=body)
        ).json()
        return HearthSpark.from_dict(data)

    async def extinguish_spark(self) -> None:
        """Extinguish the caller's active Spark gathering signal."""
        await self._request("DELETE", "/api/v1/sparks/me")

    async def get_vapid_public_key(self) -> str | None:
        """Return the server's VAPID public key (base64url) if WebPush is configured."""
        data = (await self._request("GET", "/api/v1/push/vapid-public-key")).json()
        raw = data.get("public_key_b64url")
        if raw is None:
            raw = data.get("vapid_public_key")
        if raw is None:
            raw = data.get("public_key")
        return str(raw) if raw is not None and str(raw) else None

    async def get_notification_preferences(self) -> NotificationPreferences:
        """Return the caller's push wakeup and quiet-hours preferences."""
        data = (await self._request("GET", "/api/v1/push/preferences")).json()
        return NotificationPreferences.from_dict(data)

    async def update_notification_preferences(
        self,
        *,
        push_enabled: bool | None = _UNSET,
        notify_sparks: bool | None = _UNSET,
        notify_campfire_lit: bool | None = _UNSET,
        notify_dm_messages: bool | None = _UNSET,
        notify_dm_calls: bool | None = _UNSET,
        campfire_lit_threshold: int | None = _UNSET,
        quiet_hours_enabled: bool | None = _UNSET,
        quiet_hours_start_min: int | None = _UNSET,
        quiet_hours_end_min: int | None = _UNSET,
        sparks_enabled: bool | None = _UNSET,
        campfire_lit_enabled: bool | None = _UNSET,
        quiet_hours_start: str | None = _UNSET,
        quiet_hours_end: str | None = _UNSET,
        timezone: str | None = _UNSET,
    ) -> NotificationPreferences:
        """Update one or more notification preference fields (zero-metadata push)."""
        body: dict[str, Any] = {}
        if push_enabled is not _UNSET and push_enabled is not None:
            body["push_enabled"] = bool(push_enabled)
        eff_sparks = notify_sparks if notify_sparks is not _UNSET else sparks_enabled
        if eff_sparks is not _UNSET and eff_sparks is not None:
            body["notify_sparks"] = bool(eff_sparks)
        eff_lit = notify_campfire_lit if notify_campfire_lit is not _UNSET else campfire_lit_enabled
        if eff_lit is not _UNSET and eff_lit is not None:
            body["notify_campfire_lit"] = bool(eff_lit)
        if notify_dm_messages is not _UNSET and notify_dm_messages is not None:
            body["notify_dm_messages"] = bool(notify_dm_messages)
        if notify_dm_calls is not _UNSET and notify_dm_calls is not None:
            body["notify_dm_calls"] = bool(notify_dm_calls)
        if campfire_lit_threshold is not _UNSET and campfire_lit_threshold is not None:
            body["campfire_lit_threshold"] = int(campfire_lit_threshold)
        if quiet_hours_enabled is not _UNSET and quiet_hours_enabled is not None:
            body["quiet_hours_enabled"] = bool(quiet_hours_enabled)
        if quiet_hours_start_min is not _UNSET and quiet_hours_start_min is not None:
            body["quiet_hours_start_min"] = int(quiet_hours_start_min)
        elif (
            quiet_hours_start is not _UNSET
            and isinstance(quiet_hours_start, str)
            and ":" in quiet_hours_start
        ):
            hh, mm = quiet_hours_start.split(":", 1)
            body["quiet_hours_start_min"] = int(hh) * 60 + int(mm)
        if quiet_hours_end_min is not _UNSET and quiet_hours_end_min is not None:
            body["quiet_hours_end_min"] = int(quiet_hours_end_min)
        elif (
            quiet_hours_end is not _UNSET
            and isinstance(quiet_hours_end, str)
            and ":" in quiet_hours_end
        ):
            hh, mm = quiet_hours_end.split(":", 1)
            body["quiet_hours_end_min"] = int(hh) * 60 + int(mm)
        _ = timezone  # retained as no-op kwarg for backwards compatibility (server uses UTC mins)
        data = (
            await self._request(
                "PUT", "/api/v1/push/preferences", json_body=body
            )
        ).json()
        return NotificationPreferences.from_dict(data)

    async def list_push_subscriptions(self) -> list[PushSubscription]:
        """List push wakeup subscriptions registered for the caller."""
        rows = (await self._request("GET", "/api/v1/push/subscriptions")).json()
        return [PushSubscription.from_dict(r) for r in rows]

    async def register_push_subscription(
        self,
        endpoint: str,
        *,
        transport: PushTransport = "webpush",
        p256dh: str | None = None,
        auth: str | None = None,
        device_id: str | None = None,
    ) -> PushSubscription:
        """Register a WebPush (RFC 8291/8292) or UnifiedPush wakeup endpoint."""
        cleaned_endpoint = endpoint.strip()
        if not cleaned_endpoint:
            raise ValueError("endpoint must be non-empty")
        if transport not in VALID_PUSH_TRANSPORTS:
            raise ValueError(
                f"Invalid push transport {transport!r}; "
                f"expected one of {sorted(VALID_PUSH_TRANSPORTS)}"
            )
        body: dict[str, Any] = {
            "endpoint_url": cleaned_endpoint,
            "kind": transport,
        }
        if transport == "webpush":
            if not p256dh or not auth:
                raise ValueError("p256dh and auth are required for webpush subscriptions")
            body["p256dh_b64"] = p256dh
            body["auth_b64"] = auth
        else:
            if p256dh is not None:
                body["p256dh_b64"] = p256dh
            if auth is not None:
                body["auth_b64"] = auth
        resolved_device_id = device_id if device_id is not None else self.device_id
        if resolved_device_id:
            body["device_id"] = resolved_device_id
        data = (
            await self._request("POST", "/api/v1/push/subscriptions", json_body=body)
        ).json()
        return PushSubscription.from_dict(data)

    async def delete_push_subscription(self, subscription_id: str) -> None:
        """Remove a registered push wakeup subscription."""
        await self._request(
            "DELETE", f"/api/v1/push/subscriptions/{quote(subscription_id, safe='')}"
        )

    # ------------------------------------------------------------------
    # Phase 10 Wave 3: Async Hearth Traces & Ember Warmth
    # ------------------------------------------------------------------

    async def list_channel_traces(self, channel_id: str) -> ChannelTracesResponse:
        """List active Hearth Traces and Ember Warmth metrics for a channel."""
        cid = quote(channel_id, safe="")
        data = (await self._request("GET", f"/api/v1/channels/{cid}/traces")).json()
        return ChannelTracesResponse.from_dict(data)

    async def create_channel_trace(
        self,
        channel_id: str,
        *,
        trace_id: str,
        surface_id: str,
        trace_kind: TraceKind,
        epoch: int,
        meta_nonce: str,
        meta_ciphertext: str,
        sender_sig: str,
        expected_blob_bytes: int = 0,
        ttl_hours: int = 24,
        sender_device_id: str | None = None,
    ) -> HearthTrace:
        """Create a pre-encrypted, Hybrid PQ-signed Hearth Trace in a channel."""
        if trace_kind not in VALID_TRACE_KINDS:
            raise ValueError(
                f"Invalid trace_kind {trace_kind!r}; "
                f"expected one of {sorted(VALID_TRACE_KINDS)}"
            )
        _validate_positive_int("epoch", epoch)
        _validate_positive_int("ttl_hours", ttl_hours)
        if (
            isinstance(expected_blob_bytes, bool)
            or not isinstance(expected_blob_bytes, int)
            or expected_blob_bytes < 0
        ):
            raise ValueError(
                f"expected_blob_bytes must be a non-negative integer, got {expected_blob_bytes!r}"
            )
        for name, val in (
            ("trace_id", trace_id),
            ("surface_id", surface_id),
            ("meta_nonce", meta_nonce),
            ("meta_ciphertext", meta_ciphertext),
            ("sender_sig", sender_sig),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{name} must be a non-empty string")
        resolved_device_id = sender_device_id if sender_device_id is not None else self.device_id
        body: dict[str, Any] = {
            "id": trace_id,
            "surface_id": surface_id,
            "trace_kind": trace_kind,
            "epoch": epoch,
            "sender_device_id": resolved_device_id,
            "ttl_hours": ttl_hours,
            "meta_nonce": meta_nonce,
            "meta_ciphertext": meta_ciphertext,
            "sender_sig": sender_sig,
            "expected_blob_bytes": expected_blob_bytes,
        }
        cid = quote(channel_id, safe="")
        data = (
            await self._request("POST", f"/api/v1/channels/{cid}/traces", json_body=body)
        ).json()
        return HearthTrace.from_dict(data)

    async def upload_trace_blob(
        self,
        channel_id: str,
        trace_id: str,
        blob_ciphertext: bytes,
    ) -> dict[str, Any]:
        """Upload raw encrypted octet-stream media blob for a Hearth Trace."""
        cid = quote(channel_id, safe="")
        tid = quote(trace_id, safe="")
        resp = await self._request(
            "PUT",
            f"/api/v1/channels/{cid}/traces/{tid}/blob",
            content=blob_ciphertext,
            extra_headers={"Content-Type": "application/octet-stream"},
            retry_on_429=True,
        )
        if not resp.content:
            return {}
        return dict(resp.json())

    async def download_trace_blob(
        self,
        channel_id: str,
        trace_id: str,
        *,
        max_bytes: int = MAX_TRACE_BLOB_BYTES,
    ) -> bytes:
        """Download opaque encrypted media blob bytes for a Hearth Trace."""
        cid = quote(channel_id, safe="")
        tid = quote(trace_id, safe="")
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{cid}/traces/{tid}/blob",
            max_response_bytes=max_bytes,
        )
        return resp.content

    async def delete_channel_trace(self, channel_id: str, trace_id: str) -> None:
        """Delete a Hearth Trace from a channel."""
        cid = quote(channel_id, safe="")
        tid = quote(trace_id, safe="")
        await self._request("DELETE", f"/api/v1/channels/{cid}/traces/{tid}")

    # ------------------------------------------------------------------
    # Realtime WebSocket (First-Frame Auth Only — NEVER Query-String!)
    # ------------------------------------------------------------------

    async def listen_ws(
        self,
        *,
        ws_url: str | None = None,
        stop_event: asyncio.Event | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Open ``WSS /api/v1/ws``, authenticate via first frame, and yield JSON events."""
        if not self._access_token:
            raise CampfireClientError("No access_token or bot_token configured for WebSocket auth")
        target = validate_ws_url(ws_url or _http_to_ws_url(self.base_url))
        async with websockets.connect(target, max_size=MAX_WS_FRAME_BYTES) as ws:
            # First-frame auth only — token never appears in URL or logs.
            await ws.send(json.dumps({"type": "auth", "token": self._access_token}))
            auth_raw = await asyncio.wait_for(ws.recv(), timeout=10.0)
            auth_len = (
                len(auth_raw)
                if isinstance(auth_raw, (bytes, bytearray))
                else len(auth_raw.encode("utf-8"))
            )
            if auth_len > MAX_WS_FRAME_BYTES:
                raise CampfireClientError(
                    f"WebSocket frame exceeds maximum size of {MAX_WS_FRAME_BYTES} bytes"
                )
            auth_frame = json.loads(auth_raw)
            if not isinstance(auth_frame, dict) or auth_frame.get("type") != "auth_ok":
                raise CampfireClientError("WebSocket first-frame authentication rejected")
            if isinstance(auth_frame.get("user_id"), str):
                self.user_id = auth_frame["user_id"]
            if isinstance(auth_frame.get("device_id"), str):
                self.device_id = auth_frame["device_id"]
            self._active_ws = ws
            try:
                yield auth_frame

                while stop_event is None or not stop_event.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=30.0)
                    except TimeoutError:
                        await ws.send(json.dumps({"type": "ping"}))
                        continue
                    raw_len = (
                        len(raw)
                        if isinstance(raw, (bytes, bytearray))
                        else len(raw.encode("utf-8"))
                    )
                    if raw_len > MAX_WS_FRAME_BYTES:
                        raise CampfireClientError(
                            f"WebSocket frame exceeds maximum size of {MAX_WS_FRAME_BYTES} bytes"
                        )
                    frame = json.loads(raw)
                    if isinstance(frame, dict):
                        self.handle_ws_cache_event(frame)
                        yield frame
            finally:
                if self._active_ws is ws:
                    self._active_ws = None

    async def set_presence(self, status: PresenceStatus) -> None:
        """Send an outbound ``presence`` control frame on the active WebSocket."""
        if status not in VALID_PRESENCE_STATES:
            raise ValueError(
                f"Invalid presence status {status!r}; expected one of "
                f"{sorted(VALID_PRESENCE_STATES)}"
            )
        ws = self._active_ws
        if ws is None:
            raise CampfireClientError("No active WebSocket connection")
        await ws.send(json.dumps({"type": "presence", "status": status}))

    async def reauth_ws(self, access_token: str | None = None) -> None:
        """Send a ``reauth`` control frame on the active WebSocket with a fresh JWT."""
        token = access_token if access_token is not None else self._access_token
        if not isinstance(token, str) or not token.strip():
            raise CampfireClientError("No access_token available for WebSocket re-authentication")
        ws = self._active_ws
        if ws is None:
            raise CampfireClientError("No active WebSocket connection")
        await ws.send(json.dumps({"type": "reauth", "token": token}))

    async def send_ws_ping(self) -> None:
        """Send a ``ping`` control frame on the active WebSocket."""
        ws = self._active_ws
        if ws is None:
            raise CampfireClientError("No active WebSocket connection")
        await ws.send(json.dumps({"type": "ping"}))

    async def send_ws_posture(self, channel_id: str, posture: PresencePosture) -> None:
        """Send a ``set_posture`` control frame on the active WebSocket."""
        if posture not in VALID_POSTURES:
            raise ValueError(
                f"Invalid posture {posture!r}; expected one of {sorted(VALID_POSTURES)}"
            )
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        ws = self._active_ws
        if ws is None:
            raise CampfireClientError("No active WebSocket connection")
        await ws.send(
            json.dumps({"type": "set_posture", "channel_id": norm_cid, "posture": posture})
        )

    # ------------------------------------------------------------------
    # Phase 11 Wave 1: Spatial Booths & Graduated Presence Postures
    # ------------------------------------------------------------------

    async def enter_booth(
        self,
        channel_id: str,
        booth_id: str,
        *,
        position: Sequence[float] | None = None,
    ) -> BoothState:
        """Enter a spatial booth in a channel and return the server booth state."""
        norm_cid = channel_id.strip().lower()
        clean_bid = booth_id.strip()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if not clean_bid or "|" in clean_bid:
            raise ValueError("booth_id must be non-empty and must not contain '|'")
        payload: dict[str, Any] = {}
        if position is not None:
            if len(position) != 3 or not all(
                not isinstance(v, bool)
                and isinstance(v, (int, float))
                and math.isfinite(float(v))
                for v in position
            ):
                raise ValueError("position must be a 3-element sequence of finite numbers")
            payload["position"] = [float(v) for v in position]
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/booths/{quote(clean_bid, safe='')}/enter",
            json_body=payload,
        )
        data = resp.json() if resp.content else {}
        return BoothState.from_dict(data, channel_id=norm_cid)

    async def leave_booth(self, channel_id: str) -> BoothState:
        """Leave the active spatial booth in a channel."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/booths/leave",
            json_body={},
        )
        data = resp.json() if resp.content else {}
        return BoothState.from_dict(data, channel_id=norm_cid)

    async def upload_booth_envelopes(
        self,
        channel_id: str,
        booth_id: str,
        booth_epoch: int,
        envelopes: Sequence[BoothKeyEnvelope | Mapping[str, Any]],
        *,
        sender_device_id: str | None = None,
    ) -> dict[str, Any]:
        """Upload PQ-wrapped booth sub-key envelopes for recipients in a booth epoch."""
        norm_cid = channel_id.strip().lower()
        clean_bid = booth_id.strip()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if not clean_bid or "|" in clean_bid:
            raise ValueError("booth_id must be non-empty and must not contain '|'")
        _validate_positive_int("booth_epoch", booth_epoch)
        resolved_sender = (sender_device_id or self.device_id or "").strip().lower()
        if not resolved_sender:
            raise CampfireClientError("sender_device_id is required to upload booth envelopes")
        serialized: list[dict[str, str]] = []
        for env in envelopes:
            if isinstance(env, BoothKeyEnvelope):
                serialized.append(env.to_wire_dict())
            else:
                serialized.append(
                    {
                        "recipient_device_id": str(env["recipient_device_id"]),
                        "kem_ciphertext": str(env["kem_ciphertext"]),
                        "wrapped_booth_key": str(env["wrapped_booth_key"]),
                        "sender_sig": str(env["sender_sig"]),
                    }
                )
        path = (
            f"/api/v1/channels/{quote(norm_cid, safe='')}"
            f"/booths/{quote(clean_bid, safe='')}/envelopes"
        )
        resp = await self._request(
            "POST",
            path,
            json_body={
                "booth_epoch": booth_epoch,
                "sender_device_id": resolved_sender,
                "envelopes": serialized,
            },
            retry_on_429=True,
        )
        return dict(resp.json()) if resp.content else {}

    async def get_booth_envelopes(
        self,
        channel_id: str,
        booth_id: str,
        *,
        epoch: int,
        device_id: str | None = None,
    ) -> list[BoothKeyEnvelope]:
        """Fetch PQ-wrapped booth sub-key envelopes addressed to a device for a booth epoch."""
        norm_cid = channel_id.strip().lower()
        clean_bid = booth_id.strip()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if not clean_bid or "|" in clean_bid:
            raise ValueError("booth_id must be non-empty and must not contain '|'")
        _validate_positive_int("epoch", epoch)
        resolved_device = (device_id or self.device_id or "").strip().lower()
        if not resolved_device:
            raise CampfireClientError("device_id is required to fetch booth envelopes")
        path = (
            f"/api/v1/channels/{quote(norm_cid, safe='')}"
            f"/booths/{quote(clean_bid, safe='')}/envelopes"
        )
        resp = await self._request(
            "GET",
            path,
            params={"epoch": epoch, "device_id": resolved_device},
        )
        payload = resp.json() if resp.content else []
        rows = payload.get("envelopes", []) if isinstance(payload, Mapping) else payload
        if not isinstance(rows, list):
            raise CampfireClientError("Unexpected booth envelopes response format")
        return [
            BoothKeyEnvelope.from_dict(
                row,
                channel_id=norm_cid,
                booth_id=clean_bid,
                booth_epoch=epoch,
            )
            for row in rows
            if isinstance(row, Mapping)
        ]

    async def set_room_posture(
        self,
        channel_id: str,
        posture: PresencePosture,
    ) -> dict[str, Any]:
        """Set the user's graduated presence posture in a channel."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if posture not in VALID_POSTURES:
            raise ValueError(
                f"Invalid posture {posture!r}; expected one of {sorted(VALID_POSTURES)}"
            )
        resp = await self._request(
            "PUT",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/posture",
            json_body={"posture": posture},
        )
        return (
            dict(resp.json())
            if resp.content
            else {"channel_id": norm_cid, "posture": posture}
        )

    # ------------------------------------------------------------------
    # Phase 12 Wave 1: Media Sync (Bard & Co-Watch) and Activity Presence
    # ------------------------------------------------------------------

    async def send_activity(
        self,
        activity: ActivityStatus | Mapping[str, Any] | None,
        visibility: ActivityVisibility = "friends_only",
    ) -> None:
        """Send a ``set_activity`` control frame on the active WebSocket."""
        if visibility not in VALID_ACTIVITY_VISIBILITIES:
            raise ValueError(
                f"Invalid activity visibility {visibility!r}; expected one of "
                f"{sorted(VALID_ACTIVITY_VISIBILITIES)}"
            )
        if activity is None:
            payload_activity: dict[str, str | int | None] | None = None
        elif isinstance(activity, ActivityStatus):
            _validate_activity_app_id(activity.app_id)
            payload_activity = activity.to_dict()
        elif isinstance(activity, Mapping):
            payload_activity = ActivityStatus.from_dict(activity).to_dict()
        else:
            raise TypeError("activity must be an ActivityStatus, Mapping, or None")
        ws = self._active_ws
        if ws is None:
            raise CampfireClientError("No active WebSocket connection")
        await ws.send(
            json.dumps(
                {
                    "type": "set_activity",
                    "activity": payload_activity,
                    "visibility": visibility,
                }
            )
        )

    async def clear_activity(self) -> None:
        """Clear the user's rich activity status via WebSocket ``set_activity``."""
        await self.send_activity(None, visibility="friends_only")

    async def get_media_sync(self, channel_id: str) -> MediaSyncSnapshot:
        """Fetch the combined Bard and Co-Watch sync snapshot for a channel."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/media-sync",
        )
        data = resp.json() if resp.content else {}
        return MediaSyncSnapshot.from_dict(data, channel_id=norm_cid)

    async def bard_enqueue(
        self,
        channel_id: str,
        source_kind: BardSourceKind,
        jukebox_track_id: str | None = None,
        title_ciphertext: str | None = None,
        duration_ms: int = 0,
    ) -> BardState:
        """Enqueue a track or local stream in the channel's Bard queue."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if source_kind not in VALID_BARD_SOURCE_KINDS:
            raise ValueError(
                f"Invalid source_kind {source_kind!r}; expected one of "
                f"{sorted(VALID_BARD_SOURCE_KINDS)}"
            )
        if isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or duration_ms < 0:
            raise ValueError(f"duration_ms must be a non-negative integer, got {duration_ms!r}")
        body: dict[str, Any] = {
            "source_kind": source_kind,
            "duration_ms": duration_ms,
        }
        if jukebox_track_id is not None:
            body["jukebox_track_id"] = jukebox_track_id
        if title_ciphertext is not None:
            body["title_ciphertext"] = title_ciphertext
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/bard/queue",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        raw_bard = data.get("bard") if isinstance(data, Mapping) else None
        return BardState.from_dict(raw_bard if isinstance(raw_bard, Mapping) else data)

    async def bard_remove(self, channel_id: str, item_id: str) -> BardState:
        """Remove an item from the channel's Bard queue."""
        norm_cid = channel_id.strip().lower()
        clean_item_id = item_id.strip()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if not clean_item_id:
            raise ValueError("item_id must be non-empty")
        path = (
            f"/api/v1/channels/{quote(norm_cid, safe='')}"
            f"/bard/queue/{quote(clean_item_id, safe='')}"
        )
        resp = await self._request("DELETE", path)
        data = resp.json() if resp.content else {}
        raw_bard = data.get("bard") if isinstance(data, Mapping) else None
        return BardState.from_dict(raw_bard if isinstance(raw_bard, Mapping) else data)

    async def bard_transport(
        self,
        channel_id: str,
        action: BardTransportAction,
        position_ms: int | None = None,
        queue_index: int | None = None,
    ) -> BardState:
        """Send a Bard transport action for a channel."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if action not in VALID_BARD_TRANSPORT_ACTIONS:
            raise ValueError(
                f"Invalid Bard transport action {action!r}; expected one of "
                f"{sorted(VALID_BARD_TRANSPORT_ACTIONS)}"
            )
        body: dict[str, Any] = {"action": action}
        if position_ms is not None:
            if isinstance(position_ms, bool) or not isinstance(position_ms, int) or position_ms < 0:
                raise ValueError(f"position_ms must be a non-negative integer, got {position_ms!r}")
            body["position_ms"] = position_ms
        if queue_index is not None:
            if isinstance(queue_index, bool) or not isinstance(queue_index, int) or queue_index < 0:
                raise ValueError(f"queue_index must be a non-negative integer, got {queue_index!r}")
            body["queue_index"] = queue_index
        resp = await self._request(
            "PUT",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/bard/transport",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        raw_bard = data.get("bard") if isinstance(data, Mapping) else None
        return BardState.from_dict(raw_bard if isinstance(raw_bard, Mapping) else data)

    async def cowatch_transport(
        self,
        channel_id: str,
        action: CoWatchTransportAction,
        surface_id: str = "Screen_main",
        position_ms: int | None = None,
        playback_rate: float | None = None,
        requested_bitrate_kbps: int | None = None,
    ) -> CoWatchState:
        """Send a Co-Watch transport action for a channel."""
        norm_cid = channel_id.strip().lower()
        clean_surface = surface_id.strip()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if not clean_surface:
            raise ValueError("surface_id must be non-empty")
        if action not in VALID_COWATCH_TRANSPORT_ACTIONS:
            raise ValueError(
                f"Invalid Co-Watch transport action {action!r}; expected one of "
                f"{sorted(VALID_COWATCH_TRANSPORT_ACTIONS)}"
            )
        body: dict[str, Any] = {"action": action, "surface_id": clean_surface}
        if position_ms is not None:
            if isinstance(position_ms, bool) or not isinstance(position_ms, int) or position_ms < 0:
                raise ValueError(f"position_ms must be a non-negative integer, got {position_ms!r}")
            body["position_ms"] = position_ms
        if playback_rate is not None:
            if (
                isinstance(playback_rate, bool)
                or not isinstance(playback_rate, (int, float))
                or not math.isfinite(float(playback_rate))
                or float(playback_rate) <= 0.0
            ):
                raise ValueError(
                    f"playback_rate must be a finite positive number, got {playback_rate!r}"
                )
            body["playback_rate"] = float(playback_rate)
        if requested_bitrate_kbps is not None:
            _validate_positive_int("requested_bitrate_kbps", requested_bitrate_kbps)
            body["requested_bitrate_kbps"] = requested_bitrate_kbps
        resp = await self._request(
            "PUT",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/cowatch/transport",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        raw_cowatch = data.get("cowatch") if isinstance(data, Mapping) else None
        return CoWatchState.from_dict(raw_cowatch if isinstance(raw_cowatch, Mapping) else data)


    async def cowatch_handoff(
        self,
        channel_id: str,
        action: CoWatchHandoffAction,
        target_user_id: str | None = None,
    ) -> CoWatchState:
        """Initiate, accept, decline, or cancel a Co-Watch presenter handoff."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if action not in VALID_COWATCH_HANDOFF_ACTIONS:
            raise ValueError(
                f"Invalid Co-Watch handoff action {action!r}; expected one of "
                f"{sorted(VALID_COWATCH_HANDOFF_ACTIONS)}"
            )
        body: dict[str, Any] = {"action": action}
        if target_user_id is not None:
            body["target_user_id"] = target_user_id
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/cowatch/handoff",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        raw_cowatch = data.get("cowatch") if isinstance(data, Mapping) else None
        return CoWatchState.from_dict(raw_cowatch if isinstance(raw_cowatch, Mapping) else data)

    # ------------------------------------------------------------------
    # Phase 13: Tabletop OS (.cfcart) Sessions, Envelopes & Private Slices
    # ------------------------------------------------------------------

    async def list_tables(self, channel_id: str) -> list[TableSession]:
        """List open ephemeral tabletop cartridge sessions for a channel."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/tables",
        )
        data = resp.json() if resp.content else {}
        if not isinstance(data, Mapping) or not isinstance(data.get("tables"), list):
            raise CampfireClientError("Invalid GET /tables response: expected {'tables': [...]}")
        return [
            TableSession.from_dict(row)
            for row in data["tables"]
            if isinstance(row, Mapping)
        ]

    async def open_table(
        self,
        channel_id: str,
        table_id: str,
        cartridge_id: str,
        cartridge_sha384: str,
        max_seats: int = 4,
    ) -> TableSession:
        """Open a tabletop cartridge session at ``table_id`` (preserving exact case)."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_tid = _validate_table_id(table_id, "table_id")
        clean_cart = _validate_table_id(cartridge_id, "cartridge_id")
        clean_sha = _validate_table_sha384(cartridge_sha384, "cartridge_sha384")
        _validate_table_max_seats(max_seats)
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/tables/{quote(clean_tid, safe='')}/open",
            json_body={
                "cartridge_id": clean_cart,
                "cartridge_sha384": clean_sha,
                "max_seats": max_seats,
            },
        )
        data = resp.json() if resp.content else {}
        raw_table = data.get("table") if isinstance(data, Mapping) else None
        if not isinstance(raw_table, Mapping):
            raise CampfireClientError("Invalid POST /open response: expected {'table': {...}}")
        return TableSession.from_dict(raw_table)

    async def seat_table(
        self,
        channel_id: str,
        table_id: str,
        action: TableSeatAction,
        seat_index: int | None = None,
    ) -> TableSession:
        """Join or leave a seat at a tabletop session."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_tid = _validate_table_id(table_id, "table_id")
        clean_action = action.strip() if isinstance(action, str) else ""
        if clean_action not in VALID_TABLE_SEAT_ACTIONS:
            raise ValueError(
                f"Invalid table seat action {action!r}; expected one of "
                f"{sorted(VALID_TABLE_SEAT_ACTIONS)}"
            )
        body: dict[str, Any] = {"action": clean_action}
        if seat_index is not None:
            body["seat_index"] = _validate_table_seat_index(seat_index)
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/tables/{quote(clean_tid, safe='')}/seat",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        raw_table = data.get("table") if isinstance(data, Mapping) else None
        if not isinstance(raw_table, Mapping):
            raise CampfireClientError("Invalid POST /seat response: expected {'table': {...}}")
        return TableSession.from_dict(raw_table)

    async def close_table(self, channel_id: str, table_id: str) -> TableSession:
        """Close an active tabletop cartridge session and purge its RAM state."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_tid = _validate_table_id(table_id, "table_id")
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/tables/{quote(clean_tid, safe='')}/close",
        )
        data = resp.json() if resp.content else {}
        raw_table = data.get("table") if isinstance(data, Mapping) else None
        if not isinstance(raw_table, Mapping):
            raise CampfireClientError("Invalid POST /close response: expected {'table': {...}}")
        return TableSession.from_dict(raw_table)

    async def post_table_envelope(
        self,
        channel_id: str,
        table_id: str,
        *,
        table_epoch: int,
        seq: int,
        envelope_kind: TableEnvelopeKind,
        sender_device_id: str,
        nonce_b64: str,
        ciphertext_b64: str,
        sender_sig_b64: str,
    ) -> TableStateEnvelope:
        """Upload a PQ-signed, AES-256-GCM encrypted tabletop state or RNG envelope."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_tid = _validate_table_id(table_id, "table_id")
        if isinstance(table_epoch, bool) or not isinstance(table_epoch, int) or table_epoch < 1:
            raise ValueError(f"table_epoch must be an integer >= 1, got {table_epoch!r}")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ValueError(f"seq must be an integer >= 0, got {seq!r}")
        if envelope_kind not in VALID_TABLE_ENVELOPE_KINDS:
            raise ValueError(
                f"Invalid envelope_kind {envelope_kind!r}; expected one of "
                f"{sorted(VALID_TABLE_ENVELOPE_KINDS)}"
            )
        path = (
            f"/api/v1/channels/{quote(norm_cid, safe='')}"
            f"/tables/{quote(clean_tid, safe='')}/envelope"
        )
        resp = await self._request(
            "POST",
            path,
            json_body={
                "table_epoch": table_epoch,
                "seq": seq,
                "envelope_kind": envelope_kind,
                "nonce_b64": nonce_b64,
                "ciphertext_b64": ciphertext_b64,
                "sender_device_id": sender_device_id.strip().lower(),
                "sender_sig_b64": sender_sig_b64,
            },
        )
        data = resp.json() if resp.content else {}
        if not isinstance(data, Mapping):
            raise CampfireClientError("Invalid POST /envelope response: expected JSON object")
        return TableStateEnvelope.from_dict(data, channel_id=norm_cid)

    async def post_table_slices(
        self,
        channel_id: str,
        table_id: str,
        *,
        table_epoch: int,
        seat_index: int,
        sender_device_id: str,
        envelopes: Sequence[TableSliceEnvelopeItem | Mapping[str, Any]],
    ) -> UploadTableSlicesResponse:
        """Upload per-seat ML-KEM-768 wrapped private state slice envelopes."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_tid = _validate_table_id(table_id, "table_id")
        if isinstance(table_epoch, bool) or not isinstance(table_epoch, int) or table_epoch < 1:
            raise ValueError(f"table_epoch must be an integer >= 1, got {table_epoch!r}")
        _validate_table_seat_index(seat_index)
        if not (1 <= len(envelopes) <= MAX_TABLE_SLICES_PER_BATCH):
            raise ValueError(
                f"envelopes must contain 1..{MAX_TABLE_SLICES_PER_BATCH} items, "
                f"got {len(envelopes)}"
            )
        encoded_envelopes: list[dict[str, str]] = []
        for item in envelopes:
            if isinstance(item, TableSliceEnvelopeItem):
                encoded_envelopes.append(item.to_dict())
            elif isinstance(item, Mapping):
                encoded_envelopes.append(TableSliceEnvelopeItem.from_dict(item).to_dict())
            else:
                raise TypeError("Each envelope must be a TableSliceEnvelopeItem or Mapping")
        path = (
            f"/api/v1/channels/{quote(norm_cid, safe='')}"
            f"/tables/{quote(clean_tid, safe='')}/slices"
        )
        resp = await self._request(
            "POST",
            path,
            json_body={
                "table_epoch": table_epoch,
                "seat_index": seat_index,
                "sender_device_id": sender_device_id.strip().lower(),
                "envelopes": encoded_envelopes,
            },
        )
        data = resp.json() if resp.content else {}
        if not isinstance(data, Mapping):
            raise CampfireClientError("Invalid POST /slices response: expected JSON object")
        return UploadTableSlicesResponse.from_dict(data)

    async def get_table_slices(
        self,
        channel_id: str,
        table_id: str,
        epoch: int | None = None,
        device_id: str | None = None,
    ) -> list[TablePrivateSlice]:
        """Fetch per-seat private tabletop slices addressed to the caller's device."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_tid = _validate_table_id(table_id, "table_id")
        params: dict[str, Any] = {}
        if epoch is not None:
            if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
                raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
            params["epoch"] = epoch
        if device_id is not None:
            norm_did = device_id.strip().lower()
            if not norm_did:
                raise ValueError("device_id must be non-empty")
            params["device_id"] = norm_did
        path = (
            f"/api/v1/channels/{quote(norm_cid, safe='')}"
            f"/tables/{quote(clean_tid, safe='')}/slices"
        )
        resp = await self._request(
            "GET",
            path,
            params=params or None,
        )
        data = resp.json() if resp.content else []
        if not isinstance(data, list):
            raise CampfireClientError("Invalid GET /slices response: expected JSON array")
        return [
            TablePrivateSlice.from_dict(row, channel_id=norm_cid)
            for row in data
            if isinstance(row, Mapping)
        ]

    # ------------------------------------------------------------------
    # Phase 14: Diegetic Portals, Travel Parties, Contact Cards & Visit Keys
    # ------------------------------------------------------------------

    async def list_portals(self, channel_id: str) -> list[PortalBinding]:
        """List active in-world ``Portal_<id>`` doorway bindings for ``channel_id``."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/portals",
        )
        data = resp.json() if resp.content else []
        if not isinstance(data, list):
            raise CampfireClientError(
                "Invalid GET /api/v1/channels/{channel_id}/portals response: expected array"
            )
        return [PortalBinding.from_dict(row) for row in data if isinstance(row, Mapping)]

    async def put_admin_portal(
        self,
        channel_id: str,
        portal_id: str,
        *,
        target_domain: str,
        target_channel_id: str | None = None,
        display_label: str = "",
    ) -> PortalBinding:
        """Bind or update a ``Portal_<id>`` marker on a channel (owner/admin)."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_pid = _validate_portal_id(portal_id, "portal_id")
        norm_domain = target_domain.strip().lower()
        if not norm_domain:
            raise ValueError("target_domain must be non-empty")
        if len(display_label) > 80:
            raise ValueError(f"display_label must be <= 80 chars, got {len(display_label)}")
        body: dict[str, Any] = {
            "target_domain": norm_domain,
            "display_label": display_label,
        }
        if target_channel_id is not None:
            body["target_channel_id"] = target_channel_id.strip().lower()
        path = (
            f"/api/v1/admin/channels/{quote(norm_cid, safe='')}"
            f"/portals/{quote(clean_pid, safe='')}"
        )
        resp = await self._request("PUT", path, json_body=body)
        data = resp.json() if resp.content else {}
        if isinstance(data, Mapping):
            return PortalBinding.from_dict(data)
        raise CampfireClientError("Invalid PUT admin portal response: expected JSON object")

    async def delete_admin_portal(self, channel_id: str, portal_id: str) -> dict[str, Any]:
        """Remove a ``Portal_<id>`` binding from a channel (owner/admin)."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        clean_pid = _validate_portal_id(portal_id, "portal_id")
        path = (
            f"/api/v1/admin/channels/{quote(norm_cid, safe='')}"
            f"/portals/{quote(clean_pid, safe='')}"
        )
        resp = await self._request("DELETE", path)
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def party_gather(
        self,
        channel_id: str,
        *,
        target_domain: str = "",
        target_channel_id: str | None = None,
    ) -> PartyState:
        """Start gathering a 2–6 friend Travel Party in ``channel_id``."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        body: dict[str, Any] = {"target_domain": target_domain.strip().lower()}
        if target_channel_id is not None:
            body["target_channel_id"] = target_channel_id.strip().lower()
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/gather",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        if isinstance(data, Mapping):
            return PartyState.from_dict(data)
        raise CampfireClientError("Invalid POST /party/gather response")

    async def party_join(self, channel_id: str, party_id: str) -> PartyState:
        """Join an active Travel Party in ``channel_id``."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        norm_pid = party_id.strip().lower()
        if not norm_pid:
            raise ValueError("party_id must be non-empty")
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/join",
            json_body={"party_id": norm_pid},
        )
        data = resp.json() if resp.content else {}
        return PartyState.from_dict(data)

    async def party_leave(
        self, channel_id: str, party_id: str
    ) -> PartyState | dict[str, Any]:
        """Leave a Travel Party (returns disbanded summary dict if last member leaves)."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        norm_pid = party_id.strip().lower()
        if not norm_pid:
            raise ValueError("party_id must be non-empty")
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/leave",
            json_body={"party_id": norm_pid},
        )
        data = resp.json() if resp.content else {}
        if isinstance(data, Mapping) and data.get("disbanded") is True:
            return dict(data)
        return PartyState.from_dict(data)

    async def party_depart(
        self,
        channel_id: str,
        party_id: str,
        *,
        target_domain: str,
        target_channel_id: str,
        ttl_seconds: int = crypto.PASSPORT_MAX_TTL_SECONDS,
    ) -> dict[str, Any]:
        """Mint Party-Linked guest passports and atomically reserve remote slots."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        norm_pid = party_id.strip().lower()
        if not norm_pid:
            raise ValueError("party_id must be non-empty")
        norm_domain = target_domain.strip().lower()
        if not norm_domain:
            raise ValueError("target_domain must be non-empty")
        norm_target_cid = target_channel_id.strip().lower()
        if not norm_target_cid:
            raise ValueError("target_channel_id must be non-empty")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not (30 <= ttl_seconds <= crypto.PASSPORT_MAX_TTL_SECONDS)
        ):
            raise ValueError(
                f"ttl_seconds must be an integer in [30, {crypto.PASSPORT_MAX_TTL_SECONDS}], "
                f"got {ttl_seconds!r}"
            )
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/depart",
            json_body={
                "party_id": norm_pid,
                "target_domain": norm_domain,
                "target_channel_id": norm_target_cid,
                "ttl_seconds": ttl_seconds,
            },
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def party_return_home(
        self, channel_id: str, party_id: str | None = None
    ) -> dict[str, Any]:
        """Return the visiting party home, revoke guest grants, and rotate ``CEK_visit``."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        body: dict[str, Any] = {}
        if party_id is not None:
            norm_pid = party_id.strip().lower()
            if not norm_pid:
                raise ValueError("party_id must be non-empty")
            body["party_id"] = norm_pid
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/return-home",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def post_party_whisper_envelopes(
        self,
        channel_id: str,
        party_id: str,
        *,
        party_epoch: int,
        sender_device_id: str,
        envelopes: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Upload ML-KEM-768 wrapped ``MEK_party`` envelopes for party members."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        norm_pid = party_id.strip().lower()
        if not norm_pid:
            raise ValueError("party_id must be non-empty")
        if isinstance(party_epoch, bool) or not isinstance(party_epoch, int) or party_epoch < 1:
            raise ValueError(f"party_epoch must be an integer >= 1, got {party_epoch!r}")
        norm_sender = sender_device_id.strip().lower()
        if not norm_sender:
            raise ValueError("sender_device_id must be non-empty")
        if not (1 <= len(envelopes) <= 64):
            raise ValueError(f"envelopes must contain 1..64 items, got {len(envelopes)}")
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/whisper-envelopes",
            json_body={
                "party_id": norm_pid,
                "party_epoch": party_epoch,
                "sender_device_id": norm_sender,
                "envelopes": [dict(item) for item in envelopes],
            },
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def get_party_whisper_envelopes(
        self,
        channel_id: str,
        party_id: str,
        *,
        device_id: str,
        epoch: int | None = None,
    ) -> list[PartyWhisperEnvelope]:
        """Fetch ``MEK_party`` envelopes addressed to the caller's device."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        norm_pid = party_id.strip().lower()
        if not norm_pid:
            raise ValueError("party_id must be non-empty")
        norm_did = device_id.strip().lower()
        if not norm_did:
            raise ValueError("device_id must be non-empty")
        params: dict[str, Any] = {
            "party_id": norm_pid,
            "device_id": norm_did,
        }
        if epoch is not None:
            if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
                raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
            params["epoch"] = epoch
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/party/whisper-envelopes",
            params=params,
        )
        data = resp.json() if resp.content else []
        if not isinstance(data, list):
            raise CampfireClientError(
                "Invalid GET /party/whisper-envelopes response: expected array"
            )
        return [
            PartyWhisperEnvelope.from_dict(row, channel_id=norm_cid)
            for row in data
            if isinstance(row, Mapping)
        ]

    async def set_reachability(
        self,
        inbound_reachability: ReachabilityTier,
        *,
        quarantine_unpeered_requests: bool | None = None,
    ) -> dict[str, Any]:
        """Set the current user's ``inbound_reachability`` policy."""
        if (
            not isinstance(inbound_reachability, str)
            or inbound_reachability not in VALID_REACHABILITY_TIERS
        ):
            raise ValueError(
                f"Invalid inbound_reachability {inbound_reachability!r}; expected one of "
                f"{sorted(VALID_REACHABILITY_TIERS)}"
            )
        body: dict[str, Any] = {"inbound_reachability": inbound_reachability}
        if quarantine_unpeered_requests is not None:
            body["quarantine_unpeered_requests"] = bool(quarantine_unpeered_requests)
        resp = await self._request(
            "PUT",
            "/api/v1/users/me/reachability",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        return (
            dict(data)
            if isinstance(data, Mapping)
            else {"inbound_reachability": inbound_reachability}
        )

    async def list_contact_cards(self) -> list[ContactCard]:
        """List PQ Contact Cards belonging to the current user."""
        resp = await self._request("GET", "/api/v1/users/me/contact-cards")
        data = resp.json() if resp.content else []
        if not isinstance(data, list):
            raise CampfireClientError(
                "Invalid GET /api/v1/users/me/contact-cards response"
            )
        return [ContactCard.from_dict(row) for row in data if isinstance(row, Mapping)]

    async def create_contact_card(
        self,
        *,
        label: str = "",
        max_uses: int = 10,
        expires_in_hours: int | None = None,
    ) -> ContactCard:
        """Create a shareable PQ Contact Card token and ``campfire://contact/...`` URI."""
        if len(label) > 64:
            raise ValueError(f"label must be <= 64 chars, got {len(label)}")
        if (
            isinstance(max_uses, bool)
            or not isinstance(max_uses, int)
            or not (1 <= max_uses <= 1000)
        ):
            raise ValueError(f"max_uses must be an integer in [1, 1000], got {max_uses!r}")
        body: dict[str, Any] = {
            "label": label,
            "max_uses": max_uses,
        }
        if expires_in_hours is not None:
            if (
                isinstance(expires_in_hours, bool)
                or not isinstance(expires_in_hours, int)
                or not (1 <= expires_in_hours <= 8760)
            ):
                raise ValueError(
                    f"expires_in_hours must be an integer in [1, 8760], got {expires_in_hours!r}"
                )
            body["expires_in_hours"] = expires_in_hours
        resp = await self._request(
            "POST",
            "/api/v1/users/me/contact-cards",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        if isinstance(data, Mapping):
            return ContactCard.from_dict(data)
        raise CampfireClientError("Invalid POST /api/v1/users/me/contact-cards response")

    async def delete_contact_card(self, card_id: str) -> dict[str, Any]:
        """Revoke a PQ Contact Card."""
        norm_id = card_id.strip().lower()
        if not norm_id:
            raise ValueError("card_id must be non-empty")
        resp = await self._request(
            "DELETE",
            f"/api/v1/users/me/contact-cards/{quote(norm_id, safe='')}",
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def set_channel_federation_access(
        self,
        channel_id: str,
        federation_access: FederationAccess,
    ) -> dict[str, Any]:
        """Set a channel's Phase 14 federation access mode (owner/admin)."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if (
            not isinstance(federation_access, str)
            or federation_access not in VALID_FEDERATION_ACCESS_VALUES
        ):
            raise ValueError(
                f"Invalid federation_access {federation_access!r}; expected one of "
                f"{sorted(VALID_FEDERATION_ACCESS_VALUES)}"
            )
        resp = await self._request(
            "PUT",
            f"/api/v1/admin/channels/{quote(norm_cid, safe='')}/federation-access",
            json_body={"federation_access": federation_access},
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def post_visit_keys(
        self,
        channel_id: str,
        *,
        visit_epoch: int,
        sender_device_id: str,
        envelopes: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Upload ML-KEM-768 wrapped ephemeral portal ``CEK_visit`` envelopes."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if isinstance(visit_epoch, bool) or not isinstance(visit_epoch, int) or visit_epoch < 1:
            raise ValueError(f"visit_epoch must be an integer >= 1, got {visit_epoch!r}")
        norm_sender = sender_device_id.strip().lower()
        if not norm_sender:
            raise ValueError("sender_device_id must be non-empty")
        if not (1 <= len(envelopes) <= 64):
            raise ValueError(f"envelopes must contain 1..64 items, got {len(envelopes)}")
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/visit-keys",
            json_body={
                "visit_epoch": visit_epoch,
                "sender_device_id": norm_sender,
                "envelopes": [dict(item) for item in envelopes],
            },
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def get_visit_keys(
        self,
        channel_id: str,
        *,
        device_id: str,
        epoch: int | None = None,
    ) -> list[VisitKeyEnvelope]:
        """Fetch wrapped ephemeral portal ``CEK_visit`` envelopes for the caller's device."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        norm_did = device_id.strip().lower()
        if not norm_did:
            raise ValueError("device_id must be non-empty")
        params: dict[str, Any] = {"device_id": norm_did}
        if epoch is not None:
            if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
                raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
            params["epoch"] = epoch
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/visit-keys",
            params=params,
        )
        data = resp.json() if resp.content else []
        if not isinstance(data, list):
            raise CampfireClientError(
                "Invalid GET /visit-keys response: expected array"
            )
        return [
            VisitKeyEnvelope.from_dict(row, channel_id=norm_cid)
            for row in data
            if isinstance(row, Mapping)
        ]

    # ------------------------------------------------------------------
    # Phase 14.5 — PQXDH Prekeys & Disappearing Retention Policies
    # ------------------------------------------------------------------

    async def upload_prekeys(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Upload or rotate a device's signed ``X25519 + ML-KEM-768`` prekey bundle."""
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        for req in (
            "device_id",
            "signed_prekey_id",
            "spk_x25519_pub_b64",
            "spk_mlkem_pub_b64",
            "spk_sig_b64",
        ):
            if req not in payload:
                raise ValueError(f"Missing required prekey field: {req}")
        resp = await self._request(
            "POST",
            "/api/v1/keys/prekeys",
            json_body=dict(payload),
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def get_my_prekey_count(self) -> dict[str, Any]:
        """Fetch remaining unconsumed one-time prekey count for the caller's device."""
        resp = await self._request("GET", "/api/v1/keys/prekeys/me/count")
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def claim_user_prekeys(self, user_id: str) -> dict[str, Any]:
        """Claim a target user's device prekey bundles (atomic OPK consume per device)."""
        norm_uid = user_id.strip().lower()
        if not norm_uid:
            raise ValueError("user_id must be non-empty")
        resp = await self._request(
            "GET",
            f"/api/v1/keys/prekeys/{quote(norm_uid, safe='')}",
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def set_channel_retention(
        self,
        channel_id: str,
        disappearing_ttl_seconds: int | None,
    ) -> dict[str, Any]:
        """Set or disable disappearing message TTL for a non-DM channel (staff only)."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if disappearing_ttl_seconds is not None and (
            isinstance(disappearing_ttl_seconds, bool)
            or not isinstance(disappearing_ttl_seconds, int)
            or not (300 <= disappearing_ttl_seconds <= 2_592_000)
        ):
            raise ValueError(
                "disappearing_ttl_seconds must be None or an integer in [300, 2592000], "
                f"got {disappearing_ttl_seconds!r}"
            )
        body: dict[str, Any] = {"disappearing_ttl_seconds": disappearing_ttl_seconds}
        resp = await self._request(
            "PUT",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/retention",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else body

    async def set_dm_retention(
        self,
        dm_id: str,
        disappearing_ttl_seconds: int | None,
        *,
        retention_mode: str | None = None,
    ) -> dict[str, Any]:
        """Set or disable retention policy / disappearing TTL for a DM thread (participant)."""
        norm_dm = dm_id.strip().lower()
        if not norm_dm:
            raise ValueError("dm_id must be non-empty")
        if retention_mode is not None and retention_mode not in (
            "archive",
            "disappearing",
            "delete_on_delivery",
        ):
            raise ValueError(
                f"Invalid retention_mode: {retention_mode!r}; expected "
                "'archive', 'disappearing', or 'delete_on_delivery'"
            )
        if disappearing_ttl_seconds is not None and (
            isinstance(disappearing_ttl_seconds, bool)
            or not isinstance(disappearing_ttl_seconds, int)
            or not (300 <= disappearing_ttl_seconds <= 2_592_000)
        ):
            raise ValueError(
                "disappearing_ttl_seconds must be None or an integer in [300, 2592000], "
                f"got {disappearing_ttl_seconds!r}"
            )
        body: dict[str, Any] = {"disappearing_ttl_seconds": disappearing_ttl_seconds}
        if retention_mode is not None:
            body["retention_mode"] = retention_mode
        resp = await self._request(
            "PUT",
            f"/api/v1/dms/{quote(norm_dm, safe='')}/retention",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else body

    async def ack_dm_messages(
        self,
        dm_id: str,
        message_ids: Sequence[str],
        *,
        device_id: str | None = None,
    ) -> dict[str, Any]:
        """Acknowledge local delivery of queued ``delete_on_delivery`` 1:1 DM messages."""
        norm_dm = dm_id.strip().lower()
        if not norm_dm:
            raise ValueError("dm_id must be non-empty")
        dev = (device_id or self.device_id or "").strip().lower()
        if not dev:
            raise ValueError("device_id is required to acknowledge DM delivery")
        ids = [str(mid).strip().lower() for mid in message_ids if str(mid).strip()]
        if not ids or len(ids) > 100:
            raise ValueError(f"ack_dm_messages requires 1..100 message_ids, got {len(ids)}")
        resp = await self._request(
            "POST",
            f"/api/v1/dms/{quote(norm_dm, safe='')}/acks",
            json_body={"device_id": dev, "message_ids": ids},
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    # ------------------------------------------------------------------
    # Phase 15 — Immortal Communities & Hearth Keepers
    # ------------------------------------------------------------------

    async def get_community_root(self) -> dict[str, Any]:
        """Fetch public community root, active Steward quorum, and latest migration cert."""
        resp = await self._request("GET", "/api/v1/community/root", auth=False)
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def update_community_quorum(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Submit a quorum-signed Steward rotation update (admin)."""
        resp = await self._request(
            "PUT",
            "/api/v1/admin/community/quorum",
            json_body=dict(payload),
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def publish_migration_cert(self, cert: Mapping[str, Any]) -> dict[str, Any]:
        """Publish a quorum-signed ``DomainMigrationCertificate`` (admin)."""
        resp = await self._request(
            "POST",
            "/api/v1/admin/community/migration-cert",
            json_body={"cert": dict(cert)},
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def register_keeper(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Register the caller as a Hearth Keeper mirror."""
        resp = await self._request(
            "POST",
            "/api/v1/keeper/register",
            json_body=dict(payload),
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def get_keeper_status(self) -> dict[str, Any]:
        """Fetch Hearth Keeper registration and sync status."""
        resp = await self._request("GET", "/api/v1/keeper/status")
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def unregister_keeper(self) -> dict[str, Any]:
        """Unregister the authenticated user as a Hearth Keeper mirror."""
        resp = await self._request(
            "DELETE",
            "/api/v1/keeper/register",
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def trigger_keeper_snapshot(
        self, payload: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        """Request an encrypted replication snapshot manifest for the Hearth Keeper."""
        resp = await self._request(
            "POST",
            "/api/v1/keeper/snapshot",
            json_body=dict(payload) if payload is not None else {},
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def get_keeper_log(
        self,
        *,
        since_seq: int = 0,
        limit: int = 500,
    ) -> dict[str, Any]:
        """Fetch signed, hash-chained replication log entries after ``since_seq``."""
        if isinstance(since_seq, bool) or not isinstance(since_seq, int) or since_seq < 0:
            raise ValueError(f"since_seq must be an integer >= 0, got {since_seq!r}")
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 500):
            raise ValueError(f"limit must be an integer in [1, 500], got {limit!r}")
        resp = await self._request(
            "GET",
            "/api/v1/keeper/log",
            params={"since_seq": since_seq, "limit": limit},
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def download_keeper_blob(
        self,
        blob_id: str,
        *,
        expected_sha384: str | None = None,
        max_bytes: int = MAX_ATTACHMENT_DOWNLOAD_BYTES,
    ) -> tuple[bytes, str | None]:
        """Download an encrypted blob for a Hearth Keeper and verify its SHA-384 digest."""
        norm_id = blob_id.strip()
        if not norm_id:
            raise ValueError("blob_id must be non-empty")
        resp = await self._request(
            "GET",
            f"/api/v1/keeper/blobs/{quote(norm_id, safe='')}",
            max_response_bytes=max_bytes,
        )
        blob_bytes = resp.content
        actual_sha = hashlib.sha384(blob_bytes).hexdigest()
        header_sha = resp.headers.get("x-campfire-blob-sha384")
        if header_sha is not None:
            norm_hdr = header_sha.strip().lower()
            if norm_hdr != actual_sha:
                raise CampfireClientError(
                    f"Keeper blob {norm_id} SHA-384 mismatch against X-Campfire-Blob-Sha384: "
                    f"expected {norm_hdr}, got {actual_sha}"
                )
        if expected_sha384 is not None:
            norm_exp = expected_sha384.strip().lower()
            if norm_exp != actual_sha:
                raise CampfireClientError(
                    f"Keeper blob {norm_id} SHA-384 mismatch: expected {norm_exp}, got {actual_sha}"
                )
        return blob_bytes, header_sha.strip().lower() if header_sha is not None else actual_sha

    async def repitch_community(self, bundle: Mapping[str, Any]) -> dict[str, Any]:
        """Restore a community from a verified encrypted Hearth Keeper re-pitch bundle (admin)."""
        resp = await self._request(
            "POST",
            "/api/v1/admin/community/repitch",
            json_body=dict(bundle),
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    # ------------------------------------------------------------------
    # Phase 16 Wave 16.1 — Merkle-Batch Envelopes & PQ-TreeKEM Endpoints
    # ------------------------------------------------------------------

    async def upload_envelopes_merkle(
        self,
        channel_id: str,
        epoch: int,
        sender_device_id: str,
        envelopes: Sequence[Mapping[str, Any]],
        merkle_root: bytes | str | None = None,
        batch_sig: bytes | str | None = None,
        leaf_count: int | None = None,
        *,
        merkle_root_hex: str | None = None,
        batch_sig_b64: str | None = None,
    ) -> dict[str, Any]:
        """Upload a ``pqc_merkle_batch_v1`` CEK envelope batch to a channel."""
        norm_cid = channel_id.strip().lower()
        norm_sender = sender_device_id.strip().lower()
        if not norm_cid or not norm_sender:
            raise ValueError("channel_id and sender_device_id must be non-empty")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
        if (
            leaf_count is None
            or isinstance(leaf_count, bool)
            or not isinstance(leaf_count, int)
            or leaf_count < 1
        ):
            raise ValueError(f"leaf_count must be an integer >= 1, got {leaf_count!r}")
        if not envelopes:
            raise ValueError("envelopes must be non-empty")

        if merkle_root is not None and merkle_root_hex is not None:
            raise ValueError("Pass only one of merkle_root or merkle_root_hex")
        root_in = merkle_root if merkle_root is not None else merkle_root_hex
        if root_in is None:
            raise ValueError("merkle_root (or merkle_root_hex) is required")
        if isinstance(root_in, (bytes, bytearray)):
            root_bytes = bytes(root_in)
        elif isinstance(root_in, str):
            root_str = root_in.strip()
            if len(root_str) == 96 and all(c in "0123456789abcdefABCDEF" for c in root_str):
                root_bytes = bytes.fromhex(root_str)
            else:
                root_bytes = crypto.b64_decode(root_str)
        else:
            raise TypeError("merkle_root must be 48-byte bytes, 96-char hex str, or base64 str")
        if len(root_bytes) != 48:
            raise ValueError(f"merkle_root must decode to 48 bytes, got {len(root_bytes)}")
        wire_merkle_root = crypto.b64_encode(root_bytes)

        if batch_sig is not None and batch_sig_b64 is not None:
            raise ValueError("Pass only one of batch_sig or batch_sig_b64")
        sig_in = batch_sig if batch_sig is not None else batch_sig_b64
        if sig_in is None:
            raise ValueError("batch_sig (or batch_sig_b64) is required")
        if isinstance(sig_in, (bytes, bytearray)):
            wire_batch_sig = crypto.b64_encode(bytes(sig_in))
        elif isinstance(sig_in, str):
            wire_batch_sig = sig_in.strip()
            if not wire_batch_sig:
                raise ValueError("batch_sig must be non-empty")
        else:
            raise TypeError("batch_sig must be bytes or base64 str")

        wire_envelopes: list[dict[str, Any]] = []
        for env in envelopes:
            rec_raw = env.get("recipient_device_id")
            if not isinstance(rec_raw, str) or not rec_raw.strip():
                raise ValueError("Envelope missing non-empty recipient_device_id")
            kem_raw = (
                env["kem_ciphertext"]
                if env.get("kem_ciphertext") is not None
                else env.get("kem_ciphertext_b64")
            )
            if kem_raw is None:
                raise ValueError("Envelope missing kem_ciphertext / kem_ciphertext_b64")
            wrapped_raw = (
                env["wrapped_cek"]
                if env.get("wrapped_cek") is not None
                else env.get("wrapped_cek_b64")
            )
            if wrapped_raw is None:
                raise ValueError("Envelope missing wrapped_cek / wrapped_cek_b64")

            wire_kem = (
                crypto.b64_encode(bytes(kem_raw))
                if isinstance(kem_raw, (bytes, bytearray))
                else str(kem_raw).strip()
            )
            wire_wrapped = (
                crypto.b64_encode(bytes(wrapped_raw))
                if isinstance(wrapped_raw, (bytes, bytearray))
                else str(wrapped_raw).strip()
            )
            if not wire_kem or not wire_wrapped:
                raise ValueError("Envelope kem_ciphertext and wrapped_cek must be non-empty")

            item: dict[str, Any] = {
                "recipient_device_id": rec_raw.strip().lower(),
                "kem_ciphertext": wire_kem,
                "wrapped_cek": wire_wrapped,
            }
            proof = env.get("merkle_proof")
            if proof is not None:
                if not isinstance(proof, Sequence) or isinstance(proof, (str, bytes, bytearray)):
                    raise ValueError("Envelope merkle_proof must be a sequence")
                norm_proof: list[dict[str, str]] = []
                for step in proof:
                    if not isinstance(step, Mapping):
                        raise ValueError("Each merkle_proof step must be a mapping")
                    h_raw = step.get("hash")
                    side = step.get("side")
                    if (
                        not isinstance(h_raw, str)
                        or len(h_raw.strip()) != 96
                        or not all(c in "0123456789abcdefABCDEF" for c in h_raw.strip())
                    ):
                        raise ValueError("merkle_proof step hash must be 96 hex characters")
                    if side not in ("L", "R"):
                        raise ValueError(f"merkle_proof step side must be 'L' or 'R', got {side!r}")
                    norm_proof.append({"hash": h_raw.strip().lower(), "side": side})
                item["merkle_proof"] = norm_proof
            wire_envelopes.append(item)

        body: dict[str, Any] = {
            "mode": "merkle_batch",
            "epoch": epoch,
            "sender_device_id": norm_sender,
            "merkle_root": wire_merkle_root,
            "batch_sig": wire_batch_sig,
            "leaf_count": leaf_count,
            "envelopes": wire_envelopes,
        }
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/keys/envelopes",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def get_channel_treekem_state(self, channel_id: str) -> dict[str, Any]:
        """Fetch a channel's current Hybrid PQ-TreeKEM public state."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/keys/tree",
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def commit_channel_treekem(
        self,
        channel_id: str,
        commit_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Submit a signed Hybrid PQ-TreeKEM commit for a channel."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if not isinstance(commit_payload, Mapping):
            raise ValueError("commit_payload must be a mapping")

        epoch = commit_payload.get("epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
        sender_raw = commit_payload.get("sender_device_id")
        if not isinstance(sender_raw, str) or not sender_raw.strip():
            raise ValueError("commit_payload missing non-empty sender_device_id")
        leaf_count = commit_payload.get("leaf_count")
        if isinstance(leaf_count, bool) or not isinstance(leaf_count, int) or leaf_count < 1:
            raise ValueError(f"leaf_count must be an integer >= 1, got {leaf_count!r}")
        sig_raw = commit_payload.get("sender_sig_b64")
        if not isinstance(sig_raw, str) or not sig_raw.strip():
            raise ValueError("commit_payload missing non-empty sender_sig_b64")

        raw_removed = commit_payload.get("removed_leaf_indices", ())
        if (
            not isinstance(raw_removed, Sequence)
            or isinstance(raw_removed, (str, bytes, bytearray))
        ):
            raise ValueError("removed_leaf_indices must be a sequence of integers")
        removed_leaf_indices: list[int] = []
        for idx in raw_removed:
            if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0:
                raise ValueError(f"Invalid removed_leaf_indices entry: {idx!r}")
            removed_leaf_indices.append(idx)

        raw_updated = commit_payload.get("updated_nodes", ())
        if (
            not isinstance(raw_updated, Sequence)
            or isinstance(raw_updated, (str, bytes, bytearray))
        ):
            raise ValueError("updated_nodes must be a sequence of mappings")
        updated_nodes: list[dict[str, Any]] = []
        for node in raw_updated:
            if not isinstance(node, Mapping):
                raise ValueError("Each updated_nodes entry must be a mapping")
            n_idx = node.get("node_idx")
            if isinstance(n_idx, bool) or not isinstance(n_idx, int) or n_idx < 0:
                raise ValueError(f"Invalid updated_nodes node_idx: {n_idx!r}")
            pub_b64 = node.get("node_pub_b64")
            enc_priv_b64 = node.get("encrypted_node_priv_b64")
            if not isinstance(pub_b64, str) or not pub_b64.strip():
                raise ValueError("updated_nodes entry missing non-empty node_pub_b64")
            if not isinstance(enc_priv_b64, str) or not enc_priv_b64.strip():
                raise ValueError("updated_nodes entry missing non-empty encrypted_node_priv_b64")
            wire_node: dict[str, Any] = {
                "node_idx": n_idx,
                "node_pub_b64": pub_b64.strip(),
                "encrypted_node_priv_b64": enc_priv_b64.strip(),
            }
            if node.get("device_id") is not None:
                dev_raw = str(node["device_id"]).strip().lower()
                if dev_raw:
                    wire_node["device_id"] = dev_raw
            updated_nodes.append(wire_node)

        raw_copath = commit_payload.get("copath_ciphertexts", ())
        if not isinstance(raw_copath, Sequence) or isinstance(raw_copath, (str, bytes, bytearray)):
            raise ValueError("copath_ciphertexts must be a sequence of mappings")
        copath_ciphertexts: list[dict[str, Any]] = []
        for ct in raw_copath:
            if not isinstance(ct, Mapping):
                raise ValueError("Each copath_ciphertexts entry must be a mapping")
            n_idx = ct.get("node_idx")
            t_idx = ct.get("target_node_idx")
            if isinstance(n_idx, bool) or not isinstance(n_idx, int) or n_idx < 0:
                raise ValueError(f"Invalid copath_ciphertexts node_idx: {n_idx!r}")
            if isinstance(t_idx, bool) or not isinstance(t_idx, int) or t_idx < 0:
                raise ValueError(f"Invalid copath_ciphertexts target_node_idx: {t_idx!r}")
            kem_ct_b64 = ct.get("kem_ciphertext_b64")
            wrapped_ps_b64 = ct.get("wrapped_path_secret_b64")
            if not isinstance(kem_ct_b64, str) or not kem_ct_b64.strip():
                raise ValueError("copath_ciphertexts entry missing non-empty kem_ciphertext_b64")
            if not isinstance(wrapped_ps_b64, str) or not wrapped_ps_b64.strip():
                raise ValueError(
                    "copath_ciphertexts entry missing non-empty wrapped_path_secret_b64"
                )
            copath_ciphertexts.append(
                {
                    "node_idx": n_idx,
                    "target_node_idx": t_idx,
                    "kem_ciphertext_b64": kem_ct_b64.strip(),
                    "wrapped_path_secret_b64": wrapped_ps_b64.strip(),
                }
            )

        body: dict[str, Any] = {
            "epoch": epoch,
            "sender_device_id": sender_raw.strip().lower(),
            "leaf_count": leaf_count,
            "removed_leaf_indices": removed_leaf_indices,
            "updated_nodes": updated_nodes,
            "copath_ciphertexts": copath_ciphertexts,
            "sender_sig_b64": sig_raw.strip(),
        }
        resp = await self._request(
            "POST",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/keys/tree/commit",
            json_body=body,
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    async def list_channel_treekem_commits(
        self,
        channel_id: str,
        *,
        since_epoch: int = 1,
    ) -> dict[str, Any]:
        """List Hybrid PQ-TreeKEM commits for a channel starting at ``since_epoch``."""
        norm_cid = channel_id.strip().lower()
        if not norm_cid:
            raise ValueError("channel_id must be non-empty")
        if isinstance(since_epoch, bool) or not isinstance(since_epoch, int) or since_epoch < 1:
            raise ValueError(f"since_epoch must be an integer >= 1, got {since_epoch!r}")
        resp = await self._request(
            "GET",
            f"/api/v1/channels/{quote(norm_cid, safe='')}/keys/tree/commits",
            params={"since_epoch": since_epoch},
        )
        data = resp.json() if resp.content else {}
        return dict(data) if isinstance(data, Mapping) else {}

    # ------------------------------------------------------------------
    # Phase 16.6 — Live SPQR Ratchet, TreeKEM Sync & Migration Auto-Follow
    # ------------------------------------------------------------------

    def set_dm_ratchet(self, channel_id: str, ratchet: Any) -> None:
        """Attach an active ``SpqrDoubleRatchet`` session for a 1:1 DM."""
        self._dm_ratchets[channel_id.strip().lower()] = ratchet

    def set_pqxdh_responder(self, handler: Any) -> None:
        """Register an optional responder callback for session-opening ``pqxdh_init`` headers."""
        self._pqxdh_responder = handler

    def get_dm_ratchet(self, channel_id: str) -> Any | None:
        return self._dm_ratchets.get(channel_id.strip().lower())

    def clear_dm_ratchet(self, channel_id: str) -> None:
        r = self._dm_ratchets.pop(channel_id.strip().lower(), None)
        if r is not None and hasattr(r, "wipe"):
            r.wipe()

    def has_dm_ratchet(self, channel_id: str) -> bool:
        return channel_id.strip().lower() in self._dm_ratchets

    def set_treekem_state(self, channel_id: str, state: Any) -> None:
        """Cache local ``TreeKemState`` for live WS ``treekem_commit`` decryption."""
        self._treekem_states[channel_id.strip().lower()] = state

    def get_treekem_state(self, channel_id: str) -> Any | None:
        return self._treekem_states.get(channel_id.strip().lower())

    def clear_treekem_state(self, channel_id: str) -> None:
        self._treekem_states.pop(channel_id.strip().lower(), None)

    async def sync_channel_treekem(
        self,
        channel_id: str,
        *,
        since_epoch: int | None = None,
    ) -> int:
        """Fetch and apply pending Hybrid PQ-TreeKEM commits for ``channel_id``."""
        from campfire_sdk import scale_pq

        norm_cid = channel_id.strip().lower()
        state = self._treekem_states.get(norm_cid)
        if state is None:
            return 0
        start_epoch = since_epoch if since_epoch is not None else int(state.epoch) + 1
        if start_epoch < 1:
            start_epoch = 1
        resp = await self.list_channel_treekem_commits(norm_cid, since_epoch=start_epoch)
        commits = resp.get("commits", [])
        if not isinstance(commits, list):
            return 0
        applied = 0
        for item in commits:
            if not isinstance(item, Mapping):
                continue
            epoch = int(item.get("epoch", 0))
            if epoch <= int(state.epoch):
                continue
            sender_device_id = str(item.get("sender_device_id", "")).strip().lower()
            if not sender_device_id:
                continue
            sender_key = self._get_cached_device_key(sender_device_id)
            if sender_key is None:
                await self._fetch_channel_keys_rate_limited(norm_cid, verify_tofu=True)
                sender_key = self._get_cached_device_key(sender_device_id)
            if sender_key is None:
                continue
            commit_payload = dict(item.get("commit_json") or {})
            commit_payload.setdefault("channel_id", norm_cid)
            commit_payload.setdefault("epoch", epoch)
            commit_payload.setdefault("sender_device_id", sender_device_id)
            if "leaf_count" in item:
                commit_payload.setdefault("leaf_count", int(item["leaf_count"]))
            if isinstance(item.get("commit_sig"), str):
                commit_payload.setdefault("sender_sig_b64", item["commit_sig"])
            cek, next_state = await asyncio.to_thread(
                scale_pq.apply_treekem_commit,
                state,
                commit_payload,
                sender_key.ik_sig_pub,
            )
            self.set_channel_cek(norm_cid, epoch, cek)
            state = next_state
            self._treekem_states[norm_cid] = state
            applied += 1
        return applied

    def pin_community_root(self, root: Mapping[str, Any]) -> None:
        """Pin an authoritative community root (id, stewards, quorum_threshold)."""
        cid = str(root.get("community_id", "")).strip().lower()
        threshold = int(root["quorum_threshold"])
        stewards = list(root.get("stewards", []))
        steward_map: dict[str, bytes] = {}
        for s in stewards:
            if not isinstance(s, Mapping):
                raise ValueError("Invalid steward entry")
            pub_raw = s.get("steward_sig_pub") or s.get("steward_sig_pub_b64")
            if isinstance(pub_raw, (bytes, bytearray)):
                pub_bytes = bytes(pub_raw)
            else:
                pub_bytes = crypto.b64_decode(str(pub_raw))
            fp = crypto.sig_fingerprint_sha384(pub_bytes).hex()
            steward_map[fp] = pub_bytes
        derived = crypto.compute_community_id(threshold, list(steward_map.keys()))
        if derived != cid:
            raise crypto.CampfireCryptoError(
                f"Community root community_id mismatch: got {cid!r}, derived {derived!r}"
            )
        self._pinned_community_root = {
            "community_id": cid,
            "quorum_threshold": threshold,
            "stewards": steward_map,
        }
        latest_cert = root.get("latest_migration_cert")
        if isinstance(latest_cert, Mapping) and "monotonic_seq" in latest_cert:
            self._migration_seq = max(self._migration_seq, int(latest_cert["monotonic_seq"]))

    def get_pinned_community_root(self) -> dict[str, Any] | None:
        return dict(self._pinned_community_root) if self._pinned_community_root else None

    def verify_and_apply_domain_migration(
        self,
        event_or_cert: Mapping[str, Any],
        *,
        allow_loopback_http: bool = False,
        allowlist_http_hosts: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Strictly verify an M-of-N ``DomainMigrationCertificate`` and update ``base_url``."""
        root = self._pinned_community_root
        if root is None:
            raise crypto.CampfireCryptoError("No pinned community root for migration verification")
        cert = (
            event_or_cert.get("cert")
            if isinstance(event_or_cert.get("cert"), Mapping)
            else event_or_cert
        )
        verified = crypto.verify_migration_cert(
            cert,
            root["stewards"],
            expected_threshold=int(root["quorum_threshold"]),
            expected_community_id=str(root["community_id"]),
            prev_seq=self._migration_seq,
            allow_loopback_http=allow_loopback_http,
            allowlist_http_hosts=allowlist_http_hosts,
        )
        new_url = str(verified["new_api_base_url"]).rstrip("/")
        self._migration_seq = int(verified["monotonic_seq"])
        self.base_url = new_url
        self._http.base_url = httpx.URL(new_url)
        self.tofu.repin_key(
            _normalize_server_pin_key(new_url),
            str(verified["new_server_sig_fp"]).lower(),
        )
        return verified
