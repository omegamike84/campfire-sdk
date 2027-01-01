"""Configuration and normalized message types for the Campfire bridge sidecar."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from campfire_sdk.models import VALID_BRIDGE_NETWORKS, BridgeNetwork

DEFAULT_BOT_TOKEN_ENV = "CAMPFIRE_BRIDGE_BOT_TOKEN"
DEFAULT_SIG_PRIV_ENV = "CAMPFIRE_IK_SIG_PRIV_B64"
DEFAULT_KEM_PRIV_ENV = "CAMPFIRE_DK_KEM_PRIV_B64"
DEFAULT_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_CONFIG_ATTACHMENT_BYTES = 50 * 1024 * 1024  # 50 MiB
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_FORBIDDEN_JSON_SECRET_KEYS = frozenset(
    {
        "bot_token",
        "access_token",
        "password",
        "hs_token",
        "as_token",
        "client_secret",
        "secret",
        "token",
        "sig_priv_b64",
        "kem_priv_b64",
        "private_key",
    }
)


def _require_bool(val: Any, field_name: str, default: bool) -> bool:
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ValueError(f"{field_name} must be a boolean")
    return val


@dataclass(frozen=True, slots=True)
class ExternalAttachment:
    """Attachment metadata/bytes normalized across external chat networks."""

    filename: str
    content_type: str = "application/octet-stream"
    data: bytes | None = None
    url: str | None = None
    size_bytes: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.filename, str) or not self.filename.strip():
            raise ValueError("ExternalAttachment.filename must be a non-empty string")
        if self.size_bytes is not None and self.size_bytes < 0:
            raise ValueError("ExternalAttachment.size_bytes must be >= 0")


@dataclass(frozen=True, slots=True)
class ExternalMessage:
    """Normalized inbound message from an external network adapter."""

    network: BridgeNetwork
    external_room_id: str
    external_handle: str
    display_name: str
    body: str
    external_message_id: str | None = None
    attachments: tuple[ExternalAttachment, ...] = ()
    is_bot_echo: bool = False
    timestamp: str | None = None

    def __post_init__(self) -> None:
        if self.network not in VALID_BRIDGE_NETWORKS:
            raise ValueError(
                f"Invalid ExternalMessage.network: {self.network!r}; "
                f"expected one of {sorted(VALID_BRIDGE_NETWORKS)}"
            )
        if not isinstance(self.external_room_id, str) or not self.external_room_id.strip():
            raise ValueError("ExternalMessage.external_room_id must be non-empty")


@dataclass(frozen=True, slots=True)
class ChannelBridgeMapping:
    """Explicit 1:1 mapping between a Campfire channel and an external room."""

    campfire_channel_id: str
    external_room_id: str
    network: BridgeNetwork | None = None
    relay_attachments: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.campfire_channel_id, str) or not self.campfire_channel_id.strip():
            raise ValueError("ChannelBridgeMapping.campfire_channel_id must be non-empty")
        if not isinstance(self.external_room_id, str) or not self.external_room_id.strip():
            raise ValueError("ChannelBridgeMapping.external_room_id must be non-empty")
        if self.network is not None and self.network not in VALID_BRIDGE_NETWORKS:
            raise ValueError(
                f"Invalid ChannelBridgeMapping.network: {self.network!r}; "
                f"expected one of {sorted(VALID_BRIDGE_NETWORKS)}"
            )


@dataclass(frozen=True, slots=True)
class BridgeConfig:
    """Validated runtime configuration for :class:`BridgeRunner`."""

    campfire_url: str
    network: BridgeNetwork
    mappings: tuple[ChannelBridgeMapping, ...]
    bot_token_env: str = DEFAULT_BOT_TOKEN_ENV
    sig_priv_b64_env: str = DEFAULT_SIG_PRIV_ENV
    kem_priv_b64_env: str = DEFAULT_KEM_PRIV_ENV
    secret_env: str | None = None
    known_campfire_handles: tuple[str, ...] = ()
    local_home_domain: str | None = None
    max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES
    allow_private_attachment_urls: bool = False
    strict_allowlist: bool = True
    adapter_options: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        parsed = urlsplit(self.campfire_url)
        host = (parsed.hostname or "").lower()
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("campfire_url must not contain embedded credentials")
        if parsed.scheme not in ("https", "http") or not host:
            raise ValueError(f"Invalid campfire_url: {self.campfire_url!r}")
        if parsed.scheme == "http" and host not in _LOOPBACK_HOSTS:
            raise ValueError("campfire_url must use https:// for non-loopback hosts")
        if self.network not in VALID_BRIDGE_NETWORKS:
            raise ValueError(
                f"Invalid BridgeConfig.network: {self.network!r}; "
                f"expected one of {sorted(VALID_BRIDGE_NETWORKS)}"
            )
        if not self.mappings:
            raise ValueError("BridgeConfig.mappings must contain at least one channel mapping")
        if not isinstance(self.bot_token_env, str) or not self.bot_token_env.strip():
            raise ValueError("BridgeConfig.bot_token_env must be non-empty")
        if not (1 <= int(self.max_attachment_bytes) <= MAX_CONFIG_ATTACHMENT_BYTES):
            raise ValueError(
                f"BridgeConfig.max_attachment_bytes must be 1..{MAX_CONFIG_ATTACHMENT_BYTES}"
            )
        seen_channels: set[str] = set()
        seen_rooms: set[tuple[str, str]] = set()
        for m in self.mappings:
            net = m.network or self.network
            if net != self.network:
                raise ValueError(
                    f"Mapping network {net!r} does not match BridgeConfig.network {self.network!r}"
                )
            cid = m.campfire_channel_id.strip().lower()
            rid = m.external_room_id.strip()
            rid_key = rid.lower() if net in ("irc", "xmpp") else rid
            if cid in seen_channels:
                raise ValueError(f"Duplicate campfire_channel_id in mappings: {cid}")
            if (net, rid_key) in seen_rooms:
                raise ValueError(f"Duplicate external_room_id in mappings: {rid}")
            seen_channels.add(cid)
            seen_rooms.add((net, rid_key))

    def resolve_bot_token(self) -> str | None:
        val = os.environ.get(self.bot_token_env)
        return val.strip() if isinstance(val, str) and val.strip() else None

    def resolve_adapter_secret(self) -> str | None:
        if not self.secret_env:
            return None
        val = os.environ.get(self.secret_env)
        return val.strip() if isinstance(val, str) and val.strip() else None


def _reject_embedded_secrets(obj: Any, *, path: str = "config") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                continue
            if k.lower() in _FORBIDDEN_JSON_SECRET_KEYS and isinstance(v, str) and v.strip():
                raise ValueError(
                    f"Refusing plaintext secret field '{path}.{k}' in bridge config JSON; "
                    "pass secrets via environment variables instead."
                )
            _reject_embedded_secrets(v, path=f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_embedded_secrets(item, path=f"{path}[{idx}]")


def load_bridge_config(path: str | Path) -> BridgeConfig:
    """Load and strictly validate a bridge JSON config file (zero secrets in JSON)."""
    raw_text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid bridge config JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Bridge config JSON root must be an object")

    _reject_embedded_secrets(data)

    campfire_url = data.get("campfire_url")
    network = data.get("network")
    raw_mappings = data.get("mappings")
    if not isinstance(campfire_url, str) or not isinstance(network, str):
        raise ValueError("Bridge config requires string 'campfire_url' and 'network'")
    if not isinstance(raw_mappings, list):
        raise ValueError("Bridge config requires list 'mappings'")

    mappings: list[ChannelBridgeMapping] = []
    for entry in raw_mappings:
        if not isinstance(entry, dict):
            raise ValueError("Each entry in 'mappings' must be an object")
        cid = entry.get("campfire_channel_id")
        rid = entry.get("external_room_id")
        if not isinstance(cid, str) or not isinstance(rid, str):
            raise ValueError(
                "Each mapping requires string 'campfire_channel_id' and 'external_room_id'"
            )
        m_net = entry.get("network")
        mappings.append(
            ChannelBridgeMapping(
                campfire_channel_id=cid.strip(),
                external_room_id=rid.strip(),
                network=m_net if isinstance(m_net, str) else None,  # type: ignore[arg-type]
                relay_attachments=_require_bool(
                    entry.get("relay_attachments"), "mapping.relay_attachments", True
                ),
            )
        )

    raw_known = data.get("known_campfire_handles")
    if raw_known is None:
        raw_known = []
    if not isinstance(raw_known, list) or not all(isinstance(h, str) for h in raw_known):
        raise ValueError("known_campfire_handles must be a list of strings")

    raw_adapter = data.get("adapter_options") or {}
    if not isinstance(raw_adapter, dict):
        raise ValueError("adapter_options must be an object")

    raw_home = data.get("local_home_domain")
    if raw_home is not None and not isinstance(raw_home, str):
        raise ValueError("local_home_domain must be a string or null")

    raw_secret_env = data.get("secret_env")
    if raw_secret_env is not None and not isinstance(raw_secret_env, str):
        raise ValueError("secret_env must be a string or null")

    raw_max_att = data.get("max_attachment_bytes", DEFAULT_MAX_ATTACHMENT_BYTES)
    if isinstance(raw_max_att, bool) or not isinstance(raw_max_att, int):
        raise ValueError("max_attachment_bytes must be an integer")

    return BridgeConfig(
        campfire_url=campfire_url.strip(),
        network=network.strip(),  # type: ignore[arg-type]
        mappings=tuple(mappings),
        bot_token_env=str(data.get("bot_token_env") or DEFAULT_BOT_TOKEN_ENV),
        sig_priv_b64_env=str(data.get("sig_priv_b64_env") or DEFAULT_SIG_PRIV_ENV),
        kem_priv_b64_env=str(data.get("kem_priv_b64_env") or DEFAULT_KEM_PRIV_ENV),
        secret_env=raw_secret_env.strip() if isinstance(raw_secret_env, str) else None,
        known_campfire_handles=tuple(raw_known),
        local_home_domain=raw_home.strip() if isinstance(raw_home, str) else None,
        max_attachment_bytes=raw_max_att,
        allow_private_attachment_urls=_require_bool(
            data.get("allow_private_attachment_urls"),
            "allow_private_attachment_urls",
            False,
        ),
        strict_allowlist=_require_bool(
            data.get("strict_allowlist"),
            "strict_allowlist",
            True,
        ),
        adapter_options=dict(raw_adapter),
    )
