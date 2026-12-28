"""Zero-knowledge external chat bridge sidecar package (Matrix, XMPP, Discord, IRC)."""

from campfire_sdk.bridge.adapters import (
    DiscordBridgeAdapter,
    IrcBridgeAdapter,
    MatrixBridgeAdapter,
    XmppBridgeAdapter,
)
from campfire_sdk.bridge.base import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    MAX_BRIDGE_BODY_CHARS,
    BoundedEchoDeduplicator,
    BridgeAdapter,
    BridgeError,
    download_external_attachment,
    format_bridged_body,
    is_ip_disallowed_for_ssrf,
    neutralize_mass_mentions,
    sanitize_bridge_text,
    validate_and_resolve_external_url,
    validate_external_url,
)
from campfire_sdk.bridge.runner import BridgeRunner
from campfire_sdk.bridge.types import (
    DEFAULT_BOT_TOKEN_ENV,
    BridgeConfig,
    ChannelBridgeMapping,
    ExternalAttachment,
    ExternalMessage,
    load_bridge_config,
)

__all__ = [
    "DEFAULT_BOT_TOKEN_ENV",
    "DEFAULT_MAX_ATTACHMENT_BYTES",
    "MAX_BRIDGE_BODY_CHARS",
    "BoundedEchoDeduplicator",
    "BridgeAdapter",
    "BridgeConfig",
    "BridgeError",
    "BridgeRunner",
    "ChannelBridgeMapping",
    "DiscordBridgeAdapter",
    "ExternalAttachment",
    "ExternalMessage",
    "IrcBridgeAdapter",
    "MatrixBridgeAdapter",
    "XmppBridgeAdapter",
    "download_external_attachment",
    "format_bridged_body",
    "is_ip_disallowed_for_ssrf",
    "load_bridge_config",
    "neutralize_mass_mentions",
    "sanitize_bridge_text",
    "validate_and_resolve_external_url",
    "validate_external_url",
]
