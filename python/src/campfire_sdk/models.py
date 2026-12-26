"""Typed data models and E2EE JSON envelope helpers for campfire-sdk."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

MessageKind = Literal["text", "embed", "command", "interactive", "toy_event"]
ButtonStyle = Literal["accent", "default", "danger", "primary", "secondary", "success"]
CanonicalButtonStyle = Literal["accent", "default", "danger"]
CommandOptionType = Literal["string", "integer", "boolean", "user", "channel"]

_BUTTON_STYLE_MAP: dict[str, CanonicalButtonStyle] = {
    "accent": "accent",
    "default": "default",
    "danger": "danger",
    "primary": "accent",
    "success": "accent",
    "secondary": "default",
}


def normalize_button_style(style: str) -> CanonicalButtonStyle:
    """Normalize legacy/alias button styles to canonical ``accent | default | danger``."""
    return _BUTTON_STYLE_MAP.get(style.lower(), "default")

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_COMMAND_NAME_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_CUSTOM_ID_RE = re.compile(r"^[a-zA-Z0-9_:.+-]{1,128}$")

MAX_EMBED_FIELDS = 25
MAX_ACTION_BUTTONS = 5
MAX_EMBED_TEXT_LEN = 4096
MAX_BODY_LEN = 16384


def _validate_hex_color(color: str | None) -> str | None:
    if color is None:
        return None
    if not _HEX_COLOR_RE.fullmatch(color):
        raise ValueError(f"color must be #RRGGBB hex, got {color!r}")
    return color.lower()


@dataclass(frozen=True, slots=True)
class EmbedField:
    """Single key/value field inside an E2EE bot embed."""

    name: str
    value: str
    inline: bool = False

    def __post_init__(self) -> None:
        if not self.name or len(self.name) > 256:
            raise ValueError("EmbedField.name must be 1..256 chars")
        if len(self.value) > 1024:
            raise ValueError("EmbedField.value must be <= 1024 chars")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value, "inline": self.inline}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EmbedField:
        return cls(
            name=str(data.get("name", "")),
            value=str(data.get("value", "")),
            inline=bool(data.get("inline", False)),
        )


@dataclass(frozen=True, slots=True)
class ActionButton:
    """Interactive action button attached to an E2EE embed or interactive message."""

    custom_id: str
    label: str
    style: ButtonStyle = "default"
    disabled: bool = False

    def __post_init__(self) -> None:
        if not _CUSTOM_ID_RE.fullmatch(self.custom_id):
            raise ValueError(f"Invalid ActionButton.custom_id: {self.custom_id!r}")
        if not self.label or len(self.label) > 80:
            raise ValueError("ActionButton.label must be 1..80 chars")
        if self.style not in _BUTTON_STYLE_MAP:
            raise ValueError(f"Invalid ActionButton.style: {self.style!r}")

    @property
    def id(self) -> str:
        return self.custom_id

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.custom_id,
            "label": self.label,
            "style": normalize_button_style(self.style),
        }
        if self.disabled:
            payload["disabled"] = True
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActionButton:
        btn_id = data.get("id") if data.get("id") is not None else data.get("custom_id")
        if btn_id is None:
            raise KeyError("ActionButton requires 'id' or 'custom_id'")
        raw_style = str(data.get("style", "default"))
        return cls(
            custom_id=str(btn_id),
            label=str(data["label"]),
            style=normalize_button_style(raw_style),
            disabled=bool(data.get("disabled", False)),
        )


@dataclass(frozen=True, slots=True)
class Embed:
    """Rich E2EE embed card (encrypted inside message ciphertext, never seen by server)."""

    title: str
    description: str = ""
    color: str | None = None
    fields: tuple[EmbedField, ...] = ()
    footer: str | None = None
    buttons: tuple[ActionButton, ...] = ()

    def __post_init__(self) -> None:
        if not self.title or len(self.title) > 256:
            raise ValueError("Embed.title must be 1..256 chars")
        if len(self.description) > MAX_EMBED_TEXT_LEN:
            raise ValueError(f"Embed.description must be <= {MAX_EMBED_TEXT_LEN} chars")
        _validate_hex_color(self.color)
        if len(self.fields) > MAX_EMBED_FIELDS:
            raise ValueError(f"Embed.fields must have <= {MAX_EMBED_FIELDS} entries")
        if len(self.buttons) > MAX_ACTION_BUTTONS:
            raise ValueError(f"Embed.buttons must have <= {MAX_ACTION_BUTTONS} entries")
        if self.footer is not None and len(self.footer) > 256:
            raise ValueError("Embed.footer must be <= 256 chars")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "title": self.title,
            "description": self.description,
        }
        if self.color is not None:
            payload["color"] = self.color.lower()
        if self.fields:
            payload["fields"] = [f.to_dict() for f in self.fields]
        if self.footer is not None:
            payload["footer"] = self.footer
        if self.buttons:
            payload["buttons"] = [b.to_dict() for b in self.buttons]
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Embed:
        raw_fields = data.get("fields") or []
        raw_buttons = data.get("buttons") or []
        color = data.get("color")
        return cls(
            title=str(data["title"]),
            description=str(data.get("description", "")),
            color=str(color) if isinstance(color, str) else None,
            fields=tuple(EmbedField.from_dict(f) for f in raw_fields),
            footer=str(data["footer"]) if data.get("footer") is not None else None,
            buttons=tuple(ActionButton.from_dict(b) for b in raw_buttons),
        )


@dataclass(frozen=True, slots=True)
class CommandOption:
    """Slash command option specification."""

    name: str
    description: str
    type: CommandOptionType = "string"
    required: bool = False

    def __post_init__(self) -> None:
        if not _COMMAND_NAME_RE.fullmatch(self.name):
            raise ValueError(f"Invalid CommandOption.name: {self.name!r}")
        if not self.description or len(self.description) > 128:
            raise ValueError("CommandOption.description must be 1..128 chars")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "type": self.type,
            "required": self.required,
        }


@dataclass(frozen=True, slots=True)
class CommandSpec:
    """Slash command registered via ``PUT /api/v1/bots/me/commands``."""

    name: str
    description: str
    options: tuple[CommandOption, ...] = ()

    def __post_init__(self) -> None:
        if not _COMMAND_NAME_RE.fullmatch(self.name):
            raise ValueError(f"Invalid CommandSpec.name: {self.name!r}")
        if not self.description or len(self.description) > 128:
            raise ValueError("CommandSpec.description must be 1..128 chars")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "args_schema": {"options": [o.to_dict() for o in self.options]},
        }


@dataclass(frozen=True, slots=True)
class MessageEnvelope:
    """Versioned client-side JSON envelope decrypted from message ciphertext."""

    v: int = 1
    kind: str = "text"
    body: str = ""
    embed: Embed | None = None
    buttons: tuple[ActionButton, ...] = ()
    command: str | None = None
    args: dict[str, Any] | str = field(default_factory=dict)
    interaction: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_bytes(self) -> bytes:
        if len(self.body) > MAX_BODY_LEN:
            raise ValueError(f"Envelope body exceeds {MAX_BODY_LEN} chars")
        obj: dict[str, Any] = {"v": self.v, "kind": self.kind, "body": self.body}
        if self.embed is not None:
            obj["embed"] = self.embed.to_dict()
        if self.buttons:
            obj["buttons"] = [b.to_dict() for b in self.buttons]
        if self.command is not None:
            obj["command"] = self.command
        if self.args:
            obj["args"] = self.args
        if self.interaction is not None:
            obj["interaction"] = self.interaction
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_text_envelope(body: str) -> MessageEnvelope:
    return MessageEnvelope(v=1, kind="text", body=body)


def build_embed_envelope(embed: Embed, *, body: str | None = None) -> MessageEnvelope:
    """Build an embed envelope with plain-``body`` fallback for older clients."""
    fallback = body if body is not None else (
        f"{embed.title}\n{embed.description}".strip() if embed.description else embed.title
    )
    return MessageEnvelope(v=1, kind="embed", body=fallback, embed=embed, buttons=embed.buttons)


def build_command_envelope(
    command: str,
    args: dict[str, Any] | str | None = None,
    *,
    body: str | None = None,
) -> MessageEnvelope:
    clean_args: dict[str, Any] | str
    if args is None:
        clean_args = {}
    elif isinstance(args, str):
        clean_args = args
    else:
        clean_args = dict(args)
    if body is not None:
        fallback = body
    elif isinstance(clean_args, str) and clean_args:
        fallback = f"/{command} {clean_args}"
    else:
        fallback = f"/{command}"
    return MessageEnvelope(v=1, kind="command", body=fallback, command=command, args=clean_args)


def build_interactive_envelope(
    body: str,
    buttons: list[ActionButton] | tuple[ActionButton, ...],
    *,
    embed: Embed | None = None,
) -> MessageEnvelope:
    if len(buttons) > MAX_ACTION_BUTTONS:
        raise ValueError(f"Interactive envelope supports <= {MAX_ACTION_BUTTONS} buttons")
    return MessageEnvelope(
        v=1,
        kind="interactive",
        body=body,
        embed=embed,
        buttons=tuple(buttons),
    )


def parse_message_envelope(plaintext: bytes) -> MessageEnvelope:
    """Parse a decrypted message JSON envelope with plain-``body`` fallback."""
    text = plaintext.decode("utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return MessageEnvelope(v=1, kind="text", body=text)
    if not isinstance(data, dict):
        return MessageEnvelope(v=1, kind="text", body=text)

    kind = str(data.get("kind", "text"))
    body = str(data.get("body", ""))
    v = int(data.get("v", 1)) if isinstance(data.get("v", 1), int) else 1
    embed: Embed | None = None
    if isinstance(data.get("embed"), dict):
        try:
            embed = Embed.from_dict(data["embed"])
        except (KeyError, ValueError, TypeError):
            embed = None
    buttons: tuple[ActionButton, ...] = ()
    if isinstance(data.get("buttons"), list):
        parsed_buttons: list[ActionButton] = []
        for raw_btn in data["buttons"][:MAX_ACTION_BUTTONS]:
            if isinstance(raw_btn, dict):
                try:
                    parsed_buttons.append(ActionButton.from_dict(raw_btn))
                except (KeyError, ValueError, TypeError):
                    continue
        buttons = tuple(parsed_buttons)
    command = str(data["command"]) if isinstance(data.get("command"), str) else None
    raw_args = data.get("args")
    args: dict[str, Any] | str = raw_args if isinstance(raw_args, (str, dict)) else {}
    raw_interaction = data.get("interaction")
    interaction = raw_interaction if isinstance(raw_interaction, dict) else None
    return MessageEnvelope(
        v=v,
        kind=kind,
        body=body,
        embed=embed,
        buttons=buttons,
        command=command,
        args=args,
        interaction=interaction,
        raw=data,
    )


@dataclass(frozen=True, slots=True)
class ServerInfo:
    server_version: str
    api_version: str
    pqc_suite_version: str
    server_sig_public_key: str
    server_sig_fingerprint_sha384: str
    community_name: str
    require_invite: bool = True
    capabilities: tuple[str, ...] = ()
    scene_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DeviceKey:
    user_id: str
    username: str
    device_id: str
    ik_sig_pub: bytes
    dk_kem_pub: bytes
    device_self_sig: bytes
    fingerprint_sha384: str


@dataclass(frozen=True, slots=True)
class Channel:
    id: str
    name: str
    type: str
    position: int
    is_private: bool
    current_key_epoch: int
    max_occupants: int = 16
    occupant_count: int = 0
    scene_id: str | None = None
    theme_tag: str | None = None


@dataclass(frozen=True, slots=True)
class CekEnvelope:
    channel_id: str
    epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: bytes
    recipient_device_id: str
    kem_ciphertext: bytes
    wrapped_cek: bytes
    sender_sig: bytes


@dataclass(frozen=True, slots=True)
class DecryptedMessage:
    id: str
    channel_id: str
    author_id: str
    sender_device_id: str
    epoch: int
    envelope: MessageEnvelope
    signature_valid: bool
    reply_to_id: str | None = None
    message_type: str = "default"
    created_at: str | None = None
    edited_at: str | None = None


@dataclass(frozen=True, slots=True)
class DmThread:
    dm_id: str
    channel_id: str
    peer_id: str
    peer_username: str
    peer_handle: str
    peer_display_name: str
    current_key_epoch: int
    unread_count: int = 0
    muted: bool = False
    last_message_at: str | None = None


@dataclass(frozen=True, slots=True)
class FriendEntry:
    id: str
    peer_user_id: str | None
    peer_handle: str
    peer_domain: str
    status: str
    display_name: str | None = None
    presence: str | None = None


@dataclass(frozen=True, slots=True)
class AvatarPreset:
    id: str
    name: str
    recipe_json: dict[str, Any]
    theme_tag: str | None = None
    is_default: bool = False


@dataclass(frozen=True, slots=True)
class BotCommandInvocation:
    command: str
    channel_id: str
    author_id: str
    args: dict[str, Any]
    raw_args: str
    message_id: str | None = None
    epoch: int = 1
    interaction_id: str | None = None


@dataclass(frozen=True, slots=True)
class BotInteraction:
    interaction_id: str
    custom_id: str
    channel_id: str
    user_id: str
    message_id: str | None = None
    epoch: int = 1
    data: dict[str, Any] = field(default_factory=dict)
