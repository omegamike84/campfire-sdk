"""Typed data models and E2EE JSON envelope helpers for campfire-sdk."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

MessageKind = Literal["text", "embed", "command", "interactive", "toy_event"]
ArchiveSource = Literal["discord", "matrix"]
VALID_ARCHIVE_SOURCES: frozenset[str] = frozenset({"discord", "matrix"})
BridgeNetwork = Literal["matrix", "xmpp", "discord", "irc"]
VALID_BRIDGE_NETWORKS: frozenset[str] = frozenset({"matrix", "xmpp", "discord", "irc"})
MAX_BRIDGED_HANDLE_LEN = 128
MAX_BRIDGED_DISPLAY_NAME_LEN = 64
MAX_BRIDGED_EXTERNAL_MSG_ID_LEN = 128
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MATRIX_HANDLE_RE = re.compile(r"^@[^:\s]+:[^:\s]+$")
_XMPP_JID_RE = re.compile(r"^[^@\s]+@[^@\s/]+(?:/[^\s]+)?$")
PresenceStatus = Literal["online", "idle", "dnd"]
VALID_PRESENCE_STATES: frozenset[str] = frozenset({"online", "idle", "dnd"})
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

ToyId = Literal["dice_tray", "turn_tracker", "whiteboard", "timer"]
TOY_IDS: frozenset[str] = frozenset({"dice_tray", "turn_tracker", "whiteboard", "timer"})
TOY_ACTIONS: dict[str, frozenset[str]] = {
    "dice_tray": frozenset({"roll", "clear"}),
    "turn_tracker": frozenset(
        {"add", "remove", "sort_desc", "next", "set", "start", "advance", "reset", "clear"}
    ),
    "whiteboard": frozenset({"stroke", "undo", "clear"}),
    "timer": frozenset({"start", "pause", "reset"}),
}
WHITEBOARD_COLOR_SLOTS: frozenset[str] = frozenset(
    {"accent", "text_primary", "success", "warning", "danger"}
)
MAX_TOY_ACTION_LEN = 32
MAX_TOY_DATA_BYTES = 8192
MAX_TOY_DATA_DEPTH = 4
MAX_TOY_SUMMARY_LEN = 512
MAX_TOY_DICE_RESULTS = 100
MAX_TOY_DICE_MODIFIER = 999
MAX_TOY_DICE_HISTORY = 50
MAX_TOY_TRACKER_ORDER = 32
MIN_TOY_TRACKER_SCORE = -99
MAX_TOY_TRACKER_SCORE = 999
MAX_TOY_WHITEBOARD_STROKES = 200
MAX_TOY_WHITEBOARD_POINTS = 128
MAX_TOY_WHITEBOARD_WIDTH = 10
MIN_TOY_TIMER_MS = 10_000
MAX_TOY_TIMER_MS = 10_800_000
_TOY_ACTION_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def _json_container_depth(value: Any, _depth: int = 0) -> int:
    if isinstance(value, dict):
        next_depth = _depth + 1
        if next_depth > MAX_TOY_DATA_DEPTH:
            raise ValueError(f"ToyEvent.data nesting depth exceeds {MAX_TOY_DATA_DEPTH}")
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("ToyEvent.data keys must be strings")
            _json_container_depth(v, next_depth)
        return next_depth
    if isinstance(value, list):
        next_depth = _depth + 1
        if next_depth > MAX_TOY_DATA_DEPTH:
            raise ValueError(f"ToyEvent.data nesting depth exceeds {MAX_TOY_DATA_DEPTH}")
        for item in value:
            _json_container_depth(item, next_depth)
        return next_depth
    return _depth


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    import math

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _parse_iso_to_ms(value: str) -> int:
    iso = value.strip()
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(round(dt.timestamp() * 1000))


def _normalize_tracker_entry(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    for alias, canonical in (
        ("entry_id", "id"),
        ("name", "label"),
        ("initiative", "score"),
    ):
        if alias in out:
            val = out.pop(alias)
            if canonical not in out:
                out[canonical] = val
    return out


def _normalize_toy_data(toy_id: str, data: dict[str, Any]) -> dict[str, Any]:
    out = dict(data)
    if toy_id == "turn_tracker":
        if isinstance(out.get("order"), list):
            out["order"] = [
                _normalize_tracker_entry(item) if isinstance(item, dict) else item
                for item in out["order"]
            ]
        out = _normalize_tracker_entry(out)
    elif toy_id == "timer" and "ends_at_ms" not in out and "ends_at" in out:
        raw_ends_at = out.pop("ends_at")
        if raw_ends_at is None:
            out["ends_at_ms"] = None
        elif _is_strict_int(raw_ends_at):
            out["ends_at_ms"] = raw_ends_at
        elif isinstance(raw_ends_at, str):
            out["ends_at_ms"] = _parse_iso_to_ms(raw_ends_at)
        else:
            raise ValueError("timer.ends_at must be an ISO-8601 string, integer ms, or null")
    return out


def _validate_tracker_entry(entry: dict[str, Any]) -> None:
    for id_key in ("id", "entry_id"):
        if id_key in entry and not isinstance(entry[id_key], str):
            raise ValueError(f"turn_tracker.{id_key} must be a string")
    for label_key in ("label", "name"):
        if label_key in entry and not isinstance(entry[label_key], str):
            raise ValueError(f"turn_tracker.{label_key} must be a string")
    for score_key in ("score", "initiative"):
        if score_key in entry:
            score = entry[score_key]
            if not _is_strict_int(score) or not (
                MIN_TOY_TRACKER_SCORE <= score <= MAX_TOY_TRACKER_SCORE
            ):
                raise ValueError(
                    f"turn_tracker.{score_key} must be an int in "
                    f"{MIN_TOY_TRACKER_SCORE}..{MAX_TOY_TRACKER_SCORE}"
                )


def _validate_whiteboard_stroke(stroke: dict[str, Any]) -> None:
    if "color_slot" in stroke:
        slot = stroke["color_slot"]
        if not isinstance(slot, str) or slot not in WHITEBOARD_COLOR_SLOTS:
            raise ValueError(
                f"whiteboard.color_slot must be one of {sorted(WHITEBOARD_COLOR_SLOTS)}, "
                f"got {slot!r}"
            )
    if "color" in stroke and (
        not isinstance(stroke["color"], str) or not _HEX_COLOR_RE.fullmatch(stroke["color"])
    ):
        raise ValueError(f"whiteboard.color must be #RRGGBB hex, got {stroke['color']!r}")
    if "width" in stroke:
        w = stroke["width"]
        if not _is_finite_number(w) or not (1 <= float(w) <= MAX_TOY_WHITEBOARD_WIDTH):
            raise ValueError(f"whiteboard.width must be 1..{MAX_TOY_WHITEBOARD_WIDTH}")
    if "points" in stroke:
        pts = stroke["points"]
        if not isinstance(pts, list) or len(pts) > MAX_TOY_WHITEBOARD_POINTS:
            raise ValueError(
                f"whiteboard.points must be a list of <= {MAX_TOY_WHITEBOARD_POINTS} points"
            )
        for pt in pts:
            if (
                not isinstance(pt, list)
                or len(pt) != 2
                or not _is_finite_number(pt[0])
                or not _is_finite_number(pt[1])
            ):
                raise ValueError(
                    "whiteboard.points entries must be [x, y] finite number pairs"
                )
            x, y = float(pt[0]), float(pt[1])
            if not (0.0 <= x <= 1.0 and 0.0 <= y <= 1.0):
                raise ValueError("whiteboard.points coordinates must be in [0.0..1.0]")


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
class ToyEvent:
    """Validated E2EE interactive room toy event (PROTOCOL.md v0.8)."""

    toy_id: ToyId
    action: str
    data: dict[str, Any] = field(default_factory=dict)
    summary_body: str = ""

    def __post_init__(self) -> None:
        if self.toy_id not in TOY_IDS:
            raise ValueError(
                f"Invalid ToyEvent.toy_id: {self.toy_id!r}; expected one of {sorted(TOY_IDS)}"
            )
        if not _TOY_ACTION_RE.fullmatch(self.action) or len(self.action) > MAX_TOY_ACTION_LEN:
            raise ValueError(f"Invalid ToyEvent.action: {self.action!r}")
        allowed_actions = TOY_ACTIONS[self.toy_id]
        if self.action not in allowed_actions:
            raise ValueError(
                f"Invalid action {self.action!r} for toy {self.toy_id!r}; "
                f"expected one of {sorted(allowed_actions)}"
            )
        if not isinstance(self.data, dict):
            raise ValueError("ToyEvent.data must be a dict")
        if len(self.summary_body) > MAX_TOY_SUMMARY_LEN:
            raise ValueError(f"ToyEvent.summary_body must be <= {MAX_TOY_SUMMARY_LEN} chars")

        _json_container_depth(self.data)
        try:
            encoded = json.dumps(
                self.data,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"ToyEvent.data must be valid finite JSON: {exc}") from exc
        if len(encoded) > MAX_TOY_DATA_BYTES:
            raise ValueError(f"ToyEvent.data exceeds {MAX_TOY_DATA_BYTES} bytes")

        self._validate_toy_fields()

    def _validate_toy_fields(self) -> None:
        d = self.data
        if self.toy_id == "dice_tray":
            if "results" in d:
                results = d["results"]
                if not isinstance(results, list) or len(results) > MAX_TOY_DICE_RESULTS:
                    raise ValueError(
                        f"dice_tray.results must be a list of <= {MAX_TOY_DICE_RESULTS} ints"
                    )
                if not all(_is_strict_int(r) for r in results):
                    raise ValueError("dice_tray.results entries must be integers")
            if "modifier" in d:
                mod = d["modifier"]
                if not _is_strict_int(mod) or not (
                    -MAX_TOY_DICE_MODIFIER <= mod <= MAX_TOY_DICE_MODIFIER
                ):
                    raise ValueError(
                        f"dice_tray.modifier must be an int in "
                        f"-{MAX_TOY_DICE_MODIFIER}..{MAX_TOY_DICE_MODIFIER}"
                    )
            if "total" in d:
                total = d["total"]
                if not _is_strict_int(total):
                    raise ValueError("dice_tray.total must be an integer")
                if "results" in d:
                    expected = sum(d["results"]) + d.get("modifier", 0)
                    if total != expected:
                        raise ValueError(
                            f"dice_tray.total mismatch: expected {expected}, got {total}"
                        )
            if "history" in d:
                history = d["history"]
                if not isinstance(history, list) or len(history) > MAX_TOY_DICE_HISTORY:
                    raise ValueError(
                        f"dice_tray.history must be a list of <= {MAX_TOY_DICE_HISTORY} entries"
                    )
        elif self.toy_id == "turn_tracker":
            if "order" in d:
                order = d["order"]
                if not isinstance(order, list) or len(order) > MAX_TOY_TRACKER_ORDER:
                    raise ValueError(
                        f"turn_tracker.order must be a list of <= {MAX_TOY_TRACKER_ORDER} entries"
                    )
                for item in order:
                    if not isinstance(item, dict):
                        raise ValueError("turn_tracker.order entries must be objects")
                    _validate_tracker_entry(item)
            _validate_tracker_entry(d)
            if "active_index" in d and (
                not _is_strict_int(d["active_index"]) or d["active_index"] < 0
            ):
                raise ValueError("turn_tracker.active_index must be a non-negative integer")
            if "round" in d and (not _is_strict_int(d["round"]) or d["round"] < 1):
                raise ValueError("turn_tracker.round must be an integer >= 1")
        elif self.toy_id == "whiteboard":
            _validate_whiteboard_stroke(d)
            if "strokes" in d:
                strokes = d["strokes"]
                if not isinstance(strokes, list) or len(strokes) > MAX_TOY_WHITEBOARD_STROKES:
                    raise ValueError(
                        f"whiteboard.strokes must be a list of <= "
                        f"{MAX_TOY_WHITEBOARD_STROKES} strokes"
                    )
                for stroke in strokes:
                    if not isinstance(stroke, dict):
                        raise ValueError("whiteboard.strokes entries must be objects")
                    _validate_whiteboard_stroke(stroke)
        elif self.toy_id == "timer":
            if "duration_ms" in d:
                dur = d["duration_ms"]
                if not _is_strict_int(dur) or not (MIN_TOY_TIMER_MS <= dur <= MAX_TOY_TIMER_MS):
                    raise ValueError(
                        f"timer.duration_ms must be an int in "
                        f"{MIN_TOY_TIMER_MS}..{MAX_TOY_TIMER_MS}"
                    )
            if "remaining_ms" in d:
                rem = d["remaining_ms"]
                if not _is_strict_int(rem) or not (0 <= rem <= MAX_TOY_TIMER_MS):
                    raise ValueError(f"timer.remaining_ms must be an int in 0..{MAX_TOY_TIMER_MS}")
            if "ends_at_ms" in d:
                ends_at_ms = d["ends_at_ms"]
                if ends_at_ms is not None and (not _is_strict_int(ends_at_ms) or ends_at_ms < 0):
                    raise ValueError("timer.ends_at_ms must be a non-negative integer or null")
            if "ends_at" in d:
                ends_at = d["ends_at"]
                if ends_at is not None:
                    if isinstance(ends_at, str):
                        _parse_iso_to_ms(ends_at)
                    elif not _is_strict_int(ends_at) or ends_at < 0:
                        raise ValueError(
                            "timer.ends_at must be an ISO-8601 string, non-negative int, or null"
                        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "toy_id": self.toy_id,
            "action": self.action,
            "data": dict(self.data),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, summary_body: str = "") -> ToyEvent:
        toy_id = raw.get("toy_id")
        action = raw.get("action")
        data = raw.get("data", {})
        if not isinstance(toy_id, str) or not isinstance(action, str):
            raise ValueError("ToyEvent requires string 'toy_id' and 'action'")
        if not isinstance(data, dict):
            raise ValueError("ToyEvent.data must be a dict")
        normalized = _normalize_toy_data(toy_id, data)
        return cls(
            toy_id=toy_id,  # type: ignore[arg-type]
            action=action,
            data=normalized,
            summary_body=summary_body,
        )


@dataclass(frozen=True, slots=True)
class ArchivedOrigin:
    """Original provenance metadata for an imported archived message.

    Stored strictly inside AES-256-GCM message ciphertext (never sent as plaintext
    server metadata).

    **Anti-spoofing invariant:** Callers and UIs MUST only surface
    ``archived_origin`` as an attributed archive origin for channels where
    ``channel.is_archived is True``. Use :func:`resolve_archived_origin` to enforce
    this boundary consistently.
    """

    source: ArchiveSource
    original_author: str
    original_author_name: str | None = None
    original_timestamp: str | None = None
    original_message_id: str | None = None

    def __post_init__(self) -> None:
        if self.source not in VALID_ARCHIVE_SOURCES:
            raise ValueError(
                f"Invalid ArchivedOrigin.source: {self.source!r}; "
                f"expected one of {sorted(VALID_ARCHIVE_SOURCES)}"
            )
        if not isinstance(self.original_author, str) or not self.original_author.strip():
            raise ValueError("ArchivedOrigin.original_author must be a non-empty string")
        if len(self.original_author) > 256:
            raise ValueError("ArchivedOrigin.original_author must be <= 256 chars")
        if self.original_author_name is not None and len(self.original_author_name) > 256:
            raise ValueError("ArchivedOrigin.original_author_name must be <= 256 chars")
        if self.original_timestamp is not None and len(self.original_timestamp) > 64:
            raise ValueError("ArchivedOrigin.original_timestamp must be <= 64 chars")
        if self.original_message_id is not None and len(self.original_message_id) > 256:
            raise ValueError("ArchivedOrigin.original_message_id must be <= 256 chars")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "source": self.source,
            "original_author": self.original_author,
        }
        if self.original_author_name is not None:
            payload["original_author_name"] = self.original_author_name
        if self.original_timestamp is not None:
            payload["original_timestamp"] = self.original_timestamp
        if self.original_message_id is not None:
            payload["original_message_id"] = self.original_message_id
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArchivedOrigin:
        source = data.get("source")
        author = data.get("original_author")
        if not isinstance(source, str) or not isinstance(author, str):
            raise ValueError("ArchivedOrigin requires string 'source' and 'original_author'")
        author_name = data.get("original_author_name")
        timestamp = data.get("original_timestamp")
        message_id = data.get("original_message_id")
        return cls(
            source=source,  # type: ignore[arg-type]
            original_author=author,
            original_author_name=str(author_name) if isinstance(author_name, str) else None,
            original_timestamp=str(timestamp) if isinstance(timestamp, str) else None,
            original_message_id=str(message_id) if isinstance(message_id, str) else None,
        )


def _sanitize_bridge_text(value: str) -> str:
    return _CONTROL_CHAR_RE.sub("", value).strip()


@dataclass(frozen=True, slots=True)
class BridgeBadge:
    """Public channel-level badge advertising an authorized bridge bot."""

    bot_user_id: str
    username: str
    display_name: str
    network: BridgeNetwork
    network_label: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.bot_user_id, str) or not self.bot_user_id.strip():
            raise ValueError("BridgeBadge.bot_user_id must be a non-empty string")
        if not isinstance(self.network, str) or self.network not in VALID_BRIDGE_NETWORKS:
            raise ValueError(
                f"Invalid BridgeBadge.network: {self.network!r}; "
                f"expected one of {sorted(VALID_BRIDGE_NETWORKS)}"
            )
        clean_user_id = _sanitize_bridge_text(self.bot_user_id)
        clean_username = _sanitize_bridge_text(self.username)
        clean_display = _sanitize_bridge_text(self.display_name)
        clean_label = _sanitize_bridge_text(self.network_label) or self.network.capitalize()
        if not clean_user_id:
            raise ValueError("BridgeBadge.bot_user_id must be non-empty after sanitization")
        object.__setattr__(self, "bot_user_id", clean_user_id)
        object.__setattr__(self, "username", clean_username)
        object.__setattr__(self, "display_name", clean_display)
        object.__setattr__(self, "network_label", clean_label)

    def to_dict(self) -> dict[str, str]:
        return {
            "bot_user_id": self.bot_user_id,
            "username": self.username,
            "display_name": self.display_name,
            "network": self.network,
            "network_label": self.network_label,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BridgeBadge:
        bot_user_id = data.get("bot_user_id")
        network = data.get("network")
        if not isinstance(bot_user_id, str) or not isinstance(network, str):
            raise ValueError("BridgeBadge requires string 'bot_user_id' and 'network'")
        username = data.get("username", "")
        display_name = data.get("display_name", "")
        network_label = data.get("network_label", "")
        return cls(
            bot_user_id=bot_user_id,
            username=username if isinstance(username, str) else "",
            display_name=display_name if isinstance(display_name, str) else "",
            network=network,  # type: ignore[arg-type]
            network_label=network_label if isinstance(network_label, str) else "",
        )


@dataclass(frozen=True, slots=True)
class BridgedAuthor:
    """External sender provenance stored strictly inside AES-256-GCM ciphertext.

    **Anti-spoofing invariant:** Callers and UIs MUST pass decrypted
    ``bridged_author`` claims through :func:`resolve_bridged_author` before
    displaying external attribution.
    """

    external_network: BridgeNetwork
    external_handle: str
    display_name: str
    external_message_id: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.external_network, str)
            or self.external_network not in VALID_BRIDGE_NETWORKS
        ):
            raise ValueError(
                f"Invalid BridgedAuthor.external_network: {self.external_network!r}; "
                f"expected one of {sorted(VALID_BRIDGE_NETWORKS)}"
            )
        if not isinstance(self.external_handle, str):
            raise ValueError("BridgedAuthor.external_handle must be a string")
        if not isinstance(self.display_name, str):
            raise ValueError("BridgedAuthor.display_name must be a string")
        handle = _sanitize_bridge_text(self.external_handle)
        display = _sanitize_bridge_text(self.display_name)
        if not (1 <= len(handle) <= MAX_BRIDGED_HANDLE_LEN):
            raise ValueError(
                f"BridgedAuthor.external_handle must be 1..{MAX_BRIDGED_HANDLE_LEN} chars"
            )
        if not (1 <= len(display) <= MAX_BRIDGED_DISPLAY_NAME_LEN):
            raise ValueError(
                f"BridgedAuthor.display_name must be 1..{MAX_BRIDGED_DISPLAY_NAME_LEN} chars"
            )
        msg_id: str | None = None
        if self.external_message_id is not None:
            if not isinstance(self.external_message_id, str):
                raise ValueError("BridgedAuthor.external_message_id must be a string or None")
            cleaned_id = _sanitize_bridge_text(self.external_message_id)
            if len(cleaned_id) > MAX_BRIDGED_EXTERNAL_MSG_ID_LEN:
                raise ValueError(
                    "BridgedAuthor.external_message_id must be "
                    f"<= {MAX_BRIDGED_EXTERNAL_MSG_ID_LEN} chars"
                )
            msg_id = cleaned_id if cleaned_id else None
        object.__setattr__(self, "external_handle", handle)
        object.__setattr__(self, "display_name", display)
        object.__setattr__(self, "external_message_id", msg_id)

    def to_dict(self) -> dict[str, str]:
        payload: dict[str, str] = {
            "external_network": self.external_network,
            "external_handle": self.external_handle,
            "display_name": self.display_name,
        }
        if self.external_message_id is not None:
            payload["external_message_id"] = self.external_message_id
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BridgedAuthor:
        network = data.get("external_network")
        handle = data.get("external_handle")
        display_name = data.get("display_name")
        if (
            not isinstance(network, str)
            or not isinstance(handle, str)
            or not isinstance(display_name, str)
        ):
            raise ValueError(
                "BridgedAuthor requires string 'external_network', "
                "'external_handle', and 'display_name'"
            )
        raw_msg_id = data.get("external_message_id")
        if raw_msg_id is not None and not isinstance(raw_msg_id, str):
            raise ValueError("BridgedAuthor.external_message_id must be a string or None")
        return cls(
            external_network=network,  # type: ignore[arg-type]
            external_handle=handle,
            display_name=display_name,
            external_message_id=raw_msg_id,
        )


def resolve_bridged_author(
    author_id: str,
    raw_bridged_author: BridgedAuthor | Mapping[str, Any] | None,
    *,
    active_bridges: tuple[BridgeBadge | Mapping[str, Any], ...]
    | list[BridgeBadge | Mapping[str, Any]] = (),
    known_campfire_handles: tuple[str, ...] | list[str] | set[str] | frozenset[str] = (),
    local_home_domain: str | None = None,
) -> BridgedAuthor | None:
    """Enforce the canonical Phase 10 Wave 5 bridge anti-spoofing invariant.

    Returns a sanitized :class:`BridgedAuthor` ONLY when ALL checks pass:
    1. ``author_id`` (lowercased) matches an entry ``b`` in ``active_bridges``.
    2. ``raw_bridged_author`` passes structural/bounds validation AND
       ``external_network == b.network``.
    3. Network handle format matches Matrix (``@user:domain``) or XMPP
       (``user@domain[/resource]``) rules.
    4. Candidate handle, bare JID, Matrix-to-Campfire equivalent handle, and
       display name do not collide with ``known_campfire_handles`` or end with
       ``@<local_home_domain>`` / ``:<local_home_domain>``.
    """
    if raw_bridged_author is None or not isinstance(author_id, str):
        return None
    norm_author_id = author_id.strip().lower()
    if not norm_author_id or not active_bridges:
        return None

    matched_badge: BridgeBadge | None = None
    for entry in active_bridges:
        if isinstance(entry, BridgeBadge):
            badge = entry
        elif isinstance(entry, Mapping):
            try:
                badge = BridgeBadge.from_dict(entry)
            except (KeyError, ValueError, TypeError):
                continue
        else:
            continue
        if badge.bot_user_id.lower() == norm_author_id:
            matched_badge = badge
            break

    if matched_badge is None:
        return None

    if isinstance(raw_bridged_author, BridgedAuthor):
        try:
            ba = BridgedAuthor(
                external_network=raw_bridged_author.external_network,
                external_handle=raw_bridged_author.external_handle,
                display_name=raw_bridged_author.display_name,
                external_message_id=raw_bridged_author.external_message_id,
            )
        except (KeyError, ValueError, TypeError):
            return None
    elif isinstance(raw_bridged_author, Mapping):
        try:
            ba = BridgedAuthor.from_dict(raw_bridged_author)
        except (KeyError, ValueError, TypeError):
            return None
    else:
        return None

    if ba.external_network != matched_badge.network:
        return None

    if ba.external_network == "matrix":
        if not _MATRIX_HANDLE_RE.fullmatch(ba.external_handle):
            return None
    elif ba.external_network == "xmpp" and not _XMPP_JID_RE.fullmatch(ba.external_handle):
        return None

    candidate_handle = ba.external_handle.lstrip("@").lower()
    candidate_name = ba.display_name.lstrip("@").lower()
    candidates = {candidate_handle, candidate_name}
    if ba.external_network == "xmpp":
        candidates.add(candidate_handle.split("/", 1)[0])
    if ba.external_network == "matrix":
        candidates.add(candidate_handle.replace(":", "@", 1))

    norm_known = {
        h.strip().lstrip("@").lower()
        for h in known_campfire_handles
        if isinstance(h, str) and h.strip()
    }
    if norm_known and any(c in norm_known for c in candidates):
        return None

    norm_home = (
        local_home_domain.strip().lstrip("@").lower()
        if isinstance(local_home_domain, str)
        else ""
    )
    if norm_home:
        at_suffix = f"@{norm_home}"
        colon_suffix = f":{norm_home}"
        for c in candidates:
            if c.endswith(at_suffix) or c.endswith(colon_suffix):
                return None

    return ba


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
    toy: ToyEvent | None = None
    archived_origin: ArchivedOrigin | None = None
    bridged_author: BridgedAuthor | None = None
    deniable: bool = False
    requires_delivery_ack: bool = False
    attachments: tuple[dict[str, Any], ...] | None = None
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
        if self.toy is not None:
            obj["toy"] = self.toy.to_dict()
        if self.archived_origin is not None:
            obj["archived_origin"] = self.archived_origin.to_dict()
        if self.bridged_author is not None:
            obj["bridged_author"] = self.bridged_author.to_dict()
        if self.attachments is not None:
            obj["attachments"] = [dict(a) for a in self.attachments]
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_text_envelope(
    body: str,
    *,
    archived_origin: ArchivedOrigin | None = None,
    bridged_author: BridgedAuthor | None = None,
    attachments: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
) -> MessageEnvelope:
    att_tuple = tuple(dict(a) for a in attachments) if attachments is not None else None
    return MessageEnvelope(
        v=1,
        kind="text",
        body=body,
        archived_origin=archived_origin,
        bridged_author=bridged_author,
        attachments=att_tuple,
    )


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


def build_toy_event_envelope(toy_event: ToyEvent) -> MessageEnvelope:
    """Build an E2EE ``kind='toy_event'`` envelope for a validated ``ToyEvent``."""
    return MessageEnvelope(
        v=1,
        kind="toy_event",
        body=toy_event.summary_body,
        toy=toy_event,
    )


def parse_message_envelope(plaintext: bytes, *, unpad: bool = True) -> MessageEnvelope:
    """Parse a decrypted message JSON envelope with ``cf_pad_v1`` unpadding.

    Falls back to plain-``body`` when the payload is not a JSON object.
    """
    if unpad:
        from campfire_sdk.crypto import unpad_message_payload

        unpadded = unpad_message_payload(plaintext)
    else:
        unpadded = plaintext
    text = unpadded.decode("utf-8", errors="replace")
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
    toy: ToyEvent | None = None
    if kind == "toy_event":
        raw_toy = data.get("toy")
        if isinstance(raw_toy, dict):
            try:
                toy = ToyEvent.from_dict(raw_toy, summary_body=body)
            except (KeyError, ValueError, TypeError):
                toy = None
        elif isinstance(raw_toy, str) and raw_toy in TOY_IDS:
            default_action = "roll" if raw_toy == "dice_tray" else ""
            raw_action = str(data.get("action") or default_action)
            toy_data = {
                k: v for k, v in data.items() if k not in {"v", "kind", "body", "toy", "action"}
            }
            try:
                normalized = _normalize_toy_data(raw_toy, toy_data)
                toy = ToyEvent(
                    toy_id=raw_toy,  # type: ignore[arg-type]
                    action=raw_action,
                    data=normalized,
                    summary_body=body,
                )
            except (KeyError, ValueError, TypeError):
                toy = None
    archived_origin: ArchivedOrigin | None = None
    raw_origin = data.get("archived_origin")
    if isinstance(raw_origin, Mapping):
        try:
            archived_origin = ArchivedOrigin.from_dict(raw_origin)
        except (KeyError, ValueError, TypeError):
            archived_origin = None
    bridged_author: BridgedAuthor | None = None
    raw_bridged = data.get("bridged_author")
    if isinstance(raw_bridged, Mapping):
        try:
            bridged_author = BridgedAuthor.from_dict(raw_bridged)
        except (KeyError, ValueError, TypeError):
            bridged_author = None
    attachments: tuple[dict[str, Any], ...] | None = None
    raw_attachments = data.get("attachments")
    if isinstance(raw_attachments, list):
        attachments = tuple(dict(a) for a in raw_attachments if isinstance(a, Mapping))
    return MessageEnvelope(
        v=v,
        kind=kind,
        body=body,
        embed=embed,
        buttons=buttons,
        command=command,
        args=args,
        interaction=interaction,
        toy=toy,
        archived_origin=archived_origin,
        bridged_author=bridged_author,
        attachments=attachments,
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
    home_domain: str = "campfire.local"
    federation_enabled: bool = False
    dm_federation_policy: str = "peered_only"
    constellation_nexus_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WellKnownServerInfo:
    domain: str
    api_base_url: str
    api_version: str
    pqc_suite_version: str
    server_sig_fingerprint_sha384: str
    federation_enabled: bool
    constellation_nexus_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FederationPeer:
    domain: str
    community_name: str
    fingerprint_sha384: str
    status: str
    allow_campfires: bool
    allow_text_channels: bool
    allow_stream_broadcast: bool
    max_concurrent_guests: int


@dataclass(frozen=True, slots=True)
class UserPublic:
    id: str
    username: str
    display_name: str
    home_domain: str
    handle: str
    role: str
    is_bot: bool = False
    is_remote: bool = False
    has_avatar: bool = False
    avatar_sha256: str | None = None
    mfa_enabled: bool = False
    default_avatar_preset_id: str | None = None


@dataclass(frozen=True, slots=True)
class GuestPassportResponse:
    passport: str
    target_domain: str
    expires_in_seconds: int
    exp: int
    jti: str


@dataclass(frozen=True, slots=True)
class GuestChannelSummary:
    id: str
    name: str
    type: str
    federation_access: str
    current_key_epoch: int
    max_occupants: int
    scene_id: str | None = None


@dataclass(frozen=True, slots=True)
class GuestExchangeResponse:
    access_token: str
    expires_in_seconds: int
    user: UserPublic
    device_id: str
    peer_domain: str
    accessible_channels: tuple[GuestChannelSummary, ...] = ()
    allow_stream_broadcast: bool = False


@dataclass(frozen=True, slots=True)
class GuestChannelEnterResponse:
    channel_id: str
    min_epoch: int
    current_key_epoch: int
    cek_rotation_required: bool
    expires_at: str


@dataclass(frozen=True, slots=True)
class GuestChannelLeaveResponse:
    channel_id: str
    left: bool
    cek_rotation_required: bool


@dataclass(frozen=True, slots=True)
class DeviceKey:
    user_id: str
    username: str
    device_id: str
    ik_sig_pub: bytes
    dk_kem_pub: bytes
    device_self_sig: bytes
    fingerprint_sha384: str
    is_bot: bool = False
    home_domain: str | None = None
    is_guest: bool = False


ChannelDeviceKeyPublic = DeviceKey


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
    is_listed: bool = False
    is_archived: bool = False
    federation_access: str = "local_only"
    active_bridges: tuple[BridgeBadge, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Channel:
        raw_bridges = data.get("active_bridges") or ()
        parsed_bridges: list[BridgeBadge] = []
        if isinstance(raw_bridges, (list, tuple)):
            for entry in raw_bridges:
                if isinstance(entry, BridgeBadge):
                    parsed_bridges.append(entry)
                elif isinstance(entry, Mapping):
                    try:
                        parsed_bridges.append(BridgeBadge.from_dict(entry))
                    except (KeyError, ValueError, TypeError):
                        continue
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            type=str(data["type"]),
            position=int(data.get("position", 0)),
            is_private=bool(data.get("is_private", False)),
            current_key_epoch=int(data.get("current_key_epoch", 1)),
            max_occupants=int(data.get("max_occupants", 16)),
            occupant_count=int(data.get("occupant_count", 0)),
            scene_id=str(data["scene_id"]) if data.get("scene_id") is not None else None,
            theme_tag=str(data["theme_tag"]) if data.get("theme_tag") is not None else None,
            is_listed=bool(data.get("is_listed", False)),
            is_archived=bool(data.get("is_archived", False)),
            federation_access=str(data.get("federation_access") or "local_only"),
            active_bridges=tuple(parsed_bridges),
        )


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
    archived_origin: ArchivedOrigin | None = None
    bridged_author: BridgedAuthor | None = None
    deniable: bool = False
    requires_delivery_ack: bool = False


def resolve_archived_origin(
    message_or_envelope: DecryptedMessage | MessageEnvelope,
    *,
    channel_is_archived: bool,
) -> ArchivedOrigin | None:
    """Enforce the archive anti-spoofing invariant.

    Returns ``archived_origin`` **only** when ``channel_is_archived`` is ``True``.
    In regular live channels, any embedded ``archived_origin`` claim is ignored so
    a member cannot spoof another person's attributed archive message.
    """
    if not channel_is_archived:
        return None
    if isinstance(message_or_envelope, DecryptedMessage):
        return message_or_envelope.archived_origin or message_or_envelope.envelope.archived_origin
    return message_or_envelope.archived_origin


@dataclass(frozen=True, slots=True)
class UndecryptableMessageEntry:
    id: str
    channel_id: str
    author_id: str
    sender_device_id: str
    epoch: int
    created_at: str | None
    reason: str
    detail: str


@dataclass(frozen=True, slots=True)
class MessageHistoryPage:
    """Paginated decrypted message history in server order (newest-first, DESC)."""

    messages: list[DecryptedMessage]
    has_more: bool
    next_before_id: str | None = None
    next_before_created_at: str | None = None
    skipped: list[UndecryptableMessageEntry] = field(default_factory=list)
    missing_epochs: list[int] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class DmParticipant:
    id: str
    username: str
    handle: str
    display_name: str
    has_avatar: bool = False
    avatar_sha256: str | None = None
    presence: str | None = None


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
    is_group: bool = False
    owner_id: str | None = None
    name_ciphertext_b64: str | None = None
    name_nonce_b64: str | None = None
    participants: tuple[DmParticipant, ...] = ()
    disappearing_ttl_seconds: int | None = None
    retention_mode: str = "archive"
    peer_trust_tier: str | None = None
    is_peered_domain: bool | None = None


@dataclass(frozen=True, slots=True)
class ReadState:
    """Per-channel read marker, unread counter, and mute preference."""

    channel_id: str
    last_read_message_id: str | None = None
    unread_count: int = 0
    muted: bool = False
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReadState:
        return cls(
            channel_id=str(data["channel_id"]),
            last_read_message_id=(
                str(data["last_read_message_id"])
                if data.get("last_read_message_id") is not None
                else None
            ),
            unread_count=int(data.get("unread_count", 0)),
            muted=bool(data.get("muted", False)),
            updated_at=str(data.get("updated_at", "")),
        )


@dataclass(frozen=True, slots=True)
class UserDirectoryEntry:
    """Public profile summary returned by ``GET /api/v1/users`` and avatar endpoints."""

    id: str
    username: str
    home_domain: str
    handle: str
    display_name: str
    role: str
    is_bot: bool = False
    is_remote: bool = False
    has_avatar: bool = False
    avatar_sha256: str | None = None
    presence: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UserDirectoryEntry:
        return cls(
            id=str(data["id"]),
            username=str(data["username"]),
            home_domain=str(data.get("home_domain", "")),
            handle=str(data.get("handle", data["username"])),
            display_name=str(data.get("display_name", data["username"])),
            role=str(data.get("role", "member")),
            is_bot=bool(data.get("is_bot", False)),
            is_remote=bool(data.get("is_remote", False)),
            has_avatar=bool(data.get("has_avatar", False)),
            avatar_sha256=(
                str(data["avatar_sha256"]) if data.get("avatar_sha256") is not None else None
            ),
            presence=(str(data["presence"]) if data.get("presence") is not None else None),
        )


@dataclass(frozen=True, slots=True)
class UserDirectoryPage:
    """Cursor-paginated user directory envelope returned by ``GET /api/v1/users?paginated=true``."""

    items: tuple[UserDirectoryEntry, ...]
    has_more: bool
    next_cursor: str | None = None


@dataclass(frozen=True, slots=True)
class AvatarResult:
    """Binary avatar fetch response with ETag / HTTP 304 support."""

    not_modified: bool
    data: bytes | None = None
    mime_type: str | None = None
    etag: str | None = None


@dataclass(frozen=True, slots=True)
class CustomEmoji:
    """Metadata for an encrypted custom server emoji (PROTOCOL.md §3.7)."""

    id: str
    shortcode: str
    epoch: int
    wrapped_fek_b64: str
    nonce_b64: str
    sender_device_id: str
    sender_sig_b64: str
    created_by: str | None = None
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CustomEmoji:
        return cls(
            id=str(data["id"]),
            shortcode=str(data["shortcode"]),
            epoch=int(data.get("epoch", 1)),
            wrapped_fek_b64=str(data["wrapped_fek_b64"]),
            nonce_b64=str(data["nonce_b64"]),
            sender_device_id=str(data["sender_device_id"]),
            sender_sig_b64=str(data["sender_sig_b64"]),
            created_by=str(data["created_by"]) if data.get("created_by") is not None else None,
            created_at=str(data.get("created_at", "")),
        )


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


# ---------------------------------------------------------------------------
# Phase 9: "The Campsite" Discovery Graph & Nexus Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ListedRoomSummary:
    channel_id: str
    name: str
    type: str
    scene_id: str | None
    theme_tag: str | None
    federation_access: str
    occupant_count: int
    max_occupants: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ListedRoomSummary:
        return cls(
            channel_id=str(data["channel_id"]),
            name=str(data["name"]),
            type=str(data["type"]),
            scene_id=str(data["scene_id"]) if data.get("scene_id") is not None else None,
            theme_tag=str(data["theme_tag"]) if data.get("theme_tag") is not None else None,
            federation_access=str(data["federation_access"]),
            occupant_count=int(data["occupant_count"]),
            max_occupants=int(data["max_occupants"]),
        )


@dataclass(frozen=True, slots=True)
class ServerCard:
    schema_version: int
    domain: str
    api_base_url: str
    community_name: str
    description: str
    tags: tuple[str, ...]
    public_link: str | None
    require_invite: bool
    server_sig_public_key: str
    server_sig_fingerprint_sha384: str
    listed_rooms: tuple[ListedRoomSummary, ...]
    linked_portals: tuple[str, ...]
    issued_at: str
    expires_at: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServerCard:
        return cls(
            schema_version=int(data["schema_version"]),
            domain=str(data["domain"]),
            api_base_url=str(data["api_base_url"]),
            community_name=str(data["community_name"]),
            description=str(data["description"]),
            tags=tuple(str(t) for t in data.get("tags", ())),
            public_link=(
                str(data["public_link"]) if data.get("public_link") is not None else None
            ),
            require_invite=bool(data["require_invite"]),
            server_sig_public_key=str(data["server_sig_public_key"]),
            server_sig_fingerprint_sha384=str(data["server_sig_fingerprint_sha384"]),
            listed_rooms=tuple(
                ListedRoomSummary.from_dict(r) for r in data.get("listed_rooms", ())
            ),
            linked_portals=tuple(str(p) for p in data.get("linked_portals", ())),
            issued_at=str(data["issued_at"]),
            expires_at=str(data["expires_at"]),
        )


@dataclass(frozen=True, slots=True)
class VerifiedServerCard:
    """Server Card envelope container; check ``signature_verified`` when verify=False."""

    domain: str
    card: ServerCard
    signature: str
    fingerprint_sha384: str
    issued_at: datetime
    expires_at: datetime
    raw_card: dict[str, Any] = field(default_factory=dict)
    signature_verified: bool = True


@dataclass(frozen=True, slots=True)
class DirectoryCardEntry:
    hop_distance: int
    card: ServerCard
    signature: str
    verified: VerifiedServerCard | None = None


@dataclass(frozen=True, slots=True)
class DirectoryResponse:
    local_card: VerifiedServerCard | None
    cards: tuple[DirectoryCardEntry, ...] = ()


@dataclass(frozen=True, slots=True)
class NexusEdge:
    source: str
    target: str


@dataclass(frozen=True, slots=True)
class NexusDirectoryResponse:
    cards: tuple[VerifiedServerCard, ...]
    edges: tuple[NexusEdge, ...]
    total: int
    generated_at: str


# ---------------------------------------------------------------------------
# Phase 9.8: DM Calling, Federated DM Attachments & P2P File Transfer Models
# ---------------------------------------------------------------------------

DmCallType = Literal["audio", "video"]
DmCallStatus = Literal["ringing", "active", "ended"]
P2pSignalType = Literal[
    "offer",
    "accept",
    "decline",
    "cancel",
    "sdp_offer",
    "sdp_answer",
    "ice_candidate",
]
_HEX_SHA384_LOWER_RE = re.compile(r"^[0-9a-f]{96}$")


@dataclass(frozen=True, slots=True)
class AttachmentSummary:
    """Opaque encrypted attachment summary hydrated on messages (zero filename/MIME)."""

    attachment_id: str
    ciphertext_byte_size: int
    has_preview: bool
    origin_domain: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttachmentSummary:
        return cls(
            attachment_id=str(data["attachment_id"]),
            ciphertext_byte_size=int(data["ciphertext_byte_size"]),
            has_preview=bool(data.get("has_preview", False)),
            origin_domain=(
                str(data["origin_domain"]) if data.get("origin_domain") is not None else None
            ),
        )


@dataclass(frozen=True, slots=True)
class DmCallState:
    """Public state for an active or ringing 1:1, Group, or Federated DM call."""

    call_id: str
    dm_id: str
    initiator_id: str
    initiator_handle: str
    call_type: DmCallType
    status: str
    host_domain: str
    host_api_base_url: str
    is_federated: bool
    is_group: bool
    ring_expires_in_seconds: float
    ringing_user_ids: tuple[str, ...] = ()
    accepted_user_ids: tuple[str, ...] = ()
    declined_user_ids: tuple[str, ...] = ()
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DmCallState:
        return cls(
            call_id=str(data["call_id"]),
            dm_id=str(data["dm_id"]),
            initiator_id=str(data["initiator_id"]),
            initiator_handle=str(data["initiator_handle"]),
            call_type=str(data["call_type"]),  # type: ignore[arg-type]
            status=str(data["status"]),
            host_domain=str(data["host_domain"]),
            host_api_base_url=str(data["host_api_base_url"]),
            is_federated=bool(data.get("is_federated", False)),
            is_group=bool(data.get("is_group", False)),
            ring_expires_in_seconds=float(data.get("ring_expires_in_seconds", 0.0)),
            ringing_user_ids=tuple(str(u) for u in data.get("ringing_user_ids", ())),
            accepted_user_ids=tuple(str(u) for u in data.get("accepted_user_ids", ())),
            declined_user_ids=tuple(str(u) for u in data.get("declined_user_ids", ())),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(frozen=True, slots=True)
class FederatedCallJoinInfo:
    """Remote host join parameters + scoped ``cfp1.`` Guest Passport or relayed proxy join."""

    host_domain: str
    host_api_base_url: str
    dm_id: str
    passport: str = ""
    relay_only: bool = False
    proxied_join: dict[str, Any] | None = None
    relay_ice_servers: tuple[dict[str, Any], ...] = ()
    proxied_ws_path: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FederatedCallJoinInfo:
        raw_proxy = data.get("proxied_join")
        raw_ice = data.get("relay_ice_servers")
        ice_tuple = (
            tuple(dict(item) for item in raw_ice if isinstance(item, dict))
            if isinstance(raw_ice, list | tuple)
            else ()
        )
        raw_ws_path = data.get("proxied_ws_path")
        return cls(
            host_domain=str(data["host_domain"]),
            host_api_base_url=str(data["host_api_base_url"]),
            dm_id=str(data["dm_id"]),
            passport=str(data.get("passport") or ""),
            relay_only=bool(data.get("relay_only", False)),
            proxied_join=dict(raw_proxy) if isinstance(raw_proxy, dict) else None,
            relay_ice_servers=ice_tuple,
            proxied_ws_path=str(raw_ws_path) if raw_ws_path else None,
        )


@dataclass(frozen=True, slots=True)
class DmCallAcceptResult:
    call: DmCallState
    federated_join: FederatedCallJoinInfo | None = None


@dataclass(frozen=True, slots=True)
class DmCallActionResult:
    call: DmCallState
    ended: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class DmCallJoinResult:
    livekit_url: str
    token: str
    room_name: str
    expires_in_seconds: int
    reservation_expires_in_seconds: int
    current_key_epoch: int
    mek: bytes | None = None
    is_federated: bool = False
    host_domain: str | None = None
    room_snapshot: dict[str, Any] = field(default_factory=dict)
    relay_only: bool = False
    relay_ice_servers: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class IceServerConfig:
    """STUN/TURN ICE server entry returned by ``GET /api/v1/p2p/ice-servers``."""

    urls: tuple[str, ...]
    username: str | None = None
    credential: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IceServerConfig:
        return cls(
            urls=tuple(str(u) for u in data.get("urls", ())),
            username=str(data["username"]) if data.get("username") is not None else None,
            credential=str(data["credential"]) if data.get("credential") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class P2pSignalEnvelope:
    """Ephemeral Hybrid PQ-signed ``campfire-p2p-file-v1`` signaling envelope."""

    dm_id: str
    transfer_id: str
    sender_user_id: str
    sender_device_id: str
    target_user_id: str
    signal_type: P2pSignalType
    epoch: int
    nonce: str
    ciphertext: str
    sender_sig: str
    target_device_id: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> P2pSignalEnvelope:
        return cls(
            dm_id=str(data["dm_id"]),
            transfer_id=str(data["transfer_id"]),
            sender_user_id=str(data["sender_user_id"]),
            sender_device_id=str(data["sender_device_id"]),
            target_user_id=str(data["target_user_id"]),
            signal_type=str(data["signal_type"]),  # type: ignore[arg-type]
            epoch=int(data["epoch"]),
            nonce=str(data["nonce"]),
            ciphertext=str(data["ciphertext"]),
            sender_sig=str(data["sender_sig"]),
            target_device_id=(
                str(data["target_device_id"])
                if data.get("target_device_id") is not None
                else None
            ),
        )


@dataclass(frozen=True, slots=True)
class P2pFileOffer:
    """E2EE file transfer offer payload carried inside a ``campfire-p2p-file-v1`` signal."""

    transfer_id: str
    filename: str
    size_bytes: int
    sha384: str
    file_key_b64: str
    mime: str = "application/octet-stream"
    chunk_size: int = 65536

    def __post_init__(self) -> None:
        if not self.transfer_id or "|" in self.transfer_id:
            raise ValueError("P2pFileOffer.transfer_id must be non-empty and contain no '|'")
        if _is_strict_int(self.size_bytes) is False or self.size_bytes < 0:
            raise ValueError(
                f"P2pFileOffer.size_bytes must be an int >= 0, got {self.size_bytes!r}"
            )
        if _is_strict_int(self.chunk_size) is False or self.chunk_size < 1:
            raise ValueError(
                f"P2pFileOffer.chunk_size must be an int >= 1, got {self.chunk_size!r}"
            )
        if not _HEX_SHA384_LOWER_RE.fullmatch(self.sha384):
            raise ValueError("P2pFileOffer.sha384 must be 96 lowercase hex chars")
        if not self.file_key_b64:
            raise ValueError("P2pFileOffer.file_key_b64 must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "transfer_id": self.transfer_id,
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "sha384": self.sha384,
            "file_key_b64": self.file_key_b64,
            "mime": self.mime,
            "chunk_size": self.chunk_size,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> P2pFileOffer:
        return cls(
            transfer_id=str(data["transfer_id"]),
            filename=str(data.get("filename", "file.bin")),
            size_bytes=int(data["size_bytes"]),
            sha384=str(data["sha384"]),
            file_key_b64=str(data["file_key_b64"]),
            mime=str(data.get("mime", "application/octet-stream")),
            chunk_size=int(data.get("chunk_size", 65536)),
        )


# ---------------------------------------------------------------------------
# Phase 10 Wave 2: Hearth Rituals & Push Wakeup Models
# ---------------------------------------------------------------------------

PushTransport = Literal["webpush", "unifiedpush"]
VALID_PUSH_TRANSPORTS: frozenset[str] = frozenset({"webpush", "unifiedpush"})


@dataclass(frozen=True, slots=True)
class HearthSpark:
    """A time-bounded 'Light a Spark' gathering signal with optional E2EE note."""

    spark_id: str
    user_id: str
    channel_id: str
    sender_device_id: str | None = None
    epoch: int | None = None
    note_nonce: str | None = None
    note_ciphertext: str | None = None
    sender_sig: str | None = None
    expires_at: str = ""
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HearthSpark:
        raw_epoch = data.get("epoch")
        raw_id = data.get("id") if data.get("id") is not None else data.get("spark_id")
        return cls(
            spark_id=str(raw_id),
            user_id=str(data["user_id"]),
            channel_id=str(data.get("channel_id") or ""),
            sender_device_id=(
                str(data["sender_device_id"])
                if data.get("sender_device_id") is not None
                else None
            ),
            epoch=int(raw_epoch) if raw_epoch is not None else None,
            note_nonce=(
                str(data["note_nonce"]) if data.get("note_nonce") is not None else None
            ),
            note_ciphertext=(
                str(data["note_ciphertext"]) if data.get("note_ciphertext") is not None else None
            ),
            sender_sig=(
                str(data["sender_sig"]) if data.get("sender_sig") is not None else None
            ),
            expires_at=str(data.get("expires_at", "")),
            created_at=str(data.get("created_at", "")),
        )


@dataclass(frozen=True, slots=True)
class LitChannel:
    """Coarse Hearth activity summary for a channel."""

    channel_id: str
    spark_count: int = 0
    participant_count: int = 0
    is_lit: bool = False
    ember_warmth: float = 0.0
    lit_since: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LitChannel:
        return cls(
            channel_id=str(data["channel_id"]),
            spark_count=int(data.get("spark_count", 0)),
            participant_count=int(data.get("participant_count", 0)),
            is_lit=bool(data.get("is_lit", False)),
            ember_warmth=float(data.get("ember_warmth", 0.0)),
            lit_since=str(data["lit_since"]) if data.get("lit_since") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class HearthStatus:
    """Snapshot returned by ``GET /api/v1/hearth/status``."""

    sparks: tuple[HearthSpark, ...] = ()
    lit_channels: tuple[LitChannel, ...] = ()
    lit_threshold: int = 2
    my_spark: HearthSpark | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HearthStatus:
        raw_my = data.get("my_spark")
        return cls(
            sparks=tuple(
                HearthSpark.from_dict(s)
                for s in data.get("sparks", ())
                if isinstance(s, Mapping)
            ),
            lit_channels=tuple(
                LitChannel.from_dict(c)
                for c in data.get("lit_channels", ())
                if isinstance(c, Mapping)
            ),
            lit_threshold=int(data.get("lit_threshold", 2)),
            my_spark=HearthSpark.from_dict(raw_my) if isinstance(raw_my, Mapping) else None,
        )


@dataclass(frozen=True, slots=True)
class NotificationPreferences:
    """Per-user push wakeup opt-in and quiet-hours settings."""

    push_enabled: bool = False
    sparks_enabled: bool = True
    campfire_lit_enabled: bool = True
    quiet_hours_start: str | None = None
    quiet_hours_end: str | None = None
    timezone: str = "UTC"
    updated_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NotificationPreferences:
        raw_sparks = data.get("notify_sparks", data.get("sparks_enabled", True))
        raw_lit = data.get("notify_campfire_lit", data.get("campfire_lit_enabled", True))
        q_start = data.get("quiet_hours_start")
        if q_start is None and data.get("quiet_hours_start_min") is not None:
            m = max(0, min(1439, int(data["quiet_hours_start_min"])))
            q_start = f"{m // 60:02d}:{m % 60:02d}"
        q_end = data.get("quiet_hours_end")
        if q_end is None and data.get("quiet_hours_end_min") is not None:
            m = max(0, min(1439, int(data["quiet_hours_end_min"])))
            q_end = f"{m // 60:02d}:{m % 60:02d}"
        return cls(
            push_enabled=bool(data.get("push_enabled", False)),
            sparks_enabled=bool(raw_sparks),
            campfire_lit_enabled=bool(raw_lit),
            quiet_hours_start=str(q_start) if q_start is not None else None,
            quiet_hours_end=str(q_end) if q_end is not None else None,
            timezone=str(data.get("timezone", "UTC")),
            updated_at=str(data.get("updated_at", "")),
        )


@dataclass(frozen=True, slots=True)
class PushSubscription:
    """Registered WebPush (RFC 8291/8292) or UnifiedPush wakeup endpoint."""

    subscription_id: str
    endpoint: str
    transport: str = "webpush"
    device_id: str | None = None
    created_at: str = ""
    last_used_at: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PushSubscription:
        raw_id = data.get("id") if data.get("id") is not None else data.get("subscription_id")
        raw_ep = (
            data.get("endpoint_url")
            or data.get("endpoint_origin")
            or data.get("endpoint")
            or ""
        )
        raw_transport = data.get("kind") or data.get("transport") or "webpush"
        return cls(
            subscription_id=str(raw_id),
            endpoint=str(raw_ep),
            transport=str(raw_transport),
            device_id=str(data["device_id"]) if data.get("device_id") is not None else None,
            created_at=str(data.get("created_at", "")),
            last_used_at=(
                str(data["last_used_at"]) if data.get("last_used_at") is not None else None
            ),
        )


# ---------------------------------------------------------------------------
# Phase 10 Wave 3: Async Hearth Traces & Ember Warmth Models
# ---------------------------------------------------------------------------

TraceKind = Literal["pin_note", "pin_image", "audio_postcard"]
VALID_TRACE_KINDS: frozenset[str] = frozenset({"pin_note", "pin_image", "audio_postcard"})


@dataclass(frozen=True, slots=True)
class HearthTrace:
    """Async Hearth Trace anchored to a channel surface (zero-knowledge encrypted)."""

    trace_id: str
    channel_id: str
    surface_id: str
    author_id: str
    trace_kind: str
    epoch: int
    sender_device_id: str | None = None
    ttl_hours: int = 24
    meta_nonce: str = ""
    meta_ciphertext: str = ""
    sender_sig: str = ""
    expected_blob_bytes: int = 0
    blob_uploaded: bool = False
    expires_at: str = ""
    created_at: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HearthTrace:
        raw_id = data.get("id") if data.get("id") is not None else data.get("trace_id")
        return cls(
            trace_id=str(raw_id),
            channel_id=str(data.get("channel_id") or ""),
            surface_id=str(data.get("surface_id") or ""),
            author_id=str(data.get("author_id") or data.get("user_id") or ""),
            trace_kind=str(data.get("trace_kind") or ""),
            epoch=int(data.get("epoch", 1)),
            sender_device_id=(
                str(data["sender_device_id"])
                if data.get("sender_device_id") is not None
                else None
            ),
            ttl_hours=int(data.get("ttl_hours", 24)),
            meta_nonce=str(data.get("meta_nonce") or ""),
            meta_ciphertext=str(data.get("meta_ciphertext") or ""),
            sender_sig=str(data.get("sender_sig") or ""),
            expected_blob_bytes=int(data.get("expected_blob_bytes", 0)),
            blob_uploaded=bool(data.get("blob_uploaded", False)),
            expires_at=str(data.get("expires_at") or ""),
            created_at=str(data.get("created_at") or ""),
        )


@dataclass(frozen=True, slots=True)
class ChannelTracesResponse:
    """Snapshot returned by ``GET /api/v1/channels/{channel_id}/traces``."""

    channel_id: str
    ember_warmth: float = 0.0
    ember_tier: str = "cold"
    traces: tuple[HearthTrace, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ChannelTracesResponse:
        return cls(
            channel_id=str(data["channel_id"]),
            ember_warmth=float(data.get("ember_warmth", 0.0)),
            ember_tier=str(data.get("ember_tier", "cold")),
            traces=tuple(
                HearthTrace.from_dict(t)
                for t in data.get("traces", ())
                if isinstance(t, Mapping)
            ),
        )


# ---------------------------------------------------------------------------
# Phase 11 Wave 1: Spatial Booth Sub-Key Exchange & Presence Postures
# ---------------------------------------------------------------------------

PresencePosture = Literal["open", "listening", "heads_down"]
VALID_POSTURES: frozenset[str] = frozenset({"open", "listening", "heads_down"})


@dataclass(frozen=True, slots=True)
class BoothState:
    """Server-authoritative spatial booth membership and epoch snapshot."""

    channel_id: str
    booth_id: str | None = None
    booth_epoch: int = 0
    members: tuple[str, ...] = ()
    key_leader_user_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, channel_id: str = "") -> BoothState:
        raw_bid = data.get("booth_id") if "booth_id" in data else data.get("active_booth_id")
        raw_epoch = data.get("booth_epoch") if "booth_epoch" in data else data.get("epoch")
        raw_members = data.get("occupant_ids")
        if raw_members is None:
            raw_members = data.get("members")
        if raw_members is None:
            raw_members = data.get("member_ids")
        if raw_members is None:
            raw_members = data.get("user_ids")
        if raw_members is None:
            raw_members = ()
        raw_leader = data.get("key_leader_user_id")
        return cls(
            channel_id=str(data.get("channel_id") or channel_id),
            booth_id=str(raw_bid) if raw_bid is not None else None,
            booth_epoch=int(raw_epoch) if raw_epoch is not None else 0,
            members=tuple(str(m) for m in raw_members),
            key_leader_user_id=str(raw_leader) if raw_leader is not None else None,
        )


@dataclass(frozen=True, slots=True)
class BoothKeyEnvelope:
    """Wire-format PQ-wrapped spatial booth sub-key envelope (base64 fields)."""

    recipient_device_id: str
    kem_ciphertext: str
    wrapped_booth_key: str
    sender_sig: str
    channel_id: str = ""
    booth_id: str = ""
    booth_epoch: int = 0
    sender_user_id: str = ""
    sender_device_id: str = ""
    sender_ik_sig_pub: str | None = None
    sender_dk_kem_pub: str | None = None
    sender_device_self_sig: str | None = None

    def to_wire_dict(self) -> dict[str, str]:
        return {
            "recipient_device_id": self.recipient_device_id,
            "kem_ciphertext": self.kem_ciphertext,
            "wrapped_booth_key": self.wrapped_booth_key,
            "sender_sig": self.sender_sig,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        channel_id: str = "",
        booth_id: str = "",
        booth_epoch: int = 0,
    ) -> BoothKeyEnvelope:
        raw_epoch = data.get("booth_epoch") if "booth_epoch" in data else data.get("epoch")
        raw_ik = data.get("sender_ik_sig_pub")
        raw_dk = data.get("sender_dk_kem_pub")
        raw_self_sig = data.get("sender_device_self_sig")
        return cls(
            recipient_device_id=str(data["recipient_device_id"]),
            kem_ciphertext=str(data["kem_ciphertext"]),
            wrapped_booth_key=str(data["wrapped_booth_key"]),
            sender_sig=str(data["sender_sig"]),
            channel_id=str(data.get("channel_id") or channel_id),
            booth_id=str(data.get("booth_id") or booth_id),
            booth_epoch=int(raw_epoch) if raw_epoch is not None else booth_epoch,
            sender_user_id=str(data.get("sender_user_id") or ""),
            sender_device_id=str(data.get("sender_device_id") or ""),
            sender_ik_sig_pub=str(raw_ik) if raw_ik is not None else None,
            sender_dk_kem_pub=str(raw_dk) if raw_dk is not None else None,
            sender_device_self_sig=str(raw_self_sig) if raw_self_sig is not None else None,
        )


# ---------------------------------------------------------------------------
# Phase 12 Wave 1: Media Sync (Bard & Co-Watch) and Rich Activity Presence
# ---------------------------------------------------------------------------

BardSourceKind = Literal["jukebox", "local_stream"]
VALID_BARD_SOURCE_KINDS: frozenset[str] = frozenset({"jukebox", "local_stream"})

BardTransportAction = Literal[
    "enable",
    "disable",
    "play",
    "pause",
    "seek",
    "next",
    "prev",
    "clear",
    "claim_aux",
]
VALID_BARD_TRANSPORT_ACTIONS: frozenset[str] = frozenset(
    {"enable", "disable", "play", "pause", "seek", "next", "prev", "clear", "claim_aux"}
)

CoWatchTransportAction = Literal["start", "stop", "play", "pause", "seek"]
VALID_COWATCH_TRANSPORT_ACTIONS: frozenset[str] = frozenset(
    {"start", "stop", "play", "pause", "seek"}
)

CoWatchHandoffAction = Literal["offer", "accept", "decline", "cancel"]
VALID_COWATCH_HANDOFF_ACTIONS: frozenset[str] = frozenset(
    {"offer", "accept", "decline", "cancel"}
)

ActivityVisibility = Literal["friends_only", "all_communities"]
VALID_ACTIVITY_VISIBILITIES: frozenset[str] = frozenset(
    {"friends_only", "all_communities"}
)

MediaActivityWsEventType = Literal[
    "bard_state_updated",
    "cowatch_state_updated",
    "activity_updated",
]
MEDIA_ACTIVITY_WS_EVENTS: frozenset[str] = frozenset(
    {"bard_state_updated", "cowatch_state_updated", "activity_updated"}
)

MAX_ACTIVITY_APP_ID = 2_147_483_647
MAX_ACTIVITY_TITLE_LEN = 128
_ACTIVITY_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _validate_activity_app_id(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"ActivityStatus.app_id must be a strict integer, got {value!r}")
    if not (1 <= value <= MAX_ACTIVITY_APP_ID):
        raise ValueError(
            f"ActivityStatus.app_id must be between 1 and {MAX_ACTIVITY_APP_ID}, got {value!r}"
        )
    return value


def _sanitize_activity_title(value: Any) -> str | None:
    if value is None:
        return None
    cleaned = _ACTIVITY_CONTROL_CHARS_RE.sub("", str(value)).strip()
    return cleaned if cleaned else None


@dataclass(frozen=True, slots=True)
class BardQueueItem:
    """Single item in a channel's Bard audio queue."""

    item_id: str
    source_kind: BardSourceKind
    jukebox_track_id: str | None = None
    title_ciphertext: str | None = None
    duration_ms: int = 0
    queued_by_user_id: str = ""
    queued_at_ms: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.item_id, str) or not self.item_id.strip():
            raise ValueError("BardQueueItem.item_id must be a non-empty string")
        if self.source_kind not in VALID_BARD_SOURCE_KINDS:
            raise ValueError(
                f"Invalid BardQueueItem.source_kind: {self.source_kind!r}; "
                f"expected one of {sorted(VALID_BARD_SOURCE_KINDS)}"
            )
        if not _is_strict_int(self.duration_ms) or self.duration_ms < 0:
            raise ValueError("BardQueueItem.duration_ms must be a non-negative integer")
        if not _is_strict_int(self.queued_at_ms) or self.queued_at_ms < 0:
            raise ValueError("BardQueueItem.queued_at_ms must be a non-negative integer")

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "source_kind": self.source_kind,
            "jukebox_track_id": self.jukebox_track_id,
            "title_ciphertext": self.title_ciphertext,
            "duration_ms": self.duration_ms,
            "queued_by_user_id": self.queued_by_user_id,
            "queued_at_ms": self.queued_at_ms,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BardQueueItem:
        raw_source = str(data["source_kind"])
        if raw_source not in VALID_BARD_SOURCE_KINDS:
            raise ValueError(
                f"Invalid BardQueueItem.source_kind: {raw_source!r}; "
                f"expected one of {sorted(VALID_BARD_SOURCE_KINDS)}"
            )
        raw_track = data.get("jukebox_track_id")
        raw_title = data.get("title_ciphertext")
        raw_duration = data.get("duration_ms")
        raw_queued_by = data.get("queued_by_user_id")
        raw_queued_at = data.get("queued_at_ms")
        return cls(
            item_id=str(data["item_id"]),
            source_kind=raw_source,  # type: ignore[arg-type]
            jukebox_track_id=str(raw_track) if raw_track is not None else None,
            title_ciphertext=str(raw_title) if raw_title is not None else None,
            duration_ms=int(raw_duration) if raw_duration is not None else 0,
            queued_by_user_id=str(raw_queued_by) if raw_queued_by is not None else "",
            queued_at_ms=int(raw_queued_at) if raw_queued_at is not None else 0,
        )


@dataclass(frozen=True, slots=True)
class BardState:
    """Server-authoritative Bard audio sync state for a channel."""

    enabled: bool = False
    controller_user_id: str | None = None
    queue: tuple[BardQueueItem, ...] = ()
    current_index: int = 0
    playing: bool = False
    position_ms: int = 0
    updated_at_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "controller_user_id": self.controller_user_id,
            "queue": [item.to_dict() for item in self.queue],
            "current_index": self.current_index,
            "playing": self.playing,
            "position_ms": self.position_ms,
            "updated_at_ms": self.updated_at_ms,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BardState:
        raw_controller = data.get("controller_user_id")
        raw_queue = data.get("queue") or ()
        raw_index = data.get("current_index")
        raw_pos = data.get("position_ms")
        raw_updated = data.get("updated_at_ms")
        return cls(
            enabled=bool(data.get("enabled", False)),
            controller_user_id=str(raw_controller) if raw_controller is not None else None,
            queue=tuple(
                BardQueueItem.from_dict(item)
                for item in raw_queue
                if isinstance(item, Mapping)
            ),
            current_index=int(raw_index) if raw_index is not None else 0,
            playing=bool(data.get("playing", False)),
            position_ms=int(raw_pos) if raw_pos is not None else 0,
            updated_at_ms=int(raw_updated) if raw_updated is not None else 0,
        )


@dataclass(frozen=True, slots=True)
class CoWatchState:
    """Server-authoritative Co-Watch video sync state for a channel."""

    active: bool = False
    presenter_user_id: str | None = None
    surface_id: str | None = None
    playing: bool = False
    position_ms: int = 0
    playback_rate: float = 1.0
    max_bitrate_kbps: int = 0
    updated_at_ms: int = 0
    pending_handoff_to_user_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "presenter_user_id": self.presenter_user_id,
            "surface_id": self.surface_id,
            "playing": self.playing,
            "position_ms": self.position_ms,
            "playback_rate": self.playback_rate,
            "max_bitrate_kbps": self.max_bitrate_kbps,
            "updated_at_ms": self.updated_at_ms,
            "pending_handoff_to_user_id": self.pending_handoff_to_user_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CoWatchState:
        raw_presenter = data.get("presenter_user_id")
        raw_surface = data.get("surface_id")
        raw_pos = data.get("position_ms")
        raw_rate = data.get("playback_rate")
        raw_bitrate = data.get("max_bitrate_kbps")
        raw_updated = data.get("updated_at_ms")
        raw_handoff = data.get("pending_handoff_to_user_id")
        return cls(
            active=bool(data.get("active", False)),
            presenter_user_id=str(raw_presenter) if raw_presenter is not None else None,
            surface_id=str(raw_surface) if raw_surface is not None else None,
            playing=bool(data.get("playing", False)),
            position_ms=int(raw_pos) if raw_pos is not None else 0,
            playback_rate=float(raw_rate) if raw_rate is not None else 1.0,
            max_bitrate_kbps=int(raw_bitrate) if raw_bitrate is not None else 0,
            updated_at_ms=int(raw_updated) if raw_updated is not None else 0,
            pending_handoff_to_user_id=str(raw_handoff) if raw_handoff is not None else None,
        )


@dataclass(frozen=True, slots=True)
class MediaSyncSnapshot:
    """Combined Bard and Co-Watch sync snapshot for a channel."""

    channel_id: str
    bard: BardState
    cowatch: CoWatchState

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "bard": self.bard.to_dict(),
            "cowatch": self.cowatch.to_dict(),
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        channel_id: str = "",
    ) -> MediaSyncSnapshot:
        raw_bard = data.get("bard")
        raw_cowatch = data.get("cowatch")
        return cls(
            channel_id=str(data.get("channel_id") or channel_id),
            bard=BardState.from_dict(raw_bard) if isinstance(raw_bard, Mapping) else BardState(),
            cowatch=(
                CoWatchState.from_dict(raw_cowatch)
                if isinstance(raw_cowatch, Mapping)
                else CoWatchState()
            ),
        )


@dataclass(frozen=True, slots=True)
class ActivityStatus:
    """Optional rich activity status broadcast via WebSocket presence."""

    app_id: int
    title: str | None = None
    started_at: str | None = None

    def __post_init__(self) -> None:
        _validate_activity_app_id(self.app_id)
        if self.title is not None:
            object.__setattr__(self, "title", _sanitize_activity_title(self.title))

    def to_dict(self) -> dict[str, str | int | None]:
        return {
            "title": self.title,
            "app_id": self.app_id,
            "started_at": self.started_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActivityStatus:
        raw_title = data.get("title")
        raw_app_id = data.get("app_id")
        raw_started_at = data.get("started_at")
        return cls(
            app_id=_validate_activity_app_id(raw_app_id),
            title=_sanitize_activity_title(raw_title),
            started_at=str(raw_started_at) if raw_started_at is not None else None,
        )


def parse_media_activity_ws_event(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse Phase 12 media sync / activity WebSocket frames, or return ``None``."""
    event_type = frame.get("type")
    if not isinstance(event_type, str) or event_type not in MEDIA_ACTIVITY_WS_EVENTS:
        return None
    raw_payload = frame.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else frame
    if event_type == "bard_state_updated":
        raw_state = payload.get("bard")
        state_data = raw_state if isinstance(raw_state, Mapping) else payload
        out: dict[str, Any] = {
            "type": "bard_state_updated",
            "channel_id": str(payload.get("channel_id") or frame.get("channel_id") or ""),
            "bard": BardState.from_dict(state_data),
        }
        raw_actor = payload.get("actor_user_id")
        if raw_actor is None:
            raw_actor = frame.get("actor_user_id")
        if raw_actor is not None:
            out["actor_user_id"] = str(raw_actor)
        return out
    if event_type == "cowatch_state_updated":
        raw_state = payload.get("cowatch")
        state_data = raw_state if isinstance(raw_state, Mapping) else payload
        out = {
            "type": "cowatch_state_updated",
            "channel_id": str(payload.get("channel_id") or frame.get("channel_id") or ""),
            "cowatch": CoWatchState.from_dict(state_data),
        }
        raw_actor = payload.get("actor_user_id")
        if raw_actor is None:
            raw_actor = frame.get("actor_user_id")
        if raw_actor is not None:
            out["actor_user_id"] = str(raw_actor)
        return out
    raw_activity = payload.get("activity")
    activity = (
        ActivityStatus.from_dict(raw_activity) if isinstance(raw_activity, Mapping) else None
    )
    raw_vis = payload.get("visibility")
    if raw_vis is None:
        raw_vis = frame.get("visibility")
    visibility = (
        raw_vis
        if isinstance(raw_vis, str) and raw_vis in VALID_ACTIVITY_VISIBILITIES
        else None
    )
    return {
        "type": "activity_updated",
        "user_id": str(payload.get("user_id") or frame.get("user_id") or ""),
        "activity": activity,
        "visibility": visibility,
    }


# ---------------------------------------------------------------------------
# Phase 13: Tabletop OS (.cfcart) Session, State Envelope & Private Slice Models
# ---------------------------------------------------------------------------

TabletopWsEventType = Literal[
    "table_session_updated",
    "table_state_updated",
    "table_private_slice",
]
TABLETOP_WS_EVENTS: frozenset[str] = frozenset(
    {
        "table_session_updated",
        "table_state_updated",
        "table_private_slice",
    }
)
TableSeatAction = Literal["join", "leave"]
VALID_TABLE_SEAT_ACTIONS: frozenset[str] = frozenset({"join", "leave"})
TableEnvelopeKind = Literal["state", "rng_commit", "rng_reveal"]
VALID_TABLE_ENVELOPE_KINDS: frozenset[str] = frozenset({"state", "rng_commit", "rng_reveal"})
MAX_TABLE_SLICES_PER_BATCH = 64
_TABLE_MODEL_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_TABLE_SEAT_KEY_RE = re.compile(r"^[0-7]$")


def _validate_table_id(value: str, field_name: str = "table_id") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if "|" in value or _TABLE_MODEL_CONTROL_RE.search(value):
        raise ValueError(f"{field_name} must not contain '|' or control characters")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be non-empty")
    return cleaned


def _validate_table_seat_index(seat_index: int) -> int:
    if not _is_strict_int(seat_index) or not (0 <= seat_index <= 7):
        raise ValueError(f"seat_index must be an integer in [0, 7], got {seat_index!r}")
    return seat_index


def _validate_table_max_seats(max_seats: int) -> int:
    if not _is_strict_int(max_seats) or not (1 <= max_seats <= 8):
        raise ValueError(f"max_seats must be an integer in [1, 8], got {max_seats!r}")
    return max_seats


def _validate_table_sha384(value: str, field_name: str = "cartridge_sha384") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a 96-char hex SHA-384 string")
    cleaned = value.strip().lower()
    if not _HEX_SHA384_LOWER_RE.fullmatch(cleaned):
        raise ValueError(f"{field_name} must be exactly 96 hex characters")
    return cleaned


def _validate_table_seats_map(seats: Mapping[str, str]) -> dict[str, str]:
    if not isinstance(seats, Mapping):
        raise ValueError("seats must be a mapping of seat index strings to user IDs")
    out: dict[str, str] = {}
    for k, v in seats.items():
        if not isinstance(k, str) or not _TABLE_SEAT_KEY_RE.fullmatch(k):
            raise ValueError(f"Invalid seat key {k!r}; expected '0'..'7'")
        if not isinstance(v, str) or not v.strip():
            raise ValueError(f"Seat {k!r} user_id must be a non-empty string")
        out[k] = v
    return out


@dataclass(frozen=True, slots=True)
class TableSession:
    """Authoritative summary of an ephemeral tabletop session (matches server TableSummaryDict)."""

    table_id: str
    table_epoch: int
    cartridge_id: str
    cartridge_sha384: str
    max_seats: int = 4
    host_user_id: str | None = None
    seats: dict[str, str] = field(default_factory=dict)
    seq: int = -1
    open: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "table_id", _validate_table_id(self.table_id, "table_id"))
        if not isinstance(self.open, bool):
            raise ValueError(f"open must be a boolean, got {self.open!r}")
        if not _is_strict_int(self.table_epoch) or self.table_epoch < 0:
            raise ValueError(f"table_epoch must be an integer >= 0, got {self.table_epoch!r}")
        if not _is_strict_int(self.seq) or self.seq < -1:
            raise ValueError(f"seq must be an integer >= -1, got {self.seq!r}")
        _validate_table_max_seats(self.max_seats)
        if self.open:
            object.__setattr__(
                self,
                "cartridge_id",
                _validate_table_id(self.cartridge_id, "cartridge_id"),
            )
            object.__setattr__(
                self,
                "cartridge_sha384",
                _validate_table_sha384(self.cartridge_sha384, "cartridge_sha384"),
            )
        else:
            if not isinstance(self.cartridge_id, str):
                raise ValueError("cartridge_id must be a string")
            if self.cartridge_id:
                object.__setattr__(
                    self,
                    "cartridge_id",
                    _validate_table_id(self.cartridge_id, "cartridge_id"),
                )
            if not isinstance(self.cartridge_sha384, str):
                raise ValueError("cartridge_sha384 must be a string")
            if self.cartridge_sha384:
                object.__setattr__(
                    self,
                    "cartridge_sha384",
                    _validate_table_sha384(self.cartridge_sha384, "cartridge_sha384"),
                )
        object.__setattr__(self, "seats", _validate_table_seats_map(self.seats))

    def to_dict(self) -> dict[str, Any]:
        return {
            "table_id": self.table_id,
            "table_epoch": self.table_epoch,
            "cartridge_id": self.cartridge_id,
            "cartridge_sha384": self.cartridge_sha384,
            "max_seats": self.max_seats,
            "host_user_id": self.host_user_id,
            "seats": dict(self.seats),
            "seq": self.seq,
            "open": self.open,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TableSession:
        raw_host = data.get("host_user_id")
        raw_seats = data.get("seats")
        if raw_seats is None:
            seats: dict[str, str] = {}
        elif isinstance(raw_seats, Mapping):
            seats = {str(k): str(v) for k, v in raw_seats.items()}
        else:
            raise ValueError("TableSession.seats must be a dict mapping seat index to user_id")
        raw_epoch = data.get("table_epoch")
        raw_seq = data.get("seq")
        raw_max_seats = data.get("max_seats")
        raw_open = data.get("open")
        if not isinstance(raw_open, bool):
            raise ValueError(f"TableSession.open must be a boolean, got {raw_open!r}")
        return cls(
            table_id=str(data["table_id"]),
            table_epoch=raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            cartridge_id=str(data.get("cartridge_id", "")),
            cartridge_sha384=str(data.get("cartridge_sha384", "")),
            max_seats=raw_max_seats if _is_strict_int(raw_max_seats) else int(str(raw_max_seats)),
            host_user_id=str(raw_host) if raw_host is not None else None,
            seats=seats,
            seq=raw_seq if _is_strict_int(raw_seq) else int(str(raw_seq)),
            open=raw_open,
        )


@dataclass(frozen=True, slots=True)
class TableStateEnvelope:
    """PQ-signed, AES-256-GCM encrypted tabletop envelope (matches TableEnvelopeResponse)."""

    channel_id: str
    table_id: str
    table_epoch: int
    seq: int
    envelope_kind: TableEnvelopeKind
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub_b64: str
    nonce_b64: str
    ciphertext_b64: str
    sender_sig_b64: str
    created_at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "table_id", _validate_table_id(self.table_id, "table_id"))
        if not _is_strict_int(self.table_epoch) or self.table_epoch < 1:
            raise ValueError(f"table_epoch must be an integer >= 1, got {self.table_epoch!r}")
        if not _is_strict_int(self.seq) or self.seq < 0:
            raise ValueError(f"seq must be an integer >= 0, got {self.seq!r}")
        if self.envelope_kind not in VALID_TABLE_ENVELOPE_KINDS:
            raise ValueError(
                f"envelope_kind must be one of {sorted(VALID_TABLE_ENVELOPE_KINDS)}, "
                f"got {self.envelope_kind!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "table_id": self.table_id,
            "table_epoch": self.table_epoch,
            "seq": self.seq,
            "envelope_kind": self.envelope_kind,
            "sender_user_id": self.sender_user_id,
            "sender_device_id": self.sender_device_id,
            "sender_ik_sig_pub_b64": self.sender_ik_sig_pub_b64,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "sender_sig_b64": self.sender_sig_b64,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, channel_id: str = "") -> TableStateEnvelope:
        raw_epoch = data["table_epoch"]
        raw_seq = data["seq"]
        return cls(
            channel_id=str(data.get("channel_id") or channel_id),
            table_id=str(data["table_id"]),
            table_epoch=raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            seq=raw_seq if _is_strict_int(raw_seq) else int(str(raw_seq)),
            envelope_kind=str(data["envelope_kind"]),  # type: ignore[arg-type]
            sender_user_id=str(data["sender_user_id"]),
            sender_device_id=str(data["sender_device_id"]),
            sender_ik_sig_pub_b64=str(data["sender_ik_sig_pub_b64"]),
            nonce_b64=str(data["nonce_b64"]),
            ciphertext_b64=str(data["ciphertext_b64"]),
            sender_sig_b64=str(data["sender_sig_b64"]),
            created_at=str(data["created_at"]),
        )


@dataclass(frozen=True, slots=True)
class TableSliceEnvelopeItem:
    """Single recipient envelope item for ``POST /tables/{table_id}/slices``."""

    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext_b64: str
    wrapped_slice_b64: str
    sender_sig_b64: str

    def to_dict(self) -> dict[str, str]:
        return {
            "recipient_user_id": self.recipient_user_id.strip().lower(),
            "recipient_device_id": self.recipient_device_id.strip().lower(),
            "kem_ciphertext_b64": self.kem_ciphertext_b64,
            "wrapped_slice_b64": self.wrapped_slice_b64,
            "sender_sig_b64": self.sender_sig_b64,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TableSliceEnvelopeItem:
        return cls(
            recipient_user_id=str(data["recipient_user_id"]),
            recipient_device_id=str(data["recipient_device_id"]),
            kem_ciphertext_b64=str(data["kem_ciphertext_b64"]),
            wrapped_slice_b64=str(data["wrapped_slice_b64"]),
            sender_sig_b64=str(data["sender_sig_b64"]),
        )


@dataclass(frozen=True, slots=True)
class UploadTableSlicesResponse:
    """Response for ``POST /tables/{table_id}/slices``."""

    channel_id: str
    table_id: str
    table_epoch: int
    seat_index: int
    stored_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "table_id": self.table_id,
            "table_epoch": self.table_epoch,
            "seat_index": self.seat_index,
            "stored_count": self.stored_count,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UploadTableSlicesResponse:
        return cls(
            channel_id=str(data["channel_id"]),
            table_id=str(data["table_id"]),
            table_epoch=int(data["table_epoch"]),
            seat_index=int(data["seat_index"]),
            stored_count=int(data["stored_count"]),
        )


@dataclass(frozen=True, slots=True)
class TablePrivateSlice:
    """Per-seat ML-KEM-768 wrapped private slice (matches server TableSlicePublic)."""

    channel_id: str
    table_id: str
    table_epoch: int
    seat_index: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub_b64: str
    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext_b64: str
    wrapped_slice_b64: str
    sender_sig_b64: str
    created_at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "table_id", _validate_table_id(self.table_id, "table_id"))
        if not _is_strict_int(self.table_epoch) or self.table_epoch < 1:
            raise ValueError(f"table_epoch must be an integer >= 1, got {self.table_epoch!r}")
        _validate_table_seat_index(self.seat_index)

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "table_id": self.table_id,
            "table_epoch": self.table_epoch,
            "seat_index": self.seat_index,
            "sender_user_id": self.sender_user_id,
            "sender_device_id": self.sender_device_id,
            "sender_ik_sig_pub_b64": self.sender_ik_sig_pub_b64,
            "recipient_user_id": self.recipient_user_id,
            "recipient_device_id": self.recipient_device_id,
            "kem_ciphertext_b64": self.kem_ciphertext_b64,
            "wrapped_slice_b64": self.wrapped_slice_b64,
            "sender_sig_b64": self.sender_sig_b64,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, channel_id: str = "") -> TablePrivateSlice:
        raw_epoch = data["table_epoch"]
        raw_seat = data["seat_index"]
        return cls(
            channel_id=str(data.get("channel_id") or channel_id),
            table_id=str(data["table_id"]),
            table_epoch=raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            seat_index=raw_seat if _is_strict_int(raw_seat) else int(str(raw_seat)),
            sender_user_id=str(data["sender_user_id"]),
            sender_device_id=str(data["sender_device_id"]),
            sender_ik_sig_pub_b64=str(data["sender_ik_sig_pub_b64"]),
            recipient_user_id=str(data["recipient_user_id"]),
            recipient_device_id=str(data["recipient_device_id"]),
            kem_ciphertext_b64=str(data["kem_ciphertext_b64"]),
            wrapped_slice_b64=str(data["wrapped_slice_b64"]),
            sender_sig_b64=str(data["sender_sig_b64"]),
            created_at=str(data["created_at"]),
        )


def parse_tabletop_ws_event(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse Phase 13 tabletop WebSocket frames, or return ``None``."""
    event_type = frame.get("type")
    if not isinstance(event_type, str) or event_type not in TABLETOP_WS_EVENTS:
        return None
    raw_payload = frame.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else frame
    channel_id = str(payload.get("channel_id") or frame.get("channel_id") or "")
    if event_type == "table_session_updated":
        raw_table = payload.get("table")
        if not isinstance(raw_table, Mapping):
            raise ValueError("table_session_updated payload must include a 'table' object")
        out: dict[str, Any] = {
            "type": "table_session_updated",
            "channel_id": channel_id,
            "table": TableSession.from_dict(raw_table),
        }
        raw_actor = payload.get("actor_user_id")
        if raw_actor is None:
            raw_actor = frame.get("actor_user_id")
        if raw_actor is not None:
            out["actor_user_id"] = str(raw_actor)
        return out
    if event_type == "table_state_updated":
        return {
            "type": "table_state_updated",
            "channel_id": channel_id,
            "envelope": TableStateEnvelope.from_dict(payload, channel_id=channel_id),
        }
    return {
        "type": "table_private_slice",
        "channel_id": channel_id,
        "slice": TablePrivateSlice.from_dict(payload, channel_id=channel_id),
    }


# ---------------------------------------------------------------------------
# Phase 14: Diegetic Portals, Travel Parties, Contact Cards & Visit Keys
# ---------------------------------------------------------------------------

Phase14WsEventType = Literal[
    "portal_updated",
    "party_updated",
    "party_whisper_envelope",
    "visit_key_available",
]
PHASE14_WS_EVENTS: frozenset[str] = frozenset(
    {
        "portal_updated",
        "party_updated",
        "party_whisper_envelope",
        "visit_key_available",
    }
)

ReachabilityTier = Literal[
    "friends_only",
    "peered_servers",
    "constellation_servers",
    "message_requests",
    "contact_card_only",
]
VALID_REACHABILITY_TIERS: frozenset[str] = frozenset(
    {
        "friends_only",
        "peered_servers",
        "constellation_servers",
        "message_requests",
        "contact_card_only",
    }
)

FederationAccess = Literal["local_only", "peered_only", "open_guests"]
VALID_FEDERATION_ACCESS_VALUES: frozenset[str] = frozenset(
    {
        "local_only",
        "peered_only",
        "open_guests",
    }
)

WarmthStatus = Literal["warm", "full", "offline"]
VALID_WARMTH_STATUSES: frozenset[str] = frozenset({"warm", "full", "offline"})
MAX_PARTY_SIZE = 6
MIN_PARTY_SIZE = 2


def _validate_portal_id(value: str, field_name: str = "portal_id") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if "|" in value or _TABLE_MODEL_CONTROL_RE.search(value):
        raise ValueError(f"{field_name} must not contain '|' or control characters")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be non-empty")
    return cleaned


def _validate_party_size(max_size: int) -> int:
    if not _is_strict_int(max_size) or not (MIN_PARTY_SIZE <= max_size <= MAX_PARTY_SIZE):
        raise ValueError(
            f"max_size must be an integer in [{MIN_PARTY_SIZE}, {MAX_PARTY_SIZE}], got {max_size!r}"
        )
    return max_size


@dataclass(frozen=True, slots=True)
class PortalBinding:
    """In-world ``Portal_<id>`` doorway binding matching server ``PortalPublic``."""

    id: str
    channel_id: str
    portal_id: str
    target_domain: str
    target_channel_id: str | None = None
    display_label: str = ""
    warmth_status: WarmthStatus = "offline"
    occupant_count: int = 0
    max_occupants: int = 0
    open_seats: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise ValueError("id must be a non-empty string")
        object.__setattr__(self, "id", self.id.strip().lower())
        object.__setattr__(self, "portal_id", _validate_portal_id(self.portal_id, "portal_id"))
        if not isinstance(self.channel_id, str) or not self.channel_id.strip():
            raise ValueError("channel_id must be a non-empty string")
        object.__setattr__(self, "channel_id", self.channel_id.strip().lower())
        if not isinstance(self.target_domain, str) or not self.target_domain.strip():
            raise ValueError("target_domain must be a non-empty string")
        object.__setattr__(self, "target_domain", self.target_domain.strip().lower())
        if self.warmth_status not in VALID_WARMTH_STATUSES:
            raise ValueError(
                f"warmth_status must be one of {sorted(VALID_WARMTH_STATUSES)}, "
                f"got {self.warmth_status!r}"
            )
        for field_name in ("occupant_count", "max_occupants", "open_seats"):
            val = getattr(self, field_name)
            if not _is_strict_int(val) or val < 0:
                raise ValueError(f"{field_name} must be an integer >= 0, got {val!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "channel_id": self.channel_id,
            "portal_id": self.portal_id,
            "target_domain": self.target_domain,
            "target_channel_id": self.target_channel_id,
            "display_label": self.display_label,
            "warmth_status": self.warmth_status,
            "occupant_count": self.occupant_count,
            "max_occupants": self.max_occupants,
            "open_seats": self.open_seats,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PortalBinding:
        def _int_field(name: str) -> int:
            raw = data[name]
            return raw if _is_strict_int(raw) else int(str(raw))

        return cls(
            id=str(data["id"]),
            channel_id=str(data["channel_id"]),
            portal_id=str(data["portal_id"]),
            target_domain=str(data["target_domain"]),
            target_channel_id=(
                str(data["target_channel_id"])
                if data.get("target_channel_id") is not None
                else None
            ),
            display_label=str(data.get("display_label", "")),
            warmth_status=str(data["warmth_status"]),  # type: ignore[arg-type]
            occupant_count=_int_field("occupant_count"),
            max_occupants=_int_field("max_occupants"),
            open_seats=_int_field("open_seats"),
        )


@dataclass(frozen=True, slots=True)
class PartyState:
    """State of a 2–6 friend Travel Party matching server ``PartyState.to_dict()``."""

    party_id: str
    channel_id: str
    leader_user_id: str
    member_ids: tuple[str, ...] = ()
    party_size: int = 0
    target_domain: str = ""
    target_channel_id: str | None = None
    party_epoch: int = 1
    created_at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.party_id, str) or not self.party_id.strip():
            raise ValueError("party_id must be a non-empty string")
        object.__setattr__(self, "party_id", self.party_id.strip().lower())
        if not isinstance(self.channel_id, str) or not self.channel_id.strip():
            raise ValueError("channel_id must be a non-empty string")
        object.__setattr__(self, "channel_id", self.channel_id.strip().lower())
        if not isinstance(self.leader_user_id, str) or not self.leader_user_id.strip():
            raise ValueError("leader_user_id must be a non-empty string")
        object.__setattr__(self, "leader_user_id", self.leader_user_id.strip().lower())
        norm_members = tuple(str(uid).strip().lower() for uid in self.member_ids)
        object.__setattr__(self, "member_ids", norm_members)
        if not _is_strict_int(self.party_size) or not (0 <= self.party_size <= MAX_PARTY_SIZE):
            raise ValueError(
                f"party_size must be an integer in [0, {MAX_PARTY_SIZE}], got {self.party_size!r}"
            )
        if not _is_strict_int(self.party_epoch) or self.party_epoch < 1:
            raise ValueError(f"party_epoch must be an integer >= 1, got {self.party_epoch!r}")
        object.__setattr__(self, "target_domain", str(self.target_domain).strip().lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "party_id": self.party_id,
            "channel_id": self.channel_id,
            "leader_user_id": self.leader_user_id,
            "member_ids": list(self.member_ids),
            "party_size": self.party_size,
            "target_domain": self.target_domain,
            "target_channel_id": self.target_channel_id,
            "party_epoch": self.party_epoch,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PartyState:
        raw_members = data.get("member_ids")
        members = (
            tuple(str(m) for m in raw_members)
            if isinstance(raw_members, (list, tuple))
            else ()
        )
        raw_size = data.get("party_size", len(members))
        raw_epoch = data.get("party_epoch", 1)
        return cls(
            party_id=str(data["party_id"]),
            channel_id=str(data["channel_id"]),
            leader_user_id=str(data["leader_user_id"]),
            member_ids=members,
            party_size=raw_size if _is_strict_int(raw_size) else int(str(raw_size)),
            target_domain=str(data.get("target_domain") or ""),
            target_channel_id=(
                str(data["target_channel_id"])
                if data.get("target_channel_id") is not None
                else None
            ),
            party_epoch=raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            created_at=str(data["created_at"]) if data.get("created_at") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class ContactCard:
    """PQ Contact Card matching server ``ContactCardPublic`` / ``ContactCardCreatedResponse``."""

    id: str
    label: str
    max_uses: int
    uses_count: int
    created_at: str
    expires_at: str | None = None
    revoked_at: str | None = None
    contact_uri: str | None = None
    intro_token: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise ValueError("id must be a non-empty string")
        if not _is_strict_int(self.uses_count) or self.uses_count < 0:
            raise ValueError(f"uses_count must be an integer >= 0, got {self.uses_count!r}")
        if not _is_strict_int(self.max_uses) or self.max_uses < 1:
            raise ValueError(f"max_uses must be an integer >= 1, got {self.max_uses!r}")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "label": self.label,
            "max_uses": self.max_uses,
            "uses_count": self.uses_count,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "created_at": self.created_at,
        }
        if self.contact_uri is not None:
            out["contact_uri"] = self.contact_uri
        if self.intro_token is not None:
            out["intro_token"] = self.intro_token
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContactCard:
        raw_max_uses = data["max_uses"]
        raw_uses = data["uses_count"]
        return cls(
            id=str(data["id"]),
            label=str(data.get("label", "")),
            max_uses=raw_max_uses if _is_strict_int(raw_max_uses) else int(str(raw_max_uses)),
            uses_count=raw_uses if _is_strict_int(raw_uses) else int(str(raw_uses)),
            expires_at=str(data["expires_at"]) if data.get("expires_at") is not None else None,
            revoked_at=str(data["revoked_at"]) if data.get("revoked_at") is not None else None,
            created_at=str(data["created_at"]),
            contact_uri=(
                str(data["contact_uri"]) if data.get("contact_uri") is not None else None
            ),
            intro_token=(
                str(data["intro_token"]) if data.get("intro_token") is not None else None
            ),
        )


@dataclass(frozen=True, slots=True)
class VisitKeyEnvelope:
    """ML-KEM-768 wrapped ephemeral portal ``CEK_visit`` matching ``VisitKeyEnvelopePublic``."""

    channel_id: str
    visit_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: str
    recipient_device_id: str
    kem_ciphertext: str
    wrapped_key: str
    sender_sig: str
    created_at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.channel_id, str) or not self.channel_id.strip():
            raise ValueError("channel_id must be a non-empty string")
        object.__setattr__(self, "channel_id", self.channel_id.strip().lower())
        if not _is_strict_int(self.visit_epoch) or self.visit_epoch < 1:
            raise ValueError(f"visit_epoch must be an integer >= 1, got {self.visit_epoch!r}")
        for field_name in (
            "sender_user_id",
            "sender_device_id",
            "recipient_device_id",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
            object.__setattr__(self, field_name, val.strip().lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "visit_epoch": self.visit_epoch,
            "sender_user_id": self.sender_user_id,
            "sender_device_id": self.sender_device_id,
            "sender_ik_sig_pub": self.sender_ik_sig_pub,
            "recipient_device_id": self.recipient_device_id,
            "kem_ciphertext": self.kem_ciphertext,
            "wrapped_key": self.wrapped_key,
            "sender_sig": self.sender_sig,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, channel_id: str = "") -> VisitKeyEnvelope:
        raw_epoch = data["visit_epoch"]
        return cls(
            channel_id=str(data.get("channel_id") or channel_id),
            visit_epoch=raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            sender_user_id=str(data["sender_user_id"]),
            sender_device_id=str(data["sender_device_id"]),
            sender_ik_sig_pub=str(data["sender_ik_sig_pub"]),
            recipient_device_id=str(data["recipient_device_id"]),
            kem_ciphertext=str(data["kem_ciphertext"]),
            wrapped_key=str(data["wrapped_key"]),
            sender_sig=str(data["sender_sig"]),
            created_at=str(data["created_at"]) if data.get("created_at") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class PartyWhisperEnvelope:
    """ML-KEM-768 wrapped ``MEK_party`` envelope matching ``PartyWhisperEnvelopePublic``."""

    channel_id: str
    party_id: str
    party_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: str
    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext: str
    wrapped_key: str
    sender_sig: str
    created_at: str | None = None

    def __post_init__(self) -> None:
        if not _is_strict_int(self.party_epoch) or self.party_epoch < 1:
            raise ValueError(f"party_epoch must be an integer >= 1, got {self.party_epoch!r}")
        for field_name in (
            "channel_id",
            "party_id",
            "sender_user_id",
            "sender_device_id",
            "recipient_user_id",
            "recipient_device_id",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
            object.__setattr__(self, field_name, val.strip().lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "party_id": self.party_id,
            "party_epoch": self.party_epoch,
            "sender_user_id": self.sender_user_id,
            "sender_device_id": self.sender_device_id,
            "sender_ik_sig_pub": self.sender_ik_sig_pub,
            "recipient_user_id": self.recipient_user_id,
            "recipient_device_id": self.recipient_device_id,
            "kem_ciphertext": self.kem_ciphertext,
            "wrapped_key": self.wrapped_key,
            "sender_sig": self.sender_sig,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, channel_id: str = "") -> PartyWhisperEnvelope:
        raw_epoch = data["party_epoch"]
        return cls(
            channel_id=str(data.get("channel_id") or channel_id),
            party_id=str(data["party_id"]),
            party_epoch=raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            sender_user_id=str(data["sender_user_id"]),
            sender_device_id=str(data["sender_device_id"]),
            sender_ik_sig_pub=str(data["sender_ik_sig_pub"]),
            recipient_user_id=str(data["recipient_user_id"]),
            recipient_device_id=str(data["recipient_device_id"]),
            kem_ciphertext=str(data["kem_ciphertext"]),
            wrapped_key=str(data["wrapped_key"]),
            sender_sig=str(data["sender_sig"]),
            created_at=str(data["created_at"]) if data.get("created_at") is not None else None,
        )


def parse_phase14_ws_event(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse Phase 14 portal/party/visit-key WebSocket frames, or return ``None``."""
    event_type = frame.get("type")
    if not isinstance(event_type, str) or event_type not in PHASE14_WS_EVENTS:
        return None
    raw_payload = frame.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else frame
    if event_type == "portal_updated":
        raw_portal = payload.get("portal")
        action = str(payload.get("action") or ("delete" if raw_portal is None else "upsert"))
        portal = PortalBinding.from_dict(raw_portal) if isinstance(raw_portal, Mapping) else None
        return {
            "type": "portal_updated",
            "channel_id": str(payload.get("channel_id") or (portal.channel_id if portal else "")),
            "portal_id": str(payload.get("portal_id") or (portal.portal_id if portal else "")),
            "action": action,
            "portal": portal,
        }
    if event_type == "party_updated":
        raw_party = payload.get("party")
        action = str(payload.get("action") or "")
        party: PartyState | dict[str, Any] | None
        if isinstance(raw_party, Mapping):
            if raw_party.get("disbanded") is True or "leader_user_id" not in raw_party:
                party = dict(raw_party)
            else:
                party = PartyState.from_dict(raw_party)
        else:
            party = None
        result: dict[str, Any] = {
            "type": "party_updated",
            "action": action,
            "party": party,
        }
        if "visit_epoch" in payload and payload["visit_epoch"] is not None:
            raw_ve = payload["visit_epoch"]
            result["visit_epoch"] = raw_ve if _is_strict_int(raw_ve) else int(str(raw_ve))
        return result
    if event_type == "party_whisper_envelope":
        raw_epoch = payload["party_epoch"]
        return {
            "type": "party_whisper_envelope",
            "channel_id": str(payload.get("channel_id") or frame.get("channel_id") or "").lower(),
            "party_id": str(payload.get("party_id") or frame.get("party_id") or "").lower(),
            "party_epoch": raw_epoch if _is_strict_int(raw_epoch) else int(str(raw_epoch)),
            "recipient_device_id": str(payload.get("recipient_device_id") or "").lower(),
        }
    raw_visit_epoch = payload["visit_epoch"]
    return {
        "type": "visit_key_available",
        "channel_id": str(payload.get("channel_id") or frame.get("channel_id") or "").lower(),
        "visit_epoch": (
            raw_visit_epoch if _is_strict_int(raw_visit_epoch) else int(str(raw_visit_epoch))
        ),
        "recipient_device_id": str(payload.get("recipient_device_id") or "").lower(),
    }


# ---------------------------------------------------------------------------
# Phase 14.5 — Post-Quantum Ratchets & Ephemeral Retention Events
# ---------------------------------------------------------------------------

Phase145WsEventType = Literal["retention_updated", "messages_expired"]
PHASE145_WS_EVENTS: tuple[str, ...] = ("retention_updated", "messages_expired")

Phase165WsEventType = Literal["dm_server_purged"]
PHASE165_WS_EVENTS: tuple[str, ...] = ("dm_server_purged",)

RetentionMode = Literal["persistent", "archive", "disappearing", "delete_on_delivery"]
VALID_RETENTION_MODES: frozenset[str] = frozenset(
    {"persistent", "archive", "disappearing", "delete_on_delivery"}
)


def parse_phase165_ws_event(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse Phase 16.5 ``dm_server_purged`` WebSocket frames, or return ``None``."""
    event_type = frame.get("type")
    if event_type != "dm_server_purged":
        return None
    raw_payload = frame.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else frame
    raw_ids = payload.get("message_ids")
    message_ids = [str(m).strip().lower() for m in raw_ids] if isinstance(raw_ids, list) else []
    result: dict[str, Any] = {
        "type": "dm_server_purged",
        "message_ids": message_ids,
    }
    if payload.get("channel_id") is not None:
        result["channel_id"] = str(payload["channel_id"]).strip().lower()
    if payload.get("dm_id") is not None:
        result["dm_id"] = str(payload["dm_id"]).strip().lower()
    return result


def parse_phase145_ws_event(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse Phase 14.5 retention/expiration WebSocket frames, or return ``None``."""
    event_type = frame.get("type")
    if not isinstance(event_type, str) or event_type not in PHASE145_WS_EVENTS:
        return None
    raw_payload = frame.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else frame
    if event_type == "retention_updated":
        if "disappearing_ttl_seconds" in payload:
            raw_ttl = payload.get("disappearing_ttl_seconds")
        else:
            raw_ttl = payload.get("ttl_seconds")
        ttl_seconds: int | None = None
        if raw_ttl is not None:
            ttl_seconds = raw_ttl if _is_strict_int(raw_ttl) else int(str(raw_ttl))
        raw_mode = payload.get("retention_mode")
        if raw_mode is not None and str(raw_mode).strip():
            retention_mode = str(raw_mode)
        else:
            retention_mode = "disappearing" if ttl_seconds is not None else "persistent"
        out: dict[str, Any] = {
            "type": "retention_updated",
            "retention_mode": retention_mode,
            "ttl_seconds": ttl_seconds,
        }
        if payload.get("channel_id") is not None:
            out["channel_id"] = str(payload["channel_id"]).strip().lower()
        if payload.get("dm_id") is not None:
            out["dm_id"] = str(payload["dm_id"]).strip().lower()
        if payload.get("actor_user_id") is not None:
            out["actor_user_id"] = str(payload["actor_user_id"]).strip().lower()
        return out
    raw_ids = payload.get("message_ids")
    message_ids = [str(m).strip().lower() for m in raw_ids] if isinstance(raw_ids, list) else []
    raw_count = payload.get("expired_count", len(message_ids))
    expired_count = raw_count if _is_strict_int(raw_count) else int(str(raw_count))
    result: dict[str, Any] = {
        "type": "messages_expired",
        "message_ids": message_ids,
        "expired_count": expired_count,
    }
    if payload.get("channel_id") is not None:
        result["channel_id"] = str(payload["channel_id"]).strip().lower()
    if payload.get("dm_id") is not None:
        result["dm_id"] = str(payload["dm_id"]).strip().lower()
    if payload.get("cutoff_ts") is not None:
        result["cutoff_ts"] = str(payload["cutoff_ts"])
    return result


# ---------------------------------------------------------------------------
# Phase 15 — Immortal Communities & Hearth Keepers
# ---------------------------------------------------------------------------

Phase15WsEventType = Literal["community_migration_announced"]
PHASE15_WS_EVENTS: tuple[str, ...] = ("community_migration_announced",)

ReplicationEntryType = Literal[
    "channel_state",
    "identity_key",
    "cek_envelope",
    "message_ciphertext",
    "message_tombstone",
    "blob_manifest",
    "poll_ciphertext",
    "trace_ciphertext",
]
VALID_REPLICATION_ENTRY_TYPES: frozenset[str] = frozenset(
    {
        "channel_state",
        "identity_key",
        "cek_envelope",
        "message_ciphertext",
        "message_tombstone",
        "blob_manifest",
        "poll_ciphertext",
        "trace_ciphertext",
    }
)


@dataclass(frozen=True, slots=True)
class StewardInfo:
    """Public identity entry for a Community Steward."""

    steward_sig_fp: str
    steward_sig_pub: str
    label: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "steward_sig_fp": self.steward_sig_fp,
            "steward_sig_pub": self.steward_sig_pub,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StewardInfo:
        pub = data.get("steward_sig_pub") or data.get("steward_sig_pub_b64") or ""
        return cls(
            steward_sig_fp=str(data["steward_sig_fp"]).lower(),
            steward_sig_pub=str(pub),
            label=str(data.get("label") or ""),
        )


@dataclass(frozen=True, slots=True)
class DomainMigrationCertificate:
    """Quorum-signed migration certificate moving a community to a new domain/key."""

    community_id: str
    old_domain: str
    new_domain: str
    new_api_base_url: str
    new_server_sig_fp: str
    new_server_sig_pub: str
    monotonic_seq: int
    threshold: int
    issued_at: int | str
    reason: str
    quorum_sigs: tuple[dict[str, str], ...] = ()

    def to_payload_dict(self) -> dict[str, Any]:
        return {
            "community_id": self.community_id,
            "issued_at": self.issued_at,
            "monotonic_seq": self.monotonic_seq,
            "new_api_base_url": self.new_api_base_url,
            "new_domain": self.new_domain,
            "new_server_sig_fp": self.new_server_sig_fp,
            "new_server_sig_pub": self.new_server_sig_pub,
            "old_domain": self.old_domain,
            "reason": self.reason,
            "threshold": self.threshold,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.to_payload_dict()
        out["quorum_sigs"] = [dict(sig) for sig in self.quorum_sigs]
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DomainMigrationCertificate:
        raw_sigs = data.get("quorum_sigs")
        sigs: list[dict[str, str]] = []
        if isinstance(raw_sigs, list):
            for entry in raw_sigs:
                if isinstance(entry, Mapping):
                    sigs.append(
                        {
                            "steward_fp": str(entry["steward_fp"]),
                            "signature": str(entry["signature"]),
                        }
                    )
        raw_seq = data["monotonic_seq"]
        raw_thresh = data["threshold"]
        raw_issued = data["issued_at"]
        issued_at: int | str
        if _is_strict_int(raw_issued) or isinstance(raw_issued, str):
            issued_at = raw_issued
        else:
            issued_at = int(str(raw_issued))
        return cls(
            community_id=str(data["community_id"]).lower(),
            old_domain=str(data["old_domain"]),
            new_domain=str(data["new_domain"]),
            new_api_base_url=str(data["new_api_base_url"]),
            new_server_sig_fp=str(data["new_server_sig_fp"]).lower(),
            new_server_sig_pub=str(data["new_server_sig_pub"]),
            monotonic_seq=raw_seq if _is_strict_int(raw_seq) else int(str(raw_seq)),
            threshold=raw_thresh if _is_strict_int(raw_thresh) else int(str(raw_thresh)),
            issued_at=issued_at,
            reason=str(data.get("reason") or ""),
            quorum_sigs=tuple(sigs),
        )


@dataclass(frozen=True, slots=True)
class CommunityRootInfo:
    """Public response from ``GET /api/v1/community/root``."""

    community_id: str | None
    threshold: int | None
    quorum_seq: int
    stewards: tuple[StewardInfo, ...] = ()
    latest_migration_cert: DomainMigrationCertificate | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CommunityRootInfo:
        raw_stewards = data.get("stewards") or data.get("active_stewards") or []
        stewards = tuple(
            StewardInfo.from_dict(s) for s in raw_stewards if isinstance(s, Mapping)
        )
        raw_cert = data.get("latest_migration_cert") or data.get("migration_cert")
        cert = (
            DomainMigrationCertificate.from_dict(raw_cert)
            if isinstance(raw_cert, Mapping)
            else None
        )
        raw_cid = data.get("community_id")
        community_id = str(raw_cid).lower() if raw_cid is not None else None
        raw_thresh = (
            data["quorum_threshold"]
            if "quorum_threshold" in data
            else data.get("threshold")
        )
        threshold: int | None = None
        if raw_thresh is not None:
            threshold = raw_thresh if _is_strict_int(raw_thresh) else int(str(raw_thresh))
        raw_qseq = data.get("quorum_seq", 0)
        return cls(
            community_id=community_id,
            threshold=threshold,
            quorum_seq=raw_qseq if _is_strict_int(raw_qseq) else int(str(raw_qseq)),
            stewards=stewards,
            latest_migration_cert=cert,
        )


@dataclass(frozen=True, slots=True)
class ReplicationLogEntry:
    """One signed, hash-chained entry from the Immortal Community replication log."""

    seq: int
    prev_entry_hash: str
    entry_type: str
    entity_id: str
    payload_json: Any
    entry_hash: str
    server_sig: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "prev_entry_hash": self.prev_entry_hash,
            "entry_type": self.entry_type,
            "entity_id": self.entity_id,
            "payload_json": self.payload_json,
            "entry_hash": self.entry_hash,
            "server_sig": self.server_sig,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReplicationLogEntry:
        raw_seq = data["seq"]
        return cls(
            seq=raw_seq if _is_strict_int(raw_seq) else int(str(raw_seq)),
            prev_entry_hash=str(data["prev_entry_hash"]),
            entry_type=str(data["entry_type"]),
            entity_id=str(data["entity_id"]),
            payload_json=data["payload_json"],
            entry_hash=str(data["entry_hash"]),
            server_sig=str(data["server_sig"]),
        )


@dataclass(frozen=True, slots=True)
class KeeperStatus:
    """Status metadata returned by ``GET /api/v1/keeper/status``."""

    registered: bool
    keeper_id: str | None = None
    label: str = ""
    quota_bytes: int | None = None
    last_seq: int = 0
    head_seq: int = 0
    latest_entry_hash: str | None = None
    blob_count: int = 0
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeeperStatus:
        raw_id = data.get("id") if data.get("id") is not None else data.get("keeper_id")
        raw_quota = data.get("quota_bytes")
        raw_last_seq = (
            data["last_synced_seq"]
            if data.get("last_synced_seq") is not None
            else data.get("last_seq", data.get("latest_seq", 0))
        )
        raw_head_seq = data.get("head_seq", 0)
        raw_blobs = data.get("blob_count", 0)
        return cls(
            registered=bool(data.get("registered", raw_id is not None)),
            keeper_id=str(raw_id) if raw_id is not None else None,
            label=str(data.get("label") or ""),
            quota_bytes=(
                (raw_quota if _is_strict_int(raw_quota) else int(str(raw_quota)))
                if raw_quota is not None
                else None
            ),
            last_seq=raw_last_seq if _is_strict_int(raw_last_seq) else int(str(raw_last_seq)),
            head_seq=raw_head_seq if _is_strict_int(raw_head_seq) else int(str(raw_head_seq)),
            latest_entry_hash=(
                str(data["latest_entry_hash"])
                if data.get("latest_entry_hash") is not None
                else None
            ),
            blob_count=raw_blobs if _is_strict_int(raw_blobs) else int(str(raw_blobs)),
            raw=dict(data),
        )


def parse_phase15_ws_event(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    """Parse Phase 15 ``community_migration_announced`` WebSocket frames, or return ``None``."""
    event_type = frame.get("type")
    if not isinstance(event_type, str) or event_type not in PHASE15_WS_EVENTS:
        return None
    raw_payload = frame.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else frame
    raw_cert = payload.get("migration_cert") or payload.get("cert")
    cert: DomainMigrationCertificate | None = None
    if isinstance(raw_cert, Mapping):
        cert = DomainMigrationCertificate.from_dict(raw_cert)
    elif all(
        k in payload
        for k in (
            "community_id",
            "old_domain",
            "new_domain",
            "new_api_base_url",
            "new_server_sig_fp",
            "new_server_sig_pub",
            "monotonic_seq",
            "threshold",
            "issued_at",
            "quorum_sigs",
        )
    ):
        cert = DomainMigrationCertificate.from_dict(payload)
    out: dict[str, Any] = {
        "type": "community_migration_announced",
        "cert": cert,
    }
    if cert is not None:
        out["community_id"] = cert.community_id
        out["new_domain"] = cert.new_domain
        out["new_api_base_url"] = cert.new_api_base_url
        out["monotonic_seq"] = cert.monotonic_seq
    else:
        if payload.get("community_id") is not None:
            out["community_id"] = str(payload["community_id"]).strip().lower()
        if payload.get("new_domain") is not None:
            out["new_domain"] = str(payload["new_domain"]).strip().lower()
        if payload.get("new_api_base_url") is not None:
            out["new_api_base_url"] = str(payload["new_api_base_url"]).strip()
        if payload.get("monotonic_seq") is not None:
            raw_seq = payload["monotonic_seq"]
            out["monotonic_seq"] = raw_seq if _is_strict_int(raw_seq) else int(str(raw_seq))
    return out


@dataclass(frozen=True, slots=True)
class JoinChannelResult:
    """Response for ``POST /api/v1/channels/{channel_id}/join`` with optional SFrame MEK."""

    livekit_url: str
    token: str
    room_name: str
    expires_in_seconds: int
    reservation_expires_in_seconds: int
    current_key_epoch: int
    room_snapshot: dict[str, Any]
    mek: bytes | None = None

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        mek: bytes | None = None,
    ) -> JoinChannelResult:
        raw_snapshot = data.get("room_snapshot")
        snapshot = dict(raw_snapshot) if isinstance(raw_snapshot, Mapping) else {}
        return cls(
            livekit_url=str(data["livekit_url"]),
            token=str(data["token"]),
            room_name=str(data["room_name"]),
            expires_in_seconds=int(data["expires_in_seconds"]),
            reservation_expires_in_seconds=int(data["reservation_expires_in_seconds"]),
            current_key_epoch=int(data["current_key_epoch"]),
            room_snapshot=snapshot,
            mek=mek,
        )
