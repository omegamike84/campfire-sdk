"""Zero-knowledge client-side archive importers for Discord and Matrix exports.

All parsing, zip-slip/zip-bomb validation, message chunking, deterministic UUIDv5
idempotency IDs, AES-256-GCM encryption, and Hybrid Ed25519+ML-DSA-65 signing run
strictly on the client device. Zero plaintext content, filenames, MIME types, or
original author attributions are ever sent to the server.
"""

from __future__ import annotations

import json
import mimetypes
import os
import posixpath
import re
import stat
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid4, uuid5

from campfire_sdk import crypto
from campfire_sdk.client import CampfireClient
from campfire_sdk.models import (
    ArchivedOrigin,
    ArchiveSource,
    build_text_envelope,
)

MAX_IMPORT_CHUNK_CHARS = 4000
MAX_IMPORT_BATCH_SIZE = 100

MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_ZIP_ENTRY_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_ZIP_COMPRESSION_RATIO = 100.0
_ZIP_RATIO_MIN_SIZE = 64 * 1024  # Avoid false positives on tiny repeated JSON headers

_SYSTEM_DISCORD_TYPES = frozenset(
    {
        "RecipientAdd",
        "RecipientRemove",
        "Call",
        "ChannelNameChange",
        "ChannelIconChange",
        "ChannelPinnedMessage",
        "GuildMemberJoin",
        "ThreadCreated",
    }
)
_MATRIX_SUPPORTED_MSGTYPES = frozenset(
    {"m.text", "m.notice", "m.emote", "m.image", "m.file", "m.video", "m.audio"}
)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


class ArchiveImportError(ValueError):
    """Raised when an archive export is invalid, unsupported, or fails safety checks."""


@dataclass(frozen=True, slots=True)
class ParsedArchiveAttachment:
    """Client-side reference to an attachment in a Discord or Matrix export."""

    filename: str
    local_path: str | None = None
    content_bytes: bytes | None = None
    content_type: str | None = None
    size_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class ParsedArchiveMessage:
    """Normalized client-side representation of a single archived message."""

    original_message_id: str
    author: str
    body: str
    timestamp: str | None = None
    author_name: str | None = None
    reply_to_original_id: str | None = None
    attachments: tuple[ParsedArchiveAttachment, ...] = ()
    message_type: Literal["default", "system"] = "default"


@dataclass(frozen=True, slots=True)
class ParsedArchive:
    """Parsed Discord or Matrix export ready for dry-run inspection or E2EE import."""

    source: ArchiveSource
    channel_name: str
    messages: tuple[ParsedArchiveMessage, ...]
    source_path: str | None = None


@dataclass(frozen=True, slots=True)
class ImportSummary:
    """Result summary returned by :func:`import_archive`."""

    channel_id: str
    channel_name: str
    source: ArchiveSource
    total_messages: int
    imported_count: int
    skipped_duplicate_count: int
    uploaded_attachments: int = 0
    failed_attachments: int = 0
    message_chunks_created: int = 0
    imported_ids: tuple[str, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Timestamp, Path & Zip Security Helpers
# ---------------------------------------------------------------------------


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_timestamp(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        # Matrix origin_server_ts is milliseconds since epoch.
        secs = float(raw) / 1000.0 if abs(float(raw)) > 1e11 else float(raw)
        try:
            return _format_utc_iso(datetime.fromtimestamp(secs, tz=UTC))
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            return _format_utc_iso(datetime.fromisoformat(text))
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
                try:
                    return _format_utc_iso(datetime.strptime(text, fmt).replace(tzinfo=UTC))
                except ValueError:
                    continue
    return None


def _validate_zip_member_path(info: zipfile.ZipInfo) -> str:
    """Validate a zip entry against zip-slip, absolute paths, null bytes, and symlinks."""
    raw_name = info.filename
    if "\x00" in raw_name:
        raise ArchiveImportError(f"Unsafe zip entry containing null byte: {raw_name!r}")
    mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(mode):
        raise ArchiveImportError(f"Unsafe zip symlink entry rejected: {raw_name!r}")
    if raw_name.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(raw_name):
        raise ArchiveImportError(f"Unsafe absolute zip entry path rejected: {raw_name!r}")

    normalized = raw_name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        raise ArchiveImportError(f"Unsafe zip path traversal entry rejected: {raw_name!r}")
    clean = posixpath.normpath(normalized)
    if clean.startswith("/") or clean == ".." or clean.startswith("../"):
        raise ArchiveImportError(f"Unsafe normalized zip entry rejected: {raw_name!r}")
    return clean


def _safe_load_zip(
    zip_path: Path,
    *,
    max_entries: int = MAX_ZIP_ENTRIES,
    max_total_bytes: int = MAX_ZIP_TOTAL_BYTES,
    max_entry_bytes: int = MAX_ZIP_ENTRY_BYTES,
    max_ratio: float = MAX_ZIP_COMPRESSION_RATIO,
) -> dict[str, bytes]:
    """Read a zip archive safely in-memory with zip-slip, symlink, and zip-bomb guards."""
    entries: dict[str, bytes] = {}
    total_uncompressed = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ArchiveImportError(
                f"Zip archive exceeds maximum entry count ({len(infos)} > {max_entries})"
            )
        for info in infos:
            clean_name = _validate_zip_member_path(info)
            if info.is_dir():
                continue
            declared_size = info.file_size
            compressed_size = info.compress_size
            if declared_size < 0 or compressed_size < 0:
                raise ArchiveImportError(f"Invalid zip entry sizes for {clean_name!r}")
            if declared_size > max_entry_bytes:
                raise ArchiveImportError(
                    f"Zip entry {clean_name!r} exceeds per-entry cap "
                    f"({declared_size} > {max_entry_bytes} bytes)"
                )
            if compressed_size == 0 and declared_size > 0:
                raise ArchiveImportError(
                    f"Zip bomb suspected for {clean_name!r}: zero compressed size"
                )
            if declared_size >= _ZIP_RATIO_MIN_SIZE:
                ratio = declared_size / max(compressed_size, 1)
                if ratio > max_ratio:
                    raise ArchiveImportError(
                        f"Zip bomb suspected for {clean_name!r}: compression ratio "
                        f"{ratio:.1f}x exceeds {max_ratio:.1f}x"
                    )
            total_uncompressed += declared_size
            if total_uncompressed > max_total_bytes:
                raise ArchiveImportError(
                    f"Zip archive exceeds maximum total uncompressed size ({max_total_bytes} bytes)"
                )
            with zf.open(info, "r") as fh:
                data = fh.read(max_entry_bytes + 1)
            if len(data) > max_entry_bytes:
                raise ArchiveImportError(
                    f"Zip entry {clean_name!r} exceeded per-entry byte limit during read"
                )
            actual_total = sum(len(v) for v in entries.values()) + len(data)
            if actual_total > max_total_bytes:
                raise ArchiveImportError(
                    f"Zip archive exceeded total uncompressed byte limit ({max_total_bytes} bytes)"
                )
            entries[clean_name] = data
    return entries


def _resolve_local_media(
    filename_or_rel: str,
    media_root: Path | None,
) -> Path | None:
    """Resolve a local media path strictly within ``media_root`` (rejects traversal/symlinks)."""
    if media_root is None or not filename_or_rel or _URL_RE.match(filename_or_rel):
        return None
    if "\x00" in filename_or_rel:
        return None
    rel = filename_or_rel.replace("\\", "/")
    if rel.startswith("/") or _WINDOWS_DRIVE_RE.match(rel):
        return None
    if any(part == ".." for part in rel.split("/")):
        return None
    root_resolved = media_root.resolve()
    candidate = root_resolved / rel
    if candidate.is_symlink():
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, FileNotFoundError):
        return None
    if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
        return None
    return resolved


def _lookup_zip_media(
    zip_entries: Mapping[str, bytes],
    ref: str,
    json_dir: str = "",
) -> tuple[str, bytes] | None:
    if not ref or _URL_RE.match(ref):
        return None
    clean_ref = ref.replace("\\", "/").lstrip("./")
    if any(part == ".." for part in clean_ref.split("/")):
        return None
    candidates: list[str] = []
    if json_dir and json_dir != ".":
        candidates.append(posixpath.normpath(f"{json_dir}/{clean_ref}"))
    candidates.append(posixpath.normpath(clean_ref))
    for cand in candidates:
        if cand in zip_entries:
            return cand, zip_entries[cand]
    # Basename fallback within same directory or archive
    base = posixpath.basename(clean_ref)
    if base:
        for k, v in zip_entries.items():
            if posixpath.basename(k) == base and not k.lower().endswith(".json"):
                return k, v
    return None


def _parse_attachment_refs(
    raw_attachments: Any,
    *,
    media_root: Path | None,
    zip_entries: Mapping[str, bytes] | None,
    json_dir: str = "",
) -> tuple[ParsedArchiveAttachment, ...]:
    if raw_attachments is None:
        return ()
    parsed: list[ParsedArchiveAttachment] = []
    if isinstance(raw_attachments, str):
        tokens = [t.strip() for t in re.split(r"[\s,]+", raw_attachments) if t.strip()]
        for tok in tokens:
            fname = posixpath.basename(tok.split("?", 1)[0]) or "attachment"
            content_bytes: bytes | None = None
            local_path: str | None = None
            if zip_entries is not None:
                found = _lookup_zip_media(zip_entries, tok, json_dir=json_dir)
                if found is not None:
                    fname = posixpath.basename(found[0])
                    content_bytes = found[1]
            elif media_root is not None:
                resolved = _resolve_local_media(tok, media_root)
                if resolved is None:
                    resolved = _resolve_local_media(fname, media_root)
                if resolved is not None:
                    local_path = str(resolved)
            ctype, _ = mimetypes.guess_type(fname)
            parsed.append(
                ParsedArchiveAttachment(
                    filename=fname,
                    local_path=local_path,
                    content_bytes=content_bytes,
                    content_type=ctype,
                    size_bytes=len(content_bytes) if content_bytes is not None else None,
                )
            )
    elif isinstance(raw_attachments, list):
        for item in raw_attachments:
            if not isinstance(item, Mapping):
                continue
            raw_url = str(item.get("url") or "")
            raw_name = str(item.get("fileName") or item.get("filename") or item.get("name") or "")
            if not raw_name and raw_url:
                raw_name = posixpath.basename(raw_url.split("?", 1)[0])
            fname = posixpath.basename(raw_name) or "attachment"
            content_bytes = None
            local_path = None
            for ref in (raw_url, raw_name, fname):
                if not ref:
                    continue
                if zip_entries is not None:
                    found = _lookup_zip_media(zip_entries, ref, json_dir=json_dir)
                    if found is not None:
                        content_bytes = found[1]
                        break
                elif media_root is not None:
                    resolved = _resolve_local_media(ref, media_root)
                    if resolved is not None:
                        local_path = str(resolved)
                        break
            raw_size = item.get("fileSizeBytes") or item.get("size")
            size_bytes = (
                len(content_bytes)
                if content_bytes is not None
                else (int(raw_size) if isinstance(raw_size, int) and raw_size >= 0 else None)
            )
            ctype = item.get("content_type") or item.get("mimetype")
            if not isinstance(ctype, str) or not ctype:
                ctype, _ = mimetypes.guess_type(fname)
            parsed.append(
                ParsedArchiveAttachment(
                    filename=fname,
                    local_path=local_path,
                    content_bytes=content_bytes,
                    content_type=ctype,
                    size_bytes=size_bytes,
                )
            )
    return tuple(parsed)


# ---------------------------------------------------------------------------
# Format Detection
# ---------------------------------------------------------------------------


def _detect_format_from_json(data: Any) -> ArchiveSource:
    if isinstance(data, Mapping):
        msgs = data.get("messages")
        if isinstance(msgs, list):
            if "guild" in data or "channel" in data:
                return "discord"
            if any(k in data for k in ("room_id", "room_name", "room_alias")):
                return "matrix"
            for item in msgs[:10]:
                if not isinstance(item, Mapping):
                    continue
                if any(k in item for k in ("event_id", "origin_server_ts", "state_key")):
                    return "matrix"
                if str(item.get("type", "")).startswith("m."):
                    return "matrix"
                if "author" in item or "ID" in item or "Contents" in item:
                    return "discord"
            if msgs:
                return "discord"
        chunk = data.get("chunk")
        if isinstance(chunk, list) and any(
            isinstance(ev, Mapping)
            and any(k in ev for k in ("event_id", "origin_server_ts", "sender"))
            for ev in chunk[:10]
        ):
            return "matrix"
    elif isinstance(data, list):
        for item in data[:10]:
            if not isinstance(item, Mapping):
                continue
            if any(k in item for k in ("event_id", "origin_server_ts", "state_key")) or str(
                item.get("type", "")
            ).startswith("m."):
                return "matrix"
            if any(k in item for k in ("ID", "Contents", "Timestamp", "author")):
                return "discord"
    raise ArchiveImportError("Unable to detect archive format (expected Discord or Matrix export)")


def detect_archive_format(path: str | Path) -> ArchiveSource:
    """Detect whether ``path`` is a Discord or Matrix archive export."""
    target = Path(path)
    if not target.exists():
        raise ArchiveImportError(f"Archive path does not exist: {target}")

    if target.is_dir():
        if (target / "messages.json").is_file():
            data = json.loads((target / "messages.json").read_text(encoding="utf-8"))
            return _detect_format_from_json(data)
        if any(target.glob("messages/c*/messages.json")):
            return "discord"
        json_files = sorted(target.glob("*.json"))
        for jf in json_files:
            try:
                data = json.loads(jf.read_text(encoding="utf-8"))
                return _detect_format_from_json(data)
            except (ArchiveImportError, json.JSONDecodeError, UnicodeDecodeError):
                continue
        raise ArchiveImportError(f"No recognized Discord or Matrix export found in {target}")

    if target.suffix.lower() == ".zip":
        entries = _safe_load_zip(target)
        for name in sorted(entries):
            if name.lower().endswith("messages.json") and "messages/" in name.lower():
                return "discord"
        for name, raw in sorted(entries.items()):
            if not name.lower().endswith(".json") or name.lower().endswith("channel.json"):
                continue
            try:
                data = json.loads(raw.decode("utf-8"))
                return _detect_format_from_json(data)
            except (ArchiveImportError, json.JSONDecodeError, UnicodeDecodeError):
                continue
        raise ArchiveImportError(f"No recognized Discord or Matrix JSON inside zip {target}")

    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ArchiveImportError(f"Invalid JSON archive file {target}: {exc}") from exc
    return _detect_format_from_json(data)


# ---------------------------------------------------------------------------
# Discord Export Parser
# ---------------------------------------------------------------------------


def _parse_discord_json_payload(
    data: Any,
    *,
    fallback_channel_name: str,
    media_root: Path | None,
    zip_entries: Mapping[str, bytes] | None,
    json_dir: str = "",
) -> tuple[str, list[ParsedArchiveMessage]]:
    channel_name = fallback_channel_name
    raw_messages: list[Any] = []

    if isinstance(data, Mapping) and isinstance(data.get("messages"), list):
        ch_meta = data.get("channel")
        if isinstance(ch_meta, Mapping) and isinstance(ch_meta.get("name"), str):
            channel_name = ch_meta["name"].strip() or channel_name
        raw_messages = data["messages"]
    elif isinstance(data, list):
        raw_messages = data
    else:
        raise ArchiveImportError("Unsupported Discord JSON structure")

    messages: list[ParsedArchiveMessage] = []
    for idx, item in enumerate(raw_messages):
        if not isinstance(item, Mapping):
            continue
        # Format A: Discord Data Package (ID, Timestamp, Contents, Attachments)
        if "Contents" in item or "ID" in item:
            orig_id = str(item.get("ID") or f"discord-row-{idx}")
            body = str(item.get("Contents") or "")
            ts = _normalize_timestamp(item.get("Timestamp"))
            author = str(item.get("Author") or "discord-user")
            author_name = str(item["AuthorName"]) if item.get("AuthorName") else None
            atts = _parse_attachment_refs(
                item.get("Attachments"),
                media_root=media_root,
                zip_entries=zip_entries,
                json_dir=json_dir,
            )
            if not body and not atts:
                continue
            messages.append(
                ParsedArchiveMessage(
                    original_message_id=orig_id,
                    author=author,
                    author_name=author_name,
                    body=body,
                    timestamp=ts,
                    attachments=atts,
                )
            )
            continue

        # Format B: DiscordChatExporter JSON
        orig_id = str(item.get("id") or f"discord-msg-{idx}")
        body = str(item.get("content") or "")
        ts = _normalize_timestamp(item.get("timestamp"))
        author_obj = item.get("author")
        if isinstance(author_obj, Mapping):
            uname = str(author_obj.get("name") or author_obj.get("id") or "unknown")
            disc = str(author_obj.get("discriminator") or "").strip()
            author = f"{uname}#{disc}" if disc and disc != "0000" and disc != "0" else uname
            nick = author_obj.get("nickname")
            author_name = str(nick).strip() if isinstance(nick, str) and nick.strip() else uname
        else:
            author = "unknown"
            author_name = None
        ref = item.get("reference")
        reply_to = (
            str(ref["messageId"])
            if isinstance(ref, Mapping) and ref.get("messageId") is not None
            else None
        )
        atts = _parse_attachment_refs(
            item.get("attachments"),
            media_root=media_root,
            zip_entries=zip_entries,
            json_dir=json_dir,
        )
        raw_type = str(item.get("type") or "Default")
        msg_type: Literal["default", "system"] = (
            "system" if raw_type in _SYSTEM_DISCORD_TYPES else "default"
        )
        if not body and not atts:
            # Skip empty non-system messages (e.g. sticker-only without text)
            if msg_type != "system":
                continue
            body = f"[{raw_type}]"
        messages.append(
            ParsedArchiveMessage(
                original_message_id=orig_id,
                author=author,
                author_name=author_name,
                body=body,
                timestamp=ts,
                reply_to_original_id=reply_to,
                attachments=atts,
                message_type=msg_type,
            )
        )
    return channel_name, messages


def parse_discord_export(
    path: str | Path,
    media_root: str | Path | None = None,
) -> ParsedArchive:
    """Parse a DiscordChatExporter JSON, Discord Data Package folder, or `.zip` export."""
    target = Path(path)
    if not target.exists():
        raise ArchiveImportError(f"Discord export path does not exist: {target}")
    root_dir = Path(media_root) if media_root is not None else (
        target if target.is_dir() else target.parent
    )

    if target.is_dir():
        msg_file = target / "messages.json"
        if msg_file.is_file():
            ch_name = target.name
            ch_meta = target / "channel.json"
            if ch_meta.is_file():
                try:
                    meta_obj = json.loads(ch_meta.read_text(encoding="utf-8"))
                    if isinstance(meta_obj, Mapping) and isinstance(meta_obj.get("name"), str):
                        ch_name = meta_obj["name"].strip() or ch_name
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
            data = json.loads(msg_file.read_text(encoding="utf-8"))
            name, msgs = _parse_discord_json_payload(
                data,
                fallback_channel_name=ch_name,
                media_root=root_dir,
                zip_entries=None,
            )
            return ParsedArchive(
                source="discord",
                channel_name=name,
                messages=tuple(msgs),
                source_path=str(target),
            )

        pkg_files = sorted(target.glob("messages/c*/messages.json"))
        if pkg_files:
            # Prefer first channel folder if single-export parser called on whole package
            chosen = pkg_files[0]
            ch_name = chosen.parent.name
            ch_meta = chosen.parent / "channel.json"
            if ch_meta.is_file():
                try:
                    meta_obj = json.loads(ch_meta.read_text(encoding="utf-8"))
                    if isinstance(meta_obj, Mapping) and isinstance(meta_obj.get("name"), str):
                        ch_name = meta_obj["name"].strip() or ch_name
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
            data = json.loads(chosen.read_text(encoding="utf-8"))
            name, msgs = _parse_discord_json_payload(
                data,
                fallback_channel_name=ch_name,
                media_root=chosen.parent if media_root is None else root_dir,
                zip_entries=None,
            )
            return ParsedArchive(
                source="discord",
                channel_name=name,
                messages=tuple(msgs),
                source_path=str(target),
            )

        raise ArchiveImportError(f"No Discord messages.json found in {target}")

    if target.suffix.lower() == ".zip":
        entries = _safe_load_zip(target)
        candidates = [n for n in sorted(entries) if n.lower().endswith(".json")]
        # Prefer messages/c*/messages.json or messages.json
        chosen_name: str | None = None
        for n in candidates:
            if n.lower().endswith("/messages.json") or n.lower() == "messages.json":
                chosen_name = n
                break
        if chosen_name is None:
            for n in candidates:
                if not n.lower().endswith("channel.json"):
                    chosen_name = n
                    break
        if chosen_name is None:
            raise ArchiveImportError(f"No Discord JSON file found in zip {target}")
        json_dir = posixpath.dirname(chosen_name)
        ch_name = target.stem
        ch_meta_key = posixpath.normpath(f"{json_dir}/channel.json") if json_dir else "channel.json"
        if ch_meta_key in entries:
            try:
                meta_obj = json.loads(entries[ch_meta_key].decode("utf-8"))
                if isinstance(meta_obj, Mapping) and isinstance(meta_obj.get("name"), str):
                    ch_name = meta_obj["name"].strip() or ch_name
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass
        data = json.loads(entries[chosen_name].decode("utf-8"))
        name, msgs = _parse_discord_json_payload(
            data,
            fallback_channel_name=ch_name,
            media_root=None,
            zip_entries=entries,
            json_dir=json_dir,
        )
        return ParsedArchive(
            source="discord",
            channel_name=name,
            messages=tuple(msgs),
            source_path=str(target),
        )

    data = json.loads(target.read_text(encoding="utf-8"))
    name, msgs = _parse_discord_json_payload(
        data,
        fallback_channel_name=target.stem,
        media_root=root_dir,
        zip_entries=None,
    )
    return ParsedArchive(
        source="discord",
        channel_name=name,
        messages=tuple(msgs),
        source_path=str(target),
    )


# ---------------------------------------------------------------------------
# Matrix / Element Export Parser
# ---------------------------------------------------------------------------


def _strip_matrix_reply_fallback(body: str) -> str:
    """Strip standard Matrix ``> <@user:domain> ...\\n\\n`` reply fallback prefix."""
    lines = body.splitlines()
    idx = 0
    saw_quote = False
    while idx < len(lines) and lines[idx].startswith(">"):
        saw_quote = True
        idx += 1
    if not saw_quote:
        return body
    if idx < len(lines) and lines[idx].strip() == "":
        idx += 1
    stripped = "\n".join(lines[idx:]).strip("\r\n")
    return stripped if stripped else body


def _parse_matrix_json_payload(
    data: Any,
    *,
    fallback_channel_name: str,
    media_root: Path | None,
    zip_entries: Mapping[str, bytes] | None,
    json_dir: str = "",
) -> tuple[str, list[ParsedArchiveMessage]]:
    channel_name = fallback_channel_name
    events: list[Any]

    if isinstance(data, Mapping):
        if isinstance(data.get("room_name"), str) and data["room_name"].strip():
            channel_name = data["room_name"].strip()
        elif isinstance(data.get("name"), str) and data["name"].strip():
            channel_name = data["name"].strip()
        if isinstance(data.get("messages"), list):
            events = data["messages"]
        elif isinstance(data.get("chunk"), list):
            events = data["chunk"]
        else:
            raise ArchiveImportError("Unsupported Matrix export JSON structure")
    elif isinstance(data, list):
        events = data
    else:
        raise ArchiveImportError("Unsupported Matrix export JSON structure")

    messages: list[ParsedArchiveMessage] = []
    for idx, ev in enumerate(events):
        if not isinstance(ev, Mapping):
            continue
        ev_type = str(ev.get("type") or "m.room.message")
        if ev_type != "m.room.message":
            continue
        content = ev.get("content")
        if not isinstance(content, Mapping):
            continue
        msgtype = str(content.get("msgtype") or "m.text")
        if msgtype not in _MATRIX_SUPPORTED_MSGTYPES:
            continue

        orig_id = str(ev.get("event_id") or f"matrix-ev-{idx}")
        sender = str(ev.get("sender") or "unknown")
        display = ev.get("sender_display_name") or ev.get("displayname")
        author_name = str(display).strip() if isinstance(display, str) and display.strip() else None
        ts = _normalize_timestamp(ev.get("origin_server_ts") or ev.get("timestamp"))

        relates = content.get("m.relates_to")
        reply_to: str | None = None
        if isinstance(relates, Mapping):
            in_reply = relates.get("m.in_reply_to")
            if isinstance(in_reply, Mapping) and in_reply.get("event_id") is not None:
                reply_to = str(in_reply["event_id"])

        raw_body = str(content.get("body") or "")
        body = _strip_matrix_reply_fallback(raw_body) if reply_to else raw_body
        if msgtype == "m.emote" and body:
            body = f"* {body}"

        atts: tuple[ParsedArchiveAttachment, ...] = ()
        if msgtype in ("m.image", "m.file", "m.video", "m.audio"):
            fname = str(content.get("filename") or content.get("body") or "attachment")
            info = content.get("info")
            ctype = (
                str(info["mimetype"])
                if isinstance(info, Mapping) and isinstance(info.get("mimetype"), str)
                else None
            )
            url = str(content.get("url") or "")
            raw_att: dict[str, Any] = {"fileName": fname}
            if url:
                raw_att["url"] = url
            if ctype:
                raw_att["content_type"] = ctype
            if isinstance(info, Mapping) and isinstance(info.get("size"), int):
                raw_att["size"] = info["size"]
            atts = _parse_attachment_refs(
                [raw_att],
                media_root=media_root,
                zip_entries=zip_entries,
                json_dir=json_dir,
            )

        if not body and not atts:
            continue
        messages.append(
            ParsedArchiveMessage(
                original_message_id=orig_id,
                author=sender,
                author_name=author_name,
                body=body,
                timestamp=ts,
                reply_to_original_id=reply_to,
                attachments=atts,
            )
        )
    return channel_name, messages


def parse_matrix_export(
    path: str | Path,
    media_root: str | Path | None = None,
) -> ParsedArchive:
    """Parse an Element/Matrix JSON export, raw event list, or `.zip` export."""
    target = Path(path)
    if not target.exists():
        raise ArchiveImportError(f"Matrix export path does not exist: {target}")
    root_dir = Path(media_root) if media_root is not None else (
        target if target.is_dir() else target.parent
    )

    if target.suffix.lower() == ".zip":
        entries = _safe_load_zip(target)
        json_candidates = [n for n in sorted(entries) if n.lower().endswith(".json")]
        if not json_candidates:
            raise ArchiveImportError(f"No Matrix JSON file found in zip {target}")
        chosen = json_candidates[0]
        json_dir = posixpath.dirname(chosen)
        data = json.loads(entries[chosen].decode("utf-8"))
        name, msgs = _parse_matrix_json_payload(
            data,
            fallback_channel_name=target.stem,
            media_root=None,
            zip_entries=entries,
            json_dir=json_dir,
        )
        return ParsedArchive(
            source="matrix",
            channel_name=name,
            messages=tuple(msgs),
            source_path=str(target),
        )

    if target.is_dir():
        json_files = sorted(target.glob("*.json"))
        if not json_files:
            raise ArchiveImportError(f"No Matrix JSON file found in directory {target}")
        chosen_file = json_files[0]
        data = json.loads(chosen_file.read_text(encoding="utf-8"))
        name, msgs = _parse_matrix_json_payload(
            data,
            fallback_channel_name=target.name,
            media_root=root_dir,
            zip_entries=None,
        )
        return ParsedArchive(
            source="matrix",
            channel_name=name,
            messages=tuple(msgs),
            source_path=str(target),
        )

    data = json.loads(target.read_text(encoding="utf-8"))
    name, msgs = _parse_matrix_json_payload(
        data,
        fallback_channel_name=target.stem,
        media_root=root_dir,
        zip_entries=None,
    )
    return ParsedArchive(
        source="matrix",
        channel_name=name,
        messages=tuple(msgs),
        source_path=str(target),
    )


# ---------------------------------------------------------------------------
# Chunking, Deterministic IDs & Zero-Knowledge Import Runner
# ---------------------------------------------------------------------------


def chunk_message_body(body: str, max_chars: int = MAX_IMPORT_CHUNK_CHARS) -> list[str]:
    """Split a long message body into chunks of at most ``max_chars`` characters."""
    if max_chars < 1:
        raise ValueError("max_chars must be >= 1")
    if len(body) <= max_chars:
        return [body]
    chunks: list[str] = []
    remaining = body
    while len(remaining) > max_chars:
        window = remaining[:max_chars]
        split_at = window.rfind("\n")
        if split_at < max_chars // 2:
            split_at = window.rfind(" ")
        if split_at < max_chars // 2:
            split_at = max_chars
        chunks.append(remaining[:split_at].rstrip("\n"))
        remaining = remaining[split_at:].lstrip("\n")
    if remaining:
        chunks.append(remaining)
    return chunks or [""]


def deterministic_archive_message_id(
    channel_id: str,
    source: ArchiveSource,
    original_message_id: str,
    chunk_index: int = 0,
) -> str:
    """Compute a deterministic UUIDv5 message ID for idempotent archive re-imports."""
    base = f"campfire-archive:{channel_id}:{source}:{original_message_id}"
    seed = base if chunk_index == 0 else f"{base}:chunk:{chunk_index}"
    return str(uuid5(NAMESPACE_URL, seed))


def _format_archived_channel_name(raw_name: str) -> str:
    cleaned = raw_name.strip() or "imported"
    if not cleaned.startswith("[Archived]"):
        cleaned = f"[Archived] {cleaned}"
    return cleaned[:100]


async def import_archive(
    client: CampfireClient,
    archive: ParsedArchive,
    *,
    channel_name: str | None = None,
    channel_id: str | None = None,
    is_private: bool = False,
    include_attachments: bool = True,
    batch_size: int = 50,
    progress_cb: Callable[[int, int], Any] | None = None,
) -> ImportSummary:
    """Import a :class:`ParsedArchive` into Campfire strictly zero-knowledge.

    - Creates a new ``is_archived=True`` channel prefixed with ``[Archived] ``
      when ``channel_id`` is not supplied.
    - Generates a fresh 32-byte PQ CEK, wraps it for all active member devices
      (with device self-signature & TOFU verification), and uploads envelopes.
    - Encrypts any local attachment bytes with AES-256-GCM before uploading;
      filenames, MIME types, and file keys are kept strictly inside message
      ciphertext.
    - Encrypts and signs every message chunk on-device using Hybrid
      Ed25519+ML-DSA-65 and submits via ``import_messages_batch``.
    """
    if not (1 <= batch_size <= MAX_IMPORT_BATCH_SIZE):
        raise ValueError(f"batch_size must be in 1..{MAX_IMPORT_BATCH_SIZE}, got {batch_size}")

    effective_name = _format_archived_channel_name(channel_name or archive.channel_name)
    if channel_id is None:
        created = await client.create_channel(
            name=effective_name,
            type="text",
            is_private=is_private,
            is_archived=True,
        )
        target_channel_id = created.id
        target_channel_name = created.name
        epoch = max(1, int(created.current_key_epoch))
    else:
        target_channel_id = channel_id
        target_channel_name = effective_name
        existing = client.get_latest_channel_cek(target_channel_id)
        epoch = existing[0] if existing is not None else 1

    cek = client.get_channel_cek(target_channel_id, epoch)
    if cek is None:
        fresh_cek = os.urandom(crypto.AES256GCM_KEY_LEN)
        cek = await client.wrap_and_upload_cek(target_channel_id, epoch, cek=fresh_cek)

    # Pre-compute deterministic UUIDv5 mapping for reply resolution.
    id_map: dict[str, str] = {
        msg.original_message_id: deterministic_archive_message_id(
            target_channel_id, archive.source, msg.original_message_id, 0
        )
        for msg in archive.messages
    }

    items: list[dict[str, Any]] = []
    uploaded_attachments = 0
    failed_attachments = 0

    for msg in archive.messages:
        origin = ArchivedOrigin(
            source=archive.source,
            original_author=msg.author,
            original_author_name=msg.author_name,
            original_timestamp=msg.timestamp,
            original_message_id=msg.original_message_id,
        )

        att_ids: list[str] = []
        att_descriptors: list[dict[str, Any]] = []
        if include_attachments and msg.attachments:
            for att in msg.attachments:
                raw_bytes = att.content_bytes
                if raw_bytes is None and att.local_path is not None:
                    try:
                        raw_bytes = Path(att.local_path).read_bytes()
                    except OSError:
                        failed_attachments += 1
                        continue
                if raw_bytes is None:
                    continue
                att_uuid = str(uuid4())
                try:
                    enc_att = crypto.encrypt_attachment_blob(
                        plaintext=raw_bytes,
                        channel_id=target_channel_id,
                        attachment_id=att_uuid,
                    )
                    res = await client.upload_attachment(
                        target_channel_id,
                        enc_att.ciphertext,
                        attachment_id=att_uuid,
                    )
                    server_att_id = str(res.get("attachment_id") or att_uuid)
                    att_ids.append(server_att_id)
                    att_descriptors.append(
                        {
                            "attachment_id": server_att_id,
                            "filename": att.filename,
                            "content_type": att.content_type or "application/octet-stream",
                            "size_bytes": len(raw_bytes),
                            "file_key_b64": crypto.b64_encode(enc_att.file_key),
                            "nonce_b64": crypto.b64_encode(enc_att.nonce),
                            "sha384": enc_att.sha384,
                        }
                    )
                    uploaded_attachments += 1
                except Exception:
                    failed_attachments += 1

        chunks = chunk_message_body(msg.body, MAX_IMPORT_CHUNK_CHARS)
        reply_uuid = (
            id_map.get(msg.reply_to_original_id)
            if msg.reply_to_original_id is not None
            else None
        )
        for chunk_idx, chunk_text in enumerate(chunks):
            chunk_id = deterministic_archive_message_id(
                target_channel_id, archive.source, msg.original_message_id, chunk_idx
            )
            is_first = chunk_idx == 0
            env = build_text_envelope(
                chunk_text,
                archived_origin=origin,
                attachments=att_descriptors if is_first else [],
            )
            items.append(
                {
                    "id": chunk_id,
                    "reply_to_id": reply_uuid if is_first else None,
                    "message_type": msg.message_type,
                    "envelope": env,
                    "created_at": msg.timestamp,
                    "attachment_ids": att_ids if is_first else [],
                }
            )

    imported_count = 0
    skipped_duplicate_count = 0
    imported_ids: list[str] = []
    total_chunks = len(items)

    for offset in range(0, total_chunks, batch_size):
        batch = items[offset : offset + batch_size]
        res = await client.import_messages_batch(
            target_channel_id,
            epoch=epoch,
            items=batch,
            cek=cek,
        )
        imported_count += int(res.get("imported_count", 0))
        skipped_duplicate_count += int(res.get("skipped_duplicate_count", 0))
        batch_ids = res.get("imported_ids")
        if isinstance(batch_ids, Sequence) and not isinstance(batch_ids, (str, bytes)):
            imported_ids.extend(str(x) for x in batch_ids)
        if progress_cb is not None:
            progress_cb(min(offset + len(batch), total_chunks), total_chunks)

    return ImportSummary(
        channel_id=target_channel_id,
        channel_name=target_channel_name,
        source=archive.source,
        total_messages=len(archive.messages),
        imported_count=imported_count,
        skipped_duplicate_count=skipped_duplicate_count,
        uploaded_attachments=uploaded_attachments,
        failed_attachments=failed_attachments,
        message_chunks_created=total_chunks,
        imported_ids=tuple(imported_ids),
    )


__all__ = [
    "MAX_IMPORT_BATCH_SIZE",
    "MAX_IMPORT_CHUNK_CHARS",
    "MAX_ZIP_COMPRESSION_RATIO",
    "MAX_ZIP_ENTRIES",
    "MAX_ZIP_ENTRY_BYTES",
    "MAX_ZIP_TOTAL_BYTES",
    "ArchiveImportError",
    "ImportSummary",
    "ParsedArchive",
    "ParsedArchiveAttachment",
    "ParsedArchiveMessage",
    "chunk_message_body",
    "detect_archive_format",
    "deterministic_archive_message_id",
    "import_archive",
    "parse_discord_export",
    "parse_matrix_export",
]
