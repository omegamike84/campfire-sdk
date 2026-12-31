"""Matrix Client-Server API & AppService bridge adapter (zero extra deps)."""

from __future__ import annotations

import asyncio
import hmac
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote
from uuid import uuid4

import httpx

from campfire_sdk.bridge.base import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_PER_MESSAGE,
    BridgeAdapter,
    BridgeError,
    MessageCallback,
    _origin_tuple,
    download_external_attachment,
    format_bridged_body,
    neutralize_mass_mentions,
    sanitize_attachment_filename,
    sanitize_bridge_text,
    sanitize_content_type,
    validate_tls_endpoint_url,
)
from campfire_sdk.bridge.types import ExternalAttachment, ExternalMessage
from campfire_sdk.models import BridgeNetwork

_MATRIX_MEDIA_MSG_TYPES = frozenset({"m.image", "m.file", "m.audio", "m.video"})
_MATRIX_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")
_MATRIX_MEDIA_ID_RE = re.compile(r"^[A-Za-z0-9._\-]+$")


class MatrixBridgeAdapter(BridgeAdapter):
    """Bridges Campfire channels to Matrix rooms via CS API or AppService."""

    network: BridgeNetwork = "matrix"

    def __init__(
        self,
        homeserver_url: str,
        *,
        access_token: str | None = None,
        hs_token: str | None = None,
        bot_user_id: str | None = None,
        room_ids: Sequence[str] = (),
        sync_timeout_ms: int = 30_000,
        http_client: httpx.AsyncClient | None = None,
        dedup_max_size: int = 2048,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        allow_private_attachment_urls: bool = False,
    ) -> None:
        super().__init__(
            dedup_max_size=dedup_max_size,
            max_attachment_bytes=max_attachment_bytes,
            allow_private_attachment_urls=allow_private_attachment_urls,
        )
        cleaned_url = validate_tls_endpoint_url(
            homeserver_url,
            allowed_tls_schemes=("https",),
            allowed_loopback_schemes=("https", "http"),
            label="Matrix homeserver_url",
        )
        self.homeserver_url = cleaned_url
        self._access_token = access_token.strip() if access_token else None
        self._hs_token = hs_token.strip() if hs_token else None
        self.bot_user_id = bot_user_id.strip() if bot_user_id else None
        self._room_ids = set(room_ids)
        self._sync_timeout_ms = max(1000, int(sync_timeout_ms))
        self._since: str | None = None
        self._http = http_client
        self._owns_http = http_client is None

    def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=max(30.0, self._sync_timeout_ms / 1000.0 + 10.0),
                follow_redirects=False,
                trust_env=False,
            )
        return self._http

    def _auth_headers(self) -> dict[str, str]:
        if not self._access_token:
            return {}
        return {"Authorization": f"Bearer {self._access_token}"}

    async def stop(self) -> None:
        if self._owns_http and self._http is not None:
            await self._http.aclose()
            self._http = None

    def mxc_to_download_url(self, mxc_url: str) -> str | None:
        """Convert an ``mxc://server/media_id`` URI to a Client-Server download URL."""
        if not isinstance(mxc_url, str) or not mxc_url.startswith("mxc://"):
            return None
        rest = mxc_url[6:]
        parts = rest.split("/", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None
        server_name, media_id = parts
        if ".." in server_name or not _MATRIX_SERVER_NAME_RE.fullmatch(server_name):
            return None
        if media_id in (".", "..") or not _MATRIX_MEDIA_ID_RE.fullmatch(media_id):
            return None
        return (
            f"{self.homeserver_url}/_matrix/media/v3/download/"
            f"{quote(server_name, safe='')}/{quote(media_id, safe='')}"
        )

    def _parse_event(self, room_id: str, event: Mapping[str, Any]) -> ExternalMessage | None:
        if event.get("type") != "m.room.message":
            return None
        event_id = event.get("event_id")
        event_id_str = str(event_id) if isinstance(event_id, str) and event_id else None
        if event_id_str and not self.deduplicator.mark_seen(f"matrix:evt:{event_id_str}"):
            return None

        sender = event.get("sender")
        if not isinstance(sender, str) or not sender.strip():
            return None
        sender_clean = sanitize_bridge_text(sender, max_chars=128)
        if self.bot_user_id and sender_clean.lower() == self.bot_user_id.lower():
            return None

        content = event.get("content")
        if not isinstance(content, Mapping):
            return None
        msgtype = str(content.get("msgtype") or "m.text")
        raw_body = content.get("body")
        body_text = str(raw_body) if isinstance(raw_body, str) else ""
        if msgtype == "m.emote" and body_text:
            body_text = f"* {body_text}"

        attachments: list[ExternalAttachment] = []
        if msgtype in _MATRIX_MEDIA_MSG_TYPES:
            mxc = content.get("url")
            dl_url = self.mxc_to_download_url(mxc) if isinstance(mxc, str) else None
            info = content.get("info") if isinstance(content.get("info"), Mapping) else {}
            mime = sanitize_content_type(
                info.get("mimetype") if isinstance(info.get("mimetype"), str) else None
            )
            raw_size = info.get("size")
            size_bytes = int(raw_size) if isinstance(raw_size, int) and raw_size >= 0 else None
            filename = sanitize_attachment_filename(body_text or "attachment", fallback="attachment")
            if dl_url:
                attachments.append(
                    ExternalAttachment(
                        filename=filename,
                        content_type=mime,
                        url=dl_url,
                        size_bytes=size_bytes,
                        extra={"mxc_url": mxc},
                    )
                )

        if not body_text.strip() and not attachments:
            return None

        localpart = sender_clean.lstrip("@").split(":", 1)[0] or sender_clean
        display_name = sanitize_bridge_text(localpart, max_chars=64) or "Matrix User"
        return ExternalMessage(
            network="matrix",
            external_room_id=room_id,
            external_handle=sender_clean,
            display_name=display_name,
            body=body_text,
            external_message_id=event_id_str,
            attachments=tuple(attachments),
            is_bot_echo=False,
        )

    def parse_sync_response(self, payload: Mapping[str, Any]) -> list[ExternalMessage]:
        """Extract normalized inbound messages from a Matrix ``/sync`` response."""
        next_batch = payload.get("next_batch")
        if isinstance(next_batch, str) and next_batch:
            self._since = next_batch

        out: list[ExternalMessage] = []
        rooms = payload.get("rooms")
        if not isinstance(rooms, Mapping):
            return out
        joined = rooms.get("join")
        if not isinstance(joined, Mapping):
            return out
        for room_id, room_data in joined.items():
            if not isinstance(room_id, str) or not isinstance(room_data, Mapping):
                continue
            if self._room_ids and room_id not in self._room_ids:
                continue
            timeline = room_data.get("timeline")
            if not isinstance(timeline, Mapping):
                continue
            events = timeline.get("events")
            if not isinstance(events, list):
                continue
            for evt in events:
                if not isinstance(evt, Mapping):
                    continue
                msg = self._parse_event(room_id, evt)
                if msg is not None:
                    out.append(msg)
        return out

    async def sync_once(self) -> list[ExternalMessage]:
        """Perform a single ``GET /_matrix/client/v3/sync`` poll."""
        params: dict[str, Any] = {"timeout": self._sync_timeout_ms}
        if self._since:
            params["since"] = self._since
        try:
            resp = await self._client().get(
                f"{self.homeserver_url}/_matrix/client/v3/sync",
                params=params,
                headers=self._auth_headers(),
            )
            resp.raise_for_status()
            data = resp.json()
        except (ValueError, httpx.HTTPError) as exc:
            raise BridgeError(f"Matrix /sync failed: {exc}") from exc
        if not isinstance(data, Mapping):
            return []
        return self.parse_sync_response(data)

    async def handle_appservice_transaction(
        self,
        txn_id: str,
        payload: Mapping[str, Any],
        *,
        provided_hs_token: str | None,
        on_message: MessageCallback,
    ) -> int:
        """Validate HS token in constant time and ingest an AppService transaction."""
        if not self._hs_token:
            raise PermissionError("Matrix AppService hs_token is not configured")
        if not isinstance(provided_hs_token, str) or not hmac.compare_digest(
            provided_hs_token.encode("utf-8"),
            self._hs_token.encode("utf-8"),
        ):
            raise PermissionError("Invalid Matrix AppService hs_token")
        if not isinstance(txn_id, str) or not txn_id.strip():
            raise BridgeError("AppService txn_id must be non-empty")
        if not self.deduplicator.mark_seen(f"matrix:txn:{txn_id.strip()}"):
            return 0

        events = payload.get("events")
        if not isinstance(events, list):
            return 0
        delivered = 0
        for evt in events:
            if not isinstance(evt, Mapping):
                continue
            room_id = evt.get("room_id")
            if not isinstance(room_id, str) or not room_id.strip():
                continue
            if self._room_ids and room_id not in self._room_ids:
                continue
            msg = self._parse_event(room_id, evt)
            if msg is not None:
                await on_message(msg)
                delivered += 1
        return delivered

    async def listen(
        self,
        on_message: MessageCallback,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        while stop_event is None or not stop_event.is_set():
            try:
                messages = await self.sync_once()
            except (BridgeError, ValueError, httpx.HTTPError):
                if stop_event is not None and stop_event.is_set():
                    break
                await asyncio.sleep(1.0)
                continue
            for msg in messages:
                await on_message(msg)

    async def upload_media(
        self,
        data: bytes,
        *,
        filename: str,
        content_type: str = "application/octet-stream",
    ) -> str:
        """Upload raw media bytes to Matrix and return the ``mxc://`` content URI."""
        if len(data) > self.max_attachment_bytes:
            raise BridgeError(f"Media exceeds max_attachment_bytes ({self.max_attachment_bytes})")
        headers = self._auth_headers()
        headers["Content-Type"] = sanitize_content_type(content_type)
        resp = await self._client().post(
            f"{self.homeserver_url}/_matrix/media/v3/upload",
            params={"filename": sanitize_attachment_filename(filename, fallback="file")},
            headers=headers,
            content=data,
        )
        resp.raise_for_status()
        body = resp.json()
        uri = body.get("content_uri") if isinstance(body, Mapping) else None
        if not isinstance(uri, str) or not uri.startswith("mxc://"):
            raise BridgeError("Matrix media upload response missing content_uri")
        return uri

    async def send_to_external(
        self,
        room_id: str,
        sender_display: str,
        body: str,
        *,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str | None:
        if (
            not isinstance(room_id, str)
            or not room_id.startswith("!")
            or ":" not in room_id
            or ".." in room_id
            or "/" in room_id
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in room_id)
        ):
            raise BridgeError(f"Invalid Matrix room_id: {room_id!r}")
        clean_sender = neutralize_mass_mentions(
            sanitize_bridge_text(sender_display, max_chars=64) or "Campfire"
        )
        clean_body = format_bridged_body(body)
        encoded_room = quote(room_id, safe="")
        last_event_id: str | None = None

        if clean_body:
            txn_id = str(uuid4())
            content: dict[str, Any] = {
                "msgtype": "m.text",
                "body": f"<{clean_sender}> {clean_body}",
                "m.mentions": {},
            }
            resp = await self._client().put(
                f"{self.homeserver_url}/_matrix/client/v3/rooms/{encoded_room}"
                f"/send/m.room.message/{txn_id}",
                headers=self._auth_headers(),
                json=content,
            )
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, Mapping) and isinstance(data.get("event_id"), str):
                last_event_id = data["event_id"]

        for att in attachments[:MAX_ATTACHMENTS_PER_MESSAGE]:
            raw_bytes = att.data
            if raw_bytes is None:
                continue
            safe_mime = sanitize_content_type(att.content_type)
            safe_name = sanitize_attachment_filename(att.filename, fallback="attachment")
            mxc_uri = await self.upload_media(
                raw_bytes,
                filename=safe_name,
                content_type=safe_mime,
            )
            msgtype = "m.image" if safe_mime.startswith("image/") else "m.file"
            txn_id = str(uuid4())
            media_content: dict[str, Any] = {
                "msgtype": msgtype,
                "body": f"{clean_sender}: {safe_name}",
                "url": mxc_uri,
                "m.mentions": {},
                "info": {
                    "mimetype": safe_mime,
                    "size": len(raw_bytes),
                },
            }
            resp = await self._client().put(
                f"{self.homeserver_url}/_matrix/client/v3/rooms/{encoded_room}"
                f"/send/m.room.message/{txn_id}",
                headers=self._auth_headers(),
                json=media_content,
            )
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, Mapping) and isinstance(data.get("event_id"), str):
                last_event_id = data["event_id"]

        return last_event_id

    async def download_attachment(
        self,
        attachment: ExternalAttachment,
        *,
        max_bytes: int | None = None,
    ) -> bytes | None:
        limit = max_bytes if max_bytes is not None else self.max_attachment_bytes
        if attachment.data is not None:
            if len(attachment.data) > limit:
                raise BridgeError(f"Inline attachment exceeds {limit} bytes")
            return attachment.data
        target_url = attachment.url
        if not target_url and isinstance(attachment.extra.get("mxc_url"), str):
            target_url = self.mxc_to_download_url(attachment.extra["mxc_url"])
        if not target_url:
            return None
        try:
            same_origin = _origin_tuple(target_url) == _origin_tuple(self.homeserver_url)
        except ValueError as exc:
            raise BridgeError(f"Malformed Matrix attachment URL: {exc}") from exc
        return await download_external_attachment(
            target_url,
            client=None if self._owns_http else self._http,
            max_bytes=limit,
            allow_private=self.allow_private_attachment_urls,
            headers=self._auth_headers() if same_origin else None,
        )
