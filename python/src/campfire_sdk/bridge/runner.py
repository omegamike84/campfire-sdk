"""Bidirectional zero-knowledge Campfire bridge runner daemon."""

from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from campfire_sdk import crypto
from campfire_sdk.bridge.base import (
    MAX_ATTACHMENTS_PER_MESSAGE,
    BoundedEchoDeduplicator,
    BridgeAdapter,
    BridgeError,
    format_bridged_body,
    sanitize_attachment_filename,
    sanitize_bridge_text,
    sanitize_content_type,
)
from campfire_sdk.bridge.types import (
    BridgeConfig,
    ChannelBridgeMapping,
    ExternalAttachment,
    ExternalMessage,
)
from campfire_sdk.client import CampfireClient, CampfireClientError
from campfire_sdk.models import (
    BridgeBadge,
    BridgedAuthor,
    resolve_bridged_author,
)

logger = logging.getLogger("campfire_sdk.bridge.runner")


class BridgeRunner:
    """Runs bidirectional E2EE relay between a scoped bot client and a network adapter."""

    def __init__(
        self,
        client: CampfireClient,
        adapter: BridgeAdapter,
        config: BridgeConfig,
        *,
        dedup_max_size: int = 4096,
    ) -> None:
        if adapter.network != config.network:
            raise BridgeError(
                f"Adapter network {adapter.network!r} does not match config {config.network!r}"
            )
        self.client = client
        self.adapter = adapter
        self.config = config
        self._dedup = BoundedEchoDeduplicator(max_size=dedup_max_size)
        self._by_channel: dict[str, ChannelBridgeMapping] = {
            m.campfire_channel_id.lower(): m for m in config.mappings
        }
        self._by_room: dict[str, ChannelBridgeMapping] = {
            (
                m.external_room_id.lower()
                if config.network in ("irc", "xmpp")
                else m.external_room_id
            ): m
            for m in config.mappings
        }
        self._active_channels: set[str] = set()
        self._revoked_channels: set[str] = set()
        self._user_names: OrderedDict[str, str] = OrderedDict()
        self._user_names_max = 4096
        self._self_badge: BridgeBadge | None = None

    @property
    def active_channels(self) -> frozenset[str]:
        return frozenset(self._active_channels)

    @property
    def revoked_channels(self) -> frozenset[str]:
        return frozenset(self._revoked_channels)

    def _deactivate_channel(self, channel_id: str, *, reason: str) -> int:
        norm_cid = channel_id.strip().lower()
        self._active_channels.discard(norm_cid)
        self._revoked_channels.add(norm_cid)
        evicted = self.client.evict_channel_ceks(channel_id)
        if norm_cid != channel_id:
            evicted += self.client.evict_channel_ceks(norm_cid)
        logger.warning(
            "Stopped relay and evicted %d CEK(s) for channel %s (reason=%s)",
            evicted,
            norm_cid,
            reason,
        )
        return evicted

    def _deactivate_all(self, *, reason: str) -> int:
        for cid in list(self._active_channels):
            self._revoked_channels.add(cid)
        self._active_channels.clear()
        evicted = self.client.evict_all_ceks()
        logger.warning(
            "Stopped all bridge relays and evicted %d CEK(s) (reason=%s)", evicted, reason
        )
        return evicted

    async def verify_bot_and_channels(self, *, unwrap_ceks: bool = True) -> list[str]:
        """Verify ``is_bot=true``, enforce channel allowlist, and unwrap mapped CEKs only."""
        me = await self.client.get_me()
        if not bool(me.get("is_bot", False)):
            raise BridgeError("BridgeRunner requires a scoped bot account (users.is_bot=true)")
        bot_uid = str(me.get("id") or self.client.user_id or "").strip()
        if not bot_uid:
            raise BridgeError("Bot identity missing user id")
        self._self_badge = BridgeBadge(
            bot_user_id=bot_uid,
            username=str(me.get("username") or "bridge"),
            display_name=str(me.get("display_name") or me.get("username") or "Bridge"),
            network=self.config.network,
            network_label=self.config.network.capitalize(),
        )

        channels = await self.client.list_channels()
        granted_by_id = {ch.id.lower(): ch for ch in channels}

        activated: list[str] = []
        for cid, mapping in self._by_channel.items():
            if cid in self._revoked_channels:
                continue
            if cid not in granted_by_id:
                if self.config.strict_allowlist:
                    raise BridgeError(
                        f"Mapped channel {mapping.campfire_channel_id} is not granted to bridge bot"
                    )
                logger.warning(
                    "Skipping ungranted mapped channel %s", mapping.campfire_channel_id
                )
                continue
            ch = granted_by_id[cid]
            if unwrap_ceks:
                try:
                    await self.client.fetch_and_unwrap_envelopes(ch.id)
                except CampfireClientError as exc:
                    if exc.status_code == 403:
                        self._deactivate_channel(ch.id, reason="http_403_unwrap")
                        continue
                    raise
            self._active_channels.add(cid)
            activated.append(ch.id)

        if not activated:
            raise BridgeError("No mapped Campfire channels are granted/active for bridge bot")
        return activated

    def handle_control_event(self, event: Mapping[str, Any]) -> bool:
        """Handle WS revocation/rotation events; returns ``True`` if relay was revoked."""
        if not isinstance(event, Mapping):
            return False
        event_type = event.get("type")
        payload = event.get("payload")
        if not isinstance(event_type, str) or not isinstance(payload, Mapping):
            return False

        self.client.handle_ws_cache_event(dict(event))

        self_user = (self.client.user_id or "").strip().lower()
        self_dev = (self.client.device_id or "").strip().lower()
        channel_id = str(payload.get("channel_id") or "").strip()
        norm_cid = channel_id.lower()

        if event_type == "cek_rotation_required":
            reason = str(payload.get("reason") or "").strip().lower()
            excl_user = str(payload.get("excluded_user_id") or "").strip().lower()
            excl_dev = str(payload.get("excluded_device_id") or "").strip().lower()
            is_self_dev = bool(excl_dev and self_dev and excl_dev == self_dev)
            is_self_user = bool(excl_user and self_user and excl_user == self_user)
            if is_self_dev or (
                is_self_user
                and reason
                in ("device_revoked", "user_banned", "ban", "member_deleted", "identity_reset")
            ):
                self._deactivate_all(reason=reason or "cek_rotation_required")
                return True
            if is_self_user or (reason == "bot_removed" and not excl_user and not excl_dev):
                if channel_id and norm_cid in self._by_channel:
                    self._deactivate_channel(channel_id, reason=reason or "cek_rotation_required")
                elif not channel_id:
                    self._deactivate_all(reason=reason or "cek_rotation_required")
                elif norm_cid in self._active_channels:
                    self._deactivate_channel(channel_id, reason=reason or "cek_rotation_required")
                return True
            return False

        if event_type in ("channel_deleted", "dm_removed") and norm_cid in self._active_channels:
            self._deactivate_channel(channel_id, reason=event_type)
            return True

        if event_type == "member_kicked":
            target_uid = str(payload.get("target_user_id") or "").strip().lower()
            if target_uid and self_user and target_uid == self_user:
                if channel_id and norm_cid in self._active_channels:
                    self._deactivate_channel(channel_id, reason="member_kicked")
                elif not channel_id:
                    self._deactivate_all(reason="member_kicked")
                return True

        return False

    async def relay_external_to_campfire(self, msg: ExternalMessage) -> dict[str, Any] | None:
        """Encrypt and relay an external message into its mapped Campfire channel."""
        if msg.is_bot_echo or msg.network != self.config.network:
            return None
        room_key = (
            msg.external_room_id.lower()
            if self.config.network in ("irc", "xmpp")
            else msg.external_room_id
        )
        mapping = self._by_room.get(room_key)
        if mapping is None:
            return None
        norm_cid = mapping.campfire_channel_id.lower()
        if norm_cid not in self._active_channels or norm_cid in self._revoked_channels:
            return None

        if msg.external_message_id:
            dedup_key = f"ext:{msg.network}:{msg.external_room_id}:{msg.external_message_id}"
            if not self._dedup.mark_seen(dedup_key):
                return None

        if self._self_badge is None:
            if not self.client.user_id:
                raise BridgeError(
                    "Bridge bot identity not initialized; call verify_bot_and_channels"
                )
            self._self_badge = BridgeBadge(
                bot_user_id=self.client.user_id,
                username="bridge",
                display_name="Bridge",
                network=self.config.network,
                network_label=self.config.network.capitalize(),
            )

        try:
            candidate_ba = BridgedAuthor(
                external_network=msg.network,
                external_handle=msg.external_handle,
                display_name=msg.display_name,
                external_message_id=msg.external_message_id,
            )
        except ValueError as exc:
            logger.warning("Dropped invalid bridged_author from %s: %s", msg.network, exc)
            return None

        verified_ba = resolve_bridged_author(
            self._self_badge.bot_user_id,
            candidate_ba,
            active_bridges=(self._self_badge,),
            known_campfire_handles=self.config.known_campfire_handles,
            local_home_domain=self.config.local_home_domain,
        )
        if verified_ba is None:
            logger.warning(
                "Dropped spoofed/invalid external sender handle %r on %s",
                msg.external_handle,
                msg.network,
            )
            return None

        body = format_bridged_body(msg.body)
        att_descriptors: list[dict[str, Any]] = []
        if mapping.relay_attachments and msg.attachments:
            aggregate_bytes = 0
            aggregate_limit = self.config.max_attachment_bytes * 2
            for att in msg.attachments[:MAX_ATTACHMENTS_PER_MESSAGE]:
                try:
                    raw_bytes = await self.adapter.download_attachment(
                        att,
                        max_bytes=self.config.max_attachment_bytes,
                    )
                    if raw_bytes is None:
                        continue
                    if aggregate_bytes + len(raw_bytes) > aggregate_limit:
                        logger.warning(
                            "Aggregate attachment limit exceeded (%d B); skipping %r",
                            aggregate_limit,
                            att.filename,
                        )
                        continue
                    att_uuid = str(uuid4())
                    enc = await asyncio.to_thread(
                        crypto.encrypt_attachment_blob,
                        plaintext=raw_bytes,
                        channel_id=mapping.campfire_channel_id,
                        attachment_id=att_uuid,
                    )
                    upload_res = await self.client.upload_attachment(
                        mapping.campfire_channel_id,
                        enc.ciphertext,
                        attachment_id=att_uuid,
                    )
                    server_att_id = str(upload_res.get("attachment_id") or att_uuid)
                    aggregate_bytes += len(raw_bytes)
                    att_descriptors.append(
                        {
                            "attachment_id": server_att_id,
                            "filename": sanitize_attachment_filename(att.filename, fallback="file"),
                            "content_type": sanitize_content_type(att.content_type),
                            "size_bytes": len(raw_bytes),
                            "file_key_b64": crypto.b64_encode(enc.file_key),
                            "nonce_b64": crypto.b64_encode(enc.nonce),
                            "sha384": enc.sha384,
                        }
                    )
                except CampfireClientError as exc:
                    if exc.status_code == 403:
                        self._deactivate_channel(
                            mapping.campfire_channel_id, reason="http_403_upload"
                        )
                        return None
                    logger.warning("Failed to relay attachment %r: %s", att.filename, exc)
                except Exception as exc:
                    logger.warning("Failed to relay attachment %r: %s", att.filename, exc)

        if not body and not att_descriptors:
            return None

        try:
            res = await self.client.send_message(
                mapping.campfire_channel_id,
                body,
                bridged_author=verified_ba,
                attachments=att_descriptors,
            )
            sent_id = res.get("id")
            if isinstance(sent_id, str) and sent_id:
                self._dedup.mark_seen(f"cf:{sent_id.lower()}")
            return res
        except CampfireClientError as exc:
            if exc.status_code == 403:
                self._deactivate_channel(mapping.campfire_channel_id, reason="http_403_send")
                return None
            raise

    async def _resolve_sender_display(self, author_id: str) -> str:
        norm_uid = author_id.strip().lower()
        cached = self._user_names.get(norm_uid)
        if cached:
            self._user_names.move_to_end(norm_uid)
            return cached
        fallback = f"user-{norm_uid[:8]}" if norm_uid else "Campfire"
        return fallback

    def register_user_display_name(self, user_id: str, display_name: str) -> None:
        """Cache a human-readable display name for outbound Campfire -> external relays."""
        clean = sanitize_bridge_text(display_name, max_chars=64)
        if user_id and clean:
            key = user_id.strip().lower()
            self._user_names[key] = clean
            self._user_names.move_to_end(key)
            while len(self._user_names) > self._user_names_max:
                self._user_names.popitem(last=False)

    async def relay_campfire_event(self, event: Mapping[str, Any]) -> str | None:
        """Process a Campfire WS event (revocation or encrypted message relay)."""
        if self.handle_control_event(event):
            return None
        event_type = event.get("type")
        if event_type not in ("message_created", "new_message"):
            return None
        payload = event.get("payload")
        if not isinstance(payload, Mapping):
            return None
        channel_id = str(payload.get("channel_id") or "").strip()
        norm_cid = channel_id.lower()
        mapping = self._by_channel.get(norm_cid)
        if mapping is None or norm_cid not in self._active_channels:
            return None
        if norm_cid in self._revoked_channels:
            return None

        author_id = str(payload.get("author_id") or "").strip()
        if self.client.user_id and author_id.lower() == self.client.user_id.lower():
            return None

        msg_id = str(payload.get("id") or "").strip()
        if msg_id and not self._dedup.mark_seen(f"cf:{msg_id.lower()}"):
            return None

        try:
            decrypted = await self.client.decrypt_message_payload(payload)
        except CampfireClientError as exc:
            if exc.status_code == 403:
                self._deactivate_channel(channel_id, reason="http_403_decrypt")
                return None
            raise

        ext_attachments: list[ExternalAttachment] = []
        if mapping.relay_attachments and decrypted.envelope.attachments:
            aggregate_bytes = 0
            aggregate_limit = self.config.max_attachment_bytes * 2
            for meta in decrypted.envelope.attachments[:MAX_ATTACHMENTS_PER_MESSAGE]:
                att_id = meta.get("attachment_id")
                file_key_b64 = meta.get("file_key_b64")
                nonce_b64 = meta.get("nonce_b64")
                if not (
                    isinstance(att_id, str)
                    and isinstance(file_key_b64, str)
                    and isinstance(nonce_b64, str)
                ):
                    continue
                try:
                    raw_pad_v = meta.get("pad_v", 0)
                    if (
                        isinstance(raw_pad_v, bool)
                        or not isinstance(raw_pad_v, int)
                        or raw_pad_v not in (0, 1)
                    ):
                        logger.warning(
                            "Unsupported pad_v %r on attachment %s; skipping", raw_pad_v, att_id
                        )
                        continue
                    if raw_pad_v == 0:
                        max_download_bytes = (
                            self.config.max_attachment_bytes + crypto.AES256GCM_TAG_LEN
                        )
                    else:
                        max_download_bytes = (
                            crypto.select_attachment_pad_bucket(self.config.max_attachment_bytes)
                            + crypto.AES256GCM_TAG_LEN
                            + 64
                        )
                    enc_blob = await self.client.download_attachment(
                        att_id,
                        max_bytes=max_download_bytes,
                    )
                    plaintext = await asyncio.to_thread(
                        crypto.decrypt_attachment_blob,
                        ciphertext=enc_blob,
                        channel_id=channel_id,
                        attachment_id=att_id,
                        file_key=crypto.b64_decode(file_key_b64),
                        nonce=crypto.b64_decode(nonce_b64),
                        expected_sha384=meta.get("sha384")
                        if isinstance(meta.get("sha384"), str)
                        else None,
                        pad_v=raw_pad_v,
                        max_plaintext_bytes=self.config.max_attachment_bytes,
                    )
                    if len(plaintext) > self.config.max_attachment_bytes:
                        logger.warning(
                            "Decrypted attachment %s exceeds max_attachment_bytes (%d B); skipping",
                            att_id,
                            self.config.max_attachment_bytes,
                        )
                        continue
                    if aggregate_bytes + len(plaintext) > aggregate_limit:
                        logger.warning(
                            "Aggregate outbound attachment limit exceeded (%d B); skipping %s",
                            aggregate_limit,
                            att_id,
                        )
                        continue
                    aggregate_bytes += len(plaintext)
                    ext_attachments.append(
                        ExternalAttachment(
                            filename=sanitize_attachment_filename(
                                meta.get("filename")
                                if isinstance(meta.get("filename"), str)
                                else None,
                                fallback="attachment",
                            ),
                            content_type=sanitize_content_type(
                                meta.get("content_type")
                                if isinstance(meta.get("content_type"), str)
                                else None
                            ),
                            data=plaintext,
                            size_bytes=len(plaintext),
                        )
                    )
                except CampfireClientError as exc:
                    if exc.status_code == 403:
                        self._deactivate_channel(channel_id, reason="http_403_download")
                        return None
                    logger.warning("Failed to download attachment %s: %s", att_id, exc)
                except Exception as exc:
                    logger.warning("Failed to decrypt attachment %s: %s", att_id, exc)

        sender_display = await self._resolve_sender_display(author_id)
        body = format_bridged_body(decrypted.envelope.body)
        if not body and not ext_attachments:
            return None

        return await self.adapter.send_to_external(
            mapping.external_room_id,
            sender_display,
            body,
            attachments=ext_attachments,
        )

    async def run(self, *, stop_event: asyncio.Event | None = None) -> None:
        """Start adapter, verify bot/channels, and run bidirectional relay loops."""
        ev = stop_event or asyncio.Event()
        await self.verify_bot_and_channels(unwrap_ceks=True)
        await self.adapter.start()

        async def _ws_loop() -> None:
            async for frame in self.client.listen_ws(stop_event=ev):
                if ev.is_set():
                    break
                try:
                    await self.relay_campfire_event(frame)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Failed to relay Campfire event: %s", exc)
                if not self._active_channels:
                    ev.set()
                    break

        async def _safe_external_callback(m: ExternalMessage) -> None:
            try:
                await self.relay_external_to_campfire(m)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Failed to relay external message: %s", exc)

        ext_task = asyncio.create_task(
            self.adapter.listen(
                _safe_external_callback,
                stop_event=ev,
            )
        )
        ws_task = asyncio.create_task(_ws_loop())
        try:
            done, pending = await asyncio.wait(
                {ext_task, ws_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            ev.set()
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if exc is not None:
                    raise exc
        finally:
            await self.adapter.stop()
