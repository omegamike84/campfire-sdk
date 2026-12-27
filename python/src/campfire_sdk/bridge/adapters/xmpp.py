"""XMPP MUC (XEP-0045) & External Component (XEP-0114) bridge adapter."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
import ssl
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from uuid import uuid4
from xml.sax.saxutils import quoteattr

from campfire_sdk.bridge.base import (
    DEFAULT_MAX_ATTACHMENT_BYTES,
    BridgeAdapter,
    BridgeError,
    MessageCallback,
    format_bridged_body,
    sanitize_bridge_text,
)
from campfire_sdk.bridge.types import ExternalAttachment, ExternalMessage
from campfire_sdk.models import BridgeNetwork

MAX_XML_STANZA_BYTES = 256 * 1024  # 256 KiB
_FORBIDDEN_XML_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_OOB_NS = "jabber:x:oob"
_XMPP_JID_RE = re.compile(r"^[^@\s]+@[^@\s/]+(?:/[^\s]+)?$")


def parse_xml_stanza(raw_xml: str | bytes) -> ET.Element:
    """Safely parse a single XMPP XML stanza, rejecting DTD/XXE declarations."""
    if isinstance(raw_xml, bytes):
        if len(raw_xml) > MAX_XML_STANZA_BYTES:
            raise BridgeError(f"XMPP stanza exceeds {MAX_XML_STANZA_BYTES} bytes")
        text = raw_xml.decode("utf-8", errors="strict")
    else:
        encoded_len = len(raw_xml.encode("utf-8"))
        if encoded_len > MAX_XML_STANZA_BYTES:
            raise BridgeError(f"XMPP stanza exceeds {MAX_XML_STANZA_BYTES} bytes")
        text = raw_xml

    if "\x00" in text:
        raise BridgeError("XMPP stanza contains NUL byte")
    if _FORBIDDEN_XML_DECL_RE.search(text):
        raise BridgeError("Rejected XMPP stanza containing forbidden <!DOCTYPE or <!ENTITY")

    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise BridgeError(f"Malformed XMPP XML stanza: {exc}") from exc


def build_component_handshake(stream_id: str, secret: str) -> str:
    """Compute XEP-0114 external component handshake stanza."""
    digest = hashlib.sha1(f"{stream_id}{secret}".encode()).hexdigest()  # noqa: S324
    return f"<handshake>{digest}</handshake>"


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


class XmppBridgeAdapter(BridgeAdapter):
    """Bridges Campfire channels to XMPP MUC rooms (XEP-0045 / XEP-0114)."""

    network: BridgeNetwork = "xmpp"

    def __init__(
        self,
        host: str,
        port: int = 5222,
        *,
        component_jid: str | None = None,
        nick: str = "campfire-bridge",
        secret: str | None = None,
        room_jids: Sequence[str] = (),
        use_tls: bool = True,
        dedup_max_size: int = 2048,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        allow_private_attachment_urls: bool = False,
    ) -> None:
        super().__init__(
            dedup_max_size=dedup_max_size,
            max_attachment_bytes=max_attachment_bytes,
            allow_private_attachment_urls=allow_private_attachment_urls,
        )
        if not host or not host.strip():
            raise BridgeError("XMPP host must be non-empty")
        if not (1 <= int(port) <= 65535):
            raise BridgeError(f"Invalid XMPP port: {port}")
        self.host = host.strip()
        self.port = int(port)
        self.component_jid = component_jid.strip() if component_jid else None
        self.nick = sanitize_bridge_text(nick, max_chars=64) or "campfire-bridge"
        self._secret = secret
        self._room_jids = {r.strip().lower() for r in room_jids if r.strip()}
        self.use_tls = bool(use_tls)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    async def start(self) -> None:
        ssl_ctx = ssl.create_default_context() if self.use_tls else None
        self._reader, self._writer = await asyncio.open_connection(
            self.host,
            self.port,
            ssl=ssl_ctx,
            limit=MAX_XML_STANZA_BYTES,
        )
        if self.component_jid:
            clean_comp = sanitize_bridge_text(self.component_jid, max_chars=128)
            stream_open = (
                "<?xml version='1.0'?>"
                "<stream:stream xmlns='jabber:component:accept' "
                "xmlns:stream='http://etherx.jabber.org/streams' "
                f"to={quoteattr(clean_comp)}>"
            )
            self._writer.write(stream_open.encode("utf-8"))
            await self._writer.drain()

    async def stop(self) -> None:
        if self._writer is not None:
            self._writer.close()
            with contextlib.suppress(OSError):
                await self._writer.wait_closed()
            self._writer = None
        self._reader = None

    def parse_muc_message_stanza(self, raw_xml: str | bytes) -> ExternalMessage | None:
        """Parse an XMPP MUC ``<message type='groupchat'>`` stanza safely."""
        root = parse_xml_stanza(raw_xml)
        if _local_tag(root.tag) != "message":
            return None
        stanza_type = (root.attrib.get("type") or "").lower()
        if stanza_type not in ("groupchat", "chat", ""):
            return None

        # Ignore duplicate/echoed stanza ids for this room.
        from_attr = (root.attrib.get("from") or "").strip()
        if not from_attr:
            return None
        bare_room, _, resource = from_attr.partition("/")
        if self._room_jids and bare_room.lower() not in self._room_jids:
            return None

        if self.component_jid and from_attr.lower() == self.component_jid.lower():
            return None
        if resource and resource.lower() == self.nick.lower():
            return None

        stanza_id = (root.attrib.get("id") or "").strip() or None
        dedup_key = f"xmpp:id:{bare_room.lower()}:{stanza_id}"
        if stanza_id and not self.deduplicator.mark_seen(dedup_key):
            return None

        body_text = ""
        attachments: list[ExternalAttachment] = []
        for child in root:
            local = _local_tag(child.tag)
            if local == "body" and child.text:
                body_text = child.text
            elif local == "x" and (
                child.tag == f"{{{_OOB_NS}}}x" or child.attrib.get("xmlns") == _OOB_NS
            ):
                url_text = ""
                desc_text = ""
                for sub in child:
                    sub_local = _local_tag(sub.tag)
                    if sub_local == "url" and sub.text:
                        url_text = sub.text.strip()
                    elif sub_local == "desc" and sub.text:
                        desc_text = sub.text.strip()
                if url_text:
                    filename = sanitize_bridge_text(
                        desc_text or url_text.rsplit("/", 1)[-1] or "attachment",
                        max_chars=128,
                    )
                    attachments.append(
                        ExternalAttachment(
                            filename=filename or "attachment",
                            url=url_text,
                        )
                    )

        if not body_text.strip() and not attachments:
            return None

        handle = sanitize_bridge_text(from_attr, max_chars=128)
        if not _XMPP_JID_RE.fullmatch(handle):
            return None
        display = sanitize_bridge_text(resource or bare_room.split("@", 1)[0], max_chars=64)
        return ExternalMessage(
            network="xmpp",
            external_room_id=bare_room,
            external_handle=handle,
            display_name=display or "XMPP User",
            body=body_text,
            external_message_id=stanza_id,
            attachments=tuple(attachments),
            is_bot_echo=False,
        )

    def build_muc_message_stanza(
        self,
        room_jid: str,
        sender_display: str,
        body: str,
        *,
        stanza_id: str | None = None,
        from_jid: str | None = None,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str:
        """Build a properly escaped XMPP MUC ``<message type='groupchat'>`` stanza."""
        clean_room = sanitize_bridge_text(room_jid, max_chars=128)
        if not clean_room:
            raise BridgeError("XMPP room_jid must be non-empty")
        clean_sender = sanitize_bridge_text(sender_display, max_chars=64) or "Campfire"
        clean_body = format_bridged_body(body)
        sid = sanitize_bridge_text(stanza_id or str(uuid4()), max_chars=128)

        attrib: dict[str, str] = {
            "to": clean_room,
            "type": "groupchat",
            "id": sid,
        }
        sender_from = from_jid or self.component_jid
        if sender_from:
            attrib["from"] = sanitize_bridge_text(sender_from, max_chars=128)

        msg = ET.Element("message", attrib=attrib)
        if clean_body:
            body_el = ET.SubElement(msg, "body")
            body_el.text = f"<{clean_sender}> {clean_body}"
        for att in attachments:
            if att.url:
                x_el = ET.SubElement(msg, "x", attrib={"xmlns": _OOB_NS})
                url_el = ET.SubElement(x_el, "url")
                url_el.text = att.url.strip()
                desc_el = ET.SubElement(x_el, "desc")
                desc_el.text = sanitize_bridge_text(att.filename, max_chars=128)
        return ET.tostring(msg, encoding="unicode")

    async def listen(
        self,
        on_message: MessageCallback,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        if self._reader is None:
            raise BridgeError("XMPP connection is not started")
        buffer = ""
        while stop_event is None or not stop_event.is_set():
            chunk = await self._reader.read(4096)
            if not chunk:
                break
            buffer += chunk.decode("utf-8", errors="replace")
            if len(buffer) > MAX_XML_STANZA_BYTES * 2:
                raise BridgeError("XMPP stanza buffer overflow")
            while "</message>" in buffer:
                end_idx = buffer.index("</message>") + len("</message>")
                start_idx = buffer.find("<message")
                if start_idx == -1 or start_idx > end_idx:
                    buffer = buffer[end_idx:]
                    continue
                stanza_xml = buffer[start_idx:end_idx]
                buffer = buffer[end_idx:]
                msg = self.parse_muc_message_stanza(stanza_xml)
                if msg is not None:
                    await on_message(msg)

    async def send_to_external(
        self,
        room_id: str,
        sender_display: str,
        body: str,
        *,
        attachments: Sequence[ExternalAttachment] = (),
    ) -> str | None:
        if self._writer is None:
            raise BridgeError("XMPP connection is not started")
        stanza_id = str(uuid4())
        stanza = self.build_muc_message_stanza(
            room_id,
            sender_display,
            body,
            stanza_id=stanza_id,
            attachments=attachments,
        )
        self._writer.write(stanza.encode("utf-8"))
        await self._writer.drain()
        return stanza_id
