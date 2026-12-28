"""CampfireBot framework — E2EE slash commands, embeds, buttons, and auto-reconnect."""

from __future__ import annotations

import asyncio
import logging
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx

from campfire_sdk import crypto
from campfire_sdk.client import CampfireClient, MissingChannelKeyError
from campfire_sdk.models import (
    TOY_IDS,
    BotCommandInvocation,
    BotInteraction,
    CommandOption,
    CommandSpec,
    DecryptedMessage,
    Embed,
    MessageEnvelope,
    ToyEvent,
)

logger = logging.getLogger("campfire_sdk.bot")

CommandHandler = Callable[["BotContext", BotCommandInvocation], Awaitable[None]]
MessageHandler = Callable[["BotContext", DecryptedMessage], Awaitable[None]]
InteractionHandler = Callable[["BotContext", BotInteraction], Awaitable[None]]
ToyEventHandler = Callable[["BotContext", DecryptedMessage, ToyEvent], Awaitable[None]]
MigrationHandler = Callable[[dict[str, Any]], Awaitable[None]]


@dataclass(slots=True)
class BotContext:
    """Execution context passed to command, message, and interaction handlers."""

    client: CampfireClient
    channel_id: str
    epoch: int = 1
    reply_to_id: str | None = None

    async def reply(
        self,
        content: str | Embed | MessageEnvelope,
        *,
        quote: bool = False,
        epoch: int | None = None,
        use_latest_epoch: bool = False,
    ) -> dict[str, Any]:
        target_epoch = None if use_latest_epoch else (epoch if epoch is not None else self.epoch)
        return await self.client.send_message(
            self.channel_id,
            content,
            epoch=target_epoch,
            reply_to_id=self.reply_to_id if quote else None,
        )

    async def send_toy_event(
        self,
        toy_event: ToyEvent,
        *,
        quote: bool = False,
        epoch: int | None = None,
        use_latest_epoch: bool = False,
    ) -> dict[str, Any]:
        target_epoch = None if use_latest_epoch else (epoch if epoch is not None else self.epoch)
        return await self.client.send_toy_event(
            self.channel_id,
            toy_event,
            epoch=target_epoch,
            reply_to_id=self.reply_to_id if quote else None,
        )

    async def edit(
        self,
        message_id: str,
        content: str | Embed | MessageEnvelope,
    ) -> dict[str, Any]:
        return await self.client.edit_message(
            self.channel_id,
            message_id,
            content,
            epoch=self.epoch,
        )


def parse_slash_text(text: str) -> tuple[str, str] | None:
    """Parse ``/cmd arg1 arg2`` into ``(cmd, raw_args)`` or return ``None``."""
    stripped = text.strip()
    if not stripped.startswith("/") or len(stripped) < 2:
        return None
    parts = stripped[1:].split(None, 1)
    cmd = parts[0].lower()
    raw_args = parts[1].strip() if len(parts) > 1 else ""
    return cmd, raw_args


def _strip_leading_command(cmd: str, text: str) -> str:
    parsed = parse_slash_text(text)
    if parsed is not None and parsed[0] == cmd.lower():
        return parsed[1]
    return text.strip()


def _extract_command_args(cmd: str, env: MessageEnvelope) -> tuple[dict[str, Any], str]:
    """Normalize canonical string ``args`` or legacy dict ``args`` and strip leading ``/cmd``."""
    args_dict: dict[str, Any] = {}
    raw_args = ""
    if isinstance(env.args, str):
        raw_args = env.args.strip()
    elif isinstance(env.args, dict):
        args_dict = dict(env.args)
        if isinstance(args_dict.get("raw"), str):
            raw_args = args_dict["raw"].strip()

    if not raw_args and env.body:
        parsed_body = parse_slash_text(env.body)
        if parsed_body is not None and parsed_body[0] == cmd.lower():
            raw_args = parsed_body[1]
    if not raw_args and isinstance(env.raw.get("raw"), str):
        parsed_raw = parse_slash_text(env.raw["raw"])
        if parsed_raw is not None and parsed_raw[0] == cmd.lower():
            raw_args = parsed_raw[1]
    if raw_args:
        raw_args = _strip_leading_command(cmd, raw_args)
    return args_dict, raw_args


class CampfireBot:
    """Decorator-driven E2EE bot runner built on top of ``CampfireClient``."""

    def __init__(
        self,
        client: CampfireClient,
        *,
        auto_sync_commands: bool = True,
        min_reconnect_delay: float = 1.0,
        max_reconnect_delay: float = 30.0,
    ) -> None:
        self.client = client
        self.auto_sync_commands = auto_sync_commands
        self.min_reconnect_delay = min_reconnect_delay
        self.max_reconnect_delay = max_reconnect_delay
        self._commands: dict[str, tuple[CommandSpec, CommandHandler]] = {}
        self._message_handlers: list[MessageHandler] = []
        self._interaction_handlers: list[tuple[str, InteractionHandler]] = []
        self._toy_event_handlers: list[tuple[str | None, ToyEventHandler]] = []
        self._migration_handlers: list[MigrationHandler] = []
        self._stop_event = asyncio.Event()

    @property
    def command_specs(self) -> list[CommandSpec]:
        return [spec for spec, _ in self._commands.values()]

    def command(
        self,
        name: str,
        description: str,
        *,
        options: tuple[CommandOption, ...] | list[CommandOption] = (),
    ) -> Callable[[CommandHandler], CommandHandler]:
        """Register a slash command handler."""
        spec = CommandSpec(name=name.lower(), description=description, options=tuple(options))

        def decorator(fn: CommandHandler) -> CommandHandler:
            self._commands[spec.name] = (spec, fn)
            return fn

        return decorator

    def on_message(self, fn: MessageHandler) -> MessageHandler:
        """Register a handler for decrypted non-self channel messages."""
        self._message_handlers.append(fn)
        return fn

    def on_interaction(
        self, custom_id_prefix: str = ""
    ) -> Callable[[InteractionHandler], InteractionHandler]:
        """Register a handler for button/interactive clicks matching ``custom_id_prefix``."""

        def decorator(fn: InteractionHandler) -> InteractionHandler:
            self._interaction_handlers.append((custom_id_prefix, fn))
            return fn

        return decorator

    def on_toy_event(
        self, toy_id: str | None = None
    ) -> Callable[[ToyEventHandler], ToyEventHandler]:
        """Register a handler for verified E2EE ``kind='toy_event'`` messages."""
        if toy_id is not None and toy_id not in TOY_IDS:
            raise ValueError(f"Unknown toy_id: {toy_id!r}; expected one of {sorted(TOY_IDS)}")

        def decorator(fn: ToyEventHandler) -> ToyEventHandler:
            self._toy_event_handlers.append((toy_id, fn))
            return fn

        return decorator

    def on_migration(self, fn: MigrationHandler) -> MigrationHandler:
        """Register a handler notified after a verified M-of-N domain migration."""
        self._migration_handlers.append(fn)
        return fn

    def stop(self) -> None:
        self._stop_event.set()

    async def sync_commands(self) -> bool:
        """Push registered slash commands to ``PUT /api/v1/bots/me/commands``."""
        if not self._commands:
            return True
        try:
            await self.client.register_bot_commands(self.command_specs)
            return True
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                logger.warning(
                    "Server does not expose PUT /api/v1/bots/me/commands yet; "
                    "continuing with E2EE /command message dispatch"
                )
                return False
            raise

    async def handle_event(self, event: dict[str, Any]) -> None:
        """Dispatch a single decoded WebSocket event frame."""
        self.client.handle_ws_cache_event(event)
        event_type = event.get("type")
        payload = event.get("payload")
        if not isinstance(payload, dict):
            return

        if event_type == "message_created":
            await self._handle_message_created(payload)
        elif event_type == "bot_command":
            await self._handle_bot_command(payload)
        elif event_type == "bot_interaction":
            await self._handle_bot_interaction(payload)
        elif event_type in ("cek_envelope_available", "cek_envelope_created"):
            channel_id = payload.get("channel_id")
            if isinstance(channel_id, str):
                latest = self.client.get_latest_channel_cek(channel_id)
                since_epoch = (latest[0] + 1) if latest is not None else 1
                await self.client.fetch_and_unwrap_envelopes(channel_id, since_epoch=since_epoch)
        elif event_type == "treekem_commit":
            channel_id = payload.get("channel_id")
            if isinstance(channel_id, str):
                raw_epoch = payload.get("epoch")
                since_epoch = (
                    int(raw_epoch) if isinstance(raw_epoch, int) and raw_epoch >= 1 else None
                )
                try:
                    await self.client.sync_channel_treekem(channel_id, since_epoch=since_epoch)
                except Exception as exc:
                    logger.warning(
                        "Failed to apply treekem_commit for %s: %s",
                        channel_id,
                        type(exc).__name__,
                    )
        elif event_type == "community_migration_announced":
            try:
                verified = self.client.verify_and_apply_domain_migration(payload)
            except crypto.CampfireCryptoError as exc:
                logger.warning("Rejected unverified community_migration_announced: %s", exc)
                return
            for handler in self._migration_handlers:
                await handler(verified)

    async def _handle_message_created(self, payload: dict[str, Any]) -> None:
        author_id = str(payload.get("author_id", ""))
        if self.client.user_id and author_id == self.client.user_id:
            return
        try:
            msg = await self.client.decrypt_message_payload(payload)
        except MissingChannelKeyError:
            logger.debug("Skipping message in channel without cached CEK")
            return
        except crypto.CampfireCryptoError:
            logger.warning(
                "Dropping message %s from device %s: invalid or unverified hybrid signature",
                payload.get("id"),
                payload.get("sender_device_id"),
            )
            return
        if msg.signature_valid is not True:
            logger.warning(
                "Dropping message %s from device %s: invalid or unverified hybrid signature",
                msg.id,
                msg.sender_device_id,
            )
            return
        ctx = BotContext(
            client=self.client,
            channel_id=msg.channel_id,
            epoch=msg.epoch,
            reply_to_id=msg.id,
        )

        # Interactive button click reply envelope (kind == "interactive")
        if msg.envelope.kind == "interactive":
            raw_interaction = msg.envelope.interaction or msg.envelope.raw.get("interaction")
            if isinstance(raw_interaction, dict):
                action_id = str(
                    raw_interaction.get("action_id")
                    or raw_interaction.get("component_id")
                    or raw_interaction.get("custom_id")
                    or ""
                )
                if action_id:
                    target_msg = (
                        raw_interaction.get("target_message_id")
                        or raw_interaction.get("source_message_id")
                        or msg.reply_to_id
                    )
                    interaction = BotInteraction(
                        interaction_id=str(raw_interaction.get("interaction_id") or msg.id),
                        custom_id=action_id,
                        channel_id=msg.channel_id,
                        user_id=msg.author_id,
                        message_id=str(target_msg) if target_msg else None,
                        epoch=msg.epoch,
                        data=dict(raw_interaction),
                    )
                    for prefix, handler in self._interaction_handlers:
                        if not prefix or action_id.startswith(prefix):
                            await handler(ctx, interaction)
                    return

        # Verified room toy event envelope (kind == "toy_event")
        if msg.envelope.kind == "toy_event" and msg.envelope.toy is not None:
            matched = False
            for target_toy_id, handler in self._toy_event_handlers:
                if target_toy_id is None or target_toy_id == msg.envelope.toy.toy_id:
                    matched = True
                    await handler(ctx, msg, msg.envelope.toy)
            if matched:
                return

        # Structured command envelope
        if msg.envelope.kind == "command" and msg.envelope.command:
            entry = self._commands.get(msg.envelope.command.lower())
            if entry is not None:
                args_dict, raw_args = _extract_command_args(entry[0].name, msg.envelope)
                inv = BotCommandInvocation(
                    command=entry[0].name,
                    channel_id=msg.channel_id,
                    author_id=msg.author_id,
                    args=args_dict,
                    raw_args=raw_args,
                    message_id=msg.id,
                    epoch=msg.epoch,
                )
                await entry[1](ctx, inv)
                return

        # Text-based /command fallback
        parsed = parse_slash_text(msg.envelope.body)
        if parsed is not None:
            cmd, raw_args = parsed
            entry = self._commands.get(cmd)
            if entry is not None:
                inv = BotCommandInvocation(
                    command=entry[0].name,
                    channel_id=msg.channel_id,
                    author_id=msg.author_id,
                    args={},
                    raw_args=raw_args,
                    message_id=msg.id,
                    epoch=msg.epoch,
                )
                await entry[1](ctx, inv)
                return

        for handler in self._message_handlers:
            await handler(ctx, msg)

    async def _handle_bot_command(self, payload: dict[str, Any]) -> None:
        cmd_name = str(payload.get("command", "")).lower()
        entry = self._commands.get(cmd_name)
        if entry is None:
            return
        channel_id = str(payload["channel_id"])
        epoch = int(payload.get("epoch", 1))
        args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
        inv = BotCommandInvocation(
            command=cmd_name,
            channel_id=channel_id,
            author_id=str(payload.get("user_id", "")),
            args=dict(args),
            raw_args=str(payload.get("raw_args", "")),
            message_id=str(payload["message_id"]) if payload.get("message_id") else None,
            epoch=epoch,
            interaction_id=(
                str(payload["interaction_id"]) if payload.get("interaction_id") else None
            ),
        )
        ctx = BotContext(
            client=self.client,
            channel_id=channel_id,
            epoch=epoch,
            reply_to_id=inv.message_id,
        )
        await entry[1](ctx, inv)

    async def _handle_bot_interaction(self, payload: dict[str, Any]) -> None:
        custom_id = str(payload.get("custom_id", ""))
        channel_id = str(payload["channel_id"])
        epoch = int(payload.get("epoch", 1))
        interaction = BotInteraction(
            interaction_id=str(payload.get("interaction_id", "")),
            custom_id=custom_id,
            channel_id=channel_id,
            user_id=str(payload.get("user_id", "")),
            message_id=str(payload["message_id"]) if payload.get("message_id") else None,
            epoch=epoch,
            data=dict(payload.get("data", {})) if isinstance(payload.get("data"), dict) else {},
        )
        ctx = BotContext(
            client=self.client,
            channel_id=channel_id,
            epoch=epoch,
            reply_to_id=interaction.message_id,
        )
        for prefix, handler in self._interaction_handlers:
            if not prefix or custom_id.startswith(prefix):
                await handler(ctx, interaction)

    async def run(self, *, ws_url: str | None = None) -> None:
        """Connect, sync commands, unwrap CEKs, and dispatch events with auto-reconnect."""
        if self.auto_sync_commands:
            await self.sync_commands()

        delay = self.min_reconnect_delay
        while not self._stop_event.is_set():
            try:
                async for event in self.client.listen_ws(
                    ws_url=ws_url, stop_event=self._stop_event
                ):
                    if event.get("type") == "auth_ok":
                        delay = self.min_reconnect_delay
                        continue
                    await self.handle_event(event)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                logger.warning(
                    "Bot WebSocket disconnected (%s); reconnecting in %.1fs",
                    type(exc).__name__,
                    delay,
                )
                jitter = random.uniform(0.0, delay * 0.2)
                await asyncio.sleep(delay + jitter)
                delay = min(self.max_reconnect_delay, delay * 2.0)
