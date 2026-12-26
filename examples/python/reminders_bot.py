"""Reference Campfire Scheduled Reminders Bot (Python, E2EE, Apache-2.0).

Supports:
- ``/remind <duration> <text>`` (bounded ``10s..30d``, max ``20`` active reminders per user)
- ``/reminders`` (lists caller's active reminders with Cancel buttons)
- Async alert delivery inside the originating E2EE channel
"""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from campfire_sdk import (
    ActionButton,
    BotCommandInvocation,
    BotContext,
    BotInteraction,
    CampfireBot,
    CampfireClient,
    CommandOption,
    Embed,
    EmbedField,
    load_or_generate_bot_keys,
)

MIN_DURATION_SECONDS = 10
MAX_DURATION_SECONDS = 30 * 24 * 3600  # 30 days
MAX_REMINDERS_PER_USER = 20
MAX_REMINDER_TEXT_LEN = 240

_DURATION_RE = re.compile(r"^(?P<amount>\d{1,7})(?P<unit>[smhd])$", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_reminder_text(text: str) -> str:
    """Strip ASCII control chars, trim whitespace, and enforce max length."""
    cleaned = _CONTROL_RE.sub(" ", text).strip()
    if not cleaned:
        raise ValueError("Reminder text cannot be empty")
    if len(cleaned) > MAX_REMINDER_TEXT_LEN:
        raise ValueError(f"Reminder text must be <= {MAX_REMINDER_TEXT_LEN} chars")
    return cleaned


def parse_duration_seconds(raw: str) -> int:
    """Parse durations like ``15s``, ``10m``, ``2h``, ``3d`` within ``10s..30d``."""
    match = _DURATION_RE.fullmatch(raw.strip())
    if not match:
        raise ValueError("Invalid duration. Use e.g. 30s, 10m, 2h, or 7d")
    amount = int(match.group("amount"))
    unit = match.group("unit").lower()
    seconds = amount * _UNIT_SECONDS[unit]
    if seconds < MIN_DURATION_SECONDS or seconds > MAX_DURATION_SECONDS:
        raise ValueError("Duration must be between 10s and 30d")
    return seconds


@dataclass(slots=True)
class ReminderEntry:
    id: str
    user_id: str
    channel_id: str
    epoch: int
    text: str
    due_at: datetime
    task: asyncio.Task[None] | None = None


class ReminderStore:
    """In-memory bounded reminder registry with clean task cancellation."""

    def __init__(self, *, max_per_user: int = MAX_REMINDERS_PER_USER) -> None:
        self.max_per_user = max_per_user
        self._items: dict[str, ReminderEntry] = {}

    def list_for_user(self, user_id: str) -> list[ReminderEntry]:
        return sorted(
            (r for r in self._items.values() if r.user_id == user_id),
            key=lambda r: r.due_at,
        )

    def create(
        self,
        *,
        user_id: str,
        channel_id: str,
        epoch: int,
        duration_seconds: int,
        text: str,
    ) -> ReminderEntry:
        clean_text = sanitize_reminder_text(text)
        if not (MIN_DURATION_SECONDS <= duration_seconds <= MAX_DURATION_SECONDS):
            raise ValueError("Duration must be between 10s and 30d")
        active_count = sum(1 for r in self._items.values() if r.user_id == user_id)
        if active_count >= self.max_per_user:
            raise ValueError(f"Maximum {self.max_per_user} active reminders reached")
        rid = str(uuid4())
        entry = ReminderEntry(
            id=rid,
            user_id=user_id,
            channel_id=channel_id,
            epoch=epoch,
            text=clean_text,
            due_at=datetime.now(UTC) + timedelta(seconds=duration_seconds),
        )
        self._items[rid] = entry
        return entry

    def cancel(self, reminder_id: str, *, user_id: str) -> bool:
        entry = self._items.get(reminder_id)
        if entry is None or entry.user_id != user_id:
            return False
        self._items.pop(reminder_id, None)
        if entry.task is not None and not entry.task.done():
            entry.task.cancel()
        return True

    def pop_due(self, reminder_id: str) -> ReminderEntry | None:
        return self._items.pop(reminder_id, None)


def build_reminder_embed(entry: ReminderEntry, *, fired: bool = False) -> Embed:
    due_str = entry.due_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    if fired:
        return Embed(
            title="⏰ Reminder Due!",
            description=entry.text,
            color="#ef4444",
            fields=(EmbedField(name="ID", value=entry.id, inline=True),),
            footer="Campfire Reminders (E2EE)",
        )
    return Embed(
        title="⏰ Reminder Scheduled",
        description=entry.text,
        color="#3b82f6",
        fields=(
            EmbedField(name="ID", value=entry.id, inline=True),
            EmbedField(name="Due (UTC)", value=due_str, inline=True),
        ),
        footer="Campfire Reminders (E2EE)",
        buttons=(
            ActionButton(
                custom_id=f"cancel_reminder:{entry.id}",
                label="Cancel",
                style="danger",
            ),
        ),
    )


def register(bot: CampfireBot, *, store: ReminderStore | None = None) -> ReminderStore:
    active_store = store or ReminderStore()

    async def _deliver(ctx: BotContext, entry_id: str, delay_seconds: float) -> None:
        try:
            await asyncio.sleep(delay_seconds)
        except asyncio.CancelledError:
            return
        entry = active_store.pop_due(entry_id)
        if entry is not None:
            await ctx.reply(build_reminder_embed(entry, fired=True), use_latest_epoch=True)

    @bot.command(
        "remind",
        "Schedule an E2EE reminder (10s..30d, max 20/user)",
        options=(
            CommandOption(name="duration", description="e.g. 30s, 10m, 2h, 3d", required=True),
            CommandOption(name="text", description="Reminder message (<= 240 chars)", required=True),
        ),
    )
    async def cmd_remind(ctx: BotContext, inv: BotCommandInvocation) -> None:
        dur_raw = str(inv.args.get("duration", "")).strip()
        text_raw = str(inv.args.get("text", "")).strip()
        if not dur_raw and inv.raw_args:
            parts = inv.raw_args.split(None, 1)
            dur_raw = parts[0]
            text_raw = parts[1] if len(parts) > 1 else ""
        try:
            seconds = parse_duration_seconds(dur_raw)
            entry = active_store.create(
                user_id=inv.author_id,
                channel_id=ctx.channel_id,
                epoch=ctx.epoch,
                duration_seconds=seconds,
                text=text_raw,
            )
        except ValueError as exc:
            await ctx.reply(f"Cannot schedule reminder: {exc}", quote=True)
            return

        entry.task = asyncio.create_task(_deliver(ctx, entry.id, float(seconds)))
        await ctx.reply(build_reminder_embed(entry), quote=True)

    @bot.command("reminders", "List your active E2EE reminders")
    async def cmd_reminders(ctx: BotContext, inv: BotCommandInvocation) -> None:
        items = active_store.list_for_user(inv.author_id)
        if not items:
            await ctx.reply("You have no active reminders.", quote=True)
            return
        fields = tuple(
            EmbedField(
                name=f"{r.id} · {r.due_at.strftime('%Y-%m-%d %H:%M UTC')}",
                value=r.text,
                inline=False,
            )
            for r in items
        )
        await ctx.reply(
            Embed(
                title=f"Active Reminders ({len(items)}/{active_store.max_per_user})",
                color="#3b82f6",
                fields=fields,
            ),
            quote=True,
        )

    @bot.on_interaction("cancel_reminder:")
    async def on_cancel(ctx: BotContext, interaction: BotInteraction) -> None:
        rid = interaction.custom_id.removeprefix("cancel_reminder:")
        if active_store.cancel(rid, user_id=interaction.user_id):
            await ctx.reply(f"Cancelled reminder `{rid}`.")
        else:
            await ctx.reply(f"Reminder `{rid}` not found or owned by another user.")

    return active_store


async def _main() -> None:
    server = os.environ["CAMPFIRE_SERVER_URL"]
    token = os.environ["CAMPFIRE_TOKEN"]
    key_file = os.environ.get("CAMPFIRE_KEY_FILE", "./bot_keys.json")
    env_device_id = os.environ.get("CAMPFIRE_DEVICE_ID") or None
    keys = load_or_generate_bot_keys(key_file, device_id=env_device_id)
    async with CampfireClient(
        server,
        bot_token=token,
        device_id=keys.device_id,
        sig_keypair=keys.sig_keypair,
        kem_keypair=keys.kem_keypair,
    ) as client:
        await client.get_me()
        await client.ensure_bot_device_registered(device_id=keys.device_id)
        bot = CampfireBot(client)
        register(bot)
        await bot.run()


if __name__ == "__main__":
    asyncio.run(_main())
