"""Reference Campfire Tabletop Dice Roller Bot (Python, E2EE, Apache-2.0).

Supports:
- ``/roll <NdM[khK][+/-B]>`` (e.g. ``/roll 4d6kh3+2``, ``/roll d20``, ``/roll 2d10-1``)
- Strict bounds: ``1..100`` dice, ``2..1000`` sides, keep-highest ``1..N``, modifier ``-10000..10000``
- ZERO ``eval()`` — strict regex parser + CSPRNG (``secrets.randbelow``)
- Replies with an E2EE ``Embed`` and a ``"Roll Again"`` button
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
from dataclasses import dataclass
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
    ToyEvent,
    load_or_generate_bot_keys,
)

MAX_DICE = 100
MAX_SIDES = 1000
MAX_MODIFIER = 10_000

_DICE_RE = re.compile(
    r"^\s*(?P<count>\d{1,3})?d(?P<sides>\d{1,4})(?:kh(?P<keep>\d{1,3}))?(?P<mod>[+-]\d{1,5})?\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class DiceSpec:
    count: int
    sides: int
    keep_highest: int | None
    modifier: int

    @property
    def canonical(self) -> str:
        kh = f"kh{self.keep_highest}" if self.keep_highest is not None else ""
        mod = f"{self.modifier:+d}" if self.modifier else ""
        return f"{self.count}d{self.sides}{kh}{mod}"


@dataclass(frozen=True, slots=True)
class DiceResult:
    spec: DiceSpec
    rolls: tuple[int, ...]
    kept: tuple[int, ...]
    total: int


def parse_dice_expression(expr: str) -> DiceSpec:
    """Strictly parse a dice expression without ``eval()``."""
    match = _DICE_RE.fullmatch(expr)
    if not match:
        raise ValueError("Invalid dice syntax. Example: 4d6kh3+2 or d20")
    count = int(match.group("count")) if match.group("count") else 1
    sides = int(match.group("sides"))
    keep_raw = match.group("keep")
    keep = int(keep_raw) if keep_raw is not None else None
    mod_raw = match.group("mod")
    modifier = int(mod_raw) if mod_raw is not None else 0

    if not (1 <= count <= MAX_DICE):
        raise ValueError(f"Dice count must be 1..{MAX_DICE}")
    if not (2 <= sides <= MAX_SIDES):
        raise ValueError(f"Die sides must be 2..{MAX_SIDES}")
    if keep is not None and not (1 <= keep <= count):
        raise ValueError(f"Keep-highest must be 1..{count}")
    if not (-MAX_MODIFIER <= modifier <= MAX_MODIFIER):
        raise ValueError(f"Modifier must be -{MAX_MODIFIER}..+{MAX_MODIFIER}")
    return DiceSpec(count=count, sides=sides, keep_highest=keep, modifier=modifier)


def roll_dice(expr: str) -> DiceResult:
    """Roll dice using ``secrets.randbelow`` (CSPRNG)."""
    spec = parse_dice_expression(expr)
    rolls = tuple(secrets.randbelow(spec.sides) + 1 for _ in range(spec.count))
    if spec.keep_highest is not None:
        kept = tuple(sorted(rolls, reverse=True)[: spec.keep_highest])
    else:
        kept = rolls
    total = sum(kept) + spec.modifier
    return DiceResult(spec=spec, rolls=rolls, kept=kept, total=total)


def build_roll_embed(result: DiceResult) -> Embed:
    rolls_text = ", ".join(str(r) for r in result.rolls)
    if len(rolls_text) > 512:
        rolls_text = rolls_text[:509] + "..."
    fields = [
        EmbedField(name="Expression", value=result.spec.canonical, inline=True),
        EmbedField(name="Total", value=f"**{result.total}**", inline=True),
        EmbedField(name="Rolls", value=f"[{rolls_text}]", inline=False),
    ]
    if result.spec.keep_highest is not None:
        fields.append(
            EmbedField(
                name=f"Kept Highest ({result.spec.keep_highest})",
                value=f"[{', '.join(str(r) for r in result.kept)}]",
                inline=False,
            )
        )
    return Embed(
        title=f"🎲 Rolled {result.total}",
        description=f"`{result.spec.canonical}`",
        color="#f59e0b",
        fields=tuple(fields),
        footer="Campfire Dice Roller (E2EE)",
        buttons=(
            ActionButton(
                custom_id=f"roll_again:{result.spec.canonical}",
                label="Roll Again",
                style="accent",
            ),
        ),
    )


def build_roll_toy_event(result: DiceResult) -> ToyEvent:
    """Build a canonical ``dice_tray`` ``ToyEvent`` for a completed dice roll."""
    return ToyEvent(
        toy_id="dice_tray",
        action="roll",
        data={
            "roll_id": str(uuid4()),
            "notation": result.spec.canonical,
            "results": list(result.rolls),
            "modifier": result.spec.modifier,
            "total": result.total,
        },
        summary_body=f"Rolled {result.spec.canonical} = {result.total}",
    )


def register(bot: CampfireBot, *, emit_tray: bool = False) -> None:
    @bot.command(
        "roll",
        "Roll tabletop dice (NdM[khK][+/-B], e.g. 4d6kh3+2)",
        options=(
            CommandOption(
                name="expression",
                description="Dice expression (1..100 dice, 2..1000 sides)",
                type="string",
                required=True,
            ),
        ),
    )
    async def cmd_roll(ctx: BotContext, inv: BotCommandInvocation) -> None:
        expr = str(inv.args.get("expression") or inv.raw_args or "1d20")
        try:
            result = roll_dice(expr)
        except ValueError as exc:
            await ctx.reply(f"Invalid roll: {exc}", quote=True)
            return
        await ctx.reply(build_roll_embed(result), quote=True)
        if emit_tray:
            await ctx.send_toy_event(build_roll_toy_event(result))

    @bot.on_interaction("roll_again:")
    async def on_roll_again(ctx: BotContext, interaction: BotInteraction) -> None:
        expr = interaction.custom_id.removeprefix("roll_again:")
        try:
            result = roll_dice(expr)
        except ValueError:
            await ctx.reply("Invalid roll expression on button.")
            return
        await ctx.reply(build_roll_embed(result))
        if emit_tray:
            await ctx.send_toy_event(build_roll_toy_event(result))


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Campfire Tabletop Dice Roller Bot")
    parser.add_argument(
        "--tray",
        action="store_true",
        help="Also emit an E2EE dice_tray toy_event after each roll",
    )
    args = parser.parse_args()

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
        register(bot, emit_tray=args.tray)
        await bot.run()


if __name__ == "__main__":
    import asyncio

    asyncio.run(_main())
