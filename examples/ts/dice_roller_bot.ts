/**
 * Reference Campfire Tabletop Dice Roller Bot (TypeScript, E2EE, Apache-2.0).
 *
 * - `/roll <NdM[khK][+/-B]>` (strict bounds: 1..100 dice, 2..1000 sides, no `eval()`)
 * - CSPRNG via `node:crypto.randomInt`
 * - Replies with an E2EE Embed + "Roll Again" button
 */

import { randomInt, randomUUID } from "node:crypto";
import {
  CampfireBot,
  CampfireClient,
  loadOrGenerateBotKeys,
  type Embed,
  type ToyEvent,
} from "../../ts/src/index.ts";

export const MAX_DICE = 100;
export const MAX_SIDES = 1000;
export const MAX_MODIFIER = 10_000;

const DICE_RE = /^\s*(\d{1,3})?d(\d{1,4})(?:kh(\d{1,3}))?([+-]\d{1,5})?\s*$/i;

export interface DiceSpec {
  count: number;
  sides: number;
  keepHighest: number | null;
  modifier: number;
  canonical: string;
}

export interface DiceResult {
  spec: DiceSpec;
  rolls: number[];
  kept: number[];
  total: number;
}

export function parseDiceExpression(expr: string): DiceSpec {
  const m = DICE_RE.exec(expr);
  if (!m) {
    throw new Error("Invalid dice syntax. Example: 4d6kh3+2 or d20");
  }
  const count = m[1] ? Number(m[1]) : 1;
  const sides = Number(m[2]);
  const keepHighest = m[3] ? Number(m[3]) : null;
  const modifier = m[4] ? Number(m[4]) : 0;

  if (count < 1 || count > MAX_DICE) throw new Error(`Dice count must be 1..${MAX_DICE}`);
  if (sides < 2 || sides > MAX_SIDES) throw new Error(`Die sides must be 2..${MAX_SIDES}`);
  if (keepHighest !== null && (keepHighest < 1 || keepHighest > count)) {
    throw new Error(`Keep-highest must be 1..${count}`);
  }
  if (modifier < -MAX_MODIFIER || modifier > MAX_MODIFIER) {
    throw new Error(`Modifier must be -${MAX_MODIFIER}..+${MAX_MODIFIER}`);
  }
  const kh = keepHighest !== null ? `kh${keepHighest}` : "";
  const mod = modifier ? (modifier > 0 ? `+${modifier}` : `${modifier}`) : "";
  return { count, sides, keepHighest, modifier, canonical: `${count}d${sides}${kh}${mod}` };
}

export function rollDice(expr: string): DiceResult {
  const spec = parseDiceExpression(expr);
  const rolls = Array.from({ length: spec.count }, () => randomInt(1, spec.sides + 1));
  const kept =
    spec.keepHighest !== null
      ? [...rolls].sort((a, b) => b - a).slice(0, spec.keepHighest)
      : rolls;
  const total = kept.reduce((acc, v) => acc + v, 0) + spec.modifier;
  return { spec, rolls, kept, total };
}

export function buildRollEmbed(result: DiceResult): Embed {
  let rollsText = result.rolls.join(", ");
  if (rollsText.length > 512) rollsText = `${rollsText.slice(0, 509)}...`;
  const fields = [
    { name: "Expression", value: result.spec.canonical, inline: true },
    { name: "Total", value: `**${result.total}**`, inline: true },
    { name: "Rolls", value: `[${rollsText}]`, inline: false },
  ];
  if (result.spec.keepHighest !== null) {
    fields.push({
      name: `Kept Highest (${result.spec.keepHighest})`,
      value: `[${result.kept.join(", ")}]`,
      inline: false,
    });
  }
  return {
    title: `🎲 Rolled ${result.total}`,
    description: `\`${result.spec.canonical}\``,
    color: "#f59e0b",
    fields,
    footer: "Campfire Dice Roller (E2EE)",
    buttons: [
      {
        id: `roll_again:${result.spec.canonical}`,
        label: "Roll Again",
        style: "accent",
      },
    ],
  };
}

export function buildRollToyEvent(result: DiceResult): ToyEvent {
  return {
    toy_id: "dice_tray",
    action: "roll",
    data: {
      roll_id: randomUUID(),
      notation: result.spec.canonical,
      results: [...result.rolls],
      modifier: result.spec.modifier,
      total: result.total,
    },
    summary_body: `Rolled ${result.spec.canonical} = ${result.total}`,
  };
}

export function register(bot: CampfireBot, options: { emitTray?: boolean } = {}): void {
  const emitTray = Boolean(options.emitTray);
  bot.command(
    {
      name: "roll",
      description: "Roll tabletop dice (NdM[khK][+/-B], e.g. 4d6kh3+2)",
      options: [
        {
          name: "expression",
          description: "Dice expression (1..100 dice, 2..1000 sides)",
          type: "string",
          required: true,
        },
      ],
    },
    async (ctx, inv) => {
      const expr = String(inv.args.expression ?? (inv.raw_args || "1d20"));
      try {
        const result = rollDice(expr);
        await ctx.reply(buildRollEmbed(result), true);
        if (emitTray) {
          await ctx.sendToyEvent(buildRollToyEvent(result));
        }
      } catch (err) {
        await ctx.reply(`Invalid roll: ${(err as Error).message}`, true);
      }
    },
  );

  bot.onInteraction("roll_again:", async (ctx, interaction) => {
    const expr = interaction.custom_id.slice("roll_again:".length);
    try {
      const result = rollDice(expr);
      await ctx.reply(buildRollEmbed(result));
      if (emitTray) {
        await ctx.sendToyEvent(buildRollToyEvent(result));
      }
    } catch {
      await ctx.reply("Invalid roll expression on button.");
    }
  });
}

if (import.meta.main) {
  const emitTray = process.argv.includes("--tray");
  const keyFile = process.env.CAMPFIRE_KEY_FILE ?? "./bot_keys.json";
  const keys = loadOrGenerateBotKeys(keyFile, process.env.CAMPFIRE_DEVICE_ID);
  const client = new CampfireClient(process.env.CAMPFIRE_SERVER_URL!, {
    botToken: process.env.CAMPFIRE_TOKEN!,
    deviceId: keys.deviceId,
    sigKeypair: keys.sigKeypair,
    kemKeypair: keys.kemKeypair,
  });
  await client.getMe();
  await client.ensureBotDeviceRegistered(keys.deviceId);
  const bot = new CampfireBot(client);
  register(bot, { emitTray });
  await bot.run();
}
