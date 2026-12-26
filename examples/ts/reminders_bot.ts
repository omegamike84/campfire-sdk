/**
 * Reference Campfire Scheduled Reminders Bot (TypeScript, E2EE, Apache-2.0).
 *
 * - `/remind <duration> <text>` (bounded 10s..30d, max 20 active reminders/user)
 * - `/reminders` (list active reminders for caller)
 * - E2EE Embed + "Cancel" button + async alert delivery
 */

import { randomUUID } from "node:crypto";
import {
  CampfireBot,
  CampfireClient,
  loadOrGenerateBotKeys,
  type Embed,
} from "../../ts/src/index.ts";

export const MIN_DURATION_SECONDS = 10;
export const MAX_DURATION_SECONDS = 30 * 24 * 3600;
export const MAX_REMINDERS_PER_USER = 20;
export const MAX_REMINDER_TEXT_LEN = 240;

const DURATION_RE = /^(\d{1,7})([smhd])$/i;
const CONTROL_RE = /[\x00-\x1f\x7f]/g;
const UNIT_SECONDS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };

export function sanitizeReminderText(text: string): string {
  const cleaned = text.replace(CONTROL_RE, " ").trim();
  if (!cleaned) throw new Error("Reminder text cannot be empty");
  if (cleaned.length > MAX_REMINDER_TEXT_LEN) {
    throw new Error(`Reminder text must be <= ${MAX_REMINDER_TEXT_LEN} chars`);
  }
  return cleaned;
}

export function parseDurationSeconds(raw: string): number {
  const m = DURATION_RE.exec(raw.trim());
  if (!m) throw new Error("Invalid duration. Use e.g. 30s, 10m, 2h, or 7d");
  const seconds = Number(m[1]) * UNIT_SECONDS[m[2].toLowerCase()];
  if (seconds < MIN_DURATION_SECONDS || seconds > MAX_DURATION_SECONDS) {
    throw new Error("Duration must be between 10s and 30d");
  }
  return seconds;
}

export interface ReminderEntry {
  id: string;
  userId: string;
  channelId: string;
  epoch: number;
  text: string;
  dueAt: Date;
  timer?: ReturnType<typeof setTimeout>;
}

export class ReminderStore {
  private readonly maxPerUser: number;
  private readonly items = new Map<string, ReminderEntry>();

  constructor(maxPerUser = MAX_REMINDERS_PER_USER) {
    this.maxPerUser = maxPerUser;
  }

  listForUser(userId: string): ReminderEntry[] {
    return [...this.items.values()]
      .filter((r) => r.userId === userId)
      .sort((a, b) => a.dueAt.getTime() - b.dueAt.getTime());
  }

  create(params: {
    userId: string;
    channelId: string;
    epoch: number;
    durationSeconds: number;
    text: string;
  }): ReminderEntry {
    const cleanText = sanitizeReminderText(params.text);
    if (
      params.durationSeconds < MIN_DURATION_SECONDS ||
      params.durationSeconds > MAX_DURATION_SECONDS
    ) {
      throw new Error("Duration must be between 10s and 30d");
    }
    const activeCount = this.listForUser(params.userId).length;
    if (activeCount >= this.maxPerUser) {
      throw new Error(`Maximum ${this.maxPerUser} active reminders reached`);
    }
    const entry: ReminderEntry = {
      id: randomUUID(),
      userId: params.userId,
      channelId: params.channelId,
      epoch: params.epoch,
      text: cleanText,
      dueAt: new Date(Date.now() + params.durationSeconds * 1000),
    };
    this.items.set(entry.id, entry);
    return entry;
  }

  cancel(id: string, userId: string): boolean {
    const entry = this.items.get(id);
    if (!entry || entry.userId !== userId) return false;
    this.items.delete(id);
    if (entry.timer) clearTimeout(entry.timer);
    return true;
  }

  popDue(id: string): ReminderEntry | undefined {
    const entry = this.items.get(id);
    if (entry) this.items.delete(id);
    return entry;
  }
}

export function buildReminderEmbed(entry: ReminderEntry, fired = false): Embed {
  if (fired) {
    return {
      title: "⏰ Reminder Due!",
      description: entry.text,
      color: "#ef4444",
      fields: [{ name: "ID", value: entry.id, inline: true }],
      footer: "Campfire Reminders (E2EE)",
    };
  }
  return {
    title: "⏰ Reminder Scheduled",
    description: entry.text,
    color: "#3b82f6",
    fields: [
      { name: "ID", value: entry.id, inline: true },
      { name: "Due (UTC)", value: entry.dueAt.toISOString(), inline: true },
    ],
    footer: "Campfire Reminders (E2EE)",
    buttons: [
      {
        id: `cancel_reminder:${entry.id}`,
        label: "Cancel",
        style: "danger",
      },
    ],
  };
}

export function register(bot: CampfireBot, store = new ReminderStore()): ReminderStore {
  bot.command(
    {
      name: "remind",
      description: "Schedule an E2EE reminder (10s..30d, max 20/user)",
      options: [
        { name: "duration", description: "e.g. 30s, 10m, 2h, 3d", required: true },
        { name: "text", description: "Reminder message (<= 240 chars)", required: true },
      ],
    },
    async (ctx, inv) => {
      let durRaw = String(inv.args.duration ?? "").trim();
      let textRaw = String(inv.args.text ?? "").trim();
      if (!durRaw && inv.raw_args) {
        const idx = inv.raw_args.search(/\s/);
        if (idx === -1) {
          durRaw = inv.raw_args;
          textRaw = "";
        } else {
          durRaw = inv.raw_args.slice(0, idx);
          textRaw = inv.raw_args.slice(idx).trim();
        }
      }
      try {
        const seconds = parseDurationSeconds(durRaw);
        const entry = store.create({
          userId: inv.author_id,
          channelId: ctx.channelId,
          epoch: ctx.epoch,
          durationSeconds: seconds,
          text: textRaw,
        });
        entry.timer = setTimeout(() => {
          const due = store.popDue(entry.id);
          if (due) void ctx.reply(buildReminderEmbed(due, true), false, { useLatestEpoch: true });
        }, seconds * 1000);
        entry.timer.unref?.();
        await ctx.reply(buildReminderEmbed(entry), true);
      } catch (err) {
        await ctx.reply(`Cannot schedule reminder: ${(err as Error).message}`, true);
      }
    },
  );

  bot.command({ name: "reminders", description: "List your active E2EE reminders" }, async (ctx, inv) => {
    const items = store.listForUser(inv.author_id);
    if (items.length === 0) {
      await ctx.reply("You have no active reminders.", true);
      return;
    }
    await ctx.reply(
      {
        title: `Active Reminders (${items.length}/${MAX_REMINDERS_PER_USER})`,
        color: "#3b82f6",
        fields: items.map((r) => ({
          name: `${r.id} · ${r.dueAt.toISOString()}`,
          value: r.text,
          inline: false,
        })),
      },
      true,
    );
  });

  bot.onInteraction("cancel_reminder:", async (ctx, interaction) => {
    const rid = interaction.custom_id.slice("cancel_reminder:".length);
    if (store.cancel(rid, interaction.user_id)) {
      await ctx.reply(`Cancelled reminder \`${rid}\`.`);
    } else {
      await ctx.reply(`Reminder \`${rid}\` not found or owned by another user.`);
    }
  });

  return store;
}

if (import.meta.main) {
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
  register(bot);
  await bot.run();
}
