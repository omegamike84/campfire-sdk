/**
 * CampfireBot framework (TypeScript / Node 24+).
 *
 * Supports slash commands, decrypted message handlers, interactive button
 * handlers, automatic `PUT /api/v1/bots/me/commands` registration, automatic
 * CEK envelope unwrap, and reconnect backoff.
 *
 * Apache-2.0 License.
 */

import { CampfireClient, MissingChannelKeyError } from "./client.ts";
import { CampfireCryptoError } from "./crypto.ts";
import {
  validateCommandSpec,
  validateToyId,
  type BotCommandInvocation,
  type BotInteraction,
  type CommandSpec,
  type DecryptedMessage,
  type Embed,
  type MessageEnvelope,
  type ToyEvent,
  type ToyId,
} from "./models.ts";

export interface BotContext {
  readonly client: CampfireClient;
  readonly channelId: string;
  readonly epoch: number;
  readonly replyToId: string | null;
  reply(
    content: string | Embed | MessageEnvelope,
    quote?: boolean,
    options?: { useLatestEpoch?: boolean; epoch?: number },
  ): Promise<Record<string, unknown>>;
  sendToyEvent(
    toyEvent: ToyEvent,
    quote?: boolean,
    options?: { useLatestEpoch?: boolean; epoch?: number },
  ): Promise<Record<string, unknown>>;
}

export type CommandHandler = (ctx: BotContext, inv: BotCommandInvocation) => void | Promise<void>;
export type MessageHandler = (ctx: BotContext, msg: DecryptedMessage) => void | Promise<void>;
export type InteractionHandler = (
  ctx: BotContext,
  interaction: BotInteraction,
) => void | Promise<void>;
export type ToyEventHandler = (
  ctx: BotContext,
  msg: DecryptedMessage,
  toyEvent: ToyEvent,
) => void | Promise<void>;

export function parseSlashText(text: string): { command: string; rawArgs: string } | null {
  const trimmed = text.trim();
  if (!trimmed.startsWith("/") || trimmed.length < 2) return null;
  const idx = trimmed.search(/\s/);
  if (idx === -1) {
    return { command: trimmed.slice(1).toLowerCase(), rawArgs: "" };
  }
  return {
    command: trimmed.slice(1, idx).toLowerCase(),
    rawArgs: trimmed.slice(idx).trim(),
  };
}

function stripLeadingCommand(cmd: string, text: string): string {
  const parsed = parseSlashText(text);
  if (parsed && parsed.command === cmd.toLowerCase()) {
    return parsed.rawArgs;
  }
  return text.trim();
}

function extractCommandArgs(
  cmd: string,
  env: MessageEnvelope,
): { argsDict: Record<string, unknown>; rawArgs: string } {
  let argsDict: Record<string, unknown> = {};
  let rawArgs = "";
  if (typeof env.args === "string") {
    rawArgs = env.args.trim();
  } else if (env.args && typeof env.args === "object") {
    argsDict = { ...env.args };
    if (typeof argsDict.raw === "string") {
      rawArgs = argsDict.raw.trim();
    }
  }
  if (!rawArgs && env.body) {
    const parsedBody = parseSlashText(env.body);
    if (parsedBody && parsedBody.command === cmd.toLowerCase()) {
      rawArgs = parsedBody.rawArgs;
    }
  }
  if (!rawArgs && typeof env.raw?.raw === "string") {
    const parsedRaw = parseSlashText(env.raw.raw);
    if (parsedRaw && parsedRaw.command === cmd.toLowerCase()) {
      rawArgs = parsedRaw.rawArgs;
    }
  }
  if (rawArgs) {
    rawArgs = stripLeadingCommand(cmd, rawArgs);
  }
  return { argsDict, rawArgs };
}

function createContext(
  client: CampfireClient,
  channelId: string,
  epoch: number,
  replyToId: string | null,
): BotContext {
  return {
    client,
    channelId,
    epoch,
    replyToId,
    reply(content, quote = false, options = {}) {
      const targetEpoch = options.useLatestEpoch ? undefined : (options.epoch ?? epoch);
      return client.sendMessage(channelId, content, {
        epoch: targetEpoch,
        replyToId: quote ? replyToId : null,
      });
    },
    sendToyEvent(toyEvent, quote = false, options = {}) {
      const targetEpoch = options.useLatestEpoch ? undefined : (options.epoch ?? epoch);
      return client.sendToyEvent(channelId, toyEvent, {
        epoch: targetEpoch,
        replyToId: quote ? replyToId : null,
      });
    },
  };
}

export class CampfireBot {
  readonly client: CampfireClient;
  private readonly commands = new Map<string, { spec: CommandSpec; handler: CommandHandler }>();
  private readonly messageHandlers: MessageHandler[] = [];
  private readonly interactionHandlers: Array<{ prefix: string; handler: InteractionHandler }> = [];
  private readonly toyEventHandlers: Array<{ toyId: ToyId | null; handler: ToyEventHandler }> = [];
  private stopped = false;
  private activeWs: WebSocket | null = null;

  constructor(client: CampfireClient) {
    this.client = client;
  }

  get commandSpecs(): CommandSpec[] {
    return [...this.commands.values()].map((c) => c.spec);
  }

  command(spec: CommandSpec, handler: CommandHandler): this {
    validateCommandSpec(spec);
    this.commands.set(spec.name.toLowerCase(), {
      spec: { ...spec, name: spec.name.toLowerCase() },
      handler,
    });
    return this;
  }

  onMessage(handler: MessageHandler): this {
    this.messageHandlers.push(handler);
    return this;
  }

  onInteraction(customIdPrefix: string, handler: InteractionHandler): this {
    this.interactionHandlers.push({ prefix: customIdPrefix, handler });
    return this;
  }

  onToyEvent(toyId: ToyId | null | undefined, handler: ToyEventHandler): this {
    if (toyId != null) {
      validateToyId(toyId);
    }
    this.toyEventHandlers.push({ toyId: toyId ?? null, handler });
    return this;
  }

  stop(): void {
    this.stopped = true;
    this.activeWs?.close();
    this.activeWs = null;
  }

  async syncCommands(): Promise<boolean> {
    if (this.commands.size === 0) return true;
    try {
      await this.client.registerBotCommands(this.commandSpecs);
      return true;
    } catch (err) {
      if ((err as { status?: number }).status === 404) {
        return false;
      }
      throw err;
    }
  }

  async handleEvent(event: Record<string, any>): Promise<void> {
    this.client.handleWsCacheEvent(event);
    const type = event.type;
    const payload = event.payload;
    if (!payload || typeof payload !== "object") return;

    if (type === "message_created") {
      if (this.client.userId && String(payload.author_id) === this.client.userId) return;
      let msg: DecryptedMessage;
      try {
        msg = await this.client.decryptMessagePayload(payload);
      } catch (err) {
        if (err instanceof MissingChannelKeyError || err instanceof CampfireCryptoError) return;
        throw err;
      }
      if (msg.signature_valid !== true) {
        return;
      }
      const ctx = createContext(this.client, msg.channel_id, msg.epoch, msg.id);
      if (msg.envelope.kind === "interactive") {
        const rawInteraction =
          msg.envelope.interaction ??
          (msg.envelope.raw?.interaction && typeof msg.envelope.raw.interaction === "object"
            ? (msg.envelope.raw.interaction as Record<string, unknown>)
            : undefined);
        if (rawInteraction) {
          const actionId = String(
            rawInteraction.action_id ??
              rawInteraction.component_id ??
              rawInteraction.custom_id ??
              "",
          );
          if (actionId) {
            const targetMsg =
              rawInteraction.target_message_id ??
              rawInteraction.source_message_id ??
              msg.reply_to_id;
            const interaction: BotInteraction = {
              interaction_id: String(rawInteraction.interaction_id ?? msg.id),
              custom_id: actionId,
              channel_id: msg.channel_id,
              user_id: msg.author_id,
              message_id: targetMsg ? String(targetMsg) : null,
              epoch: msg.epoch,
              data: { ...rawInteraction },
            };
            for (const { prefix, handler } of this.interactionHandlers) {
              if (!prefix || actionId.startsWith(prefix)) {
                await handler(ctx, interaction);
              }
            }
            return;
          }
        }
      }
      if (msg.envelope.kind === "toy_event" && msg.envelope.toy) {
        let matched = false;
        for (const { toyId, handler } of this.toyEventHandlers) {
          if (toyId === null || toyId === msg.envelope.toy.toy_id) {
            matched = true;
            await handler(ctx, msg, msg.envelope.toy);
          }
        }
        if (matched) return;
      }
      if (msg.envelope.kind === "command" && msg.envelope.command) {
        const entry = this.commands.get(msg.envelope.command.toLowerCase());
        if (entry) {
          const { argsDict, rawArgs } = extractCommandArgs(entry.spec.name, msg.envelope);
          await entry.handler(ctx, {
            command: entry.spec.name,
            channel_id: msg.channel_id,
            author_id: msg.author_id,
            args: argsDict,
            raw_args: rawArgs,
            message_id: msg.id,
            epoch: msg.epoch,
            interaction_id: null,
          });
          return;
        }
      }
      const parsed = parseSlashText(msg.envelope.body);
      if (parsed) {
        const entry = this.commands.get(parsed.command);
        if (entry) {
          await entry.handler(ctx, {
            command: entry.spec.name,
            channel_id: msg.channel_id,
            author_id: msg.author_id,
            args: {},
            raw_args: parsed.rawArgs,
            message_id: msg.id,
            epoch: msg.epoch,
            interaction_id: null,
          });
          return;
        }
      }
      for (const h of this.messageHandlers) {
        await h(ctx, msg);
      }
    } else if (type === "bot_command") {
      const name = String(payload.command ?? "").toLowerCase();
      const entry = this.commands.get(name);
      if (!entry) return;
      const channelId = String(payload.channel_id);
      const epoch = Number(payload.epoch ?? 1);
      const ctx = createContext(
        this.client,
        channelId,
        epoch,
        payload.message_id ? String(payload.message_id) : null,
      );
      await entry.handler(ctx, {
        command: name,
        channel_id: channelId,
        author_id: String(payload.user_id ?? ""),
        args: (payload.args && typeof payload.args === "object" ? payload.args : {}) as Record<
          string,
          unknown
        >,
        raw_args: String(payload.raw_args ?? ""),
        message_id: payload.message_id ? String(payload.message_id) : null,
        epoch,
        interaction_id: payload.interaction_id ? String(payload.interaction_id) : null,
      });
    } else if (type === "bot_interaction") {
      const customId = String(payload.custom_id ?? "");
      const channelId = String(payload.channel_id);
      const epoch = Number(payload.epoch ?? 1);
      const interaction: BotInteraction = {
        interaction_id: String(payload.interaction_id ?? ""),
        custom_id: customId,
        channel_id: channelId,
        user_id: String(payload.user_id ?? ""),
        message_id: payload.message_id ? String(payload.message_id) : null,
        epoch,
        data: (payload.data && typeof payload.data === "object" ? payload.data : {}) as Record<
          string,
          unknown
        >,
      };
      const ctx = createContext(this.client, channelId, epoch, interaction.message_id);
      for (const { prefix, handler } of this.interactionHandlers) {
        if (!prefix || customId.startsWith(prefix)) {
          await handler(ctx, interaction);
        }
      }
    } else if (
      (type === "cek_envelope_available" || type === "cek_envelope_created") &&
      typeof payload.channel_id === "string"
    ) {
      const latest = this.client.getLatestChannelCek(payload.channel_id);
      const sinceEpoch = latest ? latest.epoch + 1 : 1;
      await this.client.fetchAndUnwrapEnvelopes(payload.channel_id, sinceEpoch);
    }
  }

  async run(options: { wsUrl?: string; minDelayMs?: number; maxDelayMs?: number } = {}): Promise<void> {
    await this.syncCommands();
    let delayMs = options.minDelayMs ?? 1000;
    const maxDelayMs = options.maxDelayMs ?? 30_000;

    while (!this.stopped) {
      await new Promise<void>((resolve) => {
        this.activeWs = this.client.connectWs(
          async (frame) => {
            if (frame.type === "auth_ok") {
              delayMs = options.minDelayMs ?? 1000;
              return;
            }
            await this.handleEvent(frame);
          },
          { wsUrl: options.wsUrl, onClose: resolve },
        );
      });
      if (this.stopped) break;
      const jitterMs = Math.floor(Math.random() * delayMs * 0.2);
      await new Promise((r) => setTimeout(r, delayMs + jitterMs));
      delayMs = Math.min(maxDelayMs, delayMs * 2);
    }
  }
}
