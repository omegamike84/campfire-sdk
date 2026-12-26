/**
 * Typed data models and E2EE JSON envelope helpers for @campfire/sdk.
 *
 * Apache-2.0 License.
 */

export type MessageKind = "text" | "embed" | "command" | "interactive" | "toy_event";
export type CanonicalButtonStyle = "accent" | "default" | "danger";
export type ButtonStyle = CanonicalButtonStyle | "primary" | "secondary" | "success";
export type CommandOptionType = "string" | "integer" | "boolean" | "user" | "channel";

const BUTTON_STYLE_MAP: Record<string, CanonicalButtonStyle> = {
  accent: "accent",
  default: "default",
  danger: "danger",
  primary: "accent",
  success: "accent",
  secondary: "default",
};

export function normalizeButtonStyle(style?: string): CanonicalButtonStyle {
  if (!style) return "default";
  return BUTTON_STYLE_MAP[style.toLowerCase()] ?? "default";
}

export const MAX_EMBED_FIELDS = 25;
export const MAX_ACTION_BUTTONS = 5;
export const MAX_EMBED_TEXT_LEN = 4096;
export const MAX_BODY_LEN = 16384;

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const COMMAND_NAME_RE = /^[a-z0-9_-]{1,32}$/;
const CUSTOM_ID_RE = /^[a-zA-Z0-9_:.+-]{1,128}$/;

export interface EmbedField {
  name: string;
  value: string;
  inline?: boolean;
}

export interface ActionButton {
  id?: string;
  custom_id?: string;
  label: string;
  style?: ButtonStyle;
  disabled?: boolean;
}

export interface CanonicalActionButton {
  id: string;
  label: string;
  style: CanonicalButtonStyle;
  disabled?: boolean;
}

export function toCanonicalActionButton(btn: ActionButton): CanonicalActionButton {
  const id = btn.id ?? btn.custom_id;
  if (!id || !CUSTOM_ID_RE.test(id)) {
    throw new Error(`Invalid ActionButton id: ${String(id)}`);
  }
  if (!btn.label || btn.label.length > 80) {
    throw new Error("ActionButton.label must be 1..80 chars");
  }
  const out: CanonicalActionButton = {
    id,
    label: btn.label,
    style: normalizeButtonStyle(btn.style),
  };
  if (btn.disabled) out.disabled = true;
  return out;
}

export interface Embed {
  title: string;
  description?: string;
  color?: string;
  fields?: EmbedField[];
  footer?: string;
  buttons?: ActionButton[];
}

export interface CommandOption {
  name: string;
  description: string;
  type?: CommandOptionType;
  required?: boolean;
}

export interface CommandSpec {
  name: string;
  description: string;
  options?: CommandOption[];
}

export interface MessageEnvelope {
  v: number;
  kind: string;
  body: string;
  embed?: Embed;
  buttons?: ActionButton[];
  command?: string;
  args?: Record<string, unknown> | string;
  interaction?: Record<string, unknown>;
  raw?: Record<string, unknown>;
}

export interface ServerInfo {
  server_version: string;
  api_version: string;
  pqc_suite_version: string;
  server_sig_public_key: string;
  server_sig_fingerprint_sha384: string;
  community_name: string;
  require_invite: boolean;
  capabilities: string[];
  scene_ids: string[];
}

export interface DeviceKey {
  user_id: string;
  username: string;
  device_id: string;
  ik_sig_pub: Buffer;
  dk_kem_pub: Buffer;
  device_self_sig: Buffer;
  fingerprint_sha384: string;
}

export interface Channel {
  id: string;
  name: string;
  type: string;
  position: number;
  is_private: boolean;
  current_key_epoch: number;
  max_occupants: number;
  occupant_count: number;
  scene_id: string | null;
  theme_tag: string | null;
}

export interface DecryptedMessage {
  id: string;
  channel_id: string;
  author_id: string;
  sender_device_id: string;
  epoch: number;
  envelope: MessageEnvelope;
  signature_valid: boolean;
  reply_to_id: string | null;
  message_type: string;
  created_at: string | null;
  edited_at: string | null;
}

export interface DmThread {
  dm_id: string;
  channel_id: string;
  peer_id: string;
  peer_username: string;
  peer_handle: string;
  peer_display_name: string;
  current_key_epoch: number;
  unread_count: number;
  muted: boolean;
  last_message_at: string | null;
}

export interface BotCommandInvocation {
  command: string;
  channel_id: string;
  author_id: string;
  args: Record<string, unknown>;
  raw_args: string;
  message_id: string | null;
  epoch: number;
  interaction_id: string | null;
}

export interface BotInteraction {
  interaction_id: string;
  custom_id: string;
  channel_id: string;
  user_id: string;
  message_id: string | null;
  epoch: number;
  data: Record<string, unknown>;
}

export function validateEmbed(embed: Embed): void {
  if (!embed.title || embed.title.length > 256) {
    throw new Error("Embed.title must be 1..256 chars");
  }
  if (embed.description && embed.description.length > MAX_EMBED_TEXT_LEN) {
    throw new Error(`Embed.description must be <= ${MAX_EMBED_TEXT_LEN} chars`);
  }
  if (embed.color && !HEX_COLOR_RE.test(embed.color)) {
    throw new Error(`Embed.color must be #RRGGBB hex, got ${embed.color}`);
  }
  if (embed.fields && embed.fields.length > MAX_EMBED_FIELDS) {
    throw new Error(`Embed.fields must have <= ${MAX_EMBED_FIELDS} entries`);
  }
  if (embed.buttons && embed.buttons.length > MAX_ACTION_BUTTONS) {
    throw new Error(`Embed.buttons must have <= ${MAX_ACTION_BUTTONS} entries`);
  }
  for (const btn of embed.buttons ?? []) {
    toCanonicalActionButton(btn);
  }
}

export function validateCommandSpec(spec: CommandSpec): void {
  if (!COMMAND_NAME_RE.test(spec.name)) {
    throw new Error(`Invalid CommandSpec.name: ${spec.name}`);
  }
  if (!spec.description || spec.description.length > 128) {
    throw new Error("CommandSpec.description must be 1..128 chars");
  }
}

export function buildTextEnvelope(body: string): MessageEnvelope {
  if (body.length > MAX_BODY_LEN) throw new Error(`body exceeds ${MAX_BODY_LEN} chars`);
  return { v: 1, kind: "text", body };
}

export function buildEmbedEnvelope(embed: Embed, body?: string): MessageEnvelope {
  validateEmbed(embed);
  const canonicalButtons = embed.buttons?.map(toCanonicalActionButton);
  const canonicalEmbed: Embed = canonicalButtons?.length
    ? { ...embed, buttons: canonicalButtons }
    : embed;
  const fallback =
    body ?? (embed.description ? `${embed.title}\n${embed.description}` : embed.title);
  return {
    v: 1,
    kind: "embed",
    body: fallback,
    embed: canonicalEmbed,
    ...(canonicalButtons?.length ? { buttons: canonicalButtons } : {}),
  };
}

export function buildCommandEnvelope(
  command: string,
  args: Record<string, unknown> | string = {},
  body?: string,
): MessageEnvelope {
  const fallback =
    body ?? (typeof args === "string" && args.length > 0 ? `/${command} ${args}` : `/${command}`);
  return { v: 1, kind: "command", body: fallback, command, args };
}

export function buildInteractiveEnvelope(
  body: string,
  buttons: ActionButton[],
  embed?: Embed,
): MessageEnvelope {
  if (buttons.length > MAX_ACTION_BUTTONS) {
    throw new Error(`Interactive envelope supports <= ${MAX_ACTION_BUTTONS} buttons`);
  }
  const canonicalButtons = buttons.map(toCanonicalActionButton);
  if (embed) validateEmbed(embed);
  return {
    v: 1,
    kind: "interactive",
    body,
    ...(embed ? { embed } : {}),
    buttons: canonicalButtons,
  };
}

export function encodeEnvelope(envelope: MessageEnvelope): Buffer {
  if (envelope.body.length > MAX_BODY_LEN) {
    throw new Error(`Envelope body exceeds ${MAX_BODY_LEN} chars`);
  }
  const out: Record<string, unknown> = {
    v: envelope.v,
    kind: envelope.kind,
    body: envelope.body,
  };
  if (envelope.embed) {
    out.embed = envelope.embed.buttons?.length
      ? { ...envelope.embed, buttons: envelope.embed.buttons.map(toCanonicalActionButton) }
      : envelope.embed;
  }
  if (envelope.buttons?.length) {
    out.buttons = envelope.buttons.map(toCanonicalActionButton);
  }
  if (envelope.command !== undefined) out.command = envelope.command;
  if (envelope.args !== undefined) {
    if (typeof envelope.args === "string") {
      if (envelope.args.length > 0) out.args = envelope.args;
    } else if (Object.keys(envelope.args).length > 0) {
      out.args = envelope.args;
    }
  }
  if (envelope.interaction) out.interaction = envelope.interaction;
  return Buffer.from(JSON.stringify(out), "utf8");
}

function parseButtonArray(raw: unknown): CanonicalActionButton[] {
  if (!Array.isArray(raw)) return [];
  const out: CanonicalActionButton[] = [];
  for (const item of raw.slice(0, MAX_ACTION_BUTTONS)) {
    if (!item || typeof item !== "object") continue;
    try {
      out.push(toCanonicalActionButton(item as ActionButton));
    } catch {
      continue;
    }
  }
  return out;
}

export function parseMessageEnvelope(plaintext: Uint8Array): MessageEnvelope {
  const text = Buffer.from(plaintext).toString("utf8");
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { v: 1, kind: "text", body: text };
    }
    const obj = parsed as Record<string, unknown>;
    let embed: Embed | undefined;
    if (obj.embed && typeof obj.embed === "object") {
      const rawEmbed = obj.embed as Record<string, unknown>;
      const embedButtons = parseButtonArray(rawEmbed.buttons);
      embed = {
        ...(rawEmbed as unknown as Embed),
        ...(embedButtons.length ? { buttons: embedButtons } : {}),
      };
    }
    const buttons = parseButtonArray(obj.buttons);
    const args: Record<string, unknown> | string | undefined =
      typeof obj.args === "string"
        ? obj.args
        : obj.args && typeof obj.args === "object" && !Array.isArray(obj.args)
          ? (obj.args as Record<string, unknown>)
          : undefined;
    return {
      v: typeof obj.v === "number" ? obj.v : 1,
      kind: typeof obj.kind === "string" ? obj.kind : "text",
      body: typeof obj.body === "string" ? obj.body : "",
      ...(embed ? { embed } : {}),
      ...(buttons.length ? { buttons } : {}),
      ...(typeof obj.command === "string" ? { command: obj.command } : {}),
      ...(args !== undefined ? { args } : {}),
      ...(obj.interaction && typeof obj.interaction === "object"
        ? { interaction: obj.interaction as Record<string, unknown> }
        : {}),
      raw: obj,
    };
  } catch {
    return { v: 1, kind: "text", body: text };
  }
}
