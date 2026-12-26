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

export type ToyId = "dice_tray" | "turn_tracker" | "whiteboard" | "timer";
export const TOY_IDS: ReadonlySet<string> = new Set<string>([
  "dice_tray",
  "turn_tracker",
  "whiteboard",
  "timer",
]);
export const TOY_ACTIONS: Readonly<Record<ToyId, ReadonlySet<string>>> = {
  dice_tray: new Set(["roll", "clear"]),
  turn_tracker: new Set(["start", "advance", "set", "reset"]),
  whiteboard: new Set(["stroke", "erase", "clear"]),
  timer: new Set(["start", "pause", "resume", "reset"]),
};
export const MAX_TOY_ACTION_LEN = 32;
export const MAX_TOY_DATA_BYTES = 8192;
export const MAX_TOY_DATA_DEPTH = 4;
export const MAX_TOY_SUMMARY_LEN = 512;
export const MAX_TOY_DICE_RESULTS = 100;
export const MAX_TOY_DICE_MODIFIER = 10_000;
export const MAX_TOY_TRACKER_ORDER = 64;
export const MAX_TOY_WHITEBOARD_POINTS = 256;
export const MAX_TOY_WHITEBOARD_WIDTH = 32;
export const MAX_TOY_TIMER_MS = 86_400_000;

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const COMMAND_NAME_RE = /^[a-z0-9_-]{1,32}$/;
const CUSTOM_ID_RE = /^[a-zA-Z0-9_:.+-]{1,128}$/;
const TOY_ACTION_RE = /^[a-z0-9_-]{1,32}$/;

function checkJsonContainerDepth(value: unknown, depth = 0): number {
  if (Array.isArray(value)) {
    const nextDepth = depth + 1;
    if (nextDepth > MAX_TOY_DATA_DEPTH) {
      throw new Error(`ToyEvent.data nesting depth exceeds ${MAX_TOY_DATA_DEPTH}`);
    }
    for (const item of value) {
      checkJsonContainerDepth(item, nextDepth);
    }
    return nextDepth;
  }
  if (value !== null && typeof value === "object") {
    const nextDepth = depth + 1;
    if (nextDepth > MAX_TOY_DATA_DEPTH) {
      throw new Error(`ToyEvent.data nesting depth exceeds ${MAX_TOY_DATA_DEPTH}`);
    }
    for (const v of Object.values(value as Record<string, unknown>)) {
      checkJsonContainerDepth(v, nextDepth);
    }
    return nextDepth;
  }
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new Error("ToyEvent.data must contain only finite JSON numbers");
  }
  return depth;
}

export interface ToyEvent {
  toy_id: ToyId;
  action: string;
  data: Record<string, unknown>;
  summary_body?: string;
}

export function validateToyId(toyId: string): asserts toyId is ToyId {
  if (!TOY_IDS.has(toyId)) {
    throw new Error(
      `Invalid ToyEvent.toy_id: ${toyId}; expected one of ${[...TOY_IDS].sort().join(", ")}`,
    );
  }
}

export function validateToyEvent(toy: ToyEvent): void {
  validateToyId(toy.toy_id);
  if (!TOY_ACTION_RE.test(toy.action) || toy.action.length > MAX_TOY_ACTION_LEN) {
    throw new Error(`Invalid ToyEvent.action: ${toy.action}`);
  }
  const allowedActions = TOY_ACTIONS[toy.toy_id];
  if (!allowedActions.has(toy.action)) {
    throw new Error(
      `Invalid action ${toy.action} for toy ${toy.toy_id}; expected one of ${[...allowedActions].sort().join(", ")}`,
    );
  }
  if (!toy.data || typeof toy.data !== "object" || Array.isArray(toy.data)) {
    throw new Error("ToyEvent.data must be a plain object");
  }
  const summary = toy.summary_body ?? "";
  if (summary.length > MAX_TOY_SUMMARY_LEN) {
    throw new Error(`ToyEvent.summary_body must be <= ${MAX_TOY_SUMMARY_LEN} chars`);
  }
  checkJsonContainerDepth(toy.data);
  const encoded = Buffer.from(JSON.stringify(toy.data), "utf8");
  if (encoded.length > MAX_TOY_DATA_BYTES) {
    throw new Error(`ToyEvent.data exceeds ${MAX_TOY_DATA_BYTES} bytes`);
  }

  const d = toy.data;
  if (toy.toy_id === "dice_tray") {
    if ("results" in d) {
      if (!Array.isArray(d.results) || d.results.length > MAX_TOY_DICE_RESULTS) {
        throw new Error(`dice_tray.results must be a list of <= ${MAX_TOY_DICE_RESULTS} ints`);
      }
      if (!d.results.every((r) => typeof r === "number" && Number.isInteger(r))) {
        throw new Error("dice_tray.results entries must be integers");
      }
    }
    if ("modifier" in d) {
      if (
        typeof d.modifier !== "number" ||
        !Number.isInteger(d.modifier) ||
        d.modifier < -MAX_TOY_DICE_MODIFIER ||
        d.modifier > MAX_TOY_DICE_MODIFIER
      ) {
        throw new Error(
          `dice_tray.modifier must be an int in -${MAX_TOY_DICE_MODIFIER}..${MAX_TOY_DICE_MODIFIER}`,
        );
      }
    }
    if ("total" in d && (typeof d.total !== "number" || !Number.isInteger(d.total))) {
      throw new Error("dice_tray.total must be an integer");
    }
  } else if (toy.toy_id === "turn_tracker") {
    if ("order" in d) {
      if (!Array.isArray(d.order) || d.order.length > MAX_TOY_TRACKER_ORDER) {
        throw new Error(`turn_tracker.order must be a list of <= ${MAX_TOY_TRACKER_ORDER} entries`);
      }
      if (!d.order.every((item) => item !== null && typeof item === "object" && !Array.isArray(item))) {
        throw new Error("turn_tracker.order entries must be objects");
      }
    }
    if (
      "active_index" in d &&
      (typeof d.active_index !== "number" || !Number.isInteger(d.active_index) || d.active_index < 0)
    ) {
      throw new Error("turn_tracker.active_index must be a non-negative integer");
    }
    if ("round" in d && (typeof d.round !== "number" || !Number.isInteger(d.round) || d.round < 1)) {
      throw new Error("turn_tracker.round must be an integer >= 1");
    }
  } else if (toy.toy_id === "whiteboard") {
    if ("color" in d && (typeof d.color !== "string" || !HEX_COLOR_RE.test(d.color))) {
      throw new Error(`whiteboard.color must be #RRGGBB hex, got ${String(d.color)}`);
    }
    if (
      "width" in d &&
      (typeof d.width !== "number" ||
        !Number.isFinite(d.width) ||
        d.width < 1 ||
        d.width > MAX_TOY_WHITEBOARD_WIDTH)
    ) {
      throw new Error(`whiteboard.width must be 1..${MAX_TOY_WHITEBOARD_WIDTH}`);
    }
    if ("points" in d) {
      if (!Array.isArray(d.points) || d.points.length > MAX_TOY_WHITEBOARD_POINTS) {
        throw new Error(`whiteboard.points must be a list of <= ${MAX_TOY_WHITEBOARD_POINTS} points`);
      }
      for (const pt of d.points) {
        if (
          !Array.isArray(pt) ||
          pt.length !== 2 ||
          typeof pt[0] !== "number" ||
          typeof pt[1] !== "number" ||
          !Number.isFinite(pt[0]) ||
          !Number.isFinite(pt[1])
        ) {
          throw new Error("whiteboard.points entries must be [x, y] finite number pairs");
        }
      }
    }
  } else if (toy.toy_id === "timer") {
    if (
      "duration_ms" in d &&
      (typeof d.duration_ms !== "number" ||
        !Number.isInteger(d.duration_ms) ||
        d.duration_ms < 0 ||
        d.duration_ms > MAX_TOY_TIMER_MS)
    ) {
      throw new Error(`timer.duration_ms must be an int in 0..${MAX_TOY_TIMER_MS}`);
    }
    if (
      "remaining_ms" in d &&
      (typeof d.remaining_ms !== "number" ||
        !Number.isInteger(d.remaining_ms) ||
        d.remaining_ms < 0 ||
        d.remaining_ms > MAX_TOY_TIMER_MS)
    ) {
      throw new Error(`timer.remaining_ms must be an int in 0..${MAX_TOY_TIMER_MS}`);
    }
  }
}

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
  toy?: ToyEvent;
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

export interface DmParticipant {
  id: string;
  username: string;
  handle: string;
  display_name: string;
  has_avatar: boolean;
  avatar_sha256: string | null;
  presence: string | null;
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
  is_group: boolean;
  owner_id: string | null;
  name_ciphertext_b64: string | null;
  name_nonce_b64: string | null;
  participants: DmParticipant[];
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

export function buildToyEventEnvelope(toyEvent: ToyEvent): MessageEnvelope {
  validateToyEvent(toyEvent);
  return {
    v: 1,
    kind: "toy_event",
    body: toyEvent.summary_body ?? "",
    toy: {
      toy_id: toyEvent.toy_id,
      action: toyEvent.action,
      data: { ...toyEvent.data },
      summary_body: toyEvent.summary_body ?? "",
    },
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
  if (envelope.toy) {
    validateToyEvent(envelope.toy);
    out.toy = {
      toy_id: envelope.toy.toy_id,
      action: envelope.toy.action,
      data: envelope.toy.data,
    };
  }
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
    const body = typeof obj.body === "string" ? obj.body : "";
    let toy: ToyEvent | undefined;
    if (obj.kind === "toy_event") {
      if (obj.toy && typeof obj.toy === "object" && !Array.isArray(obj.toy)) {
        const rawToy = obj.toy as Record<string, unknown>;
        if (
          typeof rawToy.toy_id === "string" &&
          typeof rawToy.action === "string" &&
          (rawToy.data === undefined ||
            (rawToy.data !== null && typeof rawToy.data === "object" && !Array.isArray(rawToy.data)))
        ) {
          const candidate: ToyEvent = {
            toy_id: rawToy.toy_id as ToyId,
            action: rawToy.action,
            data: rawToy.data ? { ...(rawToy.data as Record<string, unknown>) } : {},
            summary_body: body,
          };
          try {
            validateToyEvent(candidate);
            toy = candidate;
          } catch {
            toy = undefined;
          }
        }
      } else if (typeof obj.toy === "string" && TOY_IDS.has(obj.toy)) {
        const defaultAction = obj.toy === "dice_tray" ? "roll" : "";
        const action = typeof obj.action === "string" && obj.action ? obj.action : defaultAction;
        const toyData: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(obj)) {
          if (k !== "v" && k !== "kind" && k !== "body" && k !== "toy" && k !== "action") {
            toyData[k] = v;
          }
        }
        const candidate: ToyEvent = {
          toy_id: obj.toy as ToyId,
          action,
          data: toyData,
          summary_body: body,
        };
        try {
          validateToyEvent(candidate);
          toy = candidate;
        } catch {
          toy = undefined;
        }
      }
    }
    return {
      v: typeof obj.v === "number" ? obj.v : 1,
      kind: typeof obj.kind === "string" ? obj.kind : "text",
      body,
      ...(embed ? { embed } : {}),
      ...(buttons.length ? { buttons } : {}),
      ...(typeof obj.command === "string" ? { command: obj.command } : {}),
      ...(args !== undefined ? { args } : {}),
      ...(obj.interaction && typeof obj.interaction === "object"
        ? { interaction: obj.interaction as Record<string, unknown> }
        : {}),
      ...(toy ? { toy } : {}),
      raw: obj,
    };
  } catch {
    return { v: 1, kind: "text", body: text };
  }
}
