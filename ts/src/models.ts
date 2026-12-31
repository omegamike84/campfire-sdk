/**
 * Typed data models and E2EE JSON envelope helpers for @campfire/sdk.
 *
 * Apache-2.0 License.
 */

import { utf8Decode, utf8Encode } from "./bytes.ts";

export type MessageKind = "text" | "embed" | "command" | "interactive" | "toy_event";
export type PresenceStatus = "online" | "idle" | "dnd";
export const VALID_PRESENCE_STATES: ReadonlySet<string> = new Set([
  "online",
  "idle",
  "dnd",
]);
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
  turn_tracker: new Set([
    "add",
    "remove",
    "sort_desc",
    "next",
    "set",
    "start",
    "advance",
    "reset",
    "clear",
  ]),
  whiteboard: new Set(["stroke", "undo", "clear"]),
  timer: new Set(["start", "pause", "reset"]),
};
export const WHITEBOARD_COLOR_SLOTS: ReadonlySet<string> = new Set([
  "accent",
  "text_primary",
  "success",
  "warning",
  "danger",
]);
export const MAX_TOY_ACTION_LEN = 32;
export const MAX_TOY_DATA_BYTES = 8192;
export const MAX_TOY_DATA_DEPTH = 4;
export const MAX_TOY_SUMMARY_LEN = 512;
export const MAX_TOY_DICE_RESULTS = 100;
export const MAX_TOY_DICE_MODIFIER = 999;
export const MAX_TOY_DICE_HISTORY = 50;
export const MAX_TOY_TRACKER_ORDER = 32;
export const MIN_TOY_TRACKER_SCORE = -99;
export const MAX_TOY_TRACKER_SCORE = 999;
export const MAX_TOY_WHITEBOARD_STROKES = 200;
export const MAX_TOY_WHITEBOARD_POINTS = 128;
export const MAX_TOY_WHITEBOARD_WIDTH = 10;
export const MIN_TOY_TIMER_MS = 10_000;
export const MAX_TOY_TIMER_MS = 10_800_000;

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

function parseIsoToMs(value: string): number {
  const parsed = Date.parse(value.trim());
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid ISO-8601 timestamp for timer.ends_at: ${value}`);
  }
  return Math.round(parsed);
}

function normalizeTrackerEntry(entry: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...entry };
  const aliases: ReadonlyArray<[string, string]> = [
    ["entry_id", "id"],
    ["name", "label"],
    ["initiative", "score"],
  ];
  for (const [alias, canonical] of aliases) {
    if (alias in out) {
      const val = out[alias];
      delete out[alias];
      if (!(canonical in out)) {
        out[canonical] = val;
      }
    }
  }
  return out;
}

function normalizeToyData(toyId: string, data: Record<string, unknown>): Record<string, unknown> {
  let out: Record<string, unknown> = { ...data };
  if (toyId === "turn_tracker") {
    if (Array.isArray(out.order)) {
      out.order = out.order.map((item) =>
        item !== null && typeof item === "object" && !Array.isArray(item)
          ? normalizeTrackerEntry(item as Record<string, unknown>)
          : item,
      );
    }
    out = normalizeTrackerEntry(out);
  } else if (toyId === "timer" && !("ends_at_ms" in out) && "ends_at" in out) {
    const rawEndsAt = out.ends_at;
    delete out.ends_at;
    if (rawEndsAt === null) {
      out.ends_at_ms = null;
    } else if (typeof rawEndsAt === "number" && Number.isInteger(rawEndsAt)) {
      out.ends_at_ms = rawEndsAt;
    } else if (typeof rawEndsAt === "string") {
      out.ends_at_ms = parseIsoToMs(rawEndsAt);
    } else {
      throw new Error("timer.ends_at must be an ISO-8601 string, integer ms, or null");
    }
  }
  return out;
}

function validateTrackerEntry(entry: Record<string, unknown>): void {
  for (const idKey of ["id", "entry_id"]) {
    if (idKey in entry && typeof entry[idKey] !== "string") {
      throw new Error(`turn_tracker.${idKey} must be a string`);
    }
  }
  for (const labelKey of ["label", "name"]) {
    if (labelKey in entry && typeof entry[labelKey] !== "string") {
      throw new Error(`turn_tracker.${labelKey} must be a string`);
    }
  }
  for (const scoreKey of ["score", "initiative"]) {
    if (scoreKey in entry) {
      const score = entry[scoreKey];
      if (
        typeof score !== "number" ||
        !Number.isInteger(score) ||
        score < MIN_TOY_TRACKER_SCORE ||
        score > MAX_TOY_TRACKER_SCORE
      ) {
        throw new Error(
          `turn_tracker.${scoreKey} must be an int in ${MIN_TOY_TRACKER_SCORE}..${MAX_TOY_TRACKER_SCORE}`,
        );
      }
    }
  }
}

function validateWhiteboardStroke(stroke: Record<string, unknown>): void {
  if ("color_slot" in stroke) {
    const slot = stroke.color_slot;
    if (typeof slot !== "string" || !WHITEBOARD_COLOR_SLOTS.has(slot)) {
      throw new Error(
        `whiteboard.color_slot must be one of ${[...WHITEBOARD_COLOR_SLOTS].sort().join(", ")}, got ${String(slot)}`,
      );
    }
  }
  if ("color" in stroke && (typeof stroke.color !== "string" || !HEX_COLOR_RE.test(stroke.color))) {
    throw new Error(`whiteboard.color must be #RRGGBB hex, got ${String(stroke.color)}`);
  }
  if (
    "width" in stroke &&
    (typeof stroke.width !== "number" ||
      !Number.isFinite(stroke.width) ||
      stroke.width < 1 ||
      stroke.width > MAX_TOY_WHITEBOARD_WIDTH)
  ) {
    throw new Error(`whiteboard.width must be 1..${MAX_TOY_WHITEBOARD_WIDTH}`);
  }
  if ("points" in stroke) {
    if (!Array.isArray(stroke.points) || stroke.points.length > MAX_TOY_WHITEBOARD_POINTS) {
      throw new Error(`whiteboard.points must be a list of <= ${MAX_TOY_WHITEBOARD_POINTS} points`);
    }
    for (const pt of stroke.points) {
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
      if (pt[0] < 0 || pt[0] > 1 || pt[1] < 0 || pt[1] > 1) {
        throw new Error("whiteboard.points coordinates must be in [0.0..1.0]");
      }
    }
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
  const encoded = utf8Encode(JSON.stringify(toy.data));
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
    if ("total" in d) {
      if (typeof d.total !== "number" || !Number.isInteger(d.total)) {
        throw new Error("dice_tray.total must be an integer");
      }
      if ("results" in d && Array.isArray(d.results)) {
        const mod = typeof d.modifier === "number" ? d.modifier : 0;
        const expected = (d.results as number[]).reduce((acc, n) => acc + n, 0) + mod;
        if (d.total !== expected) {
          throw new Error(`dice_tray.total mismatch: expected ${expected}, got ${d.total}`);
        }
      }
    }
    if ("history" in d) {
      if (!Array.isArray(d.history) || d.history.length > MAX_TOY_DICE_HISTORY) {
        throw new Error(`dice_tray.history must be a list of <= ${MAX_TOY_DICE_HISTORY} entries`);
      }
    }
  } else if (toy.toy_id === "turn_tracker") {
    if ("order" in d) {
      if (!Array.isArray(d.order) || d.order.length > MAX_TOY_TRACKER_ORDER) {
        throw new Error(`turn_tracker.order must be a list of <= ${MAX_TOY_TRACKER_ORDER} entries`);
      }
      for (const item of d.order) {
        if (item === null || typeof item !== "object" || Array.isArray(item)) {
          throw new Error("turn_tracker.order entries must be objects");
        }
        validateTrackerEntry(item as Record<string, unknown>);
      }
    }
    validateTrackerEntry(d);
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
    validateWhiteboardStroke(d);
    if ("strokes" in d) {
      if (!Array.isArray(d.strokes) || d.strokes.length > MAX_TOY_WHITEBOARD_STROKES) {
        throw new Error(
          `whiteboard.strokes must be a list of <= ${MAX_TOY_WHITEBOARD_STROKES} strokes`,
        );
      }
      for (const stroke of d.strokes) {
        if (stroke === null || typeof stroke !== "object" || Array.isArray(stroke)) {
          throw new Error("whiteboard.strokes entries must be objects");
        }
        validateWhiteboardStroke(stroke as Record<string, unknown>);
      }
    }
  } else if (toy.toy_id === "timer") {
    if (
      "duration_ms" in d &&
      (typeof d.duration_ms !== "number" ||
        !Number.isInteger(d.duration_ms) ||
        d.duration_ms < MIN_TOY_TIMER_MS ||
        d.duration_ms > MAX_TOY_TIMER_MS)
    ) {
      throw new Error(
        `timer.duration_ms must be an int in ${MIN_TOY_TIMER_MS}..${MAX_TOY_TIMER_MS}`,
      );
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
    if (
      "ends_at_ms" in d &&
      d.ends_at_ms !== null &&
      (typeof d.ends_at_ms !== "number" || !Number.isInteger(d.ends_at_ms) || d.ends_at_ms < 0)
    ) {
      throw new Error("timer.ends_at_ms must be a non-negative integer or null");
    }
    if ("ends_at" in d && d.ends_at !== null) {
      if (typeof d.ends_at === "string") {
        parseIsoToMs(d.ends_at);
      } else if (
        typeof d.ends_at !== "number" ||
        !Number.isInteger(d.ends_at) ||
        d.ends_at < 0
      ) {
        throw new Error("timer.ends_at must be an ISO-8601 string, non-negative int, or null");
      }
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

export type ArchiveSource = "discord" | "matrix";
export const VALID_ARCHIVE_SOURCES: ReadonlySet<string> = new Set(["discord", "matrix"]);

/**
 * Original provenance metadata for an imported archived message (stored strictly
 * inside AES-256-GCM ciphertext).
 *
 * Anti-spoofing invariant: callers and UIs MUST only surface `archived_origin`
 * as an attributed archive origin for channels where `channel.is_archived === true`.
 * Use `resolveArchivedOrigin()` to enforce this boundary.
 */
export interface ArchivedOrigin {
  source: ArchiveSource;
  original_author: string;
  original_author_name?: string | null;
  original_timestamp?: string | null;
  original_message_id?: string | null;
}

export function validateArchivedOrigin(origin: ArchivedOrigin): ArchivedOrigin {
  if (!VALID_ARCHIVE_SOURCES.has(origin.source)) {
    throw new Error(`Invalid ArchivedOrigin.source: ${String(origin.source)}`);
  }
  if (typeof origin.original_author !== "string" || !origin.original_author.trim()) {
    throw new Error("ArchivedOrigin.original_author must be a non-empty string");
  }
  if (origin.original_author.length > 256) {
    throw new Error("ArchivedOrigin.original_author must be <= 256 chars");
  }
  const out: ArchivedOrigin = {
    source: origin.source,
    original_author: origin.original_author,
  };
  if (origin.original_author_name !== undefined && origin.original_author_name !== null) {
    if (origin.original_author_name.length > 256) {
      throw new Error("ArchivedOrigin.original_author_name must be <= 256 chars");
    }
    out.original_author_name = origin.original_author_name;
  }
  if (origin.original_timestamp !== undefined && origin.original_timestamp !== null) {
    if (origin.original_timestamp.length > 64) {
      throw new Error("ArchivedOrigin.original_timestamp must be <= 64 chars");
    }
    out.original_timestamp = origin.original_timestamp;
  }
  if (origin.original_message_id !== undefined && origin.original_message_id !== null) {
    if (origin.original_message_id.length > 256) {
      throw new Error("ArchivedOrigin.original_message_id must be <= 256 chars");
    }
    out.original_message_id = origin.original_message_id;
  }
  return out;
}

export function parseArchivedOrigin(raw: unknown): ArchivedOrigin | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.source !== "string" || typeof obj.original_author !== "string") {
    return undefined;
  }
  try {
    return validateArchivedOrigin({
      source: obj.source as ArchiveSource,
      original_author: obj.original_author,
      original_author_name:
        typeof obj.original_author_name === "string" ? obj.original_author_name : undefined,
      original_timestamp:
        typeof obj.original_timestamp === "string" ? obj.original_timestamp : undefined,
      original_message_id:
        typeof obj.original_message_id === "string" ? obj.original_message_id : undefined,
    });
  } catch {
    return undefined;
  }
}

export type BridgeNetwork = "matrix" | "xmpp" | "discord" | "irc";
export const VALID_BRIDGE_NETWORKS: ReadonlySet<string> = new Set([
  "matrix",
  "xmpp",
  "discord",
  "irc",
]);
export const MAX_BRIDGED_HANDLE_LEN = 128;
export const MAX_BRIDGED_DISPLAY_NAME_LEN = 64;
export const MAX_BRIDGED_EXTERNAL_MSG_ID_LEN = 128;

// eslint-disable-next-line no-control-regex
const BRIDGE_CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/g;
const MATRIX_HANDLE_RE = /^@[^:\s]+:[^:\s]+$/;
const XMPP_JID_RE = /^[^@\s]+@[^@\s/]+(?:\/[^\s]+)?$/;

function sanitizeBridgeText(value: string): string {
  return value.replace(BRIDGE_CONTROL_CHAR_RE, "").trim();
}

export interface BridgeBadge {
  bot_user_id: string;
  username: string;
  display_name: string;
  network: BridgeNetwork;
  network_label: string;
}

export function validateBridgeBadge(badge: BridgeBadge): BridgeBadge {
  if (typeof badge.bot_user_id !== "string" || !sanitizeBridgeText(badge.bot_user_id)) {
    throw new Error("BridgeBadge.bot_user_id must be a non-empty string");
  }
  if (typeof badge.network !== "string" || !VALID_BRIDGE_NETWORKS.has(badge.network)) {
    throw new Error(`Invalid BridgeBadge.network: ${String(badge.network)}`);
  }
  const cleanLabel =
    typeof badge.network_label === "string" && sanitizeBridgeText(badge.network_label)
      ? sanitizeBridgeText(badge.network_label)
      : badge.network.charAt(0).toUpperCase() + badge.network.slice(1);
  return {
    bot_user_id: sanitizeBridgeText(badge.bot_user_id),
    username: typeof badge.username === "string" ? sanitizeBridgeText(badge.username) : "",
    display_name:
      typeof badge.display_name === "string" ? sanitizeBridgeText(badge.display_name) : "",
    network: badge.network,
    network_label: cleanLabel,
  };
}

export function parseBridgeBadge(raw: unknown): BridgeBadge | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.bot_user_id !== "string" || typeof obj.network !== "string") {
    return undefined;
  }
  try {
    return validateBridgeBadge({
      bot_user_id: obj.bot_user_id,
      username: typeof obj.username === "string" ? obj.username : "",
      display_name: typeof obj.display_name === "string" ? obj.display_name : "",
      network: obj.network as BridgeNetwork,
      network_label: typeof obj.network_label === "string" ? obj.network_label : "",
    });
  } catch {
    return undefined;
  }
}

export interface BridgedAuthor {
  external_network: BridgeNetwork;
  external_handle: string;
  display_name: string;
  external_message_id?: string | null;
}

export function validateBridgedAuthor(author: BridgedAuthor): BridgedAuthor {
  if (
    typeof author.external_network !== "string" ||
    !VALID_BRIDGE_NETWORKS.has(author.external_network)
  ) {
    throw new Error(
      `Invalid BridgedAuthor.external_network: ${String(author.external_network)}`,
    );
  }
  if (typeof author.external_handle !== "string") {
    throw new Error("BridgedAuthor.external_handle must be a string");
  }
  if (typeof author.display_name !== "string") {
    throw new Error("BridgedAuthor.display_name must be a string");
  }
  const handle = sanitizeBridgeText(author.external_handle);
  const displayName = sanitizeBridgeText(author.display_name);
  if (handle.length < 1 || handle.length > MAX_BRIDGED_HANDLE_LEN) {
    throw new Error(
      `BridgedAuthor.external_handle must be 1..${MAX_BRIDGED_HANDLE_LEN} chars`,
    );
  }
  if (displayName.length < 1 || displayName.length > MAX_BRIDGED_DISPLAY_NAME_LEN) {
    throw new Error(
      `BridgedAuthor.display_name must be 1..${MAX_BRIDGED_DISPLAY_NAME_LEN} chars`,
    );
  }
  const out: BridgedAuthor = {
    external_network: author.external_network,
    external_handle: handle,
    display_name: displayName,
  };
  if (author.external_message_id !== undefined && author.external_message_id !== null) {
    if (typeof author.external_message_id !== "string") {
      throw new Error("BridgedAuthor.external_message_id must be a string or null");
    }
    const cleanMsgId = sanitizeBridgeText(author.external_message_id);
    if (cleanMsgId.length > MAX_BRIDGED_EXTERNAL_MSG_ID_LEN) {
      throw new Error(
        `BridgedAuthor.external_message_id must be <= ${MAX_BRIDGED_EXTERNAL_MSG_ID_LEN} chars`,
      );
    }
    if (cleanMsgId.length > 0) {
      out.external_message_id = cleanMsgId;
    }
  }
  return out;
}

export function parseBridgedAuthor(raw: unknown): BridgedAuthor | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.external_network !== "string" ||
    typeof obj.external_handle !== "string" ||
    typeof obj.display_name !== "string"
  ) {
    return undefined;
  }
  if (
    obj.external_message_id !== undefined &&
    obj.external_message_id !== null &&
    typeof obj.external_message_id !== "string"
  ) {
    return undefined;
  }
  try {
    return validateBridgedAuthor({
      external_network: obj.external_network as BridgeNetwork,
      external_handle: obj.external_handle,
      display_name: obj.display_name,
      external_message_id:
        typeof obj.external_message_id === "string" ? obj.external_message_id : undefined,
    });
  } catch {
    return undefined;
  }
}

export interface ResolveBridgedAuthorOptions {
  activeBridges?: readonly BridgeBadge[];
  knownCampfireHandles?: Iterable<string>;
  localHomeDomain?: string | null;
}

/**
 * Enforce the canonical Phase 10 Wave 5 bridge anti-spoofing invariant.
 * Returns a sanitized `BridgedAuthor` ONLY when ALL checks pass, else `null`.
 */
export function resolveBridgedAuthor(
  authorId: string,
  rawBridgedAuthor: unknown,
  options: ResolveBridgedAuthorOptions = {},
): BridgedAuthor | null {
  if (!rawBridgedAuthor || typeof authorId !== "string") return null;
  const normAuthorId = authorId.trim().toLowerCase();
  const activeBridges = options.activeBridges ?? [];
  if (!normAuthorId || activeBridges.length === 0) return null;

  let matchedBadge: BridgeBadge | undefined;
  for (const entry of activeBridges) {
    const badge = parseBridgeBadge(entry);
    if (badge && badge.bot_user_id.toLowerCase() === normAuthorId) {
      matchedBadge = badge;
      break;
    }
  }
  if (!matchedBadge) return null;

  const ba = parseBridgedAuthor(rawBridgedAuthor);
  if (!ba) return null;
  if (ba.external_network !== matchedBadge.network) return null;

  if (ba.external_network === "matrix" && !MATRIX_HANDLE_RE.test(ba.external_handle)) {
    return null;
  }
  if (ba.external_network === "xmpp" && !XMPP_JID_RE.test(ba.external_handle)) {
    return null;
  }

  const candidateHandle = ba.external_handle.replace(/^@+/, "").toLowerCase();
  const candidateName = ba.display_name.replace(/^@+/, "").toLowerCase();
  const candidates = new Set<string>([candidateHandle, candidateName]);
  if (ba.external_network === "xmpp") {
    const slashIdx = candidateHandle.indexOf("/");
    candidates.add(slashIdx >= 0 ? candidateHandle.slice(0, slashIdx) : candidateHandle);
  }
  if (ba.external_network === "matrix") {
    candidates.add(candidateHandle.replace(":", "@"));
  }

  if (options.knownCampfireHandles) {
    const normKnown = new Set<string>();
    for (const h of options.knownCampfireHandles) {
      if (typeof h === "string" && h.trim()) {
        normKnown.add(h.trim().replace(/^@+/, "").toLowerCase());
      }
    }
    for (const c of candidates) {
      if (normKnown.has(c)) return null;
    }
  }

  const normHome =
    typeof options.localHomeDomain === "string"
      ? options.localHomeDomain.trim().replace(/^@+/, "").toLowerCase()
      : "";
  if (normHome) {
    const atSuffix = `@${normHome}`;
    const colonSuffix = `:${normHome}`;
    for (const c of candidates) {
      if (c.endsWith(atSuffix) || c.endsWith(colonSuffix)) return null;
    }
  }

  return ba;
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
  archived_origin?: ArchivedOrigin;
  bridged_author?: BridgedAuthor;
  attachments?: Record<string, unknown>[];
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
  home_domain?: string;
  federation_enabled?: boolean;
  dm_federation_policy?: string;
  constellation_nexus_ids?: string[];
}

export interface WellKnownServerInfo {
  domain: string;
  api_base_url: string;
  api_version: string;
  pqc_suite_version: string;
  server_sig_fingerprint_sha384: string;
  federation_enabled: boolean;
  constellation_nexus_ids?: string[];
}

export interface FederationPeer {
  domain: string;
  community_name: string;
  fingerprint_sha384: string;
  status: string;
  allow_campfires: boolean;
  allow_text_channels: boolean;
  allow_stream_broadcast: boolean;
  max_concurrent_guests: number;
}

export interface UserPublic {
  id: string;
  username: string;
  display_name: string;
  home_domain: string;
  handle: string;
  role: string;
  is_bot: boolean;
  is_remote: boolean;
  has_avatar: boolean;
  avatar_sha256: string | null;
  mfa_enabled: boolean;
  default_avatar_preset_id: string | null;
}

export interface GuestPassportResponse {
  passport: string;
  target_domain: string;
  expires_in_seconds: number;
  exp: number;
  jti: string;
}

export interface GuestChannelSummary {
  id: string;
  name: string;
  type: string;
  federation_access: string;
  current_key_epoch: number;
  max_occupants: number;
  scene_id: string | null;
}

export interface GuestExchangeResponse {
  access_token: string;
  expires_in_seconds: number;
  user: UserPublic;
  device_id: string;
  peer_domain: string;
  accessible_channels: GuestChannelSummary[];
  allow_stream_broadcast?: boolean;
}

export interface GuestChannelEnterResponse {
  channel_id: string;
  min_epoch: number;
  current_key_epoch: number;
  cek_rotation_required: boolean;
  expires_at: string;
}

export interface GuestChannelLeaveResponse {
  channel_id: string;
  left: boolean;
  cek_rotation_required: boolean;
}

export interface ReadState {
  channel_id: string;
  last_read_message_id: string | null;
  unread_count: number;
  muted: boolean;
  updated_at: string;
}

export interface UserDirectoryEntry {
  id: string;
  username: string;
  home_domain: string;
  handle: string;
  display_name: string;
  role: string;
  is_bot: boolean;
  is_remote: boolean;
  has_avatar: boolean;
  avatar_sha256: string | null;
  presence: string | null;
}

export interface UserDirectoryPage {
  items: UserDirectoryEntry[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface AvatarResult {
  notModified: boolean;
  data: Uint8Array | null;
  mimeType: string | null;
  etag: string | null;
}

export interface CustomEmoji {
  id: string;
  shortcode: string;
  epoch: number;
  wrapped_fek_b64: string;
  nonce_b64: string;
  sender_device_id: string;
  sender_sig_b64: string;
  created_by: string | null;
  created_at: string;
}

export interface FriendEntry {
  id: string;
  peer_user_id: string | null;
  peer_handle: string;
  peer_domain: string;
  status: string;
  display_name: string | null;
  presence: string | null;
  intro_trust_tier?: string;
  is_quarantined?: boolean;
  issuer_nexus_id?: string | null;
}

export interface FederationSpamSignalSummary {
  origin_domain: string;
  unique_reporters_24h: number;
  total_signals: number;
  latest_signal_at: string;
  issuer_nexus_id: string | null;
  issuer_nexus_url: string | null;
  is_blocked: boolean;
  block_expires_at: string | null;
  block_reason: string | null;
}

export interface DeviceKey {
  user_id: string;
  username: string;
  device_id: string;
  ik_sig_pub: Uint8Array;
  dk_kem_pub: Uint8Array;
  device_self_sig: Uint8Array;
  fingerprint_sha384: string;
  is_bot?: boolean;
  home_domain?: string | null;
  is_guest?: boolean;
}

export type ChannelDeviceKeyPublic = DeviceKey;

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
  is_listed?: boolean;
  is_archived?: boolean;
  federation_access?: string;
  active_bridges?: BridgeBadge[];
}

export interface CreateChannelOptions {
  name: string;
  type?: string;
  is_private?: boolean;
  is_archived?: boolean;
  is_listed?: boolean;
  position?: number;
  federation_access?: string;
  theme_tag?: string | null;
  scene_id?: string | null;
  max_occupants?: number;
  member_ids?: string[];
  creator_device_id?: string;
}

export interface UpdateChannelOptions {
  name?: string;
  is_private?: boolean;
  is_archived?: boolean;
  is_listed?: boolean;
  position?: number;
  federation_access?: string;
  theme_tag?: string | null;
  scene_id?: string | null;
  max_occupants?: number;
}

export interface ImportMessageItem {
  id?: string;
  envelope?: MessageEnvelope;
  body?: string;
  archived_origin?: ArchivedOrigin;
  attachments?: Record<string, unknown>[];
  reply_to_id?: string | null;
  message_type?: "default" | "system";
  created_at?: string | null;
  attachment_ids?: string[];
}

export interface ImportBatchResponse {
  channel_id: string;
  imported_count: number;
  skipped_duplicate_count: number;
  imported_ids: string[];
}

// ---------------------------------------------------------------------------
// Phase 9: "The Campsite" Discovery Graph & Nexus Models
// ---------------------------------------------------------------------------

export interface ListedRoomSummary {
  channel_id: string;
  name: string;
  type: string;
  scene_id: string | null;
  theme_tag: string | null;
  federation_access: string;
  occupant_count: number;
  max_occupants: number;
}

export interface ServerCard {
  schema_version: number;
  domain: string;
  api_base_url: string;
  community_name: string;
  description: string;
  tags: string[];
  public_link: string | null;
  require_invite: boolean;
  server_sig_public_key: string;
  server_sig_fingerprint_sha384: string;
  listed_rooms: ListedRoomSummary[];
  linked_portals: string[];
  issued_at: string;
  expires_at: string;
}

export interface VerifiedServerCard {
  domain: string;
  card: ServerCard;
  signature: string;
  fingerprint_sha384: string;
  issued_at: Date;
  expires_at: Date;
  raw_card: Record<string, unknown>;
  /** True when PQ signature verification succeeded; false when fetched with verify=false. */
  signature_verified?: boolean;
}

export interface DirectoryCardEntry {
  hop_distance: number;
  card: ServerCard;
  signature: string;
  verified?: VerifiedServerCard | null;
}

export interface DirectoryResponse {
  local_card: VerifiedServerCard | null;
  cards: DirectoryCardEntry[];
}

export interface NexusEdge {
  source: string;
  target: string;
}

export interface NexusDirectoryResponse {
  cards: VerifiedServerCard[];
  edges: NexusEdge[];
  total: number;
  /** ISO-8601 UTC timestamp string returned by campfire-nexus. */
  generated_at: string;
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
  archived_origin?: ArchivedOrigin | null;
  bridged_author?: BridgedAuthor | null;
  deniable?: boolean;
  requires_delivery_ack?: boolean;
}

/**
 * Enforce the archive anti-spoofing invariant: `archived_origin` is ONLY
 * surfaced as attributed provenance when `channelIsArchived === true`.
 */
export function resolveArchivedOrigin(
  messageOrEnvelope: DecryptedMessage | MessageEnvelope,
  channelIsArchived: boolean,
): ArchivedOrigin | null {
  if (!channelIsArchived) return null;
  if ("envelope" in messageOrEnvelope) {
    return messageOrEnvelope.archived_origin ?? messageOrEnvelope.envelope.archived_origin ?? null;
  }
  return messageOrEnvelope.archived_origin ?? null;
}

export type UndecryptableMessageReason =
  | "missing_key"
  | "unknown_device"
  | "invalid_signature"
  | "decrypt_failed";

export interface UndecryptableMessageEntry {
  id: string;
  channel_id: string;
  author_id: string;
  sender_device_id: string;
  epoch: number;
  created_at: string | null;
  reason: UndecryptableMessageReason;
  detail: string;
}

export interface MessageHistoryPage {
  /** Decrypted messages in server order (newest-first, DESC). */
  messages: DecryptedMessage[];
  has_more: boolean;
  next_before_id: string | null;
  next_before_created_at: string | null;
  skipped: UndecryptableMessageEntry[];
  missing_epochs: number[];
}

export interface ListMessagesOptions {
  /** When true, `listMessages()` returns a `MessageHistoryPage` instead of `DecryptedMessage[]`. */
  paginated?: boolean;
  limit?: number;
  before?: string;
  beforeId?: string;
  beforeCreatedAt?: string;
  requireValidSignature?: boolean;
  /** Default true: skip rows that fail key/device/signature checks instead of aborting the whole page. TOFU mismatches are never skipped. */
  skipUndecryptable?: boolean;
  /** Default true: attempt one fetchAndUnwrapEnvelopes(channelId, 1) on first missing-epoch row. */
  autoFetchEnvelopes?: boolean;
  /** Default false: allow omitted `sender_sig` strictly for 1:1 direct messages (`deniable_dm_v1`). */
  allowDeniable1to1?: boolean;
  /** Default false: anti-spoofing gate — only surface `archived_origin` when the channel is archived. */
  channelIsArchived?: boolean;
  /** Authorized bridge bots for the channel (anti-spoofing gate for `bridged_author`). */
  activeBridges?: readonly BridgeBadge[];
  /** Known local/federated Campfire handles (`user@domain`) rejected as bridged authors. */
  knownCampfireHandles?: Iterable<string>;
  /** Local home domain rejected when used as `@<home>` or `:<home>` suffix on bridged authors. */
  localHomeDomain?: string | null;
}

import { unpadMessagePayload } from "./privacy.ts";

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
  disappearing_ttl_seconds?: number | null;
  retention_mode?: string;
  peer_trust_tier?: "local" | "peered" | "constellation" | "lease" | "open";
  is_peered_domain?: boolean;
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

export function buildTextEnvelope(
  body: string,
  options?: {
    archived_origin?: ArchivedOrigin | null;
    bridged_author?: BridgedAuthor | null;
    attachments?: Record<string, unknown>[] | null;
  },
): MessageEnvelope {
  if (body.length > MAX_BODY_LEN) throw new Error(`body exceeds ${MAX_BODY_LEN} chars`);
  const env: MessageEnvelope = { v: 1, kind: "text", body };
  if (options?.archived_origin) {
    env.archived_origin = validateArchivedOrigin(options.archived_origin);
  }
  if (options?.bridged_author) {
    env.bridged_author = validateBridgedAuthor(options.bridged_author);
  }
  if (options?.attachments !== undefined && options?.attachments !== null) {
    env.attachments = options.attachments.map((a) => ({ ...a }));
  }
  return env;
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

export function encodeEnvelope(envelope: MessageEnvelope): Uint8Array {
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
  if (envelope.archived_origin) {
    out.archived_origin = validateArchivedOrigin(envelope.archived_origin);
  }
  if (envelope.bridged_author) {
    out.bridged_author = validateBridgedAuthor(envelope.bridged_author);
  }
  if (envelope.attachments !== undefined) {
    out.attachments = envelope.attachments.map((a) => ({ ...a }));
  }
  return utf8Encode(JSON.stringify(out));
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

export function parseMessageEnvelope(
  plaintext: Uint8Array,
  options: { unpad?: boolean } = {},
): MessageEnvelope {
  const unpad = options.unpad ?? true;
  const text = utf8Decode(unpad ? unpadMessagePayload(plaintext) : plaintext);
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
          try {
            const candidate: ToyEvent = {
              toy_id: rawToy.toy_id as ToyId,
              action: rawToy.action,
              data: normalizeToyData(
                rawToy.toy_id,
                rawToy.data ? (rawToy.data as Record<string, unknown>) : {},
              ),
              summary_body: body,
            };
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
        try {
          const candidate: ToyEvent = {
            toy_id: obj.toy as ToyId,
            action,
            data: normalizeToyData(obj.toy, toyData),
            summary_body: body,
          };
          validateToyEvent(candidate);
          toy = candidate;
        } catch {
          toy = undefined;
        }
      }
    }
    const archivedOrigin = parseArchivedOrigin(obj.archived_origin);
    const bridgedAuthor = parseBridgedAuthor(obj.bridged_author);
    const attachments = Array.isArray(obj.attachments)
      ? obj.attachments.filter(
          (a): a is Record<string, unknown> =>
            Boolean(a && typeof a === "object" && !Array.isArray(a)),
        )
      : undefined;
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
      ...(archivedOrigin ? { archived_origin: archivedOrigin } : {}),
      ...(bridgedAuthor ? { bridged_author: bridgedAuthor } : {}),
      ...(attachments !== undefined ? { attachments } : {}),
      raw: obj,
    };
  } catch {
    return { v: 1, kind: "text", body: text };
  }
}

// ---------------------------------------------------------------------------
// Phase 9.8: DM Calling, Federated DM Attachments & P2P File Transfer Models
// ---------------------------------------------------------------------------

export type DmCallType = "audio" | "video";
export type DmCallStatus = "ringing" | "active" | "ended";
export type P2pSignalType =
  | "offer"
  | "accept"
  | "decline"
  | "cancel"
  | "sdp_offer"
  | "sdp_answer"
  | "ice_candidate";

export interface AttachmentSummary {
  attachment_id: string;
  ciphertext_byte_size: number;
  has_preview: boolean;
  origin_domain: string | null;
}

export interface DmCallState {
  call_id: string;
  dm_id: string;
  initiator_id: string;
  initiator_handle: string;
  call_type: DmCallType;
  status: string;
  host_domain: string;
  host_api_base_url: string;
  is_federated: boolean;
  is_group: boolean;
  ring_expires_in_seconds: number;
  ringing_user_ids: string[];
  accepted_user_ids: string[];
  declined_user_ids: string[];
  created_at: string;
}

export interface FederatedCallJoinInfo {
  host_domain: string;
  host_api_base_url: string;
  passport?: string;
  dm_id: string;
  relay_only?: boolean;
  proxied_join?: Record<string, unknown> | null;
  relay_ice_servers?: IceServerConfig[];
  proxied_ws_path?: string | null;
}

export interface DmCallAcceptResult {
  call: DmCallState;
  federated_join: FederatedCallJoinInfo | null;
}

export interface DmCallActionResult {
  call: DmCallState;
  ended: boolean;
  reason: string | null;
}

export interface DmCallJoinResult {
  livekit_url: string;
  token: string;
  room_name: string;
  expires_in_seconds: number;
  reservation_expires_in_seconds: number;
  current_key_epoch: number;
  mek: Uint8Array | null;
  is_federated: boolean;
  host_domain: string | null;
  room_snapshot: Record<string, unknown>;
  relay_only?: boolean;
  relay_ice_servers?: IceServerConfig[];
}

export interface IceServerConfig {
  urls: string[];
  username: string | null;
  credential: string | null;
}

export interface P2pSignalEnvelope {
  dm_id: string;
  transfer_id: string;
  sender_user_id: string;
  sender_device_id: string;
  target_user_id: string;
  target_device_id: string | null;
  signal_type: P2pSignalType;
  epoch: number;
  nonce: string;
  ciphertext: string;
  sender_sig: string;
}

export interface P2pFileOffer {
  transfer_id: string;
  filename: string;
  size_bytes: number;
  sha384: string;
  file_key_b64: string;
  mime: string;
  chunk_size: number;
}

const P2P_OFFER_HEX_SHA384_RE = /^[0-9a-f]{96}$/;

export function validateP2pFileOffer(offer: P2pFileOffer): void {
  if (!offer.transfer_id || offer.transfer_id.includes("|")) {
    throw new Error("P2pFileOffer.transfer_id must be non-empty and contain no '|'");
  }
  if (!Number.isInteger(offer.size_bytes) || offer.size_bytes < 0) {
    throw new RangeError(`P2pFileOffer.size_bytes must be an integer >= 0, got ${offer.size_bytes}`);
  }
  if (!Number.isInteger(offer.chunk_size) || offer.chunk_size < 1) {
    throw new RangeError(`P2pFileOffer.chunk_size must be an integer >= 1, got ${offer.chunk_size}`);
  }
  if (!P2P_OFFER_HEX_SHA384_RE.test(offer.sha384)) {
    throw new Error("P2pFileOffer.sha384 must be 96 lowercase hex chars");
  }
  if (!offer.file_key_b64) {
    throw new Error("P2pFileOffer.file_key_b64 must be non-empty");
  }
}

// ---------------------------------------------------------------------------
// Phase 10 Wave 2: Hearth Rituals & Push Wakeup Models
// ---------------------------------------------------------------------------

export type PushTransport = "webpush" | "unifiedpush";
export const VALID_PUSH_TRANSPORTS: ReadonlySet<string> = new Set(["webpush", "unifiedpush"]);

export interface HearthSpark {
  spark_id: string;
  user_id: string;
  channel_id: string;
  sender_device_id: string | null;
  epoch: number | null;
  note_nonce: string | null;
  note_ciphertext: string | null;
  sender_sig: string | null;
  expires_at: string;
  created_at: string;
}

export interface LitChannel {
  channel_id: string;
  spark_count: number;
  participant_count: number;
  is_lit: boolean;
  ember_warmth: number;
  lit_since: string | null;
}

export interface HearthStatus {
  sparks: HearthSpark[];
  lit_channels: LitChannel[];
  lit_threshold: number;
  my_spark: HearthSpark | null;
}

export interface NotificationPreferences {
  push_enabled: boolean;
  sparks_enabled: boolean;
  campfire_lit_enabled: boolean;
  quiet_hours_enabled?: boolean;
  quiet_hours_start: string | null;
  quiet_hours_end: string | null;
  timezone: string;
  updated_at: string;
}

export interface PushSubscription {
  subscription_id: string;
  endpoint: string;
  transport: string;
  device_id: string | null;
  created_at: string;
  last_used_at: string | null;
}

export function parseHearthSpark(raw: Record<string, any>): HearthSpark {
  return {
    spark_id: String(raw.id ?? raw.spark_id),
    user_id: String(raw.user_id),
    channel_id: String(raw.channel_id ?? ""),
    sender_device_id:
      raw.sender_device_id !== null && raw.sender_device_id !== undefined
        ? String(raw.sender_device_id)
        : null,
    epoch:
      raw.epoch !== null && raw.epoch !== undefined ? Number(raw.epoch) : null,
    note_nonce:
      raw.note_nonce !== null && raw.note_nonce !== undefined
        ? String(raw.note_nonce)
        : null,
    note_ciphertext:
      raw.note_ciphertext !== null && raw.note_ciphertext !== undefined
        ? String(raw.note_ciphertext)
        : null,
    sender_sig:
      raw.sender_sig !== null && raw.sender_sig !== undefined
        ? String(raw.sender_sig)
        : null,
    expires_at: String(raw.expires_at ?? ""),
    created_at: String(raw.created_at ?? ""),
  };
}

export function parseLitChannel(raw: Record<string, any>): LitChannel {
  return {
    channel_id: String(raw.channel_id),
    spark_count: Number(raw.spark_count ?? 0),
    participant_count: Number(raw.participant_count ?? 0),
    is_lit: Boolean(raw.is_lit ?? false),
    ember_warmth: Number(raw.ember_warmth ?? 0),
    lit_since:
      raw.lit_since !== null && raw.lit_since !== undefined ? String(raw.lit_since) : null,
  };
}

export function parseHearthStatus(raw: Record<string, any>): HearthStatus {
  return {
    sparks: Array.isArray(raw.sparks)
      ? raw.sparks
          .filter((s: unknown): s is Record<string, any> => Boolean(s && typeof s === "object"))
          .map(parseHearthSpark)
      : [],
    lit_channels: Array.isArray(raw.lit_channels)
      ? raw.lit_channels
          .filter((c: unknown): c is Record<string, any> => Boolean(c && typeof c === "object"))
          .map(parseLitChannel)
      : [],
    lit_threshold: Number(raw.lit_threshold ?? 2),
    my_spark:
      raw.my_spark && typeof raw.my_spark === "object"
        ? parseHearthSpark(raw.my_spark as Record<string, any>)
        : null,
  };
}

export function parseNotificationPreferences(
  raw: Record<string, any>,
): NotificationPreferences {
  const fmtMin = (v: unknown): string | null => {
    if (v === null || v === undefined || !Number.isFinite(Number(v))) return null;
    const m = Math.min(1439, Math.max(0, Math.round(Number(v))));
    return `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
  };
  return {
    push_enabled: Boolean(raw.push_enabled ?? false),
    sparks_enabled: Boolean(raw.notify_sparks ?? raw.sparks_enabled ?? true),
    campfire_lit_enabled: Boolean(raw.notify_campfire_lit ?? raw.campfire_lit_enabled ?? true),
    quiet_hours_enabled: Boolean(raw.quiet_hours_enabled),
    quiet_hours_start:
      raw.quiet_hours_start !== null && raw.quiet_hours_start !== undefined
        ? String(raw.quiet_hours_start)
        : fmtMin(raw.quiet_hours_start_min),
    quiet_hours_end:
      raw.quiet_hours_end !== null && raw.quiet_hours_end !== undefined
        ? String(raw.quiet_hours_end)
        : fmtMin(raw.quiet_hours_end_min),
    timezone: String(raw.timezone ?? "UTC"),
    updated_at: String(raw.updated_at ?? ""),
  };
}

export function parsePushSubscription(raw: Record<string, any>): PushSubscription {
  return {
    subscription_id: String(raw.id ?? raw.subscription_id),
    endpoint: String(raw.endpoint_url ?? raw.endpoint_origin ?? raw.endpoint ?? ""),
    transport: String(raw.kind ?? raw.transport ?? "webpush"),
    device_id:
      raw.device_id !== null && raw.device_id !== undefined ? String(raw.device_id) : null,
    created_at: String(raw.created_at ?? ""),
    last_used_at:
      raw.last_used_at !== null && raw.last_used_at !== undefined
        ? String(raw.last_used_at)
        : null,
  };
}

// ---------------------------------------------------------------------------
// Phase 10 Wave 3: Async Hearth Traces & Ember Warmth Models
// ---------------------------------------------------------------------------

export type TraceKind = "pin_note" | "pin_image" | "audio_postcard";
export const VALID_TRACE_KINDS: ReadonlySet<string> = new Set([
  "pin_note",
  "pin_image",
  "audio_postcard",
]);

export interface HearthTrace {
  trace_id: string;
  channel_id: string;
  surface_id: string;
  author_id: string;
  trace_kind: string;
  epoch: number;
  sender_device_id: string | null;
  ttl_hours: number;
  meta_nonce: string;
  meta_ciphertext: string;
  sender_sig: string;
  expected_blob_bytes: number;
  blob_uploaded: boolean;
  expires_at: string;
  created_at: string;
}

export interface ChannelTracesResponse {
  channel_id: string;
  ember_warmth: number;
  ember_tier: string;
  traces: HearthTrace[];
}

export function parseHearthTrace(raw: Record<string, any>): HearthTrace {
  return {
    trace_id: String(raw.id ?? raw.trace_id),
    channel_id: String(raw.channel_id ?? ""),
    surface_id: String(raw.surface_id ?? ""),
    author_id: String(raw.author_id ?? raw.user_id ?? ""),
    trace_kind: String(raw.trace_kind ?? ""),
    epoch: Number(raw.epoch ?? 1),
    sender_device_id:
      raw.sender_device_id !== null && raw.sender_device_id !== undefined
        ? String(raw.sender_device_id)
        : null,
    ttl_hours: Number(raw.ttl_hours ?? 24),
    meta_nonce: String(raw.meta_nonce ?? ""),
    meta_ciphertext: String(raw.meta_ciphertext ?? ""),
    sender_sig: String(raw.sender_sig ?? ""),
    expected_blob_bytes: Number(raw.expected_blob_bytes ?? 0),
    blob_uploaded: Boolean(raw.blob_uploaded ?? false),
    expires_at: String(raw.expires_at ?? ""),
    created_at: String(raw.created_at ?? ""),
  };
}

export function parseChannelTracesResponse(
  raw: Record<string, any>,
): ChannelTracesResponse {
  return {
    channel_id: String(raw.channel_id),
    ember_warmth: Number(raw.ember_warmth ?? 0),
    ember_tier: String(raw.ember_tier ?? "cold"),
    traces: Array.isArray(raw.traces)
      ? raw.traces
          .filter((t: unknown): t is Record<string, any> => Boolean(t && typeof t === "object"))
          .map(parseHearthTrace)
      : [],
  };
}

// ---------------------------------------------------------------------------
// Phase 11 Wave 1: Spatial Booth Sub-Key Exchange & Presence Postures
// ---------------------------------------------------------------------------

export type PresencePosture = "open" | "listening" | "heads_down";
export const VALID_POSTURES: ReadonlySet<string> = new Set([
  "open",
  "listening",
  "heads_down",
]);

export interface BoothState {
  channel_id: string;
  booth_id: string | null;
  booth_epoch: number;
  members: string[];
  key_leader_user_id?: string | null;
}

export interface BoothKeyEnvelope {
  recipient_device_id: string;
  kem_ciphertext: string;
  wrapped_booth_key: string;
  sender_sig: string;
  channel_id?: string;
  booth_id?: string;
  booth_epoch?: number;
  sender_user_id?: string;
  sender_device_id?: string;
  sender_ik_sig_pub?: string | null;
  sender_dk_kem_pub?: string | null;
  sender_device_self_sig?: string | null;
}

export function parseBoothState(raw: Record<string, any>, fallbackChannelId = ""): BoothState {
  const rawBid = "booth_id" in raw ? raw.booth_id : raw.active_booth_id;
  const rawEpoch = "booth_epoch" in raw ? raw.booth_epoch : raw.epoch;
  const rawMembers =
    raw.occupant_ids ?? raw.members ?? raw.member_ids ?? raw.user_ids ?? [];
  const rawLeader = raw.key_leader_user_id;
  return {
    channel_id: String(raw.channel_id ?? fallbackChannelId),
    booth_id: rawBid !== null && rawBid !== undefined ? String(rawBid) : null,
    booth_epoch: rawEpoch !== null && rawEpoch !== undefined ? Number(rawEpoch) : 0,
    members: Array.isArray(rawMembers) ? rawMembers.map((m) => String(m)) : [],
    key_leader_user_id:
      rawLeader !== null && rawLeader !== undefined ? String(rawLeader) : null,
  };
}

export function parseBoothKeyEnvelope(
  raw: Record<string, any>,
  defaults: { channelId?: string; boothId?: string; boothEpoch?: number } = {},
): BoothKeyEnvelope {
  const rawEpoch = "booth_epoch" in raw ? raw.booth_epoch : raw.epoch;
  return {
    recipient_device_id: String(raw.recipient_device_id),
    kem_ciphertext: String(raw.kem_ciphertext),
    wrapped_booth_key: String(raw.wrapped_booth_key),
    sender_sig: String(raw.sender_sig),
    channel_id: String(raw.channel_id ?? defaults.channelId ?? ""),
    booth_id: String(raw.booth_id ?? defaults.boothId ?? ""),
    booth_epoch:
      rawEpoch !== null && rawEpoch !== undefined ? Number(rawEpoch) : (defaults.boothEpoch ?? 0),
    sender_user_id: String(raw.sender_user_id ?? ""),
    sender_device_id: String(raw.sender_device_id ?? ""),
    sender_ik_sig_pub:
      raw.sender_ik_sig_pub !== null && raw.sender_ik_sig_pub !== undefined
        ? String(raw.sender_ik_sig_pub)
        : null,
    sender_dk_kem_pub:
      raw.sender_dk_kem_pub !== null && raw.sender_dk_kem_pub !== undefined
        ? String(raw.sender_dk_kem_pub)
        : null,
    sender_device_self_sig:
      raw.sender_device_self_sig !== null && raw.sender_device_self_sig !== undefined
        ? String(raw.sender_device_self_sig)
        : null,
  };
}

// ---------------------------------------------------------------------------
// Phase 12 Wave 1: Media Sync (Bard & Co-Watch) and Rich Activity Presence
// ---------------------------------------------------------------------------

export type BardSourceKind = "jukebox" | "local_stream";
export const VALID_BARD_SOURCE_KINDS: ReadonlySet<string> = new Set([
  "jukebox",
  "local_stream",
]);

export type BardTransportAction =
  | "enable"
  | "disable"
  | "play"
  | "pause"
  | "seek"
  | "next"
  | "prev"
  | "clear"
  | "claim_aux";
export const VALID_BARD_TRANSPORT_ACTIONS: ReadonlySet<string> = new Set([
  "enable",
  "disable",
  "play",
  "pause",
  "seek",
  "next",
  "prev",
  "clear",
  "claim_aux",
]);

export type CoWatchTransportAction = "start" | "stop" | "play" | "pause" | "seek";
export const VALID_COWATCH_TRANSPORT_ACTIONS: ReadonlySet<string> = new Set([
  "start",
  "stop",
  "play",
  "pause",
  "seek",
]);

export type CoWatchHandoffAction = "offer" | "accept" | "decline" | "cancel";
export const VALID_COWATCH_HANDOFF_ACTIONS: ReadonlySet<string> = new Set([
  "offer",
  "accept",
  "decline",
  "cancel",
]);

export type ActivityVisibility = "friends_only" | "all_communities";
export const VALID_ACTIVITY_VISIBILITIES: ReadonlySet<string> = new Set([
  "friends_only",
  "all_communities",
]);

export type MediaActivityWsEventType =
  | "bard_state_updated"
  | "cowatch_state_updated"
  | "activity_updated";
export const MEDIA_ACTIVITY_WS_EVENTS: ReadonlySet<string> = new Set([
  "bard_state_updated",
  "cowatch_state_updated",
  "activity_updated",
]);

export const MAX_ACTIVITY_APP_ID = 2_147_483_647;
export const MAX_ACTIVITY_TITLE_LEN = 128;
// eslint-disable-next-line no-control-regex
const ACTIVITY_CONTROL_CHARS_RE = /[\x00-\x1f\x7f-\x9f]/g;

export function validateActivityAppId(value: unknown): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > MAX_ACTIVITY_APP_ID
  ) {
    throw new TypeError(
      `ActivityStatus.app_id must be an integer between 1 and ${MAX_ACTIVITY_APP_ID}`,
    );
  }
  return value;
}

function sanitizeActivityTitle(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const cleaned = String(value).replace(ACTIVITY_CONTROL_CHARS_RE, "").trim();
  return cleaned.length > 0 ? cleaned : null;
}

export interface BardQueueItem {
  item_id: string;
  source_kind: BardSourceKind;
  jukebox_track_id: string | null;
  title_ciphertext: string | null;
  duration_ms: number;
  queued_by_user_id: string;
  queued_at_ms: number;
}

export interface BardState {
  enabled: boolean;
  controller_user_id: string | null;
  queue: BardQueueItem[];
  current_index: number;
  playing: boolean;
  position_ms: number;
  updated_at_ms: number;
}

export interface CoWatchState {
  active: boolean;
  presenter_user_id: string | null;
  surface_id: string | null;
  playing: boolean;
  position_ms: number;
  playback_rate: number;
  max_bitrate_kbps: number;
  updated_at_ms: number;
  pending_handoff_to_user_id: string | null;
}

export interface MediaSyncSnapshot {
  channel_id: string;
  bard: BardState;
  cowatch: CoWatchState;
}

export interface ActivityStatus {
  title: string | null;
  app_id: number;
  started_at: string | null;
}

export type ParsedMediaActivityWsEvent =
  | {
      type: "bard_state_updated";
      channel_id: string;
      bard: BardState;
      actor_user_id?: string;
    }
  | {
      type: "cowatch_state_updated";
      channel_id: string;
      cowatch: CoWatchState;
      actor_user_id?: string;
    }
  | {
      type: "activity_updated";
      user_id: string;
      activity: ActivityStatus | null;
      visibility?: ActivityVisibility;
    };

export function parseBardQueueItem(raw: Record<string, any>): BardQueueItem {
  const itemId = String(raw.item_id ?? "");
  if (!itemId.trim()) {
    throw new Error("BardQueueItem.item_id must be a non-empty string");
  }
  const sourceKind = String(raw.source_kind ?? "");
  if (!VALID_BARD_SOURCE_KINDS.has(sourceKind)) {
    throw new Error(
      `Invalid BardQueueItem.source_kind: '${sourceKind}'; expected one of ${[...VALID_BARD_SOURCE_KINDS].sort().join(", ")}`,
    );
  }
  const durationMs =
    raw.duration_ms !== null && raw.duration_ms !== undefined ? Number(raw.duration_ms) : 0;
  const queuedAtMs =
    raw.queued_at_ms !== null && raw.queued_at_ms !== undefined ? Number(raw.queued_at_ms) : 0;
  if (!Number.isInteger(durationMs) || durationMs < 0) {
    throw new Error("BardQueueItem.duration_ms must be a non-negative integer");
  }
  if (!Number.isInteger(queuedAtMs) || queuedAtMs < 0) {
    throw new Error("BardQueueItem.queued_at_ms must be a non-negative integer");
  }
  return {
    item_id: itemId,
    source_kind: sourceKind as BardSourceKind,
    jukebox_track_id:
      raw.jukebox_track_id !== null && raw.jukebox_track_id !== undefined
        ? String(raw.jukebox_track_id)
        : null,
    title_ciphertext:
      raw.title_ciphertext !== null && raw.title_ciphertext !== undefined
        ? String(raw.title_ciphertext)
        : null,
    duration_ms: durationMs,
    queued_by_user_id:
      raw.queued_by_user_id !== null && raw.queued_by_user_id !== undefined
        ? String(raw.queued_by_user_id)
        : "",
    queued_at_ms: queuedAtMs,
  };
}

export function parseBardState(raw: Record<string, any>): BardState {
  const rawQueue = Array.isArray(raw.queue) ? raw.queue : [];
  return {
    enabled: Boolean(raw.enabled ?? false),
    controller_user_id:
      raw.controller_user_id !== null && raw.controller_user_id !== undefined
        ? String(raw.controller_user_id)
        : null,
    queue: rawQueue
      .filter((item): item is Record<string, any> => Boolean(item && typeof item === "object"))
      .map(parseBardQueueItem),
    current_index:
      raw.current_index !== null && raw.current_index !== undefined ? Number(raw.current_index) : 0,
    playing: Boolean(raw.playing ?? false),
    position_ms:
      raw.position_ms !== null && raw.position_ms !== undefined ? Number(raw.position_ms) : 0,
    updated_at_ms:
      raw.updated_at_ms !== null && raw.updated_at_ms !== undefined ? Number(raw.updated_at_ms) : 0,
  };
}

export function parseCoWatchState(raw: Record<string, any>): CoWatchState {
  return {
    active: Boolean(raw.active ?? false),
    presenter_user_id:
      raw.presenter_user_id !== null && raw.presenter_user_id !== undefined
        ? String(raw.presenter_user_id)
        : null,
    surface_id:
      raw.surface_id !== null && raw.surface_id !== undefined
        ? String(raw.surface_id)
        : null,
    playing: Boolean(raw.playing ?? false),
    position_ms:
      raw.position_ms !== null && raw.position_ms !== undefined ? Number(raw.position_ms) : 0,
    playback_rate:
      raw.playback_rate !== null && raw.playback_rate !== undefined
        ? Number(raw.playback_rate)
        : 1.0,
    max_bitrate_kbps:
      raw.max_bitrate_kbps !== null && raw.max_bitrate_kbps !== undefined
        ? Number(raw.max_bitrate_kbps)
        : 0,
    updated_at_ms:
      raw.updated_at_ms !== null && raw.updated_at_ms !== undefined ? Number(raw.updated_at_ms) : 0,
    pending_handoff_to_user_id:
      raw.pending_handoff_to_user_id !== null && raw.pending_handoff_to_user_id !== undefined
        ? String(raw.pending_handoff_to_user_id)
        : null,
  };
}

export function parseMediaSyncSnapshot(
  raw: Record<string, any>,
  fallbackChannelId = "",
): MediaSyncSnapshot {
  const rawBard = raw.bard && typeof raw.bard === "object" ? raw.bard : {};
  const rawCowatch = raw.cowatch && typeof raw.cowatch === "object" ? raw.cowatch : {};
  return {
    channel_id: String(raw.channel_id ?? fallbackChannelId),
    bard: parseBardState(rawBard as Record<string, any>),
    cowatch: parseCoWatchState(rawCowatch as Record<string, any>),
  };
}

export function parseActivityStatus(raw: Record<string, any>): ActivityStatus {
  return {
    title: sanitizeActivityTitle(raw.title),
    app_id: validateActivityAppId(raw.app_id),
    started_at:
      raw.started_at !== null && raw.started_at !== undefined ? String(raw.started_at) : null,
  };
}

export function parseMediaActivityWsEvent(
  frame: Record<string, any>,
): ParsedMediaActivityWsEvent | null {
  const eventType = frame?.type;
  if (typeof eventType !== "string" || !MEDIA_ACTIVITY_WS_EVENTS.has(eventType)) {
    return null;
  }
  const payload =
    frame.payload && typeof frame.payload === "object"
      ? (frame.payload as Record<string, any>)
      : frame;
  if (eventType === "bard_state_updated") {
    const stateData =
      payload.bard && typeof payload.bard === "object"
        ? (payload.bard as Record<string, any>)
        : payload;
    const rawActor = payload.actor_user_id ?? frame.actor_user_id;
    return {
      type: "bard_state_updated",
      channel_id: String(payload.channel_id ?? frame.channel_id ?? ""),
      bard: parseBardState(stateData),
      ...(rawActor !== null && rawActor !== undefined ? { actor_user_id: String(rawActor) } : {}),
    };
  }
  if (eventType === "cowatch_state_updated") {
    const stateData =
      payload.cowatch && typeof payload.cowatch === "object"
        ? (payload.cowatch as Record<string, any>)
        : payload;
    const rawActor = payload.actor_user_id ?? frame.actor_user_id;
    return {
      type: "cowatch_state_updated",
      channel_id: String(payload.channel_id ?? frame.channel_id ?? ""),
      cowatch: parseCoWatchState(stateData),
      ...(rawActor !== null && rawActor !== undefined ? { actor_user_id: String(rawActor) } : {}),
    };
  }
  const activity =
    payload.activity && typeof payload.activity === "object"
      ? parseActivityStatus(payload.activity as Record<string, any>)
      : null;
  const rawVis = payload.visibility ?? frame.visibility;
  const hasValidVis = typeof rawVis === "string" && VALID_ACTIVITY_VISIBILITIES.has(rawVis);
  return {
    type: "activity_updated",
    user_id: String(payload.user_id ?? frame.user_id ?? ""),
    activity,
    ...(hasValidVis ? { visibility: rawVis as ActivityVisibility } : {}),
  };
}

// ---------------------------------------------------------------------------
// Phase 13: Tabletop OS (.cfcart) Session, State Envelope & Private Slice Models
// ---------------------------------------------------------------------------

export type TabletopWsEventType =
  | "table_session_updated"
  | "table_state_updated"
  | "table_private_slice";

export const TABLETOP_WS_EVENTS: ReadonlySet<string> = new Set([
  "table_session_updated",
  "table_state_updated",
  "table_private_slice",
]);

export type TableSeatAction = "join" | "leave";
export const VALID_TABLE_SEAT_ACTIONS: ReadonlySet<string> = new Set(["join", "leave"]);

export type TableEnvelopeKind = "state" | "rng_commit" | "rng_reveal";
export const VALID_TABLE_ENVELOPE_KINDS: ReadonlySet<string> = new Set([
  "state",
  "rng_commit",
  "rng_reveal",
]);

export const MAX_TABLE_SLICES_PER_BATCH = 64;

const TABLE_MODEL_CONTROL_RE = /[\x00-\x1f\x7f-\x9f]/;
const TABLE_HEX_SHA384_MODEL_RE = /^[0-9a-fA-F]{96}$/;
const TABLE_SEAT_KEY_RE = /^[0-7]$/;

function validateTableIdModel(value: unknown, fieldName = "table_id"): string {
  if (typeof value !== "string") {
    throw new Error(`${fieldName} must be a string`);
  }
  if (value.includes("|") || TABLE_MODEL_CONTROL_RE.test(value)) {
    throw new Error(`${fieldName} must not contain '|' or control characters`);
  }
  const cleaned = value.trim();
  if (!cleaned) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return cleaned;
}

function validateTableSha384Model(value: unknown, fieldName = "cartridge_sha384"): string {
  if (typeof value !== "string") {
    throw new Error(`${fieldName} must be a 96-char hex SHA-384 string`);
  }
  const cleaned = value.trim();
  if (!TABLE_HEX_SHA384_MODEL_RE.test(cleaned)) {
    throw new Error(`${fieldName} must be exactly 96 hex characters`);
  }
  return cleaned.toLowerCase();
}

export interface TableSession {
  table_id: string;
  table_epoch: number;
  cartridge_id: string;
  cartridge_sha384: string;
  max_seats: number;
  host_user_id: string | null;
  seats: Record<string, string>;
  seq: number;
  open: boolean;
}

export interface TableStateEnvelope {
  channel_id: string;
  table_id: string;
  table_epoch: number;
  seq: number;
  envelope_kind: TableEnvelopeKind;
  sender_user_id: string;
  sender_device_id: string;
  sender_ik_sig_pub_b64: string;
  nonce_b64: string;
  ciphertext_b64: string;
  sender_sig_b64: string;
  created_at: string;
}

export interface TableSliceEnvelopeItem {
  recipient_user_id: string;
  recipient_device_id: string;
  kem_ciphertext_b64: string;
  wrapped_slice_b64: string;
  sender_sig_b64: string;
}

export interface UploadTableSlicesResponse {
  channel_id: string;
  table_id: string;
  table_epoch: number;
  seat_index: number;
  stored_count: number;
}

export interface TablePrivateSlice {
  channel_id: string;
  table_id: string;
  table_epoch: number;
  seat_index: number;
  sender_user_id: string;
  sender_device_id: string;
  sender_ik_sig_pub_b64: string;
  recipient_user_id: string;
  recipient_device_id: string;
  kem_ciphertext_b64: string;
  wrapped_slice_b64: string;
  sender_sig_b64: string;
  created_at: string;
}

export type ParsedTabletopWsEvent =
  | {
      type: "table_session_updated";
      channel_id: string;
      table: TableSession;
      actor_user_id?: string;
    }
  | {
      type: "table_state_updated";
      channel_id: string;
      envelope: TableStateEnvelope;
    }
  | {
      type: "table_private_slice";
      channel_id: string;
      slice: TablePrivateSlice;
    };

export function parseTableSession(raw: Record<string, any>): TableSession {
  const tableId = validateTableIdModel(raw.table_id, "table_id");
  const open = raw.open;
  if (typeof open !== "boolean") {
    throw new Error(`open must be a boolean, got ${String(open)}`);
  }
  const tableEpoch = Number(raw.table_epoch);
  const seq = Number(raw.seq);
  const maxSeats = Number(raw.max_seats);
  if (!Number.isInteger(tableEpoch) || tableEpoch < 0) {
    throw new RangeError(`table_epoch must be an integer >= 0, got ${String(raw.table_epoch)}`);
  }
  if (!Number.isInteger(seq) || seq < -1) {
    throw new RangeError(`seq must be an integer >= -1, got ${String(raw.seq)}`);
  }
  if (!Number.isInteger(maxSeats) || maxSeats < 1 || maxSeats > 8) {
    throw new RangeError(`max_seats must be an integer in [1, 8], got ${String(raw.max_seats)}`);
  }
  let cartridgeId: string;
  let cartridgeSha384: string;
  if (open) {
    cartridgeId = validateTableIdModel(raw.cartridge_id, "cartridge_id");
    cartridgeSha384 = validateTableSha384Model(raw.cartridge_sha384, "cartridge_sha384");
  } else {
    const rawCid = raw.cartridge_id ?? "";
    if (typeof rawCid !== "string") throw new Error("cartridge_id must be a string");
    cartridgeId = rawCid ? validateTableIdModel(rawCid, "cartridge_id") : "";
    const rawSha = raw.cartridge_sha384 ?? "";
    if (typeof rawSha !== "string") throw new Error("cartridge_sha384 must be a string");
    cartridgeSha384 = rawSha ? validateTableSha384Model(rawSha, "cartridge_sha384") : "";
  }
  const seats: Record<string, string> = {};
  if (raw.seats !== null && raw.seats !== undefined) {
    if (typeof raw.seats !== "object" || Array.isArray(raw.seats)) {
      throw new Error("TableSession.seats must be an object mapping seat index to user_id");
    }
    for (const [k, v] of Object.entries(raw.seats as Record<string, unknown>)) {
      if (!TABLE_SEAT_KEY_RE.test(k)) {
        throw new Error(`Invalid seat key '${k}'; expected '0'..'7'`);
      }
      if (typeof v !== "string" || !v.trim()) {
        throw new Error(`Seat '${k}' user_id must be a non-empty string`);
      }
      seats[k] = v;
    }
  }
  return {
    table_id: tableId,
    table_epoch: tableEpoch,
    cartridge_id: cartridgeId,
    cartridge_sha384: cartridgeSha384,
    max_seats: maxSeats,
    host_user_id:
      raw.host_user_id !== null && raw.host_user_id !== undefined
        ? String(raw.host_user_id)
        : null,
    seats,
    seq,
    open,
  };
}

export function parseTableStateEnvelope(
  raw: Record<string, any>,
  fallbackChannelId = "",
): TableStateEnvelope {
  const tableId = validateTableIdModel(raw.table_id, "table_id");
  const tableEpoch = Number(raw.table_epoch);
  const seq = Number(raw.seq);
  if (!Number.isInteger(tableEpoch) || tableEpoch < 1) {
    throw new RangeError(`table_epoch must be an integer >= 1, got ${String(raw.table_epoch)}`);
  }
  if (!Number.isInteger(seq) || seq < 0) {
    throw new RangeError(`seq must be an integer >= 0, got ${String(raw.seq)}`);
  }
  const envelopeKind = String(raw.envelope_kind ?? "");
  if (!VALID_TABLE_ENVELOPE_KINDS.has(envelopeKind)) {
    throw new Error(
      `envelope_kind must be one of ${[...VALID_TABLE_ENVELOPE_KINDS].sort().join(", ")}, got '${envelopeKind}'`,
    );
  }
  return {
    channel_id: String(raw.channel_id ?? fallbackChannelId),
    table_id: tableId,
    table_epoch: tableEpoch,
    seq,
    envelope_kind: envelopeKind as TableEnvelopeKind,
    sender_user_id: String(raw.sender_user_id),
    sender_device_id: String(raw.sender_device_id),
    sender_ik_sig_pub_b64: String(raw.sender_ik_sig_pub_b64),
    nonce_b64: String(raw.nonce_b64),
    ciphertext_b64: String(raw.ciphertext_b64),
    sender_sig_b64: String(raw.sender_sig_b64),
    created_at: String(raw.created_at),
  };
}

export function parseTableSliceEnvelopeItem(raw: Record<string, any>): TableSliceEnvelopeItem {
  return {
    recipient_user_id: String(raw.recipient_user_id),
    recipient_device_id: String(raw.recipient_device_id),
    kem_ciphertext_b64: String(raw.kem_ciphertext_b64),
    wrapped_slice_b64: String(raw.wrapped_slice_b64),
    sender_sig_b64: String(raw.sender_sig_b64),
  };
}

export function parseUploadTableSlicesResponse(
  raw: Record<string, any>,
): UploadTableSlicesResponse {
  return {
    channel_id: String(raw.channel_id),
    table_id: String(raw.table_id),
    table_epoch: Number(raw.table_epoch),
    seat_index: Number(raw.seat_index),
    stored_count: Number(raw.stored_count),
  };
}

export function parseTablePrivateSlice(
  raw: Record<string, any>,
  fallbackChannelId = "",
): TablePrivateSlice {
  const tableId = validateTableIdModel(raw.table_id, "table_id");
  const tableEpoch = Number(raw.table_epoch);
  const seatIndex = Number(raw.seat_index);
  if (!Number.isInteger(tableEpoch) || tableEpoch < 1) {
    throw new RangeError(`table_epoch must be an integer >= 1, got ${String(raw.table_epoch)}`);
  }
  if (!Number.isInteger(seatIndex) || seatIndex < 0 || seatIndex > 7) {
    throw new RangeError(`seat_index must be an integer in [0, 7], got ${String(raw.seat_index)}`);
  }
  return {
    channel_id: String(raw.channel_id ?? fallbackChannelId),
    table_id: tableId,
    table_epoch: tableEpoch,
    seat_index: seatIndex,
    sender_user_id: String(raw.sender_user_id),
    sender_device_id: String(raw.sender_device_id),
    sender_ik_sig_pub_b64: String(raw.sender_ik_sig_pub_b64),
    recipient_user_id: String(raw.recipient_user_id),
    recipient_device_id: String(raw.recipient_device_id),
    kem_ciphertext_b64: String(raw.kem_ciphertext_b64),
    wrapped_slice_b64: String(raw.wrapped_slice_b64),
    sender_sig_b64: String(raw.sender_sig_b64),
    created_at: String(raw.created_at),
  };
}

export function parseTabletopWsEvent(
  frame: Record<string, any>,
): ParsedTabletopWsEvent | null {
  const eventType = frame?.type;
  if (typeof eventType !== "string" || !TABLETOP_WS_EVENTS.has(eventType)) {
    return null;
  }
  const payload =
    frame.payload && typeof frame.payload === "object"
      ? (frame.payload as Record<string, any>)
      : frame;
  const channelId = String(payload.channel_id ?? frame.channel_id ?? "");
  if (eventType === "table_session_updated") {
    const rawTable = payload.table;
    if (!rawTable || typeof rawTable !== "object" || Array.isArray(rawTable)) {
      throw new Error("table_session_updated payload must include a 'table' object");
    }
    const rawActor = payload.actor_user_id ?? frame.actor_user_id;
    return {
      type: "table_session_updated",
      channel_id: channelId,
      table: parseTableSession(rawTable as Record<string, any>),
      ...(rawActor !== null && rawActor !== undefined ? { actor_user_id: String(rawActor) } : {}),
    };
  }
  if (eventType === "table_state_updated") {
    return {
      type: "table_state_updated",
      channel_id: channelId,
      envelope: parseTableStateEnvelope(payload, channelId),
    };
  }
  return {
    type: "table_private_slice",
    channel_id: channelId,
    slice: parseTablePrivateSlice(payload, channelId),
  };
}

// ---------------------------------------------------------------------------
// Phase 14: Diegetic Portals, Travel Parties, Contact Cards & Visit Keys
// ---------------------------------------------------------------------------

export type Phase14WsEventType =
  | "portal_updated"
  | "party_updated"
  | "party_whisper_envelope"
  | "visit_key_available";

export const PHASE14_WS_EVENTS: ReadonlySet<string> = new Set([
  "portal_updated",
  "party_updated",
  "party_whisper_envelope",
  "visit_key_available",
]);

export type ReachabilityTier =
  | "friends_only"
  | "peered_servers"
  | "constellation_servers"
  | "message_requests"
  | "contact_card_only";

export const VALID_REACHABILITY_TIERS: ReadonlySet<string> = new Set([
  "friends_only",
  "peered_servers",
  "constellation_servers",
  "message_requests",
  "contact_card_only",
]);

export type DmFederationPolicy = "local_only" | "peered_only" | "constellation" | "open";

export interface EndorsedMeshPeer {
  nexus_id: string;
  url: string;
  accept_failover: boolean;
  roster_expires_at: number | null;
}

export interface ConstellationHub {
  id: string;
  nexus_url: string;
  nexus_id: string | null;
  endorsed_mesh_peers_count: number;
  endorsed_mesh_peers?: EndorsedMeshPeer[];
  active_failover_url: string | null;
  active_failover_nexus_id: string | null;
  send_telemetry: boolean;
  list_publicly: boolean;
  enable_constellation_dms: boolean;
  trust_hop1_vouchers?: boolean;
  has_cached_voucher: boolean;
  voucher_expires_at: string | null;
  last_synced_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateConstellationHubInput {
  nexus_url: string;
  send_telemetry?: boolean;
  list_publicly?: boolean;
  enable_constellation_dms?: boolean;
  trust_hop1_vouchers?: boolean;
  bootstrap?: boolean;
}

export interface UpdateConstellationHubInput {
  send_telemetry?: boolean;
  list_publicly?: boolean;
  enable_constellation_dms?: boolean;
  trust_hop1_vouchers?: boolean;
}

export interface ConstellationSyncResult {
  synced: number;
  failed_over: number;
  failed_back: number;
  delisted: number;
  errors: string[];
}

export type FederationAccess = "local_only" | "peered_only" | "open_guests";

export const VALID_FEDERATION_ACCESS_VALUES: ReadonlySet<string> = new Set([
  "local_only",
  "peered_only",
  "open_guests",
]);

export const MIN_PARTY_SIZE = 2;
export const MAX_PARTY_SIZE = 6;

export function validatePortalId(value: unknown, fieldName = "portal_id"): string {
  if (typeof value !== "string") {
    throw new Error(`${fieldName} must be a string`);
  }
  if (value.includes("|") || TABLE_MODEL_CONTROL_RE.test(value)) {
    throw new Error(`${fieldName} must not contain '|' or control characters`);
  }
  const cleaned = value.trim();
  if (!cleaned) {
    throw new Error(`${fieldName} must be non-empty`);
  }
  return cleaned;
}

export function validatePartySize(maxSize: unknown): number {
  if (typeof maxSize !== "number" || !Number.isInteger(maxSize) || maxSize < MIN_PARTY_SIZE || maxSize > MAX_PARTY_SIZE) {
    throw new RangeError(
      `max_size must be an integer in [${MIN_PARTY_SIZE}, ${MAX_PARTY_SIZE}], got ${String(maxSize)}`,
    );
  }
  return maxSize;
}

export type WarmthStatus = "warm" | "full" | "offline";
export const VALID_WARMTH_STATUSES: ReadonlySet<string> = new Set([
  "warm",
  "full",
  "offline",
]);

export interface PortalBinding {
  id: string;
  channel_id: string;
  portal_id: string;
  target_domain: string;
  target_channel_id: string | null;
  display_label: string;
  warmth_status: WarmthStatus;
  occupant_count: number;
  max_occupants: number;
  open_seats: number;
}

function parseNonNegInt(raw: unknown, fieldName: string): number {
  const n = typeof raw === "number" ? raw : Number.parseInt(String(raw), 10);
  if (!Number.isInteger(n) || n < 0) {
    throw new RangeError(`${fieldName} must be an integer >= 0, got ${String(raw)}`);
  }
  return n;
}

export function parsePortalBinding(raw: Record<string, any>): PortalBinding {
  const id = typeof raw.id === "string" ? raw.id.trim().toLowerCase() : "";
  if (!id) {
    throw new Error("id must be a non-empty string");
  }
  const portalId = validatePortalId(raw.portal_id, "portal_id");
  const channelId = typeof raw.channel_id === "string" ? raw.channel_id.trim().toLowerCase() : "";
  if (!channelId) {
    throw new Error("channel_id must be a non-empty string");
  }
  const targetDomain =
    typeof raw.target_domain === "string" ? raw.target_domain.trim().toLowerCase() : "";
  if (!targetDomain) {
    throw new Error("target_domain must be a non-empty string");
  }
  const warmth = typeof raw.warmth_status === "string" ? raw.warmth_status : "";
  if (!VALID_WARMTH_STATUSES.has(warmth)) {
    throw new Error(
      `warmth_status must be one of ${[...VALID_WARMTH_STATUSES].sort().join(", ")}, got ${String(raw.warmth_status)}`,
    );
  }
  return {
    id,
    channel_id: channelId,
    portal_id: portalId,
    target_domain: targetDomain,
    target_channel_id:
      raw.target_channel_id !== null && raw.target_channel_id !== undefined
        ? String(raw.target_channel_id)
        : null,
    display_label: typeof raw.display_label === "string" ? raw.display_label : "",
    warmth_status: warmth as WarmthStatus,
    occupant_count: parseNonNegInt(raw.occupant_count, "occupant_count"),
    max_occupants: parseNonNegInt(raw.max_occupants, "max_occupants"),
    open_seats: parseNonNegInt(raw.open_seats, "open_seats"),
  };
}

export interface PartyState {
  party_id: string;
  channel_id: string;
  leader_user_id: string;
  member_ids: string[];
  party_size: number;
  target_domain: string;
  target_channel_id: string | null;
  party_epoch: number;
  created_at: string | null;
}

export function parsePartyState(raw: Record<string, any>): PartyState {
  const partyId = typeof raw.party_id === "string" ? raw.party_id.trim().toLowerCase() : "";
  if (!partyId) {
    throw new Error("party_id must be a non-empty string");
  }
  const channelId = typeof raw.channel_id === "string" ? raw.channel_id.trim().toLowerCase() : "";
  if (!channelId) {
    throw new Error("channel_id must be a non-empty string");
  }
  const leaderUserId =
    typeof raw.leader_user_id === "string" ? raw.leader_user_id.trim().toLowerCase() : "";
  if (!leaderUserId) {
    throw new Error("leader_user_id must be a non-empty string");
  }
  const members = Array.isArray(raw.member_ids)
    ? raw.member_ids.map((m) => String(m).trim().toLowerCase())
    : [];
  const rawSize = raw.party_size ?? members.length;
  const partySize = typeof rawSize === "number" ? rawSize : Number.parseInt(String(rawSize), 10);
  if (!Number.isInteger(partySize) || partySize < 0 || partySize > MAX_PARTY_SIZE) {
    throw new RangeError(
      `party_size must be an integer in [0, ${MAX_PARTY_SIZE}], got ${String(rawSize)}`,
    );
  }
  const rawEpoch = raw.party_epoch ?? 1;
  const partyEpoch = typeof rawEpoch === "number" ? rawEpoch : Number.parseInt(String(rawEpoch), 10);
  if (!Number.isInteger(partyEpoch) || partyEpoch < 1) {
    throw new RangeError(`party_epoch must be an integer >= 1, got ${String(rawEpoch)}`);
  }
  return {
    party_id: partyId,
    channel_id: channelId,
    leader_user_id: leaderUserId,
    member_ids: members,
    party_size: partySize,
    target_domain:
      raw.target_domain !== null && raw.target_domain !== undefined
        ? String(raw.target_domain).trim().toLowerCase()
        : "",
    target_channel_id:
      raw.target_channel_id !== null && raw.target_channel_id !== undefined
        ? String(raw.target_channel_id)
        : null,
    party_epoch: partyEpoch,
    created_at:
      raw.created_at !== null && raw.created_at !== undefined ? String(raw.created_at) : null,
  };
}

export interface ContactCard {
  id: string;
  label: string;
  max_uses: number;
  uses_count: number;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
  contact_uri?: string;
  intro_token?: string;
}

export function parseContactCard(raw: Record<string, any>): ContactCard {
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  if (!id) {
    throw new Error("id must be a non-empty string");
  }
  const usesCount = parseNonNegInt(raw.uses_count, "uses_count");
  const rawMaxUses = raw.max_uses;
  const maxUses =
    typeof rawMaxUses === "number" ? rawMaxUses : Number.parseInt(String(rawMaxUses), 10);
  if (!Number.isInteger(maxUses) || maxUses < 1) {
    throw new RangeError(`max_uses must be an integer >= 1, got ${String(rawMaxUses)}`);
  }
  const card: ContactCard = {
    id,
    label: typeof raw.label === "string" ? raw.label : "",
    max_uses: maxUses,
    uses_count: usesCount,
    expires_at:
      raw.expires_at !== null && raw.expires_at !== undefined ? String(raw.expires_at) : null,
    revoked_at:
      raw.revoked_at !== null && raw.revoked_at !== undefined ? String(raw.revoked_at) : null,
    created_at: String(raw.created_at),
  };
  if (raw.contact_uri !== null && raw.contact_uri !== undefined) {
    card.contact_uri = String(raw.contact_uri);
  }
  if (raw.intro_token !== null && raw.intro_token !== undefined) {
    card.intro_token = String(raw.intro_token);
  }
  return card;
}

export interface VisitKeyEnvelope {
  channel_id: string;
  visit_epoch: number;
  sender_user_id: string;
  sender_device_id: string;
  sender_ik_sig_pub: string;
  recipient_device_id: string;
  kem_ciphertext: string;
  wrapped_key: string;
  sender_sig: string;
  created_at: string | null;
}

export function parseVisitKeyEnvelope(
  raw: Record<string, any>,
  fallbackChannelId = "",
): VisitKeyEnvelope {
  const channelId = String(raw.channel_id ?? fallbackChannelId).trim().toLowerCase();
  if (!channelId) {
    throw new Error("channel_id must be a non-empty string");
  }
  const rawEpoch = raw.visit_epoch;
  const visitEpoch = typeof rawEpoch === "number" ? rawEpoch : Number.parseInt(String(rawEpoch), 10);
  if (!Number.isInteger(visitEpoch) || visitEpoch < 1) {
    throw new RangeError(`visit_epoch must be an integer >= 1, got ${String(rawEpoch)}`);
  }
  const reqLower = (key: string): string => {
    const v = raw[key];
    if (typeof v !== "string" || !v.trim()) {
      throw new Error(`${key} must be a non-empty string`);
    }
    return v.trim().toLowerCase();
  };
  return {
    channel_id: channelId,
    visit_epoch: visitEpoch,
    sender_user_id: reqLower("sender_user_id"),
    sender_device_id: reqLower("sender_device_id"),
    sender_ik_sig_pub: String(raw.sender_ik_sig_pub),
    recipient_device_id: reqLower("recipient_device_id"),
    kem_ciphertext: String(raw.kem_ciphertext),
    wrapped_key: String(raw.wrapped_key),
    sender_sig: String(raw.sender_sig),
    created_at:
      raw.created_at !== null && raw.created_at !== undefined ? String(raw.created_at) : null,
  };
}

export interface PartyWhisperEnvelope {
  channel_id: string;
  party_id: string;
  party_epoch: number;
  sender_user_id: string;
  sender_device_id: string;
  sender_ik_sig_pub: string;
  recipient_user_id: string;
  recipient_device_id: string;
  kem_ciphertext: string;
  wrapped_key: string;
  sender_sig: string;
  created_at: string | null;
}

export function parsePartyWhisperEnvelope(
  raw: Record<string, any>,
  fallbackChannelId = "",
): PartyWhisperEnvelope {
  const channelId = String(raw.channel_id ?? fallbackChannelId).trim().toLowerCase();
  if (!channelId) {
    throw new Error("channel_id must be a non-empty string");
  }
  const rawEpoch = raw.party_epoch;
  const partyEpoch = typeof rawEpoch === "number" ? rawEpoch : Number.parseInt(String(rawEpoch), 10);
  if (!Number.isInteger(partyEpoch) || partyEpoch < 1) {
    throw new RangeError(`party_epoch must be an integer >= 1, got ${String(rawEpoch)}`);
  }
  const reqLower = (key: string): string => {
    const v = raw[key];
    if (typeof v !== "string" || !v.trim()) {
      throw new Error(`${key} must be a non-empty string`);
    }
    return v.trim().toLowerCase();
  };
  return {
    channel_id: channelId,
    party_id: reqLower("party_id"),
    party_epoch: partyEpoch,
    sender_user_id: reqLower("sender_user_id"),
    sender_device_id: reqLower("sender_device_id"),
    sender_ik_sig_pub: String(raw.sender_ik_sig_pub),
    recipient_user_id: reqLower("recipient_user_id"),
    recipient_device_id: reqLower("recipient_device_id"),
    kem_ciphertext: String(raw.kem_ciphertext),
    wrapped_key: String(raw.wrapped_key),
    sender_sig: String(raw.sender_sig),
    created_at:
      raw.created_at !== null && raw.created_at !== undefined ? String(raw.created_at) : null,
  };
}

export type ParsedPhase14WsEvent =
  | {
      type: "portal_updated";
      channel_id: string;
      portal_id: string;
      action: string;
      portal: PortalBinding | null;
    }
  | {
      type: "party_updated";
      action: string;
      party: PartyState | Record<string, any> | null;
      visit_epoch?: number;
    }
  | {
      type: "party_whisper_envelope";
      channel_id: string;
      party_id: string;
      party_epoch: number;
      recipient_device_id: string;
    }
  | {
      type: "visit_key_available";
      channel_id: string;
      visit_epoch: number;
      recipient_device_id: string;
    };

export function parsePhase14WsEvent(
  frame: Record<string, any>,
): ParsedPhase14WsEvent | null {
  const eventType = frame?.type;
  if (typeof eventType !== "string" || !PHASE14_WS_EVENTS.has(eventType)) {
    return null;
  }
  const payload =
    frame.payload && typeof frame.payload === "object"
      ? (frame.payload as Record<string, any>)
      : frame;
  if (eventType === "portal_updated") {
    const rawPortal = payload.portal;
    const portal =
      rawPortal && typeof rawPortal === "object"
        ? parsePortalBinding(rawPortal as Record<string, any>)
        : null;
    const action = String(payload.action ?? (portal === null ? "delete" : "upsert"));
    return {
      type: "portal_updated",
      channel_id: String(payload.channel_id ?? portal?.channel_id ?? ""),
      portal_id: String(payload.portal_id ?? portal?.portal_id ?? ""),
      action,
      portal,
    };
  }
  if (eventType === "party_updated") {
    const rawParty = payload.party;
    let party: PartyState | Record<string, any> | null = null;
    if (rawParty && typeof rawParty === "object") {
      const rp = rawParty as Record<string, any>;
      party = rp.disbanded === true || !("leader_user_id" in rp) ? { ...rp } : parsePartyState(rp);
    }
    const out: Extract<ParsedPhase14WsEvent, { type: "party_updated" }> = {
      type: "party_updated",
      action: String(payload.action ?? ""),
      party,
    };
    if (payload.visit_epoch !== undefined && payload.visit_epoch !== null) {
      out.visit_epoch =
        typeof payload.visit_epoch === "number"
          ? payload.visit_epoch
          : Number.parseInt(String(payload.visit_epoch), 10);
    }
    return out;
  }
  if (eventType === "party_whisper_envelope") {
    const rawEpoch = payload.party_epoch;
    return {
      type: "party_whisper_envelope",
      channel_id: String(payload.channel_id ?? frame.channel_id ?? "").toLowerCase(),
      party_id: String(payload.party_id ?? frame.party_id ?? "").toLowerCase(),
      party_epoch:
        typeof rawEpoch === "number" ? rawEpoch : Number.parseInt(String(rawEpoch), 10),
      recipient_device_id: String(payload.recipient_device_id ?? "").toLowerCase(),
    };
  }
  const rawVisitEpoch = payload.visit_epoch;
  return {
    type: "visit_key_available",
    channel_id: String(payload.channel_id ?? frame.channel_id ?? "").toLowerCase(),
    visit_epoch:
      typeof rawVisitEpoch === "number"
        ? rawVisitEpoch
        : Number.parseInt(String(rawVisitEpoch), 10),
    recipient_device_id: String(payload.recipient_device_id ?? "").toLowerCase(),
  };
}

// ---------------------------------------------------------------------------
// Phase 14.5 — Post-Quantum Ratchets & Ephemeral Retention Events
// ---------------------------------------------------------------------------

export const PHASE145_WS_EVENTS = ["retention_updated", "messages_expired"] as const;
export type Phase145WsEventType = (typeof PHASE145_WS_EVENTS)[number];

export const PHASE165_WS_EVENTS = ["dm_server_purged"] as const;
export type Phase165WsEventType = (typeof PHASE165_WS_EVENTS)[number];

export type RetentionMode = "persistent" | "archive" | "disappearing" | "delete_on_delivery";
export const VALID_RETENTION_MODES: ReadonlySet<string> = new Set([
  "persistent",
  "archive",
  "disappearing",
  "delete_on_delivery",
]);

export type ParsedPhase165WsEvent = {
  type: "dm_server_purged";
  message_ids: string[];
  channel_id?: string;
  dm_id?: string;
};

export function parsePhase165WsEvent(
  frame: Record<string, any>,
): ParsedPhase165WsEvent | null {
  if (frame?.type !== "dm_server_purged") return null;
  const payload =
    frame.payload && typeof frame.payload === "object"
      ? (frame.payload as Record<string, any>)
      : frame;
  const messageIds = Array.isArray(payload.message_ids)
    ? payload.message_ids.map((m: unknown) => String(m).trim().toLowerCase())
    : [];
  const result: ParsedPhase165WsEvent = {
    type: "dm_server_purged",
    message_ids: messageIds,
  };
  if (payload.channel_id !== undefined && payload.channel_id !== null) {
    result.channel_id = String(payload.channel_id).trim().toLowerCase();
  }
  if (payload.dm_id !== undefined && payload.dm_id !== null) {
    result.dm_id = String(payload.dm_id).trim().toLowerCase();
  }
  return result;
}

export type ParsedPhase145WsEvent =
  | {
      type: "retention_updated";
      retention_mode: string;
      ttl_seconds: number | null;
      channel_id?: string;
      dm_id?: string;
      actor_user_id?: string;
    }
  | {
      type: "messages_expired";
      message_ids: string[];
      expired_count: number;
      channel_id?: string;
      dm_id?: string;
      cutoff_ts?: string;
    };

export function parsePhase145WsEvent(
  frame: Record<string, any>,
): ParsedPhase145WsEvent | null {
  const eventType = frame?.type;
  if (
    typeof eventType !== "string" ||
    !(PHASE145_WS_EVENTS as readonly string[]).includes(eventType)
  ) {
    return null;
  }
  const payload =
    frame.payload && typeof frame.payload === "object"
      ? (frame.payload as Record<string, any>)
      : frame;
  if (eventType === "retention_updated") {
    const rawTtl =
      "disappearing_ttl_seconds" in payload && payload.disappearing_ttl_seconds !== undefined
        ? payload.disappearing_ttl_seconds
        : payload.ttl_seconds;
    const ttlSeconds =
      rawTtl === undefined || rawTtl === null
        ? null
        : typeof rawTtl === "number"
          ? rawTtl
          : Number.parseInt(String(rawTtl), 10);
    const rawMode = payload.retention_mode;
    const retentionMode =
      rawMode !== undefined && rawMode !== null && String(rawMode).trim() !== ""
        ? String(rawMode)
        : ttlSeconds !== null
          ? "disappearing"
          : "persistent";
    const out: Extract<ParsedPhase145WsEvent, { type: "retention_updated" }> = {
      type: "retention_updated",
      retention_mode: retentionMode,
      ttl_seconds: ttlSeconds,
    };
    if (payload.channel_id !== undefined && payload.channel_id !== null) {
      out.channel_id = String(payload.channel_id).trim().toLowerCase();
    }
    if (payload.dm_id !== undefined && payload.dm_id !== null) {
      out.dm_id = String(payload.dm_id).trim().toLowerCase();
    }
    if (payload.actor_user_id !== undefined && payload.actor_user_id !== null) {
      out.actor_user_id = String(payload.actor_user_id).trim().toLowerCase();
    }
    return out;
  }
  const messageIds = Array.isArray(payload.message_ids)
    ? payload.message_ids.map((m: unknown) => String(m).trim().toLowerCase())
    : [];
  const rawCount = payload.expired_count ?? messageIds.length;
  const expiredCount =
    typeof rawCount === "number" ? rawCount : Number.parseInt(String(rawCount), 10);
  const result: Extract<ParsedPhase145WsEvent, { type: "messages_expired" }> = {
    type: "messages_expired",
    message_ids: messageIds,
    expired_count: expiredCount,
  };
  if (payload.channel_id !== undefined && payload.channel_id !== null) {
    result.channel_id = String(payload.channel_id).trim().toLowerCase();
  }
  if (payload.dm_id !== undefined && payload.dm_id !== null) {
    result.dm_id = String(payload.dm_id).trim().toLowerCase();
  }
  if (payload.cutoff_ts !== undefined && payload.cutoff_ts !== null) {
    result.cutoff_ts = String(payload.cutoff_ts);
  }
  return result;
}

// ---------------------------------------------------------------------------
// Phase 15 — Immortal Communities & Hearth Keepers
// ---------------------------------------------------------------------------

export const PHASE15_WS_EVENTS = ["community_migration_announced"] as const;
export type Phase15WsEventType = (typeof PHASE15_WS_EVENTS)[number];

export type ReplicationEntryType =
  | "channel_state"
  | "identity_key"
  | "cek_envelope"
  | "message_ciphertext"
  | "message_tombstone"
  | "blob_manifest"
  | "poll_ciphertext"
  | "trace_ciphertext";

export const VALID_REPLICATION_ENTRY_TYPES: ReadonlySet<string> = new Set([
  "channel_state",
  "identity_key",
  "cek_envelope",
  "message_ciphertext",
  "message_tombstone",
  "blob_manifest",
  "poll_ciphertext",
  "trace_ciphertext",
]);

export interface StewardInfo {
  label: string;
  steward_sig_fp: string;
  steward_sig_pub: string;
}

export interface MigrationCertModel {
  community_id: string;
  issued_at: number | string;
  monotonic_seq: number;
  new_api_base_url: string;
  new_domain: string;
  new_server_sig_fp: string;
  new_server_sig_pub: string;
  old_domain: string;
  reason: string;
  threshold: number;
  quorum_sigs: Array<{ steward_fp: string; signature: string }>;
}

export interface CommunityRootInfo {
  community_id: string | null;
  threshold: number | null;
  quorum_seq: number;
  stewards: StewardInfo[];
  latest_migration_cert: MigrationCertModel | null;
}

export interface ReplicationLogEntryModel {
  seq: number;
  prev_entry_hash: string;
  entry_type: string;
  entity_id: string;
  payload_json: unknown;
  entry_hash: string;
  server_sig: string;
}

export interface KeeperStatus {
  registered: boolean;
  keeper_id: string | null;
  label: string;
  quota_bytes: number | null;
  last_seq: number;
  head_seq: number;
  latest_entry_hash: string | null;
  blob_count: number;
  raw: Record<string, any>;
}

export function parseStewardInfo(data: Record<string, any>): StewardInfo {
  return {
    label: String(data.label ?? ""),
    steward_sig_fp: String(data.steward_sig_fp ?? "").toLowerCase(),
    steward_sig_pub: String(data.steward_sig_pub ?? data.steward_sig_pub_b64 ?? ""),
  };
}

export function parseMigrationCert(data: Record<string, any>): MigrationCertModel {
  const rawSigs = Array.isArray(data.quorum_sigs) ? data.quorum_sigs : [];
  return {
    community_id: String(data.community_id ?? "").toLowerCase(),
    old_domain: String(data.old_domain ?? ""),
    new_domain: String(data.new_domain ?? ""),
    new_api_base_url: String(data.new_api_base_url ?? ""),
    new_server_sig_fp: String(data.new_server_sig_fp ?? "").toLowerCase(),
    new_server_sig_pub: String(data.new_server_sig_pub ?? ""),
    monotonic_seq:
      typeof data.monotonic_seq === "number"
        ? data.monotonic_seq
        : Number.parseInt(String(data.monotonic_seq), 10),
    threshold:
      typeof data.threshold === "number"
        ? data.threshold
        : Number.parseInt(String(data.threshold), 10),
    issued_at:
      typeof data.issued_at === "number" || typeof data.issued_at === "string"
        ? data.issued_at
        : Number.parseInt(String(data.issued_at), 10),
    reason: String(data.reason ?? ""),
    quorum_sigs: rawSigs
      .filter((s: unknown): s is Record<string, any> => Boolean(s && typeof s === "object"))
      .map((s: Record<string, any>) => ({
        steward_fp: String(s.steward_fp ?? ""),
        signature: String(s.signature ?? ""),
      })),
  };
}

export function parseCommunityRootInfo(data: Record<string, any>): CommunityRootInfo {
  const rawStewards = Array.isArray(data.stewards)
    ? data.stewards
    : Array.isArray(data.active_stewards)
      ? data.active_stewards
      : [];
  const rawCert = data.latest_migration_cert ?? data.migration_cert;
  const rawThresh =
    data.quorum_threshold !== undefined ? data.quorum_threshold : data.threshold;
  return {
    community_id:
      data.community_id === undefined || data.community_id === null
        ? null
        : String(data.community_id).toLowerCase(),
    threshold:
      rawThresh === undefined || rawThresh === null
        ? null
        : typeof rawThresh === "number"
          ? rawThresh
          : Number.parseInt(String(rawThresh), 10),
    quorum_seq:
      data.quorum_seq === undefined || data.quorum_seq === null
        ? 0
        : typeof data.quorum_seq === "number"
          ? data.quorum_seq
          : Number.parseInt(String(data.quorum_seq), 10),
    stewards: rawStewards
      .filter((s: unknown): s is Record<string, any> => Boolean(s && typeof s === "object"))
      .map((s: Record<string, any>) => parseStewardInfo(s)),
    latest_migration_cert:
      rawCert && typeof rawCert === "object"
        ? parseMigrationCert(rawCert as Record<string, any>)
        : null,
  };
}

export function parseReplicationLogEntry(data: Record<string, any>): ReplicationLogEntryModel {
  return {
    seq: typeof data.seq === "number" ? data.seq : Number.parseInt(String(data.seq), 10),
    prev_entry_hash: String(data.prev_entry_hash ?? ""),
    entry_type: String(data.entry_type ?? ""),
    entity_id: String(data.entity_id ?? ""),
    payload_json: data.payload_json,
    entry_hash: String(data.entry_hash ?? ""),
    server_sig: String(data.server_sig ?? ""),
  };
}

export function parseKeeperStatus(data: Record<string, any>): KeeperStatus {
  const rawId = data.id !== undefined && data.id !== null ? data.id : data.keeper_id;
  const rawLastSeq =
    data.last_synced_seq !== undefined && data.last_synced_seq !== null
      ? data.last_synced_seq
      : (data.last_seq ?? data.latest_seq ?? 0);
  const rawHeadSeq = data.head_seq ?? 0;
  const rawBlobs = data.blob_count ?? 0;
  const rawQuota = data.quota_bytes;
  return {
    registered: Boolean(data.registered ?? (rawId !== undefined && rawId !== null)),
    keeper_id: rawId !== undefined && rawId !== null ? String(rawId) : null,
    label: String(data.label ?? ""),
    quota_bytes:
      rawQuota === undefined || rawQuota === null
        ? null
        : typeof rawQuota === "number"
          ? rawQuota
          : Number.parseInt(String(rawQuota), 10),
    last_seq: typeof rawLastSeq === "number" ? rawLastSeq : Number.parseInt(String(rawLastSeq), 10),
    head_seq: typeof rawHeadSeq === "number" ? rawHeadSeq : Number.parseInt(String(rawHeadSeq), 10),
    latest_entry_hash:
      data.latest_entry_hash !== undefined && data.latest_entry_hash !== null
        ? String(data.latest_entry_hash)
        : null,
    blob_count: typeof rawBlobs === "number" ? rawBlobs : Number.parseInt(String(rawBlobs), 10),
    raw: { ...data },
  };
}

export interface ParsedPhase15MigrationEvent {
  type: "community_migration_announced";
  cert: MigrationCertModel | null;
  community_id?: string;
  new_domain?: string;
  new_api_base_url?: string;
  monotonic_seq?: number;
}

export function parsePhase15WsEvent(
  frame: Record<string, any>,
): ParsedPhase15MigrationEvent | null {
  const eventType = frame?.type;
  if (
    typeof eventType !== "string" ||
    !(PHASE15_WS_EVENTS as readonly string[]).includes(eventType)
  ) {
    return null;
  }
  const payload =
    frame.payload && typeof frame.payload === "object"
      ? (frame.payload as Record<string, any>)
      : frame;
  const rawCert = payload.migration_cert ?? payload.cert;
  let cert: MigrationCertModel | null = null;
  if (rawCert && typeof rawCert === "object") {
    cert = parseMigrationCert(rawCert as Record<string, any>);
  } else if (
    "community_id" in payload &&
    "old_domain" in payload &&
    "new_domain" in payload &&
    "new_api_base_url" in payload &&
    "new_server_sig_fp" in payload &&
    "new_server_sig_pub" in payload &&
    "monotonic_seq" in payload &&
    "threshold" in payload &&
    "issued_at" in payload &&
    "quorum_sigs" in payload
  ) {
    cert = parseMigrationCert(payload);
  }
  const out: ParsedPhase15MigrationEvent = {
    type: "community_migration_announced",
    cert,
  };
  if (cert !== null) {
    out.community_id = cert.community_id;
    out.new_domain = cert.new_domain;
    out.new_api_base_url = cert.new_api_base_url;
    out.monotonic_seq = cert.monotonic_seq;
  } else {
    if (payload.community_id !== undefined && payload.community_id !== null) {
      out.community_id = String(payload.community_id).trim().toLowerCase();
    }
    if (payload.new_domain !== undefined && payload.new_domain !== null) {
      out.new_domain = String(payload.new_domain).trim().toLowerCase();
    }
    if (payload.new_api_base_url !== undefined && payload.new_api_base_url !== null) {
      out.new_api_base_url = String(payload.new_api_base_url).trim();
    }
    if (payload.monotonic_seq !== undefined && payload.monotonic_seq !== null) {
      out.monotonic_seq =
        typeof payload.monotonic_seq === "number"
          ? payload.monotonic_seq
          : Number.parseInt(String(payload.monotonic_seq), 10);
    }
  }
  return out;
}
