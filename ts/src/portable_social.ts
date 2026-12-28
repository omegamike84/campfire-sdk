/**
 * Browser-safe Channel, Attachment, Server Icon, Poll, Reaction, Emoji, Command & Room
 * lifecycle endpoints for @campfire/sdk.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Verified directly against `campfire-server/src/campfire_server/routers/{channels,attachments,polls,reactions,emojis,bots,rooms}.py`
 * and `campfire-server/src/campfire_server/main.py` (`GET /api/v1/server-icon`).
 * Apache-2.0 License.
 */

import type { Channel, CustomEmoji } from "./models.ts";
import { CampfireClientError } from "./provider.ts";
import {
  MAX_SERVER_ICON_BYTES,
  readResponseBytesCapped,
  type PortableDomainContext,
} from "./portable_transport.ts";

export interface ChannelMemberEntry {
  user_id: string;
  username: string;
  display_name: string;
  role: string;
  is_bot: boolean;
  added_at: string;
}

export interface ChannelMemberPage {
  items: ChannelMemberEntry[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface ChannelEpochsResponse {
  channel_id: string;
  current_key_epoch: number;
  epochs: Array<{
    epoch: number;
    created_by_device_id: string;
    rotation_reason: string;
    created_at: string;
  }>;
}

export interface ServerIconResult {
  notModified: boolean;
  data: Uint8Array | null;
  etag: string | null;
  contentType: string | null;
}

export interface PollOptionInput {
  id: string;
  position: number;
  label_ciphertext: string;
  label_nonce: string;
}

export interface CreatePollParams {
  id: string;
  message_id: string;
  sender_device_id: string;
  epoch: number;
  question_ciphertext: string;
  question_nonce: string;
  sender_sig: string;
  allows_multi_select?: boolean;
  closes_at?: string | null;
  options: PollOptionInput[];
}

export interface AddReactionParams {
  reaction_slot_id: string;
  ciphertext_emoji: string;
  nonce: string;
  epoch: number;
}

export interface CreateCustomEmojiParams {
  id: string;
  shortcode: string;
  epoch: number;
  wrapped_fek_b64: string;
  nonce_b64: string;
  sender_device_id: string;
  sender_sig_b64: string;
  blob_b64: string;
}

export interface JoinChannelResponse {
  livekit_url: string;
  token: string;
  room_name: string;
  expires_in_seconds: number;
  reservation_expires_in_seconds: number;
  current_key_epoch: number;
  room_snapshot: Record<string, any>;
  /** Derived SFrame media encryption key when `deriveMek !== false` and CEK is cached. */
  mek?: Uint8Array | null;
}

export interface LeaveChannelResponse {
  left: boolean;
  released_seat_id: string | null;
  released_toast: boolean;
  occupant_count: number;
}

export interface KickChannelParams {
  target_user_id: string;
  ban?: boolean;
  reason_ciphertext?: string | null;
}

export interface KickChannelResponse {
  channel_id: string;
  target_user_id: string;
  banned: boolean;
  sessions_revoked: number;
  keys_revoked: number;
  current_key_epoch: number;
  next_key_epoch: number;
}

export interface MuteChannelParams {
  target_user_id: string;
  muted: boolean;
  track_sid?: string | null;
}

export interface MuteChannelResponse {
  channel_id: string;
  target_user_id: string;
  muted: boolean;
  muted_track_sids: string[];
}

/** `GET /api/v1/channels/{channel_id}` */
export function getChannel(ctx: PortableDomainContext, channelId: string): Promise<Channel> {
  return ctx.requestJson<Channel>("GET", `/api/v1/channels/${encodeURIComponent(channelId)}`);
}

/** `DELETE /api/v1/channels/{channel_id}` */
export async function deleteChannel(ctx: PortableDomainContext, channelId: string): Promise<void> {
  await ctx.requestJson<void>("DELETE", `/api/v1/channels/${encodeURIComponent(channelId)}`);
}

/** `GET /api/v1/channels/{channel_id}/members` */
export function listChannelMembers(
  ctx: PortableDomainContext,
  channelId: string,
  options: { paginated?: boolean; limit?: number; afterId?: string } = {},
): Promise<ChannelMemberEntry[] | ChannelMemberPage> {
  const params = new URLSearchParams();
  if (options.paginated) params.set("paginated", "true");
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.afterId) params.set("after_id", options.afterId);
  const qs = params.toString();
  return ctx.requestJson<ChannelMemberEntry[] | ChannelMemberPage>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(channelId)}/members${qs ? `?${qs}` : ""}`,
  );
}

/** `POST /api/v1/channels/{channel_id}/members` */
export function addChannelMember(
  ctx: PortableDomainContext,
  channelId: string,
  userId: string,
): Promise<ChannelMemberEntry> {
  return ctx.requestJson<ChannelMemberEntry>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/members`,
    { body: { user_id: userId } },
  );
}

/** `DELETE /api/v1/channels/{channel_id}/members/{user_id}` */
export async function removeChannelMember(
  ctx: PortableDomainContext,
  channelId: string,
  userId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/channels/${encodeURIComponent(channelId)}/members/${encodeURIComponent(userId)}`,
  );
}

/** `GET /api/v1/channels/{channel_id}/epochs` */
export function listChannelEpochs(
  ctx: PortableDomainContext,
  channelId: string,
): Promise<ChannelEpochsResponse> {
  return ctx.requestJson<ChannelEpochsResponse>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(channelId)}/epochs`,
  );
}

/** `DELETE /api/v1/attachments/{attachment_id}` */
export async function deleteAttachment(
  ctx: PortableDomainContext,
  attachmentId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/attachments/${encodeURIComponent(attachmentId)}`,
  );
}

/** `GET /api/v1/server-icon` with optional `If-None-Match` ETag / 304 support. */
export async function getServerIcon(
  ctx: PortableDomainContext,
  options: { ifNoneMatch?: string; maxBytes?: number } = {},
): Promise<ServerIconResult> {
  const headers: Record<string, string> = {};
  if (options.ifNoneMatch) headers["if-none-match"] = options.ifNoneMatch;
  const resp = await ctx.fetchImpl(`${ctx.baseUrl}/api/v1/server-icon`, {
    method: "GET",
    headers,
  });
  const etag = resp.headers?.get("etag") ?? null;
  const contentType = resp.headers?.get("content-type") ?? null;
  if (resp.status === 304) {
    return { notModified: true, data: null, etag, contentType };
  }
  if (!resp.ok) {
    if (resp.body) await resp.body.cancel().catch(() => {});
    throw new CampfireClientError(`HTTP ${resp.status} for GET /api/v1/server-icon`, resp.status);
  }
  const data = await readResponseBytesCapped(resp, options.maxBytes ?? MAX_SERVER_ICON_BYTES);
  return { notModified: false, data, etag, contentType };
}

/** `POST /api/v1/channels/{channel_id}/polls` */
export function createPoll(
  ctx: PortableDomainContext,
  channelId: string,
  payload: CreatePollParams,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/polls`,
    { body: { ...payload } },
  );
}

/** `POST /api/v1/polls/{poll_id}/vote` */
export function votePoll(
  ctx: PortableDomainContext,
  pollId: string,
  optionId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/polls/${encodeURIComponent(pollId)}/vote`,
    { body: { option_id: optionId } },
  );
}

/** `POST /api/v1/polls/{poll_id}/close` */
export function closePoll(
  ctx: PortableDomainContext,
  pollId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/polls/${encodeURIComponent(pollId)}/close`,
  );
}

/** `POST /api/v1/channels/{channel_id}/messages/{message_id}/reactions` */
export function addReaction(
  ctx: PortableDomainContext,
  channelId: string,
  messageId: string,
  payload: AddReactionParams,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}/reactions`,
    { body: { ...payload } },
  );
}

/** `DELETE /api/v1/channels/{channel_id}/messages/{message_id}/reactions/{reaction_slot_id}` */
export function removeReaction(
  ctx: PortableDomainContext,
  channelId: string,
  messageId: string,
  reactionSlotId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "DELETE",
    `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}/reactions/${encodeURIComponent(reactionSlotId)}`,
  );
}

/** `POST /api/v1/emojis` */
export function createCustomEmoji(
  ctx: PortableDomainContext,
  payload: CreateCustomEmojiParams,
): Promise<CustomEmoji> {
  return ctx.requestJson<CustomEmoji>("POST", "/api/v1/emojis", {
    body: { ...payload },
  });
}

/** `DELETE /api/v1/emojis/{emoji_id}` */
export async function deleteCustomEmoji(
  ctx: PortableDomainContext,
  emojiId: string,
): Promise<void> {
  await ctx.requestJson<void>("DELETE", `/api/v1/emojis/${encodeURIComponent(emojiId)}`);
}

/** `GET /api/v1/channels/{channel_id}/commands` */
export function listChannelCommands(
  ctx: PortableDomainContext,
  channelId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/channels/${encodeURIComponent(channelId)}/commands`,
  );
}

/**
 * `POST /api/v1/channels/{channel_id}/join`
 * Optionally derives the SFrame `mek` from the cached CEK for `current_key_epoch`
 * (or an explicit `cek` override) when `deriveMek !== false`.
 */
export async function joinChannel(
  ctx: PortableDomainContext,
  channelId: string,
  options: {
    avatarRecipe?: Record<string, any> | null;
    cek?: Uint8Array;
    deriveMek?: boolean;
  } = {},
): Promise<JoinChannelResponse> {
  const body =
    options.avatarRecipe !== undefined && options.avatarRecipe !== null
      ? { avatar_recipe: options.avatarRecipe }
      : undefined;
  const resp = await ctx.requestJson<JoinChannelResponse>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/join`,
    { body },
  );
  if (options.deriveMek !== false) {
    const epoch = Number(resp.current_key_epoch);
    const cek = options.cek ?? (Number.isInteger(epoch) && epoch >= 1 ? ctx.getChannelCek(channelId, epoch) : undefined);
    if (cek && Number.isInteger(epoch) && epoch >= 1) {
      resp.mek = await ctx.crypto.deriveMek(cek, channelId, epoch);
    } else {
      resp.mek = null;
    }
  }
  return resp;
}

/** `POST /api/v1/channels/{channel_id}/leave` */
export function leaveChannel(
  ctx: PortableDomainContext,
  channelId: string,
): Promise<LeaveChannelResponse> {
  return ctx.requestJson<LeaveChannelResponse>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/leave`,
  );
}

/** `POST /api/v1/channels/{channel_id}/moderation/kick` */
export function kickFromChannel(
  ctx: PortableDomainContext,
  channelId: string,
  payload: KickChannelParams,
): Promise<KickChannelResponse> {
  return ctx.requestJson<KickChannelResponse>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/moderation/kick`,
    { body: { ...payload } },
  );
}

/** `POST /api/v1/channels/{channel_id}/moderation/mute` */
export function muteInChannel(
  ctx: PortableDomainContext,
  channelId: string,
  payload: MuteChannelParams,
): Promise<MuteChannelResponse> {
  return ctx.requestJson<MuteChannelResponse>(
    "POST",
    `/api/v1/channels/${encodeURIComponent(channelId)}/moderation/mute`,
    { body: { ...payload } },
  );
}
