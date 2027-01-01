/**
 * Browser-safe Admin, Invites, Bots/Bridges, AI Agents, Admin Federation/Discovery,
 * Custom Rooms & Jukebox endpoints for @campfire/sdk.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Verified directly against `campfire-server/src/campfire_server/routers/`
 * (`admin.py`, `invites.py`, `bots.py`, `ai_agents.py`, `discovery.py`, `federation.py`,
 * `custom_rooms.py`, `jukebox.py`).
 * Apache-2.0 License.
 */

import { b64Encode } from "./bytes.ts";
import {
  MAX_CUSTOM_ROOM_BLOB_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_JUKEBOX_BLOB_BYTES,
  readResponseTextCapped,
  type PortableDomainContext,
} from "./portable_transport.ts";

// ---------------------------------------------------------------------------
// 1. Admin Core & Invites (17 routes)
// ---------------------------------------------------------------------------

export function listAdminUsers(
  ctx: PortableDomainContext,
  options: { q?: string; role?: string; status?: string; limit?: number; offset?: number } = {},
): Promise<Record<string, any>> {
  const params = new URLSearchParams();
  if (options.q) params.set("q", options.q);
  if (options.role) params.set("role", options.role);
  if (options.status) params.set("status", options.status);
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.offset !== undefined) params.set("offset", String(options.offset));
  const qs = params.toString();
  return ctx.requestJson<Record<string, any>>("GET", `/api/v1/admin/users${qs ? `?${qs}` : ""}`);
}

export function setAdminUserRole(
  ctx: PortableDomainContext,
  userId: string,
  role: string,
  reason?: string | null,
): Promise<Record<string, any>> {
  const body: Record<string, unknown> = { role };
  if (reason !== undefined && reason !== null) body.reason = reason;
  return ctx.requestJson<Record<string, any>>(
    "PATCH",
    `/api/v1/admin/users/${encodeURIComponent(userId)}/role`,
    { body },
  );
}

export function listAdminBans(
  ctx: PortableDomainContext,
  options: { limit?: number; offset?: number } = {},
): Promise<Record<string, any>> {
  const params = new URLSearchParams();
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.offset !== undefined) params.set("offset", String(options.offset));
  const qs = params.toString();
  return ctx.requestJson<Record<string, any>>("GET", `/api/v1/admin/bans${qs ? `?${qs}` : ""}`);
}

export function banUser(
  ctx: PortableDomainContext,
  userId: string,
  reason?: string | null,
): Promise<Record<string, any>> {
  const body = reason !== undefined && reason !== null ? { reason } : undefined;
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/users/${encodeURIComponent(userId)}/ban`,
    { body },
  );
}

export function unbanUser(
  ctx: PortableDomainContext,
  userId: string,
  reason?: string | null,
): Promise<Record<string, any>> {
  const qs = reason ? `?reason=${encodeURIComponent(reason)}` : "";
  return ctx.requestJson<Record<string, any>>(
    "DELETE",
    `/api/v1/admin/users/${encodeURIComponent(userId)}/ban${qs}`,
  );
}

export function listAuditLogs(
  ctx: PortableDomainContext,
  options: { action?: string; targetUserId?: string; limit?: number; offset?: number } = {},
): Promise<Record<string, any>> {
  const params = new URLSearchParams();
  if (options.action) params.set("action", options.action);
  if (options.targetUserId) params.set("target_user_id", options.targetUserId);
  if (options.limit !== undefined) params.set("limit", String(options.limit));
  if (options.offset !== undefined) params.set("offset", String(options.offset));
  const qs = params.toString();
  return ctx.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/admin/audit-logs${qs ? `?${qs}` : ""}`,
  );
}

export function provisionUser(
  ctx: PortableDomainContext,
  payload: { username: string; display_name: string; role?: string; expires_in_hours?: number },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/users/provision", {
    body: { ...payload },
  });
}

export function adminResetUserMfa(
  ctx: PortableDomainContext,
  userId: string,
  options: { reason?: string | null; revoke_sessions?: boolean } = {},
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/users/${encodeURIComponent(userId)}/reset-mfa`,
    { body: { ...options } },
  );
}

export function adminIssueResetToken(
  ctx: PortableDomainContext,
  userId: string,
  options: { reason?: string | null; expires_in_hours?: number } = {},
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/users/${encodeURIComponent(userId)}/reset-token`,
    { body: { ...options } },
  );
}

export function getAdminSettings(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("GET", "/api/v1/admin/settings");
}

export function updateAdminSettings(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("PATCH", "/api/v1/admin/settings", {
    body: { ...payload },
  });
}

export function uploadServerIcon(
  ctx: PortableDomainContext,
  imageBytesOrB64: Uint8Array | string,
): Promise<Record<string, any>> {
  const image_b64 = typeof imageBytesOrB64 === "string" ? imageBytesOrB64 : b64Encode(imageBytesOrB64);
  return ctx.requestJson<Record<string, any>>("PUT", "/api/v1/admin/server-icon", {
    body: { image_b64 },
  });
}

export function deleteServerIcon(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("DELETE", "/api/v1/admin/server-icon");
}

export function getAdminHealth(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("GET", "/api/v1/admin/health");
}

export function createInvite(
  ctx: PortableDomainContext,
  payload: { grants_role?: string; expires_in_hours?: number | null; max_uses?: number | null } = {},
): Promise<Record<string, any>> {
  const body = {
    grants_role: payload.grants_role === undefined ? "member" : payload.grants_role,
    expires_in_hours: payload.expires_in_hours === undefined ? 72 : payload.expires_in_hours,
    max_uses: payload.max_uses === undefined ? 1 : payload.max_uses,
  };
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/invites", {
    body,
  });
}

export function listInvites(ctx: PortableDomainContext): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/invites");
}

export async function revokeInvite(ctx: PortableDomainContext, inviteId: string): Promise<void> {
  await ctx.requestJson<void>("DELETE", `/api/v1/invites/${encodeURIComponent(inviteId)}`);
}

// ---------------------------------------------------------------------------
// 2. Bots, Bridges & AI Agents (20 routes)
// ---------------------------------------------------------------------------

export function createBot(
  ctx: PortableDomainContext,
  payload: {
    username: string;
    display_name: string;
    token_label?: string;
    expires_in_days?: number | null;
    bridge_network?: string | null;
    bridge_label?: string | null;
  },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/bots", {
    body: { ...payload },
  });
}

export function listBots(ctx: PortableDomainContext): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/bots");
}

export async function deleteBot(ctx: PortableDomainContext, botId: string): Promise<void> {
  await ctx.requestJson<void>("DELETE", `/api/v1/admin/bots/${encodeURIComponent(botId)}`);
}

export function upsertBotBridge(
  ctx: PortableDomainContext,
  botId: string,
  payload: { network: string; network_label?: string | null },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "PUT",
    `/api/v1/admin/bots/${encodeURIComponent(botId)}/bridge`,
    { body: { ...payload } },
  );
}

export async function deleteBotBridge(ctx: PortableDomainContext, botId: string): Promise<void> {
  await ctx.requestJson<void>("DELETE", `/api/v1/admin/bots/${encodeURIComponent(botId)}/bridge`);
}

export function mintBotToken(
  ctx: PortableDomainContext,
  botId: string,
  payload: { label?: string; expires_in_days?: number | null } = {},
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/bots/${encodeURIComponent(botId)}/tokens`,
    { body: { ...payload } },
  );
}

export async function revokeBotToken(
  ctx: PortableDomainContext,
  botId: string,
  tokenId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/bots/${encodeURIComponent(botId)}/tokens/${encodeURIComponent(tokenId)}`,
  );
}

export function grantBotChannel(
  ctx: PortableDomainContext,
  botId: string,
  channelId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/bots/${encodeURIComponent(botId)}/channels/${encodeURIComponent(channelId)}`,
  );
}

export async function revokeBotChannel(
  ctx: PortableDomainContext,
  botId: string,
  channelId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/bots/${encodeURIComponent(botId)}/channels/${encodeURIComponent(channelId)}`,
  );
}

export function listAiAgents(ctx: PortableDomainContext): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/ai-agents");
}

export function getAiCompanionStatus(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("GET", "/api/v1/admin/ai-agents/status");
}

export function listAiProviderModels(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/ai-agents/models", {
    body: { ...payload },
  });
}

export function createAiAgent(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/ai-agents", {
    body: { ...payload },
  });
}

export function updateAiAgent(
  ctx: PortableDomainContext,
  botId: string,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "PATCH",
    `/api/v1/admin/ai-agents/${encodeURIComponent(botId)}`,
    { body: { ...payload } },
  );
}

export async function deleteAiAgent(ctx: PortableDomainContext, botId: string): Promise<void> {
  await ctx.requestJson<void>("DELETE", `/api/v1/admin/ai-agents/${encodeURIComponent(botId)}`);
}

export function testAiAgentHandshake(
  ctx: PortableDomainContext,
  botId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/ai-agents/${encodeURIComponent(botId)}/test-handshake`,
  );
}

export function listMyAiMemories(
  ctx: PortableDomainContext,
  botId: string,
  refresh = false,
): Promise<Record<string, any>> {
  const qs = refresh ? "?refresh=true" : "";
  return ctx.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/ai-agents/${encodeURIComponent(botId)}/memories/me${qs}`,
  );
}

export function forgetMyAiMemories(
  ctx: PortableDomainContext,
  botId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "DELETE",
    `/api/v1/ai-agents/${encodeURIComponent(botId)}/memories/me`,
  );
}

export function getBotAiConfig(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("GET", "/api/v1/bots/me/ai-config");
}

export function reportBotAiUsage(
  ctx: PortableDomainContext,
  tokensDelta: number,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/bots/me/ai-usage", {
    body: { tokens_delta: tokensDelta },
  });
}

export function listBotMemoryRequests(ctx: PortableDomainContext): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/bots/me/memory-requests");
}

export function fulfillBotMemoryRequest(
  ctx: PortableDomainContext,
  requestId: string,
  responseJson?: Record<string, any> | null,
): Promise<Record<string, any>> {
  const body = responseJson !== undefined ? { response_json: responseJson } : undefined;
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/bots/me/memory-requests/${encodeURIComponent(requestId)}/fulfill`,
    { body },
  );
}

// ---------------------------------------------------------------------------
// 3. Admin Federation & Discovery (21 routes)
// ---------------------------------------------------------------------------

export function getAdminDiscoverySettings(
  ctx: PortableDomainContext,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("GET", "/api/v1/admin/discovery/settings");
}

export function updateAdminDiscoverySettings(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("PATCH", "/api/v1/admin/discovery/settings", {
    body: { ...payload },
  });
}

export function triggerGossipSync(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/discovery/gossip/sync");
}

export function triggerNexusCheckin(ctx: PortableDomainContext): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/discovery/nexus/checkin");
}

export function getAdminFederationSettings(
  ctx: PortableDomainContext,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("GET", "/api/v1/admin/federation/settings");
}

export function updateAdminFederationSettings(
  ctx: PortableDomainContext,
  payload: {
    federation_enabled?: boolean;
    dm_federation_policy?: string;
    allow_contact_card_dms?: boolean;
    default_federation_discoverability?: string;
    allow_nexus_domain_fallback?: boolean;
    federation_posture?: "isolated" | "peered_cards" | "constellation" | "open";
    min_constellation_domain_age_hours?: number;
    s2s_intro_pow_difficulty_bits?: number;
    s2s_intro_pow_mode?: "fixed" | "auto";
    s2s_cold_intro_origin_limit_per_hour?: number;
    s2s_cold_intro_sender_limit_per_hour?: number;
    max_pending_inbound_requests_per_origin?: number;
    spam_circuit_breaker_unique_users?: number;
    spam_circuit_breaker_cooldown_days?: number;
  },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("PATCH", "/api/v1/admin/federation/settings", {
    body: { ...payload },
  });
}

export function listConstellationHubs(
  ctx: PortableDomainContext,
): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/constellations");
}

export function addConstellationHub(
  ctx: PortableDomainContext,
  payload: {
    nexus_url: string;
    send_telemetry?: boolean;
    list_publicly?: boolean;
    enable_constellation_dms?: boolean;
    trust_hop1_vouchers?: boolean;
    bootstrap?: boolean;
    invite_token?: string;
  },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/constellations", {
    body: { ...payload },
  });
}

export function updateConstellationHub(
  ctx: PortableDomainContext,
  hubId: string,
  payload: {
    send_telemetry?: boolean;
    list_publicly?: boolean;
    enable_constellation_dms?: boolean;
    trust_hop1_vouchers?: boolean;
    invite_token?: string;
  },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "PATCH",
    `/api/v1/admin/constellations/${encodeURIComponent(hubId)}`,
    { body: { ...payload } },
  );
}

export async function deleteConstellationHub(
  ctx: PortableDomainContext,
  hubId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/constellations/${encodeURIComponent(hubId)}`,
  );
}

export function syncConstellationHubs(
  ctx: PortableDomainContext,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/constellations/sync");
}

export async function getNexusMeshStatus(
  nexusUrl: string,
  fetchFn: typeof fetch = globalThis.fetch,
): Promise<Record<string, any>> {
  const base = nexusUrl.trim().replace(/\/+$/, "");
  if (!base.startsWith("https://") && !base.startsWith("http://")) {
    throw new Error("nexusUrl must be a valid http(s) URL");
  }
  const resp = await fetchFn(`${base}/api/v1/nexus/mesh/status`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  if (!resp.ok) {
    throw new Error(`Nexus mesh status request failed: HTTP ${resp.status}`);
  }
  return (await resp.json()) as Record<string, any>;
}

export function listAdminFederationPeers(
  ctx: PortableDomainContext,
): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/federation/peers");
}

export function addAdminFederationPeer(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/federation/peers", {
    body: { ...payload },
  });
}

export function updateAdminFederationPeer(
  ctx: PortableDomainContext,
  domain: string,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "PATCH",
    `/api/v1/admin/federation/peers/${encodeURIComponent(domain)}`,
    { body: { ...payload } },
  );
}

export async function deleteAdminFederationPeer(
  ctx: PortableDomainContext,
  domain: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/federation/peers/${encodeURIComponent(domain)}`,
  );
}

export function suspendAdminFederationPeer(
  ctx: PortableDomainContext,
  domain: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/federation/peers/${encodeURIComponent(domain)}/suspend`,
  );
}

export function unsuspendAdminFederationPeer(
  ctx: PortableDomainContext,
  domain: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/federation/peers/${encodeURIComponent(domain)}/unsuspend`,
  );
}

export function listFederationDomainRules(
  ctx: PortableDomainContext,
): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/federation/domain-rules");
}

export function upsertFederationDomainRule(
  ctx: PortableDomainContext,
  domain: string,
  payload: { rule: string; reason?: string | null; expires_in_days?: number | null },
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "PUT",
    `/api/v1/admin/federation/domain-rules/${encodeURIComponent(domain)}`,
    { body: { ...payload } },
  );
}

export function listFederationSpamSignals(
  ctx: PortableDomainContext,
): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/federation/spam-signals");
}

export function reportSpamDomainToNexus(
  ctx: PortableDomainContext,
  domain: string,
  payload: { reason?: string; details?: string; nexus_url?: string } = {},
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/federation/spam-signals/${encodeURIComponent(domain)}/report-nexus`,
    { body: { reason: payload.reason ?? "spam", details: payload.details ?? "", ...(payload.nexus_url ? { nexus_url: payload.nexus_url } : {}) } },
  );
}

export async function deleteFederationDomainRule(
  ctx: PortableDomainContext,
  domain: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/federation/domain-rules/${encodeURIComponent(domain)}`,
  );
}

export function getChannelFederationPeers(
  ctx: PortableDomainContext,
  channelId: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "GET",
    `/api/v1/admin/channels/${encodeURIComponent(channelId)}/federation-peers`,
  );
}

export function setChannelFederationPeers(
  ctx: PortableDomainContext,
  channelId: string,
  peerDomains: string[],
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "PUT",
    `/api/v1/admin/channels/${encodeURIComponent(channelId)}/federation-peers`,
    { body: { peer_domains: [...peerDomains] } },
  );
}

export function banFederatedGuest(
  ctx: PortableDomainContext,
  handle: string,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/federation/guests/${encodeURIComponent(handle)}/ban`,
  );
}

export async function unbanFederatedGuest(
  ctx: PortableDomainContext,
  handle: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/federation/guests/${encodeURIComponent(handle)}/ban`,
  );
}

export function listFederationOutbox(
  ctx: PortableDomainContext,
): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/admin/federation/outbox");
}

export function retryFederationOutbox(
  ctx: PortableDomainContext,
  includePermanent = false,
): Promise<Record<string, any>> {
  const qs = includePermanent ? "?include_permanent=true" : "";
  return ctx.requestJson<Record<string, any>>(
    "POST",
    `/api/v1/admin/federation/outbox/retry${qs}`,
  );
}

// ---------------------------------------------------------------------------
// 4. Upload-Only Worlds (Custom Rooms) & Jukebox (10 routes)
// ---------------------------------------------------------------------------

export function listCustomRooms(ctx: PortableDomainContext): Promise<Record<string, any>[]> {
  return ctx.requestJson<Record<string, any>[]>("GET", "/api/v1/custom-rooms");
}

export function downloadCustomRoomBlob(
  ctx: PortableDomainContext,
  sceneId: string,
  maxBytes = MAX_CUSTOM_ROOM_BLOB_BYTES,
): Promise<Uint8Array> {
  return ctx.requestBytes("GET", `/api/v1/custom-rooms/${encodeURIComponent(sceneId)}/blob`, {
    maxBytes,
  });
}

export function createCustomRoom(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/custom-rooms", {
    body: { ...payload },
  });
}

export async function uploadCustomRoomBlob(
  ctx: PortableDomainContext,
  sceneId: string,
  blob: Uint8Array,
): Promise<Record<string, any>> {
  const resp = await ctx.requestRaw(
    "POST",
    `/api/v1/admin/custom-rooms/${encodeURIComponent(sceneId)}/blob`,
    {
      rawBody: blob,
      extraHeaders: { "content-type": "application/octet-stream" },
      retryOn429: true,
    },
  );
  const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
  return JSON.parse(text) as Record<string, any>;
}

export async function deleteCustomRoom(
  ctx: PortableDomainContext,
  sceneId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/custom-rooms/${encodeURIComponent(sceneId)}`,
  );
}

export function listJukeboxTracks(
  ctx: PortableDomainContext,
  channelId?: string | null,
): Promise<Record<string, any>[]> {
  const qs = channelId ? `?channel_id=${encodeURIComponent(channelId)}` : "";
  return ctx.requestJson<Record<string, any>[]>("GET", `/api/v1/jukebox/tracks${qs}`);
}

export function downloadJukeboxTrackBlob(
  ctx: PortableDomainContext,
  trackId: string,
  maxBytes = MAX_JUKEBOX_BLOB_BYTES,
): Promise<Uint8Array> {
  return ctx.requestBytes(
    "GET",
    `/api/v1/jukebox/tracks/${encodeURIComponent(trackId)}/blob`,
    { maxBytes },
  );
}

export function createJukeboxTrack(
  ctx: PortableDomainContext,
  payload: Record<string, any>,
): Promise<Record<string, any>> {
  return ctx.requestJson<Record<string, any>>("POST", "/api/v1/admin/jukebox/tracks", {
    body: { ...payload },
  });
}

export async function uploadJukeboxTrackBlob(
  ctx: PortableDomainContext,
  trackId: string,
  blob: Uint8Array,
): Promise<Record<string, any>> {
  const resp = await ctx.requestRaw(
    "POST",
    `/api/v1/admin/jukebox/tracks/${encodeURIComponent(trackId)}/blob`,
    {
      rawBody: blob,
      extraHeaders: { "content-type": "application/octet-stream" },
      retryOn429: true,
    },
  );
  const text = await readResponseTextCapped(resp, MAX_HTTP_RESPONSE_BYTES);
  return JSON.parse(text) as Record<string, any>;
}

export async function deleteJukeboxTrack(
  ctx: PortableDomainContext,
  trackId: string,
): Promise<void> {
  await ctx.requestJson<void>(
    "DELETE",
    `/api/v1/admin/jukebox/tracks/${encodeURIComponent(trackId)}`,
  );
}
