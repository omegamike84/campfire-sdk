"""Phase 17 Wave 1 SDK parity & HTTP contract tests for ``CampfireClient``."""

from __future__ import annotations

import base64
import inspect
import json
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    AvatarResult,
    CampfireClient,
    Channel,
    CustomEmoji,
    JoinChannelResult,
    crypto,
)

EXPECTED_WAVE1_METHODS = (
    # Group 1: Account, MFA, Recovery, Email & Devices (18 new + existing get_me)
    "get_me",
    "get_auth_me",
    "delete_account",
    "recovery_challenge",
    "recovery_complete",
    "complete_admin_reset",
    "complete_token_reset",
    "enroll_mfa",
    "confirm_mfa",
    "disable_mfa",
    "regenerate_mfa_backup_codes",
    "get_mfa_status",
    "set_account_email",
    "delete_account_email",
    "request_smtp_reset",
    "list_all_devices",
    "revoke_device",
    "delete_device",
    "get_user_keys",
    # Group 2: Channels, Rooms, Polls, Reactions, Emojis & Commands (20)
    "get_channel",
    "delete_channel",
    "list_channel_members",
    "add_channel_member",
    "remove_channel_member",
    "list_channel_epochs",
    "delete_attachment",
    "get_server_icon",
    "create_poll",
    "vote_poll",
    "close_poll",
    "add_reaction",
    "remove_reaction",
    "create_custom_emoji",
    "delete_custom_emoji",
    "list_channel_commands",
    "join_channel",
    "leave_channel",
    "kick_from_channel",
    "mute_in_channel",
    # Group 3: Admin Core & Invites (17)
    "list_admin_users",
    "set_admin_user_role",
    "list_admin_bans",
    "ban_user",
    "unban_user",
    "list_audit_logs",
    "provision_user",
    "admin_reset_user_mfa",
    "admin_issue_reset_token",
    "get_admin_settings",
    "update_admin_settings",
    "upload_server_icon",
    "delete_server_icon",
    "get_admin_health",
    "create_invite",
    "list_invites",
    "revoke_invite",
    # Group 4: Bots, Bridges & AI Agents (20)
    "create_bot",
    "list_bots",
    "delete_bot",
    "upsert_bot_bridge",
    "delete_bot_bridge",
    "mint_bot_token",
    "revoke_bot_token",
    "grant_bot_channel",
    "revoke_bot_channel",
    "list_ai_agents",
    "create_ai_agent",
    "update_ai_agent",
    "delete_ai_agent",
    "test_ai_agent_handshake",
    "list_my_ai_memories",
    "forget_my_ai_memories",
    "get_bot_ai_config",
    "report_bot_ai_usage",
    "list_bot_memory_requests",
    "fulfill_bot_memory_request",
    # Group 5: Admin Federation & Discovery (21)
    "get_admin_discovery_settings",
    "update_admin_discovery_settings",
    "trigger_gossip_sync",
    "trigger_nexus_checkin",
    "get_admin_federation_settings",
    "update_admin_federation_settings",
    "list_admin_federation_peers",
    "add_admin_federation_peer",
    "update_admin_federation_peer",
    "delete_admin_federation_peer",
    "suspend_admin_federation_peer",
    "unsuspend_admin_federation_peer",
    "list_federation_domain_rules",
    "upsert_federation_domain_rule",
    "delete_federation_domain_rule",
    "get_channel_federation_peers",
    "set_channel_federation_peers",
    "ban_federated_guest",
    "unban_federated_guest",
    "list_federation_outbox",
    "retry_federation_outbox",
    # Group 6: Upload-Only Worlds & Jukebox (10)
    "list_custom_rooms",
    "download_custom_room_blob",
    "create_custom_room",
    "upload_custom_room_blob",
    "delete_custom_room",
    "list_jukebox_tracks",
    "download_jukebox_track_blob",
    "create_jukebox_track",
    "upload_jukebox_track_blob",
    "delete_jukebox_track",
)


class _Recorder:
    def __init__(self, handler: Any) -> None:
        self.requests: list[httpx.Request] = []
        self._handler = handler

    def transport(self) -> httpx.MockTransport:
        def _dispatch(req: httpx.Request) -> httpx.Response:
            self.requests.append(req)
            return self._handler(req)

        return httpx.MockTransport(_dispatch)

    def last(self) -> httpx.Request:
        return self.requests[-1]

    def last_json(self) -> Any:
        return json.loads(self.requests[-1].content.decode("utf-8"))


def test_all_wave1_methods_exist_and_are_async() -> None:
    assert len(EXPECTED_WAVE1_METHODS) == 107
    assert len(set(EXPECTED_WAVE1_METHODS)) == 107
    for name in EXPECTED_WAVE1_METHODS:
        attr = getattr(CampfireClient, name, None)
        assert attr is not None, f"Missing CampfireClient.{name}"
        assert inspect.iscoroutinefunction(attr), f"CampfireClient.{name} must be async"


@pytest.mark.asyncio
async def test_group1_account_mfa_recovery_email_and_devices() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "GET" and path == "/api/v1/auth/me":
            return httpx.Response(200, json={"user": {"id": "u-1"}, "device_id": "d-1"})
        if req.method == "DELETE" and path == "/api/v1/auth/me":
            return httpx.Response(
                200, json={"ok": True, "deleted_user_id": "u-1", "affected_channels": []}
            )
        if req.method == "POST" and path == "/api/v1/auth/recovery/challenge":
            assert "authorization" not in req.headers
            return httpx.Response(200, json={"challenge_id": "c-1"})
        if req.method == "POST" and path == "/api/v1/auth/recovery/complete":
            assert "authorization" not in req.headers
            return httpx.Response(200, json={"status": "password_reset", "vault_version": 2})
        if req.method == "POST" and path == "/api/v1/auth/admin-reset":
            assert "authorization" not in req.headers
            return httpx.Response(200, json={"access_token": "a1", "refresh_token": "r1"})
        if req.method == "POST" and path == "/api/v1/auth/token-reset/complete":
            assert "authorization" not in req.headers
            return httpx.Response(200, json={"access_token": "a2", "refresh_token": "r2"})
        if req.method == "POST" and path == "/api/v1/auth/mfa/enroll":
            return httpx.Response(200, json={"secret_b32": "AAAA", "otpauth_uri": "otpauth://"})
        if req.method == "POST" and path == "/api/v1/auth/mfa/confirm":
            return httpx.Response(200, json={"mfa_enabled": True, "backup_codes": ["1234"]})
        if req.method == "POST" and path == "/api/v1/auth/mfa/disable":
            return httpx.Response(200, json={"mfa_enabled": False})
        if req.method == "POST" and path == "/api/v1/auth/mfa/backup-codes/regenerate":
            return httpx.Response(200, json={"backup_codes": ["5678"]})
        if req.method == "GET" and path == "/api/v1/auth/mfa/status":
            return httpx.Response(
                200,
                json={
                    "mfa_enabled": True,
                    "backup_codes_remaining": 8,
                    "mfa_enrollment_required": False,
                    "email_configured": True,
                },
            )
        if req.method == "PUT" and path == "/api/v1/auth/email":
            return httpx.Response(200, json={"email_configured": True})
        if req.method == "DELETE" and path == "/api/v1/auth/email":
            return httpx.Response(204)
        if req.method == "POST" and path == "/api/v1/auth/smtp-reset/request":
            assert "authorization" not in req.headers
            return httpx.Response(200, json={"status": "if_configured_email_sent"})
        if req.method == "GET" and path == "/api/v1/keys/devices":
            return httpx.Response(200, json=[{"device_id": "d-1"}])
        if req.method == "POST" and path == "/api/v1/keys/devices/d-1/revoke":
            return httpx.Response(200, json={"device_id": "d-1", "sessions_revoked": 1})
        if req.method == "DELETE" and path == "/api/v1/keys/devices/d-1":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/users/u-1/keys":
            return httpx.Response(200, json=[{"device_id": "d-1", "fingerprint_sha384": "aa"}])
        return httpx.Response(404)

    rec = _Recorder(handler)
    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=rec.transport()
    ) as c:
        assert (await c.get_auth_me())["device_id"] == "d-1"

        assert (
            await c.delete_account(
                auth_secret_b64="sec", confirm_username="alice", totp_code="123456"
            )
        )["ok"] is True
        assert rec.last_json() == {
            "auth_secret_b64": "sec",
            "confirm_username": "alice",
            "totp_code": "123456",
        }

        await c.recovery_challenge(
            username="alice", recovery_auth_secret_b64="rsec", backup_code="ABCD"
        )
        assert rec.last_json() == {
            "username": "alice",
            "recovery_auth_secret_b64": "rsec",
            "backup_code": "ABCD",
        }

        await c.recovery_complete(
            challenge_id="c-1",
            device_id="d-1",
            new_auth_salt_b64="salt",
            new_auth_secret_b64="nsec",
            new_password_wrapped_vault="vault",
            kdf_params_json={"m": 65536},
            signature_b64="sig",
        )
        assert rec.last_json()["kdf_params_json"] == {"m": 65536}

        await c.complete_admin_reset({"reset_token": "x" * 20})
        await c.complete_token_reset({"reset_token": "y" * 20})
        await c.enroll_mfa()
        await c.confirm_mfa(pending_enrollment_token="p" * 20, totp_code="123456")
        assert rec.last_json() == {"pending_enrollment_token": "p" * 20, "totp_code": "123456"}
        await c.disable_mfa(auth_secret_b64="sec", totp_code="123456")
        await c.regenerate_mfa_backup_codes(totp_code="123456")
        assert (await c.get_mfa_status())["mfa_enabled"] is True

        await c.set_account_email(
            email="alice@example.com", auth_secret_b64="sec", totp_code="123456"
        )
        assert rec.last_json()["email"] == "alice@example.com"
        await c.delete_account_email(auth_secret_b64="sec", backup_code="B1")
        assert rec.last_json() == {"auth_secret_b64": "sec", "backup_code": "B1"}
        await c.request_smtp_reset(email="alice@example.com")
        assert rec.last_json() == {"email": "alice@example.com"}

        devices = await c.list_all_devices(include_revoked=True)
        assert devices == [{"device_id": "d-1"}]
        assert rec.last().url.params["include_revoked"] == "true"

        assert (await c.revoke_device("d-1"))["sessions_revoked"] == 1
        await c.delete_device("d-1")

        ukeys = await c.get_user_keys("u-1", include_revoked=True)
        assert ukeys[0]["device_id"] == "d-1"
        assert rec.last().url.params["include_revoked"] == "true"


@pytest.mark.asyncio
async def test_group2_channels_rooms_polls_reactions_emojis_and_commands() -> None:
    icon_bytes = b"\x89PNG\r\n\x1a\nicon"
    channel_json = {
        "id": "ch-1",
        "name": "hearth",
        "type": "campfire",
        "position": 0,
        "is_private": False,
        "current_key_epoch": 3,
    }
    emoji_json = {
        "id": "em-1",
        "shortcode": "spark",
        "epoch": 1,
        "wrapped_fek_b64": "wfek",
        "nonce_b64": "n",
        "sender_device_id": "d-1",
        "sender_sig_b64": "s",
    }
    join_json = {
        "livekit_url": "wss://lk.fam.test",
        "token": "lk-jwt",
        "room_name": "room-ch-1",
        "expires_in_seconds": 600,
        "reservation_expires_in_seconds": 30,
        "current_key_epoch": 3,
        "room_snapshot": {"occupants": []},
    }

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "GET" and path == "/api/v1/channels/ch-1":
            return httpx.Response(200, json=channel_json)
        if req.method == "DELETE" and path == "/api/v1/channels/ch-1":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/channels/ch-1/members":
            if req.url.params.get("paginated") == "true":
                return httpx.Response(200, json={"items": [{"user_id": "u-1"}], "has_more": False})
            return httpx.Response(200, json=[{"user_id": "u-1"}])
        if req.method == "POST" and path == "/api/v1/channels/ch-1/members":
            return httpx.Response(201, json={"user_id": "u-2"})
        if req.method == "DELETE" and path == "/api/v1/channels/ch-1/members/u-2":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/channels/ch-1/epochs":
            return httpx.Response(
                200, json={"channel_id": "ch-1", "current_key_epoch": 3, "epochs": []}
            )
        if req.method == "DELETE" and path == "/api/v1/attachments/att-1":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/server-icon":
            assert "authorization" not in req.headers
            if req.headers.get("if-none-match") == '"deadbeef"':
                return httpx.Response(304, headers={"ETag": '"deadbeef"'})
            return httpx.Response(
                200,
                content=icon_bytes,
                headers={"ETag": '"deadbeef"', "Content-Type": "image/png"},
            )
        if req.method == "POST" and path == "/api/v1/channels/ch-1/polls":
            return httpx.Response(201, json={"id": "p-1"})
        if req.method == "POST" and path == "/api/v1/polls/p-1/vote":
            return httpx.Response(200, json={"id": "p-1", "total_voters": 1})
        if req.method == "POST" and path == "/api/v1/polls/p-1/close":
            return httpx.Response(200, json={"id": "p-1", "closed_at": "2026-12-28T00:00:00Z"})
        if req.method == "POST" and path == "/api/v1/channels/ch-1/messages/m-1/reactions":
            return httpx.Response(
                200, json={"channel_id": "ch-1", "message_id": "m-1", "reactions": []}
            )
        if req.method == "DELETE" and req.url.raw_path == (
            b"/api/v1/channels/ch-1/messages/m-1/reactions/slot%2B1%2Fa"
        ):
            return httpx.Response(204)
        if req.method == "POST" and path == "/api/v1/emojis":
            return httpx.Response(201, json=emoji_json)
        if req.method == "DELETE" and path == "/api/v1/emojis/em-1":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/channels/ch-1/commands":
            return httpx.Response(200, json={"channel_id": "ch-1", "bots": []})
        if req.method == "POST" and path == "/api/v1/channels/ch-1/join":
            return httpx.Response(200, json=join_json)
        if req.method == "POST" and path == "/api/v1/channels/ch-1/leave":
            return httpx.Response(200, json={"left": True, "occupant_count": 0})
        if req.method == "POST" and path == "/api/v1/channels/ch-1/moderation/kick":
            return httpx.Response(200, json={"banned": True, "next_key_epoch": 4})
        if req.method == "POST" and path == "/api/v1/channels/ch-1/moderation/mute":
            return httpx.Response(200, json={"muted": True, "muted_track_sids": ["TR_1"]})
        return httpx.Response(404)

    rec = _Recorder(handler)
    cek = b"\x11" * 32
    expected_mek = crypto.derive_mek(cek, "ch-1", 3)

    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=rec.transport()
    ) as c:
        ch = await c.get_channel("ch-1")
        assert isinstance(ch, Channel) and ch.id == "ch-1" and ch.current_key_epoch == 3
        await c.delete_channel("ch-1")

        members = await c.list_channel_members("ch-1", limit=50)
        assert isinstance(members, list) and members == [{"user_id": "u-1"}]
        page = await c.list_channel_members("ch-1", paginated=True, after_id="u-0")
        assert isinstance(page, dict) and page["has_more"] is False
        assert rec.last().url.params["after_id"] == "u-0"

        await c.add_channel_member("ch-1", "u-2")
        assert rec.last_json() == {"user_id": "u-2"}
        await c.remove_channel_member("ch-1", "u-2")
        assert (await c.list_channel_epochs("ch-1"))["current_key_epoch"] == 3
        await c.delete_attachment("att-1")

        icon = await c.get_server_icon()
        assert isinstance(icon, AvatarResult) and not icon.not_modified and icon.data == icon_bytes
        icon304 = await c.get_server_icon(if_none_match='"deadbeef"')
        assert icon304.not_modified and icon304.data is None

        await c.create_poll("ch-1", {"id": "p-1", "epoch": 3})
        await c.vote_poll("p-1", "opt-1")
        assert rec.last_json() == {"option_id": "opt-1"}
        await c.close_poll("p-1")

        await c.add_reaction(
            "ch-1",
            "m-1",
            reaction_slot_id="slot+1/a",
            ciphertext_emoji="ct",
            nonce="n",
            epoch=3,
        )
        assert rec.last_json() == {
            "reaction_slot_id": "slot+1/a",
            "ciphertext_emoji": "ct",
            "nonce": "n",
            "epoch": 3,
        }
        await c.remove_reaction("ch-1", "m-1", "slot+1/a")

        em = await c.create_custom_emoji(emoji_json)
        assert isinstance(em, CustomEmoji) and em.id == "em-1"
        await c.delete_custom_emoji("em-1")
        assert (await c.list_channel_commands("ch-1"))["bots"] == []

        joined_no_cek = await c.join_channel("ch-1", avatar_recipe={"hat": "cap"})
        assert isinstance(joined_no_cek, JoinChannelResult)
        assert joined_no_cek.mek is None and joined_no_cek.room_name == "room-ch-1"
        assert rec.last_json() == {"avatar_recipe": {"hat": "cap"}}

        joined_explicit = await c.join_channel("ch-1", cek=cek)
        assert joined_explicit.mek == expected_mek

        c.set_channel_cek("ch-1", 3, cek)
        joined_cached = await c.join_channel("ch-1")
        assert joined_cached.mek == expected_mek

        joined_skip = await c.join_channel("ch-1", derive_mek=False)
        assert joined_skip.mek is None

        assert (await c.leave_channel("ch-1"))["left"] is True
        await c.kick_from_channel("ch-1", target_user_id="u-2", ban=True, reason_ciphertext="rc")
        assert rec.last_json() == {
            "target_user_id": "u-2",
            "ban": True,
            "reason_ciphertext": "rc",
        }
        await c.mute_in_channel("ch-1", target_user_id="u-2", muted=True, track_sid="TR_1")
        assert rec.last_json() == {
            "target_user_id": "u-2",
            "muted": True,
            "track_sid": "TR_1",
        }


@pytest.mark.asyncio
async def test_group3_admin_core_and_invites() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "GET" and path == "/api/v1/admin/users":
            assert req.url.params["status"] == "active"
            assert req.url.params["q"] == "ali"
            return httpx.Response(200, json={"users": [], "total": 0})
        if req.method == "PATCH" and path == "/api/v1/admin/users/u-1/role":
            return httpx.Response(200, json={"id": "u-1", "role": "moderator"})
        if req.method == "GET" and path == "/api/v1/admin/bans":
            return httpx.Response(200, json={"users": [], "total": 0})
        if req.method == "POST" and path == "/api/v1/admin/users/u-1/ban":
            return httpx.Response(200, json={"user_id": "u-1", "is_banned": True})
        if req.method == "DELETE" and path == "/api/v1/admin/users/u-1/ban":
            assert req.url.params["reason"] == "appeal"
            return httpx.Response(200, json={"user_id": "u-1", "is_banned": False})
        if req.method == "GET" and path == "/api/v1/admin/audit-logs":
            assert req.url.params["action"] == "ban"
            return httpx.Response(200, json={"logs": [], "total": 0})
        if req.method == "POST" and path == "/api/v1/admin/users/provision":
            return httpx.Response(201, json={"claim_token": "tok"})
        if req.method == "POST" and path == "/api/v1/admin/users/u-1/reset-mfa":
            return httpx.Response(200, json={"mfa_enabled": False})
        if req.method == "POST" and path == "/api/v1/admin/users/u-1/reset-token":
            return httpx.Response(201, json={"reset_token": "rt"})
        if req.method == "GET" and path == "/api/v1/admin/settings":
            return httpx.Response(200, json={"community_name": "Camp"})
        if req.method == "PATCH" and path == "/api/v1/admin/settings":
            return httpx.Response(200, json={"community_name": "New"})
        if req.method == "PUT" and path == "/api/v1/admin/server-icon":
            return httpx.Response(200, json={"has_server_icon": True})
        if req.method == "DELETE" and path == "/api/v1/admin/server-icon":
            return httpx.Response(200, json={"has_server_icon": False})
        if req.method == "GET" and path == "/api/v1/admin/health":
            return httpx.Response(200, json={"status": "healthy"})
        if req.method == "POST" and path == "/api/v1/invites":
            return httpx.Response(201, json={"id": "inv-1", "code": "ABC"})
        if req.method == "GET" and path == "/api/v1/invites":
            return httpx.Response(200, json=[{"id": "inv-1"}])
        if req.method == "DELETE" and path == "/api/v1/invites/inv-1":
            return httpx.Response(204)
        return httpx.Response(404)

    rec = _Recorder(handler)
    raw_icon = b"\x89PNGicon"
    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=rec.transport()
    ) as c:
        await c.list_admin_users(q="ali", role="member", status="active", limit=10, offset=5)
        await c.set_admin_user_role("u-1", role="moderator", reason="promo")
        assert rec.last_json() == {"role": "moderator", "reason": "promo"}
        await c.list_admin_bans(limit=25, offset=0)
        await c.ban_user("u-1", reason="spam")
        assert rec.last_json() == {"reason": "spam"}
        await c.unban_user("u-1", reason="appeal")
        await c.list_audit_logs(action="ban", target_user_id="u-1")
        await c.provision_user(
            username="bob", display_name="Bob", role="member", expires_in_hours=24
        )
        assert rec.last_json() == {
            "username": "bob",
            "display_name": "Bob",
            "role": "member",
            "expires_in_hours": 24,
        }
        await c.admin_reset_user_mfa("u-1", reason="lost", revoke_sessions=True)
        assert rec.last_json() == {"reason": "lost", "revoke_sessions": True}
        await c.admin_issue_reset_token("u-1", reason="forgot", expires_in_hours=12)
        assert rec.last_json() == {"reason": "forgot", "expires_in_hours": 12}
        assert (await c.get_admin_settings())["community_name"] == "Camp"
        await c.update_admin_settings({"community_name": "New"})
        await c.upload_server_icon(raw_icon)
        assert base64.b64decode(rec.last_json()["image_b64"]) == raw_icon
        await c.delete_server_icon()
        assert (await c.get_admin_health())["status"] == "healthy"
        await c.create_invite(grants_role="member", expires_in_hours=48, max_uses=5)
        assert rec.last_json() == {
            "grants_role": "member",
            "expires_in_hours": 48,
            "max_uses": 5,
        }
        assert await c.list_invites() == [{"id": "inv-1"}]
        await c.revoke_invite("inv-1")


@pytest.mark.asyncio
async def test_group4_bots_bridges_and_ai_agents() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "POST" and path == "/api/v1/admin/bots":
            return httpx.Response(201, json={"token": "cfb_123"})
        if req.method == "GET" and path == "/api/v1/admin/bots":
            return httpx.Response(200, json=[{"bot": {"id": "b-1"}}])
        if req.method == "DELETE" and path == "/api/v1/admin/bots/b-1":
            return httpx.Response(204)
        if req.method == "PUT" and path == "/api/v1/admin/bots/b-1/bridge":
            return httpx.Response(200, json={"network": "matrix"})
        if req.method == "DELETE" and path == "/api/v1/admin/bots/b-1/bridge":
            return httpx.Response(204)
        if req.method == "POST" and path == "/api/v1/admin/bots/b-1/tokens":
            return httpx.Response(201, json={"token_id": "t-1"})
        if req.method == "DELETE" and path == "/api/v1/admin/bots/b-1/tokens/t-1":
            return httpx.Response(204)
        if req.method == "POST" and path == "/api/v1/admin/bots/b-1/channels/ch-1":
            return httpx.Response(200, json={"bot_user_id": "b-1", "channel_id": "ch-1"})
        if req.method == "DELETE" and path == "/api/v1/admin/bots/b-1/channels/ch-1":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/admin/ai-agents":
            return httpx.Response(200, json=[{"bot_user_id": "a-1"}])
        if req.method == "POST" and path == "/api/v1/admin/ai-agents":
            return httpx.Response(201, json={"token": "cfb_ai"})
        if req.method == "PATCH" and path == "/api/v1/admin/ai-agents/a-1":
            return httpx.Response(200, json={"bot_user_id": "a-1", "enabled": True})
        if req.method == "DELETE" and path == "/api/v1/admin/ai-agents/a-1":
            return httpx.Response(204)
        if req.method == "POST" and path == "/api/v1/admin/ai-agents/a-1/test-handshake":
            return httpx.Response(200, json={"ok": True})
        if req.method == "GET" and path == "/api/v1/ai-agents/a-1/memories/me":
            assert req.url.params["refresh"] == "true"
            return httpx.Response(200, json={"id": "mr-1", "action": "view"})
        if req.method == "DELETE" and path == "/api/v1/ai-agents/a-1/memories/me":
            return httpx.Response(200, json={"id": "mr-2", "action": "forget"})
        if req.method == "GET" and path == "/api/v1/bots/me/ai-config":
            return httpx.Response(200, json={"bot_user_id": "a-1"})
        if req.method == "POST" and path == "/api/v1/bots/me/ai-usage":
            return httpx.Response(200, json={"tokens_used_today": 120})
        if req.method == "GET" and path == "/api/v1/bots/me/memory-requests":
            return httpx.Response(200, json=[{"id": "mr-1"}])
        if req.method == "POST" and path == "/api/v1/bots/me/memory-requests/mr-1/fulfill":
            return httpx.Response(200, json={"id": "mr-1", "status": "fulfilled"})
        return httpx.Response(404)

    rec = _Recorder(handler)
    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=rec.transport()
    ) as c:
        await c.create_bot(
            username="mx_bridge",
            display_name="Matrix",
            token_label="prod",
            bridge_network="matrix",
            bridge_label="Matrix",
        )
        assert rec.last_json()["bridge_network"] == "matrix"
        assert len(await c.list_bots()) == 1
        await c.upsert_bot_bridge("b-1", network="matrix", network_label="Matrix")
        assert rec.last_json() == {"network": "matrix", "network_label": "Matrix"}
        await c.delete_bot_bridge("b-1")
        await c.mint_bot_token("b-1", label="ci", expires_in_days=30)
        assert rec.last_json() == {"label": "ci", "expires_in_days": 30}
        await c.revoke_bot_token("b-1", "t-1")
        await c.grant_bot_channel("b-1", "ch-1")
        await c.revoke_bot_channel("b-1", "ch-1")
        await c.delete_bot("b-1")

        assert len(await c.list_ai_agents()) == 1
        await c.create_ai_agent({"username": "ember", "display_name": "Ember"})
        await c.update_ai_agent("a-1", {"enabled": True, "clear_api_key": True})
        assert rec.last_json() == {"enabled": True, "clear_api_key": True}
        assert (await c.test_ai_agent_handshake("a-1"))["ok"] is True
        await c.list_my_ai_memories("a-1", refresh=True)
        await c.forget_my_ai_memories("a-1")
        await c.get_bot_ai_config()
        await c.report_bot_ai_usage(tokens_delta=120)
        assert rec.last_json() == {"tokens_delta": 120}
        assert len(await c.list_bot_memory_requests()) == 1
        await c.fulfill_bot_memory_request("mr-1", response_json={"items": []})
        assert rec.last_json() == {"response_json": {"items": []}}
        await c.delete_ai_agent("a-1")


@pytest.mark.asyncio
async def test_group5_admin_federation_and_discovery() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "GET" and path == "/api/v1/admin/discovery/settings":
            return httpx.Response(200, json={"nexus_list_publicly": False})
        if req.method == "PATCH" and path == "/api/v1/admin/discovery/settings":
            return httpx.Response(200, json={"nexus_list_publicly": True})
        if req.method == "POST" and path == "/api/v1/admin/discovery/gossip/sync":
            return httpx.Response(200, json={"enabled": True})
        if req.method == "POST" and path == "/api/v1/admin/discovery/nexus/checkin":
            return httpx.Response(200, json={"listed": True})
        if req.method == "GET" and path == "/api/v1/admin/federation/settings":
            return httpx.Response(200, json={"federation_enabled": True})
        if req.method == "PATCH" and path == "/api/v1/admin/federation/settings":
            return httpx.Response(200, json={"federation_enabled": False})
        if req.method == "GET" and path == "/api/v1/admin/federation/peers":
            return httpx.Response(200, json=[{"domain": "peer.test"}])
        if req.method == "POST" and path == "/api/v1/admin/federation/peers":
            return httpx.Response(201, json={"domain": "peer.test"})
        if req.method == "PATCH" and path == "/api/v1/admin/federation/peers/peer.test":
            return httpx.Response(200, json={"domain": "peer.test"})
        if req.method == "DELETE" and path == "/api/v1/admin/federation/peers/peer.test":
            return httpx.Response(204)
        if req.method == "POST" and path == "/api/v1/admin/federation/peers/peer.test/suspend":
            return httpx.Response(200, json={"status": "suspended"})
        if req.method == "POST" and path == "/api/v1/admin/federation/peers/peer.test/unsuspend":
            return httpx.Response(200, json={"status": "active"})
        if req.method == "GET" and path == "/api/v1/admin/federation/domain-rules":
            return httpx.Response(200, json=[{"domain": "bad.test", "rule": "deny"}])
        if req.method == "PUT" and path == "/api/v1/admin/federation/domain-rules/bad.test":
            return httpx.Response(200, json={"domain": "bad.test", "rule": "deny"})
        if req.method == "DELETE" and path == "/api/v1/admin/federation/domain-rules/bad.test":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/admin/channels/ch-1/federation-peers":
            return httpx.Response(200, json={"channel_id": "ch-1", "peer_domains": []})
        if req.method == "PUT" and path == "/api/v1/admin/channels/ch-1/federation-peers":
            return httpx.Response(200, json={"channel_id": "ch-1", "peer_domains": ["peer.test"]})
        if (
            req.method == "POST"
            and req.url.raw_path == b"/api/v1/admin/federation/guests/alice%40peer.test/ban"
        ):
            return httpx.Response(200, json={"ok": True, "banned": True})
        if (
            req.method == "DELETE"
            and req.url.raw_path == b"/api/v1/admin/federation/guests/alice%40peer.test/ban"
        ):
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/admin/federation/outbox":
            return httpx.Response(200, json=[{"id": "ob-1"}])
        if req.method == "POST" and path == "/api/v1/admin/federation/outbox/retry":
            assert req.url.params["include_permanent"] == "true"
            return httpx.Response(200, json={"delivered": 1, "retried": 0, "failed": 0})
        return httpx.Response(404)

    rec = _Recorder(handler)
    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=rec.transport()
    ) as c:
        await c.get_admin_discovery_settings()
        await c.update_admin_discovery_settings({"nexus_list_publicly": True})
        await c.trigger_gossip_sync()
        await c.trigger_nexus_checkin()

        await c.get_admin_federation_settings()
        await c.update_admin_federation_settings(
            federation_enabled=False, dm_federation_policy="disabled"
        )
        assert rec.last_json() == {
            "federation_enabled": False,
            "dm_federation_policy": "disabled",
        }
        assert len(await c.list_admin_federation_peers()) == 1
        await c.add_admin_federation_peer(domain="peer.test", allow_campfires=True)
        await c.update_admin_federation_peer("peer.test", max_concurrent_guests=8)
        assert rec.last_json() == {"max_concurrent_guests": 8}
        await c.suspend_admin_federation_peer("peer.test")
        await c.unsuspend_admin_federation_peer("peer.test")
        await c.delete_admin_federation_peer("peer.test")

        assert len(await c.list_federation_domain_rules()) == 1
        await c.upsert_federation_domain_rule("bad.test", rule="deny", reason="spam")
        assert rec.last_json() == {"rule": "deny", "reason": "spam"}
        await c.delete_federation_domain_rule("bad.test")

        await c.get_channel_federation_peers("ch-1")
        await c.set_channel_federation_peers("ch-1", ["peer.test"])
        assert rec.last_json() == {"peer_domains": ["peer.test"]}

        assert (await c.ban_federated_guest("alice@peer.test"))["banned"] is True
        await c.unban_federated_guest("alice@peer.test")

        assert len(await c.list_federation_outbox()) == 1
        assert (await c.retry_federation_outbox(include_permanent=True))["delivered"] == 1


@pytest.mark.asyncio
async def test_group6_custom_rooms_and_jukebox() -> None:
    room_blob = b"encrypted-cfroom-bytes"
    track_blob = b"encrypted-ogg-bytes"

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if req.method == "GET" and path == "/api/v1/custom-rooms":
            return httpx.Response(200, json=[{"scene_id": "cabin_v1"}])
        if req.method == "GET" and path == "/api/v1/custom-rooms/cabin_v1/blob":
            return httpx.Response(200, content=room_blob)
        if req.method == "POST" and path == "/api/v1/admin/custom-rooms":
            return httpx.Response(201, json={"scene_id": "cabin_v1"})
        if req.method == "POST" and path == "/api/v1/admin/custom-rooms/cabin_v1/blob":
            assert req.headers.get("content-type") == "application/octet-stream"
            assert req.content == room_blob
            return httpx.Response(200, json={"scene_id": "cabin_v1", "has_blob": True})
        if req.method == "DELETE" and path == "/api/v1/admin/custom-rooms/cabin_v1":
            return httpx.Response(204)
        if req.method == "GET" and path == "/api/v1/jukebox/tracks":
            assert req.url.params["channel_id"] == "ch-1"
            return httpx.Response(200, json=[{"id": "tr-1"}])
        if req.method == "GET" and path == "/api/v1/jukebox/tracks/tr-1/blob":
            return httpx.Response(200, content=track_blob)
        if req.method == "POST" and path == "/api/v1/admin/jukebox/tracks":
            return httpx.Response(201, json={"id": "tr-1"})
        if req.method == "POST" and path == "/api/v1/admin/jukebox/tracks/tr-1/blob":
            assert req.headers.get("content-type") == "application/octet-stream"
            assert req.content == track_blob
            return httpx.Response(200, json={"id": "tr-1", "has_blob": True})
        if req.method == "DELETE" and path == "/api/v1/admin/jukebox/tracks/tr-1":
            return httpx.Response(204)
        return httpx.Response(404)

    rec = _Recorder(handler)
    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=rec.transport()
    ) as c:
        assert len(await c.list_custom_rooms()) == 1
        assert await c.download_custom_room_blob("cabin_v1") == room_blob
        await c.create_custom_room({"scene_id": "cabin_v1"})
        assert (await c.upload_custom_room_blob("cabin_v1", room_blob))["has_blob"] is True
        await c.delete_custom_room("cabin_v1")

        assert len(await c.list_jukebox_tracks(channel_id="ch-1")) == 1
        assert await c.download_jukebox_track_blob("tr-1") == track_blob
        await c.create_jukebox_track({"id": "tr-1"})
        assert (await c.upload_jukebox_track_blob("tr-1", track_blob))["has_blob"] is True
        await c.delete_jukebox_track("tr-1")
