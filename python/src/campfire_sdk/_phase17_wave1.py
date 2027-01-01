"""Phase 17 Wave 1 REST endpoint mixin for ``CampfireClient``."""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from campfire_sdk import crypto
from campfire_sdk.models import AvatarResult, Channel, CustomEmoji, JoinChannelResult

MAX_SERVER_ICON_BYTES = 512 * 1024
MAX_CUSTOM_ROOM_BLOB_BYTES = 32 * 1024 * 1024
MAX_JUKEBOX_BLOB_BYTES = 15 * 1024 * 1024

if TYPE_CHECKING:
    import httpx


class _Phase17Wave1Mixin:
    """Async REST methods added in Phase 17 Wave 1 (mixed into ``CampfireClient``)."""

    if TYPE_CHECKING:
        _http: httpx.AsyncClient

        def _auth_headers(self) -> dict[str, str]: ...
        def get_channel_cek(self, channel_id: str, epoch: int) -> bytes | None: ...
        async def _request(
            self,
            method: str,
            path: str,
            *,
            json_body: Any = None,
            content: bytes | None = None,
            extra_headers: Mapping[str, str] | None = None,
            params: Mapping[str, Any] | None = None,
            auth: bool = True,
            retry_on_429: bool = False,
            max_retries: int = 4,
            max_response_bytes: int = 2 * 1024 * 1024,
        ) -> httpx.Response: ...

    # ------------------------------------------------------------------
    # Group 1: Account, MFA, Recovery, Email & Devices (18 new methods)
    # (CampfireClient.get_me on GET /api/v1/users/me remains unchanged.)
    # ------------------------------------------------------------------

    async def get_auth_me(self) -> dict[str, Any]:
        """Fetch authenticated session identity via ``GET /api/v1/auth/me``."""
        return dict((await self._request("GET", "/api/v1/auth/me")).json())

    async def delete_account(
        self,
        *,
        auth_secret_b64: str,
        confirm_username: str,
        totp_code: str | None = None,
    ) -> dict[str, Any]:
        """Delete the caller's own account via ``DELETE /api/v1/auth/me``."""
        body: dict[str, Any] = {
            "auth_secret_b64": auth_secret_b64,
            "confirm_username": confirm_username,
        }
        if totp_code is not None:
            body["totp_code"] = totp_code
        return dict((await self._request("DELETE", "/api/v1/auth/me", json_body=body)).json())

    async def recovery_params(self, username: str) -> dict[str, Any]:
        """Fetch enumeration-safe recovery salt via ``POST /api/v1/auth/recovery/params``."""
        resp = await self._request(
            "POST",
            "/api/v1/auth/recovery/params",
            json_body={"username": username},
            auth=False,
        )
        return dict(resp.json())

    async def recovery_challenge(
        self,
        *,
        username: str,
        recovery_auth_secret_b64: str,
        totp_code: str | None = None,
        backup_code: str | None = None,
    ) -> dict[str, Any]:
        """Start zero-knowledge recovery via ``POST /api/v1/auth/recovery/challenge``."""
        body: dict[str, Any] = {
            "username": username,
            "recovery_auth_secret_b64": recovery_auth_secret_b64,
        }
        if totp_code is not None:
            body["totp_code"] = totp_code
        if backup_code is not None:
            body["backup_code"] = backup_code
        resp = await self._request(
            "POST",
            "/api/v1/auth/recovery/challenge",
            json_body=body,
            auth=False,
        )
        return dict(resp.json())

    async def recovery_complete(
        self,
        *,
        challenge_id: str,
        device_id: str,
        new_auth_salt_b64: str,
        new_auth_secret_b64: str,
        new_password_wrapped_vault: str,
        kdf_params_json: Mapping[str, Any],
        signature_b64: str,
    ) -> dict[str, Any]:
        """Complete zero-knowledge recovery via ``POST /api/v1/auth/recovery/complete``."""
        body: dict[str, Any] = {
            "challenge_id": challenge_id,
            "device_id": device_id,
            "new_auth_salt_b64": new_auth_salt_b64,
            "new_auth_secret_b64": new_auth_secret_b64,
            "new_password_wrapped_vault": new_password_wrapped_vault,
            "kdf_params_json": dict(kdf_params_json),
            "signature_b64": signature_b64,
        }
        resp = await self._request(
            "POST",
            "/api/v1/auth/recovery/complete",
            json_body=body,
            auth=False,
        )
        return dict(resp.json())

    async def complete_admin_reset(
        self,
        payload: Mapping[str, Any],
        *,
        apply_session: bool = False,
    ) -> dict[str, Any]:
        """Complete an admin-issued reset via ``POST /api/v1/auth/admin-reset``."""
        data = dict(
            (
                await self._request(
                    "POST",
                    "/api/v1/auth/admin-reset",
                    json_body=dict(payload),
                    auth=False,
                )
            ).json()
        )
        if apply_session and hasattr(self, "_apply_login_bundle"):
            self._apply_login_bundle(data)  # type: ignore[attr-defined]
        return data

    async def complete_token_reset(
        self,
        payload: Mapping[str, Any],
        *,
        apply_session: bool = False,
    ) -> dict[str, Any]:
        """Complete a token-based password reset via ``POST /api/v1/auth/token-reset/complete``."""
        data = dict(
            (
                await self._request(
                    "POST",
                    "/api/v1/auth/token-reset/complete",
                    json_body=dict(payload),
                    auth=False,
                )
            ).json()
        )
        if apply_session and hasattr(self, "_apply_login_bundle"):
            self._apply_login_bundle(data)  # type: ignore[attr-defined]
        return data

    async def enroll_mfa(self) -> dict[str, Any]:
        """Begin TOTP MFA enrollment via ``POST /api/v1/auth/mfa/enroll``."""
        return dict((await self._request("POST", "/api/v1/auth/mfa/enroll")).json())

    async def confirm_mfa(
        self,
        *,
        pending_enrollment_token: str,
        totp_code: str,
    ) -> dict[str, Any]:
        """Confirm TOTP MFA enrollment via ``POST /api/v1/auth/mfa/confirm``."""
        body = {
            "pending_enrollment_token": pending_enrollment_token,
            "totp_code": totp_code,
        }
        resp = await self._request("POST", "/api/v1/auth/mfa/confirm", json_body=body)
        return dict(resp.json())

    async def disable_mfa(
        self,
        *,
        auth_secret_b64: str,
        totp_code: str | None = None,
        backup_code: str | None = None,
    ) -> dict[str, Any]:
        """Disable MFA via ``POST /api/v1/auth/mfa/disable``."""
        body: dict[str, Any] = {"auth_secret_b64": auth_secret_b64}
        if totp_code is not None:
            body["totp_code"] = totp_code
        if backup_code is not None:
            body["backup_code"] = backup_code
        resp = await self._request("POST", "/api/v1/auth/mfa/disable", json_body=body)
        return dict(resp.json())

    async def regenerate_mfa_backup_codes(self, *, totp_code: str) -> dict[str, Any]:
        """Regenerate MFA backup codes via ``POST /api/v1/auth/mfa/backup-codes/regenerate``."""
        resp = await self._request(
            "POST",
            "/api/v1/auth/mfa/backup-codes/regenerate",
            json_body={"totp_code": totp_code},
        )
        return dict(resp.json())

    async def get_mfa_status(self) -> dict[str, Any]:
        """Fetch MFA enrollment status via ``GET /api/v1/auth/mfa/status``."""
        return dict((await self._request("GET", "/api/v1/auth/mfa/status")).json())

    async def set_account_email(
        self,
        *,
        email: str,
        auth_secret_b64: str,
        totp_code: str | None = None,
        backup_code: str | None = None,
    ) -> dict[str, Any]:
        """Set or replace recovery email via ``PUT /api/v1/auth/email``."""
        body: dict[str, Any] = {
            "email": email,
            "auth_secret_b64": auth_secret_b64,
        }
        if totp_code is not None:
            body["totp_code"] = totp_code
        if backup_code is not None:
            body["backup_code"] = backup_code
        return dict((await self._request("PUT", "/api/v1/auth/email", json_body=body)).json())

    async def delete_account_email(
        self,
        *,
        auth_secret_b64: str,
        totp_code: str | None = None,
        backup_code: str | None = None,
    ) -> None:
        """Remove recovery email via ``DELETE /api/v1/auth/email``."""
        body: dict[str, Any] = {"auth_secret_b64": auth_secret_b64}
        if totp_code is not None:
            body["totp_code"] = totp_code
        if backup_code is not None:
            body["backup_code"] = backup_code
        await self._request("DELETE", "/api/v1/auth/email", json_body=body)

    async def request_smtp_reset(self, *, email: str) -> dict[str, Any]:
        """Request an SMTP password-reset link via ``POST /api/v1/auth/smtp-reset/request``."""
        resp = await self._request(
            "POST",
            "/api/v1/auth/smtp-reset/request",
            json_body={"email": email},
            auth=False,
        )
        return dict(resp.json())

    async def list_all_devices(self, *, include_revoked: bool = False) -> list[dict[str, Any]]:
        """List caller's devices via ``GET /api/v1/keys/devices``."""
        params: dict[str, Any] = {}
        if include_revoked:
            params["include_revoked"] = "true"
        rows = (await self._request("GET", "/api/v1/keys/devices", params=params or None)).json()
        return [dict(r) for r in rows]

    async def revoke_device(self, device_id: str) -> dict[str, Any]:
        """Revoke a device via ``POST /api/v1/keys/devices/{device_id}/revoke``."""
        path = f"/api/v1/keys/devices/{quote(device_id, safe='')}/revoke"
        return dict((await self._request("POST", path)).json())

    async def delete_device(self, device_id: str) -> None:
        """Revoke/delete a device via ``DELETE /api/v1/keys/devices/{device_id}``."""
        await self._request("DELETE", f"/api/v1/keys/devices/{quote(device_id, safe='')}")

    async def get_user_keys(
        self,
        user_id: str,
        *,
        include_revoked: bool = False,
    ) -> list[dict[str, Any]]:
        """Fetch public device keys for a user via ``GET /api/v1/users/{user_id}/keys``."""
        params: dict[str, Any] = {}
        if include_revoked:
            params["include_revoked"] = "true"
        path = f"/api/v1/users/{quote(user_id, safe='')}/keys"
        rows = (await self._request("GET", path, params=params or None)).json()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Group 2: Channels, Rooms, Polls, Reactions, Emojis & Commands (20)
    # ------------------------------------------------------------------

    async def get_channel(self, channel_id: str) -> Channel:
        """Fetch a single channel via ``GET /api/v1/channels/{channel_id}``."""
        data = (
            await self._request("GET", f"/api/v1/channels/{quote(channel_id, safe='')}")
        ).json()
        return Channel.from_dict(data)

    async def delete_channel(self, channel_id: str) -> None:
        """Delete a channel via ``DELETE /api/v1/channels/{channel_id}``."""
        await self._request("DELETE", f"/api/v1/channels/{quote(channel_id, safe='')}")

    async def list_channel_members(
        self,
        channel_id: str,
        *,
        paginated: bool = False,
        limit: int = 200,
        after_id: str | None = None,
    ) -> list[dict[str, Any]] | dict[str, Any]:
        """List members of a channel via ``GET /api/v1/channels/{channel_id}/members``."""
        params: dict[str, Any] = {"limit": limit}
        if paginated:
            params["paginated"] = "true"
        if after_id is not None:
            params["after_id"] = after_id
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/members"
        data = (await self._request("GET", path, params=params)).json()
        if isinstance(data, list):
            return [dict(r) for r in data]
        return dict(data)

    async def add_channel_member(self, channel_id: str, user_id: str) -> dict[str, Any]:
        """Add a member to a channel via ``POST /api/v1/channels/{channel_id}/members``."""
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/members"
        resp = await self._request("POST", path, json_body={"user_id": user_id})
        return dict(resp.json())

    async def remove_channel_member(self, channel_id: str, user_id: str) -> None:
        """Remove a member via ``DELETE /api/v1/channels/{channel_id}/members/{user_id}``."""
        path = (
            f"/api/v1/channels/{quote(channel_id, safe='')}"
            f"/members/{quote(user_id, safe='')}"
        )
        await self._request("DELETE", path)

    async def list_channel_epochs(self, channel_id: str) -> dict[str, Any]:
        """List channel key epochs via ``GET /api/v1/channels/{channel_id}/epochs``."""
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/epochs"
        return dict((await self._request("GET", path)).json())

    async def delete_attachment(self, attachment_id: str) -> None:
        """Delete an attachment via ``DELETE /api/v1/attachments/{attachment_id}``."""
        await self._request("DELETE", f"/api/v1/attachments/{quote(attachment_id, safe='')}")

    async def get_server_icon(
        self,
        *,
        if_none_match: str | None = None,
        max_bytes: int = MAX_SERVER_ICON_BYTES,
    ) -> AvatarResult:
        """Fetch server icon via ``GET /api/v1/server-icon`` with optional ETag / 304."""
        from campfire_sdk.client import _stream_request_capped

        headers: dict[str, str] = {}
        if if_none_match:
            headers["If-None-Match"] = if_none_match
        resp = await _stream_request_capped(
            self._http,
            "GET",
            "/api/v1/server-icon",
            headers=headers or None,
            max_bytes=max_bytes,
        )
        etag = resp.headers.get("etag")
        if resp.status_code == 304:
            return AvatarResult(not_modified=True, etag=etag)
        resp.raise_for_status()
        return AvatarResult(
            not_modified=False,
            data=resp.content,
            mime_type=resp.headers.get("content-type", "image/png"),
            etag=etag,
        )

    async def create_poll(
        self,
        channel_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Create an encrypted poll via ``POST /api/v1/channels/{channel_id}/polls``."""
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/polls"
        return dict((await self._request("POST", path, json_body=dict(payload))).json())

    async def vote_poll(self, poll_id: str, option_id: str) -> dict[str, Any]:
        """Vote (or toggle vote) on a poll via ``POST /api/v1/polls/{poll_id}/vote``."""
        path = f"/api/v1/polls/{quote(poll_id, safe='')}/vote"
        return dict((await self._request("POST", path, json_body={"option_id": option_id})).json())

    async def close_poll(self, poll_id: str) -> dict[str, Any]:
        """Close a poll via ``POST /api/v1/polls/{poll_id}/close``."""
        path = f"/api/v1/polls/{quote(poll_id, safe='')}/close"
        return dict((await self._request("POST", path)).json())

    async def add_reaction(
        self,
        channel_id: str,
        message_id: str,
        *,
        reaction_slot_id: str,
        ciphertext_emoji: str,
        nonce: str,
        epoch: int,
    ) -> dict[str, Any]:
        """Upsert an encrypted reaction via ``POST .../messages/{message_id}/reactions``."""
        path = (
            f"/api/v1/channels/{quote(channel_id, safe='')}"
            f"/messages/{quote(message_id, safe='')}/reactions"
        )
        body = {
            "reaction_slot_id": reaction_slot_id,
            "ciphertext_emoji": ciphertext_emoji,
            "nonce": nonce,
            "epoch": epoch,
        }
        return dict((await self._request("POST", path, json_body=body)).json())

    async def remove_reaction(
        self,
        channel_id: str,
        message_id: str,
        reaction_slot_id: str,
    ) -> None:
        """Remove a reaction via ``DELETE .../reactions/{reaction_slot_id}``."""
        path = (
            f"/api/v1/channels/{quote(channel_id, safe='')}"
            f"/messages/{quote(message_id, safe='')}"
            f"/reactions/{quote(reaction_slot_id, safe='')}"
        )
        await self._request("DELETE", path)

    async def create_custom_emoji(self, payload: Mapping[str, Any]) -> CustomEmoji:
        """Create an encrypted custom emoji via ``POST /api/v1/emojis``."""
        data = (await self._request("POST", "/api/v1/emojis", json_body=dict(payload))).json()
        return CustomEmoji.from_dict(data)

    async def delete_custom_emoji(self, emoji_id: str) -> None:
        """Delete a custom emoji via ``DELETE /api/v1/emojis/{emoji_id}``."""
        await self._request("DELETE", f"/api/v1/emojis/{quote(emoji_id, safe='')}")

    async def list_channel_commands(self, channel_id: str) -> dict[str, Any]:
        """List bot slash commands in a channel via ``GET /api/v1/channels/{id}/commands``."""
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/commands"
        return dict((await self._request("GET", path)).json())

    async def join_channel(
        self,
        channel_id: str,
        *,
        avatar_recipe: Mapping[str, Any] | None = None,
        cek: bytes | None = None,
        derive_mek: bool = True,
    ) -> JoinChannelResult:
        """Join a room via ``POST /api/v1/channels/{id}/join`` and optionally derive SFrame MEK."""
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/join"
        json_body = {"avatar_recipe": dict(avatar_recipe)} if avatar_recipe is not None else None
        data = (await self._request("POST", path, json_body=json_body)).json()
        epoch = int(data["current_key_epoch"])
        mek: bytes | None = None
        if derive_mek:
            resolved_cek = cek if cek is not None else self.get_channel_cek(channel_id, epoch)
            if resolved_cek is not None:
                mek = crypto.derive_mek(resolved_cek, channel_id, epoch)
        return JoinChannelResult.from_dict(data, mek=mek)

    async def leave_channel(self, channel_id: str) -> dict[str, Any]:
        """Leave a room via ``POST /api/v1/channels/{channel_id}/leave``."""
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/leave"
        return dict((await self._request("POST", path)).json())

    async def kick_from_channel(
        self,
        channel_id: str,
        *,
        target_user_id: str,
        ban: bool = False,
        reason_ciphertext: str | None = None,
    ) -> dict[str, Any]:
        """Kick (or ban) a member via ``POST /api/v1/channels/{id}/moderation/kick``."""
        body: dict[str, Any] = {"target_user_id": target_user_id, "ban": bool(ban)}
        if reason_ciphertext is not None:
            body["reason_ciphertext"] = reason_ciphertext
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/moderation/kick"
        return dict((await self._request("POST", path, json_body=body)).json())

    async def mute_in_channel(
        self,
        channel_id: str,
        *,
        target_user_id: str,
        muted: bool,
        track_sid: str | None = None,
    ) -> dict[str, Any]:
        """Mute/unmute a member via ``POST /api/v1/channels/{id}/moderation/mute``."""
        body: dict[str, Any] = {"target_user_id": target_user_id, "muted": bool(muted)}
        if track_sid is not None:
            body["track_sid"] = track_sid
        path = f"/api/v1/channels/{quote(channel_id, safe='')}/moderation/mute"
        return dict((await self._request("POST", path, json_body=body)).json())

    # ------------------------------------------------------------------
    # Group 3: Admin Core & Invites (17 methods)
    # ------------------------------------------------------------------

    async def list_admin_users(
        self,
        *,
        q: str | None = None,
        role: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List users via ``GET /api/v1/admin/users``."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if q is not None:
            params["q"] = q
        if role is not None:
            params["role"] = role
        if status is not None:
            params["status"] = status
        return dict((await self._request("GET", "/api/v1/admin/users", params=params)).json())

    async def set_admin_user_role(
        self,
        user_id: str,
        *,
        role: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Update a user's role via ``PATCH /api/v1/admin/users/{user_id}/role``."""
        body: dict[str, Any] = {"role": role}
        if reason is not None:
            body["reason"] = reason
        path = f"/api/v1/admin/users/{quote(user_id, safe='')}/role"
        return dict((await self._request("PATCH", path, json_body=body)).json())

    async def list_admin_bans(self, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """List banned users via ``GET /api/v1/admin/bans``."""
        params = {"limit": limit, "offset": offset}
        return dict((await self._request("GET", "/api/v1/admin/bans", params=params)).json())

    async def ban_user(self, user_id: str, *, reason: str | None = None) -> dict[str, Any]:
        """Ban a user via ``POST /api/v1/admin/users/{user_id}/ban``."""
        json_body = {"reason": reason} if reason is not None else None
        path = f"/api/v1/admin/users/{quote(user_id, safe='')}/ban"
        return dict((await self._request("POST", path, json_body=json_body)).json())

    async def unban_user(self, user_id: str, *, reason: str | None = None) -> dict[str, Any]:
        """Unban a user via ``DELETE /api/v1/admin/users/{user_id}/ban``."""
        params = {"reason": reason} if reason is not None else None
        path = f"/api/v1/admin/users/{quote(user_id, safe='')}/ban"
        return dict((await self._request("DELETE", path, params=params)).json())

    async def list_audit_logs(
        self,
        *,
        action: str | None = None,
        target_user_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List moderation audit logs via ``GET /api/v1/admin/audit-logs``."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if action is not None:
            params["action"] = action
        if target_user_id is not None:
            params["target_user_id"] = target_user_id
        return dict((await self._request("GET", "/api/v1/admin/audit-logs", params=params)).json())

    async def provision_user(
        self,
        *,
        username: str,
        display_name: str,
        role: str = "member",
        expires_in_hours: int = 72,
    ) -> dict[str, Any]:
        """Provision a claimable account via ``POST /api/v1/admin/users/provision``."""
        body = {
            "username": username,
            "display_name": display_name,
            "role": role,
            "expires_in_hours": expires_in_hours,
        }
        resp = await self._request("POST", "/api/v1/admin/users/provision", json_body=body)
        return dict(resp.json())

    async def admin_reset_user_mfa(
        self,
        user_id: str,
        *,
        reason: str | None = None,
        revoke_sessions: bool | None = None,
    ) -> dict[str, Any]:
        """Reset a user's MFA via ``POST /api/v1/admin/users/{user_id}/reset-mfa``."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        if revoke_sessions is not None:
            body["revoke_sessions"] = bool(revoke_sessions)
        path = f"/api/v1/admin/users/{quote(user_id, safe='')}/reset-mfa"
        return dict((await self._request("POST", path, json_body=body or None)).json())

    async def admin_issue_reset_token(
        self,
        user_id: str,
        *,
        reason: str | None = None,
        expires_in_hours: int | None = None,
    ) -> dict[str, Any]:
        """Issue a password reset token via ``POST /api/v1/admin/users/{user_id}/reset-token``."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        if expires_in_hours is not None:
            body["expires_in_hours"] = expires_in_hours
        path = f"/api/v1/admin/users/{quote(user_id, safe='')}/reset-token"
        return dict((await self._request("POST", path, json_body=body or None)).json())

    async def get_admin_settings(self) -> dict[str, Any]:
        """Read server admin settings via ``GET /api/v1/admin/settings``."""
        return dict((await self._request("GET", "/api/v1/admin/settings")).json())

    async def update_admin_settings(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Update server admin settings via ``PATCH /api/v1/admin/settings``."""
        resp = await self._request("PATCH", "/api/v1/admin/settings", json_body=dict(payload))
        return dict(resp.json())

    async def upload_server_icon(self, image_bytes: bytes) -> dict[str, Any]:
        """Upload or replace the server icon via ``PUT /api/v1/admin/server-icon``."""
        body = {"image_b64": base64.b64encode(image_bytes).decode("ascii")}
        resp = await self._request("PUT", "/api/v1/admin/server-icon", json_body=body)
        return dict(resp.json())

    async def delete_server_icon(self) -> dict[str, Any]:
        """Delete the server icon via ``DELETE /api/v1/admin/server-icon``."""
        return dict((await self._request("DELETE", "/api/v1/admin/server-icon")).json())

    async def get_admin_health(self) -> dict[str, Any]:
        """Read detailed server health via ``GET /api/v1/admin/health``."""
        return dict((await self._request("GET", "/api/v1/admin/health")).json())

    async def create_invite(
        self,
        *,
        grants_role: str = "member",
        expires_in_hours: int | None = 72,
        max_uses: int | None = 1,
    ) -> dict[str, Any]:
        """Create an invite code via ``POST /api/v1/invites``."""
        body: dict[str, Any] = {
            "grants_role": grants_role,
            "expires_in_hours": expires_in_hours,
            "max_uses": max_uses,
        }
        return dict((await self._request("POST", "/api/v1/invites", json_body=body)).json())

    async def list_invites(self) -> list[dict[str, Any]]:
        """List server invites via ``GET /api/v1/invites``."""
        rows = (await self._request("GET", "/api/v1/invites")).json()
        return [dict(r) for r in rows]

    async def revoke_invite(self, invite_id: str) -> None:
        """Revoke an invite via ``DELETE /api/v1/invites/{invite_id}``."""
        await self._request("DELETE", f"/api/v1/invites/{quote(invite_id, safe='')}")

    # ------------------------------------------------------------------
    # Group 4: Bots, Bridges & AI Agents (20 methods)
    # ------------------------------------------------------------------

    async def create_bot(
        self,
        *,
        username: str,
        display_name: str,
        token_label: str = "default",
        expires_in_days: int | None = None,
        bridge_network: str | None = None,
        bridge_label: str | None = None,
    ) -> dict[str, Any]:
        """Create a bot account via ``POST /api/v1/admin/bots``."""
        body: dict[str, Any] = {
            "username": username,
            "display_name": display_name,
            "token_label": token_label,
        }
        if expires_in_days is not None:
            body["expires_in_days"] = expires_in_days
        if bridge_network is not None:
            body["bridge_network"] = bridge_network
        if bridge_label is not None:
            body["bridge_label"] = bridge_label
        return dict((await self._request("POST", "/api/v1/admin/bots", json_body=body)).json())

    async def list_bots(self) -> list[dict[str, Any]]:
        """List bots via ``GET /api/v1/admin/bots``."""
        rows = (await self._request("GET", "/api/v1/admin/bots")).json()
        return [dict(r) for r in rows]

    async def delete_bot(self, bot_id: str) -> None:
        """Delete a bot via ``DELETE /api/v1/admin/bots/{bot_id}``."""
        await self._request("DELETE", f"/api/v1/admin/bots/{quote(bot_id, safe='')}")

    async def upsert_bot_bridge(
        self,
        bot_id: str,
        *,
        network: str,
        network_label: str | None = None,
    ) -> dict[str, Any]:
        """Set or update a bot's bridge badge via ``PUT /api/v1/admin/bots/{bot_id}/bridge``."""
        body: dict[str, Any] = {"network": network}
        if network_label is not None:
            body["network_label"] = network_label
        path = f"/api/v1/admin/bots/{quote(bot_id, safe='')}/bridge"
        return dict((await self._request("PUT", path, json_body=body)).json())

    async def delete_bot_bridge(self, bot_id: str) -> None:
        """Remove a bot's bridge badge via ``DELETE /api/v1/admin/bots/{bot_id}/bridge``."""
        await self._request("DELETE", f"/api/v1/admin/bots/{quote(bot_id, safe='')}/bridge")

    async def mint_bot_token(
        self,
        bot_id: str,
        *,
        label: str = "default",
        expires_in_days: int | None = None,
    ) -> dict[str, Any]:
        """Mint a new bot token via ``POST /api/v1/admin/bots/{bot_id}/tokens``."""
        body: dict[str, Any] = {"label": label}
        if expires_in_days is not None:
            body["expires_in_days"] = expires_in_days
        path = f"/api/v1/admin/bots/{quote(bot_id, safe='')}/tokens"
        return dict((await self._request("POST", path, json_body=body)).json())

    async def revoke_bot_token(self, bot_id: str, token_id: str) -> None:
        """Revoke a bot token via ``DELETE /api/v1/admin/bots/{bot_id}/tokens/{token_id}``."""
        path = (
            f"/api/v1/admin/bots/{quote(bot_id, safe='')}"
            f"/tokens/{quote(token_id, safe='')}"
        )
        await self._request("DELETE", path)

    async def grant_bot_channel(self, bot_id: str, channel_id: str) -> dict[str, Any]:
        """Grant bot access via ``POST /api/v1/admin/bots/{bot_id}/channels/{channel_id}``."""
        path = (
            f"/api/v1/admin/bots/{quote(bot_id, safe='')}"
            f"/channels/{quote(channel_id, safe='')}"
        )
        return dict((await self._request("POST", path)).json())

    async def revoke_bot_channel(self, bot_id: str, channel_id: str) -> None:
        """Revoke bot access via ``DELETE /api/v1/admin/bots/{bot_id}/channels/{channel_id}``."""
        path = (
            f"/api/v1/admin/bots/{quote(bot_id, safe='')}"
            f"/channels/{quote(channel_id, safe='')}"
        )
        await self._request("DELETE", path)

    async def list_ai_agents(self) -> list[dict[str, Any]]:
        """List AI agents via ``GET /api/v1/admin/ai-agents``."""
        rows = (await self._request("GET", "/api/v1/admin/ai-agents")).json()
        return [dict(r) for r in rows]

    async def create_ai_agent(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Create an AI agent via ``POST /api/v1/admin/ai-agents``."""
        resp = await self._request("POST", "/api/v1/admin/ai-agents", json_body=dict(payload))
        return dict(resp.json())

    async def update_ai_agent(self, bot_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Update an AI agent via ``PATCH /api/v1/admin/ai-agents/{bot_id}``."""
        path = f"/api/v1/admin/ai-agents/{quote(bot_id, safe='')}"
        return dict((await self._request("PATCH", path, json_body=dict(payload))).json())

    async def delete_ai_agent(self, bot_id: str) -> None:
        """Delete an AI agent via ``DELETE /api/v1/admin/ai-agents/{bot_id}``."""
        await self._request("DELETE", f"/api/v1/admin/ai-agents/{quote(bot_id, safe='')}")

    async def test_ai_agent_handshake(self, bot_id: str) -> dict[str, Any]:
        """Run provider handshake via ``POST /api/v1/admin/ai-agents/{bot_id}/test-handshake``."""
        path = f"/api/v1/admin/ai-agents/{quote(bot_id, safe='')}/test-handshake"
        return dict((await self._request("POST", path)).json())

    async def list_my_ai_memories(
        self,
        bot_id: str,
        *,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Request/fetch caller's AI memories via ``GET /api/v1/ai-agents/{bot_id}/memories/me``."""
        params = {"refresh": "true"} if refresh else None
        path = f"/api/v1/ai-agents/{quote(bot_id, safe='')}/memories/me"
        return dict((await self._request("GET", path, params=params)).json())

    async def forget_my_ai_memories(self, bot_id: str) -> dict[str, Any]:
        """Request memory purge via ``DELETE /api/v1/ai-agents/{bot_id}/memories/me``."""
        path = f"/api/v1/ai-agents/{quote(bot_id, safe='')}/memories/me"
        return dict((await self._request("DELETE", path)).json())

    async def get_bot_ai_config(self) -> dict[str, Any]:
        """Fetch runtime AI config for this bot via ``GET /api/v1/bots/me/ai-config``."""
        return dict((await self._request("GET", "/api/v1/bots/me/ai-config")).json())

    async def report_bot_ai_usage(self, *, tokens_delta: int) -> dict[str, Any]:
        """Report AI token usage for this bot via ``POST /api/v1/bots/me/ai-usage``."""
        resp = await self._request(
            "POST",
            "/api/v1/bots/me/ai-usage",
            json_body={"tokens_delta": tokens_delta},
        )
        return dict(resp.json())

    async def list_bot_memory_requests(self) -> list[dict[str, Any]]:
        """List pending memory requests via ``GET /api/v1/bots/me/memory-requests``."""
        rows = (await self._request("GET", "/api/v1/bots/me/memory-requests")).json()
        return [dict(r) for r in rows]

    async def fulfill_bot_memory_request(
        self,
        req_id: str,
        *,
        response_json: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fulfill a memory request via ``POST /api/v1/bots/me/memory-requests/{id}/fulfill``."""
        json_body = {"response_json": dict(response_json)} if response_json is not None else None
        path = f"/api/v1/bots/me/memory-requests/{quote(req_id, safe='')}/fulfill"
        return dict((await self._request("POST", path, json_body=json_body)).json())

    # ------------------------------------------------------------------
    # Group 5: Admin Federation & Discovery (21 methods)
    # ------------------------------------------------------------------

    async def get_admin_discovery_settings(self) -> dict[str, Any]:
        """Read discovery settings via ``GET /api/v1/admin/discovery/settings``."""
        return dict((await self._request("GET", "/api/v1/admin/discovery/settings")).json())

    async def update_admin_discovery_settings(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Update discovery settings via ``PATCH /api/v1/admin/discovery/settings``."""
        resp = await self._request(
            "PATCH",
            "/api/v1/admin/discovery/settings",
            json_body=dict(payload),
        )
        return dict(resp.json())

    async def trigger_gossip_sync(self) -> dict[str, Any]:
        """Trigger gossip sync via ``POST /api/v1/admin/discovery/gossip/sync``."""
        return dict((await self._request("POST", "/api/v1/admin/discovery/gossip/sync")).json())

    async def trigger_nexus_checkin(self) -> dict[str, Any]:
        """Trigger Nexus check-in via ``POST /api/v1/admin/discovery/nexus/checkin``."""
        return dict((await self._request("POST", "/api/v1/admin/discovery/nexus/checkin")).json())

    async def get_admin_federation_settings(self) -> dict[str, Any]:
        """Read federation settings via ``GET /api/v1/admin/federation/settings``."""
        return dict((await self._request("GET", "/api/v1/admin/federation/settings")).json())

    async def update_admin_federation_settings(
        self,
        *,
        federation_enabled: bool | None = None,
        dm_federation_policy: str | None = None,
        allow_contact_card_dms: bool | None = None,
        default_federation_discoverability: str | None = None,
        allow_nexus_domain_fallback: bool | None = None,
        federation_posture: str | None = None,
    ) -> dict[str, Any]:
        """Update federation settings via ``PATCH /api/v1/admin/federation/settings``."""
        body: dict[str, Any] = {}
        if federation_enabled is not None:
            body["federation_enabled"] = bool(federation_enabled)
        if dm_federation_policy is not None:
            body["dm_federation_policy"] = dm_federation_policy
        if allow_contact_card_dms is not None:
            body["allow_contact_card_dms"] = bool(allow_contact_card_dms)
        if default_federation_discoverability is not None:
            body["default_federation_discoverability"] = default_federation_discoverability
        if allow_nexus_domain_fallback is not None:
            body["allow_nexus_domain_fallback"] = bool(allow_nexus_domain_fallback)
        if federation_posture is not None:
            body["federation_posture"] = federation_posture
        resp = await self._request(
            "PATCH",
            "/api/v1/admin/federation/settings",
            json_body=body,
        )
        return dict(resp.json())

    async def list_constellation_hubs(self) -> list[dict[str, Any]]:
        """List configured Constellation hubs via ``GET /api/v1/admin/constellations``."""
        rows = (await self._request("GET", "/api/v1/admin/constellations")).json()
        return [dict(r) for r in rows]

    async def add_constellation_hub(
        self,
        *,
        nexus_url: str,
        send_telemetry: bool = False,
        list_publicly: bool = False,
        enable_constellation_dms: bool = False,
        bootstrap: bool = True,
        invite_token: str | None = None,
    ) -> dict[str, Any]:
        """Add a Constellation hub via ``POST /api/v1/admin/constellations``."""
        body: dict[str, Any] = {
            "nexus_url": nexus_url,
            "send_telemetry": bool(send_telemetry),
            "list_publicly": bool(list_publicly),
            "enable_constellation_dms": bool(enable_constellation_dms),
            "bootstrap": bool(bootstrap),
        }
        if invite_token and invite_token.strip():
            body["invite_token"] = invite_token.strip()
        resp = await self._request(
            "POST",
            "/api/v1/admin/constellations",
            json_body=body,
        )
        return dict(resp.json())

    async def update_constellation_hub(
        self,
        hub_id: str,
        *,
        send_telemetry: bool | None = None,
        list_publicly: bool | None = None,
        enable_constellation_dms: bool | None = None,
    ) -> dict[str, Any]:
        """Update Constellation hub toggles via ``PATCH /api/v1/admin/constellations/{id}``."""
        body: dict[str, Any] = {}
        if send_telemetry is not None:
            body["send_telemetry"] = bool(send_telemetry)
        if list_publicly is not None:
            body["list_publicly"] = bool(list_publicly)
        if enable_constellation_dms is not None:
            body["enable_constellation_dms"] = bool(enable_constellation_dms)
        resp = await self._request(
            "PATCH",
            f"/api/v1/admin/constellations/{hub_id}",
            json_body=body,
        )
        return dict(resp.json())

    async def delete_constellation_hub(self, hub_id: str) -> None:
        """Delete a Constellation hub via ``DELETE /api/v1/admin/constellations/{id}``."""
        await self._request("DELETE", f"/api/v1/admin/constellations/{hub_id}")

    async def sync_constellation_hubs(self) -> dict[str, Any]:
        """Trigger Constellation sync via ``POST /api/v1/admin/constellations/sync``."""
        return dict((await self._request("POST", "/api/v1/admin/constellations/sync")).json())

    async def get_nexus_mesh_status(self, nexus_url: str) -> dict[str, Any]:
        """Fetch public mesh status from ``GET {nexus_url}/api/v1/nexus/mesh/status``."""
        base = nexus_url.strip().rstrip("/")
        if not (base.startswith("https://") or base.startswith("http://")):
            raise ValueError("nexus_url must be a valid http(s) URL")
        resp = await self._http_client.get(f"{base}/api/v1/nexus/mesh/status")
        resp.raise_for_status()
        return dict(resp.json())

    async def list_admin_federation_peers(self) -> list[dict[str, Any]]:
        """List federation peers (admin) via ``GET /api/v1/admin/federation/peers``."""
        rows = (await self._request("GET", "/api/v1/admin/federation/peers")).json()
        return [dict(r) for r in rows]

    async def add_admin_federation_peer(
        self,
        *,
        domain: str,
        base_url: str | None = None,
        expected_fingerprint_sha384: str | None = None,
        allow_campfires: bool = False,
        allow_text_channels: bool = False,
        allow_stream_broadcast: bool = False,
        max_concurrent_guests: int = 4,
    ) -> dict[str, Any]:
        """Add a federation peer via ``POST /api/v1/admin/federation/peers``."""
        body: dict[str, Any] = {
            "domain": domain,
            "allow_campfires": bool(allow_campfires),
            "allow_text_channels": bool(allow_text_channels),
            "allow_stream_broadcast": bool(allow_stream_broadcast),
            "max_concurrent_guests": max_concurrent_guests,
        }
        if base_url is not None:
            body["base_url"] = base_url
        if expected_fingerprint_sha384 is not None:
            body["expected_fingerprint_sha384"] = expected_fingerprint_sha384
        resp = await self._request("POST", "/api/v1/admin/federation/peers", json_body=body)
        return dict(resp.json())

    async def update_admin_federation_peer(
        self,
        domain: str,
        *,
        allow_campfires: bool | None = None,
        allow_text_channels: bool | None = None,
        allow_stream_broadcast: bool | None = None,
        max_concurrent_guests: int | None = None,
    ) -> dict[str, Any]:
        """Update a federation peer via ``PATCH /api/v1/admin/federation/peers/{domain}``."""
        body: dict[str, Any] = {}
        if allow_campfires is not None:
            body["allow_campfires"] = bool(allow_campfires)
        if allow_text_channels is not None:
            body["allow_text_channels"] = bool(allow_text_channels)
        if allow_stream_broadcast is not None:
            body["allow_stream_broadcast"] = bool(allow_stream_broadcast)
        if max_concurrent_guests is not None:
            body["max_concurrent_guests"] = max_concurrent_guests
        path = f"/api/v1/admin/federation/peers/{quote(domain, safe='')}"
        return dict((await self._request("PATCH", path, json_body=body)).json())

    async def delete_admin_federation_peer(self, domain: str) -> None:
        """Delete a federation peer via ``DELETE /api/v1/admin/federation/peers/{domain}``."""
        await self._request("DELETE", f"/api/v1/admin/federation/peers/{quote(domain, safe='')}")

    async def suspend_admin_federation_peer(self, domain: str) -> dict[str, Any]:
        """Suspend a peer via ``POST /api/v1/admin/federation/peers/{domain}/suspend``."""
        path = f"/api/v1/admin/federation/peers/{quote(domain, safe='')}/suspend"
        return dict((await self._request("POST", path)).json())

    async def unsuspend_admin_federation_peer(self, domain: str) -> dict[str, Any]:
        """Unsuspend a peer via ``POST /api/v1/admin/federation/peers/{domain}/unsuspend``."""
        path = f"/api/v1/admin/federation/peers/{quote(domain, safe='')}/unsuspend"
        return dict((await self._request("POST", path)).json())

    async def list_federation_domain_rules(self) -> list[dict[str, Any]]:
        """List federation domain rules via ``GET /api/v1/admin/federation/domain-rules``."""
        rows = (await self._request("GET", "/api/v1/admin/federation/domain-rules")).json()
        return [dict(r) for r in rows]

    async def upsert_federation_domain_rule(
        self,
        domain: str,
        *,
        rule: str,
        reason: str | None = None,
        expires_in_days: int | None = None,
    ) -> dict[str, Any]:
        """Upsert a domain rule via ``PUT /api/v1/admin/federation/domain-rules/{domain}``."""
        body: dict[str, Any] = {"rule": rule}
        if reason is not None:
            body["reason"] = reason
        if expires_in_days is not None:
            body["expires_in_days"] = int(expires_in_days)
        path = f"/api/v1/admin/federation/domain-rules/{quote(domain, safe='')}"
        return dict((await self._request("PUT", path, json_body=body)).json())

    async def list_federation_spam_signals(self) -> list[dict[str, Any]]:
        """List spam signal aggregates via ``GET /api/v1/admin/federation/spam-signals``."""
        rows = (await self._request("GET", "/api/v1/admin/federation/spam-signals")).json()
        return [dict(r) for r in rows]

    async def report_spam_domain_to_nexus(
        self,
        domain: str,
        *,
        reason: str = "spam",
        details: str = "",
        nexus_url: str | None = None,
    ) -> dict[str, Any]:
        """Proxy an abuse report for ``domain`` to its issuing Nexus hub."""
        body: dict[str, Any] = {"reason": reason, "details": details}
        if nexus_url:
            body["nexus_url"] = nexus_url
        path = (
            f"/api/v1/admin/federation/spam-signals/"
            f"{quote(domain, safe='')}/report-nexus"
        )
        return dict((await self._request("POST", path, json_body=body)).json())

    async def delete_federation_domain_rule(self, domain: str) -> None:
        """Delete a domain rule via ``DELETE /api/v1/admin/federation/domain-rules/{domain}``."""
        path = f"/api/v1/admin/federation/domain-rules/{quote(domain, safe='')}"
        await self._request("DELETE", path)

    async def get_channel_federation_peers(self, channel_id: str) -> dict[str, Any]:
        """Get channel peer allowlist via ``GET /api/v1/admin/channels/{id}/federation-peers``."""
        path = f"/api/v1/admin/channels/{quote(channel_id, safe='')}/federation-peers"
        return dict((await self._request("GET", path)).json())

    async def set_channel_federation_peers(
        self,
        channel_id: str,
        peer_domains: Sequence[str],
    ) -> dict[str, Any]:
        """Set channel peer allowlist via ``PUT /api/v1/admin/channels/{id}/federation-peers``."""
        path = f"/api/v1/admin/channels/{quote(channel_id, safe='')}/federation-peers"
        body = {"peer_domains": [str(d) for d in peer_domains]}
        return dict((await self._request("PUT", path, json_body=body)).json())

    async def ban_federated_guest(self, handle: str) -> dict[str, Any]:
        """Ban a federated guest via ``POST /api/v1/admin/federation/guests/{handle}/ban``."""
        path = f"/api/v1/admin/federation/guests/{quote(handle, safe='')}/ban"
        return dict((await self._request("POST", path)).json())

    async def unban_federated_guest(self, handle: str) -> None:
        """Unban a federated guest via ``DELETE /api/v1/admin/federation/guests/{handle}/ban``."""
        path = f"/api/v1/admin/federation/guests/{quote(handle, safe='')}/ban"
        await self._request("DELETE", path)

    async def list_federation_outbox(self) -> list[dict[str, Any]]:
        """List federation outbox items via ``GET /api/v1/admin/federation/outbox``."""
        rows = (await self._request("GET", "/api/v1/admin/federation/outbox")).json()
        return [dict(r) for r in rows]

    async def retry_federation_outbox(
        self,
        *,
        include_permanent: bool = False,
    ) -> dict[str, Any]:
        """Retry outbox deliveries via ``POST /api/v1/admin/federation/outbox/retry``."""
        params = {"include_permanent": "true"} if include_permanent else None
        resp = await self._request("POST", "/api/v1/admin/federation/outbox/retry", params=params)
        return dict(resp.json())

    # ------------------------------------------------------------------
    # Group 6: Upload-Only Worlds & Jukebox (10 methods)
    # ------------------------------------------------------------------

    async def list_custom_rooms(self) -> list[dict[str, Any]]:
        """List custom rooms via ``GET /api/v1/custom-rooms``."""
        rows = (await self._request("GET", "/api/v1/custom-rooms")).json()
        return [dict(r) for r in rows]

    async def download_custom_room_blob(
        self,
        scene_id: str,
        *,
        max_bytes: int = MAX_CUSTOM_ROOM_BLOB_BYTES,
    ) -> bytes:
        """Download an encrypted room pack via ``GET /api/v1/custom-rooms/{scene_id}/blob``."""
        path = f"/api/v1/custom-rooms/{quote(scene_id, safe='')}/blob"
        resp = await self._request("GET", path, max_response_bytes=max_bytes)
        return resp.content

    async def create_custom_room(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Register a custom room via ``POST /api/v1/admin/custom-rooms``."""
        resp = await self._request("POST", "/api/v1/admin/custom-rooms", json_body=dict(payload))
        return dict(resp.json())

    async def upload_custom_room_blob(self, scene_id: str, blob_bytes: bytes) -> dict[str, Any]:
        """Upload an encrypted room pack via ``POST /api/v1/admin/custom-rooms/{scene_id}/blob``."""
        path = f"/api/v1/admin/custom-rooms/{quote(scene_id, safe='')}/blob"
        resp = await self._request(
            "POST",
            path,
            content=blob_bytes,
            extra_headers={"Content-Type": "application/octet-stream"},
        )
        return dict(resp.json())

    async def delete_custom_room(self, scene_id: str) -> None:
        """Delete a custom room via ``DELETE /api/v1/admin/custom-rooms/{scene_id}``."""
        await self._request("DELETE", f"/api/v1/admin/custom-rooms/{quote(scene_id, safe='')}")

    async def list_jukebox_tracks(
        self,
        *,
        channel_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List jukebox tracks via ``GET /api/v1/jukebox/tracks``."""
        params = {"channel_id": channel_id} if channel_id is not None else None
        rows = (await self._request("GET", "/api/v1/jukebox/tracks", params=params)).json()
        return [dict(r) for r in rows]

    async def download_jukebox_track_blob(
        self,
        track_id: str,
        *,
        max_bytes: int = MAX_JUKEBOX_BLOB_BYTES,
    ) -> bytes:
        """Download an encrypted track blob via ``GET /api/v1/jukebox/tracks/{track_id}/blob``."""
        path = f"/api/v1/jukebox/tracks/{quote(track_id, safe='')}/blob"
        resp = await self._request("GET", path, max_response_bytes=max_bytes)
        return resp.content

    async def create_jukebox_track(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Register a jukebox track via ``POST /api/v1/admin/jukebox/tracks``."""
        resp = await self._request("POST", "/api/v1/admin/jukebox/tracks", json_body=dict(payload))
        return dict(resp.json())

    async def upload_jukebox_track_blob(self, track_id: str, blob_bytes: bytes) -> dict[str, Any]:
        """Upload a track blob via ``POST /api/v1/admin/jukebox/tracks/{track_id}/blob``."""
        path = f"/api/v1/admin/jukebox/tracks/{quote(track_id, safe='')}/blob"
        resp = await self._request(
            "POST",
            path,
            content=blob_bytes,
            extra_headers={"Content-Type": "application/octet-stream"},
        )
        return dict(resp.json())

    async def delete_jukebox_track(self, track_id: str) -> None:
        """Delete a jukebox track via ``DELETE /api/v1/admin/jukebox/tracks/{track_id}``."""
        await self._request("DELETE", f"/api/v1/admin/jukebox/tracks/{quote(track_id, safe='')}")
