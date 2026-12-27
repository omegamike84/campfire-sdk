"""Phase 10 Wave 1 tests: ERR_clear_error, async crypto helpers, and pagination iterators."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

import campfire_sdk
from campfire_sdk import (
    CampfireClient,
    TofuPinStore,
    build_text_envelope,
    crypto,
    derive_password_keys_async,
    derive_recovery_keys_async,
    kem_decapsulate_async,
    kem_encapsulate_async,
    kem_keygen_async,
    sig_keygen_async,
    sig_sign_async,
    sig_verify_async,
)


def _signed_row(
    *,
    msg_id: str,
    channel_id: str,
    author_id: str,
    device_id: str,
    epoch: int,
    cek: bytes,
    sig_priv: bytes,
    body: str,
    created_at: str,
    deleted_at: str | None = None,
) -> dict:
    enc = crypto.encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=msg_id,
        author_id=author_id,
        epoch=epoch,
        plaintext=build_text_envelope(body).to_bytes(),
    )
    sig = crypto.sign_message(sig_priv, enc.aad, enc.nonce, enc.ciphertext)
    return {
        "id": msg_id,
        "channel_id": channel_id,
        "author_id": author_id,
        "sender_device_id": device_id,
        "epoch": epoch,
        "reply_to_id": None,
        "message_type": "default",
        "nonce": crypto.b64_encode(enc.nonce),
        "ciphertext": crypto.b64_encode(enc.ciphertext),
        "sender_sig": crypto.b64_encode(sig),
        "created_at": created_at,
        "edited_at": None,
        "deleted_at": deleted_at,
    }


def _device_row(
    *,
    user_id: str,
    username: str,
    device_id: str,
    sig_pub: bytes,
    sig_priv: bytes,
    kem_pub: bytes,
) -> dict:
    return {
        "user_id": user_id,
        "username": username,
        "device_id": device_id,
        "ik_sig_pub": crypto.b64_encode(sig_pub),
        "dk_kem_pub": crypto.b64_encode(kem_pub),
        "device_self_sig": crypto.b64_encode(
            crypto.sign_device_self_sig(sig_priv, device_id, sig_pub, kem_pub)
        ),
        "fingerprint_sha384": crypto.sig_fingerprint_sha384(sig_pub).hex(),
        "is_bot": False,
        "is_guest": False,
        "home_domain": "fam.test",
    }


def test_err_clear_error_bound_and_called_on_every_pqc_method() -> None:
    backend = crypto.get_pqc_backend()
    fn = backend._lib.ERR_clear_error
    assert fn.argtypes == []
    assert fn.restype is None

    calls = 0
    real_err_clear = fn

    orig_lib = backend._lib

    class _CountingLib:
        def __getattr__(self, name: str):
            if name == "ERR_clear_error":
                def _counted() -> None:
                    nonlocal calls
                    calls += 1
                    real_err_clear()

                return _counted
            return getattr(orig_lib, name)

    backend._lib = _CountingLib()  # type: ignore[assignment]
    try:
        backend._verify_pqc_support()
        assert calls == 1

        kem_pub, kem_priv = backend.mlkem768_keygen()
        assert calls == 2

        derived_kem_pub = backend.mlkem768_public_from_private(kem_priv)
        assert derived_kem_pub == kem_pub
        assert calls == 3

        ct, ss_enc = backend.mlkem768_encapsulate(kem_pub)
        assert calls == 4

        ss_dec = backend.mlkem768_decapsulate(kem_priv, ct)
        assert ss_dec == ss_enc
        assert calls == 5

        sig_pub, sig_priv = backend.mldsa65_keygen()
        assert calls == 6

        derived_sig_pub = backend.mldsa65_public_from_private(sig_priv)
        assert derived_sig_pub == sig_pub
        assert calls == 7

        sig = backend.mldsa65_sign(sig_priv, b"wave1-err-clear")
        assert calls == 8

        assert backend.mldsa65_verify(sig_pub, b"wave1-err-clear", sig) is True
        assert calls == 9

        # Early return in verify should still clear error queue first.
        assert backend.mldsa65_verify(b"short", b"msg", b"short") is False
        assert calls == 10
    finally:
        backend._lib = orig_lib


@pytest.mark.asyncio
async def test_async_crypto_helpers_match_sync_and_export() -> None:
    assert campfire_sdk.kem_keygen_async is kem_keygen_async
    assert campfire_sdk.kem_encapsulate_async is kem_encapsulate_async
    assert campfire_sdk.kem_decapsulate_async is kem_decapsulate_async
    assert campfire_sdk.sig_keygen_async is sig_keygen_async
    assert campfire_sdk.sig_sign_async is sig_sign_async
    assert campfire_sdk.sig_verify_async is sig_verify_async
    assert campfire_sdk.derive_password_keys_async is derive_password_keys_async
    assert campfire_sdk.derive_recovery_keys_async is derive_recovery_keys_async

    kem_kp = await kem_keygen_async()
    ct, ss_async = await kem_encapsulate_async(kem_kp.public_key)
    ss_dec_async = await kem_decapsulate_async(kem_kp.private_key, ct, kem_kp.public_key)
    ss_dec_sync = crypto.kem_decapsulate(kem_kp.private_key, ct, kem_kp.public_key)
    assert ss_async == ss_dec_async == ss_dec_sync

    sig_kp = await sig_keygen_async()
    msg = b"campfire-phase10-wave1-async"
    sig_async = await sig_sign_async(sig_kp.private_key, msg)
    assert await sig_verify_async(sig_kp.public_key, msg, sig_async) is True
    assert crypto.sig_verify(sig_kp.public_key, msg, sig_async) is True
    assert await sig_verify_async(sig_kp.public_key, msg + b"!", sig_async) is False

    salt = b"\x42" * crypto.ARGON2_SALT_LEN
    pw = b"correct-horse-battery-staple"
    rec = b"recovery-phrase-bytes-123456"

    pw_sync = crypto.derive_password_keys(pw, salt)
    pw_async = await derive_password_keys_async(pw, salt)
    assert pw_async == pw_sync

    rec_sync = crypto.derive_recovery_keys(rec, salt)
    rec_async = await derive_recovery_keys_async(rec, salt)
    assert rec_async == rec_sync

    # Concurrent calls run without blocking each other.
    p1, p2 = await asyncio.gather(
        derive_password_keys_async(pw, salt),
        derive_recovery_keys_async(rec, salt),
    )
    assert p1 == pw_sync
    assert p2 == rec_sync


@pytest.mark.asyncio
async def test_iter_messages_pagination_caps_and_cursor_guard() -> None:
    channel_id = "01950000-0000-7000-8000-00000000c101"
    author_id = "01950000-0000-7000-8000-00000000a101"
    device_id = "01950000-0000-7000-8000-00000000d101"
    sig = crypto.sig_keygen()
    kem = crypto.kem_keygen()
    cek = b"\x33" * 32

    rows = [
        _signed_row(
            msg_id=f"01950000-0000-7000-8000-00000000m{idx:03d}",
            channel_id=channel_id,
            author_id=author_id,
            device_id=device_id,
            epoch=1,
            cek=cek,
            sig_priv=sig.private_key,
            body=f"msg-{idx}",
            created_at=f"2026-12-27T12:0{idx}:00Z",
        )
        for idx in (4, 3, 2, 1)
    ]
    deleted_row = _signed_row(
        msg_id="01950000-0000-7000-8000-00000000m099",
        channel_id=channel_id,
        author_id=author_id,
        device_id=device_id,
        epoch=1,
        cek=cek,
        sig_priv=sig.private_key,
        body="deleted",
        created_at="2026-12-27T12:02:30Z",
        deleted_at="2026-12-27T12:02:40Z",
    )

    seen_queries: list[dict[str, str]] = []
    repeat_cursor_mode = False

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/channels/{channel_id}/keys":
            return httpx.Response(
                200,
                json=[
                    _device_row(
                        user_id=author_id,
                        username="alice",
                        device_id=device_id,
                        sig_pub=sig.public_key,
                        sig_priv=sig.private_key,
                        kem_pub=kem.public_key,
                    )
                ],
            )
        if request.url.path == f"/api/v1/channels/{channel_id}/messages":
            q = dict(request.url.params)
            seen_queries.append(q)
            before_id = q.get("before_id")
            if repeat_cursor_mode:
                return httpx.Response(
                    200,
                    json={
                        "messages": [rows[0]],
                        "has_more": True,
                        "next_before_id": "cursor-loop",
                        "next_before_created_at": "2026-12-27T12:04:00Z",
                    },
                )
            if not before_id:
                return httpx.Response(
                    200,
                    json={
                        "messages": [rows[0], rows[1]],
                        "has_more": True,
                        "next_before_id": rows[1]["id"],
                        "next_before_created_at": rows[1]["created_at"],
                    },
                )
            if before_id == rows[1]["id"]:
                # All-deleted middle page must not stop iteration.
                return httpx.Response(
                    200,
                    json={
                        "messages": [deleted_row],
                        "has_more": True,
                        "next_before_id": deleted_row["id"],
                        "next_before_created_at": deleted_row["created_at"],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "messages": [rows[2], rows[3]],
                    "has_more": False,
                    "next_before_id": None,
                    "next_before_created_at": None,
                },
            )
        return httpx.Response(404, json={"detail": "not found"})

    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://fam.test",
        access_token="tok",
        device_id=device_id,
        tofu_store=TofuPinStore(),
        transport=transport,
    ) as client:
        client.set_channel_cek(channel_id, 1, cek)
        collected = [m.envelope.body async for m in client.iter_messages(channel_id, page_size=2)]
        assert collected == ["msg-4", "msg-3", "msg-2", "msg-1"]
        assert len(seen_queries) == 3

        seen_queries.clear()
        capped = [
            m.envelope.body
            async for m in client.iter_messages(channel_id, page_size=2, max_messages=3)
        ]
        assert capped == ["msg-4", "msg-3", "msg-2"]
        assert seen_queries[-1]["limit"] == "1"

        seen_queries.clear()
        empty = [m async for m in client.iter_messages(channel_id, max_messages=0)]
        assert empty == []
        assert seen_queries == []

        repeat_cursor_mode = True
        seen_queries.clear()
        looped = [m.envelope.body async for m in client.iter_messages(channel_id, page_size=1)]
        assert looped == ["msg-4", "msg-4"]
        assert len(seen_queries) == 2


@pytest.mark.asyncio
async def test_iter_users_pagination_caps_and_cursor_guard() -> None:
    def _user(idx: int) -> dict:
        return {
            "id": f"01950000-0000-7000-8000-00000000u{idx:03d}",
            "username": f"user{idx}",
            "handle": f"@user{idx}@fam.test",
            "display_name": f"User {idx}",
            "has_avatar": False,
            "avatar_sha256": None,
            "presence": "online",
            "is_bot": False,
            "is_guest": False,
        }

    users = [_user(i) for i in (1, 2, 3, 4)]
    seen_queries: list[dict[str, str]] = []
    loop_mode = False

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/users":
            q = dict(request.url.params)
            seen_queries.append(q)
            if loop_mode:
                return httpx.Response(
                    200,
                    json={"items": [users[0]], "has_more": True, "next_cursor": "stuck"},
                )
            after_id = q.get("after_id")
            if not after_id:
                return httpx.Response(
                    200,
                    json={
                        "items": users[:2],
                        "has_more": True,
                        "next_cursor": users[1]["id"],
                    },
                )
            return httpx.Response(
                200,
                json={"items": users[2:], "has_more": False, "next_cursor": None},
            )
        return httpx.Response(404, content=json.dumps({"detail": "not found"}))

    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://fam.test",
        access_token="tok",
        transport=transport,
    ) as client:
        all_users = [u.username async for u in client.iter_users(page_size=2)]
        assert all_users == ["user1", "user2", "user3", "user4"]
        assert len(seen_queries) == 2

        seen_queries.clear()
        capped = [u.username async for u in client.iter_users(page_size=2, max_users=3)]
        assert capped == ["user1", "user2", "user3"]
        assert seen_queries[-1]["limit"] == "1"

        seen_queries.clear()
        assert [u async for u in client.iter_users(max_users=0)] == []
        assert seen_queries == []

        loop_mode = True
        seen_queries.clear()
        looped = [u.username async for u in client.iter_users(page_size=1)]
        assert looped == ["user1", "user1"]
        assert len(seen_queries) == 2
