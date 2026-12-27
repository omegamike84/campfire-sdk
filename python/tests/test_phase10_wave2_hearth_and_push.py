"""Phase 10 Wave 2 tests: Hearth rituals, spark note E2EE, and push subscriptions."""

from __future__ import annotations

import base64
import json
import os
from typing import Any

import httpx
import pytest

import campfire_sdk
from campfire_sdk import (
    SPARK_NOTE_AAD_PREFIX,
    SPARK_SIG_DOMAIN,
    CampfireClient,
    EncryptedSparkNote,
    HearthSpark,
    HearthStatus,
    LitChannel,
    NotificationPreferences,
    PushSubscription,
    build_spark_note_aad,
    crypto,
    decrypt_spark_note,
    encrypt_spark_note,
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def test_exports_and_constants() -> None:
    assert SPARK_NOTE_AAD_PREFIX == b"campfire-spark-note-v1|"
    assert SPARK_SIG_DOMAIN == b"campfire-spark-sig-v1|"
    assert crypto.SPARK_NOTE_AAD_PREFIX == SPARK_NOTE_AAD_PREFIX
    assert crypto.SPARK_SIG_DOMAIN == SPARK_SIG_DOMAIN
    for name in (
        "SPARK_NOTE_AAD_PREFIX",
        "SPARK_SIG_DOMAIN",
        "EncryptedSparkNote",
        "build_spark_note_aad",
        "encrypt_spark_note",
        "decrypt_spark_note",
        "HearthSpark",
        "LitChannel",
        "HearthStatus",
        "NotificationPreferences",
        "PushSubscription",
        "VALID_PUSH_TRANSPORTS",
    ):
        assert hasattr(campfire_sdk, name)


def test_build_spark_note_aad_canonical_and_validation() -> None:
    ch = "11111111-1111-4111-8111-111111111111"
    sid = "22222222-2222-4222-8222-222222222222"
    uid = "33333333-3333-4333-8333-333333333333"
    aad = build_spark_note_aad(ch.upper(), sid.upper(), uid.upper(), 7)
    assert aad == f"campfire-spark-note-v1|{ch}|{sid}|{uid}|7".encode()

    with pytest.raises(ValueError, match="epoch"):
        build_spark_note_aad(ch, sid, uid, 0)
    with pytest.raises(ValueError, match="epoch"):
        build_spark_note_aad(ch, sid, uid, -3)
    with pytest.raises(ValueError, match="epoch"):
        build_spark_note_aad(ch, sid, uid, True)  # type: ignore[arg-type]

    for bad in ("", "abc|def"):
        with pytest.raises(ValueError):
            build_spark_note_aad(bad, sid, uid, 1)
        with pytest.raises(ValueError):
            build_spark_note_aad(ch, bad, uid, 1)
        with pytest.raises(ValueError):
            build_spark_note_aad(ch, sid, bad, 1)


def test_spark_note_roundtrip_and_wire_contract() -> None:
    sig_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    nonce = bytes(range(12))
    ch = "11111111-1111-4111-8111-111111111111"
    sid = "22222222-2222-4222-8222-222222222222"
    uid = "33333333-3333-4333-8333-333333333333"
    note = "Down to hang by the fire in ~20m 🔥☕"

    enc = encrypt_spark_note(
        cek=cek,
        channel_id=ch.upper(),
        spark_id=sid.upper(),
        user_id=uid.upper(),
        epoch=3,
        note_text=note,
        sender_ik_sig_priv=sig_kp.private_key,
        nonce=nonce,
    )
    assert isinstance(enc, EncryptedSparkNote)
    assert enc.nonce == nonce
    assert enc.aad == f"campfire-spark-note-v1|{ch}|{sid}|{uid}|3".encode()
    assert len(enc.sender_sig) == crypto.HYBRID_SIG_LEN

    # Verify wire contract directly against primitive helpers
    k_obj = crypto.derive_object_key(cek, nonce, sid)
    raw_pt = crypto.aead_decrypt(k_obj, nonce, enc.ciphertext, enc.aad)
    expected_pt = json.dumps(
        {"v": 1, "note": note}, separators=(",", ":"), ensure_ascii=False
    ).encode()
    assert raw_pt == expected_pt
    assert crypto.sig_verify(
        sig_kp.public_key,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        enc.sender_sig,
        domain_prefix=SPARK_SIG_DOMAIN,
    )

    # Decrypt succeeds with lowercase or uppercase UUIDs
    dec = decrypt_spark_note(
        cek=cek,
        channel_id=ch,
        spark_id=sid.upper(),
        user_id=uid,
        epoch=3,
        nonce=enc.nonce,
        ciphertext=enc.ciphertext,
        sender_sig=enc.sender_sig,
        sender_ik_sig_pub=sig_kp.public_key,
    )
    assert dec == note

    # Empty note text also round-trips
    enc_empty = encrypt_spark_note(
        cek=cek,
        channel_id=ch,
        spark_id=sid,
        user_id=uid,
        epoch=1,
        note_text="",
        sender_ik_sig_priv=sig_kp.private_key,
    )
    assert (
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=1,
            nonce=enc_empty.nonce,
            ciphertext=enc_empty.ciphertext,
            sender_sig=enc_empty.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )
        == ""
    )


def test_spark_note_verify_before_decrypt_and_tamper_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sig_kp = crypto.sig_keygen()
    other_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    ch = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    sid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    uid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

    enc = encrypt_spark_note(
        cek=cek,
        channel_id=ch,
        spark_id=sid,
        user_id=uid,
        epoch=2,
        note_text="tea is on",
        sender_ik_sig_priv=sig_kp.private_key,
    )

    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("aead_decrypt must not run before signature verification passes")

    monkeypatch.setattr(crypto, "aead_decrypt", _forbid)

    bad_sig = bytearray(enc.sender_sig)
    bad_sig[-1] ^= 0x01
    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=bytes(bad_sig),
            sender_ik_sig_pub=sig_kp.public_key,
        )

    bad_ct = bytearray(enc.ciphertext)
    bad_ct[0] ^= 0x80
    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=bytes(bad_ct),
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=other_kp.public_key,
        )

    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=3,  # wrong epoch
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Restore real aead_decrypt and verify wrong CEK + invalid payload schema fail closed
    monkeypatch.undo()

    with pytest.raises(crypto.DecryptionError):
        decrypt_spark_note(
            cek=os.urandom(32),
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Re-sign malformed JSON schema {"v": 2, "note": "hi"} and confirm rejection
    aad = build_spark_note_aad(ch, sid, uid, 2)
    k_obj = crypto.derive_object_key(cek, enc.nonce, sid)
    bad_pt_ct = crypto.aead_encrypt(k_obj, enc.nonce, b'{"v":2,"note":"hi"}', aad)
    bad_pt_sig = crypto.sig_sign(
        sig_kp.private_key, aad + b"|" + enc.nonce + bad_pt_ct, domain_prefix=SPARK_SIG_DOMAIN
    )
    with pytest.raises(crypto.DecryptionError, match="v=1"):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=bad_pt_ct,
            sender_sig=bad_pt_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Invalid length checks
    with pytest.raises(crypto.DecryptionError):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=b"short",
            ciphertext=enc.ciphertext,
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )
    with pytest.raises(crypto.DecryptionError):
        decrypt_spark_note(
            cek=cek,
            channel_id=ch,
            spark_id=sid,
            user_id=uid,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=b"tiny",
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )


@pytest.mark.asyncio
async def test_hearth_and_push_rest_methods() -> None:
    seen: list[tuple[str, str, dict[str, Any] | None]] = []
    ch_id = "11111111-1111-4111-8111-111111111111"
    spark_id = "22222222-2222-4222-8222-222222222222"
    user_id = "33333333-3333-4333-8333-333333333333"
    dev_id = "44444444-4444-4444-8444-444444444444"
    sub_id = "sub/with spaces"

    spark_row = {
        "spark_id": spark_id,
        "user_id": user_id,
        "channel_id": ch_id,
        "sender_device_id": dev_id,
        "epoch": 4,
        "note_nonce": _b64(b"\x01" * 12),
        "note_ciphertext": _b64(b"\x02" * 24),
        "sender_sig": _b64(b"\x03" * 32),
        "expires_at": "2026-12-27T20:20:00Z",
        "created_at": "2026-12-27T20:00:00Z",
    }
    prefs_row = {
        "push_enabled": True,
        "sparks_enabled": True,
        "campfire_lit_enabled": False,
        "quiet_hours_start": "22:00",
        "quiet_hours_end": "07:30",
        "timezone": "America/New_York",
        "updated_at": "2026-12-27T20:00:00Z",
    }
    sub_row = {
        "subscription_id": sub_id,
        "endpoint": "https://push.example/wp/abc",
        "transport": "webpush",
        "device_id": dev_id,
        "created_at": "2026-12-27T20:00:00Z",
        "last_used_at": None,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen.append((request.method, request.url.raw_path.decode("ascii"), body))
        path = request.url.path

        if request.method == "GET" and path == "/api/v1/hearth/status":
            return httpx.Response(
                200,
                json={
                    "sparks": [spark_row],
                    "lit_channels": [
                        {
                            "channel_id": ch_id,
                            "spark_count": 2,
                            "participant_count": 3,
                            "is_lit": True,
                            "ember_warmth": 0.85,
                            "lit_since": "2026-12-27T19:50:00Z",
                        }
                    ],
                    "lit_threshold": 2,
                    "my_spark": spark_row,
                },
            )
        if request.method == "POST" and path == "/api/v1/hearth/sparks":
            return httpx.Response(201, json=spark_row)
        if request.method == "DELETE" and path == "/api/v1/hearth/sparks/me":
            return httpx.Response(204)
        if request.method == "GET" and path == "/api/v1/push/vapid-public-key":
            return httpx.Response(200, json={"vapid_public_key": "BEl62iUYgUivxIkv69yViEuiBI"})
        if request.method == "GET" and path == "/api/v1/notifications/preferences":
            return httpx.Response(200, json=prefs_row)
        if request.method == "PATCH" and path == "/api/v1/notifications/preferences":
            return httpx.Response(200, json={**prefs_row, **(body or {})})
        if request.method == "GET" and path == "/api/v1/push/subscriptions":
            return httpx.Response(200, json=[sub_row])
        if request.method == "POST" and path == "/api/v1/push/subscriptions":
            return httpx.Response(201, json={**sub_row, **(body or {})})
        if request.method == "DELETE" and path.startswith("/api/v1/push/subscriptions/"):
            return httpx.Response(204)
        return httpx.Response(404, json={"detail": f"unhandled {request.method} {path}"})

    async with CampfireClient(
        "https://fam.example",
        access_token="jwt-token",
        device_id=dev_id,
    ) as client:
        client._http = httpx.AsyncClient(
            base_url="https://fam.example",
            transport=httpx.MockTransport(handler),
        )

        status = await client.get_hearth_status()
        assert isinstance(status, HearthStatus)
        assert status.lit_threshold == 2
        assert status.my_spark == HearthSpark.from_dict(spark_row)
        assert status.lit_channels == (
            LitChannel(
                channel_id=ch_id,
                spark_count=2,
                participant_count=3,
                is_lit=True,
                ember_warmth=0.85,
                lit_since="2026-12-27T19:50:00Z",
            ),
        )

        spark = await client.light_spark(
            ch_id,
            ttl_minutes=30,
            spark_id=spark_id,
            epoch=4,
            note_nonce=_b64(b"\x01" * 12),
            note_ciphertext=_b64(b"\x02" * 24),
            sender_sig=_b64(b"\x03" * 32),
        )
        assert spark.spark_id == spark_id
        assert seen[-1] == (
            "POST",
            "/api/v1/hearth/sparks",
            {
                "channel_id": ch_id,
                "ttl_minutes": 30,
                "spark_id": spark_id,
                "epoch": 4,
                "note_nonce": _b64(b"\x01" * 12),
                "note_ciphertext": _b64(b"\x02" * 24),
                "sender_sig": _b64(b"\x03" * 32),
                "sender_device_id": dev_id,
            },
        )

        await client.light_spark(ch_id)
        assert seen[-1] == (
            "POST",
            "/api/v1/hearth/sparks",
            {"channel_id": ch_id, "ttl_minutes": 20},
        )

        with pytest.raises(ValueError, match="together"):
            await client.light_spark(ch_id, note_nonce=_b64(b"\x01" * 12))
        with pytest.raises(ValueError, match="spark_id"):
            await client.light_spark(
                ch_id,
                epoch=1,
                note_nonce="a",
                note_ciphertext="b",
                sender_sig="c",
            )
        with pytest.raises(ValueError, match="epoch"):
            await client.light_spark(
                ch_id,
                spark_id=spark_id,
                note_nonce="a",
                note_ciphertext="b",
                sender_sig="c",
            )

        await client.extinguish_spark()
        assert seen[-1] == ("DELETE", "/api/v1/hearth/sparks/me", None)

        vapid = await client.get_vapid_public_key()
        assert vapid == "BEl62iUYgUivxIkv69yViEuiBI"

        prefs = await client.get_notification_preferences()
        assert isinstance(prefs, NotificationPreferences)
        assert prefs.push_enabled is True
        assert prefs.campfire_lit_enabled is False

        updated = await client.update_notification_preferences(
            campfire_lit_enabled=True,
            quiet_hours_start=None,
        )
        assert updated.campfire_lit_enabled is True
        assert updated.quiet_hours_start is None
        assert seen[-1] == (
            "PATCH",
            "/api/v1/notifications/preferences",
            {"campfire_lit_enabled": True, "quiet_hours_start": None},
        )

        subs = await client.list_push_subscriptions()
        assert subs == [PushSubscription.from_dict(sub_row)]

        wp = await client.register_push_subscription(
            "https://push.example/wp/abc",
            transport="webpush",
            p256dh="p256dh-key",
            auth="auth-secret",
        )
        assert wp.transport == "webpush"
        assert seen[-1] == (
            "POST",
            "/api/v1/push/subscriptions",
            {
                "endpoint": "https://push.example/wp/abc",
                "transport": "webpush",
                "p256dh": "p256dh-key",
                "auth": "auth-secret",
                "device_id": dev_id,
            },
        )

        up = await client.register_push_subscription(
            "https://ntfy.example/up/xyz",
            transport="unifiedpush",
        )
        assert up.transport == "unifiedpush"
        assert seen[-1] == (
            "POST",
            "/api/v1/push/subscriptions",
            {
                "endpoint": "https://ntfy.example/up/xyz",
                "transport": "unifiedpush",
                "device_id": dev_id,
            },
        )

        with pytest.raises(ValueError, match="p256dh"):
            await client.register_push_subscription("https://push.example/wp/missing")
        with pytest.raises(ValueError, match="transport"):
            await client.register_push_subscription(
                "https://push.example/x", transport="fcm"  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError, match="endpoint"):
            await client.register_push_subscription("   ")

        await client.delete_push_subscription(sub_id)
        assert seen[-1] == ("DELETE", "/api/v1/push/subscriptions/sub%2Fwith%20spaces", None)
