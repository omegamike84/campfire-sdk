"""Phase 10 Wave 3 tests: Async Hearth Traces E2EE, Ember Warmth, and REST parity."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

import campfire_sdk
from campfire_sdk import (
    TRACE_AUDIO_MAX_DURATION_MS,
    TRACE_BLOB_AAD_PREFIX,
    TRACE_META_AAD_PREFIX,
    TRACE_META_MAX_CIPHERTEXT_LEN,
    TRACE_META_MIN_CIPHERTEXT_LEN,
    TRACE_SIG_DOMAIN,
    VALID_TRACE_KINDS,
    CampfireClient,
    CampfireClientError,
    ChannelTracesResponse,
    EncryptedTrace,
    HearthTrace,
    build_trace_blob_aad,
    build_trace_meta_aad,
    crypto,
    decrypt_trace_blob,
    decrypt_trace_meta,
    encrypt_trace,
)

CH_ID = "11111111-1111-4111-8111-111111111111"
TRACE_ID = "22222222-2222-4222-8222-222222222222"
SURFACE_ID = "campfire-table-north"
AUTHOR_ID = "33333333-3333-4333-8333-333333333333"
DEVICE_ID = "44444444-4444-4444-8444-444444444444"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def test_exports_and_constants() -> None:
    assert TRACE_META_AAD_PREFIX == b"campfire-trace-meta-v1|"
    assert TRACE_BLOB_AAD_PREFIX == b"campfire-trace-blob-v1|"
    assert TRACE_SIG_DOMAIN == b"campfire-trace-sig-v1|"
    assert TRACE_META_MIN_CIPHERTEXT_LEN == 16
    assert TRACE_META_MAX_CIPHERTEXT_LEN == 4096
    assert TRACE_AUDIO_MAX_DURATION_MS == 15000
    assert frozenset({"pin_note", "pin_image", "audio_postcard"}) == VALID_TRACE_KINDS
    assert crypto.TRACE_META_AAD_PREFIX == TRACE_META_AAD_PREFIX
    assert crypto.TRACE_BLOB_AAD_PREFIX == TRACE_BLOB_AAD_PREFIX
    assert crypto.TRACE_SIG_DOMAIN == TRACE_SIG_DOMAIN
    for name in (
        "TRACE_META_AAD_PREFIX",
        "TRACE_BLOB_AAD_PREFIX",
        "TRACE_SIG_DOMAIN",
        "TRACE_META_MIN_CIPHERTEXT_LEN",
        "TRACE_META_MAX_CIPHERTEXT_LEN",
        "TRACE_AUDIO_MAX_DURATION_MS",
        "EncryptedTrace",
        "build_trace_meta_aad",
        "build_trace_blob_aad",
        "encrypt_trace",
        "decrypt_trace_meta",
        "decrypt_trace_blob",
        "VALID_TRACE_KINDS",
        "TraceKind",
        "HearthTrace",
        "ChannelTracesResponse",
    ):
        assert hasattr(campfire_sdk, name)


def test_trace_aad_builders_canonical_and_validation() -> None:
    meta_aad = build_trace_meta_aad(
        CH_ID.upper(), TRACE_ID.upper(), "CAMPFIRE-Table-North", AUTHOR_ID.upper(), 5
    )
    assert meta_aad == (
        f"campfire-trace-meta-v1|{CH_ID}|{TRACE_ID}|CAMPFIRE-Table-North|{AUTHOR_ID}|5".encode()
    )

    blob_aad = build_trace_blob_aad(CH_ID.upper(), TRACE_ID.upper(), "CAMPFIRE-Table-North")
    assert blob_aad == f"campfire-trace-blob-v1|{CH_ID}|{TRACE_ID}|CAMPFIRE-Table-North".encode()

    for bad_epoch in (0, -1, True, False, "1"):
        with pytest.raises(ValueError, match="epoch"):
            build_trace_meta_aad(CH_ID, TRACE_ID, SURFACE_ID, AUTHOR_ID, bad_epoch)  # type: ignore[arg-type]

    for bad in ("", "abc|def"):
        with pytest.raises(ValueError):
            build_trace_meta_aad(bad, TRACE_ID, SURFACE_ID, AUTHOR_ID, 1)
        with pytest.raises(ValueError):
            build_trace_meta_aad(CH_ID, bad, SURFACE_ID, AUTHOR_ID, 1)
        with pytest.raises(ValueError):
            build_trace_meta_aad(CH_ID, TRACE_ID, bad, AUTHOR_ID, 1)
        with pytest.raises(ValueError):
            build_trace_meta_aad(CH_ID, TRACE_ID, SURFACE_ID, bad, 1)
        with pytest.raises(ValueError):
            build_trace_blob_aad(bad, TRACE_ID, SURFACE_ID)
        with pytest.raises(ValueError):
            build_trace_blob_aad(CH_ID, bad, SURFACE_ID)
        with pytest.raises(ValueError):
            build_trace_blob_aad(CH_ID, TRACE_ID, bad)


def test_pin_note_roundtrip_and_wire_contract() -> None:
    sig_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    meta_nonce = bytes(range(12))
    meta = {"v": 1, "kind": "pin_note", "text": "Saved a seat by the log!", "x": 0.42, "y": 0.71}

    enc = encrypt_trace(
        cek=cek,
        channel_id=CH_ID.upper(),
        trace_id=TRACE_ID.upper(),
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID.upper(),
        epoch=3,
        meta=meta,
        sender_ik_sig_priv=sig_kp.private_key,
        meta_nonce=meta_nonce,
    )
    assert isinstance(enc, EncryptedTrace)
    assert enc.meta_nonce == meta_nonce
    assert enc.expected_blob_bytes == 0
    assert enc.blob_nonce is None
    assert enc.blob_ciphertext is None
    assert enc.blob_aad is None
    assert enc.fek is None
    assert enc.blob_sha384 is None
    assert 16 <= len(enc.meta_ciphertext) <= 4096
    assert len(enc.sender_sig) == crypto.HYBRID_SIG_LEN

    # Verify raw wire contract directly
    meta_key = crypto.derive_object_key(cek, meta_nonce, TRACE_ID)
    raw_pt = crypto.aead_decrypt(meta_key, meta_nonce, enc.meta_ciphertext, enc.meta_aad)
    assert json.loads(raw_pt.decode("utf-8")) == meta
    sig_input = enc.meta_aad + b"|" + enc.meta_nonce + enc.meta_ciphertext + b"|0"
    assert crypto.sig_verify(
        sig_kp.public_key, sig_input, enc.sender_sig, domain_prefix=TRACE_SIG_DOMAIN
    )

    dec = decrypt_trace_meta(
        cek=cek,
        channel_id=CH_ID,
        trace_id=TRACE_ID.upper(),
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=3,
        meta_nonce=enc.meta_nonce,
        meta_ciphertext=enc.meta_ciphertext,
        sender_sig=enc.sender_sig,
        expected_blob_bytes=0,
        sender_ik_sig_pub=sig_kp.public_key,
    )
    assert dec == meta


@pytest.mark.parametrize(
    ("trace_kind", "media_bytes", "extra_meta"),
    [
        ("pin_image", b"\x89PNG\r\n\x1a\n" + os.urandom(256), {"mime": "image/png", "w": 64}),
        (
            "audio_postcard",
            b"OggS" + os.urandom(512),
            {"mime": "audio/ogg", "duration_ms": 4200},
        ),
        (
            "audio_postcard",
            b"OggS" + os.urandom(64),
            {"mime": "audio/ogg", "duration_ms": 15000},
        ),
    ],
)
def test_media_trace_roundtrip_pin_image_and_audio_postcard(
    trace_kind: str, media_bytes: bytes, extra_meta: dict[str, Any]
) -> None:
    sig_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    meta = {"v": 1, "kind": trace_kind, **extra_meta}

    enc = encrypt_trace(
        cek=cek,
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=2,
        meta=meta,
        raw_media=media_bytes,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    assert enc.blob_nonce is not None and len(enc.blob_nonce) == 12
    assert enc.blob_ciphertext is not None
    assert enc.expected_blob_bytes == len(enc.blob_ciphertext)
    assert enc.expected_blob_bytes == len(media_bytes) + 16
    assert enc.fek is not None and len(enc.fek) == 32
    assert enc.blob_sha384 == hashlib.sha384(media_bytes).hexdigest()
    assert enc.blob_aad == build_trace_blob_aad(CH_ID, TRACE_ID, SURFACE_ID)

    dec_meta = decrypt_trace_meta(
        cek=cek,
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=2,
        meta_nonce=enc.meta_nonce,
        meta_ciphertext=enc.meta_ciphertext,
        sender_sig=enc.sender_sig,
        expected_blob_bytes=enc.expected_blob_bytes,
        sender_ik_sig_pub=sig_kp.public_key,
    )
    assert dec_meta["kind"] == trace_kind
    assert dec_meta["blob_bytes"] == enc.expected_blob_bytes
    assert dec_meta["blob_sha384"] == enc.blob_sha384

    dec_media = decrypt_trace_blob(
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        fek=_b64d(dec_meta["fek_b64"]),
        blob_nonce=_b64d(dec_meta["blob_nonce_b64"]),
        blob_ciphertext=enc.blob_ciphertext,
        expected_sha384=dec_meta["blob_sha384"],
        expected_blob_bytes=enc.expected_blob_bytes,
        duration_ms=dec_meta.get("duration_ms"),
    )
    assert dec_media == media_bytes


def test_verify_before_decrypt_and_tamper_rejections(monkeypatch: pytest.MonkeyPatch) -> None:
    sig_kp = crypto.sig_keygen()
    other_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    raw_media = b"OggS-audio-postcard-bytes"
    enc = encrypt_trace(
        cek=cek,
        channel_id=CH_ID,
        trace_id=TRACE_ID,
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=4,
        meta={"v": 1, "kind": "audio_postcard", "duration_ms": 3000},
        raw_media=raw_media,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    assert enc.blob_ciphertext is not None
    assert enc.blob_nonce is not None
    assert enc.fek is not None
    assert enc.blob_sha384 is not None

    # Ensure aead_decrypt is NOT called when sender_sig fails (strict verify-before-decrypt)
    decrypt_called = False
    orig_decrypt = crypto.aead_decrypt

    def spy_decrypt(*args: Any, **kwargs: Any) -> bytes:
        nonlocal decrypt_called
        decrypt_called = True
        return orig_decrypt(*args, **kwargs)

    monkeypatch.setattr(crypto, "aead_decrypt", spy_decrypt)

    bad_sig = bytearray(enc.sender_sig)
    bad_sig[-1] ^= 0x01
    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=4,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=bytes(bad_sig),
            expected_blob_bytes=enc.expected_blob_bytes,
            sender_ik_sig_pub=sig_kp.public_key,
        )
    assert not decrypt_called

    # Wrong expected_blob_bytes, wrong pubkey, wrong context fields
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=4,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=enc.expected_blob_bytes + 1,
            sender_ik_sig_pub=sig_kp.public_key,
        )
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=4,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=enc.expected_blob_bytes,
            sender_ik_sig_pub=other_kp.public_key,
        )
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id="other-surface",
            author_id=AUTHOR_ID,
            epoch=4,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=enc.expected_blob_bytes,
            sender_ik_sig_pub=sig_kp.public_key,
        )
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=5,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=enc.expected_blob_bytes,
            sender_ik_sig_pub=sig_kp.public_key,
        )
    assert not decrypt_called

    # Restore spy for remaining tests
    monkeypatch.setattr(crypto, "aead_decrypt", orig_decrypt)

    # Wrong CEK fails GCM auth after signature passes
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_meta(
            cek=os.urandom(32),
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=4,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=enc.meta_ciphertext,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=enc.expected_blob_bytes,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Ciphertext length bounds 16..4096
    with pytest.raises(ValueError, match="4096"):
        encrypt_trace(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=1,
            meta={"v": 1, "kind": "pin_note", "text": "x" * 4100},
            sender_ik_sig_priv=sig_kp.private_key,
        )
    with pytest.raises(crypto.DecryptionError, match="16..4096"):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=1,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=b"short",
            sender_sig=enc.sender_sig,
            expected_blob_bytes=0,
            sender_ik_sig_pub=sig_kp.public_key,
        )
    with pytest.raises(crypto.DecryptionError, match="16..4096"):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=1,
            meta_nonce=enc.meta_nonce,
            meta_ciphertext=b"x" * 4097,
            sender_sig=enc.sender_sig,
            expected_blob_bytes=0,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Audio duration checks (encrypt, decrypt_meta, decrypt_blob)
    for bad_dur in (15001, -1, True, 12.5):
        with pytest.raises(ValueError, match="duration_ms"):
            encrypt_trace(
                cek=cek,
                channel_id=CH_ID,
                trace_id=TRACE_ID,
                surface_id=SURFACE_ID,
                author_id=AUTHOR_ID,
                epoch=1,
                meta={"v": 1, "kind": "audio_postcard", "duration_ms": bad_dur},
                sender_ik_sig_priv=sig_kp.private_key,
            )
        with pytest.raises(crypto.DecryptionError, match="duration_ms"):
            decrypt_trace_blob(
                channel_id=CH_ID,
                trace_id=TRACE_ID,
                surface_id=SURFACE_ID,
                fek=enc.fek,
                blob_nonce=enc.blob_nonce,
                blob_ciphertext=enc.blob_ciphertext,
                expected_sha384=enc.blob_sha384,
                duration_ms=bad_dur,  # type: ignore[arg-type]
            )

    # Crafted signed meta with duration_ms=15001 must still fail decrypt_trace_meta
    bad_nonce = os.urandom(12)
    bad_meta_aad = build_trace_meta_aad(CH_ID, TRACE_ID, SURFACE_ID, AUTHOR_ID, 1)
    bad_meta_key = crypto.derive_object_key(cek, bad_nonce, TRACE_ID)
    bad_meta_ct = crypto.aead_encrypt(
        bad_meta_key,
        bad_nonce,
        json.dumps({"v": 1, "kind": "audio_postcard", "duration_ms": 15001}).encode(),
        bad_meta_aad,
    )
    bad_meta_sig = crypto.sig_sign(
        sig_kp.private_key,
        bad_meta_aad + b"|" + bad_nonce + bad_meta_ct + b"|0",
        domain_prefix=TRACE_SIG_DOMAIN,
    )
    with pytest.raises(crypto.DecryptionError, match="duration_ms"):
        decrypt_trace_meta(
            cek=cek,
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            author_id=AUTHOR_ID,
            epoch=1,
            meta_nonce=bad_nonce,
            meta_ciphertext=bad_meta_ct,
            sender_sig=bad_meta_sig,
            expected_blob_bytes=0,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Blob tamper & SHA-384 rejections
    bad_blob = bytearray(enc.blob_ciphertext)
    bad_blob[0] ^= 0xFF
    with pytest.raises(crypto.DecryptionError):
        decrypt_trace_blob(
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            fek=enc.fek,
            blob_nonce=enc.blob_nonce,
            blob_ciphertext=bytes(bad_blob),
            expected_sha384=enc.blob_sha384,
        )
    with pytest.raises(crypto.DecryptionError, match="SHA-384"):
        decrypt_trace_blob(
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            fek=enc.fek,
            blob_nonce=enc.blob_nonce,
            blob_ciphertext=enc.blob_ciphertext,
            expected_sha384="0" * 96,
        )
    with pytest.raises(crypto.DecryptionError, match="96 hex"):
        decrypt_trace_blob(
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            fek=enc.fek,
            blob_nonce=enc.blob_nonce,
            blob_ciphertext=enc.blob_ciphertext,
            expected_sha384="not-hex",
        )
    with pytest.raises(crypto.DecryptionError, match="expected_blob_bytes"):
        decrypt_trace_blob(
            channel_id=CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            fek=enc.fek,
            blob_nonce=enc.blob_nonce,
            blob_ciphertext=enc.blob_ciphertext,
            expected_sha384=enc.blob_sha384,
            expected_blob_bytes=enc.expected_blob_bytes + 4,
        )


async def test_trace_rest_endpoints_and_validation() -> None:
    seen: list[tuple[str, str, dict[str, str], bytes]] = []
    blob_bytes = b"\x01\x02\x03encrypted-trace-blob"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (
                request.method,
                request.url.path,
                {k.lower(): v for k, v in request.headers.items()},
                request.content,
            )
        )
        if request.method == "GET" and request.url.path == f"/api/v1/channels/{CH_ID}/traces":
            return httpx.Response(
                200,
                json={
                    "channel_id": CH_ID,
                    "ember_warmth": 0.72,
                    "ember_tier": "warm",
                    "traces": [
                        {
                            "id": TRACE_ID,
                            "channel_id": CH_ID,
                            "surface_id": SURFACE_ID,
                            "author_id": AUTHOR_ID,
                            "trace_kind": "audio_postcard",
                            "epoch": 2,
                            "sender_device_id": DEVICE_ID,
                            "ttl_hours": 48,
                            "meta_nonce": "AA==",
                            "meta_ciphertext": "BB==",
                            "sender_sig": "CC==",
                            "expected_blob_bytes": len(blob_bytes),
                            "blob_uploaded": True,
                            "expires_at": "2026-12-29T20:00:00Z",
                            "created_at": "2026-12-27T20:00:00Z",
                        }
                    ],
                },
            )
        if request.method == "POST" and request.url.path == f"/api/v1/channels/{CH_ID}/traces":
            body = json.loads(request.content.decode("utf-8"))
            assert body == {
                "id": TRACE_ID,
                "surface_id": SURFACE_ID,
                "trace_kind": "audio_postcard",
                "epoch": 2,
                "sender_device_id": DEVICE_ID,
                "ttl_hours": 48,
                "meta_nonce": "AA==",
                "meta_ciphertext": "BB==",
                "sender_sig": "CC==",
                "expected_blob_bytes": len(blob_bytes),
            }
            return httpx.Response(
                201,
                json={
                    **body,
                    "channel_id": CH_ID,
                    "author_id": AUTHOR_ID,
                    "blob_uploaded": False,
                    "expires_at": "2026-12-29T20:00:00Z",
                    "created_at": "2026-12-27T20:00:00Z",
                },
            )
        if (
            request.method == "PUT"
            and request.url.path == f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}/blob"
        ):
            assert request.headers["content-type"] == "application/octet-stream"
            assert request.content == blob_bytes
            return httpx.Response(
                200,
                json={"id": TRACE_ID, "blob_uploaded": True, "blob_bytes": len(blob_bytes)},
            )
        if (
            request.method == "GET"
            and request.url.path == f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}/blob"
        ):
            return httpx.Response(
                200,
                headers={"content-type": "application/octet-stream"},
                content=blob_bytes,
            )
        if (
            request.method == "DELETE"
            and request.url.path == f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}"
        ):
            return httpx.Response(204)
        return httpx.Response(404, json={"detail": "not found"})

    async with CampfireClient(
        "https://campfire.example",
        access_token="tok_test",
        device_id=DEVICE_ID,
        transport=httpx.MockTransport(handler),
    ) as client:
        listed = await client.list_channel_traces(CH_ID)
        assert isinstance(listed, ChannelTracesResponse)
        assert listed.channel_id == CH_ID
        assert listed.ember_warmth == 0.72
        assert listed.ember_tier == "warm"
        assert len(listed.traces) == 1
        assert isinstance(listed.traces[0], HearthTrace)
        assert listed.traces[0].trace_id == TRACE_ID
        assert listed.traces[0].blob_uploaded is True

        created = await client.create_channel_trace(
            CH_ID,
            trace_id=TRACE_ID,
            surface_id=SURFACE_ID,
            trace_kind="audio_postcard",
            epoch=2,
            meta_nonce="AA==",
            meta_ciphertext="BB==",
            sender_sig="CC==",
            expected_blob_bytes=len(blob_bytes),
            ttl_hours=48,
        )
        assert created.trace_id == TRACE_ID
        assert created.expected_blob_bytes == len(blob_bytes)
        assert created.blob_uploaded is False

        upload_res = await client.upload_trace_blob(CH_ID, TRACE_ID, blob_bytes)
        assert upload_res["blob_uploaded"] is True

        downloaded = await client.download_trace_blob(CH_ID, TRACE_ID)
        assert downloaded == blob_bytes

        with pytest.raises(CampfireClientError, match="maximum allowed size"):
            await client.download_trace_blob(CH_ID, TRACE_ID, max_bytes=4)

        await client.delete_channel_trace(CH_ID, TRACE_ID)

        with pytest.raises(ValueError, match="trace_kind"):
            await client.create_channel_trace(
                CH_ID,
                trace_id=TRACE_ID,
                surface_id=SURFACE_ID,
                trace_kind="invalid",  # type: ignore[arg-type]
                epoch=1,
                meta_nonce="AA==",
                meta_ciphertext="BB==",
                sender_sig="CC==",
            )
        with pytest.raises(ValueError, match="expected_blob_bytes"):
            await client.create_channel_trace(
                CH_ID,
                trace_id=TRACE_ID,
                surface_id=SURFACE_ID,
                trace_kind="pin_note",
                epoch=1,
                meta_nonce="AA==",
                meta_ciphertext="BB==",
                sender_sig="CC==",
                expected_blob_bytes=-1,
            )

    assert [(m, p) for m, p, _, _ in seen] == [
        ("GET", f"/api/v1/channels/{CH_ID}/traces"),
        ("POST", f"/api/v1/channels/{CH_ID}/traces"),
        ("PUT", f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}/blob"),
        ("GET", f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}/blob"),
        ("GET", f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}/blob"),
        ("DELETE", f"/api/v1/channels/{CH_ID}/traces/{TRACE_ID}"),
    ]


def test_cross_language_python_to_ts_trace_decrypt_parity() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required for Python -> TypeScript cross-language parity"
    ts_dir = Path(__file__).resolve().parents[2] / "ts"
    sig_kp = crypto.sig_keygen()
    cek = os.urandom(32)
    raw_media = b"OggS-cross-lang-trace-media-\x00\xff\x7f"
    meta = {"v": 1, "kind": "audio_postcard", "duration_ms": 6789, "caption": "Cozy fire!"}

    enc = encrypt_trace(
        cek=cek,
        channel_id=CH_ID.upper(),
        trace_id=TRACE_ID.upper(),
        surface_id=SURFACE_ID,
        author_id=AUTHOR_ID,
        epoch=9,
        meta=meta,
        raw_media=raw_media,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    assert enc.blob_ciphertext is not None

    payload = {
        "cek": _b64(cek),
        "channelId": CH_ID,
        "traceId": TRACE_ID,
        "surfaceId": SURFACE_ID,
        "authorId": AUTHOR_ID.upper(),
        "epoch": 9,
        "metaNonce": _b64(enc.meta_nonce),
        "metaCiphertext": _b64(enc.meta_ciphertext),
        "senderSig": _b64(enc.sender_sig),
        "expectedBlobBytes": enc.expected_blob_bytes,
        "senderIkSigPub": _b64(sig_kp.public_key),
        "blobCiphertext": _b64(enc.blob_ciphertext),
    }
    js = (
        "import { decryptTraceMeta, decryptTraceBlob } from './src/index.ts';"
        "const d = JSON.parse(process.argv[1]);"
        "const b = (s) => Buffer.from(s, 'base64');"
        "const meta = decryptTraceMeta({"
        "  cek: b(d.cek),"
        "  channelId: d.channelId,"
        "  traceId: d.traceId,"
        "  surfaceId: d.surfaceId,"
        "  authorId: d.authorId,"
        "  epoch: d.epoch,"
        "  metaNonce: b(d.metaNonce),"
        "  metaCiphertext: b(d.metaCiphertext),"
        "  senderSig: b(d.senderSig),"
        "  expectedBlobBytes: d.expectedBlobBytes,"
        "  senderIkSigPub: b(d.senderIkSigPub),"
        "});"
        "const raw = decryptTraceBlob({"
        "  channelId: d.channelId,"
        "  traceId: d.traceId,"
        "  surfaceId: d.surfaceId,"
        "  fek: b(meta.fek_b64),"
        "  blobNonce: b(meta.blob_nonce_b64),"
        "  blobCiphertext: b(d.blobCiphertext),"
        "  expectedSha384: meta.blob_sha384,"
        "  expectedBlobBytes: d.expectedBlobBytes,"
        "  durationMs: meta.duration_ms,"
        "});"
        "console.log(JSON.stringify({ meta, media_b64: raw.toString('base64') }));"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js, json.dumps(payload)],
        cwd=ts_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    out = json.loads(proc.stdout)
    assert out["meta"]["kind"] == "audio_postcard"
    assert out["meta"]["duration_ms"] == 6789
    assert out["meta"]["caption"] == "Cozy fire!"
    assert out["meta"]["blob_sha384"] == enc.blob_sha384
    assert _b64d(out["media_b64"]) == raw_media
