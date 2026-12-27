"""Unit tests for encrypted custom server emojis (GAP-004, PROTOCOL.md §3.7)."""

from __future__ import annotations

import base64
import hashlib

import httpx
import pytest

from campfire_sdk import CampfireClient, CustomEmoji, crypto


@pytest.mark.asyncio
async def test_custom_emoji_verify_before_decrypt_and_rest() -> None:
    sig_kp = crypto.sig_keygen()
    emoji_key = b"\x42" * 32
    fek = b"\x24" * 32
    fek_nonce = b"\x11" * 12
    blob_nonce = b"\x22" * 12
    emoji_id = "01950000-0000-7000-8000-00000000e101"
    dev_id = "01950000-0000-7000-8000-00000000d101"
    shortcode = "fire_cat"
    epoch = 1
    png = b"\x89PNG\r\n\x1a\n" + b"emoji-pixels"

    blob_aad = crypto.build_emoji_blob_aad(emoji_id, shortcode, epoch)
    fek_aad = crypto.build_emoji_fek_aad(emoji_id, shortcode, dev_id, epoch)
    blob_ct = crypto.aead_encrypt(fek, blob_nonce, png, blob_aad)
    blob_packed = blob_nonce + blob_ct
    wrapped_fek = crypto.aead_encrypt(emoji_key, fek_nonce, fek, fek_aad)
    sig_payload = crypto.build_emoji_sig_payload(
        emoji_id,
        shortcode,
        dev_id,
        epoch,
        fek_nonce,
        wrapped_fek,
        hashlib.sha384(blob_packed).digest(),
    )
    sender_sig = crypto.sig_sign(sig_kp.private_key, sig_payload, crypto.EMOJI_SIG_DOMAIN)

    meta = {
        "id": emoji_id,
        "shortcode": shortcode,
        "epoch": epoch,
        "wrapped_fek_b64": base64.b64encode(wrapped_fek).decode("ascii"),
        "nonce_b64": base64.b64encode(fek_nonce).decode("ascii"),
        "sender_device_id": dev_id,
        "sender_sig_b64": base64.b64encode(sender_sig).decode("ascii"),
        "created_by": "u-1",
        "created_at": "2026-12-27T00:00:00Z",
    }

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/v1/emojis":
            return httpx.Response(200, json=[meta])
        if req.url.path == f"/api/v1/emojis/{emoji_id}/blob":
            return httpx.Response(200, content=blob_packed)
        return httpx.Response(404)

    async with CampfireClient(
        "https://fam.test", access_token="tok", transport=httpx.MockTransport(handler)
    ) as client:
        emojis = await client.list_custom_emojis()
        assert len(emojis) == 1 and isinstance(emojis[0], CustomEmoji)
        blob = await client.download_custom_emoji_blob(emojis[0].id)
        plain = crypto.decrypt_custom_emoji(
            emoji_key=emoji_key,
            emoji_id=emojis[0].id,
            shortcode=emojis[0].shortcode,
            sender_device_id=emojis[0].sender_device_id,
            epoch=emojis[0].epoch,
            fek_nonce=base64.b64decode(emojis[0].nonce_b64),
            wrapped_fek=base64.b64decode(emojis[0].wrapped_fek_b64),
            sender_sig=base64.b64decode(emojis[0].sender_sig_b64),
            blob_bytes=blob,
            sender_ik_sig_pub=sig_kp.public_key,
        )
        assert plain == png

        # Tampered blob must fail signature verification before decryption
        tampered = bytearray(blob)
        tampered[-1] ^= 0xFF
        with pytest.raises(ValueError, match="signature"):
            crypto.decrypt_custom_emoji(
                emoji_key=emoji_key,
                emoji_id=emojis[0].id,
                shortcode=emojis[0].shortcode,
                sender_device_id=emojis[0].sender_device_id,
                epoch=emojis[0].epoch,
                fek_nonce=base64.b64decode(emojis[0].nonce_b64),
                wrapped_fek=base64.b64decode(emojis[0].wrapped_fek_b64),
                sender_sig=base64.b64decode(emojis[0].sender_sig_b64),
                blob_bytes=bytes(tampered),
                sender_ik_sig_pub=sig_kp.public_key,
            )
