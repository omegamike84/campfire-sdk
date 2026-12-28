"""Phase 16.5 tests — cf_pad_v1 padding, deniable_dm_v1, retention_mode & dm_server_purged."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    CampfireClient,
    CampfireClientError,
    crypto,
    parse_message_envelope,
    parse_phase165_ws_event,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_privacy_v1_vectors.json"


def _load_vectors() -> dict[str, Any]:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_pqc_privacy_v1_vectors_message_padding() -> None:
    vec = _load_vectors()
    c = vec["constants"]
    assert crypto.CF_PAD_MAGIC.hex() == c["cf_pad_magic_hex"]
    assert c["cf_pad_header_len"] == crypto.CF_PAD_HEADER_LEN
    assert c["cf_pad_version"] == crypto.CF_PAD_VERSION
    assert list(crypto.MESSAGE_PAD_BUCKETS) == c["message_pad_buckets"]
    assert c["max_message_pad_plaintext"] == crypto.MAX_MESSAGE_PAD_PLAINTEXT
    assert list(crypto.ATTACHMENT_SMALL_BUCKETS) == c["attachment_small_buckets"]
    assert c["attachment_block_size"] == crypto.ATTACHMENT_BLOCK_SIZE

    for case in vec["message_pad_cases"]:
        if "raw_hex" in case:
            raw = bytes.fromhex(case["raw_hex"])
        elif case["label"] == "exact_max":
            raw = b"m" * case["raw_len"]
        else:
            raise AssertionError(f"Unhandled case {case['label']}")
        padded = crypto.pad_message_payload(raw)
        assert len(padded) == case["bucket_len"]
        assert hashlib.sha384(raw).hexdigest() == case["raw_sha384"]
        assert hashlib.sha384(padded).hexdigest() == case["padded_sha384"]
        if "padded_hex" in case:
            assert padded.hex() == case["padded_hex"]
        assert crypto.unpad_message_payload(padded) == raw

    with pytest.raises(ValueError, match="exceeds cf_pad_v1 max plaintext"):
        crypto.pad_message_payload(b"m" * (crypto.MAX_MESSAGE_PAD_PLAINTEXT + 1))

    legacy = bytes.fromhex(vec["legacy_passthrough_hex"])
    assert crypto.unpad_message_payload(legacy) == legacy
    assert parse_message_envelope(legacy).body == "legacy"


def test_pqc_privacy_v1_vectors_malformed_padding_rejected() -> None:
    vec = _load_vectors()
    for bad in vec["malformed_message_pad_cases"]:
        raw = bytes.fromhex(bad["hex"])
        with pytest.raises(crypto.DecryptionError):
            crypto.unpad_message_payload(raw)


def test_pqc_privacy_v1_vectors_attachment_padding_and_roundtrip() -> None:
    vec = _load_vectors()
    fill_map = {
        "empty": b"",
        "exact_4096": b"A",
        "spill_16384": b"B",
        "exact_65536": b"C",
        "spill_131072": b"D",
        "clamped_max": b"E",
    }
    for case in vec["attachment_pad_cases"]:
        raw = fill_map[case["label"]] * case["raw_len"]
        max_pt = case["max_plaintext_bytes"]
        padded = crypto.pad_attachment_payload(raw, max_plaintext_bytes=max_pt)
        assert len(padded) == case["bucket_len"]
        assert hashlib.sha384(raw).hexdigest() == case["raw_sha384"]
        assert hashlib.sha384(padded).hexdigest() == case["padded_sha384"]
        assert crypto.unpad_attachment_payload(padded, max_plaintext_bytes=max_pt) == raw

    rt = vec["attachment_pad_roundtrip"]
    raw = bytes.fromhex(rt["raw_hex"])
    enc = crypto.encrypt_attachment_blob(
        plaintext=raw,
        channel_id=rt["channel_id"],
        attachment_id=rt["attachment_id"],
        file_key=bytes.fromhex(rt["file_key_hex"]),
        nonce=bytes.fromhex(rt["nonce_hex"]),
        pad=True,
    )
    assert enc.pad_v == 1
    assert enc.sha384 == rt["raw_sha384"]
    assert enc.aad.decode("utf-8") == rt["aad_utf8"]
    assert enc.ciphertext.hex() == rt["ciphertext_hex"]

    dec = crypto.decrypt_attachment_blob(
        ciphertext=enc.ciphertext,
        channel_id=rt["channel_id"],
        attachment_id=rt["attachment_id"],
        file_key=enc.file_key,
        nonce=enc.nonce,
        expected_sha384=enc.sha384,
        pad_v=1,
    )
    assert dec == raw

    # Wrong pad_v fails closed.
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_attachment_blob(
            ciphertext=enc.ciphertext,
            channel_id=rt["channel_id"],
            attachment_id=rt["attachment_id"],
            file_key=enc.file_key,
            nonce=enc.nonce,
            expected_sha384=enc.sha384,
            pad_v=99,
        )


def test_pqc_privacy_v1_vectors_deniable_dm_envelope() -> None:
    vec = _load_vectors()
    dm = vec["deniable_dm_envelope"]
    cek = bytes.fromhex(dm["cek_hex"])
    nonce = bytes.fromhex(dm["nonce_hex"])
    raw_pt = dm["raw_plaintext_utf8"].encode("utf-8")
    enc = crypto.encrypt_message(
        cek=cek,
        channel_id=dm["channel_id"],
        obj_uuid=dm["message_id"],
        author_id=dm["author_id"],
        epoch=dm["epoch"],
        plaintext=raw_pt,
        nonce=nonce,
        pad=True,
    )
    assert enc.aad.decode("utf-8") == dm["aad_utf8"]
    assert enc.ciphertext.hex() == dm["ciphertext_hex"]
    assert len(enc.ciphertext) - crypto.AES256GCM_TAG_LEN == 256

    dec = crypto.decrypt_message(
        cek=cek,
        channel_id=dm["channel_id"],
        obj_uuid=dm["message_id"],
        author_id=dm["author_id"],
        epoch=dm["epoch"],
        nonce=nonce,
        ciphertext=enc.ciphertext,
    )
    assert dec == raw_pt
    assert parse_message_envelope(dec).body == "deniable secret hello"


@pytest.mark.asyncio
async def test_client_deniable_send_decrypt_retention_and_ack() -> None:
    captured: list[tuple[str, str, dict[str, Any]]] = []
    cek = b"\x55" * 32
    dm_id = "01950000-0000-7000-8000-00000000d901"
    user_id = "01950000-0000-7000-8000-00000000u001"
    device_id = "01950000-0000-7000-8000-00000000dev1"
    sig_kp = crypto.sig_keygen()
    kem_kp = crypto.kem_keygen()
    self_sig = crypto.sign_device_self_sig(
        sig_kp.private_key, device_id, sig_kp.public_key, kem_kp.public_key
    )

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8")) if req.content else {}
        captured.append((req.method, req.url.path, body))
        if req.url.path.endswith("/messages"):
            return httpx.Response(201, json={**body, "channel_id": dm_id, "author_id": user_id})
        if req.url.path.endswith("/retention"):
            return httpx.Response(
                200,
                json={
                    "channel_id": dm_id,
                    "disappearing_ttl_seconds": body.get("disappearing_ttl_seconds"),
                    "retention_mode": body.get("retention_mode", "archive"),
                },
            )
        if req.url.path.endswith("/keys"):
            return httpx.Response(
                200,
                json=[
                    {
                        "device_id": device_id,
                        "user_id": user_id,
                        "ik_sig_pub": crypto.b64_encode(sig_kp.public_key),
                        "dk_kem_pub": crypto.b64_encode(kem_kp.public_key),
                        "device_self_sig": crypto.b64_encode(self_sig),
                        "fingerprint_sha384": crypto.sig_fingerprint_sha384(
                            sig_kp.public_key
                        ).hex(),
                    }
                ],
            )
        if req.url.path.endswith("/acks"):
            return httpx.Response(
                200,
                json={
                    "dm_id": dm_id,
                    "acked_count": len(body.get("message_ids", [])),
                    "purged_message_ids": body.get("message_ids", []),
                },
            )
        return httpx.Response(200, json={})

    client = CampfireClient(
        "https://campfire.example",
        access_token="tok",
        user_id=user_id,
        device_id=device_id,
        sig_keypair=sig_kp,
        transport=httpx.MockTransport(handler),
    )
    client.set_channel_cek(dm_id, 1, cek)

    try:
        # Phase 16.6: deniable_dm_v1 strictly requires an active SPQR ratchet session.
        with pytest.raises(CampfireClientError, match="SPQR ratchet"):
            await client.send_message(dm_id, "private ping", deniable=True, pad=True)

        from campfire_sdk import ratchet as rmod

        bob_dh_pub, bob_dh_priv = rmod._x25519_keygen()
        from campfire_sdk.crypto import get_pqc_backend

        bob_pq_pub, bob_pq_priv = get_pqc_backend().mlkem768_keygen()
        shared = b"\x42" * 32
        alice_r = rmod.SpqrDoubleRatchet.init_alice(
            dm_id=dm_id,
            shared_secret=shared,
            remote_dh_pub=bob_dh_pub,
            remote_pq_pub=bob_pq_pub,
        )
        bob_r = rmod.SpqrDoubleRatchet.init_bob(
            dm_id=dm_id,
            shared_secret=shared,
            local_dh_priv=bob_dh_priv,
            local_dh_pub=bob_dh_pub,
            local_pq_priv=bob_pq_priv,
            local_pq_pub=bob_pq_pub,
        )
        client.set_dm_ratchet(dm_id, alice_r)
        sent = await client.send_message(dm_id, "private ping", deniable=True, pad=True)
        assert sent["sender_sig"] is None
        assert sent.get("ratchet_header") is not None
        ct_len = len(crypto.b64_decode(sent["ciphertext"])) - crypto.AES256GCM_TAG_LEN
        assert ct_len in crypto.MESSAGE_PAD_BUCKETS

        # Receiver swaps to bob's ratchet session for decryption
        client.set_dm_ratchet(dm_id, bob_r)
        # Fail-closed when allow_deniable_1to1=False
        with pytest.raises(crypto.CampfireCryptoError):
            await client.decrypt_message_payload(sent, allow_deniable_1to1=False)

        # Accepted when caller confirms 1:1 DM
        dec = await client.decrypt_message_payload(
            {**sent, "requires_delivery_ack": True}, allow_deniable_1to1=True
        )
        assert dec.envelope.body == "private ping"
        assert dec.signature_valid is False
        assert dec.deniable is True
        assert dec.requires_delivery_ack is True

        # Empty-string sender_sig must be rejected fail-closed even on 1:1 DM
        with pytest.raises(crypto.CampfireCryptoError):
            await client.decrypt_message_payload(
                {**sent, "sender_sig": ""}, allow_deniable_1to1=True
            )

        # Present-but-invalid signature must ALWAYS fail even on 1:1 DM
        tampered = {**sent, "sender_sig": crypto.b64_encode(b"\x01" * crypto.HYBRID_SIG_LEN)}
        with pytest.raises(crypto.CampfireCryptoError):
            await client.decrypt_message_payload(tampered, allow_deniable_1to1=True)

        ret = await client.set_dm_retention(
            dm_id, None, retention_mode="delete_on_delivery"
        )
        assert ret["retention_mode"] == "delete_on_delivery"

        ack = await client.ack_dm_messages(dm_id, [sent["id"]])
        assert ack["acked_count"] == 1
        assert ack["purged_message_ids"] == [sent["id"].lower()]
    finally:
        await client.close()


def test_parse_phase165_ws_event() -> None:
    parsed = parse_phase165_ws_event(
        {
            "type": "dm_server_purged",
            "payload": {
                "channel_id": "DM-1",
                "message_ids": ["MSG-A", "MSG-B"],
            },
        }
    )
    assert parsed == {
        "type": "dm_server_purged",
        "channel_id": "dm-1",
        "message_ids": ["msg-a", "msg-b"],
    }
    assert parse_phase165_ws_event({"type": "messages_expired"}) is None
