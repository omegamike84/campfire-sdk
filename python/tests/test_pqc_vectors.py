"""Cross-language PQC v1 vector verification and round-trip tests (Python)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from campfire_sdk import crypto

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_v1_vectors.json"


def test_pqc_v1_vectors_all_pass() -> None:
    results = crypto.verify_pqc_vectors(VECTORS_PATH)
    assert results, "Expected non-empty vector check results"
    for name, ok in results.items():
        assert ok is True, f"Vector check failed: {name}"


def test_hybrid_kem_roundtrip_and_tamper_rejection() -> None:
    kp = crypto.kem_keygen()
    assert len(kp.public_key) == crypto.HYBRID_KEM_PUB_LEN
    assert len(kp.private_key) == crypto.HYBRID_KEM_PRIV_LEN
    assert crypto.kem_public_from_private(kp.private_key) == kp.public_key

    ct, ss_enc = crypto.kem_encapsulate(kp.public_key)
    assert len(ct) == crypto.HYBRID_KEM_CT_LEN
    ss_dec = crypto.kem_decapsulate(kp.private_key, ct, kp.public_key)
    assert ss_dec == ss_enc

    # Tampering ML-KEM-768 ciphertext yields different implicit-rejection secret
    tampered = bytearray(ct)
    tampered[-1] ^= 0xFF
    ss_bad = crypto.kem_decapsulate(kp.private_key, bytes(tampered), kp.public_key)
    assert ss_bad != ss_enc


def test_hybrid_sig_roundtrip_and_both_components_checked() -> None:
    kp = crypto.sig_keygen()
    assert len(kp.public_key) == crypto.HYBRID_SIG_PUB_LEN
    assert len(kp.private_key) == crypto.HYBRID_SIG_PRIV_LEN
    assert crypto.sig_public_from_private(kp.private_key) == kp.public_key

    msg = b"campfire-sdk hybrid sig check"
    sig = crypto.sig_sign(kp.private_key, msg, domain_prefix=crypto.MSG_SIG_DOMAIN)
    assert len(sig) == crypto.HYBRID_SIG_LEN
    assert crypto.sig_verify(kp.public_key, msg, sig, domain_prefix=crypto.MSG_SIG_DOMAIN)

    # Wrong domain must fail
    assert not crypto.sig_verify(kp.public_key, msg, sig, domain_prefix=crypto.MSG_EDIT_SIG_DOMAIN)

    # Flipping a byte in Ed25519 part must fail
    bad_ed = bytearray(sig)
    bad_ed[0] ^= 0x01
    assert not crypto.sig_verify(
        kp.public_key, msg, bytes(bad_ed), domain_prefix=crypto.MSG_SIG_DOMAIN
    )

    # Flipping a byte in ML-DSA-65 part must fail
    bad_ml = bytearray(sig)
    bad_ml[-1] ^= 0x01
    assert not crypto.sig_verify(
        kp.public_key, msg, bytes(bad_ml), domain_prefix=crypto.MSG_SIG_DOMAIN
    )


def test_device_self_sig_and_cek_envelope_roundtrip() -> None:
    sig_kp = crypto.sig_keygen()
    kem_kp = crypto.kem_keygen()
    device_id = "01950000-0000-7000-8000-0000000000f1"
    self_sig = crypto.sign_device_self_sig(
        sig_kp.private_key, device_id, sig_kp.public_key, kem_kp.public_key
    )
    assert crypto.verify_device_self_sig(device_id, sig_kp.public_key, kem_kp.public_key, self_sig)
    assert not crypto.verify_device_self_sig(
        "01950000-0000-7000-8000-0000000000f2",
        sig_kp.public_key,
        kem_kp.public_key,
        self_sig,
    )

    cek = os.urandom(32)
    channel_id = "01950000-0000-7000-8000-000000000001"
    wrapped = crypto.wrap_cek_envelope(
        cek=cek,
        channel_id=channel_id,
        epoch=3,
        sender_device_id=device_id,
        recipient_device_id=device_id,
        recipient_dk_kem_pub=kem_kp.public_key,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    unwrapped = crypto.unwrap_cek_envelope(
        channel_id=channel_id,
        epoch=3,
        sender_device_id=device_id,
        recipient_device_id=device_id,
        recipient_dk_kem_priv=kem_kp.private_key,
        sender_ik_sig_pub=sig_kp.public_key,
        kem_ciphertext=wrapped.kem_ciphertext,
        wrapped_cek=wrapped.wrapped_cek,
        sender_sig=wrapped.sender_sig,
        recipient_dk_kem_pub=kem_kp.public_key,
    )
    assert unwrapped == cek

    # Wrong epoch fails signature verification
    with pytest.raises(crypto.DecryptionError):
        crypto.unwrap_cek_envelope(
            channel_id=channel_id,
            epoch=4,
            sender_device_id=device_id,
            recipient_device_id=device_id,
            recipient_dk_kem_priv=kem_kp.private_key,
            sender_ik_sig_pub=sig_kp.public_key,
            kem_ciphertext=wrapped.kem_ciphertext,
            wrapped_cek=wrapped.wrapped_cek,
            sender_sig=wrapped.sender_sig,
            recipient_dk_kem_pub=kem_kp.public_key,
        )


def test_message_edit_and_tamper_detection() -> None:
    cek = os.urandom(32)
    sig_kp = crypto.sig_keygen()
    enc = crypto.encrypt_message_edit(
        cek=cek,
        channel_id="01950000-0000-7000-8000-000000000001",
        message_id="01950000-0000-7000-8000-0000000000aa",
        author_id="01950000-0000-7000-8000-0000000000bb",
        epoch=2,
        plaintext=b'{"v":1,"kind":"text","body":"edited!"}',
    )
    sig = crypto.sign_message_edit(sig_kp.private_key, enc.aad, enc.nonce, enc.ciphertext)
    assert crypto.verify_message_edit_sig(
        sig_kp.public_key, enc.aad, enc.nonce, enc.ciphertext, sig
    )
    dec = crypto.decrypt_message_edit(
        cek=cek,
        channel_id="01950000-0000-7000-8000-000000000001",
        message_id="01950000-0000-7000-8000-0000000000aa",
        author_id="01950000-0000-7000-8000-0000000000bb",
        epoch=2,
        nonce=enc.nonce,
        ciphertext=enc.ciphertext,
    )
    assert dec == b'{"v":1,"kind":"text","body":"edited!"}'

    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_message_edit(
            cek=cek,
            channel_id="01950000-0000-7000-8000-000000000001",
            message_id="01950000-0000-7000-8000-0000000000aa",
            author_id="01950000-0000-7000-8000-0000000000bb",
            epoch=1,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
        )


def test_vectors_match_server_copy_when_available() -> None:
    server_vec = (
        Path(__file__).resolve().parents[3]
        / "campfire-server"
        / "tests"
        / "vectors"
        / "pqc_v1_vectors.json"
    )
    if server_vec.exists():
        assert json.loads(VECTORS_PATH.read_text("utf-8")) == json.loads(
            server_vec.read_text("utf-8")
        )
