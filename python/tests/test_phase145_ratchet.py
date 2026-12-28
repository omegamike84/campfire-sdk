"""Phase 14.5 Wave 14.5.1 tests: PQ-Megolm, PQXDH, SPQR Double Ratchet, vectors, REST/WS."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    MAX_SKIPPED_CHAIN_KEYS,
    MSG_RATCHET_AAD_PREFIX,
    MSG_RATCHET_STEP_INFO,
    PHASE145_WS_EVENTS,
    PQXDH_SALT,
    PREKEY_SIG_DOMAIN,
    SENDER_CHAIN_INIT_PREFIX,
    SPQR_CHAIN_STEP_INFO,
    SPQR_DH_RATCHET_INFO,
    SPQR_KEM_INTERVAL,
    SPQR_PQ_RATCHET_INFO,
    CampfireClient,
    PqxdhInitHeader,
    PqxdhPrekeyManager,
    RatchetError,
    ReplayOrExpiredKeyError,
    SenderChainRatchet,
    SkippedKeyLimitError,
    SpqrCiphertext,
    SpqrDoubleRatchet,
    build_msg_ratchet_aad,
    build_prekey_sig_payload,
    crypto,
    derive_pqxdh_sk,
    derive_sender_chain_key_0,
    parse_phase145_ws_event,
    step_sender_chain_key,
    step_spqr_chain,
    step_spqr_dh_ratchet,
    step_spqr_pq_ratchet,
)
from campfire_sdk.ratchet import _x25519_dh, _x25519_keygen, _x25519_pub_from_priv

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_ratchet_v1_vectors.json"


def _load_vectors() -> dict[str, Any]:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Normative Cross-Language Vector Verification
# ---------------------------------------------------------------------------


def test_pqc_ratchet_v1_vectors_byte_for_byte() -> None:
    vec = _load_vectors()
    c = vec["constants"]
    assert SENDER_CHAIN_INIT_PREFIX.decode("utf-8") == c["sender_chain_init_prefix_utf8"]
    assert MSG_RATCHET_STEP_INFO.decode("utf-8") == c["msg_ratchet_step_info_utf8"]
    assert MSG_RATCHET_AAD_PREFIX.decode("utf-8") == c["msg_ratchet_aad_prefix_utf8"]
    assert MAX_SKIPPED_CHAIN_KEYS == c["max_skipped_chain_keys"] == 256
    assert PREKEY_SIG_DOMAIN.decode("utf-8") == c["prekey_sig_domain_utf8"]
    assert PQXDH_SALT.decode("utf-8") == c["pqxdh_salt_utf8"]
    assert SPQR_DH_RATCHET_INFO.decode("utf-8") == c["spqr_dh_ratchet_info_utf8"]
    assert SPQR_PQ_RATCHET_INFO.decode("utf-8") == c["spqr_pq_ratchet_info_utf8"]
    assert SPQR_CHAIN_STEP_INFO.decode("utf-8") == c["spqr_chain_step_info_utf8"]
    assert SPQR_KEM_INTERVAL == c["spqr_kem_interval"] == 16

    # sender_chain_init
    sci = vec["sender_chain_init"]
    ck0 = derive_sender_chain_key_0(
        bytes.fromhex(sci["cek_hex"]),
        sci["channel_id"],
        sci["epoch"],
        sci["sender_device_id"],
    )
    assert ck0.hex() == sci["expected_chain_key_0_hex"]

    # msg_ratchet_steps (0, 1, 2)
    ck = ck0
    for step in vec["msg_ratchet_steps"]:
        assert ck.hex() == step["input_chain_key_hex"]
        next_ck, mk = step_sender_chain_key(ck)
        assert next_ck.hex() == step["next_chain_key_hex"]
        assert mk.hex() == step["message_key_hex"]
        ck = next_ck

    # msg_ratchet_aad (with and without reply_to_id)
    aad_v = vec["msg_ratchet_aad"]
    aad_with = build_msg_ratchet_aad(
        aad_v["channel_id"],
        aad_v["obj_uuid"],
        aad_v["author_id"],
        aad_v["epoch"],
        aad_v["sender_device_id"],
        aad_v["chain_index"],
        aad_v["reply_to_id"],
    )
    assert aad_with.decode("utf-8") == aad_v["expected_utf8"]
    assert aad_with.hex() == aad_v["expected_hex"]

    aad_none = build_msg_ratchet_aad(
        aad_v["channel_id"],
        aad_v["obj_uuid"],
        aad_v["author_id"],
        aad_v["epoch"],
        aad_v["sender_device_id"],
        aad_v["chain_index"],
        None,
    )
    assert aad_none.decode("utf-8") == aad_v["expected_no_reply_utf8"]
    assert aad_none.hex() == aad_v["expected_no_reply_hex"]

    # prekey_sig_payload
    pk = vec["prekey_sig_payload"]
    spk_pub = _x25519_pub_from_priv(bytes.fromhex(pk["spk_x25519_priv_hex"]))
    assert spk_pub.hex() == pk["spk_x25519_pub_hex"]
    payload = build_prekey_sig_payload(
        pk["device_id"],
        pk["signed_prekey_id"],
        spk_pub,
        bytes.fromhex(pk["spk_mlkem_pub_hex"]),
    )
    assert payload.hex() == pk["expected_payload_hex"]
    assert (PREKEY_SIG_DOMAIN + payload).hex() == pk["expected_signing_input_hex"]

    # pqxdh_sk (with and without OPK)
    pqv = vec["pqxdh_sk"]
    init_ik_priv = bytes.fromhex(pqv["init_ik_x25519_priv_hex"])
    init_ek_priv = bytes.fromhex(pqv["init_ek_x25519_priv_hex"])
    resp_spk_priv = bytes.fromhex(pqv["resp_spk_x25519_priv_hex"])
    resp_opk_priv = bytes.fromhex(pqv["resp_opk_x25519_priv_hex"])

    assert _x25519_pub_from_priv(init_ik_priv).hex() == pqv["init_ik_x25519_pub_hex"]
    assert _x25519_pub_from_priv(init_ek_priv).hex() == pqv["init_ek_x25519_pub_hex"]
    assert _x25519_pub_from_priv(resp_spk_priv).hex() == pqv["resp_spk_x25519_pub_hex"]
    assert _x25519_pub_from_priv(resp_opk_priv).hex() == pqv["resp_opk_x25519_pub_hex"]

    dh_ek_spk = bytes(_x25519_dh(init_ek_priv, bytes.fromhex(pqv["resp_spk_x25519_pub_hex"])))
    dh_ik_spk = bytes(_x25519_dh(init_ik_priv, bytes.fromhex(pqv["resp_spk_x25519_pub_hex"])))
    dh_ek_opk = bytes(_x25519_dh(init_ek_priv, bytes.fromhex(pqv["resp_opk_x25519_pub_hex"])))
    assert dh_ek_spk.hex() == pqv["dh_ek_spk_hex"]
    assert dh_ik_spk.hex() == pqv["dh_ik_spk_hex"]
    assert dh_ek_opk.hex() == pqv["dh_ek_opk_hex"]

    sk_no_opk = derive_pqxdh_sk(
        dh_ek_spk,
        dh_ik_spk,
        bytes.fromhex(pqv["kem_ss_spk_hex"]),
        pqv["dm_id"],
        pqv["init_device_id"],
        pqv["resp_device_id"],
    )
    assert sk_no_opk.hex() == pqv["expected_sk_without_opk_hex"]

    sk_with_opk = derive_pqxdh_sk(
        dh_ek_spk,
        dh_ik_spk,
        bytes.fromhex(pqv["kem_ss_spk_hex"]),
        pqv["dm_id"],
        pqv["init_device_id"],
        pqv["resp_device_id"],
        dh_ek_opk=dh_ek_opk,
        kem_ss_opk=bytes.fromhex(pqv["kem_ss_opk_hex"]),
    )
    assert sk_with_opk.hex() == pqv["expected_sk_with_opk_hex"]

    # spqr_dh_ratchet_step
    sdh = vec["spqr_dh_ratchet_step"]
    dh_ss = bytes(
        _x25519_dh(
            bytes.fromhex(sdh["local_x25519_priv_hex"]),
            bytes.fromhex(sdh["remote_x25519_pub_hex"]),
        )
    )
    assert dh_ss.hex() == sdh["x25519_dh_hex"]
    next_rk, new_ck = step_spqr_dh_ratchet(bytes.fromhex(sdh["root_key_hex"]), dh_ss)
    assert next_rk.hex() == sdh["expected_next_root_key_hex"]
    assert new_ck.hex() == sdh["expected_new_chain_key_hex"]

    # spqr_pq_ratchet_step
    spq = vec["spqr_pq_ratchet_step"]
    pq_rk, pq_ck = step_spqr_pq_ratchet(
        bytes.fromhex(spq["root_key_hex"]),
        bytes.fromhex(spq["kem_ss_hex"]),
    )
    assert pq_rk.hex() == spq["expected_next_root_key_hex"]
    assert pq_ck.hex() == spq["expected_new_chain_key_hex"]

    # spqr_chain_step
    sch = vec["spqr_chain_step"]
    sc_ck, sc_mk = step_spqr_chain(bytes.fromhex(sch["chain_key_hex"]))
    assert sc_ck.hex() == sch["expected_next_chain_key_hex"]
    assert sc_mk.hex() == sch["expected_message_key_hex"]


# ---------------------------------------------------------------------------
# 2. SenderChainRatchet: Forward Secrecy, Out-of-Order, Bounds, Wipe, State
# ---------------------------------------------------------------------------


def test_sender_chain_forward_secrecy_proof() -> None:
    cek = bytes(range(32))
    chan = "11111111-2222-4333-8444-555555555555"
    dev = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    author = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"

    sender = SenderChainRatchet.from_cek(cek, chan, 1, dev)
    receiver = SenderChainRatchet.from_cek(cek, chan, 1, dev)

    msgs = []
    for i in range(5):
        m = sender.encrypt_next(f"obj-{i}", author, f"secret-{i}".encode())
        msgs.append(m)

    # Capture live ChainKey_5 after step 5.
    stolen_ck_5 = sender.chain_key_snapshot()
    m5 = sender.encrypt_next("obj-5", author, b"future-5")

    # Attacker with stolen ChainKey_5 CANNOT decrypt messages 0..4 (even starting at index 0 or 5).
    attacker_from_5 = SenderChainRatchet.from_chain_key(stolen_ck_5, chan, 1, dev, next_index=5)
    attacker_from_0 = SenderChainRatchet.from_chain_key(stolen_ck_5, chan, 1, dev, next_index=0)
    for i in range(5):
        with pytest.raises(ReplayOrExpiredKeyError):
            attacker_from_5.decrypt_at(i, f"obj-{i}", author, msgs[i].nonce, msgs[i].ciphertext)
        with pytest.raises(RatchetError):
            attacker_from_0.decrypt_at(i, f"obj-{i}", author, msgs[i].nonce, msgs[i].ciphertext)

    # Attacker CAN decrypt m5 (forward from capture point), proving snapshot was valid.
    assert attacker_from_5.decrypt_at(5, "obj-5", author, m5.nonce, m5.ciphertext) == b"future-5"

    # Legitimate receiver decrypts 0..4 cleanly, then refuses replay.
    for i, m in enumerate(msgs):
        assert (
            receiver.decrypt_at(i, f"obj-{i}", author, m.nonce, m.ciphertext)
            == f"secret-{i}".encode()
        )
    with pytest.raises(ReplayOrExpiredKeyError):
        receiver.decrypt_at(0, "obj-0", author, msgs[0].nonce, msgs[0].ciphertext)


def test_sender_chain_out_of_order_and_max_skip_bound() -> None:
    cek = b"\x42" * 32
    chan = "chan-ooo"
    dev = "dev-ooo"
    author = "author-ooo"

    sender = SenderChainRatchet.from_cek(cek, chan, 2, dev)
    receiver = SenderChainRatchet.from_cek(cek, chan, 2, dev)

    msgs = [
        sender.encrypt_next(f"m-{i}", author, f"body-{i}".encode())
        for i in range(MAX_SKIPPED_CHAIN_KEYS + 2)
    ]

    # Index MAX_SKIPPED_CHAIN_KEYS + 1 (= 257) from 0 MUST fail closed without advancing state.
    too_far = msgs[MAX_SKIPPED_CHAIN_KEYS + 1]
    with pytest.raises(SkippedKeyLimitError):
        receiver.decrypt_at(
            too_far.chain_index,
            f"m-{too_far.chain_index}",
            author,
            too_far.nonce,
            too_far.ciphertext,
        )
    assert receiver.next_index == 0
    assert receiver.skipped_key_count == 0

    # Forged ciphertext at valid index 256 must NOT advance receiver state.
    target = msgs[MAX_SKIPPED_CHAIN_KEYS]
    bad_ct = bytes([target.ciphertext[0] ^ 0xFF]) + target.ciphertext[1:]
    with pytest.raises(RatchetError):
        receiver.decrypt_at(
            target.chain_index, f"m-{target.chain_index}", author, target.nonce, bad_ct
        )
    assert receiver.next_index == 0
    assert receiver.skipped_key_count == 0

    # Valid index 256 succeeds and caches skipped keys 0..255.
    assert (
        receiver.decrypt_at(
            target.chain_index, f"m-{target.chain_index}", author, target.nonce, target.ciphertext
        )
        == f"body-{MAX_SKIPPED_CHAIN_KEYS}".encode()
    )
    assert receiver.skipped_key_count == MAX_SKIPPED_CHAIN_KEYS

    # Export/import state preserves skipped keys.
    restored = SenderChainRatchet.import_state(receiver.export_state())
    assert restored.skipped_key_count == MAX_SKIPPED_CHAIN_KEYS

    # Deliver all skipped messages in reverse order.
    for i in reversed(range(MAX_SKIPPED_CHAIN_KEYS)):
        m = msgs[i]
        assert (
            restored.decrypt_at(i, f"m-{i}", author, m.nonce, m.ciphertext) == f"body-{i}".encode()
        )
    assert restored.skipped_key_count == 0

    # Wipe zeroizes state and rejects subsequent operations.
    restored.wipe()
    with pytest.raises(RatchetError):
        restored.encrypt_next("after-wipe", author, b"x")


# ---------------------------------------------------------------------------
# 3. PqxdhPrekeyManager: Offline Handshake (With & Without OPK)
# ---------------------------------------------------------------------------


def test_pqxdh_handshake_with_and_without_opk() -> None:
    alice_sig = crypto.sig_keygen()
    bob_sig = crypto.sig_keygen()
    alice_ik_pub, alice_ik_priv = _x25519_keygen()
    assert len(alice_sig.public_key) == 1984

    bob_mgr = PqxdhPrekeyManager()
    bob_mgr.create_and_store_bundle(
        "bob-dev-1", bob_sig.private_key, signed_prekey_id=7, opk_count=2
    )
    upload = bob_mgr.build_upload_payload()
    assert "spk_x25519_priv" not in upload
    assert "spk_mlkem_priv" not in upload
    assert len(upload["one_time_prekeys"]) == 2

    # With OPK
    init_res = PqxdhPrekeyManager.initiate(
        dm_id="dm-alice-bob",
        init_device_id="alice-dev-1",
        init_ik_x25519_priv=alice_ik_priv,
        remote_bundle=upload,
        resp_ik_sig_pub=bob_sig.public_key,
        use_opk=True,
    )
    assert init_res.header.one_time_prekey_id == 1
    assert init_res.header.kem_ct_opk is not None
    header_rt = PqxdhInitHeader.from_dict(init_res.header.to_dict())
    bob_sk = bob_mgr.respond(header=header_rt, init_ik_x25519_pub=alice_ik_pub)
    assert bob_sk == init_res.shared_secret

    # Replaying the consumed OPK must fail closed.
    with pytest.raises(ReplayOrExpiredKeyError):
        bob_mgr.respond(header=header_rt, init_ik_x25519_pub=alice_ik_pub)

    # Without OPK
    init_no_opk = PqxdhPrekeyManager.initiate(
        dm_id="dm-alice-bob",
        init_device_id="alice-dev-1",
        init_ik_x25519_priv=alice_ik_priv,
        remote_bundle=upload,
        resp_ik_sig_pub=bob_sig.public_key,
        use_opk=False,
    )
    assert init_no_opk.header.one_time_prekey_id is None
    bob_sk_no_opk = bob_mgr.respond(header=init_no_opk.header, init_ik_x25519_pub=alice_ik_pub)
    assert bob_sk_no_opk == init_no_opk.shared_secret

    # Tampered signature rejected fail-closed.
    bad_upload = dict(upload)
    bad_upload["spk_sig_b64"] = crypto.b64_encode(bytes([0]) * 3373)
    with pytest.raises(RatchetError):
        PqxdhPrekeyManager.initiate(
            dm_id="dm-alice-bob",
            init_device_id="alice-dev-1",
            init_ik_x25519_priv=alice_ik_priv,
            remote_bundle=bad_upload,
            resp_ik_sig_pub=bob_sig.public_key,
        )

    # signed_prekey_id == 0 must be rejected (matches server Field(ge=1)).
    with pytest.raises(RatchetError):
        PqxdhPrekeyManager.generate_bundle("bob-dev-1", bob_sig.private_key, signed_prekey_id=0)
    assert bob_mgr.bundle is not None
    with pytest.raises(RatchetError):
        build_prekey_sig_payload(
            "bob-dev-1", 0, bob_mgr.bundle.spk_x25519_pub, bob_mgr.bundle.spk_mlkem_pub
        )
    zero_upload = dict(upload, signed_prekey_id=0)
    with pytest.raises(RatchetError):
        PqxdhPrekeyManager.verify_remote_bundle(zero_upload, bob_sig.public_key)
    zero_header_dict = init_res.header.to_dict()
    zero_header_dict["signed_prekey_id"] = 0
    with pytest.raises(RatchetError):
        PqxdhInitHeader.from_dict(zero_header_dict)

    bob_mgr.wipe()


# ---------------------------------------------------------------------------
# 4. SpqrDoubleRatchet: Multi-Turn, Auto Sparse PQ Ratchet & PCS Self-Healing
# ---------------------------------------------------------------------------


def test_spqr_pcs_self_healing_and_auto_kem_interval() -> None:
    bob_sig = crypto.sig_keygen()
    alice_ik_pub, alice_ik_priv = _x25519_keygen()
    bob_mgr = PqxdhPrekeyManager()
    bob_bundle = bob_mgr.create_and_store_bundle(
        "bob-dev", bob_sig.private_key, signed_prekey_id=1, opk_count=1
    )
    upload = bob_mgr.build_upload_payload()

    init_res = PqxdhPrekeyManager.initiate(
        dm_id="dm-spqr",
        init_device_id="alice-dev",
        init_ik_x25519_priv=alice_ik_priv,
        remote_bundle=upload,
        resp_ik_sig_pub=bob_sig.public_key,
    )
    bob_sk = bob_mgr.respond(header=init_res.header, init_ik_x25519_pub=alice_ik_pub)

    alice = SpqrDoubleRatchet.init_alice(
        dm_id="dm-spqr",
        shared_secret=init_res.shared_secret,
        remote_dh_pub=bob_bundle.spk_x25519_pub,
        remote_pq_pub=bob_bundle.spk_mlkem_pub,
        kem_interval=SPQR_KEM_INTERVAL,
    )
    bob = SpqrDoubleRatchet.init_bob(
        dm_id="dm-spqr",
        shared_secret=bob_sk,
        local_dh_priv=bob_bundle.spk_x25519_priv,
        local_dh_pub=bob_bundle.spk_x25519_pub,
        local_pq_priv=bob_bundle.spk_mlkem_priv,
        local_pq_pub=bob_bundle.spk_mlkem_pub,
        kem_interval=SPQR_KEM_INTERVAL,
    )

    # First turn exchange (out-of-order within turn).
    a0 = alice.encrypt(b"hello bob 0")
    a1 = alice.encrypt(b"hello bob 1")
    assert bob.decrypt(a1) == b"hello bob 1"
    assert bob.decrypt(a0) == b"hello bob 0"

    b0 = bob.encrypt(b"hi alice 0")
    assert alice.decrypt(b0) == b"hi alice 0"

    # Steal Alice's live state right now (attacker clones Alice's live keys).
    stolen_alice_state = alice.export_state()
    attacker = SpqrDoubleRatchet.import_state(stolen_alice_state)

    # Alice executes a manual ML-KEM-768 PQ ratchet step.
    alice.rekey_pq()
    a_healed = alice.encrypt(b"post-compromise secret")
    assert a_healed.header.pq_ct is not None
    assert a_healed.header.pq_epoch == 1

    # Attacker with stolen pre-rekey Alice state cannot derive the same chain / decrypt Bob's reply.
    a_attacker_fake = attacker.encrypt(b"attacker-pre-rekey")
    assert a_attacker_fake.header.pq_ct is None
    with pytest.raises(RatchetError):
        bob.decrypt(
            SpqrCiphertext(
                header=a_healed.header,
                nonce=a_healed.nonce,
                ciphertext=bytes([a_healed.ciphertext[0] ^ 1]) + a_healed.ciphertext[1:],
                aad=a_healed.aad,
            )
        )

    # Bob decrypts Alice's healed message cleanly and replies with fresh DH entropy.
    assert bob.decrypt(a_healed) == b"post-compromise secret"
    b_after = bob.encrypt(b"bob healed reply")
    assert alice.decrypt(b_after) == b"bob healed reply"

    # Attacker cannot decrypt Bob's post-healing reply because root_key mixed fresh ML-KEM-768 ss!
    with pytest.raises(RatchetError):
        attacker.decrypt(b_after)

    # Verify automatic sparse ML-KEM-768 ratchet triggers after SPQR_KEM_INTERVAL round-trips.
    saw_auto_pq = False
    for turn in range(SPQR_KEM_INTERVAL * 2 + 4):
        if turn % 2 == 0:
            msg = alice.encrypt(f"turn-{turn}".encode())
            if msg.header.pq_ct is not None:
                saw_auto_pq = True
            assert bob.decrypt(msg) == f"turn-{turn}".encode()
        else:
            msg = bob.encrypt(f"turn-{turn}".encode())
            if msg.header.pq_ct is not None:
                saw_auto_pq = True
            assert alice.decrypt(msg) == f"turn-{turn}".encode()
    assert saw_auto_pq

    alice.wipe()
    bob.wipe()
    attacker.wipe()
    bob_mgr.wipe()


def test_spqr_retains_prev_local_pq_priv_for_inflight_pq_ct() -> None:
    bob_sig = crypto.sig_keygen()
    alice_ik_pub, alice_ik_priv = _x25519_keygen()
    bob_mgr = PqxdhPrekeyManager()
    bob_bundle = bob_mgr.create_and_store_bundle(
        "bob-dev", bob_sig.private_key, signed_prekey_id=1, opk_count=0
    )
    upload = bob_mgr.build_upload_payload()
    init_res = PqxdhPrekeyManager.initiate(
        dm_id="dm-inflight",
        init_device_id="alice-dev",
        init_ik_x25519_priv=alice_ik_priv,
        remote_bundle=upload,
        resp_ik_sig_pub=bob_sig.public_key,
        use_opk=False,
    )
    bob_sk = bob_mgr.respond(header=init_res.header, init_ik_x25519_pub=alice_ik_pub)

    alice = SpqrDoubleRatchet.init_alice(
        dm_id="dm-inflight",
        shared_secret=init_res.shared_secret,
        remote_dh_pub=bob_bundle.spk_x25519_pub,
        remote_pq_pub=bob_bundle.spk_mlkem_pub,
    )
    bob = SpqrDoubleRatchet.init_bob(
        dm_id="dm-inflight",
        shared_secret=bob_sk,
        local_dh_priv=bob_bundle.spk_x25519_priv,
        local_dh_pub=bob_bundle.spk_x25519_pub,
        local_pq_priv=bob_bundle.spk_mlkem_priv,
        local_pq_pub=bob_bundle.spk_mlkem_pub,
    )

    assert bob.decrypt(alice.encrypt(b"a0")) == b"a0"
    assert alice.decrypt(bob.encrypt(b"b0")) == b"b0"

    # Snapshot Alice & Bob state right after b0 (matching DH/root key before rekey).
    old_bob_pq_pub = bob.local_pq_pub
    alice_state_after_b0 = alice.export_state()
    bob_state_after_b0 = bob.export_state()

    # Complete one more Alice -> Bob turn so Bob has a fresh DH key for b_rekey.
    assert bob.decrypt(alice.encrypt(b"a1")) == b"a1"
    old_bob_pq_priv = bytes(bob._local_pq_priv)

    bob.rekey_pq()
    b_rekey = bob.encrypt(b"bob rekey")
    # Bob retains exactly 1 previous local_pq_priv across rotation.
    assert bob._prev_local_pq_priv == bytearray(old_bob_pq_priv)
    assert bob.local_pq_pub != old_bob_pq_pub

    # State export/import preserves prev_local_pq_priv.
    bob_restored = SpqrDoubleRatchet.import_state(bob.export_state())
    assert bob_restored._prev_local_pq_priv == bytearray(old_bob_pq_priv)

    # Simulate an in-flight pq_ct from Alice encapsulated to old_bob_pq_pub
    # arriving after Bob rotated local_pq_priv (with pre-rekey DH/root state).
    alice_inflight = SpqrDoubleRatchet.import_state(alice_state_after_b0)
    alice_inflight.rekey_pq()
    a_inflight = alice_inflight.encrypt(b"inflight-to-old-pq-pub")
    assert a_inflight.header.pq_ct is not None

    bob_copy_state = dict(bob_state_after_b0)
    bob_rotated_state = bob_restored.export_state()
    bob_copy_state["local_pq_priv"] = bob_rotated_state["local_pq_priv"]
    bob_copy_state["local_pq_pub"] = bob_rotated_state["local_pq_pub"]
    bob_copy_state["prev_local_pq_priv"] = bob_rotated_state["prev_local_pq_priv"]
    bob_copy = SpqrDoubleRatchet.import_state(bob_copy_state)
    assert bob_copy.decrypt(a_inflight) == b"inflight-to-old-pq-pub"
    # Not wiped yet because peer used old pq_pub.
    assert bob_copy._prev_local_pq_priv is not None

    # Normal confirmation: Alice receives b_rekey and replies with a fresh DH turn.
    assert alice.decrypt(b_rekey) == b"bob rekey"
    a_confirm = alice.encrypt(b"confirmed new pq_pub")
    assert bob_restored.decrypt(a_confirm) == b"confirmed new pq_pub"
    # Peer confirmed new pq_pub -> retained previous private key is wiped.
    assert bob_restored._prev_local_pq_priv is None

    alice.wipe()
    alice_inflight.wipe()
    bob.wipe()
    bob_restored.wipe()
    bob_copy.wipe()
    bob_mgr.wipe()


# ---------------------------------------------------------------------------
# 5. 100-Message Burst Benchmark
# ---------------------------------------------------------------------------


def test_100_message_burst_benchmark() -> None:
    cek = bytes(range(32))
    ratchet = SenderChainRatchet.from_cek(cek, "bench-chan", 1, "bench-dev")

    ck = derive_sender_chain_key_0(cek, "bench-chan", 1, "bench-dev")
    t0 = time.perf_counter()
    for _ in range(100):
        ck, _mk = step_sender_chain_key(ck)
    step_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    for i in range(100):
        ratchet.encrypt_next(f"b-{i}", "bench-author", b"ping")
    encrypt_ms = (time.perf_counter() - t1) * 1000.0

    print(
        f"[BENCH Python] 100x ratchet steps: {step_ms:.3f} ms | "
        f"100x encrypt_next: {encrypt_ms:.3f} ms"
    )
    # Python OpenSSL HKDF-SHA384 + AES-256-GCM overhead is ~1-3 ms total.
    assert step_ms < 50.0
    assert encrypt_ms < 50.0
    ratchet.wipe()


# ---------------------------------------------------------------------------
# 6. REST / WS Contract Tests
# ---------------------------------------------------------------------------


def test_phase145_ws_events() -> None:
    assert PHASE145_WS_EVENTS == ("retention_updated", "messages_expired")

    ev1 = parse_phase145_ws_event(
        {
            "type": "retention_updated",
            "payload": {"channel_id": "CH-1", "retention_mode": "disappearing", "ttl_seconds": 300},
        }
    )
    assert ev1 == {
        "type": "retention_updated",
        "channel_id": "ch-1",
        "retention_mode": "disappearing",
        "ttl_seconds": 300,
    }

    ev_server_on = parse_phase145_ws_event(
        {
            "type": "retention_updated",
            "payload": {
                "channel_id": "CH-SRV",
                "disappearing_ttl_seconds": 3600,
                "actor_user_id": "USER-ADMIN-1",
            },
        }
    )
    assert ev_server_on == {
        "type": "retention_updated",
        "channel_id": "ch-srv",
        "retention_mode": "disappearing",
        "ttl_seconds": 3600,
        "actor_user_id": "user-admin-1",
    }

    ev_server_off = parse_phase145_ws_event(
        {
            "type": "retention_updated",
            "payload": {
                "channel_id": "CH-SRV",
                "disappearing_ttl_seconds": None,
                "actor_user_id": "USER-ADMIN-1",
            },
        }
    )
    assert ev_server_off == {
        "type": "retention_updated",
        "channel_id": "ch-srv",
        "retention_mode": "persistent",
        "ttl_seconds": None,
        "actor_user_id": "user-admin-1",
    }

    ev2 = parse_phase145_ws_event(
        {
            "type": "messages_expired",
            "payload": {"dm_id": "DM-1", "message_ids": ["M-1", "M-2"], "expired_count": 2},
        }
    )
    assert ev2 == {
        "type": "messages_expired",
        "dm_id": "dm-1",
        "message_ids": ["m-1", "m-2"],
        "expired_count": 2,
    }
    assert parse_phase145_ws_event({"type": "other_event"}) is None


@pytest.mark.asyncio
async def test_phase145_rest_endpoints() -> None:
    seen: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen.append((request.method, request.url.raw_path.decode("ascii"), body))
        if request.url.path == "/api/v1/keys/prekeys":
            return httpx.Response(
                200,
                json={
                    "device_id": "dev-1",
                    "signed_prekey_id": 1,
                    "opk_added": 0,
                    "opk_remaining": 9,
                },
            )
        if request.url.path == "/api/v1/keys/prekeys/me/count":
            return httpx.Response(
                200,
                json={"device_id": "dev-1", "opk_remaining": 9, "has_signed_prekey": True},
            )
        if request.url.path == "/api/v1/keys/prekeys/bob":
            return httpx.Response(200, json={"user_id": "bob", "bundles": []})
        if request.url.path == "/api/v1/channels/chan-1/retention":
            return httpx.Response(
                200,
                json={"channel_id": "chan-1", "disappearing_ttl_seconds": 3600},
            )
        if request.url.path == "/api/v1/dms/dm-1/retention":
            return httpx.Response(
                200, json={"channel_id": "dm-1", "disappearing_ttl_seconds": None}
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://campfire.test", access_token="tok", transport=transport
    ) as client:
        res1 = await client.upload_prekeys(
            {
                "device_id": "dev-1",
                "signed_prekey_id": 1,
                "spk_x25519_pub_b64": "aa",
                "spk_mlkem_pub_b64": "bb",
                "spk_sig_b64": "cc",
                "one_time_prekeys": [],
            }
        )
        assert res1["opk_remaining"] == 9

        res2 = await client.get_my_prekey_count()
        assert res2["opk_remaining"] == 9
        assert res2["has_signed_prekey"] is True

        res3 = await client.claim_user_prekeys("BOB")
        assert res3["user_id"] == "bob"

        res4 = await client.set_channel_retention("CHAN-1", 3600)
        assert res4["disappearing_ttl_seconds"] == 3600

        res5 = await client.set_dm_retention("DM-1", None)
        assert res5["disappearing_ttl_seconds"] is None

        with pytest.raises(ValueError):
            await client.set_channel_retention("chan-1", 60)
        with pytest.raises(ValueError):
            await client.set_dm_retention("dm-1", 2_592_001)

    assert [m for m, _, _ in seen] == ["POST", "GET", "GET", "PUT", "PUT"]
    assert seen[0][1] == "/api/v1/keys/prekeys"
    assert seen[1][1] == "/api/v1/keys/prekeys/me/count"
    assert seen[2][1] == "/api/v1/keys/prekeys/bob"
    assert seen[3][1] == "/api/v1/channels/chan-1/retention"
    assert seen[3][2] == {"disappearing_ttl_seconds": 3600}
    assert seen[4][1] == "/api/v1/dms/dm-1/retention"
    assert seen[4][2] == {"disappearing_ttl_seconds": None}
