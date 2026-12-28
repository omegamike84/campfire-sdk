"""Phase 16 Wave 16.1 tests: Merkle-Batch CEK, PQ-TreeKEM v2, REST helpers, & benchmarks."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    CEK_MERKLE_BATCH_SIG_DOMAIN,
    CEK_MERKLE_LEAF_DOMAIN,
    CEK_MERKLE_NODE_DOMAIN,
    PQC_MERKLE_BATCH_PROFILE,
    PQC_SUITE_TREEKEM_V2,
    TREEKEM_CEK_INFO,
    TREEKEM_COMMIT_SIG_DOMAIN,
    TREEKEM_NODE_PRIV_AAD_PREFIX,
    TREEKEM_NODE_PRIV_INFO,
    TREEKEM_PATH_INFO,
    TREEKEM_WRAP_AAD_PREFIX,
    TREEKEM_WRAP_INFO,
    CampfireClient,
    TreeKemState,
    apply_treekem_commit,
    build_cek_envelope_sig_payload,
    build_merkle_envelope_batch,
    build_merkle_root_sig_payload,
    build_treekem_commit_sig_payload,
    create_treekem_commit,
    max_merkle_proof_depth,
    treekem_capacity,
    treekem_leaf_node_index,
    verify_merkle_envelope_batch,
    verify_merkle_envelope_proof,
    verify_treekem_commit_sig,
)
from campfire_sdk.crypto import (
    AES256GCM_KEY_LEN,
    HYBRID_KEM_CT_LEN,
    HYBRID_SIG_LEN,
    MSG_SIG_DOMAIN,
    DecryptionError,
    b64_decode,
    b64_encode,
    kem_keygen,
    sig_keygen,
    sig_sign,
    sig_verify,
    wrap_cek_envelope,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_scale_v2_vectors.json"


def _load_vectors() -> dict[str, Any]:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _member_privs_for_leaf(
    all_privs: dict[int, bytes], leaf_idx: int, leaf_count: int
) -> dict[int, bytes]:
    node_idx = treekem_leaf_node_index(leaf_idx, leaf_count)
    privs = {node_idx: all_privs[node_idx]}
    cur = node_idx
    while cur > 0:
        cur = (cur - 1) // 2
        privs[cur] = all_privs[cur]
    return privs


# ---------------------------------------------------------------------------
# 1. Normative Vector Parity Tests (Merkle-Batch + PQ-TreeKEM v2)
# ---------------------------------------------------------------------------


def test_vector_constants_match_canonical_spec() -> None:
    vec = _load_vectors()
    c = vec["constants"]
    assert c["merkle_batch_profile"] == PQC_MERKLE_BATCH_PROFILE
    assert c["cek_merkle_leaf_domain"] == CEK_MERKLE_LEAF_DOMAIN.decode("ascii")
    assert c["cek_merkle_node_domain"] == CEK_MERKLE_NODE_DOMAIN.decode("ascii")
    assert c["cek_merkle_batch_sig_domain"] == CEK_MERKLE_BATCH_SIG_DOMAIN.decode("ascii")
    assert c["treekem_suite_version"] == PQC_SUITE_TREEKEM_V2
    assert c["treekem_path_info"] == TREEKEM_PATH_INFO.decode("ascii")
    assert c["treekem_cek_info"] == TREEKEM_CEK_INFO.decode("ascii")
    assert c["treekem_node_priv_info"] == TREEKEM_NODE_PRIV_INFO.decode("ascii")
    assert c["treekem_node_priv_aad_prefix"] == TREEKEM_NODE_PRIV_AAD_PREFIX.decode("ascii")
    assert c["treekem_wrap_info"] == TREEKEM_WRAP_INFO.decode("ascii")
    assert c["treekem_wrap_aad_prefix"] == TREEKEM_WRAP_AAD_PREFIX.decode("ascii")
    assert c["treekem_commit_sig_domain"] == TREEKEM_COMMIT_SIG_DOMAIN.decode("ascii")


def test_merkle_batch_vector_and_odd_promotion() -> None:
    vec = _load_vectors()["merkle_batch"]
    pub = b64_decode(vec["sender_ik_sig_pub_b64"])
    batch_sig = b64_decode(vec["batch_sig_b64"])
    root_bytes = bytes.fromhex(vec["merkle_root_hex"])

    # Odd trailing node promotion on 5 leaves gives depths [3, 3, 3, 3, 1].
    depths = [len(env["merkle_proof"]) for env in vec["envelopes"]]
    assert depths == [3, 3, 3, 3, 1]
    assert max_merkle_proof_depth(5) == 3

    # Exact 92-byte root signature payload.
    payload = build_merkle_root_sig_payload(
        vec["channel_id"],
        vec["epoch"],
        vec["sender_device_id"],
        root_bytes,
        vec["leaf_count"],
    )
    assert len(payload) == 92
    assert payload.hex() == vec["root_sig_payload_hex"]

    # Single domain prefix framing: valid under CEK_MERKLE_BATCH_SIG_DOMAIN ONLY.
    assert sig_verify(pub, payload, batch_sig, domain_prefix=CEK_MERKLE_BATCH_SIG_DOMAIN)
    assert not sig_verify(pub, payload, batch_sig, domain_prefix=MSG_SIG_DOMAIN)
    assert not sig_verify(
        pub, payload, batch_sig, domain_prefix=MSG_SIG_DOMAIN + CEK_MERKLE_BATCH_SIG_DOMAIN
    )

    # Full batch verification passes.
    assert verify_merkle_envelope_batch(
        channel_id=vec["channel_id"],
        epoch=vec["epoch"],
        sender_device_id=vec["sender_device_id"],
        merkle_root=vec["merkle_root_hex"],
        batch_sig=vec["batch_sig_b64"],
        leaf_count=vec["leaf_count"],
        sender_ik_sig_pub=pub,
        envelopes=vec["envelopes"],
    )

    # Tampered proof rejected.
    idx = vec["tampered_proof_envelope_index"]
    env0 = vec["envelopes"][idx]
    sig_payload0 = build_cek_envelope_sig_payload(
        vec["channel_id"],
        vec["epoch"],
        vec["sender_device_id"],
        env0["recipient_device_id"],
        b64_decode(env0["kem_ciphertext_b64"]),
        b64_decode(env0["wrapped_cek_b64"]),
    )
    assert verify_merkle_envelope_proof(
        sig_payload0, env0["merkle_proof"], vec["merkle_root_hex"], leaf_count=5
    )
    assert not verify_merkle_envelope_proof(
        sig_payload0, vec["tampered_proof"], vec["merkle_root_hex"], leaf_count=5
    )

    # Tampered leaf count rejected.
    assert not verify_merkle_envelope_batch(
        channel_id=vec["channel_id"],
        epoch=vec["epoch"],
        sender_device_id=vec["sender_device_id"],
        merkle_root=vec["merkle_root_hex"],
        batch_sig=vec["batch_sig_b64"],
        leaf_count=vec["tampered_leaf_count"],
        sender_ik_sig_pub=pub,
        envelopes=vec["envelopes"],
    )

    # Strict format & depth checks.
    assert not verify_merkle_envelope_proof(
        sig_payload0,
        env0["merkle_proof"] + [{"hash": "00" * 48, "side": "R"}],
        vec["merkle_root_hex"],
        leaf_count=5,
    )
    assert not verify_merkle_envelope_proof(
        sig_payload0,
        [{"hash": env0["merkle_proof"][0]["hash"].upper(), "side": "R"}],
        vec["merkle_root_hex"],
    )
    assert not verify_merkle_envelope_proof(
        sig_payload0,
        [{"hash": "00" * 48, "side": "X"}],
        vec["merkle_root_hex"],
    )
    assert not verify_merkle_envelope_proof(
        sig_payload0,
        [{"hash": "00" * 48, "side": "R", "extra": 1}],
        vec["merkle_root_hex"],
    )


def test_merkle_batch_single_and_two_leaf_roundtrip() -> None:
    sig_kp = sig_keygen()
    channel_id = "11111111-2222-4333-8444-555555555555"
    sender_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    cek = bytes([0x42] * AES256GCM_KEY_LEN)

    for count in (1, 2):
        envs = []
        for i in range(count):
            rec_id = f"00000000-0000-4000-8000-{i + 1:012x}"
            rec_kp = kem_keygen()
            w = wrap_cek_envelope(
                cek=cek,
                channel_id=channel_id,
                epoch=1,
                sender_device_id=sender_id,
                recipient_device_id=rec_id,
                recipient_dk_kem_pub=rec_kp.public_key,
                sender_ik_sig_priv=sig_kp.private_key,
            )
            envs.append(
                {
                    "recipient_device_id": rec_id,
                    "kem_ciphertext": w.kem_ciphertext,
                    "wrapped_cek": w.wrapped_cek,
                }
            )
        batch = build_merkle_envelope_batch(
            channel_id=channel_id,
            epoch=1,
            sender_device_id=sender_id,
            envelopes=envs,
            sender_ik_sig_priv=sig_kp.private_key,
        )
        assert batch["leaf_count"] == count
        if count == 1:
            assert batch["envelopes"][0]["merkle_proof"] == []
        assert verify_merkle_envelope_batch(
            channel_id=channel_id,
            epoch=1,
            sender_device_id=sender_id,
            merkle_root=batch["merkle_root_hex"],
            batch_sig=batch["batch_sig_b64"],
            leaf_count=count,
            sender_ik_sig_pub=sig_kp.public_key,
            envelopes=batch["envelopes"],
        )


def test_treekem_v2_vector_parity_and_removal() -> None:
    vec = _load_vectors()["treekem_v2"]
    sender_pub = b64_decode(vec["sender_ik_sig_pub_b64"])
    commit = vec["commit_payload"]
    expected_cek = bytes.fromhex(vec["expected_cek_hex"])

    # Canonical JSON payload matches byte-for-byte.
    sig_payload = build_treekem_commit_sig_payload(
        channel_id=commit["channel_id"],
        epoch=commit["epoch"],
        leaf_count=commit["leaf_count"],
        sender_device_id=commit["sender_device_id"],
        removed_leaf_indices=commit["removed_leaf_indices"],
        updated_nodes=commit["updated_nodes"],
        copath_ciphertexts=commit["copath_ciphertexts"],
    )
    assert sig_payload == b64_decode(vec["canonical_sig_payload_b64"])

    # Single domain prefix framing: valid under TREEKEM_COMMIT_SIG_DOMAIN ONLY.
    sig = b64_decode(commit["sender_sig_b64"])
    assert sig_verify(sender_pub, sig_payload, sig, domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN)
    assert not sig_verify(sender_pub, sig_payload, sig, domain_prefix=MSG_SIG_DOMAIN)
    assert not sig_verify(
        sender_pub, sig_payload, sig, domain_prefix=MSG_SIG_DOMAIN + TREEKEM_COMMIT_SIG_DOMAIN
    )
    assert verify_treekem_commit_sig(commit, sender_pub)

    # Exactly 3 copath ciphertexts for 8 leaves with 1 removal: (0, 2), (1, 9), (3, 8).
    assert [(c["node_idx"], c["target_node_idx"]) for c in commit["copath_ciphertexts"]] == [
        (0, 2),
        (1, 9),
        (3, 8),
    ]

    node_pubs = {int(k): b64_decode(v) for k, v in vec["initial_node_pubs_b64"].items()}
    node_privs = {int(k): b64_decode(v) for k, v in vec["initial_node_privs_b64"].items()}

    # All non-removed leaves (1, 2, 4, 5, 6, 7) derive identical CEK.
    for leaf_idx in (1, 2, 4, 5, 6, 7):
        state = TreeKemState(
            channel_id=vec["channel_id"],
            epoch=vec["prev_epoch"],
            leaf_count=vec["leaf_count"],
            node_pubs=node_pubs,
            own_leaf_idx=leaf_idx,
            node_privs=_member_privs_for_leaf(node_privs, leaf_idx, vec["leaf_count"]),
        )
        derived, new_state = apply_treekem_commit(state, commit, sender_pub)
        assert derived == expected_cek
        assert new_state.epoch == vec["epoch"]
        # Removed leaf 3 (node 10) and dirty unrefreshed node 4 must be blanked.
        assert 10 not in new_state.node_pubs
        assert 4 not in new_state.node_pubs

    # Removed leaf 3 fails to decrypt.
    removed_state = TreeKemState(
        channel_id=vec["channel_id"],
        epoch=vec["prev_epoch"],
        leaf_count=vec["leaf_count"],
        node_pubs=node_pubs,
        own_leaf_idx=3,
        node_privs=_member_privs_for_leaf(node_privs, 3, vec["leaf_count"]),
    )
    with pytest.raises(DecryptionError, match="removed"):
        apply_treekem_commit(removed_state, commit, sender_pub)

    # Even if a tampered commit omitted leaf 3 from removed_leaf_indices, no wrap targets it.
    tampered_commit = dict(commit)
    tampered_commit["removed_leaf_indices"] = []
    assert not verify_treekem_commit_sig(tampered_commit, sender_pub)

    # Confirm zero copath targets lie on removed leaf 3's path (nodes 10, 4, 1, 0).
    removed_path = {10, 4, 1, 0}
    copath_targets = {c["target_node_idx"] for c in commit["copath_ciphertexts"]}
    assert removed_path.isdisjoint(copath_targets)


def test_treekem_blank_resolution_and_chained_commit() -> None:
    channel_id = "22222222-3333-4444-8555-666666666666"
    sig_kp0 = sig_keygen()
    sig_kp1 = sig_keygen()
    leaf_count = 4
    leaf_kps = {i: kem_keygen() for i in range(leaf_count)}
    # Blank internal nodes: only leaf pubkeys exist initially (nodes 3..6).
    leaf_pubs = {treekem_leaf_node_index(i, leaf_count): leaf_kps[i].public_key for i in range(4)}

    state0 = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=leaf_pubs,
        own_leaf_idx=0,
        node_privs={treekem_leaf_node_index(0, leaf_count): leaf_kps[0].private_key},
    )
    commit1, cek1, _ = create_treekem_commit(
        state0,
        updater_leaf_idx=0,
        epoch=1,
        sender_device_id="aaaaaaaa-0000-4000-8000-000000000001",
        sender_ik_sig_priv=sig_kp0.private_key,
        removed_leaf_indices=[2],
    )
    # Leaf 1 (node 4) and leaf 3 (node 6) decrypt; leaf 2 (node 5) is removed.
    state1 = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=leaf_pubs,
        own_leaf_idx=1,
        node_privs={treekem_leaf_node_index(1, leaf_count): leaf_kps[1].private_key},
    )
    state3 = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=leaf_pubs,
        own_leaf_idx=3,
        node_privs={treekem_leaf_node_index(3, leaf_count): leaf_kps[3].private_key},
    )
    d1, state1_next = apply_treekem_commit(state1, commit1, sig_kp0.public_key)
    d3, state3_next = apply_treekem_commit(state3, commit1, sig_kp0.public_key)
    assert d1 == cek1
    assert d3 == cek1

    # Chained epoch 2 commit from leaf 1 — node 1 and node 0 are now populated!
    commit2, cek2, _ = create_treekem_commit(
        state1_next,
        updater_leaf_idx=1,
        epoch=2,
        sender_device_id="aaaaaaaa-0000-4000-8000-000000000002",
        sender_ik_sig_priv=sig_kp1.private_key,
    )
    assert cek2 != cek1
    d3_ep2, _ = apply_treekem_commit(state3_next, commit2, sig_kp1.public_key)
    assert d3_ep2 == cek2


# ---------------------------------------------------------------------------
# 2. REST Client Helper Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_phase16_rest_client_helpers() -> None:
    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        calls.append((request.method, str(request.url.raw_path.decode("ascii")), body))
        return httpx.Response(200, json={"ok": True, "path": request.url.path})

    transport = httpx.MockTransport(handler)
    client = CampfireClient("https://cf.example", access_token="tok-test", transport=transport)
    ch = "11111111-2222-4333-8444-555555555555"
    sender = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    root = bytes([0xAB] * 48)
    root_b64 = b64_encode(root)
    sig = bytes([0xCD] * HYBRID_SIG_LEN)
    sig_b64 = b64_encode(sig)
    proof_hash_upper = "AA" * 48
    envs = [
        {
            "recipient_device_id": sender.upper(),
            "kem_ciphertext_b64": "AA==",
            "wrapped_cek_b64": "BB==",
            "leaf_hash_hex": "ff" * 48,
            "merkle_proof": [{"hash": proof_hash_upper, "side": "L"}],
        }
    ]
    commit_with_extras = {
        "pqc_suite_version": PQC_SUITE_TREEKEM_V2,
        "channel_id": ch,
        "epoch": 2,
        "sender_device_id": sender.upper(),
        "leaf_count": 4,
        "removed_leaf_indices": [2],
        "updated_nodes": [
            {
                "node_idx": 1,
                "node_pub_b64": "CC==",
                "encrypted_node_priv_b64": "DD==",
                "device_id": sender.upper(),
                "extra_node_field": "drop-me",
            }
        ],
        "copath_ciphertexts": [
            {
                "node_idx": 1,
                "target_node_idx": 4,
                "kem_ciphertext_b64": "EE==",
                "wrapped_path_secret_b64": "FF==",
                "extra_ct_field": "drop-me",
            }
        ],
        "sender_sig_b64": sig_b64,
        "unexpected_extra": True,
    }

    try:
        res1 = await client.upload_envelopes_merkle(ch, 5, sender, envs, root, sig, 1)
        assert res1["ok"] is True
        res1_hex = await client.upload_envelopes_merkle(
            ch,
            5,
            sender,
            envs,
            leaf_count=1,
            merkle_root_hex=root.hex(),
            batch_sig_b64=sig_b64,
        )
        assert res1_hex["ok"] is True
        res2 = await client.get_channel_treekem_state(ch)
        assert res2["ok"] is True
        res3 = await client.commit_channel_treekem(ch, commit_with_extras)
        assert res3["ok"] is True
        res4 = await client.list_channel_treekem_commits(ch, since_epoch=3)
        assert res4["ok"] is True
    finally:
        await client.close()

    expected_upload_body = {
        "mode": "merkle_batch",
        "epoch": 5,
        "sender_device_id": sender,
        "merkle_root": root_b64,
        "batch_sig": sig_b64,
        "leaf_count": 1,
        "envelopes": [
            {
                "recipient_device_id": sender,
                "kem_ciphertext": "AA==",
                "wrapped_cek": "BB==",
                "merkle_proof": [{"hash": proof_hash_upper.lower(), "side": "L"}],
            }
        ],
    }
    assert calls[0][0] == "POST"
    assert calls[0][1] == f"/api/v1/channels/{ch}/keys/envelopes"
    assert calls[0][2] == expected_upload_body
    assert set(calls[0][2].keys()) == {
        "mode",
        "epoch",
        "sender_device_id",
        "merkle_root",
        "batch_sig",
        "leaf_count",
        "envelopes",
    }
    assert set(calls[0][2]["envelopes"][0].keys()) == {
        "recipient_device_id",
        "kem_ciphertext",
        "wrapped_cek",
        "merkle_proof",
    }
    assert calls[1][2] == expected_upload_body

    assert calls[2] == ("GET", f"/api/v1/channels/{ch}/keys/tree", None)
    assert calls[3][0] == "POST"
    assert calls[3][1] == f"/api/v1/channels/{ch}/keys/tree/commit"
    assert calls[3][2] == {
        "epoch": 2,
        "sender_device_id": sender,
        "leaf_count": 4,
        "removed_leaf_indices": [2],
        "updated_nodes": [
            {
                "node_idx": 1,
                "node_pub_b64": "CC==",
                "encrypted_node_priv_b64": "DD==",
                "device_id": sender,
            }
        ],
        "copath_ciphertexts": [
            {
                "node_idx": 1,
                "target_node_idx": 4,
                "kem_ciphertext_b64": "EE==",
                "wrapped_path_secret_b64": "FF==",
            }
        ],
        "sender_sig_b64": sig_b64,
    }
    assert "pqc_suite_version" not in calls[3][2]
    assert "channel_id" not in calls[3][2]
    assert calls[4] == ("GET", f"/api/v1/channels/{ch}/keys/tree/commits?since_epoch=3", None)


def test_treekem_epoch_rollback_and_removed_leaf_reinsertion_rejected() -> None:
    vec = _load_vectors()["treekem_v2"]
    sender_pub = b64_decode(vec["sender_ik_sig_pub_b64"])
    commit = vec["commit_payload"]
    node_pubs = {int(k): b64_decode(v) for k, v in vec["initial_node_pubs_b64"].items()}
    node_privs = {int(k): b64_decode(v) for k, v in vec["initial_node_privs_b64"].items()}

    # Epoch equal to or less than current state.epoch must be rejected.
    for current_epoch in (commit["epoch"], commit["epoch"] + 2):
        stale_state = TreeKemState(
            channel_id=vec["channel_id"],
            epoch=current_epoch,
            leaf_count=vec["leaf_count"],
            node_pubs=node_pubs,
            own_leaf_idx=1,
            node_privs=_member_privs_for_leaf(node_privs, 1, vec["leaf_count"]),
        )
        with pytest.raises(DecryptionError, match="epoch"):
            apply_treekem_commit(stale_state, commit, sender_pub)

    # Signed commit that re-inserts a removed leaf node in updated_nodes must be rejected.
    channel_id = "44444444-5555-4666-8777-888888888888"
    sender_id = "aaaaaaaa-0000-4000-8000-000000000001"
    sig_kp = sig_keygen()
    leaf_count = 4
    kps = {i: kem_keygen() for i in range(leaf_count)}
    leaf_pubs = {treekem_leaf_node_index(i, leaf_count): kps[i].public_key for i in range(4)}
    state0 = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=leaf_pubs,
        own_leaf_idx=0,
        node_privs={treekem_leaf_node_index(0, leaf_count): kps[0].private_key},
    )
    bad_commit, _, _ = create_treekem_commit(
        state0,
        updater_leaf_idx=0,
        epoch=1,
        sender_device_id=sender_id,
        sender_ik_sig_priv=sig_kp.private_key,
        removed_leaf_indices=[2],
    )
    # Leaf 2 maps to node index (4 - 1) + 2 = 5.
    removed_node_idx = treekem_leaf_node_index(2, leaf_count)
    assert removed_node_idx == 5
    bad_commit["updated_nodes"].append(
        {
            "node_idx": removed_node_idx,
            "node_pub_b64": b64_encode(kps[2].public_key),
            "encrypted_node_priv_b64": b64_encode(b"\x00" * 40),
        }
    )
    bad_payload = build_treekem_commit_sig_payload(
        channel_id=bad_commit["channel_id"],
        epoch=bad_commit["epoch"],
        leaf_count=bad_commit["leaf_count"],
        sender_device_id=bad_commit["sender_device_id"],
        removed_leaf_indices=bad_commit["removed_leaf_indices"],
        updated_nodes=bad_commit["updated_nodes"],
        copath_ciphertexts=bad_commit["copath_ciphertexts"],
    )
    bad_commit["sender_sig_b64"] = b64_encode(
        sig_sign(sig_kp.private_key, bad_payload, domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN)
    )

    assert not verify_treekem_commit_sig(bad_commit, sig_kp.public_key)
    state1 = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=leaf_pubs,
        own_leaf_idx=1,
        node_privs={treekem_leaf_node_index(1, leaf_count): kps[1].private_key},
    )
    with pytest.raises(DecryptionError, match="re-insert"):
        apply_treekem_commit(state1, bad_commit, sig_kp.public_key)


@pytest.mark.parametrize("leaf_count", [1, 3, 5])
def test_treekem_single_and_non_power_of_two_leaf_counts(leaf_count: int) -> None:
    channel_id = "55555555-6666-4777-8888-999999999999"
    sender_id = "bbbbbbbb-0000-4000-8000-000000000001"
    sig_kp = sig_keygen()
    kps = {i: kem_keygen() for i in range(leaf_count)}
    leaf_pubs = {
        treekem_leaf_node_index(i, leaf_count): kps[i].public_key for i in range(leaf_count)
    }

    updater = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=leaf_pubs,
        own_leaf_idx=0,
        node_privs={treekem_leaf_node_index(0, leaf_count): kps[0].private_key},
    )
    removed = [leaf_count - 1] if leaf_count >= 3 else []
    commit, cek, new_updater = create_treekem_commit(
        updater,
        updater_leaf_idx=0,
        epoch=1,
        sender_device_id=sender_id,
        sender_ik_sig_priv=sig_kp.private_key,
        removed_leaf_indices=removed,
    )
    assert len(cek) == AES256GCM_KEY_LEN
    assert verify_treekem_commit_sig(commit, sig_kp.public_key)
    assert new_updater.epoch == 1

    if leaf_count == 1:
        assert commit["updated_nodes"] == []
        assert commit["copath_ciphertexts"] == []
        return

    for leaf_idx in range(1, leaf_count):
        member = TreeKemState(
            channel_id=channel_id,
            epoch=0,
            leaf_count=leaf_count,
            node_pubs=leaf_pubs,
            own_leaf_idx=leaf_idx,
            node_privs={treekem_leaf_node_index(leaf_idx, leaf_count): kps[leaf_idx].private_key},
        )
        if leaf_idx in removed:
            with pytest.raises(DecryptionError, match="removed"):
                apply_treekem_commit(member, commit, sig_kp.public_key)
        else:
            derived, next_member = apply_treekem_commit(member, commit, sig_kp.public_key)
            assert derived == cek
            assert next_member.epoch == 1
            for r in removed:
                assert treekem_leaf_node_index(r, leaf_count) not in next_member.node_pubs


# ---------------------------------------------------------------------------
# 3. 10,000-Leaf Scale Benchmarks (Merkle Batch & PQ-TreeKEM)
# ---------------------------------------------------------------------------


def test_benchmark_10000_leaf_merkle_batch_and_treekem() -> None:
    leaf_count = 10_000
    channel_id = "99999999-8888-4777-8666-555555555555"
    sender_id = "11111111-1111-4111-8111-111111111111"
    sig_kp = sig_keygen()

    # --- 10,000-leaf Merkle batch ---
    dummy_ct = b64_encode(b"\x01" * HYBRID_KEM_CT_LEN)
    dummy_wrap = b64_encode(b"\x02" * 60)
    envelopes = [
        {
            "recipient_device_id": f"00000000-0000-4000-8000-{i + 1:012x}",
            "kem_ciphertext_b64": dummy_ct,
            "wrapped_cek_b64": dummy_wrap,
        }
        for i in range(leaf_count)
    ]

    t0 = time.perf_counter()
    batch = build_merkle_envelope_batch(
        channel_id=channel_id,
        epoch=1,
        sender_device_id=sender_id,
        envelopes=envelopes,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    merkle_ms = (time.perf_counter() - t0) * 1000.0

    single_sig_bytes = len(b64_decode(batch["batch_sig_b64"]))
    naive_sig_bytes = leaf_count * HYBRID_SIG_LEN
    reduction_pct = (1.0 - single_sig_bytes / naive_sig_bytes) * 100.0
    assert single_sig_bytes == HYBRID_SIG_LEN
    assert reduction_pct >= 75.0
    assert batch["leaf_count"] == leaf_count

    # Verify root signature & boundary leaf proofs (leaf 0 and leaf 9999).
    assert verify_merkle_envelope_batch(
        channel_id=channel_id,
        epoch=1,
        sender_device_id=sender_id,
        merkle_root=batch["merkle_root_hex"],
        batch_sig=batch["batch_sig_b64"],
        leaf_count=leaf_count,
        sender_ik_sig_pub=sig_kp.public_key,
    )
    for check_idx in (0, leaf_count - 1):
        env = batch["envelopes"][check_idx]
        sig_payload = build_cek_envelope_sig_payload(
            channel_id,
            1,
            sender_id,
            env["recipient_device_id"],
            b64_decode(env["kem_ciphertext_b64"]),
            b64_decode(env["wrapped_cek_b64"]),
        )
        assert verify_merkle_envelope_proof(
            sig_payload, env["merkle_proof"], batch["merkle_root_hex"], leaf_count=leaf_count
        )

    # --- 10,000-leaf PQ-TreeKEM commit ---
    cap = treekem_capacity(leaf_count)
    assert cap == 16384
    shared_kp = kem_keygen()
    total_nodes = 2 * cap - 1
    node_pubs = {idx: shared_kp.public_key for idx in range(total_nodes)}
    state = TreeKemState(
        channel_id=channel_id,
        epoch=0,
        leaf_count=leaf_count,
        node_pubs=node_pubs,
        own_leaf_idx=0,
        node_privs={treekem_leaf_node_index(0, leaf_count): shared_kp.private_key},
    )

    t1 = time.perf_counter()
    commit, cek, _ = create_treekem_commit(
        state,
        updater_leaf_idx=0,
        epoch=1,
        sender_device_id=sender_id,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    treekem_ms = (time.perf_counter() - t1) * 1000.0

    assert len(cek) == AES256GCM_KEY_LEN
    assert len(commit["copath_ciphertexts"]) <= 14
    assert len(commit["updated_nodes"]) == 14
    assert verify_treekem_commit_sig(commit, sig_kp.public_key)

    print(
        f"\n[Phase16 Bench N={leaf_count}] "
        f"Merkle={merkle_ms:.1f}ms sig={single_sig_bytes}B vs {naive_sig_bytes}B "
        f"({reduction_pct:.4f}% reduction); "
        f"TreeKEM={treekem_ms:.1f}ms copath_wraps={len(commit['copath_ciphertexts'])}"
    )
