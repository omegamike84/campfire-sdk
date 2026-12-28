"""Phase 16.6 tests: TOFU forget/repin, M-of-N migration auto-follow, live TreeKEM & SPQR."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from campfire_sdk import CampfireBot, CampfireClient, TofuPinStore, crypto, scale_pq
from campfire_sdk.client import CampfireClientError, TofuKeyMismatchError
from campfire_sdk.ratchet import SpqrDoubleRatchet, _x25519_keygen


def test_tofu_forget_and_repin(tmp_path) -> None:
    store_path = tmp_path / "pins.json"
    store = TofuPinStore(store_path)
    fp1 = "aa" * 48
    fp2 = "bb" * 48
    store.verify_and_pin("server:https://a.example", fp1)
    with pytest.raises(TofuKeyMismatchError):
        store.verify_and_pin("server:https://a.example", fp2)
    assert store.forget_pin("server:https://a.example") is True
    assert store.forget_pin("server:https://a.example") is False
    store.repin_key("server:https://a.example", fp2)
    reloaded = TofuPinStore(store_path)
    assert reloaded.get("server:https://a.example") == fp2


@pytest.mark.asyncio
async def test_bot_migration_rejects_m_minus_1_and_follows_quorum() -> None:
    stew_kps = [crypto.sig_keygen() for _ in range(3)]
    stewards = [
        {
            "steward_sig_fp": crypto.sig_fingerprint_sha384(kp.public_key).hex(),
            "steward_sig_pub": crypto.b64_encode(kp.public_key),
        }
        for kp in stew_kps
    ]
    cid = crypto.compute_community_id(2, [s["steward_sig_fp"] for s in stewards])
    new_srv = crypto.sig_keygen()
    new_fp = crypto.sig_fingerprint_sha384(new_srv.public_key).hex()

    payload = crypto.build_migration_cert_payload(
        community_id=cid,
        old_domain="old.example",
        new_domain="new.example",
        new_api_base_url="https://new.example",
        new_server_sig_pub=new_srv.public_key,
        new_server_sig_fp=new_fp,
        monotonic_seq=1,
        threshold=2,
        issued_at=1766880000,
        reason="cutover",
    )
    cert_1_sig = {
        **payload,
        "quorum_sigs": [crypto.sign_migration_cert(payload, stew_kps[0].private_key)],
    }
    cert_2_sig = {
        **payload,
        "quorum_sigs": [
            crypto.sign_migration_cert(payload, stew_kps[0].private_key),
            crypto.sign_migration_cert(payload, stew_kps[1].private_key),
        ],
    }

    client = CampfireClient(
        "https://old.example",
        access_token="tok",
        user_id="01950000-0000-7000-8000-00000000u001",
        device_id="01950000-0000-7000-8000-00000000dev1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
    )
    client.pin_community_root(
        {"community_id": cid, "quorum_threshold": 2, "stewards": stewards}
    )
    bot = CampfireBot(client)
    seen: list[dict[str, Any]] = []

    @bot.on_migration
    async def _on_mig(verified: dict[str, Any]) -> None:
        seen.append(verified)

    try:
        # (M-1) = 1 sig MUST be rejected without mutating base_url
        await bot.handle_event(
            {"type": "community_migration_announced", "payload": {"cert": cert_1_sig}}
        )
        assert client.base_url == "https://old.example"
        assert seen == []

        # M = 2 sigs MUST succeed and update base_url + pin
        await bot.handle_event(
            {"type": "community_migration_announced", "payload": {"cert": cert_2_sig}}
        )
        assert client.base_url == "https://new.example"
        assert client.tofu.get("server:https://new.example") == new_fp
        assert len(seen) == 1

        # Replay of monotonic_seq == 1 MUST be rejected
        with pytest.raises(crypto.CampfireCryptoError):
            client.verify_and_apply_domain_migration(cert_2_sig)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_bot_treekem_commit_ws_sync() -> None:
    ch_id = "01950000-0000-7000-8000-00000000c100"
    alice_sig = crypto.sig_keygen()
    alice_dev = "01950000-0000-7000-8000-00000000d0a1"
    alice_kem = crypto.kem_keygen()
    bob_dev = "01950000-0000-7000-8000-00000000d0b2"
    bob_kem = crypto.kem_keygen()

    alice_self_sig = crypto.sign_device_self_sig(
        alice_sig.private_key, alice_dev, alice_sig.public_key, alice_kem.public_key
    )
    cap = scale_pq.treekem_capacity(2)
    alice_leaf = scale_pq.treekem_leaf_node_index(0, 2)
    bob_leaf = scale_pq.treekem_leaf_node_index(1, 2)
    assert cap == 2
    tree_state_alice = scale_pq.TreeKemState(
        channel_id=ch_id,
        epoch=1,
        leaf_count=2,
        own_leaf_idx=0,
        node_pubs={alice_leaf: alice_kem.public_key, bob_leaf: bob_kem.public_key},
        node_privs={alice_leaf: alice_kem.private_key},
    )
    tree_state_bob = scale_pq.TreeKemState(
        channel_id=ch_id,
        epoch=1,
        leaf_count=2,
        own_leaf_idx=1,
        node_pubs={alice_leaf: alice_kem.public_key, bob_leaf: bob_kem.public_key},
        node_privs={bob_leaf: bob_kem.private_key},
    )
    commit, cek_alice, _next_alice = scale_pq.create_treekem_commit(
        state=tree_state_alice,
        updater_leaf_idx=0,
        sender_device_id=alice_dev,
        sender_ik_sig_priv=alice_sig.private_key,
        epoch=2,
        removed_leaf_indices=[],
    )

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/keys"):
            return httpx.Response(
                200,
                json=[
                    {
                        "device_id": alice_dev,
                        "user_id": "01950000-0000-7000-8000-00000000u0a1",
                        "ik_sig_pub": crypto.b64_encode(alice_sig.public_key),
                        "dk_kem_pub": crypto.b64_encode(alice_kem.public_key),
                        "device_self_sig": crypto.b64_encode(alice_self_sig),
                        "fingerprint_sha384": crypto.sig_fingerprint_sha384(
                            alice_sig.public_key
                        ).hex(),
                    }
                ],
            )
        if req.url.path.endswith("/keys/tree/commits"):
            return httpx.Response(
                200,
                json={
                    "channel_id": ch_id,
                    "commits": [
                        {
                            "channel_id": ch_id,
                            "epoch": 2,
                            "sender_device_id": alice_dev,
                            "leaf_count": 2,
                            "commit_json": commit,
                            "commit_sig": commit["sender_sig_b64"],
                        }
                    ],
                },
            )
        return httpx.Response(200, json={})

    client = CampfireClient(
        "https://tree.example",
        access_token="tok",
        user_id="01950000-0000-7000-8000-00000000u0b2",
        device_id=bob_dev,
        transport=httpx.MockTransport(handler),
    )
    client.set_treekem_state(ch_id, tree_state_bob)
    bot = CampfireBot(client)
    try:
        await bot.handle_event(
            {
                "type": "treekem_commit",
                "payload": {"channel_id": ch_id, "epoch": 2, "sender_device_id": alice_dev},
            }
        )
        assert client.get_channel_cek(ch_id, 2) == cek_alice
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_client_spqr_rejects_unratcheted_deniable() -> None:
    dm_id = "01950000-0000-7000-8000-00000000d666"
    sig_kp = crypto.sig_keygen()
    client = CampfireClient(
        "https://dm.example",
        access_token="tok",
        user_id="01950000-0000-7000-8000-00000000u001",
        device_id="01950000-0000-7000-8000-00000000dev1",
        sig_keypair=sig_kp,
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                201,
                json={
                    **json.loads(r.content.decode("utf-8")),
                    "channel_id": dm_id,
                    "author_id": "01950000-0000-7000-8000-00000000u001",
                },
            )
        ),
    )
    client.set_channel_cek(dm_id, 1, b"\x77" * 32)
    try:
        with pytest.raises(CampfireClientError, match="SPQR ratchet"):
            await client.send_message(dm_id, "nope", deniable=True)
        bob_dh_pub, _bob_dh_priv = _x25519_keygen()
        bob_pq_pub, _bob_pq_priv = crypto.get_pqc_backend().mlkem768_keygen()
        alice = SpqrDoubleRatchet.init_alice(
            dm_id=dm_id,
            shared_secret=b"\x33" * 32,
            remote_dh_pub=bob_dh_pub,
            remote_pq_pub=bob_pq_pub,
        )
        client.set_dm_ratchet(dm_id, alice)
        sent = await client.send_message(dm_id, "ratcheted", deniable=True)
        assert sent["sender_sig"] is None
        assert sent["chain_index"] == 0
        assert isinstance(sent["ratchet_header"], dict)
    finally:
        await client.close()
