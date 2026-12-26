"""Regression tests for Phase 9.1 Wave 2A SDK & cfroom_cli hardening."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import httpx
import pytest
import websockets

from campfire_sdk import (
    CampfireBot,
    CampfireClient,
    CampfireClientError,
    DeviceKey,
    ServerInfo,
    TofuKeyMismatchError,
    TofuPinStore,
    crypto,
)
from campfire_sdk.client import (
    CEK_ENVELOPE_UPLOAD_BATCH_SIZE,
    MAX_HTTP_RESPONSE_BYTES,
    MAX_WS_FRAME_BYTES,
)

CFROOM_CLI_PATH = Path(__file__).resolve().parents[2] / "creator-kit" / "cfroom_cli.py"


def _load_cfroom_cli() -> Any:
    spec = importlib.util.spec_from_file_location("cfroom_cli_p91", CFROOM_CLI_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_glb(gltf: dict[str, Any]) -> bytes:
    json_bytes = json.dumps(gltf).encode("utf-8")
    pad = (4 - len(json_bytes) % 4) % 4
    json_bytes += b" " * pad
    total_len = 12 + 8 + len(json_bytes)
    return (
        struct.pack("<III", 0x46546C67, 2, total_len)
        + struct.pack("<II", len(json_bytes), 0x4E4F534A)
        + json_bytes
    )


def _make_device_row(
    sig_kp: crypto.HybridSigKeypair,
    kem_kp: crypto.HybridKemKeypair,
    *,
    device_id: str | None = None,
    user_id: str | None = None,
    username: str = "peer",
) -> dict[str, Any]:
    did = device_id or str(uuid4())
    uid = user_id or str(uuid4())
    self_sig = crypto.sign_device_self_sig(
        sig_kp.private_key, did, sig_kp.public_key, kem_kp.public_key
    )
    fp = crypto.sig_fingerprint_sha384(sig_kp.public_key).hex()
    return {
        "user_id": uid,
        "username": username,
        "device_id": did,
        "ik_sig_pub": crypto.b64_encode(sig_kp.public_key),
        "dk_kem_pub": crypto.b64_encode(kem_kp.public_key),
        "device_self_sig": crypto.b64_encode(self_sig),
        "fingerprint_sha384": fp,
    }


def _make_device_key(
    sig_kp: crypto.HybridSigKeypair,
    kem_kp: crypto.HybridKemKeypair,
    *,
    device_id: str | None = None,
) -> DeviceKey:
    did = device_id or str(uuid4())
    self_sig = crypto.sign_device_self_sig(
        sig_kp.private_key, did, sig_kp.public_key, kem_kp.public_key
    )
    return DeviceKey(
        user_id=str(uuid4()),
        username="peer",
        device_id=did,
        ik_sig_pub=sig_kp.public_key,
        dk_kem_pub=kem_kp.public_key,
        device_self_sig=self_sig,
        fingerprint_sha384=crypto.sig_fingerprint_sha384(sig_kp.public_key).hex(),
    )


# ---------------------------------------------------------------------------
# Item 10: cek_envelope_available + cek_envelope_created alias & since_epoch
# ---------------------------------------------------------------------------


async def test_bot_handles_cek_envelope_available_and_alias_with_epoch_delta() -> None:
    bot_sig = crypto.sig_keygen()
    bot_kem = crypto.kem_keygen()
    sender_sig = crypto.sig_keygen()
    sender_kem = crypto.kem_keygen()
    sender_dev = str(uuid4())
    channel_id = str(uuid4())
    bot_dev = str(uuid4())

    cek_e2 = os.urandom(32)
    cek_e3 = os.urandom(32)
    cek_e4 = os.urandom(32)
    sender_self_sig = crypto.sign_device_self_sig(
        sender_sig.private_key, sender_dev, sender_sig.public_key, sender_kem.public_key
    )

    seen_since_epochs: list[int] = []

    def _envelope_for(epoch: int, cek: bytes) -> dict[str, Any]:
        wrapped = crypto.wrap_cek_envelope(
            cek=cek,
            channel_id=channel_id,
            epoch=epoch,
            sender_device_id=sender_dev,
            recipient_device_id=bot_dev,
            recipient_dk_kem_pub=bot_kem.public_key,
            sender_ik_sig_priv=sender_sig.private_key,
        )
        return {
            "channel_id": channel_id,
            "epoch": epoch,
            "sender_user_id": str(uuid4()),
            "sender_device_id": sender_dev,
            "sender_ik_sig_pub": crypto.b64_encode(sender_sig.public_key),
            "sender_dk_kem_pub": crypto.b64_encode(sender_kem.public_key),
            "sender_device_self_sig": crypto.b64_encode(sender_self_sig),
            "recipient_device_id": bot_dev,
            "kem_ciphertext": crypto.b64_encode(wrapped.kem_ciphertext),
            "wrapped_cek": crypto.b64_encode(wrapped.wrapped_cek),
            "sender_sig": crypto.b64_encode(wrapped.sender_sig),
        }

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/channels/{channel_id}/envelopes/me":
            since = int(request.url.params["since_epoch"])
            seen_since_epochs.append(since)
            if since == 3:
                return httpx.Response(200, json=[_envelope_for(3, cek_e3)])
            if since == 4:
                return httpx.Response(200, json=[_envelope_for(4, cek_e4)])
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    async with CampfireClient(
        "https://campfire.test",
        bot_token="cfb_tok",
        device_id=bot_dev,
        sig_keypair=bot_sig,
        kem_keypair=bot_kem,
        transport=httpx.MockTransport(handler),
    ) as client:
        bot = CampfireBot(client)
        client.set_channel_cek(channel_id, 2, cek_e2)

        # Primary canonical event: cek_envelope_available -> since_epoch = 3
        await bot.handle_event(
            {
                "type": "cek_envelope_available",
                "payload": {"channel_id": channel_id, "epoch": 3},
            }
        )
        assert seen_since_epochs == [3]
        assert client.get_channel_cek(channel_id, 3) == cek_e3

        # Retained legacy alias: cek_envelope_created -> since_epoch = 4
        await bot.handle_event(
            {
                "type": "cek_envelope_created",
                "payload": {"channel_id": channel_id, "epoch": 4},
            }
        )
        assert seen_since_epochs == [3, 4]
        assert client.get_channel_cek(channel_id, 4) == cek_e4

        # Cache miss on decrypt_message_payload for epoch 5 -> since_epoch = max_cached + 1 (5)
        msg_id = str(uuid4())
        enc = crypto.encrypt_message(
            cek=os.urandom(32),
            channel_id=channel_id,
            obj_uuid=msg_id,
            author_id=str(uuid4()),
            epoch=5,
            plaintext=b'{"v":1,"kind":"text","body":"future"}',
        )
        with pytest.raises(CampfireClientError):
            await client.decrypt_message_payload(
                {
                    "id": msg_id,
                    "channel_id": channel_id,
                    "author_id": str(uuid4()),
                    "sender_device_id": sender_dev,
                    "epoch": 5,
                    "nonce": crypto.b64_encode(enc.nonce),
                    "ciphertext": crypto.b64_encode(enc.ciphertext),
                    "sender_sig": "",
                }
            )
        assert seen_since_epochs == [3, 4, 5]


# ---------------------------------------------------------------------------
# Item 11: Chunked CEK upload (<=200), 429 Retry-After, single verify, batched flush
# ---------------------------------------------------------------------------


async def test_chunked_cek_upload_429_retry_single_verify_and_batched_tofu_flush(
    tmp_path: Path,
) -> None:
    bot_sig = crypto.sig_keygen()
    bot_kem = crypto.kem_keygen()
    peer_sig = crypto.sig_keygen()
    peer_kem = crypto.kem_keygen()
    channel_id = str(uuid4())
    device_rows = [_make_device_row(peer_sig, peer_kem) for _ in range(250)]

    batch_sizes: list[int] = []
    post_attempts = 0
    sleep_calls: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleep_calls.append(delay)

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_attempts
        if request.method == "GET" and request.url.path == f"/api/v1/channels/{channel_id}/keys":
            return httpx.Response(200, json=device_rows)
        if (
            request.method == "POST"
            and request.url.path == f"/api/v1/channels/{channel_id}/envelopes"
        ):
            post_attempts += 1
            if post_attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "1.5"})
            if post_attempts == 2:
                return httpx.Response(429, headers={"Retry-After": "not-a-number"})
            if post_attempts == 3:
                return httpx.Response(429, headers={"Retry-After": "9999"})
            payload = json.loads(request.content)
            batch_sizes.append(len(payload["envelopes"]))
            return httpx.Response(201, json={"stored_count": len(payload["envelopes"])})
        return httpx.Response(404)

    tofu_path = tmp_path / "tofu_batch.json"
    store = TofuPinStore(tofu_path)

    verify_calls = 0
    orig_verify = store.verify_device_key

    def counting_verify(dk: DeviceKey) -> None:
        nonlocal verify_calls
        verify_calls += 1
        orig_verify(dk)

    save_calls = 0
    orig_save = store._save

    def counting_save() -> None:
        nonlocal save_calls
        save_calls += 1
        orig_save()

    async with CampfireClient(
        "https://campfire.test",
        bot_token="cfb_tok",
        sig_keypair=bot_sig,
        kem_keypair=bot_kem,
        tofu_store=store,
        transport=httpx.MockTransport(handler),
    ) as client:
        with (
            patch.object(store, "verify_device_key", side_effect=counting_verify),
            patch.object(store, "_save", side_effect=counting_save),
            patch("campfire_sdk.client.asyncio.sleep", side_effect=fake_sleep),
        ):
            await client.wrap_and_upload_cek(channel_id, 1)

    assert CEK_ENVELOPE_UPLOAD_BATCH_SIZE == 200
    assert batch_sizes == [200, 50]
    assert verify_calls == 250  # exactly once per device (no duplicate ML-DSA-65 verify)
    assert save_calls == 1  # batched flush once per call
    assert sleep_calls == [1.5, 1.0, 30.0]  # numeric Retry-After, exp fallback (0.5*2^1), capped

    # Also verify recipients=[...] path verifies once and flushes once
    recipients = [_make_device_key(peer_sig, peer_kem) for _ in range(5)]
    verify_calls = 0
    save_calls = 0
    batch_sizes.clear()
    post_attempts = 10  # skip 429s
    async with CampfireClient(
        "https://campfire.test",
        bot_token="cfb_tok",
        sig_keypair=bot_sig,
        kem_keypair=bot_kem,
        tofu_store=store,
        transport=httpx.MockTransport(handler),
    ) as client:
        with (
            patch.object(store, "verify_device_key", side_effect=counting_verify),
            patch.object(store, "_save", side_effect=counting_save),
        ):
            await client.wrap_and_upload_cek(channel_id, 2, recipients=recipients)
    assert verify_calls == 5
    assert save_calls == 1
    assert batch_sizes == [5]


# ---------------------------------------------------------------------------
# Item 12: Fail-closed sig verify, VaultManager AADs, bot label encryption,
#          scoped server TOFU pins, 2 MiB HTTP cap & 256 KiB WS frame cap
# ---------------------------------------------------------------------------


async def test_decrypt_message_fails_closed_before_decrypt_on_invalid_or_missing_sig() -> None:
    alice_sig = crypto.sig_keygen()
    alice_kem = crypto.kem_keygen()
    evil_sig = crypto.sig_keygen()
    channel_id = str(uuid4())
    alice_id = str(uuid4())
    alice_dev = str(uuid4())
    alice_row = _make_device_row(alice_sig, alice_kem, device_id=alice_dev, user_id=alice_id)
    cek = os.urandom(32)

    msg_id = str(uuid4())
    enc = crypto.encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=msg_id,
        author_id=alice_id,
        epoch=1,
        plaintext=b'{"v":1,"kind":"text","body":"secret"}',
    )
    bad_sig = crypto.sign_message(evil_sig.private_key, enc.aad, enc.nonce, enc.ciphertext)
    good_sig = crypto.sign_message(alice_sig.private_key, enc.aad, enc.nonce, enc.ciphertext)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/channels/{channel_id}/keys":
            return httpx.Response(200, json=[alice_row])
        return httpx.Response(404)

    base_payload = {
        "id": msg_id,
        "channel_id": channel_id,
        "author_id": alice_id,
        "sender_device_id": alice_dev,
        "epoch": 1,
        "nonce": crypto.b64_encode(enc.nonce),
        "ciphertext": crypto.b64_encode(enc.ciphertext),
    }

    async with CampfireClient(
        "https://campfire.test",
        bot_token="cfb_tok",
        transport=httpx.MockTransport(handler),
    ) as client:
        client.set_channel_cek(channel_id, 1, cek)

        # Invalid signature MUST fail closed before decrypt_message is ever called
        with patch.object(
            crypto, "decrypt_message", side_effect=AssertionError("must not decrypt")
        ):
            with pytest.raises(crypto.CampfireCryptoError):
                await client.decrypt_message_payload(
                    {**base_payload, "sender_sig": crypto.b64_encode(bad_sig)}
                )
            with pytest.raises(crypto.CampfireCryptoError):
                await client.decrypt_message_payload({**base_payload, "sender_sig": ""})
            with pytest.raises(crypto.CampfireCryptoError):
                await client.decrypt_message_payload(base_payload)

        # Explicit opt-out still allows decryption with signature_valid=False
        opt_out = await client.decrypt_message_payload(
            {**base_payload, "sender_sig": crypto.b64_encode(bad_sig)},
            require_valid_signature=False,
        )
        assert opt_out.signature_valid is False
        assert opt_out.envelope.body == "secret"

        # Valid signature succeeds under default require_valid_signature=True
        ok = await client.decrypt_message_payload(
            {**base_payload, "sender_sig": crypto.b64_encode(good_sig)}
        )
        assert ok.signature_valid is True
        assert ok.envelope.body == "secret"


def test_vault_manager_aligned_aads_and_legacy_empty_aad_fallback() -> None:
    key = os.urandom(32)
    dev_id = str(uuid4()).upper()
    plain = b'{"v":1,"secret":"vault-data"}'

    assert crypto.VAULT_AAD_PASSWORD == b"campfire-vault-wrap-v1|password"
    assert crypto.VAULT_AAD_RECOVERY == b"campfire-vault-wrap-v1|recovery"
    assert crypto.DEVICE_LABEL_AAD_PREFIX == b"campfire-device-label-v1|"
    assert crypto.VaultManager.build_device_label_aad(dev_id) == (
        b"campfire-device-label-v1|" + dev_id.lower().encode("utf-8")
    )

    # Password AAD roundtrip & cross-AAD rejection
    pw_blob = crypto.VaultManager.wrap_vault(key, plain, crypto.VAULT_AAD_PASSWORD)
    assert crypto.VaultManager.unwrap_vault(key, pw_blob, crypto.VAULT_AAD_PASSWORD) == plain
    with pytest.raises(crypto.DecryptionError):
        crypto.VaultManager.unwrap_vault(
            key, pw_blob, crypto.VAULT_AAD_RECOVERY, allow_legacy_empty_aad=False
        )

    # Recovery AAD roundtrip
    rec_blob = crypto.VaultManager.wrap_vault(key, plain, crypto.VAULT_AAD_RECOVERY)
    assert crypto.VaultManager.unwrap_vault(key, rec_blob, crypto.VAULT_AAD_RECOVERY) == plain

    # Legacy b"" vault fallback stays readable
    legacy_nonce = os.urandom(crypto.AES256GCM_NONCE_LEN)
    legacy_blob = legacy_nonce + crypto.aead_encrypt(key, legacy_nonce, plain, b"")
    assert crypto.VaultManager.unwrap_vault(key, legacy_blob, crypto.VAULT_AAD_PASSWORD) == plain
    with pytest.raises(crypto.DecryptionError):
        crypto.VaultManager.unwrap_vault(
            key, legacy_blob, crypto.VAULT_AAD_PASSWORD, allow_legacy_empty_aad=False
        )

    # Device label roundtrip & legacy b"" fallback
    lbl_blob = crypto.VaultManager.encrypt_device_label(key, dev_id, "My Laptop")
    assert crypto.VaultManager.decrypt_device_label(key, dev_id.lower(), lbl_blob) == "My Laptop"
    with pytest.raises(crypto.DecryptionError):
        crypto.VaultManager.decrypt_device_label(key, str(uuid4()), lbl_blob)

    legacy_lbl_nonce = os.urandom(crypto.AES256GCM_NONCE_LEN)
    legacy_lbl = legacy_lbl_nonce + crypto.aead_encrypt(key, legacy_lbl_nonce, b"Legacy", b"")
    assert crypto.VaultManager.decrypt_device_label(key, dev_id, legacy_lbl) == "Legacy"


async def test_bot_device_label_is_encrypted_with_aligned_aad() -> None:
    bot_sig = crypto.sig_keygen()
    bot_kem = crypto.kem_keygen()
    dev_id = str(uuid4())
    captured: dict[str, Any] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/v1/keys/devices/me":
            return httpx.Response(200, json=[])
        if request.method == "POST" and request.url.path == "/api/v1/keys/devices":
            captured.update(json.loads(request.content))
            return httpx.Response(201, json=captured)
        return httpx.Response(404)

    async with CampfireClient(
        "https://campfire.test",
        bot_token="cfb_tok",
        device_id=dev_id,
        sig_keypair=bot_sig,
        kem_keypair=bot_kem,
        transport=httpx.MockTransport(handler),
    ) as client:
        await client.ensure_bot_device_registered(device_id=dev_id, device_label="dice-bot-prod")

    raw_ct = crypto.b64_decode(captured["device_label_ciphertext"])
    assert b"dice-bot-prod" not in raw_ct
    label_key = crypto.derive_bot_device_label_key(bot_kem.private_key)
    decrypted = crypto.VaultManager.decrypt_device_label(
        label_key, dev_id, raw_ct, allow_legacy_empty_aad=False
    )
    assert decrypted == "dice-bot-prod"


def test_tofu_server_pins_scoped_by_base_url_and_migrates_legacy(tmp_path: Path) -> None:
    sig_a = crypto.sig_keygen()
    sig_b = crypto.sig_keygen()
    fp_a = crypto.sig_fingerprint_sha384(sig_a.public_key).hex()
    fp_b = crypto.sig_fingerprint_sha384(sig_b.public_key).hex()

    info_a = ServerInfo(
        server_version="1.0",
        api_version="v1",
        pqc_suite_version=crypto.PQC_SUITE_VERSION,
        server_sig_public_key=crypto.b64_encode(sig_a.public_key),
        server_sig_fingerprint_sha384=fp_a,
        community_name="Alpha",
        require_invite=True,
    )
    info_b = ServerInfo(
        server_version="1.0",
        api_version="v1",
        pqc_suite_version=crypto.PQC_SUITE_VERSION,
        server_sig_public_key=crypto.b64_encode(sig_b.public_key),
        server_sig_fingerprint_sha384=fp_b,
        community_name="Beta",
        require_invite=True,
    )

    store_path = tmp_path / "tofu_servers.json"
    # Pre-seed legacy unscoped entry matching server A
    store_path.write_text(json.dumps({"server:identity": fp_a}), encoding="utf-8")
    store = TofuPinStore(store_path)

    # Mismatch against legacy pin must still fail closed
    with pytest.raises(TofuKeyMismatchError):
        store.verify_server_info(info_b, "https://alpha.example/")

    # Matching server A migrates legacy server:identity -> server:https://alpha.example
    store.verify_server_info(info_a, "https://alpha.example/")
    assert store.get("server:https://alpha.example") == fp_a
    assert store.get("server:identity") is None

    # Distinct server B can now pin independently without colliding with server A
    store.verify_server_info(info_b, "https://beta.example")
    assert store.get("server:https://beta.example") == fp_b

    # Key change for server A still fails closed
    with pytest.raises(TofuKeyMismatchError):
        store.verify_server_info(info_b, "https://alpha.example")


async def test_http_2mib_read_cap_enforced_for_declared_and_streaming() -> None:
    oversized = b"x" * (MAX_HTTP_RESPONSE_BYTES + 1)

    class ChunkedStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            chunk = b"a" * (512 * 1024)
            for _ in range(5):  # 2.5 MiB without Content-Length
                yield chunk

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/big-declared":
            return httpx.Response(
                200,
                headers={"Content-Length": str(len(oversized))},
                content=oversized,
            )
        if request.url.path == "/big-stream":
            return httpx.Response(200, stream=ChunkedStream())
        if request.url.path == "/api/v1/nexus/directory":
            return httpx.Response(200, stream=ChunkedStream())
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with CampfireClient("https://campfire.test", transport=transport) as client:
        with pytest.raises(CampfireClientError, match="maximum allowed size"):
            await client._request("GET", "/big-declared", auth=False)
        with pytest.raises(CampfireClientError, match="maximum allowed size"):
            await client._request("GET", "/big-stream", auth=False)
        with pytest.raises(CampfireClientError, match="maximum allowed size"):
            await client.fetch_nexus_directory("https://nexus.test", transport=transport)


async def test_ws_256kib_frame_cap_enforced() -> None:
    assert MAX_WS_FRAME_BYTES == 262_144

    async def ws_handler(ws):
        _auth = await ws.recv()
        await ws.send(json.dumps({"type": "auth_ok", "user_id": "u1", "device_id": "d1"}))
        huge = json.dumps({"type": "message_created", "payload": {"blob": "x" * 300_000}})
        await ws.send(huge)

    async with websockets.serve(ws_handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        client = CampfireClient(f"http://127.0.0.1:{port}", bot_token="cfb_tok")
        try:
            with pytest.raises(
                (
                    websockets.exceptions.ConnectionClosedError,
                    websockets.exceptions.PayloadTooBig,
                    CampfireClientError,
                )
            ) as exc_info:
                async for _event in client.listen_ws():
                    pass
            if isinstance(exc_info.value, websockets.exceptions.ConnectionClosedError):
                assert "262144" in str(exc_info.value) or "1009" in str(exc_info.value)
        finally:
            await client.close()
        await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Item 16: cfroom_cli.py strict GLTF 2.0 single-parent tree DAG & budgets
# ---------------------------------------------------------------------------


def test_cfroom_cli_rejects_gltf_dag_bomb_cycles_multiparent_depth_and_instancing() -> None:
    cli = _load_cfroom_cli()

    # 1. Shared-child / DAG bomb (exponential instancing)
    dag_nodes: list[dict[str, Any]] = []
    for i in range(10):
        dag_nodes.append({"children": [i + 1, i + 1]})
    dag_nodes.append({"mesh": 0})
    dag_glb = _make_glb(
        {
            "scenes": [{"nodes": [0]}],
            "nodes": dag_nodes,
            "accessors": [{"count": 3000, "type": "SCALAR"}],
            "meshes": [{"primitives": [{"indices": 0, "mode": 4}]}],
        }
    )
    errs: list[str] = []
    cli.validate_glb_bytes(dag_glb, "dag.glb", errs, [])
    assert any("multiple parents" in e or "shared child" in e for e in errs)

    # 2. Multi-parent node (two distinct parents referencing same child)
    mp_glb = _make_glb(
        {
            "scenes": [{"nodes": [0, 1]}],
            "nodes": [{"children": [2]}, {"children": [2]}, {"mesh": 0}],
            "accessors": [{"count": 30, "type": "SCALAR"}],
            "meshes": [{"primitives": [{"indices": 0, "mode": 4}]}],
        }
    )
    errs = []
    cli.validate_glb_bytes(mp_glb, "mp.glb", errs, [])
    assert any("multiple parents" in e for e in errs)

    # 3. Cycle (self-cycle and 2-node cycle)
    self_cycle_glb = _make_glb({"scenes": [{"nodes": [0]}], "nodes": [{"children": [0]}]})
    errs = []
    cli.validate_glb_bytes(self_cycle_glb, "self.glb", errs, [])
    assert any("cycle" in e.lower() for e in errs)

    two_cycle_glb = _make_glb({"nodes": [{"children": [1]}, {"children": [0]}]})
    errs = []
    cli.validate_glb_bytes(two_cycle_glb, "cycle.glb", errs, [])
    assert any("cycle" in e.lower() for e in errs)

    # 4. Depth > 32 rejected, depth == 32 allowed
    chain_33 = [{"children": [i + 1]} for i in range(32)] + [{}]
    errs = []
    cli.validate_glb_bytes(
        _make_glb({"scenes": [{"nodes": [0]}], "nodes": chain_33}), "d33.glb", errs, []
    )
    assert any("depth" in e.lower() for e in errs)

    chain_32 = [{"children": [i + 1]} for i in range(31)] + [{}]
    errs = []
    cli.validate_glb_bytes(
        _make_glb({"scenes": [{"nodes": [0]}], "nodes": chain_32}), "d32.glb", errs, []
    )
    assert errs == []

    # 5. Instanced triangle summation exceeds budget even though static mesh is under cap
    inst_tri_glb = _make_glb(
        {
            "scenes": [{"nodes": [0, 1]}],
            "nodes": [{"mesh": 0}, {"mesh": 0}],
            "accessors": [{"count": 40_000 * 3, "type": "SCALAR"}],
            "meshes": [{"primitives": [{"indices": 0, "mode": 4}]}],
        }
    )
    errs = []
    cli.validate_glb_bytes(inst_tri_glb, "inst_tris.glb", errs, [])
    assert any("triangle count 80000" in e for e in errs)

    # 6. > 512 total instanced nodes rejected
    many_nodes = [{"children": list(range(1, 513))}] + [{} for _ in range(512)]
    errs = []
    cli.validate_glb_bytes(
        _make_glb({"scenes": [{"nodes": [0]}], "nodes": many_nodes}), "inst513.glb", errs, []
    )
    assert any("exceeds cap of 512" in e for e in errs)


def test_cfroom_cli_sceneless_glb_counts_flat_node_mesh_triangles() -> None:
    cli = _load_cfroom_cli()

    # Omitted `scenes` key: two nodes referencing the same 40,000-triangle mesh -> 80,000 > 75,000
    omitted_scenes_glb = _make_glb(
        {
            "nodes": [{"mesh": 0}, {"mesh": 0}],
            "accessors": [{"count": 40_000 * 3, "type": "SCALAR"}],
            "meshes": [{"primitives": [{"indices": 0, "mode": 4}]}],
        }
    )
    errs: list[str] = []
    stats = cli.validate_glb_bytes(omitted_scenes_glb, "no_scenes.glb", errs, [])
    assert stats.triangles == 80_000
    assert any("triangle count 80000" in e for e in errs)

    # Empty `scenes: []`: same flat fallback applies
    empty_scenes_glb = _make_glb(
        {
            "scenes": [],
            "nodes": [{"mesh": 0}, {"mesh": 0}],
            "accessors": [{"count": 40_000 * 3, "type": "SCALAR"}],
            "meshes": [{"primitives": [{"indices": 0, "mode": 4}]}],
        }
    )
    errs = []
    stats = cli.validate_glb_bytes(empty_scenes_glb, "empty_scenes.glb", errs, [])
    assert stats.triangles == 80_000
    assert any("triangle count 80000" in e for e in errs)
