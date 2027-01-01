# SPDX-License-Identifier: Apache-2.0
"""Phase 26 Wave 26.2 tests: macOS/Linux PQC loader and async event-loop offloading."""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import threading
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from campfire_sdk import CampfireClient, crypto
from campfire_sdk.crypto import PqcBackendError, _candidate_libcrypto_paths, _OpenSslPqcBackend


def test_macos_candidates_never_call_find_library_or_unversioned_dylib(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_find(_name: str) -> str:
        raise AssertionError("ctypes.util.find_library must NEVER be called on darwin")

    monkeypatch.setattr(ctypes.util, "find_library", _forbid_find)
    cands = _candidate_libcrypto_paths(
        platform="darwin",
        env_path="",
        conda_prefix="/opt/conda",
    )
    assert "libcrypto.dylib" not in cands
    assert "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib" in cands
    assert "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib" in cands
    assert "/opt/local/lib/libcrypto.3.dylib" in cands
    assert "/opt/conda/lib/libcrypto.3.dylib" in cands
    assert cands[-1] == "libcrypto.3.dylib"


def test_env_path_takes_priority_and_linux_deduplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ctypes.util, "find_library", lambda _name: "libcrypto.so.3")
    cands = _candidate_libcrypto_paths(platform="linux", env_path="/custom/libcrypto.so.3")
    assert cands[0] == "/custom/libcrypto.so.3"
    assert cands.count("libcrypto.so.3") == 1


def test_backend_falls_through_older_libcrypto_without_pqc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    monkeypatch.setattr(
        crypto,
        "_candidate_libcrypto_paths",
        lambda: ["old_openssl.so.3", "new_openssl.so.3"],
    )

    class _FakeLib:
        def __init__(self, name: str) -> None:
            self.name = name

        def OpenSSL_version(self, _t: int) -> bytes:
            return f"OpenSSL {'3.0.15' if 'old' in self.name else '3.5.0'}".encode()

    def _fake_cdll(name: str) -> Any:
        calls.append(name)
        return _FakeLib(name)

    def _fake_bind(self: _OpenSslPqcBackend) -> None:
        return None

    def _fake_verify(self: _OpenSslPqcBackend) -> None:
        if "3.0.15" in self.version:
            raise PqcBackendError("missing ML-KEM-768")

    monkeypatch.setattr(ctypes, "CDLL", _fake_cdll)
    monkeypatch.setattr(_OpenSslPqcBackend, "_bind_symbols", _fake_bind)
    monkeypatch.setattr(_OpenSslPqcBackend, "_verify_pqc_support", _fake_verify)

    backend = _OpenSslPqcBackend()
    assert calls == ["old_openssl.so.3", "new_openssl.so.3"]
    assert "3.5.0" in backend.version


def test_async_client_offloads_pq_and_tofu_work_to_worker_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    main_tid = threading.get_ident()
    recorded: dict[str, int] = {}

    def _mark(label: str, ret: Any = None) -> Any:
        recorded[label] = threading.get_ident()
        return ret

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/info":
            return httpx.Response(
                200,
                json={
                    "server_version": "0.1.0",
                    "api_version": "1",
                    "pqc_suite_version": crypto.PQC_SUITE_VERSION,
                    "server_sig_public_key": "",
                    "server_sig_fingerprint_sha384": "00" * 48,
                },
            )
        if path.endswith("/keys"):
            return httpx.Response(200, json=[])
        if path == "/api/v1/federation/card":
            return httpx.Response(200, json={"card": {}, "signature": ""})
        if path == "/api/v1/federation/directory":
            return httpx.Response(200, json={"local_card": {"card": {}, "signature": ""}, "cards": []})
        if path == "/api/v1/nexus/directory":
            return httpx.Response(
                200,
                json={
                    "cards": [{"card": {}, "signature": ""}],
                    "generated_at": "2026-12-31T00:00:00Z",
                },
            )
        if path.endswith("/p2p-signal"):
            return httpx.Response(200, json={"ok": True})
        if path.endswith("/envelopes"):
            return httpx.Response(200, json={"ok": True})
        if path.endswith("/messages"):
            return httpx.Response(200, json={"id": "m1", "ok": True})
        return httpx.Response(200, json={})

    async def _run() -> None:
        async with CampfireClient(
            "https://cf.example.org",
            access_token="tok",
            user_id="u1",
            device_id="d1",
            sig_keypair=crypto.HybridSigKeypair(b"\x01" * crypto.HYBRID_SIG_PUB_LEN, b"\x02" * crypto.HYBRID_SIG_PRIV_LEN),
            transport=httpx.MockTransport(_handler),
        ) as client:
            # 1. get_info -> tofu.verify_server_info
            monkeypatch.setattr(
                client.tofu,
                "verify_server_info",
                lambda *_a, **_kw: _mark("get_info"),
            )
            await client.get_info()

            # 2. get_channel_keys -> _parse_and_verify_device_keys
            monkeypatch.setattr(
                client,
                "_parse_and_verify_device_keys",
                lambda *_a, **_kw: _mark("get_channel_keys", []),
            )
            await client.get_channel_keys("ch1")

            # 2b. wrap_and_upload_cek -> tofu.verify_device_key in worker thread
            monkeypatch.setattr(
                client.tofu,
                "verify_device_key",
                lambda *_a, **_kw: _mark("wrap_cek_verify"),
            )
            monkeypatch.setattr(
                crypto,
                "wrap_cek_envelope",
                lambda **_kw: SimpleNamespace(
                    kem_ciphertext=b"\x00" * 16,
                    wrapped_cek=b"\x00" * 16,
                    sender_sig=b"\x00" * 16,
                ),
            )
            fake_dk = SimpleNamespace(device_id="d2", dk_kem_pub=b"\x00" * crypto.HYBRID_KEM_PUB_LEN)
            await client.wrap_and_upload_cek("ch1", 1, cek=b"\x01" * 32, recipients=[fake_dk])  # type: ignore[list-item]

            # 3. send_message (dm_ratchet.encrypt) & decrypt_message_payload (dm_ratchet.decrypt)
            fake_ratchet = SimpleNamespace(
                dm_id="dm1",
                encrypt=lambda _pt: _mark(
                    "ratchet_encrypt",
                    SimpleNamespace(
                        nonce=b"\x00" * 12,
                        ciphertext=b"\x00" * 16,
                        aad=b"aad",
                        header=SimpleNamespace(msg_index=0, to_dict=lambda: {"dh_pub": "AA==", "msg_index": 0}),
                    ),
                ),
                decrypt=lambda _ct: _mark(
                    "ratchet_decrypt",
                    crypto.pad_message_payload(b'{"v":1,"type":"text","body":"hi"}'),
                ),
            )
            client.set_channel_cek("dm1", 1, b"\x01" * 32)
            client._dm_ratchets["dm1"] = fake_ratchet
            monkeypatch.setattr(
                crypto,
                "sign_message",
                lambda *_a, **_kw: b"\x00" * 16,
            )
            await client.send_message("dm1", "hi")

            import campfire_sdk.client as client_mod
            import campfire_sdk.ratchet as ratchet_mod

            monkeypatch.setattr(
                ratchet_mod.SpqrHeader,
                "from_dict",
                staticmethod(lambda _d: SimpleNamespace(msg_index=0)),
            )
            monkeypatch.setattr(
                ratchet_mod,
                "_build_spqr_aad",
                lambda *_a, **_kw: b"aad",
            )
            monkeypatch.setattr(
                ratchet_mod,
                "SpqrCiphertext",
                lambda **kw: kw,
            )
            monkeypatch.setattr(
                client,
                "_get_cached_device_key",
                lambda _dev: SimpleNamespace(
                    user_id="u2",
                    device_id="d2",
                    ik_sig_pub=b"\x03" * crypto.HYBRID_SIG_PUB_LEN,
                    home_domain=None,
                ),
            )
            monkeypatch.setattr(crypto, "verify_message_sig", lambda *_a, **_kw: True)
            await client.decrypt_message_payload(
                {
                    "id": "m1",
                    "channel_id": "dm1",
                    "author_id": "u2",
                    "sender_device_id": "d2",
                    "epoch": 1,
                    "chain_index": 0,
                    "nonce": crypto.b64_encode(b"\x00" * 12),
                    "ciphertext": crypto.b64_encode(b"\x00" * 16),
                    "sender_sig": crypto.b64_encode(b"\x00" * 16),
                    "ratchet_header": {"dh_pub": "AA==", "msg_index": 0},
                },
                require_valid_signature=False,
            )

            # 4. get_server_card / get_federation_directory / fetch_nexus_directory
            monkeypatch.setattr(
                crypto,
                "verify_server_card_envelope",
                lambda *_a, **_kw: _mark(
                    "verify_card",
                    SimpleNamespace(card=None, signature=""),
                ),
            )
            await client.get_server_card()
            await client.get_federation_directory()
            await client.fetch_nexus_directory(
                "https://nexus.example.org",
                transport=httpx.MockTransport(_handler),
            )

            # 5. send_p2p_signal_encrypted & decrypt_p2p_signal_event
            monkeypatch.setattr(
                crypto,
                "encrypt_p2p_signal",
                lambda **_kw: _mark(
                    "encrypt_p2p",
                    SimpleNamespace(nonce=b"\x00" * 12, ciphertext=b"\x00" * 16, sender_sig=b"\x00" * 16),
                ),
            )
            monkeypatch.setattr(
                crypto,
                "decrypt_p2p_signal",
                lambda **_kw: _mark("decrypt_p2p", b'{"ok":true}'),
            )
            await client.send_p2p_signal_encrypted(
                "dm1",
                transfer_id="t1",
                target_user_id="u2",
                target_device_id="d2",
                signal_type="offer",
                epoch=1,
                payload={"x": 1},
                cek=b"\x01" * 32,
                sender_ik_sig_priv=b"\x02" * 64,
            )
            await client.decrypt_p2p_signal_event(
                {
                    "dm_id": "dm1",
                    "transfer_id": "t1",
                    "sender_user_id": "u2",
                    "sender_device_id": "d2",
                    "signal_type": "offer",
                    "epoch": 1,
                    "nonce": crypto.b64_encode(b"\x00" * 12),
                    "ciphertext": crypto.b64_encode(b"\x00" * 16),
                    "sender_sig": crypto.b64_encode(b"\x00" * 16),
                },
                cek=b"\x01" * 32,
                sender_ik_sig_pub=b"\x03" * 32,
            )

    asyncio.run(_run())
    assert set(recorded.keys()) == {
        "get_info",
        "get_channel_keys",
        "wrap_cek_verify",
        "ratchet_encrypt",
        "ratchet_decrypt",
        "verify_card",
        "encrypt_p2p",
        "decrypt_p2p",
    }
    for name, tid in recorded.items():
        assert tid != main_tid, f"{name} ran on the main event-loop thread!"
