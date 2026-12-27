"""Phase 9.8 tests: DM calling, federated attachments, and campfire-p2p-file-v1 (Python)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    AttachmentSummary,
    CampfireClient,
    CampfireClientError,
    DmCallAcceptResult,
    DmCallState,
    FederatedCallJoinInfo,
    P2pFileOffer,
    P2pSignalEnvelope,
    crypto,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "p2p_file_v1_vectors.json"
DM_ID = "01950000-0000-7000-8000-000000000d01"
CALL_ID = "01950000-0000-7000-8000-00000000c001"
TX_ID = "01950000-0000-7000-8000-00000000f101"
ATT_ID = "01950000-0000-7000-8000-00000000e201"
ALICE_ID = "01950000-0000-7000-8000-00000000a001"
BOB_ID = "01950000-0000-7000-8000-00000000b002"
ALICE_DEV = "01950000-0000-7000-8000-00000000da01"
BOB_DEV = "01950000-0000-7000-8000-00000000db02"


def _sample_call_dict(
    *,
    status: str = "ringing",
    is_federated: bool = False,
    host_domain: str = "home.example",
    host_api_base_url: str = "https://home.example",
) -> dict[str, Any]:
    return {
        "call_id": CALL_ID,
        "dm_id": DM_ID,
        "initiator_id": ALICE_ID,
        "initiator_handle": "alice@home.example",
        "call_type": "video",
        "status": status,
        "host_domain": host_domain,
        "host_api_base_url": host_api_base_url,
        "is_federated": is_federated,
        "is_group": False,
        "ring_expires_in_seconds": 38.5,
        "ringing_user_ids": [BOB_ID],
        "accepted_user_ids": [ALICE_ID],
        "declined_user_ids": [],
        "created_at": "2026-12-27T14:00:00Z",
    }


def test_p2p_file_v1_vectors_all_pass() -> None:
    results = crypto.verify_p2p_file_vectors(VECTORS_PATH)
    assert results
    for name, ok in results.items():
        assert ok is True, f"P2P vector check failed: {name}"


def test_p2p_signal_roundtrip_and_fail_closed_checks() -> None:
    cek = os.urandom(32)
    sig_kp = crypto.sig_keygen()
    pt = b'{"transfer_id":"tx-1","filename":"big.iso","size_bytes":100}'

    enc = crypto.encrypt_p2p_signal(
        cek=cek,
        dm_id=DM_ID,
        transfer_id=TX_ID,
        sender_user_id=ALICE_ID,
        epoch=2,
        plaintext=pt,
        sender_ik_sig_priv=sig_kp.private_key,
    )
    assert len(enc.nonce) == 12
    assert len(enc.sender_sig) == crypto.HYBRID_SIG_LEN

    dec = crypto.decrypt_p2p_signal(
        cek=cek,
        dm_id=DM_ID,
        transfer_id=TX_ID,
        sender_user_id=ALICE_ID,
        epoch=2,
        nonce=enc.nonce,
        ciphertext=enc.ciphertext,
        sender_sig=enc.sender_sig,
        sender_ik_sig_pub=sig_kp.public_key,
    )
    assert dec == pt

    # Flip Ed25519 signature byte -> rejected
    bad_ed = bytearray(enc.sender_sig)
    bad_ed[0] ^= 0x01
    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        crypto.decrypt_p2p_signal(
            cek=cek,
            dm_id=DM_ID,
            transfer_id=TX_ID,
            sender_user_id=ALICE_ID,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=bytes(bad_ed),
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Flip ML-DSA-65 signature byte -> rejected
    bad_ml = bytearray(enc.sender_sig)
    bad_ml[-1] ^= 0x01
    with pytest.raises(crypto.DecryptionError, match="sender_sig"):
        crypto.decrypt_p2p_signal(
            cek=cek,
            dm_id=DM_ID,
            transfer_id=TX_ID,
            sender_user_id=ALICE_ID,
            epoch=2,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=bytes(bad_ml),
            sender_ik_sig_pub=sig_kp.public_key,
        )

    # Wrong epoch / wrong sender / tampered ciphertext -> rejected
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_p2p_signal(
            cek=cek,
            dm_id=DM_ID,
            transfer_id=TX_ID,
            sender_user_id=ALICE_ID,
            epoch=3,
            nonce=enc.nonce,
            ciphertext=enc.ciphertext,
            sender_sig=enc.sender_sig,
            sender_ik_sig_pub=sig_kp.public_key,
        )

    with pytest.raises(ValueError, match="maximum"):
        crypto.encrypt_p2p_signal(
            cek=cek,
            dm_id=DM_ID,
            transfer_id=TX_ID,
            sender_user_id=ALICE_ID,
            epoch=1,
            plaintext=b"x" * crypto.P2P_MAX_CIPHERTEXT_LEN,
            sender_ik_sig_priv=sig_kp.private_key,
        )


def test_cfp2_streaming_transfer_and_strict_rejections() -> None:
    file_key = os.urandom(32)
    data = os.urandom(crypto.P2P_DEFAULT_CHUNK_SIZE * 2 + 1234)
    expected_sha = hashlib.sha384(data).hexdigest()

    sender = crypto.P2pFileTransferSender(
        transfer_id=TX_ID,
        file_key=file_key,
        size_bytes=len(data),
    )
    frames = sender.encrypt_all_chunks(data)
    assert len(frames) == 3
    assert sender.is_done is True
    assert sender.sha384_hex == expected_sha
    assert all(b == 0 for b in sender._key)

    receiver = crypto.P2pFileTransferReceiver(
        transfer_id=TX_ID,
        file_key=file_key,
        size_bytes=len(data),
        expected_sha384=expected_sha,
    )
    out = bytearray()
    for i, frame in enumerate(frames):
        pt, is_final = receiver.receive_chunk(frame)
        assert is_final == (i == len(frames) - 1)
        out.extend(pt)
    assert bytes(out) == data
    assert receiver.is_done is True
    assert all(b == 0 for b in receiver._key)

    # Reject frame after FLAG_FINAL
    with pytest.raises(crypto.DecryptionError):
        receiver.receive_chunk(frames[-1])

    # Zero-byte file emits single FLAG_FINAL frame
    z_sha = hashlib.sha384(b"").hexdigest()
    z_sender = crypto.P2pFileTransferSender(transfer_id=TX_ID, file_key=file_key, size_bytes=0)
    z_frames = z_sender.encrypt_all_chunks(b"")
    assert len(z_frames) == 1
    z_recv = crypto.P2pFileTransferReceiver(
        transfer_id=TX_ID,
        file_key=file_key,
        size_bytes=0,
        expected_sha384=z_sha,
    )
    z_pt, z_final = z_recv.receive_chunk(z_frames[0])
    assert z_pt == b"" and z_final is True

    # Out-of-order chunk rejected and zeroes key
    r_ooo = crypto.P2pFileTransferReceiver(
        transfer_id=TX_ID,
        file_key=file_key,
        size_bytes=len(data),
        expected_sha384=expected_sha,
    )
    with pytest.raises(crypto.DecryptionError):
        r_ooo.receive_chunk(frames[1])
    assert r_ooo.is_failed is True
    assert all(b == 0 for b in r_ooo._key)

    # Bad magic rejected
    bad_magic = b"NOPE" + frames[0][4:]
    with pytest.raises(crypto.DecryptionError, match="magic"):
        crypto.decrypt_p2p_chunk(file_key=file_key, transfer_id=TX_ID, frame=bad_magic)

    # Bad flags rejected
    bad_flags = frames[0][:4] + b"\x02" + frames[0][5:]
    with pytest.raises(crypto.DecryptionError, match="flags"):
        crypto.decrypt_p2p_chunk(file_key=file_key, transfer_id=TX_ID, frame=bad_flags)

    # SHA-384 mismatch rejected on FLAG_FINAL and zeroes key
    r_bad_sha = crypto.P2pFileTransferReceiver(
        transfer_id=TX_ID,
        file_key=file_key,
        size_bytes=len(data),
        expected_sha384="0" * 96,
    )
    with pytest.raises(crypto.DecryptionError, match="SHA-384"):
        for f in frames:
            r_bad_sha.receive_chunk(f)
    assert r_bad_sha.is_failed is True
    assert all(b == 0 for b in r_bad_sha._key)


def test_attachment_crypto_aad_and_sha384() -> None:
    pt = b"secret DM photo bytes"
    enc = crypto.encrypt_attachment_blob(
        plaintext=pt,
        channel_id=DM_ID,
        attachment_id=ATT_ID,
    )
    assert enc.aad == f"campfire-file-v1|{DM_ID}|{ATT_ID}".encode()
    assert enc.sha384 == hashlib.sha384(pt).hexdigest()
    assert (
        crypto.decrypt_attachment_blob(
            ciphertext=enc.ciphertext,
            channel_id=DM_ID,
            attachment_id=ATT_ID,
            file_key=enc.file_key,
            nonce=enc.nonce,
            expected_sha384=enc.sha384,
        )
        == pt
    )

    # Preview domain separation check
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_attachment_blob(
            ciphertext=enc.ciphertext,
            channel_id=DM_ID,
            attachment_id=ATT_ID,
            file_key=enc.file_key,
            nonce=enc.nonce,
            is_preview=True,
        )

    # SHA-384 mismatch
    with pytest.raises(crypto.DecryptionError, match="SHA-384"):
        crypto.decrypt_attachment_blob(
            ciphertext=enc.ciphertext,
            channel_id=DM_ID,
            attachment_id=ATT_ID,
            file_key=enc.file_key,
            nonce=enc.nonce,
            expected_sha384="f" * 96,
        )


def test_models_attachment_summary_and_p2p_offer_validation() -> None:
    att = AttachmentSummary.from_dict(
        {
            "attachment_id": ATT_ID,
            "ciphertext_byte_size": 1024,
            "has_preview": True,
            "origin_domain": "peer.example",
        }
    )
    assert att.origin_domain == "peer.example"
    assert att.has_preview is True

    offer = P2pFileOffer(
        transfer_id=TX_ID,
        filename="archive.tar.zst",
        size_bytes=512,
        sha384="a" * 96,
        file_key_b64=crypto.b64_encode(os.urandom(32)),
    )
    assert P2pFileOffer.from_dict(offer.to_dict()) == offer
    with pytest.raises(ValueError, match="96 lowercase"):
        P2pFileOffer(
            transfer_id=TX_ID,
            filename="bad.bin",
            size_bytes=1,
            sha384="A" * 96,
            file_key_b64="AAAA",
        )


@pytest.mark.asyncio
async def test_dm_calling_local_and_federated_token_isolation() -> None:
    cek = os.urandom(32)
    home_seen: list[tuple[str, str, str | None]] = []
    remote_seen: list[tuple[str, str, str | None]] = []

    def home_handler(request: httpx.Request) -> httpx.Response:
        home_seen.append((request.method, request.url.path, request.headers.get("authorization")))
        if request.method == "GET" and request.url.path == f"/api/v1/dms/{DM_ID}/call":
            return httpx.Response(
                200,
                content=b"null",
                headers={"content-type": "application/json"},
            )
        if request.method == "POST" and request.url.path == f"/api/v1/dms/{DM_ID}/call/ring":
            body = json.loads(request.content)
            assert body == {"call_type": "video"}
            return httpx.Response(200, json=_sample_call_dict())
        if request.method == "POST" and request.url.path == f"/api/v1/dms/{DM_ID}/call/accept":
            return httpx.Response(
                200,
                json={
                    "call": _sample_call_dict(
                        status="active",
                        is_federated=True,
                        host_domain="peer.example",
                        host_api_base_url="https://peer.example",
                    ),
                    "federated_join": {
                        "host_domain": "peer.example",
                        "host_api_base_url": "https://peer.example",
                        "passport": "cfp1.hdr.pay.sig",
                        "dm_id": DM_ID,
                    },
                },
            )
        if request.method == "POST" and request.url.path == f"/api/v1/dms/{DM_ID}/call/decline":
            return httpx.Response(
                200,
                json={"call": _sample_call_dict(status="active"), "ended": True, "reason": "busy"},
            )
        if request.method == "POST" and request.url.path == f"/api/v1/dms/{DM_ID}/call/end":
            return httpx.Response(
                200,
                json={"call": _sample_call_dict(status="active"), "ended": True, "reason": "ended"},
            )
        if request.method == "POST" and request.url.path == f"/api/v1/channels/{DM_ID}/join":
            return httpx.Response(
                200,
                json={
                    "livekit_url": "wss://lk.home.example",
                    "token": "lk-local-jwt",
                    "room_name": f"cf-{DM_ID}",
                    "expires_in_seconds": 600,
                    "reservation_expires_in_seconds": 120,
                    "current_key_epoch": 2,
                    "room_snapshot": {"occupants": []},
                },
            )
        if (
            request.method == "POST"
            and request.url.path == f"/api/v1/channels/{DM_ID}/streams/start"
        ):
            return httpx.Response(200, json={"channel_id": DM_ID, "effective_preset": "720p30"})
        if (
            request.method == "POST"
            and request.url.path == f"/api/v1/channels/{DM_ID}/streams/stop"
        ):
            return httpx.Response(200, json={"channel_id": DM_ID, "stopped": True})
        return httpx.Response(404, json={"detail": "not found"})

    def remote_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization")
        remote_seen.append((request.method, request.url.path, auth))
        # Strict cross-origin isolation assertion: home token must NEVER leak!
        assert auth != "Bearer HOME_SECRET_TOKEN"
        if request.method == "POST" and request.url.path == "/api/v1/federation/guest/exchange":
            assert auth is None
            return httpx.Response(
                200,
                json={
                    "access_token": "REMOTE_GUEST_JWT",
                    "expires_in_seconds": 300,
                    "device_id": BOB_DEV,
                    "peer_domain": "home.example",
                    "allow_stream_broadcast": False,
                    "accessible_channels": [],
                    "user": {
                        "id": BOB_ID,
                        "username": "bob",
                        "display_name": "Bob",
                        "home_domain": "home.example",
                        "handle": "bob@home.example",
                        "role": "guest",
                        "is_remote": True,
                    },
                },
            )
        if request.method == "POST" and request.url.path == f"/api/v1/channels/{DM_ID}/join":
            assert auth == "Bearer REMOTE_GUEST_JWT"
            return httpx.Response(
                200,
                json={
                    "livekit_url": "wss://lk.peer.example",
                    "token": "lk-fed-jwt",
                    "room_name": f"cf-{DM_ID}",
                    "expires_in_seconds": 600,
                    "reservation_expires_in_seconds": 120,
                    "current_key_epoch": 2,
                    "room_snapshot": {},
                },
            )
        return httpx.Response(404)

    async with CampfireClient(
        "https://home.example",
        access_token="HOME_SECRET_TOKEN",
        transport=httpx.MockTransport(home_handler),
    ) as client:
        client.set_channel_cek(DM_ID, 2, cek)
        assert await client.get_dm_call(DM_ID) is None

        ring = await client.ring_dm_call(DM_ID, call_type="video")
        assert isinstance(ring, DmCallState) and ring.call_id == CALL_ID

        accepted = await client.accept_dm_call(DM_ID, CALL_ID)
        assert isinstance(accepted, DmCallAcceptResult)
        assert accepted.federated_join is not None

        # Local join derives exact MEK
        local_join = await client.join_dm_call(DM_ID)
        assert local_join.is_federated is False
        assert local_join.mek == crypto.derive_mek(cek, DM_ID, 2)

        # Federated join uses guest JWT against host with zero home-token leakage
        fed_join = await client.join_dm_call(
            DM_ID,
            federated_join=accepted.federated_join,
            host_transport=httpx.MockTransport(remote_handler),
        )
        assert fed_join.is_federated is True
        assert fed_join.host_domain == "peer.example"
        assert fed_join.token == "lk-fed-jwt"
        assert fed_join.mek == crypto.derive_mek(cek, DM_ID, 2)
        assert len(remote_seen) == 2

        # Reject insecure http:// non-loopback host URL
        with pytest.raises(CampfireClientError, match="https://"):
            await client.join_dm_call(
                DM_ID,
                federated_join=FederatedCallJoinInfo(
                    host_domain="evil.example",
                    host_api_base_url="http://evil.example",
                    passport="cfp1.a.b.c",
                    dm_id=DM_ID,
                ),
            )

        # Reject mismatched dm_id
        with pytest.raises(CampfireClientError, match="dm_id"):
            await client.join_dm_call(
                "01950000-0000-7000-8000-000000009999",
                federated_join=accepted.federated_join,
            )

        # Streams use plural /streams/start & /streams/stop
        started = await client.start_stream(DM_ID, preset="720p30")
        assert started["effective_preset"] == "720p30"
        stopped = await client.stop_stream(DM_ID)
        assert stopped["stopped"] is True

        declined = await client.decline_dm_call(DM_ID, CALL_ID, reason="busy")
        assert declined.ended is True and declined.reason == "busy"
        ended = await client.end_dm_call(DM_ID, call_id=CALL_ID)
        assert ended.ended is True


@pytest.mark.asyncio
async def test_attachments_ice_and_p2p_signal_client_flows() -> None:
    cek = os.urandom(32)
    alice_sig = crypto.sig_keygen()
    alice_kem = crypto.kem_keygen()
    self_sig = crypto.sign_device_self_sig(
        alice_sig.private_key,
        ALICE_DEV,
        alice_sig.public_key,
        alice_kem.public_key,
    )
    uploaded_blob = b"\x01\x02encrypted-blob\x03\x04"
    uploaded_prev = b"\x05\x06encrypted-prev\x07\x08"
    captured_signal: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == f"/api/v1/channels/{DM_ID}/attachments":
            assert request.headers.get("content-type") == "application/octet-stream"
            assert request.headers.get("x-attachment-id") == ATT_ID
            assert request.content == uploaded_blob
            return httpx.Response(
                201,
                json={
                    "attachment_id": ATT_ID,
                    "channel_id": DM_ID,
                    "ciphertext_byte_size": len(uploaded_blob),
                    "has_preview": False,
                    "created_at": "2026-12-27T14:00:00Z",
                },
            )
        if request.method == "POST" and request.url.path == f"/api/v1/attachments/{ATT_ID}/preview":
            assert request.content == uploaded_prev
            return httpx.Response(201, json={"attachment_id": ATT_ID, "has_preview": True})
        if request.method == "GET" and request.url.path == f"/api/v1/attachments/{ATT_ID}":
            return httpx.Response(200, content=uploaded_blob)
        if request.method == "GET" and request.url.path == f"/api/v1/attachments/{ATT_ID}/preview":
            return httpx.Response(200, content=uploaded_prev)
        if request.method == "GET" and request.url.path == "/api/v1/p2p/ice-servers":
            return httpx.Response(
                200,
                json={
                    "ice_servers": [
                        {"urls": ["stun:stun.example:3478"]},
                        {
                            "urls": ["turns:turn.example:5349"],
                            "username": "12345:u",
                            "credential": "hmac",
                        },
                    ]
                },
            )
        if request.method == "POST" and request.url.path == f"/api/v1/dms/{DM_ID}/p2p-signal":
            captured_signal.update(json.loads(request.content))
            return httpx.Response(200, json={"ok": True, "relayed": "local"})
        if request.method == "GET" and request.url.path == f"/api/v1/dms/{DM_ID}/keys":
            return httpx.Response(
                200,
                json=[
                    {
                        "user_id": ALICE_ID,
                        "username": "alice",
                        "device_id": ALICE_DEV,
                        "ik_sig_pub": crypto.b64_encode(alice_sig.public_key),
                        "dk_kem_pub": crypto.b64_encode(alice_kem.public_key),
                        "device_self_sig": crypto.b64_encode(self_sig),
                        "fingerprint_sha384": crypto.sig_fingerprint_sha384(
                            alice_sig.public_key
                        ).hex(),
                    }
                ],
            )
        return httpx.Response(404)

    async with CampfireClient(
        "https://home.example",
        access_token="TOKEN",
        user_id=ALICE_ID,
        device_id=ALICE_DEV,
        sig_keypair=alice_sig,
        transport=httpx.MockTransport(handler),
    ) as client:
        client.set_channel_cek(DM_ID, 2, cek)

        up = await client.upload_attachment(DM_ID, uploaded_blob, attachment_id=ATT_ID)
        assert up["attachment_id"] == ATT_ID
        up_p = await client.upload_attachment_preview(ATT_ID, uploaded_prev)
        assert up_p["has_preview"] is True
        assert await client.download_attachment(ATT_ID) == uploaded_blob
        assert await client.download_attachment_preview(ATT_ID) == uploaded_prev

        ice = await client.get_ice_servers()
        assert len(ice) == 2
        assert ice[0].urls == ("stun:stun.example:3478",)
        assert ice[1].username == "12345:u"

        relay = await client.send_p2p_signal_encrypted(
            DM_ID,
            transfer_id=TX_ID,
            target_user_id=BOB_ID,
            signal_type="offer",
            epoch=2,
            payload={"transfer_id": TX_ID, "size_bytes": 42},
        )
        assert relay == {"ok": True, "relayed": "local"}

        ws_event = {**captured_signal, "dm_id": DM_ID, "sender_user_id": ALICE_ID}
        env = P2pSignalEnvelope.from_dict(ws_event)
        assert env.signal_type == "offer"

        dec = await client.decrypt_p2p_signal_event(ws_event)
        assert json.loads(dec) == {"transfer_id": TX_ID, "size_bytes": 42}

        # Fail-closed check: tampered sender_sig rejected BEFORE AES decrypt (even with wrong CEK)
        bad_event = {**ws_event}
        raw_sig = bytearray(crypto.b64_decode(bad_event["sender_sig"]))
        raw_sig[-1] ^= 0x01
        bad_event["sender_sig"] = crypto.b64_encode(bytes(raw_sig))
        with pytest.raises(crypto.DecryptionError, match="sender_sig"):
            await client.decrypt_p2p_signal_event(bad_event, cek=os.urandom(32))


@pytest.mark.asyncio
async def test_phase98_path_ids_are_url_encoded() -> None:
    weird_id = "id/../with spaces?q=1#frag%25"
    encoded_id = "id%2F..%2Fwith%20spaces%3Fq%3D1%23frag%2525"
    seen: list[tuple[str, str]] = []

    def home_handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.raw_path.decode("ascii")))
        if request.url.raw_path.endswith(b"/call"):
            return httpx.Response(
                200, content=b"null", headers={"content-type": "application/json"}
            )
        if request.url.raw_path.endswith(b"/call/ring"):
            return httpx.Response(200, json=_sample_call_dict())
        if request.url.raw_path.endswith(b"/call/accept"):
            return httpx.Response(200, json={"call": _sample_call_dict(status="active")})
        if request.url.raw_path.endswith((b"/call/decline", b"/call/end")):
            return httpx.Response(
                200, json={"call": _sample_call_dict(status="active"), "ended": True}
            )
        if request.url.raw_path.endswith(b"/join"):
            return httpx.Response(
                200,
                json={
                    "livekit_url": "wss://lk.home.example",
                    "token": "tok",
                    "room_name": "room",
                    "expires_in_seconds": 600,
                    "reservation_expires_in_seconds": 120,
                    "current_key_epoch": 1,
                    "room_snapshot": {},
                },
            )
        if request.method == "GET" and "/api/v1/attachments/" in request.url.raw_path.decode(
            "ascii"
        ):
            return httpx.Response(200, content=b"ct")
        return httpx.Response(200, json={"ok": True})

    def remote_handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.raw_path.decode("ascii")))
        if request.url.raw_path == b"/api/v1/federation/guest/exchange":
            return httpx.Response(
                200,
                json={
                    "access_token": "REMOTE_GUEST_JWT",
                    "expires_in_seconds": 300,
                    "device_id": BOB_DEV,
                    "peer_domain": "home.example",
                    "allow_stream_broadcast": False,
                    "accessible_channels": [],
                    "user": {
                        "id": BOB_ID,
                        "username": "bob",
                        "display_name": "Bob",
                        "home_domain": "home.example",
                        "handle": "bob@home.example",
                        "role": "guest",
                        "is_remote": True,
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "livekit_url": "wss://lk.peer.example",
                "token": "fed-tok",
                "room_name": "room",
                "expires_in_seconds": 600,
                "reservation_expires_in_seconds": 120,
                "current_key_epoch": 1,
                "room_snapshot": {},
            },
        )

    async with CampfireClient(
        "https://home.example",
        access_token="TOKEN",
        transport=httpx.MockTransport(home_handler),
    ) as client:
        await client.get_dm_call(weird_id)
        await client.ring_dm_call(weird_id)
        await client.accept_dm_call(weird_id, CALL_ID)
        await client.decline_dm_call(weird_id, CALL_ID)
        await client.end_dm_call(weird_id)
        await client.join_dm_call(weird_id)
        await client.join_dm_call(
            weird_id,
            federated_join=FederatedCallJoinInfo(
                host_domain="peer.example",
                host_api_base_url="https://peer.example",
                passport="cfp1.hdr.pay.sig",
                dm_id=weird_id,
            ),
            host_transport=httpx.MockTransport(remote_handler),
        )
        await client.start_stream(weird_id)
        await client.stop_stream(weird_id)
        await client.upload_attachment(weird_id, b"ct")
        await client.upload_attachment_preview(weird_id, b"pv")
        await client.download_attachment(weird_id)
        await client.download_attachment_preview(weird_id)
        await client.send_p2p_signal(
            weird_id,
            transfer_id=TX_ID,
            target_user_id=BOB_ID,
            signal_type="offer",
            epoch=1,
            sender_device_id=ALICE_DEV,
            nonce="AAAA",
            ciphertext="BBBB",
            sender_sig="CCCC",
        )

    assert seen == [
        ("GET", f"/api/v1/dms/{encoded_id}/call"),
        ("POST", f"/api/v1/dms/{encoded_id}/call/ring"),
        ("POST", f"/api/v1/dms/{encoded_id}/call/accept"),
        ("POST", f"/api/v1/dms/{encoded_id}/call/decline"),
        ("POST", f"/api/v1/dms/{encoded_id}/call/end"),
        ("POST", f"/api/v1/channels/{encoded_id}/join"),
        ("POST", "/api/v1/federation/guest/exchange"),
        ("POST", f"/api/v1/channels/{encoded_id}/join"),
        ("POST", f"/api/v1/channels/{encoded_id}/streams/start"),
        ("POST", f"/api/v1/channels/{encoded_id}/streams/stop"),
        ("POST", f"/api/v1/channels/{encoded_id}/attachments"),
        ("POST", f"/api/v1/attachments/{encoded_id}/preview"),
        ("GET", f"/api/v1/attachments/{encoded_id}"),
        ("GET", f"/api/v1/attachments/{encoded_id}/preview"),
        ("POST", f"/api/v1/dms/{encoded_id}/p2p-signal"),
    ]
