"""Phase 11 Wave 1 tests: PQ MEK_booth sub-key exchange & Graduated Presence Postures."""

from __future__ import annotations

import asyncio
import base64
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
    BOOTH_KEY_AAD_PREFIX,
    BOOTH_KEY_SIG_DOMAIN,
    BOOTH_MEK_INFO_PREFIX,
    VALID_POSTURES,
    BoothKeyEnvelope,
    BoothState,
    CampfireClient,
    CampfireClientError,
    WrappedBoothKeyEnvelope,
    build_booth_key_aad,
    crypto,
    derive_booth_mek,
    unwrap_booth_key,
    unwrap_booth_key_async,
    wrap_booth_key,
    wrap_booth_key_async,
)

CH_ID = "11111111-1111-4111-8111-111111111111"
SENDER_DEV_ID = "22222222-2222-4222-8222-222222222222"
RECIP_DEV_ID = "33333333-3333-4333-8333-333333333333"
BOOTH_ID = "AudioZone_table_01"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _flip_byte(data: bytes, idx: int) -> bytes:
    buf = bytearray(data)
    buf[idx] ^= 0x01
    return bytes(buf)


def test_exports_and_constants() -> None:
    assert BOOTH_KEY_AAD_PREFIX == b"campfire-booth-key-v1|"
    assert BOOTH_KEY_SIG_DOMAIN == b"campfire-booth-key-sig-v1|"
    assert BOOTH_MEK_INFO_PREFIX == b"campfire-booth-mek-v1|"
    assert frozenset({"open", "listening", "heads_down"}) == VALID_POSTURES
    assert crypto.BOOTH_KEY_AAD_PREFIX == BOOTH_KEY_AAD_PREFIX
    assert crypto.BOOTH_KEY_SIG_DOMAIN == BOOTH_KEY_SIG_DOMAIN
    assert crypto.BOOTH_MEK_INFO_PREFIX == BOOTH_MEK_INFO_PREFIX
    for name in (
        "BOOTH_KEY_AAD_PREFIX",
        "BOOTH_KEY_SIG_DOMAIN",
        "BOOTH_MEK_INFO_PREFIX",
        "VALID_POSTURES",
        "PresencePosture",
        "BoothState",
        "BoothKeyEnvelope",
        "WrappedBoothKeyEnvelope",
        "build_booth_key_aad",
        "derive_booth_mek",
        "wrap_booth_key",
        "unwrap_booth_key",
        "wrap_booth_key_async",
        "unwrap_booth_key_async",
    ):
        assert hasattr(campfire_sdk, name), f"Missing export {name}"


def test_booth_key_aad_preserves_mixed_case_and_validates() -> None:
    aad = build_booth_key_aad(
        f"  {CH_ID.upper()}  ",
        f"  {BOOTH_ID}  ",
        7,
        f" {SENDER_DEV_ID.upper()} ",
        f" {RECIP_DEV_ID.upper()} ",
    )
    expected = (
        f"campfire-booth-key-v1|{CH_ID}|AudioZone_table_01|7|{SENDER_DEV_ID}|{RECIP_DEV_ID}"
    ).encode()
    assert aad == expected
    assert b"AudioZone_table_01" in aad
    assert b"audiozone_table_01" not in aad

    # Case sensitivity: lowercased booth_id yields strictly different AAD bytes
    aad_lower = build_booth_key_aad(CH_ID, BOOTH_ID.lower(), 7, SENDER_DEV_ID, RECIP_DEV_ID)
    assert aad_lower != aad

    for bad_epoch in (0, -1, True, False, "1"):
        with pytest.raises(ValueError, match="booth_epoch"):
            build_booth_key_aad(CH_ID, BOOTH_ID, bad_epoch, SENDER_DEV_ID, RECIP_DEV_ID)  # type: ignore[arg-type]

    for bad in ("", "   ", "a|b"):
        with pytest.raises(ValueError):
            build_booth_key_aad(bad, BOOTH_ID, 1, SENDER_DEV_ID, RECIP_DEV_ID)
        with pytest.raises(ValueError):
            build_booth_key_aad(CH_ID, bad, 1, SENDER_DEV_ID, RECIP_DEV_ID)
        with pytest.raises(ValueError):
            build_booth_key_aad(CH_ID, BOOTH_ID, 1, bad, RECIP_DEV_ID)
        with pytest.raises(ValueError):
            build_booth_key_aad(CH_ID, BOOTH_ID, 1, SENDER_DEV_ID, bad)


def test_wrap_unwrap_booth_key_roundtrip_and_async() -> None:
    sender_sig = crypto.sig_keygen()
    recip_kem = crypto.kem_keygen()
    booth_secret = os.urandom(32)

    wrapped = wrap_booth_key(
        booth_secret=booth_secret,
        channel_id=CH_ID.upper(),
        booth_id=BOOTH_ID,
        booth_epoch=3,
        sender_device_id=SENDER_DEV_ID.upper(),
        recipient_device_id=RECIP_DEV_ID.upper(),
        recipient_dk_kem_pub=recip_kem.public_key,
        sender_ik_sig_priv=sender_sig.private_key,
    )
    assert isinstance(wrapped, WrappedBoothKeyEnvelope)
    assert len(wrapped.kem_ciphertext) == 1120
    assert len(wrapped.wrapped_booth_key) == 60
    assert len(wrapped.sender_sig) == 3373
    assert wrapped.aad == build_booth_key_aad(
        CH_ID, BOOTH_ID, 3, SENDER_DEV_ID, RECIP_DEV_ID
    )

    unwrapped = unwrap_booth_key(
        channel_id=CH_ID,
        booth_id=BOOTH_ID,
        booth_epoch=3,
        sender_device_id=SENDER_DEV_ID,
        recipient_device_id=RECIP_DEV_ID,
        recipient_dk_kem_priv=recip_kem.private_key,
        sender_ik_sig_pub=sender_sig.public_key,
        kem_ciphertext=wrapped.kem_ciphertext,
        wrapped_booth_key=wrapped.wrapped_booth_key,
        sender_sig=wrapped.sender_sig,
    )
    assert unwrapped == booth_secret

    async def _run_async() -> None:
        wrapped_a = await wrap_booth_key_async(
            booth_secret=booth_secret,
            channel_id=CH_ID,
            booth_id=BOOTH_ID,
            booth_epoch=4,
            sender_device_id=SENDER_DEV_ID,
            recipient_device_id=RECIP_DEV_ID,
            recipient_dk_kem_pub=recip_kem.public_key,
            sender_ik_sig_priv=sender_sig.private_key,
        )
        unwrapped_a = await unwrap_booth_key_async(
            channel_id=CH_ID,
            booth_id=BOOTH_ID,
            booth_epoch=4,
            sender_device_id=SENDER_DEV_ID,
            recipient_device_id=RECIP_DEV_ID,
            recipient_dk_kem_priv=recip_kem.private_key,
            sender_ik_sig_pub=sender_sig.public_key,
            kem_ciphertext=wrapped_a.kem_ciphertext,
            wrapped_booth_key=wrapped_a.wrapped_booth_key,
            sender_sig=wrapped_a.sender_sig,
        )
        assert unwrapped_a == booth_secret

    asyncio.run(_run_async())


def test_unwrap_rejects_tampering_and_verifies_sig_before_decapsulate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sender_sig = crypto.sig_keygen()
    other_sig = crypto.sig_keygen()
    recip_kem = crypto.kem_keygen()
    booth_secret = os.urandom(32)

    wrapped = wrap_booth_key(
        booth_secret=booth_secret,
        channel_id=CH_ID,
        booth_id=BOOTH_ID,
        booth_epoch=2,
        sender_device_id=SENDER_DEV_ID,
        recipient_device_id=RECIP_DEV_ID,
        recipient_dk_kem_pub=recip_kem.public_key,
        sender_ik_sig_priv=sender_sig.private_key,
    )

    # Ensure kem_decapsulate is NOT invoked when signature verification fails
    decap_called = False
    orig_decap = crypto.kem_decapsulate

    def _spy_decap(*args: Any, **kwargs: Any) -> bytes:
        nonlocal decap_called
        decap_called = True
        return orig_decap(*args, **kwargs)

    monkeypatch.setattr(crypto, "kem_decapsulate", _spy_decap)

    tamper_cases: list[dict[str, Any]] = [
        {"sender_sig": _flip_byte(wrapped.sender_sig, 0)},  # Ed25519 sig half
        {"sender_sig": _flip_byte(wrapped.sender_sig, 100)},  # ML-DSA-65 sig half
        {"kem_ciphertext": _flip_byte(wrapped.kem_ciphertext, 0)},
        {"wrapped_booth_key": _flip_byte(wrapped.wrapped_booth_key, 20)},
        {"booth_epoch": 3},
        {"booth_id": BOOTH_ID.lower()},
        {"sender_device_id": "44444444-4444-4444-8444-444444444444"},
        {"recipient_device_id": "55555555-5555-4555-8555-555555555555"},
        {"channel_id": "66666666-6666-4666-8666-666666666666"},
        {"sender_ik_sig_pub": other_sig.public_key},
    ]

    for overrides in tamper_cases:
        decap_called = False
        kwargs: dict[str, Any] = {
            "channel_id": CH_ID,
            "booth_id": BOOTH_ID,
            "booth_epoch": 2,
            "sender_device_id": SENDER_DEV_ID,
            "recipient_device_id": RECIP_DEV_ID,
            "recipient_dk_kem_priv": recip_kem.private_key,
            "sender_ik_sig_pub": sender_sig.public_key,
            "kem_ciphertext": wrapped.kem_ciphertext,
            "wrapped_booth_key": wrapped.wrapped_booth_key,
            "sender_sig": wrapped.sender_sig,
        }
        kwargs.update(overrides)
        with pytest.raises(crypto.DecryptionError):
            unwrap_booth_key(**kwargs)
        assert decap_called is False, f"kem_decapsulate called on tampered case {list(overrides)}"

    with pytest.raises(crypto.DecryptionError, match="shorter"):
        unwrap_booth_key(
            channel_id=CH_ID,
            booth_id=BOOTH_ID,
            booth_epoch=2,
            sender_device_id=SENDER_DEV_ID,
            recipient_device_id=RECIP_DEV_ID,
            recipient_dk_kem_priv=recip_kem.private_key,
            sender_ik_sig_pub=sender_sig.public_key,
            kem_ciphertext=wrapped.kem_ciphertext,
            wrapped_booth_key=b"\x00" * 10,
            sender_sig=wrapped.sender_sig,
        )

    with pytest.raises(ValueError, match="booth_secret"):
        wrap_booth_key(
            booth_secret=b"\x00" * 16,
            channel_id=CH_ID,
            booth_id=BOOTH_ID,
            booth_epoch=1,
            sender_device_id=SENDER_DEV_ID,
            recipient_device_id=RECIP_DEV_ID,
            recipient_dk_kem_pub=recip_kem.public_key,
            sender_ik_sig_priv=sender_sig.private_key,
        )


def test_mek_booth_cryptographic_isolation_from_room_and_next_epoch() -> None:
    secret_n = os.urandom(32)
    secret_n1 = os.urandom(32)
    mek_room = crypto.derive_mek(secret_n, CH_ID, 5)  # even with identical IKM!
    mek_booth_n = derive_booth_mek(secret_n, CH_ID.upper(), f"  {BOOTH_ID} ", 5)
    mek_booth_n_same_secret_next_epoch = derive_booth_mek(secret_n, CH_ID, BOOTH_ID, 6)
    mek_booth_n1_fresh_secret = derive_booth_mek(secret_n1, CH_ID, BOOTH_ID, 6)
    mek_booth_lower = derive_booth_mek(secret_n, CH_ID, BOOTH_ID.lower(), 5)
    mek_booth_other_ch = derive_booth_mek(
        secret_n, "99999999-9999-4999-8999-999999999999", BOOTH_ID, 5
    )

    assert len(mek_booth_n) == 32
    assert len({
        mek_room,
        mek_booth_n,
        mek_booth_n_same_secret_next_epoch,
        mek_booth_n1_fresh_secret,
        mek_booth_lower,
        mek_booth_other_ch,
    }) == 6

    # Encrypt media frame under MEK_booth(epoch N) and prove decrypt fails under all other keys
    nonce = os.urandom(12)
    frame_aad = b"sframe-booth-audio-frame"
    frame_pt = b"private booth audio payload"
    frame_ct = crypto.aead_encrypt(mek_booth_n, nonce, frame_pt, frame_aad)

    assert crypto.aead_decrypt(mek_booth_n, nonce, frame_ct, frame_aad) == frame_pt
    for wrong_key in (
        mek_room,
        mek_booth_n_same_secret_next_epoch,
        mek_booth_n1_fresh_secret,
        mek_booth_lower,
        mek_booth_other_ch,
    ):
        with pytest.raises(crypto.DecryptionError):
            crypto.aead_decrypt(wrong_key, nonce, frame_ct, frame_aad)


def test_booth_and_posture_rest_client_methods() -> None:
    seen: list[tuple[str, str, dict[str, Any] | None, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen.append((request.method, request.url.path, body, dict(request.url.params)))
        if request.method == "POST" and request.url.path.endswith(f"/booths/{BOOTH_ID}/enter"):
            return httpx.Response(
                200,
                json={
                    "channel_id": CH_ID,
                    "booth_id": BOOTH_ID,
                    "booth_epoch": 2,
                    "occupant_ids": [SENDER_DEV_ID, RECIP_DEV_ID],
                    "key_leader_user_id": SENDER_DEV_ID,
                },
            )
        if request.method == "POST" and request.url.path.endswith("/booths/leave"):
            return httpx.Response(
                200,
                json={
                    "channel_id": CH_ID,
                    "left": True,
                    "booth_id": None,
                    "booth_epoch": 2,
                    "occupant_ids": [],
                },
            )
        if request.method == "POST" and request.url.path.endswith(f"/booths/{BOOTH_ID}/envelopes"):
            return httpx.Response(200, json={"stored": 1, "booth_epoch": 2})
        if request.method == "GET" and request.url.path.endswith(f"/booths/{BOOTH_ID}/envelopes"):
            return httpx.Response(
                200,
                json=[
                    {
                        "channel_id": CH_ID,
                        "booth_id": BOOTH_ID,
                        "booth_epoch": 2,
                        "sender_user_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        "sender_device_id": SENDER_DEV_ID,
                        "recipient_device_id": RECIP_DEV_ID,
                        "kem_ciphertext": "KEM==",
                        "wrapped_booth_key": "KEY==",
                        "sender_sig": "SIG==",
                    }
                ],
            )
        if request.method == "PUT" and request.url.path.endswith("/posture"):
            return httpx.Response(200, json={"channel_id": CH_ID, "posture": body["posture"]})
        return httpx.Response(404)

    async def _run() -> None:
        async with CampfireClient(
            "https://campfire.example",
            access_token="tok_test",
            device_id=SENDER_DEV_ID,
            transport=httpx.MockTransport(handler),
        ) as client:
            entered = await client.enter_booth(CH_ID.upper(), BOOTH_ID, position=(1.0, 2.5, -3.0))
            assert isinstance(entered, BoothState)
            assert entered.booth_id == BOOTH_ID
            assert entered.booth_epoch == 2
            assert entered.members == (SENDER_DEV_ID, RECIP_DEV_ID)
            assert entered.key_leader_user_id == SENDER_DEV_ID

            left = await client.leave_booth(CH_ID)
            assert left.booth_id is None
            assert left.members == ()
            assert left.key_leader_user_id is None

            env = BoothKeyEnvelope(
                recipient_device_id=RECIP_DEV_ID,
                kem_ciphertext="KEM==",
                wrapped_booth_key="KEY==",
                sender_sig="SIG==",
            )
            up = await client.upload_booth_envelopes(CH_ID, BOOTH_ID, 2, [env])
            assert up["stored"] == 1

            fetched = await client.get_booth_envelopes(
                CH_ID, BOOTH_ID, epoch=2, device_id=RECIP_DEV_ID
            )
            assert len(fetched) == 1
            assert isinstance(fetched[0], BoothKeyEnvelope)
            assert fetched[0].booth_id == BOOTH_ID
            assert fetched[0].wrapped_booth_key == "KEY=="

            posture_res = await client.set_room_posture(CH_ID, "heads_down")
            assert posture_res["posture"] == "heads_down"

            with pytest.raises(ValueError, match="posture"):
                await client.set_room_posture(CH_ID, "invalid")  # type: ignore[arg-type]
            with pytest.raises(ValueError, match="position"):
                await client.enter_booth(CH_ID, BOOTH_ID, position=(1.0, 2.0))
            with pytest.raises(ValueError, match="position"):
                await client.enter_booth(CH_ID, BOOTH_ID, position=(1.0, float("nan"), 3.0))
            with pytest.raises(ValueError, match="booth_epoch"):
                await client.upload_booth_envelopes(CH_ID, BOOTH_ID, 0, [env])
            with pytest.raises(ValueError, match="epoch"):
                await client.get_booth_envelopes(CH_ID, BOOTH_ID, epoch=0)

    asyncio.run(_run())

    assert seen[0] == (
        "POST",
        f"/api/v1/channels/{CH_ID}/booths/{BOOTH_ID}/enter",
        {"position": [1.0, 2.5, -3.0]},
        {},
    )
    assert seen[1] == ("POST", f"/api/v1/channels/{CH_ID}/booths/leave", {}, {})
    assert seen[2] == (
        "POST",
        f"/api/v1/channels/{CH_ID}/booths/{BOOTH_ID}/envelopes",
        {
            "booth_epoch": 2,
            "sender_device_id": SENDER_DEV_ID,
            "envelopes": [
                {
                    "recipient_device_id": RECIP_DEV_ID,
                    "kem_ciphertext": "KEM==",
                    "wrapped_booth_key": "KEY==",
                    "sender_sig": "SIG==",
                }
            ],
        },
        {},
    )
    assert seen[3] == (
        "GET",
        f"/api/v1/channels/{CH_ID}/booths/{BOOTH_ID}/envelopes",
        None,
        {"epoch": "2", "device_id": RECIP_DEV_ID},
    )
    assert seen[4] == (
        "PUT",
        f"/api/v1/channels/{CH_ID}/posture",
        {"posture": "heads_down"},
        {},
    )


def test_booth_state_from_dict_occupant_ids_and_fallbacks() -> None:
    server_state = BoothState.from_dict(
        {
            "channel_id": CH_ID,
            "booth_id": BOOTH_ID,
            "booth_epoch": 5,
            "occupant_ids": ["user_a", "user_b"],
            "members": ["stale_member"],
            "key_leader_user_id": "user_a",
        }
    )
    assert server_state.channel_id == CH_ID
    assert server_state.booth_id == BOOTH_ID
    assert server_state.booth_epoch == 5
    assert server_state.members == ("user_a", "user_b")
    assert server_state.key_leader_user_id == "user_a"

    empty_occ = BoothState.from_dict(
        {
            "booth_id": BOOTH_ID,
            "booth_epoch": 6,
            "occupant_ids": [],
            "members": ["should_not_be_used"],
        },
        channel_id=CH_ID,
    )
    assert empty_occ.channel_id == CH_ID
    assert empty_occ.members == ()
    assert empty_occ.key_leader_user_id is None

    for key in ("members", "member_ids", "user_ids"):
        fallback = BoothState.from_dict(
            {"channel_id": CH_ID, "booth_id": BOOTH_ID, "booth_epoch": 1, key: ["u1", "u2"]}
        )
        assert fallback.members == ("u1", "u2")
        assert fallback.key_leader_user_id is None


def test_send_ws_posture_frame_and_guards() -> None:
    sent_frames: list[dict[str, Any]] = []

    class _FakeWs:
        async def send(self, raw: str) -> None:
            sent_frames.append(json.loads(raw))

    async def _run() -> None:
        async with CampfireClient(
            "https://campfire.example",
            access_token="tok_test",
            device_id=SENDER_DEV_ID,
        ) as client:
            with pytest.raises(CampfireClientError, match="No active WebSocket"):
                await client.send_ws_posture(CH_ID, "open")

            client._active_ws = _FakeWs()
            for posture in ("open", "listening", "heads_down"):
                await client.send_ws_posture(CH_ID.upper(), posture)  # type: ignore[arg-type]

            with pytest.raises(ValueError, match="posture"):
                await client.send_ws_posture(CH_ID, "away")  # type: ignore[arg-type]

    asyncio.run(_run())
    assert sent_frames == [
        {"type": "set_posture", "channel_id": CH_ID, "posture": "open"},
        {"type": "set_posture", "channel_id": CH_ID, "posture": "listening"},
        {"type": "set_posture", "channel_id": CH_ID, "posture": "heads_down"},
    ]


def test_cross_language_python_to_ts_booth_key_decrypt_parity() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required for Python -> TypeScript cross-language parity"
    ts_dir = Path(__file__).resolve().parents[2] / "ts"

    sender_sig = crypto.sig_keygen()
    recip_kem = crypto.kem_keygen()
    booth_secret = os.urandom(32)
    expected_mek = derive_booth_mek(booth_secret, CH_ID, BOOTH_ID, 11)
    wrapped = wrap_booth_key(
        booth_secret=booth_secret,
        channel_id=CH_ID.upper(),
        booth_id=BOOTH_ID,
        booth_epoch=11,
        sender_device_id=SENDER_DEV_ID.upper(),
        recipient_device_id=RECIP_DEV_ID.upper(),
        recipient_dk_kem_pub=recip_kem.public_key,
        sender_ik_sig_priv=sender_sig.private_key,
    )

    payload = {
        "channelId": CH_ID,
        "boothId": BOOTH_ID,
        "boothEpoch": 11,
        "senderDeviceId": SENDER_DEV_ID,
        "recipientDeviceId": RECIP_DEV_ID,
        "recipientDkKemPriv": _b64(recip_kem.private_key),
        "recipientDkKemPub": _b64(recip_kem.public_key),
        "senderIkSigPub": _b64(sender_sig.public_key),
        "kemCiphertext": _b64(wrapped.kem_ciphertext),
        "wrappedBoothKey": _b64(wrapped.wrapped_booth_key),
        "senderSig": _b64(wrapped.sender_sig),
    }
    js = (
        "import { buildBoothKeyAad, deriveBoothMek, unwrapBoothKey } from './src/index.ts';"
        "const d = JSON.parse(process.argv[1]);"
        "const b = (s) => Buffer.from(s, 'base64');"
        "const aad = buildBoothKeyAad("
        "  d.channelId.toUpperCase(), `  ${d.boothId}  `, d.boothEpoch,"
        "  d.senderDeviceId.toUpperCase(), d.recipientDeviceId.toUpperCase());"
        "const secret = unwrapBoothKey({"
        "  channelId: d.channelId,"
        "  boothId: d.boothId,"
        "  boothEpoch: d.boothEpoch,"
        "  senderDeviceId: d.senderDeviceId,"
        "  recipientDeviceId: d.recipientDeviceId,"
        "  recipientDkKemPriv: b(d.recipientDkKemPriv),"
        "  recipientDkKemPub: b(d.recipientDkKemPub),"
        "  senderIkSigPub: b(d.senderIkSigPub),"
        "  kemCiphertext: b(d.kemCiphertext),"
        "  wrappedBoothKey: b(d.wrappedBoothKey),"
        "  senderSig: b(d.senderSig),"
        "});"
        "const mek = deriveBoothMek(secret, d.channelId, d.boothId, d.boothEpoch);"
        "console.log(JSON.stringify({"
        "  aad_b64: aad.toString('base64'),"
        "  secret_b64: secret.toString('base64'),"
        "  mek_b64: mek.toString('base64'),"
        "}));"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js, json.dumps(payload)],
        cwd=ts_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    out = json.loads(proc.stdout)
    assert base64.b64decode(out["aad_b64"]) == wrapped.aad
    assert base64.b64decode(out["secret_b64"]) == booth_secret
    assert base64.b64decode(out["mek_b64"]) == expected_mek
