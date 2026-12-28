"""Unit tests for fault-tolerant paginated message history (GAP-008)."""

from __future__ import annotations

import json

import httpx
import pytest

from campfire_sdk import (
    CampfireClient,
    MessageHistoryPage,
    MissingChannelKeyError,
    TofuKeyMismatchError,
    TofuPinStore,
    build_text_envelope,
    crypto,
)


def _signed_row(
    *,
    msg_id: str,
    channel_id: str,
    author_id: str,
    device_id: str,
    epoch: int,
    cek: bytes,
    sig_priv: bytes,
    body: str,
    created_at: str,
) -> dict:
    enc = crypto.encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=msg_id,
        author_id=author_id,
        epoch=epoch,
        plaintext=build_text_envelope(body).to_bytes(),
    )
    sig = crypto.sign_message(sig_priv, enc.aad, enc.nonce, enc.ciphertext)
    return {
        "id": msg_id,
        "channel_id": channel_id,
        "author_id": author_id,
        "sender_device_id": device_id,
        "epoch": epoch,
        "reply_to_id": None,
        "message_type": "default",
        "nonce": crypto.b64_encode(enc.nonce),
        "ciphertext": crypto.b64_encode(enc.ciphertext),
        "sender_sig": crypto.b64_encode(sig),
        "created_at": created_at,
        "edited_at": None,
        "deleted_at": None,
    }


def _device_row(
    *,
    user_id: str,
    username: str,
    device_id: str,
    sig_pub: bytes,
    sig_priv: bytes,
    kem_pub: bytes,
) -> dict:
    return {
        "user_id": user_id,
        "username": username,
        "device_id": device_id,
        "ik_sig_pub": crypto.b64_encode(sig_pub),
        "dk_kem_pub": crypto.b64_encode(kem_pub),
        "device_self_sig": crypto.b64_encode(
            crypto.sign_device_self_sig(sig_priv, device_id, sig_pub, kem_pub)
        ),
        "fingerprint_sha384": crypto.sig_fingerprint_sha384(sig_pub).hex(),
        "is_bot": False,
        "is_guest": False,
        "home_domain": "fam.test",
    }


@pytest.mark.asyncio
async def test_list_messages_page_fault_tolerant_pagination_and_tofu_hard_fail() -> None:
    channel_id = "01950000-0000-7000-8000-00000000c001"
    author_id = "01950000-0000-7000-8000-00000000a001"
    device_id = "01950000-0000-7000-8000-00000000d001"
    sig = crypto.sig_keygen()
    kem = crypto.kem_keygen()
    swapped_sig = crypto.sig_keygen()
    swapped_kem = crypto.kem_keygen()
    cek1 = b"\x11" * 32
    cek2 = b"\x22" * 32

    msg_ep2 = _signed_row(
        msg_id="01950000-0000-7000-8000-00000000m003",
        channel_id=channel_id,
        author_id=author_id,
        device_id=device_id,
        epoch=2,
        cek=cek2,
        sig_priv=sig.private_key,
        body="epoch 2 hello",
        created_at="2026-12-27T12:03:00Z",
    )
    msg_ep1a = _signed_row(
        msg_id="01950000-0000-7000-8000-00000000m002",
        channel_id=channel_id,
        author_id=author_id,
        device_id=device_id,
        epoch=1,
        cek=cek1,
        sig_priv=sig.private_key,
        body="epoch 1 old a",
        created_at="2026-12-27T12:02:00Z",
    )
    msg_ep1b = _signed_row(
        msg_id="01950000-0000-7000-8000-00000000m001",
        channel_id=channel_id,
        author_id=author_id,
        device_id=device_id,
        epoch=1,
        cek=cek1,
        sig_priv=sig.private_key,
        body="epoch 1 old b",
        created_at="2026-12-27T12:01:00Z",
    )

    state = {"env_calls": 0, "params": {}, "swapped": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if (
            request.method == "GET"
            and request.url.path == f"/api/v1/channels/{channel_id}/messages"
        ):
            state["params"] = dict(request.url.params)
            return httpx.Response(
                200,
                json={
                    "messages": [msg_ep2, msg_ep1a, msg_ep1b],
                    "has_more": True,
                    "next_before_id": msg_ep1b["id"],
                    "next_before_created_at": msg_ep1b["created_at"],
                },
            )
        if (
            request.method == "GET"
            and request.url.path == f"/api/v1/channels/{channel_id}/envelopes/me"
        ):
            state["env_calls"] += 1
            return httpx.Response(200, json=[])
        if request.method == "GET" and request.url.path == f"/api/v1/channels/{channel_id}/keys":
            row = (
                _device_row(
                    user_id=author_id,
                    username="alice",
                    device_id=device_id,
                    sig_pub=swapped_sig.public_key,
                    sig_priv=swapped_sig.private_key,
                    kem_pub=swapped_kem.public_key,
                )
                if state["swapped"]
                else _device_row(
                    user_id=author_id,
                    username="alice",
                    device_id=device_id,
                    sig_pub=sig.public_key,
                    sig_priv=sig.private_key,
                    kem_pub=kem.public_key,
                )
            )
            return httpx.Response(200, json=[row])
        return httpx.Response(404, text=json.dumps({"detail": "not found"}))

    tofu = TofuPinStore()
    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://fam.test",
        access_token="tok",
        user_id=author_id,
        device_id="01950000-0000-7000-8000-00000000d999",
        kem_keypair=kem,
        tofu_store=tofu,
        transport=transport,
    ) as client:
        client.set_channel_cek(channel_id, 2, cek2)

        page = await client.list_messages_page(
            channel_id,
            limit=25,
            before_id="cursor-id",
            before_created_at="2026-12-27T12:10:00Z",
        )
        assert isinstance(page, MessageHistoryPage)
        assert state["params"] == {
            "paginated": "true",
            "limit": "25",
            "before_id": "cursor-id",
            "before_created_at": "2026-12-27T12:10:00Z",
        }
        assert len(page.messages) == 1
        assert page.messages[0].envelope.body == "epoch 2 hello"
        assert [s.reason for s in page.skipped] == ["missing_key", "missing_key"]
        assert page.missing_epochs == [1]
        assert page.has_more is True
        assert page.next_before_id == msg_ep1b["id"]
        assert page.next_before_created_at == msg_ep1b["created_at"]
        assert state["env_calls"] == 1

        # Backward-compatible list_messages returns only decrypted list
        msgs = await client.list_messages(channel_id, limit=50)
        assert len(msgs) == 1 and msgs[0].id == msg_ep2["id"]

        # skip_undecryptable=False raises MissingChannelKeyError
        with pytest.raises(MissingChannelKeyError):
            await client.list_messages_page(
                channel_id, skip_undecryptable=False, auto_fetch_envelopes=False
            )

    # TOFU mismatch is NEVER swallowed even when skip_undecryptable=True
    state["swapped"] = True
    async with CampfireClient(
        "https://fam.test",
        access_token="tok",
        user_id=author_id,
        device_id="01950000-0000-7000-8000-00000000d999",
        kem_keypair=kem,
        tofu_store=tofu,
        transport=transport,
    ) as fresh_client:
        fresh_client.set_channel_cek(channel_id, 2, cek2)
        with pytest.raises(TofuKeyMismatchError):
            await fresh_client.list_messages_page(
                channel_id, skip_undecryptable=True, auto_fetch_envelopes=False
            )
