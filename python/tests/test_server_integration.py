"""End-to-end in-process FastAPI integration test: campfire-sdk <-> campfire-server."""

from __future__ import annotations

import importlib.util
import json
import os
import secrets
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest

pytest.importorskip("campfire_server")

from campfire_server.config import Settings  # noqa: E402
from campfire_server.db import Base, Channel, Invite, Message  # noqa: E402
from campfire_server.main import create_app  # noqa: E402
from campfire_server.security.tokens import (  # noqa: E402
    DEFAULT_KDF_PARAMS,
    hash_invite_code,
    invite_code_prefix,
)
from campfire_server.ws_hub import AppWsHub  # noqa: E402
from sqlalchemy import Engine, create_engine, event, select  # noqa: E402
from sqlalchemy.orm import Session as SyncSession  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from campfire_sdk import (  # noqa: E402
    CampfireBot,
    CampfireClient,
    MfaRequiredError,
    ToyEvent,
    bip39,
    build_command_envelope,
    crypto,
    load_or_generate_bot_keys,
    parse_message_envelope,
)


class _AsyncSessionAdapter:
    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

    def add(self, instance: object) -> None:
        self._s.add(instance)

    def add_all(self, instances: Any) -> None:
        self._s.add_all(instances)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.execute(statement, *args, **kwargs)

    async def get(self, entity: Any, ident: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.get(entity, ident, *args, **kwargs)

    async def flush(self) -> None:
        self._s.flush()

    async def commit(self) -> None:
        self._s.commit()

    async def rollback(self) -> None:
        self._s.rollback()

    async def refresh(self, instance: object) -> None:
        self._s.refresh(instance)

    async def delete(self, instance: object) -> None:
        self._s.delete(instance)

    async def close(self) -> None:
        self._s.close()


class _SqliteTestDb:
    def __init__(self) -> None:
        self.engine: Engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(self.engine, "connect")
        def _enable_sqlite_fks(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        Base.metadata.create_all(self.engine)

    @asynccontextmanager
    async def session_factory(self):
        raw = SyncSession(bind=self.engine, expire_on_commit=False)
        try:
            yield _AsyncSessionAdapter(raw)
        finally:
            raw.close()

    def sync_session(self) -> SyncSession:
        return SyncSession(bind=self.engine, expire_on_commit=False)

    def dispose(self) -> None:
        self.engine.dispose()


class _FakeLiveKitService:
    def mint_join_token(self, **kwargs: Any) -> str:
        return f"fake-lk-token-{kwargs['user_id']}"

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        return None

    async def remove_participant(self, room_name: str, identity: str) -> None:
        return None


def _load_dice_example():
    path = Path(__file__).resolve().parents[2] / "examples" / "python" / "dice_roller_bot.py"
    spec = importlib.util.spec_from_file_location("dice_roller_bot_it", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


async def _register_human(
    transport: httpx.ASGITransport,
    sqlite_db: _SqliteTestDb,
    *,
    username: str,
    display_name: str,
    role: str = "member",
) -> CampfireClient:
    invite_code = f"INV-{secrets.token_urlsafe(12)}"
    with sqlite_db.sync_session() as db:
        db.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(invite_code),
                code_prefix=invite_code_prefix(invite_code),
                grants_role=role,
                max_uses=1,
            )
        )
        db.commit()

    ik = crypto.sig_keygen()
    dk = crypto.kem_keygen()
    device_id = str(uuid4())
    auth_salt = os.urandom(16)
    recovery_salt = os.urandom(16)
    pw_keys = crypto.derive_password_keys(f"pw-{username}-12345".encode(), auth_salt)
    rk_keys = crypto.derive_recovery_keys(f"rk-{username}-99999".encode(), recovery_salt)
    self_sig = crypto.sign_device_self_sig(ik.private_key, device_id, ik.public_key, dk.public_key)
    pw_nonce = os.urandom(12)
    rk_nonce = os.urandom(12)

    async with httpx.AsyncClient(transport=transport, base_url="http://campfire.local") as http:
        resp = await http.post(
            "/api/v1/auth/register",
            json={
                "username": username,
                "display_name": display_name,
                "invite_code": invite_code,
                "auth_salt": crypto.b64_encode(auth_salt),
                "auth_secret_b64": crypto.b64_encode(pw_keys.auth_secret),
                "recovery_salt": crypto.b64_encode(recovery_salt),
                "recovery_auth_secret_b64": crypto.b64_encode(rk_keys.recovery_auth_secret),
                "device_id": device_id,
                "device_label_ciphertext": crypto.b64_encode(b"desktop"),
                "ik_sig_pub": crypto.b64_encode(ik.public_key),
                "dk_kem_pub": crypto.b64_encode(dk.public_key),
                "device_self_sig": crypto.b64_encode(self_sig),
                "key_backup": {
                    "kdf_params_json": DEFAULT_KDF_PARAMS,
                    "password_wrapped_vault": crypto.b64_encode(
                        pw_nonce + crypto.aead_encrypt(pw_keys.vault_key, pw_nonce, b"v")
                    ),
                    "recovery_wrapped_vault": crypto.b64_encode(
                        rk_nonce + crypto.aead_encrypt(rk_keys.recovery_vault_key, rk_nonce, b"v")
                    ),
                },
            },
        )
        assert resp.status_code == 201, resp.text
        data = resp.json()
    return CampfireClient(
        "http://campfire.local",
        access_token=data["access_token"],
        device_id=device_id,
        user_id=data["user"]["id"],
        sig_keypair=ik,
        kem_keypair=dk,
        transport=transport,
    )


async def test_sdk_bot_full_e2ee_roundtrip_against_campfire_server(tmp_path: Path) -> None:
    sqlite_db = _SqliteTestDb()
    settings = Settings(
        _env_file=None,
        secret_key="44" * 32,
        dev_mode=False,
        community_name="SDK Integration Test",
        home_domain="camp.local",
        require_invite=True,
        uploads_dir=tmp_path / "uploads",
        livekit_api_key="campfire-sdk-it-lk-key",
        livekit_api_secret="campfire-sdk-it-livekit-secret-not-placeholder-32ch",
        livekit_public_url="wss://camp.local/livekit",
    )
    app = create_app(
        settings=settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=AppWsHub(),
    )
    transport = httpx.ASGITransport(app=app)
    dice = _load_dice_example()

    try:
        owner = await _register_human(
            transport, sqlite_db, username="owner", display_name="Owner", role="owner"
        )
        try:
            async with httpx.AsyncClient(
                transport=transport, base_url="http://campfire.local"
            ) as admin_http:
                owner_headers = owner._auth_headers()

                # Create #general channel
                ch_resp = await admin_http.post(
                    "/api/v1/channels",
                    json={
                        "name": "general",
                        "type": "text",
                        "creator_device_id": owner.device_id,
                    },
                    headers=owner_headers,
                )
                assert ch_resp.status_code == 201, ch_resp.text
                channel_id = ch_resp.json()["id"]

                # Create bot via POST /api/v1/admin/bots
                bot_resp = await admin_http.post(
                    "/api/v1/admin/bots",
                    json={
                        "username": "dice-bot",
                        "display_name": "Dice Bot",
                        "token_label": "it",
                        "expires_in_days": 30,
                    },
                    headers=owner_headers,
                )
                assert bot_resp.status_code == 201, bot_resp.text
                bot_info = bot_resp.json()
                bot_id = bot_info["bot"]["id"]
                bot_device_id = bot_info["device_id"]
                bot_token = bot_info["token"]

                # Persist & load bot keys with 0o600 permissions
                key_file = tmp_path / "dice_bot_keys.json"
                keys = load_or_generate_bot_keys(key_file, device_id=bot_device_id)
                if os.name == "posix":
                    assert (key_file.stat().st_mode & 0o777) == 0o600

                async with CampfireClient(
                    "http://campfire.local",
                    bot_token=bot_token,
                    device_id=keys.device_id,
                    sig_keypair=keys.sig_keypair,
                    kem_keypair=keys.kem_keypair,
                    transport=transport,
                ) as bot_client:
                    # Pre-key bootstrap: /api/v1/users/me works before device key exists!
                    me = await bot_client.get_me()
                    assert me["id"] == bot_id
                    assert me["is_bot"] is True

                    # Register bot PQ device key via POST /api/v1/keys/devices
                    reg_res = await bot_client.ensure_bot_device_registered(
                        device_id=bot_device_id
                    )
                    assert reg_res["device_id"] == bot_device_id

                    # Grant bot access to #general
                    grant_resp = await admin_http.post(
                        f"/api/v1/admin/bots/{bot_id}/channels/{channel_id}",
                        headers=owner_headers,
                    )
                    assert grant_resp.status_code == 201, grant_resp.text

                    # Owner wraps CEK to all channel devices (including bot)
                    cek = await owner.wrap_and_upload_cek(channel_id, 1)

                    # Bot registers slash commands via PUT /api/v1/bots/me/commands (NO 422!)
                    bot = CampfireBot(bot_client)
                    dice.register(bot)
                    assert await bot.sync_commands() is True

                    # Verify server published merged commands for #general
                    ch_cmds = await admin_http.get(
                        f"/api/v1/channels/{channel_id}/commands", headers=owner_headers
                    )
                    assert ch_cmds.status_code == 200
                    assert ch_cmds.json()["bots"][0]["commands"][0]["name"] == "roll"

                    # Owner sends canonical E2EE `/roll 2d6+3` command with string `args`
                    cmd_env = build_command_envelope("roll", "2d6+3", body="/roll 2d6+3")
                    sent_cmd = await owner.send_message(channel_id, cmd_env, epoch=1)

                    # Bot verifies sender key via /channels/{id}/keys, unwraps CEK, & replies!
                    await bot.handle_event({"type": "message_created", "payload": sent_cmd})
                    assert bot_client.get_channel_cek(channel_id, 1) == cek

                    # Owner reads messages and finds bot's E2EE embed reply with `id` button
                    msgs = await owner.list_messages(channel_id)
                    bot_replies = [m for m in msgs if m.author_id == bot_id]
                    assert len(bot_replies) == 1
                    first_reply = bot_replies[0]
                    assert first_reply.signature_valid is True
                    assert first_reply.envelope.kind == "embed"
                    assert first_reply.envelope.embed is not None
                    btn = first_reply.envelope.embed.buttons[0]
                    assert btn.id == "roll_again:2d6+3"
                    assert btn.style == "accent"

                    # Owner clicks "Roll Again" sending canonical E2EE `kind: "interactive"` reply
                    inter_payload = parse_message_envelope(
                        json.dumps(
                            {
                                "v": 1,
                                "kind": "interactive",
                                "body": "Roll Again",
                                "interaction": {
                                    "action_id": btn.id,
                                    "target_message_id": first_reply.id,
                                },
                            }
                        ).encode("utf-8")
                    )
                    sent_inter = await owner.send_message(
                        channel_id,
                        inter_payload,
                        epoch=1,
                        reply_to_id=first_reply.id,
                    )
                    await bot.handle_event({"type": "message_created", "payload": sent_inter})

                    msgs_after = await owner.list_messages(channel_id)
                    bot_replies_after = [m for m in msgs_after if m.author_id == bot_id]
                    assert len(bot_replies_after) == 2
                    assert all(m.signature_valid for m in bot_replies_after)

                    # Assert ZERO plaintext leaked into database messages table
                    with sqlite_db.sync_session() as db:
                        rows = db.execute(
                            select(Message).where(Message.channel_id == UUID(channel_id))
                        ).scalars().all()
                        assert len(rows) == 4
                        for row in rows:
                            blob = bytes(row.ciphertext)
                            for marker in (
                                b"/roll",
                                b"2d6+3",
                                b"Roll Again",
                                b"Campfire Dice Roller",
                                b"roll_again",
                            ):
                                assert marker not in blob
        finally:
            await owner.close()
    finally:
        sqlite_db.dispose()


async def test_group_dm_lifecycle_and_e2ee_toy_event_roundtrip(tmp_path: Path) -> None:
    sqlite_db = _SqliteTestDb()
    settings = Settings(
        _env_file=None,
        secret_key="55" * 32,
        dev_mode=False,
        community_name="SDK Phase 6 Integration Test",
        home_domain="camp.local",
        require_invite=True,
        uploads_dir=tmp_path / "uploads",
        livekit_api_key="campfire-sdk-p6-lk-key",
        livekit_api_secret="campfire-sdk-p6-livekit-secret-not-placeholder-32ch",
        livekit_public_url="wss://camp.local/livekit",
    )
    app = create_app(
        settings=settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=AppWsHub(),
    )
    transport = httpx.ASGITransport(app=app)
    dice = _load_dice_example()

    try:
        owner = await _register_human(
            transport, sqlite_db, username="owner", display_name="Owner", role="owner"
        )
        alice = await _register_human(
            transport, sqlite_db, username="alice", display_name="Alice"
        )
        bob = await _register_human(
            transport, sqlite_db, username="bob", display_name="Bob"
        )
        carol = await _register_human(
            transport, sqlite_db, username="carol", display_name="Carol"
        )
        try:
            # (a) Group DM create + add + rename + leave + CEK rotation pending
            group_key = os.urandom(32)
            name_nonce = os.urandom(12)
            name_ct = crypto.aead_encrypt(group_key, name_nonce, b"Tabletop Crew")
            gdm = await owner.create_group_dm(
                [alice.user_id, bob.user_id],
                name_ciphertext_b64=crypto.b64_encode(name_ct),
                name_nonce_b64=crypto.b64_encode(name_nonce),
            )
            assert gdm.is_group is True
            assert gdm.owner_id == owner.user_id
            assert len(gdm.participants) == 3

            # Add Carol -> sets cek_rotation_pending = True
            updated = await owner.add_group_dm_member(gdm.dm_id, carol.user_id)
            assert len(updated.participants) == 4
            with sqlite_db.sync_session() as db:
                ch_row = db.get(Channel, UUID(gdm.channel_id))
                assert ch_row is not None
                assert ch_row.cek_rotation_pending is True
                ch_row.cek_rotation_pending = False
                db.commit()

            # Rename group DM (encrypted name bytes only)
            new_nonce = os.urandom(12)
            new_ct = crypto.aead_encrypt(group_key, new_nonce, b"Friday Campaign")
            renamed = await owner.update_group_dm_name(
                gdm.dm_id,
                crypto.b64_encode(new_ct),
                crypto.b64_encode(new_nonce),
            )
            assert renamed.name_ciphertext_b64 == crypto.b64_encode(new_ct)

            # Carol leaves -> sets cek_rotation_pending = True again
            await carol.remove_group_dm_member(gdm.dm_id, carol.user_id)
            with sqlite_db.sync_session() as db:
                ch_row = db.get(Channel, UUID(gdm.channel_id))
                assert ch_row is not None
                assert ch_row.cek_rotation_pending is True

            # (b) Channel-granted bot sending & receiving verified E2EE toy_event (dice_tray)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://campfire.local"
            ) as admin_http:
                owner_headers = owner._auth_headers()
                ch_resp = await admin_http.post(
                    "/api/v1/channels",
                    json={
                        "name": "tabletop",
                        "type": "text",
                        "creator_device_id": owner.device_id,
                    },
                    headers=owner_headers,
                )
                assert ch_resp.status_code == 201, ch_resp.text
                channel_id = ch_resp.json()["id"]

                bot_resp = await admin_http.post(
                    "/api/v1/admin/bots",
                    json={
                        "username": "tray-bot",
                        "display_name": "Tray Bot",
                        "token_label": "it-p6",
                        "expires_in_days": 30,
                    },
                    headers=owner_headers,
                )
                assert bot_resp.status_code == 201, bot_resp.text
                bot_info = bot_resp.json()
                bot_id = bot_info["bot"]["id"]
                bot_device_id = bot_info["device_id"]
                bot_token = bot_info["token"]

                keys = load_or_generate_bot_keys(
                    tmp_path / "tray_bot_keys.json", device_id=bot_device_id
                )
                async with CampfireClient(
                    "http://campfire.local",
                    bot_token=bot_token,
                    device_id=keys.device_id,
                    sig_keypair=keys.sig_keypair,
                    kem_keypair=keys.kem_keypair,
                    transport=transport,
                ) as bot_client:
                    await bot_client.get_me()
                    await bot_client.ensure_bot_device_registered(device_id=bot_device_id)
                    grant = await admin_http.post(
                        f"/api/v1/admin/bots/{bot_id}/channels/{channel_id}",
                        headers=owner_headers,
                    )
                    assert grant.status_code == 201, grant.text

                    await owner.wrap_and_upload_cek(channel_id, 1)

                    bot = CampfireBot(bot_client)
                    dice.register(bot, emit_tray=True)
                    bot_seen_toys: list[ToyEvent] = []

                    @bot.on_toy_event("dice_tray")
                    async def on_tray(ctx, msg, ev: ToyEvent) -> None:
                        bot_seen_toys.append(ev)

                    # Owner sends a verified dice_tray toy_event -> bot receives it
                    owner_toy = ToyEvent(
                        toy_id="dice_tray",
                        action="roll",
                        data={
                            "roll_id": str(uuid4()),
                            "notation": "1d20+5",
                            "results": [14],
                            "modifier": 5,
                            "total": 19,
                        },
                        summary_body="Rolled 1d20+5 = 19",
                    )
                    sent_owner_toy = await owner.send_toy_event(channel_id, owner_toy, epoch=1)
                    await bot.handle_event({"type": "message_created", "payload": sent_owner_toy})
                    assert len(bot_seen_toys) == 1
                    assert bot_seen_toys[0].toy_id == "dice_tray"
                    assert bot_seen_toys[0].data["total"] == 19

                    # Owner sends /roll 2d6+3 -> bot replies with embed AND dice_tray toy_event
                    sent_cmd = await owner.send_message(
                        channel_id,
                        build_command_envelope("roll", "2d6+3", body="/roll 2d6+3"),
                        epoch=1,
                    )
                    await bot.handle_event({"type": "message_created", "payload": sent_cmd})

                    msgs = await owner.list_messages(channel_id)
                    bot_toys = [
                        m
                        for m in msgs
                        if m.author_id == bot_id and m.envelope.kind == "toy_event"
                    ]
                    assert len(bot_toys) == 1
                    assert bot_toys[0].signature_valid is True
                    assert bot_toys[0].envelope.toy is not None
                    assert bot_toys[0].envelope.toy.toy_id == "dice_tray"
                    assert bot_toys[0].envelope.toy.action == "roll"
                    assert bot_toys[0].envelope.toy.data["notation"] == "2d6+3"

                    # Verify zero plaintext in DB for both messages and Group DM name
                    with sqlite_db.sync_session() as db:
                        rows = db.execute(
                            select(Message).where(Message.channel_id == UUID(channel_id))
                        ).scalars().all()
                        assert len(rows) == 4
                        for row in rows:
                            blob = bytes(row.ciphertext)
                            for marker in (
                                b"dice_tray",
                                b"toy_event",
                                b"1d20+5",
                                b"2d6+3",
                                b"Rolled",
                            ):
                                assert marker not in blob
        finally:
            await owner.close()
            await alice.close()
            await bob.close()
            await carol.close()
    finally:
        sqlite_db.dispose()


async def test_pager_friend_lifecycle_and_read_states_integration(tmp_path: Path) -> None:
    sqlite_db = _SqliteTestDb()
    settings = Settings(
        _env_file=None,
        secret_key="66" * 32,
        dev_mode=False,
        community_name="SDK Pager Integration Test",
        home_domain="camp.local",
        require_invite=True,
        uploads_dir=tmp_path / "uploads",
        livekit_api_key="campfire-sdk-pager-lk-key",
        livekit_api_secret="campfire-sdk-pager-livekit-secret-not-placeholder-32ch",
        livekit_public_url="wss://camp.local/livekit",
    )
    app = create_app(
        settings=settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=AppWsHub(),
    )
    transport = httpx.ASGITransport(app=app)

    try:
        alice = await _register_human(
            transport, sqlite_db, username="alice", display_name="Alice", role="owner"
        )
        bob = await _register_human(
            transport, sqlite_db, username="bob", display_name="Bob"
        )
        try:
            # Friend request -> accept -> create DM -> mark read & mute
            req = await alice.send_friend_request("bob")
            assert req["status"] == "pending_out"
            acc = await bob.accept_friend_request(alice.user_id)
            assert acc["status"] == "accepted"

            dm = await alice.create_dm(peer_user_id=bob.user_id)
            await alice.create_epoch(dm.channel_id, 1, rotation_reason="initial")
            await alice.wrap_and_upload_cek(dm.channel_id, 1)
            dm_msg = await alice.send_message(dm.channel_id, "hello pager", epoch=1)

            async with httpx.AsyncClient(
                transport=transport, base_url="http://campfire.local"
            ) as admin_http:
                ch_resp = await admin_http.post(
                    "/api/v1/channels",
                    json={
                        "name": "general",
                        "type": "text",
                        "creator_device_id": alice.device_id,
                    },
                    headers=alice._auth_headers(),
                )
                assert ch_resp.status_code == 201, ch_resp.text
                gen_ch_id = ch_resp.json()["id"]

            states = await alice.list_read_states()
            assert any(s.channel_id == gen_ch_id for s in states)

            # Mark DM channel read & muted
            dm_read = await bob.mark_channel_read(
                dm.channel_id, last_read_message_id=dm_msg["id"]
            )
            assert dm_read.channel_id == dm.channel_id
            assert dm_read.last_read_message_id == dm_msg["id"]
            assert dm_read.unread_count == 0

            dm_muted = await bob.set_channel_mute(dm.channel_id, True)
            assert dm_muted.muted is True
            bob_dms = await bob.list_dms()
            assert bob_dms[0].muted is True

            # Block -> unblock -> re-request -> remove friend
            blk = await alice.block_user(bob.user_id)
            assert blk["status"] == "blocked"
            await alice.unblock_user(bob.user_id)
            assert await alice.list_friends() == []

            await alice.send_friend_request("bob")
            await bob.accept_friend_request(alice.user_id)
            await alice.remove_friend(bob.user_id)
            assert await alice.list_friends() == []
            assert await bob.list_friends() == []
        finally:
            await alice.close()
            await bob.close()
    finally:
        sqlite_db.dispose()


async def test_human_onboarding_bip39_new_device_mfa_and_claim(tmp_path: Path) -> None:
    sqlite_db = _SqliteTestDb()
    settings = Settings(
        _env_file=None,
        secret_key="77" * 32,
        dev_mode=False,
        community_name="SDK Onboarding Integration Test",
        home_domain="camp.local",
        require_invite=True,
        uploads_dir=tmp_path / "uploads",
        livekit_api_key="campfire-sdk-onboard-lk-key",
        livekit_api_secret="campfire-sdk-onboard-livekit-secret-not-placeholder-32ch",
        livekit_public_url="wss://camp.local/livekit",
    )
    app = create_app(
        settings=settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=AppWsHub(),
    )
    transport = httpx.ASGITransport(app=app)

    mnemonic = bip39.generate_mnemonic_24()
    assert len(mnemonic.split(" ")) == 24
    assert bip39.validate_mnemonic_24(mnemonic) is True
    assert bip39.validate_mnemonic_24(mnemonic.replace(" ", "  ").upper()) is True
    spot = bip39.pick_spot_check_indices(3)
    assert len(spot) == 3 and spot == sorted(set(spot))

    try:
        invite_code = f"INV-{secrets.token_urlsafe(12)}"
        with sqlite_db.sync_session() as db:
            db.add(
                Invite(
                    id=uuid4(),
                    code_hash=hash_invite_code(invite_code),
                    code_prefix=invite_code_prefix(invite_code),
                    grants_role="owner",
                    max_uses=1,
                )
            )
            db.commit()

        # 1. Register via invite code + BIP-39 24-word recovery key
        async with CampfireClient("http://campfire.local", transport=transport) as owner:
            reg = await owner.register(
                username="founder",
                display_name="Founder",
                password="super-strong-password-2026!",
                recovery_key=mnemonic,
                invite_code=invite_code,
                device_label="Primary Desktop",
            )
            assert reg["user"]["username"] == "founder"

            # Enroll TOTP MFA and grab a backup code
            enroll = (await owner._request("POST", "/api/v1/auth/mfa/enroll")).json()
            from campfire_server.security.totp import compute_totp

            code = compute_totp(enroll["secret_b32"], int(__import__("time").time()) // 30)
            confirm = (
                await owner._request(
                    "POST",
                    "/api/v1/auth/mfa/confirm",
                    json_body={
                        "pending_enrollment_token": enroll["pending_enrollment_token"],
                        "totp_code": code,
                    },
                )
            ).json()
            backup_code = confirm["backup_codes"][0]

            # 2. Second device (pager) hits MfaRequiredError then logs in w/ backup_code + new dev
            async with CampfireClient("http://campfire.local", transport=transport) as pager:
                with pytest.raises(MfaRequiredError):
                    await pager.login(
                        username="founder",
                        password="super-strong-password-2026!",
                        register_device_if_new=True,
                        device_label="Campfire Pager",
                    )
                sess = await pager.login(
                    username="founder",
                    password="super-strong-password-2026!",
                    backup_code=backup_code,
                    register_device_if_new=True,
                    device_label="Campfire Pager",
                )
                assert sess["device_id"] == pager.device_id
                assert pager.sig_keypair is not None and pager.kem_keypair is not None

            # 3. Admin provisions pending_claim account -> user claims via client.claim_account
            prov = (
                await owner._request(
                    "POST",
                    "/api/v1/admin/users/provision",
                    json_body={"username": "newcomer", "display_name": "Newcomer"},
                )
            ).json()
            claim_token = prov["claim_token"]
            async with CampfireClient("http://campfire.local", transport=transport) as claimed:
                cmn = bip39.generate_mnemonic_24()
                csess = await claimed.claim_account(
                    claim_token=claim_token,
                    password="claimed-user-password-2026!",
                    recovery_key=cmn,
                    device_label="Campfire Pager Claimed",
                )
                assert csess["user"]["username"] == "newcomer"
    finally:
        sqlite_db.dispose()
