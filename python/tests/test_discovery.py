"""Phase 9 "The Campsite" discovery, canonical JSON, Server Card & Nexus tests."""

from __future__ import annotations

import json
import os
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest

from campfire_sdk import (
    CampfireClient,
    CampfireClientError,
    DirectoryCardEntry,
    DirectoryResponse,
    ListedRoomSummary,
    NexusDirectoryResponse,
    NexusEdge,
    ServerCard,
    VerifiedServerCard,
    crypto,
)

# Shared cross-language canonical JSON vector (also verified in ts/test/discovery.test.ts).
CANONICAL_PARITY_OBJ: dict[str, Any] = {
    "z": 1,
    "a": "hello",
    "emoji": "Campfire 🔥🌲✨",
    "accent": "café naïve — résumé",
    "nested": {"b": [True, False, None, 0, 42], "a": "line1\nline2\t\"quoted\"\\"},
    "\ue000_pua": "bmp_high",
    "🔥_key": "astral",
}
CANONICAL_PARITY_EXPECTED = (
    '{"a":"hello","accent":"caf\\u00e9 na\\u00efve \\u2014 r\\u00e9sum\\u00e9",'
    '"emoji":"Campfire \\ud83d\\udd25\\ud83c\\udf32\\u2728",'
    '"nested":{"a":"line1\\nline2\\t\\"quoted\\"\\\\","b":[true,false,null,0,42]},'
    '"z":1,"\\ue000_pua":"bmp_high","\\ud83d\\udd25_key":"astral"}'
)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _make_signed_server_card(
    sig_kp: crypto.HybridSigKeypair,
    *,
    domain: str = "alpha.example",
    api_base_url: str | None = None,
    community_name: str = "Alpha Campfire 🔥",
    description: str = "Cozy café & late-night retro chats.",
    tags: list[str] | None = None,
    public_link: str | None = "https://alpha.example/welcome",
    require_invite: bool = True,
    listed_rooms: list[dict[str, Any]] | None = None,
    linked_portals: list[str] | None = None,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
    ttl_seconds: int = 3600,
    domain_prefix: bytes = crypto.SERVER_CARD_SIG_DOMAIN,
    card_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    iat = (issued_at or now).astimezone(UTC)
    exp = (expires_at or (iat + timedelta(seconds=ttl_seconds))).astimezone(UTC)
    fp = crypto.sig_fingerprint_sha384(sig_kp.public_key).hex().lower()
    rooms = (
        listed_rooms
        if listed_rooms is not None
        else [
            {
                "channel_id": str(uuid4()),
                "name": "hearth",
                "type": "campfire",
                "scene_id": "retro_forest_camp_2d_v1",
                "theme_tag": "forest",
                "federation_access": "federated_public",
                "occupant_count": 2,
                "max_occupants": 16,
            }
        ]
    )
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url or f"https://{domain}",
        "community_name": community_name,
        "description": description,
        "tags": tags if tags is not None else ["cozy", "retro-gaming"],
        "public_link": public_link,
        "require_invite": require_invite,
        "server_sig_public_key": crypto.b64_encode(sig_kp.public_key),
        "server_sig_fingerprint_sha384": fp,
        "listed_rooms": rooms,
        "linked_portals": linked_portals if linked_portals is not None else ["beta.example"],
        "issued_at": _utc_iso(iat),
        "expires_at": _utc_iso(exp),
    }
    if card_overrides:
        card.update(card_overrides)
    canonical_bytes = crypto.canonical_json_compact(card).encode("utf-8")
    sig_bytes = crypto.sig_sign(sig_kp.private_key, canonical_bytes, domain_prefix=domain_prefix)
    return {"card": card, "signature": crypto.b64_encode(sig_bytes)}


def test_discovery_constants_and_canonical_json_parity() -> None:
    assert crypto.SERVER_CARD_SIG_DOMAIN == b"campfire-server-card-v1|"
    assert crypto.SERVER_CARD_SCHEMA_VERSION == 1
    assert crypto.SERVER_CARD_MAX_TTL_SECONDS == 86400
    assert crypto.DISCOVERY_MAX_HOP_DISTANCE == 2

    actual = crypto.canonical_json_compact(CANONICAL_PARITY_OBJ)
    assert actual == CANONICAL_PARITY_EXPECTED
    assert actual == json.dumps(
        CANONICAL_PARITY_OBJ, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def test_verify_server_card_envelope_valid_and_emoji() -> None:
    kp = crypto.sig_keygen()
    fp = crypto.sig_fingerprint_sha384(kp.public_key).hex().lower()
    env = _make_signed_server_card(kp)

    verified = crypto.verify_server_card_envelope(
        env,
        expected_domain="ALPHA.EXAMPLE",
        expected_fingerprint=fp.upper(),
    )
    assert isinstance(verified, VerifiedServerCard)
    assert isinstance(verified.card, ServerCard)
    assert verified.domain == "alpha.example"
    assert verified.fingerprint_sha384 == fp
    assert verified.card.community_name == "Alpha Campfire 🔥"
    assert len(verified.card.listed_rooms) == 1
    assert isinstance(verified.card.listed_rooms[0], ListedRoomSummary)
    assert verified.card.linked_portals == ("beta.example",)


def test_verify_server_card_envelope_rejects_tampered_wrong_domain_and_bad_ttl() -> None:
    kp = crypto.sig_keygen()
    other_kp = crypto.sig_keygen()
    other_fp = crypto.sig_fingerprint_sha384(other_kp.public_key).hex().lower()

    # Tampered description invalidates hybrid signature
    tampered = _make_signed_server_card(kp)
    tampered["card"]["description"] = "Tampered text!"
    with pytest.raises(crypto.CampfireCryptoError, match="signature"):
        crypto.verify_server_card_envelope(tampered)

    # Wrong signature domain label
    wrong_domain_sig = _make_signed_server_card(kp, domain_prefix=crypto.FED_S2S_SIG_DOMAIN)
    with pytest.raises(crypto.CampfireCryptoError, match="signature"):
        crypto.verify_server_card_envelope(wrong_domain_sig)

    # Expired card
    now = datetime.now(UTC)
    expired = _make_signed_server_card(
        kp,
        issued_at=now - timedelta(hours=2),
        expires_at=now - timedelta(seconds=10),
    )
    with pytest.raises(crypto.CampfireCryptoError, match="expired"):
        crypto.verify_server_card_envelope(expired, now=now)

    # TTL > 86400s
    too_long = _make_signed_server_card(kp, ttl_seconds=86401)
    with pytest.raises(crypto.CampfireCryptoError, match="TTL"):
        crypto.verify_server_card_envelope(too_long)

    # Future issued_at > 300s
    future = _make_signed_server_card(kp, issued_at=now + timedelta(seconds=360))
    with pytest.raises(crypto.CampfireCryptoError, match="future"):
        crypto.verify_server_card_envelope(future, now=now)

    # Cross-origin api_base_url mismatch
    cross_origin = _make_signed_server_card(
        kp, domain="alpha.example", api_base_url="https://evil.example"
    )
    with pytest.raises(crypto.CampfireCryptoError, match="does not match domain"):
        crypto.verify_server_card_envelope(cross_origin)

    # expected_domain mismatch
    valid = _make_signed_server_card(kp, domain="alpha.example")
    with pytest.raises(crypto.CampfireCryptoError, match="domain mismatch"):
        crypto.verify_server_card_envelope(valid, expected_domain="beta.example")

    # Fingerprint mismatch in card
    bad_fp = _make_signed_server_card(
        kp, card_overrides={"server_sig_fingerprint_sha384": other_fp}
    )
    with pytest.raises(crypto.CampfireCryptoError, match="fingerprint"):
        crypto.verify_server_card_envelope(bad_fp)

    # Pinned expected_fingerprint mismatch
    with pytest.raises(crypto.CampfireCryptoError, match="expected fingerprint"):
        crypto.verify_server_card_envelope(valid, expected_fingerprint=other_fp)

    # Insecure http:// api_base_url rejected by default
    http_card = _make_signed_server_card(
        kp, domain="alpha.example", api_base_url="http://alpha.example"
    )
    with pytest.raises(crypto.CampfireCryptoError, match="https://"):
        crypto.verify_server_card_envelope(http_card)
    # Allowed when domain is explicitly allowlisted
    verified_allow = crypto.verify_server_card_envelope(
        http_card, allowlist_hosts=("alpha.example",)
    )
    assert verified_allow.domain == "alpha.example"

    # Bad public_link & private/local_only room access
    bad_link = _make_signed_server_card(kp, public_link="http://alpha.example/welcome")
    with pytest.raises(crypto.CampfireCryptoError, match="https://"):
        crypto.verify_server_card_envelope(bad_link)

    bad_room = _make_signed_server_card(
        kp,
        listed_rooms=[
            {
                "channel_id": str(uuid4()),
                "name": "secret",
                "type": "text",
                "scene_id": None,
                "theme_tag": None,
                "federation_access": "local_only",
                "occupant_count": 0,
                "max_occupants": 16,
            }
        ],
    )
    with pytest.raises(crypto.CampfireCryptoError, match="federation_access"):
        crypto.verify_server_card_envelope(bad_room)


@pytest.mark.asyncio
async def test_client_discovery_methods_and_nexus_bearer_isolation() -> None:
    kp_a = crypto.sig_keygen()
    kp_b = crypto.sig_keygen()
    kp_c = crypto.sig_keygen()
    card_a = _make_signed_server_card(kp_a, domain="alpha.example", linked_portals=["beta.example"])
    card_b = _make_signed_server_card(kp_b, domain="beta.example", linked_portals=["alpha.example"])
    card_c_tampered = _make_signed_server_card(kp_c, domain="gamma.example")
    card_c_tampered["card"]["community_name"] = "EVIL TAMPER"

    seen_auth_headers: dict[str, str | None] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth_headers[str(request.url)] = request.headers.get("authorization")
        if request.url.path == "/api/v1/federation/card":
            return httpx.Response(200, json=card_a)
        if request.url.path == "/api/v1/federation/directory":
            return httpx.Response(
                200,
                json={
                    "local_card": card_a,
                    "cards": [
                        {"hop_distance": 1, **card_b},
                        {"hop_distance": 2, **card_c_tampered},
                        {"hop_distance": 3, **card_b},
                    ],
                },
            )
        if request.url.path == "/api/v1/channels":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": str(uuid4()),
                        "name": "hearth",
                        "type": "campfire",
                        "position": 0,
                        "is_private": False,
                        "current_key_epoch": 1,
                        "max_occupants": 16,
                        "occupant_count": 1,
                        "scene_id": "retro_forest_camp_2d_v1",
                        "theme_tag": "forest",
                        "is_listed": True,
                    }
                ],
            )
        if request.url.host == "nexus.example" and request.url.path == "/api/v1/nexus/directory":
            return httpx.Response(
                200,
                json={
                    "cards": [card_a, card_b, card_c_tampered],
                    "edges": [{"source": "alpha.example", "target": "beta.example"}],
                    "total": 2,
                    "generated_at": 1766782800,
                },
            )
        return httpx.Response(404, json={"detail": "not_found"})

    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://alpha.example",
        access_token="secret-home-bearer-token",
        transport=transport,
    ) as client:
        # 1. Server card
        got_card = await client.get_server_card()
        assert got_card.domain == "alpha.example"
        assert got_card.card.community_name == "Alpha Campfire 🔥"

        # 2. Channel is_listed field
        channels = await client.list_channels()
        assert len(channels) == 1
        assert channels[0].is_listed is True

        # 3. Federation directory filters out tampered card & hop_distance > 2
        directory = await client.get_federation_directory()
        assert isinstance(directory, DirectoryResponse)
        assert directory.local_card is not None
        assert directory.local_card.domain == "alpha.example"
        assert len(directory.cards) == 1
        assert isinstance(directory.cards[0], DirectoryCardEntry)
        assert directory.cards[0].hop_distance == 1
        assert directory.cards[0].card.domain == "beta.example"
        assert seen_auth_headers["https://alpha.example/api/v1/federation/directory"] == (
            "Bearer secret-home-bearer-token"
        )

        # 4. Nexus directory rejects non-HTTPS non-loopback URLs
        with pytest.raises(CampfireClientError, match="https://"):
            await client.fetch_nexus_directory("http://nexus.example")

        # 5. Nexus directory NEVER forwards home Bearer token and skips tampered card
        nexus = await client.fetch_nexus_directory(
            "https://nexus.example",
            q="alpha",
            tag="cozy",
            theme="forest",
            min_open_seats=1,
            limit=25,
            offset=0,
        )
        assert isinstance(nexus, NexusDirectoryResponse)
        assert [c.domain for c in nexus.cards] == ["alpha.example", "beta.example"]
        assert nexus.edges == (NexusEdge(source="alpha.example", target="beta.example"),)
        assert nexus.total == 2
        assert nexus.generated_at == 1766782800

        nexus_urls = [u for u in seen_auth_headers if u.startswith("https://nexus.example/")]
        assert len(nexus_urls) == 1
        assert seen_auth_headers[nexus_urls[0]] is None


@pytest.mark.asyncio
async def test_live_asgi_integration_campfire_server_and_nexus(tmp_path: Path) -> None:
    """End-to-end live ASGITransport test against both campfire-server and campfire-nexus."""
    repo_root = Path(__file__).resolve().parents[3]
    srv_src = repo_root / "campfire-server" / "src"
    nexus_src = repo_root / "campfire-nexus" / "src"
    if not srv_src.exists() or not nexus_src.exists():
        pytest.skip("Sibling campfire-server/campfire-nexus repos not present")
    if str(srv_src) not in sys.path:
        sys.path.insert(0, str(srv_src))
    if str(nexus_src) not in sys.path:
        sys.path.insert(0, str(nexus_src))

    from campfire_nexus.app import create_app as create_nexus_app
    from campfire_nexus.config import NexusSettings
    from campfire_server.config import Settings
    from campfire_server.db.models import (
        Base,
        Channel,
        FederationDirectoryCard,
        Invite,
        ServerSettings,
        User,
    )
    from campfire_server.main import create_app as create_server_app
    from campfire_server.security.tokens import hash_invite_code, invite_code_prefix
    from campfire_server.ws_hub import AppWsHub
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    class _FakeLiveKit:
        async def close(self) -> None:
            return None

        async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
            return None

    class _SqliteAsyncDb:
        def __init__(self, path: Path) -> None:
            self.engine = create_engine(
                f"sqlite:///{path}",
                connect_args={"check_same_thread": False},
            )

            @event.listens_for(self.engine, "connect")
            def _pragmas(dbapi_conn: Any, _: Any) -> None:
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA foreign_keys=ON")
                cur.close()

            Base.metadata.create_all(self.engine)
            self.sync_session = sessionmaker(bind=self.engine, expire_on_commit=False)

        @asynccontextmanager
        async def session_factory(self) -> Any:
            s = self.sync_session()

            class _Shim:
                def add(self, obj: Any) -> None:
                    s.add(obj)

                async def get(self, model: Any, pk: Any) -> Any:
                    return s.get(model, pk)

                async def execute(self, stmt: Any, *args: Any, **kwargs: Any) -> Any:
                    return s.execute(stmt, *args, **kwargs)

                async def flush(self) -> None:
                    s.flush()

                async def commit(self) -> None:
                    s.commit()

                async def rollback(self) -> None:
                    s.rollback()

                async def refresh(self, obj: Any) -> None:
                    s.refresh(obj)

                async def delete(self, obj: Any) -> None:
                    s.delete(obj)

            try:
                yield _Shim()
            finally:
                s.close()

        def dispose(self) -> None:
            self.engine.dispose()

    def _build_app(db: _SqliteAsyncDb, domain: str, name: str, secret_byte: str) -> Any:
        return create_server_app(
            settings=Settings(
                _env_file=None,
                secret_key=secret_byte * 32,
                dev_mode=False,
                community_name=name,
                home_domain=domain,
                public_base_url=f"https://{domain}",
                require_invite=True,
                uploads_dir=tmp_path / f"uploads_{domain}",
                livekit_api_key="lk-key",
                livekit_api_secret="lk-secret-value-at-least-32-bytes-ok",
                livekit_public_url=f"wss://{domain}/livekit",
                federation_allowlist_hosts="alpha.local,beta.local",
            ),
            session_factory=db.session_factory,
            livekit_service=_FakeLiveKit(),
            ws_hub=AppWsHub(),
        )

    db_a = _SqliteAsyncDb(tmp_path / "alpha.db")
    db_b = _SqliteAsyncDb(tmp_path / "beta.db")
    try:
        app_a = _build_app(db_a, "alpha.local", "Camp Alpha 🔥", "aa")
        app_b = _build_app(db_b, "beta.local", "Camp Beta", "bb")

        # Seed ServerSettings with discovery enabled on both servers
        for db, app, desc, tags in (
            (db_a, app_a, "Cozy café & pines", ["cozy", "retro-gaming"]),
            (db_b, app_b, "Late-night chiptunes", ["music", "retro-gaming"]),
        ):
            with db.sync_session() as s:
                s.add(
                    ServerSettings(
                        id=1,
                        community_name=app.state.settings.community_name,
                        server_sig_public_key=app.state.server_identity.public_key,
                        federation_enabled=True,
                        nexus_list_publicly=True,
                        discovery_gossip_enabled=True,
                        discovery_description=desc,
                        discovery_tags_json=tags,
                        discovery_public_link=f"https://{app.state.settings.home_domain}/welcome",
                    )
                )
                s.commit()

        # Register owner on Alpha and create listed, private, and local_only channels
        tr_a = httpx.ASGITransport(app=app_a)
        tr_b = httpx.ASGITransport(app=app_b)

        with db_a.sync_session() as s:
            inv_code = f"INV-{uuid4().hex[:12]}"
            s.add(
                Invite(
                    id=uuid4(),
                    code_hash=hash_invite_code(inv_code),
                    code_prefix=invite_code_prefix(inv_code),
                    grants_role="owner",
                    max_uses=1,
                )
            )
            s.commit()

        ik = crypto.sig_keygen()
        dk = crypto.kem_keygen()
        dev_id = str(uuid4())
        a_salt, r_salt = os.urandom(16), os.urandom(16)
        pw_k = crypto.derive_password_keys(b"pw-discovery-test-123", a_salt)
        rk_k = crypto.derive_recovery_keys(b"rk-discovery-test-999", r_salt)
        self_sig = crypto.sign_device_self_sig(
            ik.private_key, dev_id, ik.public_key, dk.public_key
        )
        pn, rn = os.urandom(12), os.urandom(12)

        async with httpx.AsyncClient(transport=tr_a, base_url="https://alpha.local") as http_a:
            reg = await http_a.post(
                "/api/v1/auth/register",
                json={
                    "username": "alice",
                    "display_name": "Alice",
                    "invite_code": inv_code,
                    "auth_salt": crypto.b64_encode(a_salt),
                    "auth_secret_b64": crypto.b64_encode(pw_k.auth_secret),
                    "recovery_salt": crypto.b64_encode(r_salt),
                    "recovery_auth_secret_b64": crypto.b64_encode(rk_k.recovery_auth_secret),
                    "device_id": dev_id,
                    "device_label_ciphertext": crypto.b64_encode(b"desktop"),
                    "ik_sig_pub": crypto.b64_encode(ik.public_key),
                    "dk_kem_pub": crypto.b64_encode(dk.public_key),
                    "device_self_sig": crypto.b64_encode(self_sig),
                    "key_backup": {
                        "kdf_params_json": {
                            "alg": "argon2id",
                            "memory_kib": crypto.ARGON2_MEMORY_KIB,
                            "time_cost": crypto.ARGON2_TIME_COST,
                            "parallelism": crypto.ARGON2_PARALLELISM,
                        },
                        "password_wrapped_vault": crypto.b64_encode(
                            pn + crypto.aead_encrypt(pw_k.vault_key, pn, b"v")
                        ),
                        "recovery_wrapped_vault": crypto.b64_encode(
                            rn + crypto.aead_encrypt(rk_k.recovery_vault_key, rn, b"v")
                        ),
                    },
                },
            )
            assert reg.status_code == 201, reg.text
            access_token = reg.json()["access_token"]
            owner_id = reg.json()["user"]["id"]

            # Create listed public campfire room
            ch_pub = await http_a.post(
                "/api/v1/channels",
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                    "theme_tag": "forest",
                    "creator_device_id": dev_id,
                },
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert ch_pub.status_code == 201, ch_pub.text
            pub_ch_id = ch_pub.json()["id"]

            # Create local_only room (must NOT appear on card)
            ch_local = await http_a.post(
                "/api/v1/channels",
                json={"name": "local-only-room", "type": "text", "creator_device_id": dev_id},
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert ch_local.status_code == 201, ch_local.text

        with db_a.sync_session() as s:
            owner_row = s.get(User, UUID(owner_id))
            assert owner_row is not None
            owner_row.role = "owner"
            pub_row = s.get(Channel, UUID(pub_ch_id))
            assert pub_row is not None
            pub_row.federation_access = "federated_public"
            pub_row.is_listed = True
            s.commit()

        # Fetch Beta's real server card and seed Alpha's 1-hop gossip cache
        async with httpx.AsyncClient(transport=tr_b, base_url="https://beta.local") as http_b:
            beta_card_resp = await http_b.get("/api/v1/federation/card")
            assert beta_card_resp.status_code == 200, beta_card_resp.text
            beta_env = beta_card_resp.json()

        beta_verified = crypto.verify_server_card_envelope(beta_env, expected_domain="beta.local")
        with db_a.sync_session() as s:
            s.add(
                FederationDirectoryCard(
                    domain="beta.local",
                    card_json=beta_env["card"],
                    signature_b64=beta_env["signature"],
                    server_sig_fingerprint_sha384=beta_verified.fingerprint_sha384,
                    hop_distance=1,
                    source_peer_domain="beta.local",
                    issued_at=beta_verified.issued_at,
                    expires_at=beta_verified.expires_at,
                )
            )
            s.commit()

        # Test CampfireClient against live campfire-server
        async with CampfireClient(
            "https://alpha.local",
            access_token=access_token,
            device_id=dev_id,
            user_id=owner_id,
            transport=tr_a,
        ) as client_a:
            alpha_verified = await client_a.get_server_card()
            assert alpha_verified.domain == "alpha.local"
            assert alpha_verified.card.community_name == "Camp Alpha 🔥"
            assert [r.name for r in alpha_verified.card.listed_rooms] == ["hearth"]
            assert alpha_verified.card.tags == ("cozy", "retro-gaming")

            directory = await client_a.get_federation_directory()
            assert directory.local_card is not None
            assert directory.local_card.domain == "alpha.local"
            assert len(directory.cards) == 1
            assert directory.cards[0].hop_distance == 1
            assert directory.cards[0].card.domain == "beta.local"

            # Now stand up a real campfire-nexus app, seed verified v0.11 envelopes into
            # DirectoryListing (note: campfire-nexus /checkin currently expects int epoch
            # issued_at/expires_at while campfire-server v0.11 emits ISO-8601 UTC strings),
            # and query GET /api/v1/nexus/directory via client_a.fetch_nexus_directory()!
            from campfire_nexus.models import DirectoryListing

            card_a_linked = _make_signed_server_card(
                app_a.state.server_identity,
                domain="alpha.local",
                community_name="Camp Alpha 🔥",
                description="Cozy café & pines",
                tags=["cozy", "retro-gaming"],
                linked_portals=["beta.local"],
            )
            card_b_linked = _make_signed_server_card(
                app_b.state.server_identity,
                domain="beta.local",
                community_name="Camp Beta",
                description="Late-night chiptunes",
                tags=["music", "retro-gaming"],
                linked_portals=["alpha.local"],
            )

            nexus_app = create_nexus_app(
                NexusSettings(
                    NEXUS_ENVIRONMENT="test",
                    NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'nexus.db'}",
                    NEXUS_SECRET_KEY="nn" * 32,
                    NEXUS_ADMIN_TOKEN="admin-token-for-discovery-test-123456",
                    NEXUS_ALLOWLIST="alpha.local,beta.local",
                    NEXUS_AUTO_CREATE_TABLES=True,
                ),
            )
            async with nexus_app.router.lifespan_context(nexus_app):
                now_epoch = int(datetime.now(UTC).timestamp())
                with nexus_app.state.session_factory() as ns:
                    for app_ref, env in ((app_a, card_a_linked), (app_b, card_b_linked)):
                        c = env["card"]
                        ns.add(
                            DirectoryListing(
                                domain=c["domain"],
                                api_base_url=c["api_base_url"],
                                community_name=c["community_name"],
                                description=c["description"],
                                tags_json=c["tags"],
                                public_link=c["public_link"],
                                require_invite=c["require_invite"],
                                server_sig_public_key=app_ref.state.server_identity.public_key,
                                server_sig_fingerprint_sha384=c["server_sig_fingerprint_sha384"],
                                listed_rooms_json=c["listed_rooms"],
                                linked_portals_json=c["linked_portals"],
                                card_envelope_json=env,
                                status="active",
                                issued_at=now_epoch,
                                expires_at=now_epoch + 3600,
                                verified_at=now_epoch,
                                last_checkin_at=now_epoch,
                                created_at=now_epoch,
                                updated_at=now_epoch,
                            )
                        )
                    ns.commit()

                nexus_tr = httpx.ASGITransport(app=nexus_app)
                # Query live Nexus relay via SDK client (and wrap transport to prove no Bearer)
                captured_headers: list[str | None] = []

                class _HeaderSpyTransport(httpx.AsyncBaseTransport):
                    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                        captured_headers.append(request.headers.get("authorization"))
                        return await nexus_tr.handle_async_request(request)

                nexus_res = await client_a.fetch_nexus_directory(
                    "https://nexus.example",
                    tag="retro-gaming",
                    theme="forest",
                    min_open_seats=1,
                    transport=_HeaderSpyTransport(),
                )
                assert captured_headers == [None]
                assert nexus_res.total == 2
                assert sorted(c.domain for c in nexus_res.cards) == ["alpha.local", "beta.local"]
                assert nexus_res.edges == (
                    NexusEdge(source="alpha.local", target="beta.local"),
                )
                assert isinstance(nexus_res.generated_at, int)
    finally:
        db_a.dispose()
        db_b.dispose()
