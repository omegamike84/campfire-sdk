"""Phase 8 federation, Guest Passport, and S2S crypto tests."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest

from campfire_sdk import (
    CampfireClient,
    CampfireClientError,
    ChannelDeviceKeyPublic,
    FederationPeer,
    GuestChannelEnterResponse,
    GuestChannelLeaveResponse,
    GuestExchangeResponse,
    GuestPassportResponse,
    UserPublic,
    WellKnownServerInfo,
    crypto,
)

# Fixed cross-language test vector shared with ts/test/federation.test.ts
_DM_HANDLE_A = "alice@camp-a.example"
_DM_HANDLE_B = "bob@camp-b.example"


def _make_signed_passport(
    sig_kp: crypto.HybridSigKeypair,
    *,
    iss: str = "camp-a.example",
    aud: str = "camp-b.example",
    ttl_seconds: int = 120,
    iat: int | None = None,
    exp: int | None = None,
    header_overrides: dict[str, Any] | None = None,
    payload_overrides: dict[str, Any] | None = None,
    domain_prefix: bytes = crypto.GUEST_PASSPORT_SIG_DOMAIN,
) -> tuple[str, int]:
    now_ts = int(time.time()) if iat is None else iat
    exp_ts = now_ts + ttl_seconds if exp is None else exp
    fp = crypto.sig_fingerprint_sha384(sig_kp.public_key).hex().lower()

    dev_sig_kp = crypto.sig_keygen()
    dev_kem_kp = crypto.kem_keygen()
    device_id = str(uuid4())
    self_sig = crypto.sign_device_self_sig(
        dev_sig_kp.private_key, device_id, dev_sig_kp.public_key, dev_kem_kp.public_key
    )

    header: dict[str, Any] = {
        "alg": crypto.PASSPORT_ALG,
        "typ": crypto.PASSPORT_TYP,
        "kid": fp,
    }
    if header_overrides:
        header.update(header_overrides)

    payload: dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "sub": str(uuid4()),
        "username": "alice",
        "handle": f"alice@{iss}",
        "display_name": "Alice",
        "device_id": device_id,
        "ik_sig_pub": crypto.b64_encode(dev_sig_kp.public_key),
        "dk_kem_pub": crypto.b64_encode(dev_kem_kp.public_key),
        "device_self_sig": crypto.b64_encode(self_sig),
        "fingerprint_sha384": crypto.sig_fingerprint_sha384(dev_sig_kp.public_key).hex().lower(),
        "iat": now_ts,
        "exp": exp_ts,
        "jti": str(uuid4()),
    }
    if payload_overrides:
        payload.update(payload_overrides)

    hdr_b64 = crypto.b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    pld_b64 = crypto.b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    sig_input = f"{hdr_b64}.{pld_b64}".encode("ascii")
    sig_bytes = crypto.sig_sign(sig_kp.private_key, sig_input, domain_prefix=domain_prefix)
    sig_b64 = crypto.b64url_encode(sig_bytes)
    return f"{crypto.PASSPORT_PREFIX}.{hdr_b64}.{pld_b64}.{sig_b64}", now_ts


def test_federation_constants_match_protocol_v010() -> None:
    assert crypto.FED_S2S_SIG_DOMAIN == b"campfire-fed-s2s-v1|"
    assert crypto.GUEST_PASSPORT_SIG_DOMAIN == b"campfire-guest-passport-v1|"
    assert str(crypto.FEDERATED_DM_NAMESPACE_UUID) == "6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f"
    assert crypto.PASSPORT_PREFIX == "cfp1"
    assert crypto.PASSPORT_MAX_TTL_SECONDS == 300
    assert crypto.PASSPORT_ALG == "Ed25519+ML-DSA-65"
    assert crypto.PASSPORT_TYP == "cf-passport+jwt"
    assert crypto.S2S_HEADER_ORIGIN == "X-Campfire-Origin-Domain"
    assert crypto.S2S_HEADER_TARGET == "X-Campfire-Target-Domain"
    assert crypto.S2S_HEADER_TIMESTAMP == "X-Campfire-Timestamp"
    assert crypto.S2S_HEADER_NONCE == "X-Campfire-Nonce"
    assert crypto.S2S_HEADER_KEY_ID == "X-Campfire-Key-Id"
    assert crypto.S2S_HEADER_SIGNATURE == "X-Campfire-Signature"


def test_derive_federated_dm_id_symmetry_and_normalization() -> None:
    id_ab = crypto.derive_federated_dm_id(_DM_HANDLE_A, _DM_HANDLE_B)
    id_ba = crypto.derive_federated_dm_id(_DM_HANDLE_B, _DM_HANDLE_A)
    id_mixed = crypto.derive_federated_dm_id("  ALICE@Camp-A.Example ", "BOB@CAMP-B.EXAMPLE  ")

    assert id_ab == id_ba == id_mixed
    assert UUID(id_ab).version == 5
    # Sanity-check against explicit uuid5 formula
    assert id_ab == str(
        __import__("uuid").uuid5(
            UUID("6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f"),
            "campfire-fed-dm-v1|alice@camp-a.example|bob@camp-b.example",
        )
    )

    with pytest.raises(ValueError):
        crypto.derive_federated_dm_id("   ", "bob@camp-b.example")


def test_s2s_canonical_message_and_signature_verification() -> None:
    kp = crypto.sig_keygen()
    body = b'{"hello":"world"}'
    canonical = crypto.build_s2s_canonical_message(
        method="post",
        path_with_query="/api/v1/federation/dm/deliver?v=1",
        origin_domain="  Camp-A.Example ",
        target_domain="CAMP-B.EXAMPLE",
        timestamp=1700000000,
        nonce="abc123nonce",
        raw_body=body,
    )
    expected_hash = hashlib.sha384(body).hexdigest()
    assert canonical == (
        f"POST|/api/v1/federation/dm/deliver?v=1|camp-a.example|"
        f"camp-b.example|1700000000|abc123nonce|{expected_hash}"
    ).encode()

    sig = crypto.sig_sign(kp.private_key, canonical, domain_prefix=crypto.FED_S2S_SIG_DOMAIN)
    assert crypto.verify_s2s_signature(kp.public_key, canonical, sig) is True

    # Tampered body hash fails
    tampered = crypto.build_s2s_canonical_message(
        method="post",
        path_with_query="/api/v1/federation/dm/deliver?v=1",
        origin_domain="camp-a.example",
        target_domain="camp-b.example",
        timestamp=1700000000,
        nonce="abc123nonce",
        raw_body=b'{"hello":"evil"}',
    )
    assert crypto.verify_s2s_signature(kp.public_key, tampered, sig) is False

    # Wrong domain separator fails
    wrong_domain_sig = crypto.sig_sign(
        kp.private_key, canonical, domain_prefix=crypto.GUEST_PASSPORT_SIG_DOMAIN
    )
    assert crypto.verify_s2s_signature(kp.public_key, canonical, wrong_domain_sig) is False


def test_verify_guest_passport_accepts_valid_and_rejects_invalid() -> None:
    server_kp = crypto.sig_keygen()
    fp = crypto.sig_fingerprint_sha384(server_kp.public_key).hex().lower()

    token, now_ts = _make_signed_passport(server_kp, iss="camp-a.example", aud="camp-b.example")
    claims = crypto.verify_guest_passport(
        token,
        server_kp.public_key,
        expected_aud="CAMP-B.EXAMPLE",
        expected_kid=fp,
        now_ts=now_ts,
    )
    assert claims["iss"] == "camp-a.example"
    assert claims["aud"] == "camp-b.example"
    assert claims["handle"] == "alice@camp-a.example"

    # Malformed format / padding
    with pytest.raises(crypto.CampfireCryptoError):
        crypto.verify_guest_passport("not.a.passport", server_kp.public_key)
    with pytest.raises(crypto.CampfireCryptoError):
        crypto.verify_guest_passport(token + "=", server_kp.public_key)

    # Wrong audience
    with pytest.raises(crypto.CampfireCryptoError, match="audience"):
        crypto.verify_guest_passport(
            token, server_kp.public_key, expected_aud="other.example", now_ts=now_ts
        )

    # Wrong expected_kid
    with pytest.raises(crypto.CampfireCryptoError, match="fingerprint"):
        crypto.verify_guest_passport(
            token, server_kp.public_key, expected_kid="00" * 48, now_ts=now_ts
        )

    # Wrong header alg
    bad_alg, t0 = _make_signed_passport(server_kp, header_overrides={"alg": "Ed25519"})
    with pytest.raises(crypto.CampfireCryptoError, match="algorithm"):
        crypto.verify_guest_passport(bad_alg, server_kp.public_key, now_ts=t0)

    # Wrong header kid
    bad_kid, t0 = _make_signed_passport(server_kp, header_overrides={"kid": "11" * 48})
    with pytest.raises(crypto.CampfireCryptoError, match="kid"):
        crypto.verify_guest_passport(bad_kid, server_kp.public_key, now_ts=t0)

    # Wrong signing domain
    wrong_dom, t0 = _make_signed_passport(server_kp, domain_prefix=crypto.FED_S2S_SIG_DOMAIN)
    with pytest.raises(crypto.CampfireCryptoError, match="signature"):
        crypto.verify_guest_passport(wrong_dom, server_kp.public_key, now_ts=t0)

    # TTL > 300s
    too_long, t0 = _make_signed_passport(server_kp, ttl_seconds=301)
    with pytest.raises(crypto.CampfireCryptoError, match="300"):
        crypto.verify_guest_passport(too_long, server_kp.public_key, now_ts=t0)

    # Expired
    expired, t0 = _make_signed_passport(server_kp, ttl_seconds=60)
    with pytest.raises(crypto.CampfireCryptoError, match="expired"):
        crypto.verify_guest_passport(expired, server_kp.public_key, now_ts=t0 + 61)

    # Future iat beyond clock skew
    future, t0 = _make_signed_passport(server_kp, ttl_seconds=60)
    with pytest.raises(crypto.CampfireCryptoError, match="not yet valid"):
        crypto.verify_guest_passport(future, server_kp.public_key, now_ts=t0 - 301)

    # Missing jti
    no_jti, t0 = _make_signed_passport(server_kp, payload_overrides={"jti": ""})
    with pytest.raises(crypto.CampfireCryptoError, match="jti"):
        crypto.verify_guest_passport(no_jti, server_kp.public_key, now_ts=t0)

    # Tampered payload
    parts = token.split(".")
    tampered_pld = json.loads(crypto.b64url_decode(parts[2]).decode("utf-8"))
    tampered_pld["username"] = "mallory"
    parts[2] = crypto.b64url_encode(json.dumps(tampered_pld, separators=(",", ":")).encode("utf-8"))
    with pytest.raises(crypto.CampfireCryptoError, match="signature"):
        crypto.verify_guest_passport(".".join(parts), server_kp.public_key, now_ts=now_ts)


def test_models_default_federation_fields() -> None:
    u = UserPublic(
        id="u1",
        username="bob",
        display_name="Bob",
        home_domain="camp-b.example",
        handle="bob@camp-b.example",
        role="guest",
        is_remote=True,
    )
    assert u.is_remote is True

    dk = ChannelDeviceKeyPublic(
        user_id="u1",
        username="bob",
        device_id="d1",
        ik_sig_pub=b"\x00",
        dk_kem_pub=b"\x00",
        device_self_sig=b"\x00",
        fingerprint_sha384="aa" * 48,
        home_domain="camp-b.example",
        is_guest=True,
    )
    assert dk.home_domain == "camp-b.example"
    assert dk.is_guest is True


async def test_discover_well_known_origin_and_scheme_validation() -> None:
    def _mock_client(
        base_url: str,
        payload: dict[str, Any],
        *,
        status_code: int = 200,
    ) -> CampfireClient:
        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.well-known/campfire-server":
                return httpx.Response(status_code, json=payload)
            return httpx.Response(404)

        return CampfireClient(base_url, transport=httpx.MockTransport(_handler))

    base_payload: dict[str, Any] = {
        "domain": "beta.example",
        "api_base_url": "https://beta.example",
        "api_version": "v1",
        "pqc_suite_version": crypto.PQC_SUITE_VERSION,
        "server_sig_fingerprint_sha384": "aa" * 48,
        "federation_enabled": True,
    }

    # Valid HTTPS discovery matching target domain
    async with _mock_client("https://beta.example", base_payload) as c:
        wk = await c.discover_well_known()
        assert wk.api_base_url == "https://beta.example"
        assert wk.domain == "beta.example"

    # Loopback HTTP allowed for localhost, 127.0.0.1, [::1]
    for host, url in (
        ("localhost", "http://localhost:8000"),
        ("127.0.0.1", "http://127.0.0.1:8000"),
        ("[::1]", "http://[::1]:8000"),
    ):
        lp = {**base_payload, "domain": host, "api_base_url": url}
        async with _mock_client(url, lp) as c:
            wk = await c.discover_well_known()
            assert wk.api_base_url == url

    # Insecure http:// rejected for non-loopback domains
    insecure = {**base_payload, "api_base_url": "http://beta.example"}
    async with _mock_client("https://beta.example", insecure) as c:
        with pytest.raises(CampfireClientError, match="Insecure"):
            await c.discover_well_known()

    # Non-HTTP(S) scheme rejected
    ftp_payload = {**base_payload, "api_base_url": "ftp://beta.example"}
    async with _mock_client("https://beta.example", ftp_payload) as c:
        with pytest.raises(CampfireClientError, match="Unsupported"):
            await c.discover_well_known()

    # Cross-origin api_base_url rejected
    spoof_api = {**base_payload, "api_base_url": "https://evil.example"}
    async with _mock_client("https://beta.example", spoof_api) as c:
        with pytest.raises(CampfireClientError, match="does not match"):
            await c.discover_well_known()

    # Cross-origin domain field rejected
    spoof_domain = {**base_payload, "domain": "evil.example"}
    async with _mock_client("https://beta.example", spoof_domain) as c:
        with pytest.raises(CampfireClientError, match="does not match"):
            await c.discover_well_known()

    # federation_enabled=False allowed by default, rejected when strict flag enabled
    disabled_payload = {**base_payload, "federation_enabled": False}
    async with _mock_client("https://beta.example", disabled_payload) as c:
        wk_disabled = await c.discover_well_known()
        assert wk_disabled.federation_enabled is False
        with pytest.raises(CampfireClientError, match="disabled"):
            await c.discover_well_known(require_federation_enabled=True)


async def test_guest_exchange_parses_allow_stream_broadcast() -> None:
    def _exchange_client(include_flag: bool | None) -> CampfireClient:
        payload: dict[str, Any] = {
            "access_token": "guest-jwt-1",
            "expires_in_seconds": 900,
            "user": {
                "id": "guest-1",
                "username": "alice",
                "display_name": "Alice",
                "home_domain": "alpha.example",
                "handle": "alice@alpha.example",
                "role": "guest",
                "is_bot": False,
                "is_remote": True,
                "has_avatar": False,
            },
            "device_id": "dev-1",
            "peer_domain": "alpha.example",
            "accessible_channels": [],
        }
        if include_flag is not None:
            payload["allow_stream_broadcast"] = include_flag

        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=payload)

        return CampfireClient("https://beta.example", transport=httpx.MockTransport(_handler))

    async with _exchange_client(None) as c:
        res = await c.exchange_guest_passport("cfp1.h.p.s")
        assert res.allow_stream_broadcast is False

    async with _exchange_client(True) as c:
        res = await c.exchange_guest_passport("cfp1.h.p.s")
        assert res.allow_stream_broadcast is True

    async with _exchange_client(False) as c:
        res = await c.exchange_guest_passport("cfp1.h.p.s")
        assert res.allow_stream_broadcast is False


# ---------------------------------------------------------------------------
# Live ASGITransport Integration Test against campfire-server (Two Servers)
# ---------------------------------------------------------------------------


async def test_live_federation_guest_passport_roundtrip(tmp_path: Path) -> None:
    campfire_server = pytest.importorskip("campfire_server")
    _ = campfire_server

    from campfire_server.config import Settings
    from campfire_server.db import Base, Channel, Invite
    from campfire_server.db.models import FederatedPeer, ServerSettings
    from campfire_server.federation.crypto import make_federated_dm_id
    from campfire_server.main import create_app
    from campfire_server.security.tokens import (
        DEFAULT_KDF_PARAMS,
        hash_invite_code,
        invite_code_prefix,
    )
    from campfire_server.ws_hub import AppWsHub
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session as SyncSession
    from sqlalchemy.pool import StaticPool

    class _AsyncSessionAdapter:
        def __init__(self, s: SyncSession) -> None:
            self._s = s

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

    class _SqliteDb:
        def __init__(self) -> None:
            self.engine = create_engine(
                "sqlite://",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )

            @event.listens_for(self.engine, "connect")
            def _fk(dbapi_conn: Any, _rec: Any) -> None:
                c = dbapi_conn.cursor()
                c.execute("PRAGMA foreign_keys=ON")
                c.close()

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

    class _FakeLiveKit:
        def mint_join_token(self, **kwargs: Any) -> str:
            return f"fake-lk-{kwargs['user_id']}"

        async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
            return None

        async def update_participant_attributes(
            self, room_name: str, identity: str, attributes: dict[str, str]
        ) -> None:
            return None

        async def remove_participant(self, room_name: str, identity: str) -> None:
            return None

    async def _register_owner(
        transport: httpx.ASGITransport,
        db_wrap: _SqliteDb,
        *,
        domain: str,
        username: str,
    ) -> CampfireClient:
        inv = f"INV-{secrets.token_urlsafe(12)}"
        with db_wrap.sync_session() as db:
            db.add(
                Invite(
                    id=uuid4(),
                    code_hash=hash_invite_code(inv),
                    code_prefix=invite_code_prefix(inv),
                    grants_role="owner",
                    max_uses=1,
                )
            )
            db.commit()

        ik = crypto.sig_keygen()
        dk = crypto.kem_keygen()
        dev_id = str(uuid4())
        a_salt = os.urandom(16)
        r_salt = os.urandom(16)
        pw_k = crypto.derive_password_keys(b"pw-fed-test-12345", a_salt)
        rk_k = crypto.derive_recovery_keys(b"rk-fed-test-99999", r_salt)
        self_sig = crypto.sign_device_self_sig(ik.private_key, dev_id, ik.public_key, dk.public_key)
        pn, rn = os.urandom(12), os.urandom(12)

        async with httpx.AsyncClient(transport=transport, base_url=f"http://{domain}") as http:
            resp = await http.post(
                "/api/v1/auth/register",
                json={
                    "username": username,
                    "display_name": username.title(),
                    "invite_code": inv,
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
                        "kdf_params_json": DEFAULT_KDF_PARAMS,
                        "password_wrapped_vault": crypto.b64_encode(
                            pn + crypto.aead_encrypt(pw_k.vault_key, pn, b"v")
                        ),
                        "recovery_wrapped_vault": crypto.b64_encode(
                            rn + crypto.aead_encrypt(rk_k.recovery_vault_key, rn, b"v")
                        ),
                    },
                },
            )
            assert resp.status_code == 201, resp.text
            data = resp.json()

        return CampfireClient(
            f"http://{domain}",
            access_token=data["access_token"],
            device_id=dev_id,
            user_id=data["user"]["id"],
            sig_keypair=ik,
            kem_keypair=dk,
            transport=transport,
        )

    db_a = _SqliteDb()
    db_b = _SqliteDb()
    try:
        app_a = create_app(
            settings=Settings(
                _env_file=None,
                secret_key="aa" * 32,
                dev_mode=False,
                community_name="Camp Alpha",
                home_domain="alpha.local",
                require_invite=True,
                uploads_dir=tmp_path / "uploads_a",
                livekit_api_key="lk-a-key",
                livekit_api_secret="lk-a-secret-value-at-least-32-bytes",
                livekit_public_url="wss://alpha.local/livekit",
                federation_allowlist_hosts="alpha.local,beta.local",
            ),
            session_factory=db_a.session_factory,
            livekit_service=_FakeLiveKit(),
            ws_hub=AppWsHub(),
        )
        app_b = create_app(
            settings=Settings(
                _env_file=None,
                secret_key="bb" * 32,
                dev_mode=False,
                community_name="Camp Beta",
                home_domain="beta.local",
                require_invite=True,
                uploads_dir=tmp_path / "uploads_b",
                livekit_api_key="lk-b-key",
                livekit_api_secret="lk-b-secret-value-at-least-32-bytes",
                livekit_public_url="wss://beta.local/livekit",
                public_base_url="https://beta.local",
                federation_allowlist_hosts="alpha.local,beta.local",
            ),
            session_factory=db_b.session_factory,
            livekit_service=_FakeLiveKit(),
            ws_hub=AppWsHub(),
        )

        # Seed ServerSettings row and mutual peer pinning in both DBs
        for db_wrap, own_name, own_app, peer_domain, peer_name, peer_app in (
            (db_a, "Camp Alpha", app_a, "beta.local", "Camp Beta", app_b),
            (db_b, "Camp Beta", app_b, "alpha.local", "Camp Alpha", app_a),
        ):
            with db_wrap.sync_session() as db:
                if db.get(ServerSettings, 1) is None:
                    db.add(
                        ServerSettings(
                            id=1,
                            community_name=own_name,
                            server_sig_public_key=own_app.state.server_identity.public_key,
                            federation_enabled=True,
                            dm_federation_policy="peered_only",
                        )
                    )
                db.add(
                    FederatedPeer(
                        domain=peer_domain,
                        base_url=f"http://{peer_domain}",
                        community_name=peer_name,
                        server_sig_public_key=peer_app.state.server_identity.public_key,
                        fingerprint_sha384=peer_app.state.server_sig_fingerprint_sha384,
                        status="peered",
                        allow_campfires=True,
                        allow_text_channels=True,
                        allow_stream_broadcast=False,
                        max_concurrent_guests=8,
                    )
                )
                db.commit()

        tr_a = httpx.ASGITransport(app=app_a)
        tr_b = httpx.ASGITransport(app=app_b)

        alice_home = await _register_owner(tr_a, db_a, domain="alpha.local", username="alice")
        bob_host = await _register_owner(tr_b, db_b, domain="beta.local", username="bob")
        guest_on_b = CampfireClient("https://beta.local", transport=tr_b)

        try:
            # 1. Verify /api/v1/info & /.well-known/campfire-server
            info_a = await alice_home.get_info()
            assert info_a.home_domain == "alpha.local"
            assert info_a.federation_enabled is True
            assert info_a.dm_federation_policy == "peered_only"
            assert "federation_v1" in info_a.capabilities

            wk_b = await guest_on_b.discover_well_known()
            assert isinstance(wk_b, WellKnownServerInfo)
            assert wk_b.domain == "beta.local"
            assert wk_b.pqc_suite_version == crypto.PQC_SUITE_VERSION
            assert wk_b.federation_enabled is True
            assert wk_b.server_sig_fingerprint_sha384 == app_b.state.server_sig_fingerprint_sha384

            # 2. Deterministic federated DM ID parity with campfire-server
            sdk_dm_id = crypto.derive_federated_dm_id("alice@alpha.local", "bob@beta.local")
            srv_dm_id = str(make_federated_dm_id("bob@beta.local", "alice@alpha.local"))
            assert sdk_dm_id == srv_dm_id

            # 3. List peers on Server A
            peers_a = await alice_home.list_federation_peers()
            assert len(peers_a) == 1
            assert isinstance(peers_a[0], FederationPeer)
            assert peers_a[0].domain == "beta.local"
            assert peers_a[0].allow_text_channels is True

            # 4. Create federated_public channel on Server B
            async with httpx.AsyncClient(transport=tr_b, base_url="http://beta.local") as http_b:
                ch_resp = await http_b.post(
                    "/api/v1/channels",
                    json={
                        "name": "portal-lounge",
                        "type": "text",
                        "creator_device_id": bob_host.device_id,
                    },
                    headers=bob_host._auth_headers(),
                )
                assert ch_resp.status_code == 201, ch_resp.text
                portal_ch_id = ch_resp.json()["id"]

            with db_b.sync_session() as db:
                ch_row = db.get(Channel, UUID(portal_ch_id))
                assert ch_row is not None
                ch_row.federation_access = "federated_public"
                db.commit()

            # 5. Mint real cfp1. Guest Passport on Server A & verify offline with SDK
            minted = await alice_home.mint_guest_passport(
                "beta.local",
                channel_id=portal_ch_id,
                ttl_seconds=120,
            )
            assert isinstance(minted, GuestPassportResponse)
            assert minted.passport.startswith("cfp1.")
            assert minted.target_domain == "beta.local"
            assert minted.expires_in_seconds <= 120

            claims = crypto.verify_guest_passport(
                minted.passport,
                crypto.b64_decode(info_a.server_sig_public_key),
                expected_aud="beta.local",
                expected_kid=info_a.server_sig_fingerprint_sha384,
            )
            assert claims["handle"] == "alice@alpha.local"
            assert claims["channel_id"] == portal_ch_id

            # 6. Exchange passport on Server B
            exchanged = await guest_on_b.exchange_guest_passport(minted.passport)
            assert isinstance(exchanged, GuestExchangeResponse)
            assert exchanged.peer_domain == "alpha.local"
            assert exchanged.user.role == "guest"
            assert exchanged.user.is_remote is True
            assert exchanged.user.home_domain == "alpha.local"
            assert any(ch.id == portal_ch_id for ch in exchanged.accessible_channels)

            # 7. Enter channel as guest -> host sees guest key metadata
            entered = await guest_on_b.guest_enter_channel(portal_ch_id)
            assert isinstance(entered, GuestChannelEnterResponse)
            assert entered.channel_id == portal_ch_id
            assert entered.min_epoch >= 1

            ch_keys = await bob_host.get_channel_keys(portal_ch_id)
            guest_keys = [k for k in ch_keys if k.is_guest]
            assert len(guest_keys) == 1
            assert guest_keys[0].home_domain == "alpha.local"

            # 8. Leave channel as guest -> triggers CEK rotation flag
            left = await guest_on_b.guest_leave_channel(portal_ch_id)
            assert isinstance(left, GuestChannelLeaveResponse)
            assert left.channel_id == portal_ch_id
            assert left.left is True
            assert left.cek_rotation_required is True
        finally:
            await alice_home.close()
            await bob_host.close()
            await guest_on_b.close()
    finally:
        db_a.dispose()
        db_b.dispose()
