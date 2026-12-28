"""Phase 15 Wave 15.1 tests: Immortal Communities, Migration Certs, Quorum, Rep Log, Keeper."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    ALLOWED_REPLICATION_ENTRY_TYPES,
    COMMUNITY_MIGRATION_SIG_DOMAIN,
    COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
    COMMUNITY_ROOT_DOMAIN,
    KEEPER_MAX_QUOTA_BYTES,
    KEEPER_MIN_QUOTA_BYTES,
    MAX_COMMUNITY_STEWARDS,
    PHASE15_WS_EVENTS,
    REPLICATION_LOG_GENESIS_PREV_HASH,
    REPLICATION_LOG_SIG_DOMAIN,
    CampfireClient,
    CampfireClientError,
    CommunityRootInfo,
    DomainMigrationCertificate,
    HearthKeeperMirror,
    KeeperError,
    KeeperIntegrityError,
    KeeperQuotaExceededError,
    KeeperStatus,
    build_migration_cert_payload,
    build_quorum_update_payload,
    compute_community_id,
    compute_replication_entry_hash,
    crypto,
    parse_phase15_ws_event,
    sign_migration_cert,
    sign_quorum_update,
    sign_replication_entry,
    verify_migration_cert,
    verify_quorum_update,
    verify_replication_log_chain,
)
from campfire_sdk.cli import main as cli_main

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_immortal_v1_vectors.json"


def _load_vectors() -> dict[str, Any]:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _active_steward_map(vec: dict[str, Any]) -> dict[str, bytes]:
    return {
        s["steward_sig_fp"]: crypto.b64_decode(s["steward_sig_pub_b64"])
        for s in vec["stewards"]
    }


def test_immortal_vectors_constants_and_community_id() -> None:
    vec = _load_vectors()
    c = vec["constants"]
    assert vec["protocol"] == "campfire-pqc-immortal-v1"
    assert c["community_root_domain_utf8"] == COMMUNITY_ROOT_DOMAIN.decode("utf-8")
    assert (
        c["community_migration_sig_domain_utf8"]
        == COMMUNITY_MIGRATION_SIG_DOMAIN.decode("utf-8")
    )
    assert (
        c["community_quorum_update_sig_domain_utf8"]
        == COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN.decode("utf-8")
    )
    assert c["replication_log_sig_domain_utf8"] == REPLICATION_LOG_SIG_DOMAIN.decode("utf-8")
    assert c["replication_log_genesis_prev_hash"] == REPLICATION_LOG_GENESIS_PREV_HASH
    assert c["max_community_stewards"] == MAX_COMMUNITY_STEWARDS
    assert set(c["allowed_replication_entry_types"]) == ALLOWED_REPLICATION_ENTRY_TYPES

    stewards = vec["stewards"]
    fps = [s["steward_sig_fp"] for s in stewards]
    pubs = [crypto.b64_decode(s["steward_sig_pub_b64"]) for s in stewards]

    expected_cid = vec["community_id"]
    assert compute_community_id(2, fps) == expected_cid
    assert compute_community_id(2, list(reversed(fps))) == expected_cid
    assert compute_community_id(2, [f.upper() for f in fps]) == expected_cid
    assert compute_community_id(2, pubs) == expected_cid

    with pytest.raises(crypto.CampfireCryptoError):
        compute_community_id(2, [fps[0], fps[0], fps[1]])
    with pytest.raises(crypto.CampfireCryptoError):
        compute_community_id(0, fps)
    with pytest.raises(crypto.CampfireCryptoError):
        compute_community_id(4, fps)
    with pytest.raises(crypto.CampfireCryptoError):
        compute_community_id(True, fps)  # type: ignore[arg-type]


def test_migration_cert_vectors_and_rejections() -> None:
    vec = _load_vectors()
    active_map = _active_steward_map(vec)

    verified = verify_migration_cert(
        vec["migration_cert_valid"],
        active_map,
        expected_threshold=vec["threshold"],
        expected_community_id=vec["community_id"],
        expected_old_domain="old.campfire.example",
        prev_seq=0,
    )
    assert verified["valid"] is True
    assert verified["new_domain"] == "new.campfire.example"
    assert len(verified["valid_signers"]) == 2

    # Confirm exact single-domain framing (<PHASE15_DOMAIN> + payload, NO MSG_SIG_DOMAIN prefix)
    mig_payload = {k: v for k, v in vec["migration_cert_valid"].items() if k != "quorum_sigs"}
    mig_raw = COMMUNITY_MIGRATION_SIG_DOMAIN + crypto.canonical_json_utf8(mig_payload)
    first_sig = vec["migration_cert_valid"]["quorum_sigs"][0]
    first_pub = active_map[first_sig["steward_fp"]]
    first_sig_bytes = crypto.b64_decode(first_sig["signature"])
    assert crypto.sig_verify(first_pub, mig_raw, first_sig_bytes, domain_prefix=b"") is True
    assert (
        crypto.sig_verify(
            first_pub, crypto.MSG_SIG_DOMAIN + mig_raw, first_sig_bytes, domain_prefix=b""
        )
        is False
    )

    # All negative vectors must fail
    for key in (
        "migration_cert_tampered_payload",
        "migration_cert_insufficient_quorum",
        "migration_cert_duplicate_steward",
    ):
        with pytest.raises(crypto.CampfireCryptoError):
            verify_migration_cert(vec[key], active_map)

    # Monotonic seq replay rejection
    with pytest.raises(crypto.CampfireCryptoError):
        verify_migration_cert(vec["migration_cert_valid"], active_map, prev_seq=1)

    # Bad URL variants rejected
    for bad_url in (
        "http://new.campfire.example",
        "https://new.campfire.example?a=1",
        "https://new.campfire.example#frag",
        "https://user:pass@new.campfire.example",
    ):
        with pytest.raises(crypto.CampfireCryptoError):
            build_migration_cert_payload(
                community_id=vec["community_id"],
                old_domain="old.campfire.example",
                new_domain="new.campfire.example",
                new_api_base_url=bad_url,
                new_server_sig_pub=vec["new_server"]["new_server_sig_pub_b64"],
                monotonic_seq=2,
                threshold=2,
                issued_at=1767225601,
            )

    # Allowlisted loopback HTTP works when opted in
    loop_payload = build_migration_cert_payload(
        community_id=vec["community_id"],
        old_domain="old.campfire.example",
        new_domain="localhost",
        new_api_base_url="http://127.0.0.1:8000",
        new_server_sig_pub=vec["new_server"]["new_server_sig_pub_b64"],
        monotonic_seq=2,
        threshold=2,
        issued_at=1767225601,
        allow_loopback_http=True,
    )
    assert loop_payload["new_api_base_url"] == "http://127.0.0.1:8000"

    # Unknown steward signature rejected
    outsider = crypto.sig_keygen()
    bad_sig_cert = copy.deepcopy(vec["migration_cert_valid"])
    outsider_sig = sign_migration_cert(bad_sig_cert, outsider.private_key)
    bad_sig_cert["quorum_sigs"] = [bad_sig_cert["quorum_sigs"][0], outsider_sig]
    with pytest.raises(crypto.CampfireCryptoError):
        verify_migration_cert(bad_sig_cert, active_map)

    # Extra unexpected key rejected
    extra_key_cert = copy.deepcopy(vec["migration_cert_valid"])
    extra_key_cert["unexpected"] = True
    with pytest.raises(crypto.CampfireCryptoError):
        verify_migration_cert(extra_key_cert, active_map)

    # Oversized quorum_sigs rejected (> MAX_COMMUNITY_STEWARDS)
    oversized_sigs = copy.deepcopy(vec["migration_cert_valid"])
    oversized_sigs["quorum_sigs"] = [
        oversized_sigs["quorum_sigs"][0] for _ in range(MAX_COMMUNITY_STEWARDS + 1)
    ]
    with pytest.raises(crypto.CampfireCryptoError):
        verify_migration_cert(oversized_sigs, active_map)

    # Reason > 256 chars rejected
    with pytest.raises(crypto.CampfireCryptoError):
        build_migration_cert_payload(
            community_id=vec["community_id"],
            old_domain="old.campfire.example",
            new_domain="new.campfire.example",
            new_api_base_url="https://new.campfire.example",
            new_server_sig_pub=vec["new_server"]["new_server_sig_pub_b64"],
            monotonic_seq=2,
            threshold=2,
            issued_at=1767225601,
            reason="r" * 257,
        )

    # Strict issued_at validation: reject 0, negative, non-UTC, malformed; accept UTC ISO-8601
    for bad_iat in (0, -5, True, "", "2026-01-01T00:00:00+02:00", "2026-02-30T00:00:00Z", "nope"):
        with pytest.raises(crypto.CampfireCryptoError):
            build_migration_cert_payload(
                community_id=vec["community_id"],
                old_domain="old.campfire.example",
                new_domain="new.campfire.example",
                new_api_base_url="https://new.campfire.example",
                new_server_sig_pub=vec["new_server"]["new_server_sig_pub_b64"],
                monotonic_seq=2,
                threshold=2,
                issued_at=bad_iat,  # type: ignore[arg-type]
            )
    iso_payload = build_migration_cert_payload(
        community_id=vec["community_id"],
        old_domain="old.campfire.example",
        new_domain="new.campfire.example",
        new_api_base_url="https://new.campfire.example",
        new_server_sig_pub=vec["new_server"]["new_server_sig_pub_b64"],
        monotonic_seq=2,
        threshold=2,
        issued_at="2026-12-28T00:00:00Z",
    )
    assert iso_payload["issued_at"] == "2026-12-28T00:00:00Z"


def test_quorum_update_vector_and_rejections() -> None:
    vec = _load_vectors()
    active_map = _active_steward_map(vec)
    qu = vec["quorum_update_valid"]

    verified = verify_quorum_update(
        qu,
        active_map,
        vec["threshold"],
        prev_quorum_seq=0,
        expected_community_id=vec["community_id"],
    )
    assert verified["valid"] is True
    assert verified["quorum_seq"] == 1
    assert len(verified["new_stewards"]) == 3

    # Replay seq rejected
    with pytest.raises(crypto.CampfireCryptoError):
        verify_quorum_update(qu, active_map, vec["threshold"], prev_quorum_seq=1)

    # Insufficient quorum rejected
    short = copy.deepcopy(qu)
    short["quorum_sigs"] = short["quorum_sigs"][:1]
    with pytest.raises(crypto.CampfireCryptoError):
        verify_quorum_update(short, active_map, vec["threshold"])

    # Unsorted new_stewards rejected
    unsorted = copy.deepcopy(qu)
    unsorted["new_stewards"] = list(reversed(unsorted["new_stewards"]))
    with pytest.raises(crypto.CampfireCryptoError):
        verify_quorum_update(unsorted, active_map, vec["threshold"])

    # Extra key rejected in quorum update
    extra_qu = copy.deepcopy(qu)
    extra_qu["extra"] = 1
    with pytest.raises(crypto.CampfireCryptoError):
        verify_quorum_update(extra_qu, active_map, vec["threshold"])

    # Invalid issued_at rejected in quorum update
    with pytest.raises(crypto.CampfireCryptoError):
        build_quorum_update_payload(
            community_id=vec["community_id"],
            quorum_seq=2,
            new_threshold=2,
            new_stewards=qu["new_stewards"],
            issued_at=0,
        )

    # Fresh build + sign
    fresh = build_quorum_update_payload(
        community_id=vec["community_id"],
        quorum_seq=2,
        new_threshold=2,
        new_stewards=qu["new_stewards"],
        issued_at=1767230000,
    )
    s0 = sign_quorum_update(fresh, crypto.b64_decode(vec["stewards"][0]["steward_sig_priv_b64"]))
    s1 = sign_quorum_update(fresh, crypto.b64_decode(vec["stewards"][1]["steward_sig_priv_b64"]))
    assert verify_quorum_update(dict(fresh, quorum_sigs=[s0, s1]), active_map, 2)["valid"] is True

    # Valid UTC ISO-8601 issued_at works in quorum update
    iso_qu = build_quorum_update_payload(
        community_id=vec["community_id"],
        quorum_seq=2,
        new_threshold=2,
        new_stewards=qu["new_stewards"],
        issued_at="2026-12-28T01:02:03Z",
    )
    assert iso_qu["issued_at"] == "2026-12-28T01:02:03Z"


def test_replication_log_chain_vector_and_rejections() -> None:
    vec = _load_vectors()
    entries = vec["replication_log"]
    server_pub = vec["server_identity"]["server_sig_pub_b64"]

    res = verify_replication_log_chain(entries, server_pub)
    assert res["valid"] is True
    assert res["count"] == 3
    assert res["last_seq"] == 3
    assert res["last_entry_hash"] == entries[-1]["entry_hash"]

    # Tampered payload
    tampered = copy.deepcopy(entries)
    tampered[1]["payload_json"]["epoch"] = 99
    with pytest.raises(crypto.CampfireCryptoError):
        verify_replication_log_chain(tampered, server_pub)

    # Broken prev_entry_hash link
    broken_link = copy.deepcopy(entries)
    broken_link[2]["prev_entry_hash"] = "a" * 96
    with pytest.raises(crypto.CampfireCryptoError):
        verify_replication_log_chain(broken_link, server_pub)

    # Sequence gap
    gap = copy.deepcopy(entries)
    gap[1]["seq"] = 5
    with pytest.raises(crypto.CampfireCryptoError):
        verify_replication_log_chain(gap, server_pub)

    # Forged signature
    other = crypto.sig_keygen()
    with pytest.raises(crypto.CampfireCryptoError):
        verify_replication_log_chain(entries, other.public_key)

    # Invalid entry_type
    with pytest.raises(crypto.CampfireCryptoError):
        compute_replication_entry_hash(
            REPLICATION_LOG_GENESIS_PREV_HASH, 1, "unknown_type", "e1", {}
        )


def test_hearth_keeper_mirror_quota_integrity_and_repitch(tmp_path: Path) -> None:
    vec = _load_vectors()
    entries = vec["replication_log"]
    server_pub = vec["server_identity"]["server_sig_pub_b64"]

    # Default bounds enforce 1 GiB..50 GiB
    with pytest.raises(ValueError):
        HearthKeeperMirror(tmp_path / "bad_low", quota_bytes=KEEPER_MIN_QUOTA_BYTES - 1)
    with pytest.raises(ValueError):
        HearthKeeperMirror(tmp_path / "bad_high", quota_bytes=KEEPER_MAX_QUOTA_BYTES + 1)

    mirror_dir = tmp_path / "mirror"
    mirror = HearthKeeperMirror(
        mirror_dir,
        quota_bytes=20000,
        min_quota_bytes=1024,
        community_id=vec["community_id"],
        server_sig_pub=server_pub,
    )

    res = mirror.append_verified_entries(entries)
    assert res["appended"] == 3
    assert mirror.last_seq == 3

    # Reload persists state
    reloaded = HearthKeeperMirror(mirror_dir, quota_bytes=20000, min_quota_bytes=1024)
    assert reloaded.last_seq == 3
    assert reloaded.last_entry_hash == entries[-1]["entry_hash"]
    assert len(reloaded.read_log_entries()) == 3

    # Tampered continuation rejected without changing state
    bad_entry = copy.deepcopy(entries[-1])
    bad_entry["seq"] = 4
    bad_entry["prev_entry_hash"] = mirror.last_entry_hash
    with pytest.raises(KeeperIntegrityError):
        reloaded.append_verified_entries([bad_entry])
    assert reloaded.last_seq == 3

    # Store verified blob
    blob_data = b"opaque-encrypted-attachment-bytes"
    blob_sha = hashlib.sha384(blob_data).hexdigest()
    reloaded.store_blob("blob-001", blob_data, header_sha384=blob_sha)
    assert reloaded.get_blob("blob-001") == blob_data

    # Missing / null / invalid SHA-384 rejected
    with pytest.raises(KeeperIntegrityError):
        reloaded.store_blob("blob-missing-sha", blob_data)
    with pytest.raises(KeeperIntegrityError):
        reloaded.store_blob("blob-null-sha", blob_data, header_sha384=None, expected_sha384=None)
    with pytest.raises(KeeperIntegrityError):
        reloaded.store_blob("blob-bad-sha", blob_data, expected_sha384="not-a-hex-digest")

    # Mismatched header SHA-384 rejected
    with pytest.raises(KeeperIntegrityError):
        reloaded.store_blob("blob-002", blob_data, header_sha384="0" * 96)

    # Path traversal rejected
    with pytest.raises(KeeperError):
        reloaded.store_blob("../escape", blob_data, expected_sha384=blob_sha)

    # Quota enforcement
    huge_data = b"x" * 25000
    huge_sha = hashlib.sha384(huge_data).hexdigest()
    with pytest.raises(KeeperQuotaExceededError):
        reloaded.store_blob("blob-huge", huge_data, expected_sha384=huge_sha)

    # Export re-pitch bundle matches server RepitchRequest wire schema
    bundle = reloaded.export_repitch_bundle(include_blobs=True)
    assert set(bundle.keys()) == {"source_server_sig_pub", "entries", "blobs"}
    assert bundle["source_server_sig_pub"] == server_pub
    assert len(bundle["entries"]) == 3
    assert crypto.b64_decode(bundle["blobs"]["blob-001"]) == blob_data


async def test_phase15_rest_client_ws_and_keeper_sync(tmp_path: Path) -> None:
    vec = _load_vectors()
    server_priv = crypto.b64_decode(vec["server_identity"]["server_sig_priv_b64"])
    server_pub = vec["server_identity"]["server_sig_pub_b64"]

    blob_bytes = b"encrypted-blob-payload-xyz"
    blob_sha = hashlib.sha384(blob_bytes).hexdigest()

    # Build a 4th entry containing a blob_manifest
    prev_hash = vec["replication_log"][-1]["entry_hash"]
    blob_entry_hash = compute_replication_entry_hash(
        prev_hash,
        4,
        "blob_manifest",
        "blob-abc",
        {"blob_id": "blob-abc", "sha384": blob_sha, "size": len(blob_bytes)},
    )
    blob_entry = {
        "seq": 4,
        "prev_entry_hash": prev_hash,
        "entry_type": "blob_manifest",
        "entity_id": "blob-abc",
        "payload_json": {"blob_id": "blob-abc", "sha384": blob_sha, "size": len(blob_bytes)},
        "entry_hash": blob_entry_hash,
        "server_sig": sign_replication_entry(blob_entry_hash, server_priv),
    }
    all_entries = [*vec["replication_log"], blob_entry]
    calls: list[tuple[str, str]] = []
    tamper_blob = False

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/community/root":
            assert "authorization" not in request.headers
            return httpx.Response(
                200,
                json={
                    "community_id": vec["community_id"],
                    "quorum_threshold": 2,
                    "quorum_seq": 1,
                    "stewards": [
                        {
                            "label": s["label"],
                            "steward_sig_fp": s["steward_sig_fp"],
                            "steward_sig_pub": s["steward_sig_pub_b64"],
                        }
                        for s in vec["stewards"]
                    ],
                    "latest_migration_cert": vec["migration_cert_valid"],
                },
            )
        if request.method == "PUT" and path == "/api/v1/admin/community/quorum":
            return httpx.Response(
                200,
                json={
                    "community_id": vec["community_id"],
                    "quorum_threshold": 2,
                    "quorum_seq": 1,
                    "stewards": [],
                    "latest_migration_cert": None,
                },
            )
        if request.method == "POST" and path == "/api/v1/admin/community/migration-cert":
            body = json.loads(request.content.decode("utf-8"))
            assert set(body.keys()) == {"cert"}
            assert body["cert"]["community_id"] == vec["community_id"]
            return httpx.Response(
                200,
                json={
                    "community_id": vec["community_id"],
                    "monotonic_seq": 1,
                    "old_domain": "old.campfire.example",
                    "new_domain": "new.campfire.example",
                    "new_api_base_url": "https://new.campfire.example",
                    "new_server_sig_fp": vec["new_server"]["new_server_sig_fp"],
                    "cert": body["cert"],
                },
            )
        if request.method == "POST" and path == "/api/v1/keeper/register":
            return httpx.Response(
                200,
                json={
                    "registered": True,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "quota_bytes": 1_073_741_824,
                    "last_synced_seq": 0,
                    "enabled": True,
                    "head_seq": 4,
                },
            )
        if request.method == "GET" and path == "/api/v1/keeper/status":
            return httpx.Response(
                200,
                json={
                    "registered": True,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "last_synced_seq": 4,
                    "head_seq": 7,
                    "enabled": True,
                },
            )
        if request.method == "DELETE" and path == "/api/v1/keeper/register":
            assert "keeper_id" not in request.url.params
            return httpx.Response(204)
        if request.method == "POST" and path == "/api/v1/keeper/snapshot":
            return httpx.Response(
                200, json={"appended": 4, "head_seq": 4, "head_entry_hash": "a" * 96}
            )
        if request.method == "GET" and path == "/api/v1/keeper/log":
            assert "after_seq" not in request.url.params
            assert "since_seq" in request.url.params
            since_seq = int(request.url.params["since_seq"])
            limit = int(request.url.params["limit"])
            assert 1 <= limit <= 500
            subset = [e for e in all_entries if e["seq"] > since_seq][:limit]
            next_since = subset[-1]["seq"] if subset else since_seq
            return httpx.Response(
                200,
                json={
                    "entries": subset,
                    "head_seq": len(all_entries),
                    "next_since_seq": next_since,
                    "has_more": False,
                },
            )
        if request.method == "GET" and path == "/api/v1/keeper/blobs/blob-abc":
            body = b"corrupted" if tamper_blob else blob_bytes
            return httpx.Response(
                200,
                content=body,
                headers={"X-Campfire-Blob-Sha384": blob_sha},
            )
        if request.method == "POST" and path == "/api/v1/admin/community/repitch":
            body = json.loads(request.content.decode("utf-8"))
            assert "source_server_sig_pub" in body
            assert "entries" in body
            assert "server_sig_pub_b64" not in body
            assert "blobs_b64" not in body
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "community_id": vec["community_id"],
                    "entries_restored": len(body["entries"]),
                    "channels_restored": 0,
                    "identity_keys_restored": 0,
                    "cek_envelopes_restored": 0,
                    "messages_restored": 0,
                    "messages_skipped_tombstoned": 0,
                    "polls_restored": 0,
                    "traces_restored": 0,
                    "blobs_restored": 0,
                    "head_seq": len(body["entries"]),
                },
            )
        return httpx.Response(404, json={"detail": "not found"})

    transport = httpx.MockTransport(handler)
    async with CampfireClient(
        "https://old.campfire.example", access_token="tok", transport=transport
    ) as client:
        root_raw = await client.get_community_root()
        root = CommunityRootInfo.from_dict(root_raw)
        assert root.community_id == vec["community_id"]
        assert root.threshold == 2
        assert isinstance(root.latest_migration_cert, DomainMigrationCertificate)

        # Uninitialized community root returns nulls cleanly
        empty_root = CommunityRootInfo.from_dict(
            {
                "community_id": None,
                "quorum_threshold": None,
                "quorum_seq": 0,
                "stewards": [],
                "latest_migration_cert": None,
            }
        )
        assert empty_root.community_id is None
        assert empty_root.threshold is None

        assert (await client.update_community_quorum(vec["quorum_update_valid"]))["quorum_seq"] == 1
        assert (await client.publish_migration_cert(vec["migration_cert_valid"]))[
            "monotonic_seq"
        ] == 1
        assert (await client.register_keeper({"quota_bytes": 1_073_741_824}))["id"] == (
            "00000000-0000-0000-0000-000000000001"
        )
        status = KeeperStatus.from_dict(await client.get_keeper_status())
        assert status.registered is True
        assert status.keeper_id == "00000000-0000-0000-0000-000000000001"
        assert status.last_seq == 4
        assert status.head_seq == 7
        assert (await client.trigger_keeper_snapshot())["head_seq"] == 4

        with pytest.raises(ValueError):
            await client.get_keeper_log(since_seq=0, limit=501)

        mirror = HearthKeeperMirror(
            tmp_path / "synced",
            quota_bytes=50000,
            min_quota_bytes=1024,
            community_id=vec["community_id"],
            server_sig_pub=server_pub,
        )
        with pytest.raises(ValueError):
            await mirror.sync_from_client(client, page_limit=501)
        sync_summary = await mirror.sync_from_client(client)
        assert sync_summary["entries_synced"] == 4
        assert sync_summary["blobs_synced"] == 1
        assert mirror.get_blob("blob-abc") == blob_bytes

        # Tampered header SHA-384 must fail download
        tamper_blob = True
        with pytest.raises(CampfireClientError):
            await client.download_keeper_blob("blob-abc")
        tamper_blob = False

        assert (await client.repitch_community(mirror.export_repitch_bundle()))["ok"] is True
        assert await client.unregister_keeper() == {}

    # sync_from_client rejects blob_manifest with missing/null sha384
    null_sha_hash = compute_replication_entry_hash(
        REPLICATION_LOG_GENESIS_PREV_HASH,
        1,
        "blob_manifest",
        "blob-null",
        {"blob_id": "blob-null", "sha384": None},
    )
    null_sha_entry = {
        "seq": 1,
        "prev_entry_hash": REPLICATION_LOG_GENESIS_PREV_HASH,
        "entry_type": "blob_manifest",
        "entity_id": "blob-null",
        "payload_json": {"blob_id": "blob-null", "sha384": None},
        "entry_hash": null_sha_hash,
        "server_sig": sign_replication_entry(null_sha_hash, server_priv),
    }

    def null_sha_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/v1/keeper/log":
            return httpx.Response(
                200,
                json={
                    "entries": [null_sha_entry],
                    "head_seq": 1,
                    "next_since_seq": 1,
                    "has_more": False,
                },
            )
        return httpx.Response(404)

    async with CampfireClient(
        "https://old.campfire.example",
        access_token="tok",
        transport=httpx.MockTransport(null_sha_handler),
    ) as client_null:
        null_mirror = HearthKeeperMirror(
            tmp_path / "null_sha_mirror",
            quota_bytes=50000,
            min_quota_bytes=1024,
            community_id=vec["community_id"],
            server_sig_pub=server_pub,
        )
        with pytest.raises(KeeperIntegrityError):
            await null_mirror.sync_from_client(client_null)

    # WS event parser
    assert "community_migration_announced" in PHASE15_WS_EVENTS
    parsed = parse_phase15_ws_event(
        {
            "type": "community_migration_announced",
            "payload": {"migration_cert": vec["migration_cert_valid"]},
        }
    )
    assert parsed is not None
    assert parsed["type"] == "community_migration_announced"
    assert parsed["new_domain"] == "new.campfire.example"
    assert parsed["monotonic_seq"] == 1
    assert parse_phase15_ws_event({"type": "other_event"}) is None


def test_cli_keeper_sign_migration(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vec = _load_vectors()
    priv0_file = tmp_path / "s0.priv"
    priv1_file = tmp_path / "s1.priv"
    priv0_file.write_text(vec["stewards"][0]["steward_sig_priv_b64"], encoding="utf-8")
    priv1_file.write_text(vec["stewards"][1]["steward_sig_priv_b64"], encoding="utf-8")
    cert_path = tmp_path / "cert.json"

    rc = cli_main(
        [
            "keeper",
            "sign-migration",
            "--community-id",
            vec["community_id"],
            "--old-domain",
            "old.campfire.example",
            "--new-domain",
            "new.campfire.example",
            "--new-api-base-url",
            "https://new.campfire.example",
            "--new-server-sig-pub-b64",
            vec["new_server"]["new_server_sig_pub_b64"],
            "--monotonic-seq",
            "1",
            "--threshold",
            "2",
            "--issued-at",
            "1767225600",
            "--reason",
            "CLI test move",
            "--steward-priv-file",
            str(priv0_file),
            "--output",
            str(cert_path),
        ]
    )
    assert rc == 0

    rc2 = cli_main(
        [
            "keeper",
            "sign-migration",
            "--existing-cert",
            str(cert_path),
            "--steward-priv-file",
            str(priv1_file),
            "--output",
            str(cert_path),
        ]
    )
    assert rc2 == 0
    cert = json.loads(cert_path.read_text(encoding="utf-8"))
    verified = verify_migration_cert(cert, _active_steward_map(vec))
    assert verified["valid"] is True
    assert len(verified["valid_signers"]) == 2
