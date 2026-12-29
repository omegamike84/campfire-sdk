"""Cross-language vector tests for Phase 19 Constellation envelopes."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from campfire_sdk.constellation import (
    CONSTELLATION_MESH_SYNC_SIG_DOMAIN,
    CONSTELLATION_ROSTER_SIG_DOMAIN,
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
    ConstellationVerificationError,
    canonical_json_compact_ascii,
    verify_constellation_mesh_roster,
    verify_constellation_voucher,
    verify_mesh_sync_payload,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_constellation_v1_vectors.json"


def _load_vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_constellation_domains_match_vectors() -> None:
    v = _load_vectors()
    assert v["domains"]["voucher"].encode("ascii") == CONSTELLATION_VOUCHER_SIG_DOMAIN
    assert v["domains"]["roster"].encode("ascii") == CONSTELLATION_ROSTER_SIG_DOMAIN
    assert v["domains"]["mesh_sync"].encode("ascii") == CONSTELLATION_MESH_SYNC_SIG_DOMAIN


def test_voucher_vector_valid_and_tampered() -> None:
    v = _load_vectors()
    now = v["now"]
    issuer_pub = base64.b64decode(v["issuer"]["nexus_sig_pub_b64"])
    env = v["voucher_valid"]["envelope"]
    assert (
        canonical_json_compact_ascii(env["voucher"]).decode("ascii")
        == v["voucher_valid"]["canonical_json"]
    )
    verified = verify_constellation_voucher(env, issuer_pub, now=now)
    assert verified["domain"] == "alpha.campfire.test"
    with pytest.raises(ConstellationVerificationError):
        verify_constellation_voucher(v["voucher_tampered"]["envelope"], issuer_pub, now=now)
    with pytest.raises(ConstellationVerificationError):
        verify_constellation_voucher(env, issuer_pub, now=now + 30000)


def test_roster_vector_valid_and_tampered() -> None:
    v = _load_vectors()
    now = v["now"]
    issuer_pub = base64.b64decode(v["issuer"]["nexus_sig_pub_b64"])
    env = v["roster_valid"]["envelope"]
    assert (
        canonical_json_compact_ascii(env["roster"]).decode("ascii")
        == v["roster_valid"]["canonical_json"]
    )
    verified = verify_constellation_mesh_roster(env, issuer_pub, now=now)
    assert len(verified["peers"]) == 1
    with pytest.raises(ConstellationVerificationError):
        verify_constellation_mesh_roster(v["roster_tampered"]["envelope"], issuer_pub, now=now)


def test_mesh_sync_vector_valid_and_tampered() -> None:
    v = _load_vectors()
    now = v["now"]
    peer_pub = base64.b64decode(v["peer"]["nexus_sig_pub_b64"])
    env = v["mesh_sync_valid"]["envelope"]
    assert (
        canonical_json_compact_ascii(env["payload"]).decode("ascii")
        == v["mesh_sync_valid"]["canonical_json"]
    )
    verified = verify_mesh_sync_payload(env["payload"], env["signature"], peer_pub, now=now)
    assert verified["sender_nexus_id"] == v["peer"]["nexus_id"]
    with pytest.raises(ConstellationVerificationError):
        verify_mesh_sync_payload(
            v["mesh_sync_tampered"]["envelope"]["payload"],
            v["mesh_sync_tampered"]["envelope"]["signature"],
            peer_pub,
            now=now,
        )
