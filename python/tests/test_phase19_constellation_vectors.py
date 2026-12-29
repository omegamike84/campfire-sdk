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
    is_non_peered_federated_dm,
    select_safe_ice_config,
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


def test_select_safe_ice_config_and_reachability() -> None:
    from campfire_sdk.models import VALID_REACHABILITY_TIERS

    assert "constellation_servers" in VALID_REACHABILITY_TIERS
    servers = [
        {"urls": "stun:stun.example.org:3478"},
        {"urls": ["stun:s2.example.org:3478", "turns:turn.example.org:5349"]},
    ]
    assert (
        is_non_peered_federated_dm({"peer_trust_tier": "peered", "is_peered_domain": True}) is False
    )
    assert is_non_peered_federated_dm({"peer_trust_tier": "constellation"}) is True
    # Fail-closed on missing, empty, or ambiguous DM metadata.
    assert is_non_peered_federated_dm(None) is True
    assert is_non_peered_federated_dm({}) is True
    assert is_non_peered_federated_dm({"peer_trust_tier": "unknown"}) is True
    assert (
        select_safe_ice_config([{"urls": "stun:stun.example.org:3478"}], None)["mode"]
        == "blocked_no_turn"
    )
    assert (
        select_safe_ice_config([{"urls": "stun:stun.example.org:3478"}], {})["mode"]
        == "blocked_no_turn"
    )

    direct = select_safe_ice_config(
        servers, {"peer_trust_tier": "peered", "is_peered_domain": True}
    )
    assert direct["mode"] == "direct"
    assert direct["rtc_config"]["iceTransportPolicy"] == "all"

    relay = select_safe_ice_config(servers, {"peer_trust_tier": "lease", "is_peered_domain": False})
    assert relay["mode"] == "relay_only"
    assert relay["rtc_config"]["iceTransportPolicy"] == "relay"
    assert relay["rtc_config"]["iceServers"][0]["urls"] == ["turns:turn.example.org:5349"]

    blocked = select_safe_ice_config(
        [{"urls": "stun:stun.example.org:3478"}], {"peer_trust_tier": "open"}
    )
    assert blocked["mode"] == "blocked_no_turn"
    assert blocked["rtc_config"] is None


def test_dm_thread_trust_parsing_fail_closed_and_contact_card_uri() -> None:
    from campfire_sdk.client import CampfireClient
    from campfire_sdk.models import DmThread

    # Default DmThread fails closed (None, not local/True).
    default_dm = DmThread(
        dm_id="d1",
        channel_id="c1",
        peer_id="u1",
        peer_username="bob",
        peer_handle="bob@remote.test",
        peer_display_name="Bob",
        current_key_epoch=1,
    )
    assert default_dm.peer_trust_tier is None
    assert default_dm.is_peered_domain is None
    assert is_non_peered_federated_dm(default_dm) is True

    # _parse_dm_thread preserves peer_trust_tier & is_peered_domain from /api/v1/dms.
    parsed_const = CampfireClient._parse_dm_thread(
        {
            "dm_id": "d2",
            "channel_id": "c2",
            "peer": {"id": "u2", "username": "bob", "handle": "bob@b.test", "display_name": "Bob"},
            "peer_trust_tier": "constellation",
            "is_peered_domain": False,
        }
    )
    assert parsed_const.peer_trust_tier == "constellation"
    assert parsed_const.is_peered_domain is False
    assert is_non_peered_federated_dm(parsed_const) is True

    parsed_peered = CampfireClient._parse_dm_thread(
        {
            "dm_id": "d3",
            "channel_id": "c3",
            "peer": {"id": "u3", "username": "cal", "handle": "cal@c.test", "display_name": "Cal"},
            "peer_trust_tier": "peered",
            "is_peered_domain": True,
        }
    )
    assert parsed_peered.peer_trust_tier == "peered"
    assert parsed_peered.is_peered_domain is True
    assert is_non_peered_federated_dm(parsed_peered) is False
