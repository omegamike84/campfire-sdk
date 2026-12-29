"""Phase 14 Wave 14.1 tests: Portals, Travel Parties, Contact Cards & Visit Keys."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

import campfire_sdk
from campfire_sdk import (
    MAX_PARTY_SIZE,
    MIN_PARTY_SIZE,
    PARTY_WHISPER_AAD_PREFIX,
    PARTY_WHISPER_SIG_DOMAIN,
    PHASE14_WS_EVENTS,
    VALID_FEDERATION_ACCESS_VALUES,
    VALID_REACHABILITY_TIERS,
    VALID_WARMTH_STATUSES,
    VISIT_KEY_AAD_PREFIX,
    VISIT_KEY_SIG_DOMAIN,
    CampfireClient,
    ContactCard,
    ParsedContactCardUri,
    PartyState,
    PartyWhisperEnvelope,
    PortalBinding,
    VisitKeyEnvelope,
    build_contact_card_uri,
    build_party_whisper_aad,
    build_visit_key_aad,
    crypto,
    parse_contact_card_uri,
    parse_phase14_ws_event,
)

CH_ID = "11111111-2222-4333-8444-555555555555"
PORTAL_ROW_ID = "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
PORTAL_ID = "Portal_North_01"
PARTY_ID = "33333333-4444-4555-8666-777777777777"
CARD_ID = "44444444-5555-4666-8777-888888888888"
TARGET_CH_ID = "66666666-6666-4666-8666-666666666666"
USER_A = "22222222-2222-4222-8222-222222222222"
USER_B = "55555555-5555-4555-8555-555555555555"
DEV_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
DEV_B = "99999999-8888-4777-8666-555555555555"
FP_HEX = "ab" * 48
INTRO_TOKEN = "AbC123_def-456XYZ"


def _sample_portal(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": PORTAL_ROW_ID,
        "channel_id": CH_ID,
        "portal_id": PORTAL_ID,
        "target_domain": "pine.example.com",
        "target_channel_id": TARGET_CH_ID,
        "display_label": "Pine Ridge Trail",
        "warmth_status": "warm",
        "occupant_count": 3,
        "max_occupants": 12,
        "open_seats": 9,
    }
    data.update(overrides)
    return data


def _sample_party(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "party_id": PARTY_ID,
        "channel_id": CH_ID,
        "leader_user_id": USER_A,
        "member_ids": [USER_A, USER_B],
        "party_size": 2,
        "target_domain": "pine.example.com",
        "target_channel_id": TARGET_CH_ID,
        "party_epoch": 2,
        "created_at": "2026-12-27T23:46:00+00:00",
    }
    data.update(overrides)
    return data


def _sample_contact_card(*, created: bool = False, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": CARD_ID,
        "label": "Conference QR",
        "max_uses": 5,
        "uses_count": 1,
        "expires_at": "2027-01-27T00:00:00+00:00",
        "revoked_at": None,
        "created_at": "2026-12-27T23:45:00+00:00",
    }
    if created:
        data["contact_uri"] = build_contact_card_uri("alice@hearth.example", FP_HEX, INTRO_TOKEN)
        data["intro_token"] = INTRO_TOKEN
    data.update(overrides)
    return data


def _sample_visit_key(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "channel_id": CH_ID,
        "visit_epoch": 3,
        "sender_user_id": USER_A,
        "sender_device_id": DEV_A,
        "sender_ik_sig_pub": "PPPP",
        "recipient_device_id": DEV_B,
        "kem_ciphertext": "KKKK",
        "wrapped_key": "WWWW",
        "sender_sig": "SSSS",
        "created_at": "2026-12-27T23:47:00+00:00",
    }
    data.update(overrides)
    return data


def _sample_whisper_envelope(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "channel_id": CH_ID,
        "party_id": PARTY_ID,
        "party_epoch": 2,
        "sender_user_id": USER_A,
        "sender_device_id": DEV_A,
        "sender_ik_sig_pub": "PPPP",
        "recipient_user_id": USER_B,
        "recipient_device_id": DEV_B,
        "kem_ciphertext": "KKKK",
        "wrapped_key": "WWWW",
        "sender_sig": "SSSS",
        "created_at": "2026-12-27T23:47:00+00:00",
    }
    data.update(overrides)
    return data


def _make_signed_card(
    *,
    domain: str = "alpha.example",
    api_base_url: str | None = None,
    federation_access: str = "open_guests",
) -> dict[str, Any]:
    sig_kp = crypto.sig_keygen()
    fp = crypto.sig_fingerprint_sha384(sig_kp.public_key).hex()
    now = datetime.now(UTC).replace(microsecond=0)
    card: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url or f"https://{domain}",
        "community_name": "Alpha Campfire",
        "description": "Delegated domain card test.",
        "tags": ["cozy"],
        "public_link": f"https://{domain}/welcome",
        "require_invite": False,
        "listed_rooms": [
            {
                "channel_id": CH_ID,
                "name": "hearth",
                "type": "campfire",
                "scene_id": "retro_forest_camp_2d_v1",
                "theme_tag": "forest",
                "federation_access": federation_access,
                "occupant_count": 2,
                "max_occupants": 16,
            }
        ],
        "linked_portals": [],
        "server_sig_public_key": crypto.b64_encode(sig_kp.public_key),
        "server_sig_fingerprint_sha384": fp,
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
    }
    payload = crypto.canonical_json_compact(card).encode("utf-8")
    sig = crypto.sig_sign(sig_kp.private_key, payload, domain_prefix=crypto.SERVER_CARD_SIG_DOMAIN)
    return {"card": card, "signature": crypto.b64_encode(sig)}


def test_phase14_domain_constants_and_reexports() -> None:
    assert PARTY_WHISPER_AAD_PREFIX == b"campfire-party-whisper-v1|"
    assert PARTY_WHISPER_SIG_DOMAIN == b"campfire-party-whisper-sig-v1|"
    assert VISIT_KEY_AAD_PREFIX == b"campfire-visit-key-v1|"
    assert VISIT_KEY_SIG_DOMAIN == b"campfire-visit-key-sig-v1|"
    assert frozenset(
        {
            "portal_updated",
            "party_updated",
            "party_whisper_envelope",
            "visit_key_available",
        }
    ) == PHASE14_WS_EVENTS
    assert frozenset(
        {
            "friends_only",
            "peered_servers",
            "constellation_servers",
            "message_requests",
            "contact_card_only",
        }
    ) == VALID_REACHABILITY_TIERS
    assert frozenset({"local_only", "peered_only", "open_guests"}) == VALID_FEDERATION_ACCESS_VALUES
    assert frozenset({"warm", "full", "offline"}) == VALID_WARMTH_STATUSES
    assert MIN_PARTY_SIZE == 2
    assert MAX_PARTY_SIZE == 6
    assert campfire_sdk.build_party_whisper_aad is build_party_whisper_aad
    assert campfire_sdk.build_visit_key_aad is build_visit_key_aad
    assert campfire_sdk.build_contact_card_uri is build_contact_card_uri
    assert campfire_sdk.parse_contact_card_uri is parse_contact_card_uri
    assert campfire_sdk.PartyWhisperEnvelope is PartyWhisperEnvelope


def test_party_whisper_and_visit_key_aad_helpers() -> None:
    whisper_aad = build_party_whisper_aad(
        CH_ID.upper(),
        PARTY_ID.upper(),
        2,
        DEV_A.upper(),
        DEV_B.upper(),
    )
    assert whisper_aad == (
        f"campfire-party-whisper-v1|{CH_ID}|{PARTY_ID}|2|{DEV_A}|{DEV_B}".encode()
    )

    visit_aad = build_visit_key_aad(
        CH_ID.upper(),
        7,
        DEV_A.upper(),
        DEV_B.upper(),
    )
    assert visit_aad == f"campfire-visit-key-v1|{CH_ID}|7|{DEV_A}|{DEV_B}".encode()

    with pytest.raises(ValueError):
        build_party_whisper_aad(CH_ID, PARTY_ID, 0, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_party_whisper_aad(CH_ID, PARTY_ID, True, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_party_whisper_aad("bad|cid", PARTY_ID, 1, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_party_whisper_aad(CH_ID, "bad|id", 1, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_visit_key_aad(CH_ID, 0, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_visit_key_aad(CH_ID, False, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_visit_key_aad(CH_ID, 1, "dev\n1", DEV_B)


def test_server_card_allows_phase14_fed_access_and_subdomain_api_base() -> None:
    for access in ("peered_only", "open_guests"):
        env = _make_signed_card(
            domain="example.org",
            api_base_url="https://campfire.example.org",
            federation_access=access,
        )
        verified = crypto.verify_server_card_envelope(env, expected_domain="example.org")
        assert verified.domain == "example.org"
        assert verified.card.api_base_url == "https://campfire.example.org"
        assert verified.card.listed_rooms[0].federation_access == access

    # Unrelated suffix / cross-domain still rejected
    spoof = _make_signed_card(
        domain="example.org",
        api_base_url="https://evilexample.org",
        federation_access="open_guests",
    )
    with pytest.raises(crypto.CampfireCryptoError, match="does not match domain"):
        crypto.verify_server_card_envelope(spoof, expected_domain="example.org")


def test_contact_card_uri_build_and_strict_parse() -> None:
    uri = build_contact_card_uri("Alice@Hearth.EXAMPLE", FP_HEX.upper(), INTRO_TOKEN)
    assert uri == f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}"

    parsed = parse_contact_card_uri(uri)
    assert parsed == ParsedContactCardUri(
        handle="alice@hearth.example",
        fp_sha384=FP_HEX,
        intro_token=INTRO_TOKEN,
    )

    rev_uri = f"campfire://contact/alice@hearth.example?intro={INTRO_TOKEN}&fp={FP_HEX.upper()}"
    assert parse_contact_card_uri(rev_uri) == parsed

    invalid_uris = [
        "",
        f"http://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}",
        f"campfire://other/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example/?fp={FP_HEX}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example/extra?fp={FP_HEX}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}#frag",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}",
        f"campfire://contact/alice@hearth.example?intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}&extra=1",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&fp={FP_HEX}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}&",
        f"campfire://contact/alice@hearth.example?fp={'ab' * 47}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example?fp={'zz' * 48}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro=short",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro=bad+token/here=",
        f"campfire://contact/no-at-domain?fp={FP_HEX}&intro={INTRO_TOKEN}",
        f" campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}\n",
        f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={'a' * 257}",
    ]
    for bad in invalid_uris:
        with pytest.raises(ValueError, match="."):
            parse_contact_card_uri(bad)


def test_models_and_ws_event_parsing() -> None:
    portal = PortalBinding.from_dict(_sample_portal())
    assert portal.portal_id == PORTAL_ID
    assert portal.warmth_status == "warm"
    assert portal.open_seats == 9
    assert PortalBinding.from_dict(portal.to_dict()) == portal

    party = PartyState.from_dict(_sample_party())
    assert party.party_size == 2
    assert party.member_ids == (USER_A, USER_B)
    assert PartyState.from_dict(party.to_dict()) == party

    # Leader gathering alone has party_size == 1
    solo = PartyState.from_dict(_sample_party(member_ids=[USER_A], party_size=1))
    assert solo.party_size == 1

    card_pub = ContactCard.from_dict(_sample_contact_card())
    assert card_pub.contact_uri is None and card_pub.intro_token is None
    assert ContactCard.from_dict(card_pub.to_dict()) == card_pub

    card_created = ContactCard.from_dict(_sample_contact_card(created=True))
    assert card_created.intro_token == INTRO_TOKEN
    assert card_created.contact_uri is not None
    assert ContactCard.from_dict(card_created.to_dict()) == card_created

    vke = VisitKeyEnvelope.from_dict(_sample_visit_key())
    assert vke.visit_epoch == 3
    assert vke.kem_ciphertext == "KKKK"
    assert VisitKeyEnvelope.from_dict(vke.to_dict()) == vke

    pwe = PartyWhisperEnvelope.from_dict(_sample_whisper_envelope())
    assert pwe.party_id == PARTY_ID
    assert PartyWhisperEnvelope.from_dict(pwe.to_dict()) == pwe

    ev_portal_upsert = parse_phase14_ws_event(
        {
            "type": "portal_updated",
            "payload": {
                "channel_id": CH_ID,
                "portal_id": PORTAL_ID,
                "action": "upsert",
                "portal": _sample_portal(),
            },
        }
    )
    assert ev_portal_upsert == {
        "type": "portal_updated",
        "channel_id": CH_ID,
        "portal_id": PORTAL_ID,
        "action": "upsert",
        "portal": portal,
    }

    ev_portal_delete = parse_phase14_ws_event(
        {
            "type": "portal_updated",
            "payload": {
                "channel_id": CH_ID,
                "portal_id": PORTAL_ID,
                "action": "delete",
                "portal": None,
            },
        }
    )
    assert ev_portal_delete == {
        "type": "portal_updated",
        "channel_id": CH_ID,
        "portal_id": PORTAL_ID,
        "action": "delete",
        "portal": None,
    }

    ev_party = parse_phase14_ws_event(
        {"type": "party_updated", "payload": {"action": "gather", "party": _sample_party()}}
    )
    assert ev_party == {"type": "party_updated", "action": "gather", "party": party}

    ev_party_disband = parse_phase14_ws_event(
        {
            "type": "party_updated",
            "payload": {"action": "leave", "party": {"party_id": PARTY_ID, "disbanded": True}},
        }
    )
    assert ev_party_disband == {
        "type": "party_updated",
        "action": "leave",
        "party": {"party_id": PARTY_ID, "disbanded": True},
    }

    ev_party_return = parse_phase14_ws_event(
        {
            "type": "party_updated",
            "payload": {"action": "return_home", "party": None, "visit_epoch": 4},
        }
    )
    assert ev_party_return == {
        "type": "party_updated",
        "action": "return_home",
        "party": None,
        "visit_epoch": 4,
    }

    ev_whisper = parse_phase14_ws_event(
        {
            "type": "party_whisper_envelope",
            "payload": {
                "channel_id": CH_ID,
                "party_id": PARTY_ID,
                "party_epoch": 2,
                "recipient_device_id": DEV_B,
            },
        }
    )
    assert ev_whisper == {
        "type": "party_whisper_envelope",
        "channel_id": CH_ID,
        "party_id": PARTY_ID,
        "party_epoch": 2,
        "recipient_device_id": DEV_B,
    }

    ev_visit = parse_phase14_ws_event(
        {
            "type": "visit_key_available",
            "payload": {
                "channel_id": CH_ID,
                "visit_epoch": 3,
                "recipient_device_id": DEV_B,
            },
        }
    )
    assert ev_visit == {
        "type": "visit_key_available",
        "channel_id": CH_ID,
        "visit_epoch": 3,
        "recipient_device_id": DEV_B,
    }

    assert parse_phase14_ws_event({"type": "unknown_event"}) is None

    with pytest.raises(ValueError):
        PartyState.from_dict(_sample_party(party_size=7))
    with pytest.raises(ValueError):
        PortalBinding.from_dict(_sample_portal(portal_id="Portal|Bad"))
    with pytest.raises(ValueError):
        PortalBinding.from_dict(_sample_portal(warmth_status="hot"))
    with pytest.raises(ValueError):
        VisitKeyEnvelope.from_dict(_sample_visit_key(visit_epoch=0))


def test_phase14_rest_methods_end_to_end() -> None:
    recorded: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.raw_path.decode("utf-8"), body))
        path = request.url.path

        if request.method == "GET" and path == f"/api/v1/channels/{CH_ID}/portals":
            return httpx.Response(200, json=[_sample_portal()])
        if (
            request.method == "PUT"
            and path == f"/api/v1/admin/channels/{CH_ID}/portals/{PORTAL_ID}"
        ):
            assert set(body.keys()) == {"target_domain", "target_channel_id", "display_label"}
            return httpx.Response(200, json=_sample_portal())
        if (
            request.method == "DELETE"
            and path == f"/api/v1/admin/channels/{CH_ID}/portals/{PORTAL_ID}"
        ):
            return httpx.Response(
                200,
                json={"ok": True, "channel_id": CH_ID, "portal_id": PORTAL_ID},
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/party/gather":
            assert body == {"target_domain": "pine.example.com", "target_channel_id": TARGET_CH_ID}
            return httpx.Response(200, json=_sample_party())
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/party/join":
            assert body == {"party_id": PARTY_ID}
            return httpx.Response(200, json=_sample_party())
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/party/leave":
            assert body == {"party_id": PARTY_ID}
            return httpx.Response(200, json={"party_id": PARTY_ID, "disbanded": True})
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/party/depart":
            assert body == {
                "party_id": PARTY_ID,
                "target_domain": "pine.example.com",
                "target_channel_id": TARGET_CH_ID,
                "ttl_seconds": 120,
            }
            return httpx.Response(
                200,
                json={"party": _sample_party(), "passports": [], "reservation": {"reserved": True}},
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/party/return-home":
            assert body == {"party_id": PARTY_ID}
            return httpx.Response(
                200,
                json={"ok": True, "channel_id": CH_ID, "revoked_count": 2, "visit_epoch": 4},
            )
        if (
            request.method == "POST"
            and path == f"/api/v1/channels/{CH_ID}/party/whisper-envelopes"
        ):
            assert body["party_id"] == PARTY_ID
            assert body["party_epoch"] == 2
            assert body["sender_device_id"] == DEV_A
            return httpx.Response(200, json={"ok": True, "stored_count": 1})
        if (
            request.method == "GET"
            and path == f"/api/v1/channels/{CH_ID}/party/whisper-envelopes"
        ):
            assert request.url.params.get("party_id") == PARTY_ID
            assert request.url.params.get("epoch") == "2"
            assert request.url.params.get("device_id") == DEV_B
            return httpx.Response(200, json=[_sample_whisper_envelope()])
        if request.method == "PUT" and path == "/api/v1/users/me/reachability":
            assert body == {"inbound_reachability": "contact_card_only"}
            return httpx.Response(200, json={"inbound_reachability": "contact_card_only"})
        if request.method == "GET" and path == "/api/v1/users/me/contact-cards":
            return httpx.Response(200, json=[_sample_contact_card()])
        if request.method == "POST" and path == "/api/v1/users/me/contact-cards":
            assert body == {"label": "Conference QR", "max_uses": 5, "expires_in_hours": 24}
            return httpx.Response(201, json=_sample_contact_card(created=True))
        if request.method == "DELETE" and path == f"/api/v1/users/me/contact-cards/{CARD_ID}":
            return httpx.Response(200, json={"ok": True, "id": CARD_ID, "revoked": True})
        if request.method == "PUT" and path == f"/api/v1/admin/channels/{CH_ID}/federation-access":
            assert body == {"federation_access": "open_guests"}
            return httpx.Response(
                200,
                json={"channel_id": CH_ID, "federation_access": "open_guests", "is_listed": True},
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/visit-keys":
            assert body["visit_epoch"] == 3
            assert body["sender_device_id"] == DEV_A
            return httpx.Response(200, json={"ok": True, "visit_epoch": 3, "stored_count": 1})
        if request.method == "GET" and path == f"/api/v1/channels/{CH_ID}/visit-keys":
            assert request.url.params.get("epoch") == "3"
            assert request.url.params.get("device_id") == DEV_B
            return httpx.Response(200, json=[_sample_visit_key()])
        return httpx.Response(404, json={"detail": f"unhandled {request.method} {path}"})

    async def _run() -> None:
        transport = httpx.MockTransport(handler)
        client = CampfireClient("https://camp.example", transport=transport)
        client._access_token = "tok"
        try:
            portals = await client.list_portals(CH_ID)
            assert len(portals) == 1 and portals[0].portal_id == PORTAL_ID

            bound = await client.put_admin_portal(
                CH_ID,
                PORTAL_ID,
                target_domain="PINE.EXAMPLE.COM",
                target_channel_id=TARGET_CH_ID,
                display_label="Pine Ridge Trail",
            )
            assert bound.target_domain == "pine.example.com"
            assert bound.display_label == "Pine Ridge Trail"

            del_res = await client.delete_admin_portal(CH_ID, PORTAL_ID)
            assert del_res["ok"] is True

            party = await client.party_gather(
                CH_ID, target_domain="pine.example.com", target_channel_id=TARGET_CH_ID
            )
            assert party.party_id == PARTY_ID
            assert (await client.party_join(CH_ID, PARTY_ID)).party_size == 2
            left = await client.party_leave(CH_ID, PARTY_ID)
            assert isinstance(left, dict) and left["disbanded"] is True

            departed = await client.party_depart(
                CH_ID,
                PARTY_ID,
                target_domain="pine.example.com",
                target_channel_id=TARGET_CH_ID,
                ttl_seconds=120,
            )
            assert departed["reservation"]["reserved"] is True
            returned = await client.party_return_home(CH_ID, PARTY_ID)
            assert returned["visit_epoch"] == 4

            w_res = await client.post_party_whisper_envelopes(
                CH_ID,
                PARTY_ID,
                party_epoch=2,
                sender_device_id=DEV_A,
                envelopes=[
                    {
                        "recipient_user_id": USER_B,
                        "recipient_device_id": DEV_B,
                        "kem_ciphertext": "KKKK",
                        "wrapped_key": "WWWW",
                        "sender_sig": "SSSS",
                    }
                ],
            )
            assert w_res["stored_count"] == 1
            w_list = await client.get_party_whisper_envelopes(
                CH_ID, PARTY_ID, device_id=DEV_B, epoch=2
            )
            assert len(w_list) == 1 and w_list[0].party_id == PARTY_ID

            reach = await client.set_reachability("contact_card_only")
            assert reach["inbound_reachability"] == "contact_card_only"

            cards = await client.list_contact_cards()
            assert len(cards) == 1 and cards[0].id == CARD_ID
            created = await client.create_contact_card(
                label="Conference QR", max_uses=5, expires_in_hours=24
            )
            assert created.intro_token == INTRO_TOKEN
            revoked = await client.delete_contact_card(CARD_ID)
            assert revoked["revoked"] is True

            fed = await client.set_channel_federation_access(CH_ID, "open_guests")
            assert fed == {
                "channel_id": CH_ID,
                "federation_access": "open_guests",
                "is_listed": True,
            }

            vk_res = await client.post_visit_keys(
                CH_ID,
                visit_epoch=3,
                sender_device_id=DEV_A,
                envelopes=[
                    {
                        "recipient_device_id": DEV_B,
                        "kem_ciphertext": "KKKK",
                        "wrapped_key": "WWWW",
                        "sender_sig": "SSSS",
                    }
                ],
            )
            assert vk_res["stored_count"] == 1
            vks = await client.get_visit_keys(CH_ID, device_id=DEV_B, epoch=3)
            assert len(vks) == 1 and vks[0].visit_epoch == 3

            with pytest.raises(ValueError):
                await client.set_reachability("invalid")  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                await client.set_channel_federation_access(CH_ID, "world_open")  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                await client.party_depart(
                    CH_ID,
                    PARTY_ID,
                    target_domain="pine.example.com",
                    target_channel_id=TARGET_CH_ID,
                    ttl_seconds=29,
                )
            with pytest.raises(ValueError):
                await client.party_depart(
                    CH_ID,
                    PARTY_ID,
                    target_domain="pine.example.com",
                    target_channel_id=TARGET_CH_ID,
                    ttl_seconds=301,
                )
        finally:
            await client.close()

    asyncio.run(_run())
    assert len(recorded) == 17
