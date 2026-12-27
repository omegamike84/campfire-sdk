"""Phase 14 Wave 14.1 tests: Portals, Travel Parties, Contact Cards & Visit Keys."""

from __future__ import annotations

import asyncio
import json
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
    VISIT_KEY_AAD_PREFIX,
    VISIT_KEY_SIG_DOMAIN,
    CampfireClient,
    ContactCard,
    ParsedContactCardUri,
    PartyState,
    PortalBinding,
    VisitKeyEnvelope,
    build_contact_card_uri,
    build_party_whisper_aad,
    build_visit_key_aad,
    parse_contact_card_uri,
    parse_phase14_ws_event,
)

CH_ID = "11111111-2222-4333-8444-555555555555"
PORTAL_ID = "Portal_North_01"
PARTY_ID = "33333333-4444-4555-8666-777777777777"
CARD_ID = "44444444-5555-4666-8777-888888888888"
USER_A = "22222222-2222-4222-8222-222222222222"
USER_B = "55555555-5555-4555-8555-555555555555"
DEV_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
DEV_B = "99999999-8888-4777-8666-555555555555"
FP_HEX = "ab" * 48
INTRO_TOKEN = "AbC123_def-456XYZ"


def _sample_portal(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "portal_id": PORTAL_ID,
        "channel_id": CH_ID,
        "target_domain": "pine.example.com",
        "target_channel_id": "66666666-6666-4666-8666-666666666666",
        "label": "Pine Ridge Trail",
        "active": True,
        "updated_at": "2026-12-27T23:45:00Z",
    }
    data.update(overrides)
    return data


def _sample_party(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "party_id": PARTY_ID,
        "leader_user_id": USER_A,
        "member_user_ids": [USER_A, USER_B],
        "channel_id": CH_ID,
        "portal_id": PORTAL_ID,
        "max_size": 4,
        "status": "gathering",
        "destination_domain": "pine.example.com",
        "destination_channel_id": "66666666-6666-4666-8666-666666666666",
        "party_epoch": 2,
        "updated_at": "2026-12-27T23:46:00Z",
    }
    data.update(overrides)
    return data


def _sample_contact_card(**overrides: Any) -> dict[str, Any]:
    uri = build_contact_card_uri("alice@hearth.example", FP_HEX, INTRO_TOKEN)
    data: dict[str, Any] = {
        "id": CARD_ID,
        "handle": "alice@hearth.example",
        "fp_sha384": FP_HEX,
        "intro_token": INTRO_TOKEN,
        "uri": uri,
        "label": "Conference QR",
        "max_uses": 5,
        "uses_count": 1,
        "expires_at": "2027-01-27T00:00:00Z",
        "created_at": "2026-12-27T23:45:00Z",
        "revoked": False,
    }
    data.update(overrides)
    return data


def _sample_visit_key(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "channel_id": CH_ID,
        "visit_epoch": 3,
        "sender_user_id": USER_A,
        "sender_device_id": DEV_A,
        "sender_ik_sig_pub_b64": "PPPP",
        "recipient_user_id": USER_B,
        "recipient_device_id": DEV_B,
        "kem_ciphertext_b64": "KKKK",
        "wrapped_key_b64": "WWWW",
        "sender_sig_b64": "SSSS",
        "created_at": "2026-12-27T23:47:00Z",
    }
    data.update(overrides)
    return data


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
            "message_requests",
            "contact_card_only",
        }
    ) == VALID_REACHABILITY_TIERS
    assert frozenset(
        {
            "local_only",
            "peered_only",
            "open_guests",
        }
    ) == VALID_FEDERATION_ACCESS_VALUES
    assert MIN_PARTY_SIZE == 2
    assert MAX_PARTY_SIZE == 6
    assert campfire_sdk.build_party_whisper_aad is build_party_whisper_aad
    assert campfire_sdk.build_visit_key_aad is build_visit_key_aad
    assert campfire_sdk.build_contact_card_uri is build_contact_card_uri
    assert campfire_sdk.parse_contact_card_uri is parse_contact_card_uri


def test_party_whisper_and_visit_key_aad_helpers() -> None:
    whisper_aad = build_party_whisper_aad(
        PARTY_ID.upper(),
        2,
        DEV_A.upper(),
        DEV_B.upper(),
    )
    assert whisper_aad == f"campfire-party-whisper-v1|{PARTY_ID}|2|{DEV_A}|{DEV_B}".encode()

    visit_aad = build_visit_key_aad(
        CH_ID.upper(),
        7,
        DEV_A.upper(),
        DEV_B.upper(),
    )
    assert visit_aad == f"campfire-visit-key-v1|{CH_ID}|7|{DEV_A}|{DEV_B}".encode()

    with pytest.raises(ValueError):
        build_party_whisper_aad(PARTY_ID, 0, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_party_whisper_aad(PARTY_ID, True, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_party_whisper_aad("bad|id", 1, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_visit_key_aad(CH_ID, 0, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_visit_key_aad(CH_ID, False, DEV_A, DEV_B)
    with pytest.raises(ValueError):
        build_visit_key_aad(CH_ID, 1, "dev\n1", DEV_B)


def test_contact_card_uri_build_and_strict_parse() -> None:
    uri = build_contact_card_uri("Alice@Hearth.EXAMPLE", FP_HEX.upper(), INTRO_TOKEN)
    assert uri == f"campfire://contact/alice@hearth.example?fp={FP_HEX}&intro={INTRO_TOKEN}"

    parsed = parse_contact_card_uri(uri)
    assert parsed == ParsedContactCardUri(
        handle="alice@hearth.example",
        fp_sha384=FP_HEX,
        intro_token=INTRO_TOKEN,
    )

    # Reversed query parameter order should still parse when exact keys match.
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
    assert PortalBinding.from_dict(portal.to_dict()) == portal

    party = PartyState.from_dict(_sample_party())
    assert party.max_size == 4
    assert PartyState.from_dict(party.to_dict()) == party

    card = ContactCard.from_dict(_sample_contact_card())
    assert card.fp_sha384 == FP_HEX
    assert ContactCard.from_dict(card.to_dict()) == card

    vke = VisitKeyEnvelope.from_dict(_sample_visit_key())
    assert vke.visit_epoch == 3
    assert VisitKeyEnvelope.from_dict(vke.to_dict()) == vke

    ev_portal = parse_phase14_ws_event({"type": "portal_updated", "portal": _sample_portal()})
    assert ev_portal is not None and ev_portal["portal"] == portal

    ev_party = parse_phase14_ws_event({"type": "party_updated", "party": _sample_party()})
    assert ev_party is not None and ev_party["party"] == party

    ev_whisper = parse_phase14_ws_event(
        {
            "type": "party_whisper_envelope",
            "payload": {"party_id": PARTY_ID, "wrapped_key_b64": "AAAA"},
        }
    )
    assert ev_whisper is not None and ev_whisper["party_id"] == PARTY_ID

    ev_visit = parse_phase14_ws_event(
        {"type": "visit_key_available", "payload": _sample_visit_key()}
    )
    assert ev_visit is not None and ev_visit["envelope"] == vke

    assert parse_phase14_ws_event({"type": "unknown_event"}) is None

    with pytest.raises(ValueError):
        PartyState.from_dict(_sample_party(max_size=1))
    with pytest.raises(ValueError):
        PartyState.from_dict(_sample_party(max_size=7))
    with pytest.raises(ValueError):
        PortalBinding.from_dict(_sample_portal(portal_id="Portal|Bad"))
    with pytest.raises(ValueError):
        VisitKeyEnvelope.from_dict(_sample_visit_key(visit_epoch=0))


def test_phase14_rest_methods_end_to_end() -> None:
    recorded: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.raw_path.decode("utf-8"), body))
        path = request.url.path

        if request.method == "GET" and path == "/api/v1/portals":
            assert request.url.params.get("channel_id") == CH_ID
            return httpx.Response(200, json={"portals": [_sample_portal()]})
        if (
            request.method == "PUT"
            and path == f"/api/v1/admin/channels/{CH_ID}/portals/{PORTAL_ID}"
        ):
            return httpx.Response(200, json={"portal": _sample_portal()})
        if (
            request.method == "DELETE"
            and path == f"/api/v1/admin/channels/{CH_ID}/portals/{PORTAL_ID}"
        ):
            return httpx.Response(204)
        if request.method == "POST" and path == "/api/v1/parties/gather":
            return httpx.Response(201, json={"party": _sample_party()})
        if request.method == "POST" and path == f"/api/v1/parties/{PARTY_ID}/join":
            return httpx.Response(200, json={"party": _sample_party()})
        if request.method == "POST" and path == f"/api/v1/parties/{PARTY_ID}/leave":
            return httpx.Response(200, json={"party": _sample_party(member_user_ids=[USER_A])})
        if request.method == "POST" and path == f"/api/v1/parties/{PARTY_ID}/depart":
            return httpx.Response(200, json={"party": _sample_party(status="visiting")})
        if request.method == "POST" and path == f"/api/v1/parties/{PARTY_ID}/return-home":
            return httpx.Response(200, json={"party": _sample_party(status="gathering")})
        if request.method == "POST" and path == f"/api/v1/parties/{PARTY_ID}/whisper/envelopes":
            return httpx.Response(201, json={"stored_count": 1})
        if request.method == "GET" and path == f"/api/v1/parties/{PARTY_ID}/whisper/envelopes":
            assert request.url.params.get("party_epoch") == "2"
            assert request.url.params.get("device_id") == DEV_B
            return httpx.Response(200, json={"envelopes": [{"recipient_device_id": DEV_B}]})
        if request.method == "PUT" and path == "/api/v1/users/me/reachability":
            return httpx.Response(200, json={"reachability_tier": body["reachability_tier"]})
        if request.method == "GET" and path == "/api/v1/users/me/contact-cards":
            return httpx.Response(200, json={"contact_cards": [_sample_contact_card()]})
        if request.method == "POST" and path == "/api/v1/users/me/contact-cards":
            return httpx.Response(201, json={"contact_card": _sample_contact_card()})
        if request.method == "DELETE" and path == f"/api/v1/users/me/contact-cards/{CARD_ID}":
            return httpx.Response(204)
        if request.method == "PUT" and path == f"/api/v1/channels/{CH_ID}/federation-access":
            return httpx.Response(
                200,
                json={
                    "id": CH_ID,
                    "name": "hearth",
                    "type": "campfire",
                    "position": 0,
                    "is_private": False,
                    "federation_access": body["federation_access"],
                    "current_key_epoch": 1,
                    "max_occupants": 12,
                    "occupant_count": 1,
                },
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/visit-keys":
            return httpx.Response(201, json={"stored_count": 1})
        if request.method == "GET" and path == f"/api/v1/channels/{CH_ID}/visit-keys":
            assert request.url.params.get("visit_epoch") == "3"
            assert request.url.params.get("device_id") == DEV_B
            return httpx.Response(200, json={"envelopes": [_sample_visit_key()]})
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
                target_channel_id="66666666-6666-4666-8666-666666666666",
                label="Pine Ridge Trail",
                active=True,
            )
            assert bound.target_domain == "pine.example.com"

            await client.delete_admin_portal(CH_ID, PORTAL_ID)

            party = await client.party_gather(CH_ID, PORTAL_ID, max_size=4)
            assert party.party_id == PARTY_ID
            assert (await client.party_join(PARTY_ID)).status == "gathering"
            assert len((await client.party_leave(PARTY_ID)).member_user_ids) == 1
            assert (await client.party_depart(PARTY_ID, ttl_seconds=120)).status == "visiting"
            assert (await client.party_return_home(PARTY_ID)).status == "gathering"

            w_res = await client.post_party_whisper_envelopes(
                PARTY_ID,
                party_epoch=2,
                sender_device_id=DEV_A,
                envelopes=[{"recipient_device_id": DEV_B, "wrapped_key_b64": "WWWW"}],
            )
            assert w_res["stored_count"] == 1
            w_list = await client.get_party_whisper_envelopes(
                PARTY_ID, party_epoch=2, device_id=DEV_B
            )
            assert len(w_list) == 1

            reach = await client.set_reachability("contact_card_only")
            assert reach["reachability_tier"] == "contact_card_only"

            cards = await client.list_contact_cards()
            assert len(cards) == 1 and cards[0].id == CARD_ID
            created = await client.create_contact_card(
                label="Conference QR", max_uses=5, ttl_seconds=3600
            )
            assert created.handle == "alice@hearth.example"
            await client.delete_contact_card(CARD_ID)

            ch = await client.set_channel_federation_access(CH_ID, "open_guests")
            assert ch.federation_access == "open_guests"

            vk_res = await client.post_visit_keys(
                CH_ID,
                visit_epoch=3,
                sender_device_id=DEV_A,
                envelopes=[VisitKeyEnvelope.from_dict(_sample_visit_key())],
            )
            assert vk_res["stored_count"] == 1
            vks = await client.get_visit_keys(CH_ID, visit_epoch=3, device_id=DEV_B)
            assert len(vks) == 1 and vks[0].visit_epoch == 3

            with pytest.raises(ValueError):
                await client.set_reachability("invalid")  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                await client.set_channel_federation_access(CH_ID, "world_open")  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                await client.party_gather(CH_ID, PORTAL_ID, max_size=1)
            with pytest.raises(ValueError):
                await client.party_depart(PARTY_ID, ttl_seconds=301)
        finally:
            await client.close()

    asyncio.run(_run())
    assert len(recorded) == 17
