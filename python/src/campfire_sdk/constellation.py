"""Phase 19 Constellation Supernode Mesh verification helpers (Apache-2.0).

Matches ``campfire-nexus/src/campfire_nexus/constellation.py`` and
``campfire-sdk/vectors/pqc_constellation_v1_vectors.json`` byte-for-byte.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Final

from campfire_sdk.crypto import (
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    _decode_b64_exact,
    sig_fingerprint_sha384,
    sig_verify,
)

CONSTELLATION_VOUCHER_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-voucher-v1|"
CONSTELLATION_ROSTER_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-roster-v1|"
CONSTELLATION_MESH_SYNC_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-mesh-sync-v1|"
CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-locator-v1|"

MAX_CONSTELLATION_VOUCHER_TTL_SECONDS: Final[int] = 43200
VOUCHER_V2_PREFIX: Final[str] = "cfv2."
MAX_VOUCHER_HEADER_BYTES: Final[int] = 16384
MAX_MESH_ROSTER_TTL_SECONDS: Final[int] = 7 * 86400
MAX_MESH_ROSTER_PEERS: Final[int] = 16
MAX_SYNC_TOMBSTONES: Final[int] = 500
MAX_SYNC_LOCATORS: Final[int] = 1000
MAX_CONSTELLATION_HUBS: Final[int] = 5

_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+=*$")
_STANDARD_V1_VOUCHER_KEYS: Final[frozenset[str]] = frozenset(
    {
        "v",
        "issuer_nexus_id",
        "issuer_nexus_url",
        "domain",
        "community_id",
        "api_base_url",
        "server_sig_fingerprint_sha384",
        "issued_at",
        "expires_at",
    }
)


class ConstellationVerificationError(ValueError):
    """Raised when a Phase 19 Constellation envelope fails verification."""


def canonical_json_compact_ascii(obj: Any) -> bytes:
    """Serialize ``obj`` to compact sorted-key ASCII JSON matching PROTOCOL.md."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _norm_url(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str):
        raise ConstellationVerificationError(f"{field_name} must be a string")
    cleaned = raw.strip().rstrip("/")
    if not cleaned or not (cleaned.startswith("https://") or cleaned.startswith("http://")):
        raise ConstellationVerificationError(f"{field_name} must be a valid http(s) URL")
    return cleaned


def _decode_exact(raw: Any, expected_len: int, field_name: str) -> bytes:
    try:
        return _decode_b64_exact(raw, field_name=field_name, exact_len=expected_len)
    except Exception as exc:
        raise ConstellationVerificationError(str(exc)) from exc


def verify_constellation_voucher(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed ConstellationVoucher envelope."""
    if not isinstance(envelope, dict):
        raise ConstellationVerificationError("Voucher envelope must be an object")
    voucher = envelope.get("voucher")
    sig_b64 = envelope.get("signature")
    if not isinstance(voucher, dict):
        raise ConstellationVerificationError("Voucher payload must be an object")
    if voucher.get("v") != 1:
        raise ConstellationVerificationError("Unsupported voucher version")
    issuer_id = voucher.get("issuer_nexus_id")
    if not isinstance(issuer_id, str) or not _HEX96_RE.fullmatch(issuer_id):
        raise ConstellationVerificationError("Invalid issuer_nexus_id")
    if issuer_id != sig_fingerprint_sha384(issuer_sig_pub).hex():
        raise ConstellationVerificationError("issuer_nexus_id does not match issuer public key")
    _norm_url(voucher.get("issuer_nexus_url"), "issuer_nexus_url")
    _norm_url(voucher.get("api_base_url"), "api_base_url")
    domain = voucher.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ConstellationVerificationError("Voucher domain must be non-empty")
    fp = voucher.get("server_sig_fingerprint_sha384")
    if not isinstance(fp, str) or not _HEX96_RE.fullmatch(fp):
        raise ConstellationVerificationError("Invalid server_sig_fingerprint_sha384")
    cid = voucher.get("community_id")
    if cid is not None and (not isinstance(cid, str) or not _HEX96_RE.fullmatch(cid)):
        raise ConstellationVerificationError("Invalid community_id")
    issued_at = voucher.get("issued_at")
    expires_at = voucher.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ConstellationVerificationError("issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ConstellationVerificationError("expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS:
        raise ConstellationVerificationError("Invalid voucher TTL bounds")
    if issued_at > now + max_clock_skew_seconds:
        raise ConstellationVerificationError("Voucher issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise ConstellationVerificationError("Voucher has expired")
    sig_bytes = _decode_exact(sig_b64, HYBRID_SIG_LEN, "voucher.signature")
    if not sig_verify(
        issuer_sig_pub,
        canonical_json_compact_ascii(voucher),
        sig_bytes,
        domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN,
    ):
        raise ConstellationVerificationError("Invalid ConstellationVoucher hybrid signature")
    return voucher


def verify_constellation_mesh_roster(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed 1-hop ConstellationMeshRoster envelope."""
    if not isinstance(envelope, dict):
        raise ConstellationVerificationError("Roster envelope must be an object")
    roster = envelope.get("roster")
    sig_b64 = envelope.get("signature")
    if not isinstance(roster, dict):
        raise ConstellationVerificationError("Roster payload must be an object")
    if roster.get("v") != 1:
        raise ConstellationVerificationError("Unsupported roster version")
    nexus_id = roster.get("nexus_id")
    if not isinstance(nexus_id, str) or not _HEX96_RE.fullmatch(nexus_id):
        raise ConstellationVerificationError("Invalid roster nexus_id")
    if nexus_id != sig_fingerprint_sha384(issuer_sig_pub).hex():
        raise ConstellationVerificationError("Roster nexus_id does not match issuer key")
    _norm_url(roster.get("nexus_url"), "roster.nexus_url")
    issued_at = roster.get("issued_at")
    expires_at = roster.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ConstellationVerificationError("roster.issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ConstellationVerificationError("roster.expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_MESH_ROSTER_TTL_SECONDS:
        raise ConstellationVerificationError("Invalid roster TTL bounds")
    if issued_at > now + max_clock_skew_seconds:
        raise ConstellationVerificationError("Roster issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise ConstellationVerificationError("Roster has expired")
    peers = roster.get("peers")
    if not isinstance(peers, list) or len(peers) > MAX_MESH_ROSTER_PEERS:
        raise ConstellationVerificationError("Invalid roster peers list")
    seen: set[str] = set()
    for p in peers:
        if not isinstance(p, dict):
            raise ConstellationVerificationError("Each roster peer must be an object")
        pid = p.get("nexus_id")
        if not isinstance(pid, str) or not _HEX96_RE.fullmatch(pid):
            raise ConstellationVerificationError("Invalid peer nexus_id in roster")
        if pid == nexus_id or pid in seen:
            raise ConstellationVerificationError("Duplicate or self-referencing peer in roster")
        seen.add(pid)
        _norm_url(p.get("url"), "peer.url")
        pub_raw = _decode_exact(p.get("nexus_sig_pub"), HYBRID_SIG_PUB_LEN, "peer.nexus_sig_pub")
        if sig_fingerprint_sha384(pub_raw).hex() != pid:
            raise ConstellationVerificationError("Roster peer nexus_id does not match peer pubkey")
        if not isinstance(p.get("accept_failover"), bool):
            raise ConstellationVerificationError("peer.accept_failover must be boolean")
    sig_bytes = _decode_exact(sig_b64, HYBRID_SIG_LEN, "roster.signature")
    if not sig_verify(
        issuer_sig_pub,
        canonical_json_compact_ascii(roster),
        sig_bytes,
        domain_prefix=CONSTELLATION_ROSTER_SIG_DOMAIN,
    ):
        raise ConstellationVerificationError("Invalid ConstellationMeshRoster hybrid signature")
    return roster


def verify_mesh_sync_payload(
    payload: dict[str, Any],
    sig_b64: str,
    sender_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed Nexus-to-Nexus mesh sync payload."""
    if not isinstance(payload, dict):
        raise ConstellationVerificationError("Sync payload must be an object")
    if payload.get("v") != 1:
        raise ConstellationVerificationError("Unsupported sync payload version")
    sender_id = payload.get("sender_nexus_id")
    if not isinstance(sender_id, str) or not _HEX96_RE.fullmatch(sender_id):
        raise ConstellationVerificationError("Invalid sender_nexus_id")
    if sender_id != sig_fingerprint_sha384(sender_sig_pub).hex():
        raise ConstellationVerificationError("sender_nexus_id does not match sender key")
    _norm_url(payload.get("sender_nexus_url"), "sender_nexus_url")
    ts = payload.get("timestamp")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise ConstellationVerificationError("Sync timestamp must be an integer")
    if abs(now - ts) > max_clock_skew_seconds:
        raise ConstellationVerificationError("Sync payload timestamp outside clock skew window")
    nonce = payload.get("nonce")
    if not isinstance(nonce, str) or len(nonce) < 8 or len(nonce) > 128:
        raise ConstellationVerificationError("Invalid sync nonce")
    tombstones = payload.get("delisted_tombstones")
    locators = payload.get("locators")
    if not isinstance(tombstones, list) or len(tombstones) > MAX_SYNC_TOMBSTONES:
        raise ConstellationVerificationError("Invalid delisted_tombstones list")
    if not isinstance(locators, list) or len(locators) > MAX_SYNC_LOCATORS:
        raise ConstellationVerificationError("Invalid locators list")
    sig_bytes = _decode_exact(sig_b64, HYBRID_SIG_LEN, "sync.signature")
    if not sig_verify(
        sender_sig_pub,
        canonical_json_compact_ascii(payload),
        sig_bytes,
        domain_prefix=CONSTELLATION_MESH_SYNC_SIG_DOMAIN,
    ):
        raise ConstellationVerificationError(
            "Invalid ConstellationMeshSyncPayload hybrid signature"
        )
    return payload


def verify_locator_attestation(
    envelope: dict[str, Any],
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed server locator attestation envelope."""
    from urllib.parse import urlsplit

    if not isinstance(envelope, dict):
        raise ConstellationVerificationError("Locator attestation envelope must be an object")
    att = envelope.get("attestation")
    sig_b64 = envelope.get("signature")
    if not isinstance(att, dict) or att.get("v") != 1:
        raise ConstellationVerificationError("Unsupported locator attestation payload")
    domain = att.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ConstellationVerificationError("Locator attestation domain must be non-empty")
    norm_domain = domain.strip().lower().rstrip(".")
    api_url = _norm_url(att.get("api_base_url"), "attestation.api_base_url")
    host = (urlsplit(api_url).hostname or "").strip().lower().rstrip(".")
    if not host or (host != norm_domain and not host.endswith(f".{norm_domain}")):
        raise ConstellationVerificationError("Locator attestation api_base_url host mismatch")
    cid = att.get("community_id")
    if cid is not None and (not isinstance(cid, str) or not _HEX96_RE.fullmatch(cid)):
        raise ConstellationVerificationError("Invalid locator attestation community_id")
    pub_raw = _decode_exact(
        att.get("server_sig_pub"), HYBRID_SIG_PUB_LEN, "attestation.server_sig_pub"
    )
    fp = att.get("server_sig_fingerprint_sha384")
    if not isinstance(fp, str) or not _HEX96_RE.fullmatch(fp):
        raise ConstellationVerificationError("Invalid locator attestation fingerprint")
    if sig_fingerprint_sha384(pub_raw).hex() != fp:
        raise ConstellationVerificationError("Locator attestation pubkey mismatch")
    issued_at = att.get("issued_at")
    expires_at = att.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ConstellationVerificationError("attestation.issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ConstellationVerificationError("attestation.expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS:
        raise ConstellationVerificationError("Invalid locator attestation TTL bounds")
    if issued_at > now + max_clock_skew_seconds or expires_at < now - max_clock_skew_seconds:
        raise ConstellationVerificationError("Locator attestation expired or not yet valid")
    sig_bytes = _decode_exact(sig_b64, HYBRID_SIG_LEN, "attestation.signature")
    if not sig_verify(
        pub_raw,
        canonical_json_compact_ascii(att),
        sig_bytes,
        domain_prefix=CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    ):
        raise ConstellationVerificationError("Invalid locator attestation hybrid signature")
    return att


def is_non_peered_federated_dm(dm: dict[str, Any] | Any) -> bool:
    """Fail-closed check: return True when DM metadata is missing or non-peered."""
    if dm is None:
        return True
    is_peered = (
        dm.get("is_peered_domain")
        if isinstance(dm, dict)
        else getattr(dm, "is_peered_domain", None)
    )
    tier = (
        dm.get("peer_trust_tier") if isinstance(dm, dict) else getattr(dm, "peer_trust_tier", None)
    )
    if is_peered is False:
        return True
    if isinstance(tier, str):
        norm = tier.strip().lower()
        if norm in {"constellation", "lease", "open"}:
            return True
        if norm in {"local", "peered"} and is_peered is not False:
            return False
    return is_peered is not True


def _filter_turn_servers(ice_servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    turn_only: list[dict[str, Any]] = []
    for entry in ice_servers:
        if not isinstance(entry, dict):
            continue
        raw_urls = entry.get("urls")
        url_list = (
            [raw_urls]
            if isinstance(raw_urls, str)
            else ([u for u in raw_urls if isinstance(u, str)] if isinstance(raw_urls, list) else [])
        )
        filtered = [u for u in url_list if u.strip().lower().startswith(("turn:", "turns:"))]
        if filtered:
            cloned = dict(entry)
            cloned["urls"] = filtered[0] if isinstance(raw_urls, str) else filtered
            turn_only.append(cloned)
    return turn_only


def select_safe_ice_config(
    ice_servers: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    dm: dict[str, Any] | Any,
) -> dict[str, Any]:
    """Select an IP-privacy-safe ICE config for a DM WebRTC peer connection.

    Non-peered federated DMs never emit ``host`` or ``srflx`` candidates: they
    either force ``relay``-only via configured TURN servers, or return
    ``mode="blocked_no_turn"`` so the client falls back to encrypted S2S files.
    """
    server_list = list(ice_servers or [])
    if not is_non_peered_federated_dm(dm):
        return {
            "mode": "direct",
            "rtc_config": {"iceServers": server_list, "iceTransportPolicy": "all"},
            "fallback_reason": None,
        }
    turn_only = _filter_turn_servers(server_list)
    if turn_only:
        return {
            "mode": "relay_only",
            "rtc_config": {"iceServers": turn_only, "iceTransportPolicy": "relay"},
            "fallback_reason": None,
        }
    return {
        "mode": "blocked_no_turn",
        "rtc_config": None,
        "fallback_reason": "non_peered_dm_requires_turn_relay",
    }


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(val: str, field_name: str = "value") -> bytes:
    if not isinstance(val, str) or not val or any(ch.isspace() for ch in val):
        raise ConstellationVerificationError(f"Invalid base64url {field_name}")
    if not _B64U_RE.fullmatch(val):
        raise ConstellationVerificationError(f"Invalid base64url characters in {field_name}")
    unpadded = val.rstrip("=")
    if len(unpadded) % 4 == 1:
        raise ConstellationVerificationError(f"Invalid base64url length in {field_name}")
    padded = unpadded + ("=" * ((4 - len(unpadded) % 4) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except ValueError as exc:
        raise ConstellationVerificationError(f"Malformed base64url {field_name}: {exc}") from exc


def encode_constellation_voucher_v2(envelope: dict[str, Any]) -> str:
    """Pack a v1 ConstellationVoucher envelope into single-pass ``cfv2.`` wire form (< 4.8 KiB)."""
    if not isinstance(envelope, dict):
        raise ConstellationVerificationError("Voucher envelope must be an object")
    voucher = envelope.get("voucher")
    sig_b64 = envelope.get("signature")
    if not isinstance(voucher, dict) or voucher.get("v") != 1:
        raise ConstellationVerificationError("Voucher payload must be a v1 object")
    sig_bytes = _decode_exact(sig_b64, HYBRID_SIG_LEN, "voucher.signature")

    domain = voucher.get("domain")
    issuer_url = voucher.get("issuer_nexus_url")
    api_base_url = voucher.get("api_base_url")
    issuer_id = voucher.get("issuer_nexus_id")
    server_fp = voucher.get("server_sig_fingerprint_sha384")
    community_id = voucher.get("community_id")
    issued_at = voucher.get("issued_at")
    expires_at = voucher.get("expires_at")

    if not isinstance(domain, str) or not domain.strip():
        raise ConstellationVerificationError("Voucher domain must be non-empty")
    if not isinstance(issuer_url, str) or not issuer_url.strip():
        raise ConstellationVerificationError("Voucher issuer_nexus_url must be non-empty")
    if not isinstance(api_base_url, str) or not api_base_url.strip():
        raise ConstellationVerificationError("Voucher api_base_url must be non-empty")
    if not isinstance(issuer_id, str) or not _HEX96_RE.fullmatch(issuer_id.strip().lower()):
        raise ConstellationVerificationError("Invalid issuer_nexus_id")
    if not isinstance(server_fp, str) or not _HEX96_RE.fullmatch(server_fp.strip().lower()):
        raise ConstellationVerificationError("Invalid server_sig_fingerprint_sha384")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ConstellationVerificationError("issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ConstellationVerificationError("expires_at must be an integer")
    ttl = int(expires_at) - int(issued_at)
    if ttl <= 0:
        raise ConstellationVerificationError("expires_at must be greater than issued_at")

    norm_domain = domain.strip().lower()
    compact: dict[str, Any] = {
        "d": norm_domain,
        "i": _b64u_encode(bytes.fromhex(issuer_id.strip().lower())),
        "u": issuer_url.strip().rstrip("/"),
        "f": _b64u_encode(bytes.fromhex(server_fp.strip().lower())),
        "t": int(issued_at),
        "l": ttl,
    }
    norm_api = api_base_url.strip().rstrip("/")
    if norm_api != f"https://{norm_domain}":
        compact["a"] = norm_api
    if community_id is not None:
        if not isinstance(community_id, str) or not _HEX96_RE.fullmatch(
            community_id.strip().lower()
        ):
            raise ConstellationVerificationError("Invalid community_id")
        compact["c"] = _b64u_encode(bytes.fromhex(community_id.strip().lower()))
    extras = {k: v for k, v in voucher.items() if k not in _STANDARD_V1_VOUCHER_KEYS}
    if extras:
        compact["x"] = extras

    claims_bytes = json.dumps(
        compact, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return f"{VOUCHER_V2_PREFIX}{_b64u_encode(claims_bytes)}.{_b64u_encode(sig_bytes)}"


def decode_constellation_voucher_header(raw_header: str) -> dict[str, Any]:
    """Decode either compact ``cfv2.`` or legacy ``v1`` base64-JSON voucher header."""
    cleaned = (raw_header or "").strip()
    if not cleaned or len(cleaned) > MAX_VOUCHER_HEADER_BYTES:
        raise ConstellationVerificationError("Missing or oversized constellation voucher header")
    if cleaned.startswith(VOUCHER_V2_PREFIX):
        parts = cleaned.split(".")
        if len(parts) != 3 or parts[0] != "cfv2":
            raise ConstellationVerificationError("Malformed cfv2 constellation voucher format")
        claims_bytes = _b64u_decode(parts[1], "claims")
        sig_bytes = _b64u_decode(parts[2], "signature")
        if len(sig_bytes) != HYBRID_SIG_LEN:
            raise ConstellationVerificationError(
                f"Invalid cfv2 voucher signature length: {len(sig_bytes)}"
            )
        try:
            claims = json.loads(claims_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConstellationVerificationError(
                f"Malformed cfv2 voucher claims JSON: {exc}"
            ) from exc
        if not isinstance(claims, dict):
            raise ConstellationVerificationError("cfv2 voucher claims must be an object")
        domain = claims.get("d")
        issuer_url = claims.get("u")
        issuer_id_raw = claims.get("i")
        server_fp_raw = claims.get("f")
        issued_at = claims.get("t")
        ttl = claims.get("l")
        if not isinstance(domain, str) or not domain.strip():
            raise ConstellationVerificationError("cfv2 voucher domain missing")
        if not isinstance(issuer_url, str) or not issuer_url.strip():
            raise ConstellationVerificationError("cfv2 voucher issuer_nexus_url missing")
        if not isinstance(issued_at, int) or isinstance(issued_at, bool):
            raise ConstellationVerificationError("cfv2 voucher issued_at must be an integer")
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            raise ConstellationVerificationError("cfv2 voucher ttl must be a positive integer")
        issuer_id_bytes = _b64u_decode(str(issuer_id_raw or ""), "issuer_nexus_id")
        server_fp_bytes = _b64u_decode(
            str(server_fp_raw or ""), "server_sig_fingerprint_sha384"
        )
        if len(issuer_id_bytes) != 48:
            raise ConstellationVerificationError("cfv2 voucher issuer_nexus_id must be 48 bytes")
        if len(server_fp_bytes) != 48:
            raise ConstellationVerificationError(
                "cfv2 voucher server_sig_fingerprint_sha384 must be 48 bytes"
            )
        community_id: str | None = None
        if claims.get("c") is not None:
            cid_bytes = _b64u_decode(str(claims["c"]), "community_id")
            if len(cid_bytes) != 48:
                raise ConstellationVerificationError("cfv2 voucher community_id must be 48 bytes")
            community_id = cid_bytes.hex()
        api_base_url = claims["a"] if "a" in claims else f"https://{domain}"
        if not isinstance(api_base_url, str) or not api_base_url.strip():
            raise ConstellationVerificationError("cfv2 voucher api_base_url must be non-empty")
        voucher: dict[str, Any] = {
            "v": 1,
            "issuer_nexus_id": issuer_id_bytes.hex(),
            "issuer_nexus_url": issuer_url,
            "domain": domain,
            "community_id": community_id,
            "api_base_url": api_base_url,
            "server_sig_fingerprint_sha384": server_fp_bytes.hex(),
            "issued_at": issued_at,
            "expires_at": issued_at + ttl,
        }
        extras = claims.get("x")
        if extras is not None:
            if not isinstance(extras, dict):
                raise ConstellationVerificationError("cfv2 voucher extras must be an object")
            for k, v in extras.items():
                if k not in voucher:
                    voucher[k] = v
        return {
            "voucher": voucher,
            "signature": base64.b64encode(sig_bytes).decode("ascii"),
        }

    try:
        envelope = json.loads(base64.b64decode(cleaned, validate=True).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConstellationVerificationError(
            f"Malformed constellation voucher encoding: {exc}"
        ) from exc
    if not isinstance(envelope, dict) or not isinstance(envelope.get("voucher"), dict):
        raise ConstellationVerificationError("Malformed constellation voucher envelope")
    return envelope
