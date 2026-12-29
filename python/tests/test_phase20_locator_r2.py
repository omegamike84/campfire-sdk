from __future__ import annotations

import base64
import copy
import time

import pytest

from campfire_sdk.constellation import (
    CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    ConstellationVerificationError,
    canonical_json_compact_ascii,
    verify_locator_attestation,
)
from campfire_sdk.crypto import sig_fingerprint_sha384, sig_keygen, sig_sign


def test_locator_attestation_valid_and_tampered() -> None:
    kp = sig_keygen()
    now = int(time.time())
    fp = sig_fingerprint_sha384(kp.public_key).hex().lower()
    att = {
        "v": 1,
        "domain": "guild.example",
        "community_id": None,
        "api_base_url": "https://api.guild.example",
        "server_sig_pub": base64.b64encode(kp.public_key).decode("ascii"),
        "server_sig_fingerprint_sha384": fp,
        "issued_at": now,
        "expires_at": now + 3600,
    }
    sig = sig_sign(
        kp.private_key,
        canonical_json_compact_ascii(att),
        domain_prefix=CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    )
    env = {"attestation": att, "signature": base64.b64encode(sig).decode("ascii")}
    assert verify_locator_attestation(env, now=now)["domain"] == "guild.example"

    bad = copy.deepcopy(env)
    bad["attestation"]["api_base_url"] = "https://evil.other"
    with pytest.raises(ConstellationVerificationError):
        verify_locator_attestation(bad, now=now)
