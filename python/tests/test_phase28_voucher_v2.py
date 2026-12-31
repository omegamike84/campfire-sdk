"""Phase 28 tests for Python SDK cfv2. voucher codec against shared vectors."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from campfire_sdk.constellation import (
    VOUCHER_V2_PREFIX,
    ConstellationVerificationError,
    decode_constellation_voucher_header,
    encode_constellation_voucher_v2,
    verify_constellation_voucher,
)

VECTORS_PATH = Path(__file__).resolve().parents[2] / "vectors" / "pqc_constellation_v1_vectors.json"


def test_python_sdk_cfv2_vector_roundtrip_and_size() -> None:
    v = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    issuer_pub = base64.b64decode(v["issuer"]["nexus_sig_pub_b64"])
    env = v["voucher_valid"]["envelope"]

    cfv2 = encode_constellation_voucher_v2(env)
    assert cfv2.startswith(VOUCHER_V2_PREFIX)
    # 4.8 KiB = 4915 bytes (vector includes optional 96-hex community_id).
    assert len(cfv2) < 4915

    decoded = decode_constellation_voucher_header(cfv2)
    verified = verify_constellation_voucher(decoded, issuer_pub, now=v["now"])
    assert verified == env["voucher"]

    v1_hdr = base64.b64encode(json.dumps(env).encode("utf-8")).decode("ascii")
    assert decode_constellation_voucher_header(v1_hdr)["voucher"] == env["voucher"]

    with pytest.raises(ConstellationVerificationError):
        decode_constellation_voucher_header("cfv2.bad")
