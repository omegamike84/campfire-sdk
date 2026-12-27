"""Phase 13 Wave 1 tests: Tabletop PQ crypto, models, REST/WS, .cfcart & CLI."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

import campfire_sdk
from campfire_sdk import (
    CARTRIDGE_PACK_SIG_DOMAIN,
    RNG_COMMIT_PREFIX,
    RNG_SEED_PREFIX,
    TABLE_SLICE_AAD_PREFIX,
    TABLE_SLICE_SIG_DOMAIN,
    TABLE_STATE_AAD_PREFIX,
    TABLE_STATE_SIG_DOMAIN,
    TABLETOP_WS_EVENTS,
    CampfireClient,
    CfcartError,
    TablePrivateSlice,
    TableSession,
    TableSliceEnvelopeItem,
    TableStateEnvelope,
    UploadTableSlicesResponse,
    build_cartridge_pack_sig_payload,
    build_table_slice_aad,
    build_table_state_aad,
    compute_rng_commit,
    crypto,
    derive_rng_round_seed,
    derive_rng_u32,
    inspect_cfcart,
    pack_cfcart,
    parse_tabletop_ws_event,
    sign_cfcart,
    validate_wasm_module,
    verify_cfcart,
    verify_rng_commit,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VECTORS_PATH = REPO_ROOT / "vectors" / "pqc_tabletop_v1_vectors.json"
CLI_PATH = REPO_ROOT / "tools" / "cfcart_cli.py"

CH_ID = "11111111-2222-4333-8444-555555555555"
TABLE_ID = "Table_Hearth_01"
CART_ID = "tavern_liars_dice"
DEV_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
DEV_B = "99999999-8888-4777-8666-555555555555"
USER_A = "22222222-2222-4222-8222-222222222222"


# ---------------------------------------------------------------------------
# Minimal WASM 1.0 MVP builder for validator & Node replay tests
# ---------------------------------------------------------------------------


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _wasm_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _uleb(len(raw)) + raw


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb(len(payload)) + payload


def _build_wasm_module(
    *,
    imports: list[tuple[str, str, int]] | None = None,
    memory: tuple[int, int | None] | None = (1, 16),
    exports: list[tuple[str, int, int]] | None = None,
    include_code: bool = True,
    emit_draw_in_render: bool = False,
) -> bytes:
    """Build a valid minimal WASM 1.0 MVP binary (with configurable faults for tests)."""
    if imports is None:
        imports = [
            ("campfire", "clear", 0),  # (i32) -> ()
            ("campfire", "get_rng_u32", 1),  # (i32) -> i32
        ]

    # Type section:
    # 0: (i32) -> ()
    # 1: (i32) -> (i32)
    # 2: () -> (i32)
    # 3: (i32, i32) -> ()
    # 4: () -> ()
    types_payload = (
        _uleb(5)
        + bytes([0x60, 1, 0x7F, 0])
        + bytes([0x60, 1, 0x7F, 1, 0x7F])
        + bytes([0x60, 0, 1, 0x7F])
        + bytes([0x60, 2, 0x7F, 0x7F, 0])
        + bytes([0x60, 0, 0])
    )
    sections = [_wasm_section(1, types_payload)]

    func_import_count = 0
    if imports:
        imp_buf = bytearray(_uleb(len(imports)))
        for mod, field, type_or_kind in imports:
            imp_buf.extend(_wasm_name(mod))
            imp_buf.extend(_wasm_name(field))
            if type_or_kind < 0:
                # Non-function import sentinel: -1 = memory(0..1)
                imp_buf.append(0x02)
                imp_buf.extend(bytes([0x01, 0x01, 0x01]))
            else:
                imp_buf.append(0x00)
                imp_buf.extend(_uleb(type_or_kind))
                func_import_count += 1
        sections.append(_wasm_section(2, bytes(imp_buf)))

    # 6 defined functions matching exports:
    # cf_io_buf (type 2), cf_io_cap (type 2), cf_init (type 3),
    # cf_on_input (type 3), cf_on_state_sync (type 3), cf_render (type 4)
    defined_types = [2, 2, 3, 3, 3, 4]
    if include_code:
        sections.append(_wasm_section(3, _uleb(len(defined_types)) + bytes(defined_types)))

    if memory is not None:
        min_p, max_p = memory
        if max_p is None:
            mem_payload = _uleb(1) + bytes([0x00]) + _uleb(min_p)
        else:
            mem_payload = _uleb(1) + bytes([0x01]) + _uleb(min_p) + _uleb(max_p)
        sections.append(_wasm_section(5, mem_payload))

    if exports is None:
        exports = [
            ("memory", 0x02, 0),
            ("cf_io_buf", 0x00, func_import_count + 0),
            ("cf_io_cap", 0x00, func_import_count + 1),
            ("cf_init", 0x00, func_import_count + 2),
            ("cf_on_input", 0x00, func_import_count + 3),
            ("cf_on_state_sync", 0x00, func_import_count + 4),
            ("cf_render", 0x00, func_import_count + 5),
        ]
    if exports:
        ex_buf = bytearray(_uleb(len(exports)))
        for name, kind, idx in exports:
            ex_buf.extend(_wasm_name(name))
            ex_buf.append(kind)
            ex_buf.extend(_uleb(idx))
        sections.append(_wasm_section(7, bytes(ex_buf)))

    if include_code:
        # cf_io_buf -> 0
        fn_io_buf = bytes([0x00, 0x41, 0x00, 0x0B])
        # cf_io_cap -> 4096 (0x80 0x20)
        fn_io_cap = bytes([0x00, 0x41]) + _uleb(4096) + bytes([0x0B])
        fn_nop = bytes([0x00, 0x0B])
        if emit_draw_in_render and func_import_count >= 1:
            # Call campfire.clear(5)
            fn_render = bytes([0x00, 0x41, 0x05, 0x10, 0x00, 0x0B])
        else:
            fn_render = fn_nop
        bodies = [fn_io_buf, fn_io_cap, fn_nop, fn_nop, fn_nop, fn_render]
        code_buf = bytearray(_uleb(len(bodies)))
        for body in bodies:
            code_buf.extend(_uleb(len(body)))
            code_buf.extend(body)
        sections.append(_wasm_section(10, bytes(code_buf)))

    return b"\x00asm\x01\x00\x00\x00" + b"".join(sections)


def _sample_manifest(wasm_bytes: bytes, **overrides: Any) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "cartridge_id": CART_ID,
        "name": "Tavern Liar's Dice",
        "version": "1.0.0",
        "author": "campfire",
        "min_seats": 2,
        "max_seats": 6,
        "canvas_width": 256,
        "canvas_height": 256,
        "wasm_sha384": hashlib.sha384(wasm_bytes).hexdigest(),
        "capabilities": ["canvas2d", "input", "sfx", "commit_reveal_rng"],
    }
    manifest.update(overrides)
    return manifest


def _sample_session_dict(**overrides: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "table_id": TABLE_ID,
        "table_epoch": 2,
        "cartridge_id": CART_ID,
        "cartridge_sha384": "ab" * 48,
        "max_seats": 4,
        "host_user_id": USER_A,
        "seats": {"0": USER_A},
        "seq": 5,
        "open": True,
    }
    d.update(overrides)
    return d


def _sample_envelope_dict(**overrides: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "channel_id": CH_ID,
        "table_id": TABLE_ID,
        "table_epoch": 2,
        "seq": 6,
        "envelope_kind": "state",
        "sender_user_id": USER_A,
        "sender_device_id": DEV_A,
        "sender_ik_sig_pub_b64": "PPPP",
        "nonce_b64": "AAAA",
        "ciphertext_b64": "BBBB",
        "sender_sig_b64": "CCCC",
        "created_at": "2026-12-27T23:01:00Z",
    }
    d.update(overrides)
    return d


def _sample_slice_dict(**overrides: Any) -> dict[str, Any]:
    d: dict[str, Any] = {
        "channel_id": CH_ID,
        "table_id": TABLE_ID,
        "table_epoch": 2,
        "seat_index": 0,
        "sender_user_id": USER_A,
        "sender_device_id": DEV_A,
        "sender_ik_sig_pub_b64": "PPPP",
        "recipient_user_id": USER_A,
        "recipient_device_id": DEV_B,
        "kem_ciphertext_b64": "KKKK",
        "wrapped_slice_b64": "WWWW",
        "sender_sig_b64": "SSSS",
        "created_at": "2026-12-27T23:01:00Z",
    }
    d.update(overrides)
    return d


def test_exports_and_domain_constants() -> None:
    assert CARTRIDGE_PACK_SIG_DOMAIN == b"campfire-cartridge-pack-sig-v1|"
    assert TABLE_STATE_AAD_PREFIX == b"campfire-table-state-v1|"
    assert TABLE_STATE_SIG_DOMAIN == b"campfire-table-sig-v1|"
    assert TABLE_SLICE_AAD_PREFIX == b"campfire-table-slice-v1|"
    assert TABLE_SLICE_SIG_DOMAIN == b"campfire-table-slice-sig-v1|"
    assert RNG_COMMIT_PREFIX == b"campfire-table-rng-commit-v1|"
    assert RNG_SEED_PREFIX == b"campfire-table-rng-seed-v1|"
    assert (
        frozenset({"table_session_updated", "table_state_updated", "table_private_slice"})
        == TABLETOP_WS_EVENTS
    )
    for name in (
        "TableSession",
        "TableStateEnvelope",
        "TableSliceEnvelopeItem",
        "UploadTableSlicesResponse",
        "TablePrivateSlice",
        "parse_tabletop_ws_event",
        "build_cartridge_pack_sig_payload",
        "build_table_state_aad",
        "build_table_slice_aad",
        "compute_rng_commit",
        "verify_rng_commit",
        "derive_rng_round_seed",
        "derive_rng_u32",
        "pack_cfcart",
        "sign_cfcart",
        "verify_cfcart",
        "inspect_cfcart",
        "validate_wasm_module",
    ):
        assert hasattr(campfire_sdk, name), f"Missing export {name}"


def test_cross_language_vectors_match_byte_for_byte() -> None:
    vec = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert vec["protocol"] == "campfire-tabletop-v1"

    p = vec["cartridge_pack_sig_payload"]
    actual_pack = build_cartridge_pack_sig_payload(
        p["cartridge_id"], p["version"], p["wasm_sha384"], p["manifest_sha384"]
    )
    assert actual_pack.decode("utf-8") == p["expected_utf8"]
    assert actual_pack.hex() == p["expected_hex"]

    st = vec["table_state_aad"]
    actual_state_aad = build_table_state_aad(
        st["channel_id"],
        st["table_id"],
        st["cartridge_id"],
        st["table_epoch"],
        st["seq"],
        st["sender_device_id"],
    )
    assert actual_state_aad.decode("utf-8") == st["expected_utf8"]
    assert actual_state_aad.hex() == st["expected_hex"]
    assert "Table_Hearth_01" in actual_state_aad.decode("utf-8")

    sl = vec["table_slice_aad"]
    actual_slice_aad = build_table_slice_aad(
        sl["channel_id"],
        sl["table_id"],
        sl["table_epoch"],
        sl["seat_index"],
        sl["sender_device_id"],
        sl["recipient_device_id"],
    )
    assert actual_slice_aad.decode("utf-8") == sl["expected_utf8"]
    assert actual_slice_aad.hex() == sl["expected_hex"]
    assert "Table_Hearth_01" in actual_slice_aad.decode("utf-8")

    rc = vec["rng_commit"]
    salt = bytes.fromhex(rc["salt_32b_hex"])
    seed = bytes.fromhex(rc["seed_32b_hex"])
    commit = compute_rng_commit(
        rc["channel_id"], rc["table_id"], rc["round_id"], rc["seat_index"], salt, seed
    )
    assert commit.hex() == rc["expected_hex"]
    assert verify_rng_commit(
        rc["channel_id"], rc["table_id"], rc["round_id"], rc["seat_index"], salt, seed, commit
    )
    tampered = bytearray(commit)
    tampered[0] ^= 0x01
    assert not verify_rng_commit(
        rc["channel_id"],
        rc["table_id"],
        rc["round_id"],
        rc["seat_index"],
        salt,
        seed,
        bytes(tampered),
    )

    rs = vec["rng_round_seed"]
    unordered = [
        (item["seat_index"], bytes.fromhex(item["seed_32b_hex"]))
        for item in rs["seat_seeds_unordered"]
    ]
    round_seed = derive_rng_round_seed(
        rs["channel_id"], rs["table_id"], rs["round_id"], unordered
    )
    assert round_seed.hex() == rs["expected_hex"]
    # Order-independent: dict ordered differently yields identical output
    as_dict = {seat: s for seat, s in reversed(unordered)}
    assert (
        derive_rng_round_seed(rs["channel_id"], rs["table_id"], rs["round_id"], as_dict)
        == round_seed
    )
    for idx_str, expected_u32 in rs["expected_u32"].items():
        assert derive_rng_u32(round_seed, int(idx_str)) == expected_u32


def test_crypto_validation_rejects_bad_inputs() -> None:
    good_sha = "a" * 96
    with pytest.raises(ValueError, match="\\|"):
        build_cartridge_pack_sig_payload("bad|id", "1.0.0", good_sha, good_sha)
    with pytest.raises(ValueError, match="control"):
        build_cartridge_pack_sig_payload("bad\nid", "1.0.0", good_sha, good_sha)
    with pytest.raises(ValueError, match="96 hex"):
        build_cartridge_pack_sig_payload("ok", "1.0.0", "abcd", good_sha)
    with pytest.raises(ValueError, match="\\|"):
        build_table_state_aad(CH_ID, "Table|1", CART_ID, 1, 0, DEV_A)
    with pytest.raises(ValueError, match="seat_index"):
        build_table_slice_aad(CH_ID, TABLE_ID, 1, 8, DEV_A, DEV_B)
    with pytest.raises(ValueError, match="seat_index"):
        build_table_slice_aad(CH_ID, TABLE_ID, 1, -1, DEV_A, DEV_B)
    with pytest.raises(ValueError, match="Duplicate"):
        derive_rng_round_seed(CH_ID, TABLE_ID, 1, [(0, b"\x01" * 32), (0, b"\x02" * 32)])
    with pytest.raises(ValueError, match="empty"):
        derive_rng_round_seed(CH_ID, TABLE_ID, 1, [])


def test_models_and_ws_event_parsing() -> None:
    session_dict = _sample_session_dict()
    session = TableSession.from_dict(session_dict)
    assert session.to_dict() == session_dict
    assert session.table_id == TABLE_ID
    assert session.seats == {"0": USER_A}

    # Newly opened session has seq == -1; closed session has empty cartridge & seq == -1.
    fresh_dict = _sample_session_dict(seq=-1)
    assert TableSession.from_dict(fresh_dict).seq == -1
    closed_dict = _sample_session_dict(
        cartridge_id="",
        cartridge_sha384="",
        host_user_id=None,
        seats={},
        seq=-1,
        open=False,
    )
    assert TableSession.from_dict(closed_dict).to_dict() == closed_dict

    env_dict = _sample_envelope_dict()
    env = TableStateEnvelope.from_dict(env_dict)
    assert env.to_dict() == env_dict
    assert env.envelope_kind == "state"

    slice_dict = _sample_slice_dict()
    sl = TablePrivateSlice.from_dict(slice_dict)
    assert sl.to_dict() == slice_dict
    assert sl.kem_ciphertext_b64 == "KKKK"
    assert sl.wrapped_slice_b64 == "WWWW"

    ev1 = parse_tabletop_ws_event(
        {
            "type": "table_session_updated",
            "payload": {"channel_id": CH_ID, "table": session_dict, "actor_user_id": USER_A},
        }
    )
    assert ev1 is not None and ev1["type"] == "table_session_updated"
    assert ev1["table"].table_id == TABLE_ID
    assert ev1["actor_user_id"] == USER_A

    ev2 = parse_tabletop_ws_event({"type": "table_state_updated", "payload": env_dict})
    assert ev2 is not None and ev2["type"] == "table_state_updated"
    assert ev2["envelope"].seq == 6

    ev3 = parse_tabletop_ws_event({"type": "table_private_slice", "payload": slice_dict})
    assert ev3 is not None and ev3["type"] == "table_private_slice"
    assert ev3["slice"].seat_index == 0

    assert parse_tabletop_ws_event({"type": "message_created", "payload": {}}) is None


def test_rest_tabletop_endpoints() -> None:
    recorded: list[tuple[str, str, str, dict[str, Any] | None]] = []
    closed_dict = _sample_session_dict(
        cartridge_id="",
        cartridge_sha384="",
        host_user_id=None,
        seats={},
        seq=-1,
        open=False,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.path, request.url.query.decode("ascii"), body))
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/channels/{CH_ID}/tables":
            return httpx.Response(
                200, json={"channel_id": CH_ID, "tables": [_sample_session_dict(seq=-1)]}
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/tables/{TABLE_ID}/open":
            return httpx.Response(
                200, json={"channel_id": CH_ID, "table": _sample_session_dict(seq=-1)}
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/tables/{TABLE_ID}/seat":
            return httpx.Response(
                200, json={"channel_id": CH_ID, "table": _sample_session_dict()}
            )
        if request.method == "POST" and path == f"/api/v1/channels/{CH_ID}/tables/{TABLE_ID}/close":
            return httpx.Response(200, json={"channel_id": CH_ID, "table": closed_dict})
        if (
            request.method == "POST"
            and path == f"/api/v1/channels/{CH_ID}/tables/{TABLE_ID}/envelope"
        ):
            return httpx.Response(200, json=_sample_envelope_dict(envelope_kind="rng_commit"))
        if (
            request.method == "POST"
            and path == f"/api/v1/channels/{CH_ID}/tables/{TABLE_ID}/slices"
        ):
            return httpx.Response(
                201,
                json={
                    "channel_id": CH_ID,
                    "table_id": TABLE_ID,
                    "table_epoch": 2,
                    "seat_index": 0,
                    "stored_count": 1,
                },
            )
        if request.method == "GET" and path == f"/api/v1/channels/{CH_ID}/tables/{TABLE_ID}/slices":
            return httpx.Response(200, json=[_sample_slice_dict()])
        return httpx.Response(404, json={"detail": f"unexpected {request.method} {path}"})

    async def run() -> None:
        async with CampfireClient(
            "https://campfire.example",
            access_token="tok-test",
            transport=httpx.MockTransport(handler),
        ) as client:
            tables = await client.list_tables(CH_ID.upper())
            assert len(tables) == 1 and tables[0].table_id == TABLE_ID
            assert tables[0].seq == -1

            opened = await client.open_table(CH_ID, TABLE_ID, CART_ID, "AB" * 48, max_seats=4)
            assert opened.table_id == TABLE_ID and opened.open is True and opened.seq == -1

            seated = await client.seat_table(CH_ID, TABLE_ID, "join", seat_index=0)
            assert seated.table_epoch == 2 and seated.seats == {"0": USER_A}

            closed = await client.close_table(CH_ID, TABLE_ID)
            assert closed.open is False and closed.seq == -1 and closed.seats == {}

            env = await client.post_table_envelope(
                CH_ID,
                TABLE_ID,
                table_epoch=2,
                seq=6,
                envelope_kind="rng_commit",
                sender_device_id=DEV_A,
                nonce_b64="AAAA",
                ciphertext_b64="BBBB",
                sender_sig_b64="CCCC",
            )
            assert env.seq == 6 and env.envelope_kind == "rng_commit"

            sl_resp = await client.post_table_slices(
                CH_ID,
                TABLE_ID,
                table_epoch=2,
                seat_index=0,
                sender_device_id=DEV_A,
                envelopes=[
                    TableSliceEnvelopeItem(
                        recipient_user_id=USER_A,
                        recipient_device_id=DEV_B,
                        kem_ciphertext_b64="KKKK",
                        wrapped_slice_b64="WWWW",
                        sender_sig_b64="SSSS",
                    )
                ],
            )
            assert isinstance(sl_resp, UploadTableSlicesResponse)
            assert sl_resp.stored_count == 1 and sl_resp.seat_index == 0

            got_slices = await client.get_table_slices(CH_ID, TABLE_ID, 2, DEV_B.upper())
            assert len(got_slices) == 1 and got_slices[0].recipient_device_id == DEV_B
            assert got_slices[0].wrapped_slice_b64 == "WWWW"

    asyncio.run(run())
    assert len(recorded) == 7
    assert recorded[1][1].endswith(f"/tables/{TABLE_ID}/open")
    assert recorded[2][3] == {"action": "join", "seat_index": 0}
    assert recorded[4][3] == {
        "table_epoch": 2,
        "seq": 6,
        "envelope_kind": "rng_commit",
        "nonce_b64": "AAAA",
        "ciphertext_b64": "BBBB",
        "sender_device_id": DEV_A,
        "sender_sig_b64": "CCCC",
    }
    assert recorded[5][3] == {
        "table_epoch": 2,
        "seat_index": 0,
        "sender_device_id": DEV_A,
        "envelopes": [
            {
                "recipient_user_id": USER_A,
                "recipient_device_id": DEV_B,
                "kem_ciphertext_b64": "KKKK",
                "wrapped_slice_b64": "WWWW",
                "sender_sig_b64": "SSSS",
            }
        ],
    }
    assert recorded[6][2] == f"epoch=2&device_id={DEV_B}"


def test_cfcart_pack_verify_inspect_sign_and_cli_replay(tmp_path: Path) -> None:
    kp1 = crypto.sig_keygen()
    kp2 = crypto.sig_keygen()
    wasm_bytes = _build_wasm_module(emit_draw_in_render=True)
    manifest = _sample_manifest(wasm_bytes)

    out_path = tmp_path / "demo.cfcart"
    verified = pack_cfcart(
        manifest, wasm_bytes, out_path, sig_priv=kp1.private_key, sig_pub=kp1.public_key
    )
    assert verified.manifest.cartridge_id == CART_ID
    assert verified.wasm_report.memory_max_pages == 16

    fp1 = hashlib.sha384(kp1.public_key).hexdigest()
    assert verify_cfcart(out_path, trusted_fingerprints=[fp1]).signature.signer_fp_sha384 == fp1
    with pytest.raises(CfcartError, match="trusted allowlist"):
        verify_cfcart(out_path, trusted_fingerprints=["0" * 96])

    resigned = tmp_path / "demo_resigned.cfcart"
    resigned_v = sign_cfcart(out_path, resigned, sig_priv=kp2.private_key, sig_pub=kp2.public_key)
    assert resigned_v.signature.signer_fp_sha384 == hashlib.sha384(kp2.public_key).hexdigest()

    info = inspect_cfcart(resigned)
    assert info["manifest"]["cartridge_id"] == CART_ID
    assert "campfire.clear" in info["wasm"]["imports"]

    # CLI end-to-end: pack, verify, inspect, replay
    manifest_file = tmp_path / "manifest.json"
    wasm_file = tmp_path / "cartridge.wasm"
    key_file = tmp_path / "key.json"
    cli_out = tmp_path / "cli.cfcart"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    wasm_file.write_bytes(wasm_bytes)
    key_file.write_text(
        json.dumps(
            {
                "ik_sig_priv_b64": crypto.b64_encode(kp1.private_key),
                "ik_sig_pub_b64": crypto.b64_encode(kp1.public_key),
            }
        ),
        encoding="utf-8",
    )

    for cmd in (
        [
            sys.executable,
            str(CLI_PATH),
            "pack",
            "--manifest",
            str(manifest_file),
            "--wasm",
            str(wasm_file),
            "--key",
            str(key_file),
            "--output",
            str(cli_out),
        ],
        [sys.executable, str(CLI_PATH), "verify", str(cli_out), "--trust-fp", fp1],
        [sys.executable, str(CLI_PATH), "inspect", str(cli_out)],
    ):
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"{cmd} failed: {proc.stderr}"

    replay_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "replay",
            str(cli_out),
            "--seats",
            "2",
            "--local-seat",
            "0",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert replay_proc.returncode == 0, replay_proc.stderr
    replay_out = json.loads(replay_proc.stdout)
    assert replay_out["ok"] is True
    assert replay_out["io_cap"] == 4096
    assert replay_out["draw_log"] == [{"op": "clear", "color": 5}]


def test_cfcart_security_rejections(tmp_path: Path) -> None:
    kp = crypto.sig_keygen()

    # Unauthorized import module (WASI)
    wasi_wasm = _build_wasm_module(imports=[("wasi_snapshot_preview1", "fd_write", 0)])
    with pytest.raises(CfcartError, match="Unauthorized WASM import module"):
        validate_wasm_module(wasi_wasm)

    # Unauthorized function inside "campfire" module
    bad_fn_wasm = _build_wasm_module(imports=[("campfire", "open_socket", 0)])
    with pytest.raises(CfcartError, match="Unauthorized WASM import"):
        validate_wasm_module(bad_fn_wasm)

    # Memory missing maximum limit
    no_max_wasm = _build_wasm_module(memory=(1, None))
    with pytest.raises(CfcartError, match="explicit maximum limit"):
        validate_wasm_module(no_max_wasm)

    # Memory exceeding 256 pages (16 MiB)
    huge_mem_wasm = _build_wasm_module(memory=(1, 257))
    with pytest.raises(CfcartError, match="exceeds cap"):
        validate_wasm_module(huge_mem_wasm)

    # Missing required export
    missing_exp_wasm = _build_wasm_module(exports=[("memory", 0x02, 0)])
    with pytest.raises(CfcartError, match="missing required exports"):
        validate_wasm_module(missing_exp_wasm)

    # Start section (SEC_START = 8) must be rejected
    start_sec = _wasm_section(8, _uleb(2))
    valid_base = _build_wasm_module()
    # Inject SEC_START right before Code section (sec 10)
    pos = 8
    inject_at = len(valid_base)
    while pos < len(valid_base):
        sid = valid_base[pos]
        pos += 1
        slen = 0
        shift = 0
        while True:
            b = valid_base[pos]
            pos += 1
            slen |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        if sid == 10:
            inject_at = pos - 2  # section id + 1-byte len
            break
        pos += slen
    with_start = valid_base[:inject_at] + start_sec + valid_base[inject_at:]
    with pytest.raises(CfcartError, match="start section \\(8\\) is forbidden"):
        validate_wasm_module(with_start)

    # Mismatched ABI signature for campfire import (clear expects (i32)->(), give ()->())
    bad_import_sig = _build_wasm_module(imports=[("campfire", "clear", 4)])
    with pytest.raises(CfcartError, match="Mismatched ABI signature for import campfire.clear"):
        validate_wasm_module(bad_import_sig)

    # Mismatched ABI signature for required export (cf_render expects ()->(), give (i32)->())
    bad_export_sig = _build_wasm_module(
        exports=[
            ("memory", 0x02, 0),
            ("cf_io_buf", 0x00, 2),
            ("cf_io_cap", 0x00, 3),
            ("cf_init", 0x00, 4),
            ("cf_on_input", 0x00, 5),
            ("cf_on_state_sync", 0x00, 6),
            ("cf_render", 0x00, 2),  # type 2 is () -> i32 instead of () -> ()
        ]
    )
    with pytest.raises(CfcartError, match="mismatched ABI signature"):
        validate_wasm_module(bad_export_sig)

    # Tampered archive: extra file
    valid_wasm = _build_wasm_module()
    valid_out = tmp_path / "valid.cfcart"
    pack_cfcart(_sample_manifest(valid_wasm), valid_wasm, valid_out, sig_priv=kp.private_key)
    buf = io.BytesIO()
    with zipfile.ZipFile(valid_out, "r") as src, zipfile.ZipFile(buf, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info.filename))
        dst.writestr("evil.txt", b"nope")
    with pytest.raises(CfcartError, match="strictly 3 files"):
        verify_cfcart(buf.getvalue())

    # Symlink entry rejection
    sym_buf = io.BytesIO()
    with zipfile.ZipFile(valid_out, "r") as src, zipfile.ZipFile(sym_buf, "w") as dst:
        for info in src.infolist():
            zi = zipfile.ZipInfo(info.filename)
            if info.filename == "manifest.json":
                zi.external_attr = 0o120777 << 16
            dst.writestr(zi, src.read(info.filename))
    with pytest.raises(CfcartError, match="symlinks"):
        verify_cfcart(sym_buf.getvalue())

    # Bad signature after tampering with cartridge.wasm
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(valid_out, "r") as src, zipfile.ZipFile(tampered_buf, "w") as dst:
        for info in src.infolist():
            payload = src.read(info.filename)
            if info.filename == "cartridge.wasm":
                payload = payload + b"\x00\x00"  # custom? invalid trailing byte
            dst.writestr(info.filename, payload)
    with pytest.raises(CfcartError):
        verify_cfcart(tampered_buf.getvalue())
