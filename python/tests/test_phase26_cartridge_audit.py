# SPDX-License-Identifier: Apache-2.0
"""Phase 26 Wave 26.1B Part 2 regression tests: Cartridge & Creator Kit audit."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest

from campfire_sdk import CfcartError, cfcart, crypto, pack_cfcart, sign_cfcart, verify_cfcart

SDK_ROOT = Path(__file__).resolve().parents[2]
FIRST_PARTY_DIR = SDK_ROOT / "cartridge-kit" / "first_party"
CREATOR_KIT_DIR = SDK_ROOT / "creator-kit"


def _load_mod(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cfroom_cli = _load_mod("cfroom_cli", CREATOR_KIT_DIR / "cfroom_cli.py")
export_2d = _load_mod("export_cfroom_2d", CREATOR_KIT_DIR / "tiled" / "export_cfroom_2d.py")
blender_markers = _load_mod(
    "campfire_room_markers", CREATOR_KIT_DIR / "blender" / "campfire_room_markers.py"
)
build_first_party = _load_mod("build_first_party", FIRST_PARTY_DIR / "build_first_party.py")


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _minimal_wasm() -> bytes:
    from test_phase13_tabletop import _build_wasm_module

    return _build_wasm_module()


def _valid_cart_manifest() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "cartridge_id": "audit_test_cart",
        "name": "Audit Test Cart",
        "version": "1.0.0",
        "author": "campfire",
        "min_seats": 1,
        "max_seats": 4,
        "canvas_width": 320,
        "canvas_height": 240,
        "capabilities": ["canvas2d"],
    }


def _build_raw_zip(entries: list[tuple[str, bytes, int, bytes, bytes]]) -> bytes:
    """Build a raw single-disk ZIP: (filename, payload, method, cd_extra, lfh_extra)."""
    local_parts: list[bytes] = []
    cd_parts: list[bytes] = []
    offset = 0
    for fname, payload, method, cd_extra, lfh_extra in entries:
        fname_b = fname.encode("utf-8")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        if method == zipfile.ZIP_DEFLATED:
            comp_obj = zlib.compressobj(level=9, wbits=-15)
            comp = comp_obj.compress(payload) + comp_obj.flush()
        else:
            comp = payload
        lfh = (
            struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04",
                20,
                0x0800,
                method,
                0,
                0,
                crc,
                len(comp),
                len(payload),
                len(fname_b),
                len(lfh_extra),
            )
            + fname_b
            + lfh_extra
            + comp
        )
        cd = (
            struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02",
                20,
                20,
                0x0800,
                method,
                0,
                0,
                crc,
                len(comp),
                len(payload),
                len(fname_b),
                len(cd_extra),
                0,
                0,
                0,
                0,
                offset,
            )
            + fname_b
            + cd_extra
        )
        local_parts.append(lfh)
        cd_parts.append(cd)
        offset += len(lfh)
    cd_blob = b"".join(cd_parts)
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        len(entries),
        len(entries),
        len(cd_blob),
        offset,
        0,
    )
    return b"".join(local_parts) + cd_blob + eocd


def _make_png(width: int, height: int) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _valid_room_manifest(renderer: str = "2d", scene_id: str = "audit_room_01") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "scene_id": scene_id,
        "display_name": "Audit Room",
        "renderer": renderer,
        "theme_tag": "cozy",
        "max_occupants": 8,
        "spawns": [{"id": "Spawn_01", "position": [0, 0, 0], "rotation_y": 0}],
        "seats": [],
        "screens": [],
        "audio_zones": [],
    }


def _make_glb(gltf: dict[str, Any], bin_data: bytes = b"") -> bytes:
    def pad4(data: bytes, fill: bytes) -> bytes:
        rem = len(data) % 4
        return data if rem == 0 else data + fill * (4 - rem)

    json_b = pad4(json.dumps(gltf).encode("utf-8"), b" ")
    bin_b = pad4(bin_data, b"\x00")
    total = 12 + 8 + len(json_b) + (8 + len(bin_b) if bin_b else 0)
    out = struct.pack("<III", 0x46546C67, 2, total)
    out += struct.pack("<II", len(json_b), 0x4E4F534A) + json_b
    if bin_b:
        out += struct.pack("<II", len(bin_b), 0x004E4942) + bin_b
    return out


# ---------------------------------------------------------------------------
# cfcart.py tests
# ---------------------------------------------------------------------------


def test_cfcart_rejects_spoofed_file_size_zip_bomb() -> None:
    payload = b"A" * (cfcart.CFCART_MAX_MANIFEST_BYTES + 4096)
    raw = bytearray(_build_raw_zip([("manifest.json", payload, zipfile.ZIP_DEFLATED, b"", b"")]))
    # Spoof uncompressed size in both LFH (offset 22) and CD to a tiny value (16 bytes).
    struct.pack_into("<I", raw, 22, 16)
    cd_idx = raw.index(b"PK\x01\x02")
    struct.pack_into("<I", raw, cd_idx + 24, 16)
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(bytes(raw))


def test_cfcart_rejects_nul_and_unicode_path_spoofing() -> None:
    # Info-ZIP 0x7075 extra field attempting filename mismatch.
    upath_payload = struct.pack("<BI", 1, zlib.crc32(b"manifest.json") & 0xFFFFFFFF) + b"evil.wasm"
    extra_7075 = struct.pack("<HH", 0x7075, len(upath_payload)) + upath_payload
    raw_7075 = _build_raw_zip(
        [("manifest.json", b"{}", zipfile.ZIP_STORED, extra_7075, extra_7075)]
    )
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(raw_7075)

    # NUL byte in entry filename.
    raw_nul = _build_raw_zip([("manifest.json\x00.txt", b"{}", zipfile.ZIP_STORED, b"", b"")])
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(raw_nul)


def test_cfcart_rejects_zip64_bad_crc_and_corrupt_deflate() -> None:
    z64_extra = struct.pack("<HHQ", 0x0001, 8, 128)
    raw_z64 = _build_raw_zip(
        [("manifest.json", b"{}", zipfile.ZIP_STORED, z64_extra, z64_extra)]
    )
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(raw_z64)

    raw_crc = bytearray(
        _build_raw_zip([("manifest.json", b"{}", zipfile.ZIP_STORED, b"", b"")])
    )
    struct.pack_into("<I", raw_crc, 14, 0xDEADBEEF)
    cd_idx = raw_crc.index(b"PK\x01\x02")
    struct.pack_into("<I", raw_crc, cd_idx + 16, 0xDEADBEEF)
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(bytes(raw_crc))

    raw_bad_deflate = bytearray(
        _build_raw_zip([("manifest.json", b"hello world" * 20, zipfile.ZIP_DEFLATED, b"", b"")])
    )
    # Corrupt compressed stream byte just after LFH (30 + len("manifest.json")).
    raw_bad_deflate[30 + len("manifest.json")] ^= 0xFF
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(bytes(raw_bad_deflate))


def test_cfcart_rejects_overlapping_member_spans() -> None:
    raw = bytearray(
        _build_raw_zip(
            [
                ("manifest.json", b"{}", zipfile.ZIP_STORED, b"", b""),
                ("module.wasm", b"\x00asm\x01\x00\x00\x00", zipfile.ZIP_STORED, b"", b""),
            ]
        )
    )
    # Point second CD entry header_offset back to 0 so spans overlap.
    first_cd = raw.index(b"PK\x01\x02")
    second_cd = raw.index(b"PK\x01\x02", first_cd + 4)
    struct.pack_into("<I", raw, second_cd + 42, 0)
    with pytest.raises(CfcartError):
        cfcart.inspect_cfcart(bytes(raw))


def test_cfcart_bounded_read_rejects_oversized_file(tmp_path: Path) -> None:
    big = tmp_path / "big.cfcart"
    big.write_bytes(b"\x00" * (cfcart.CFCART_MAX_ARCHIVE_BYTES + 1))
    with pytest.raises(CfcartError):
        cfcart._read_archive_bounded(big)


def test_cfcart_verify_before_parse_wasm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    kp = crypto.sig_keygen()
    other_kp = crypto.sig_keygen()
    out_path = tmp_path / "signed.cfcart"
    pack_cfcart(
        _valid_cart_manifest(),
        _minimal_wasm(),
        out_path,
        sig_priv=kp.private_key,
        sig_pub=kp.public_key,
    )
    archive = out_path.read_bytes()

    def _boom(_wasm: bytes, _manifest: Any = None) -> None:
        raise AssertionError("validate_wasm_module MUST NOT run before signature verification")

    monkeypatch.setattr(cfcart, "validate_wasm_module", _boom)
    with pytest.raises(CfcartError):
        verify_cfcart(archive, trusted_fingerprints=["00" * 48])


def test_cfcart_rejects_whitespace_manifest_fields() -> None:
    for bad_ver in ("   ", " 1.0.0", "1.0.0 "):
        m = _valid_cart_manifest()
        m["version"] = bad_ver
        with pytest.raises(CfcartError):
            cfcart.validate_manifest(json.dumps(m).encode("utf-8"))


def test_cfcart_sign_leaves_existing_output_untouched_on_error(tmp_path: Path) -> None:
    kp = crypto.sig_keygen()
    src = tmp_path / "unsigned.cfcart"
    dst = tmp_path / "signed.cfcart"
    src.write_bytes(b"not a valid zip")
    sentinel = b"ORIGINAL_SIGNED_BYTES"
    dst.write_bytes(sentinel)
    with pytest.raises(CfcartError):
        sign_cfcart(src, dst, sig_priv=kp.private_key, sig_pub=kp.public_key)
    assert dst.read_bytes() == sentinel


# ---------------------------------------------------------------------------
# build_first_party.py & liars_dice.c tests
# ---------------------------------------------------------------------------


def test_build_first_party_key_location_and_permissions(tmp_path: Path) -> None:
    assert not str(build_first_party.DEFAULT_DEV_KEY).startswith("/tmp")

    key_path = tmp_path / "keys" / "dev_signer.json"
    sig_priv, sig_pub, _fp = build_first_party.load_or_create_keypair(key_path)
    assert len(sig_priv) == crypto.HYBRID_SIG_PRIV_LEN
    assert len(sig_pub) == crypto.HYBRID_SIG_PUB_LEN
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700

    # World/group-readable key must be rejected on load.
    os.chmod(key_path, 0o644)
    with pytest.raises(RuntimeError):
        build_first_party.load_or_create_keypair(key_path)

    # Symlink key must be rejected on load.
    os.chmod(key_path, 0o600)
    sym = tmp_path / "sym_signer.json"
    sym.symlink_to(key_path)
    with pytest.raises((RuntimeError, OSError)):
        build_first_party.load_or_create_keypair(sym)


def test_liars_dice_bounds_checks_present() -> None:
    src = (FIRST_PARTY_DIR / "liars_dice.c").read_text(encoding="utf-8")
    assert "ptr[16 + s] <= DICE_MAX ? ptr[16 + s] : DICE_MAX" in src
    assert "d < count && d < DICE_MAX" in src


# ---------------------------------------------------------------------------
# Creator Kit (cfroom_cli.py, export_cfroom_2d.py, campfire_room_markers.py)
# ---------------------------------------------------------------------------


def test_cfroom_rejects_zip_bomb_ratio_and_spoofed_names(tmp_path: Path) -> None:
    # Spoofed small file_size in ZIP header hiding oversized uncompressed payload.
    big = b"Z" * (cfroom_cli.MAX_SINGLE_ENTRY_BYTES + 4096)
    raw = bytearray(_build_raw_zip([("scene.json", big, zipfile.ZIP_DEFLATED, b"", b"")]))
    struct.pack_into("<I", raw, 22, 64)
    cd_idx = raw.index(b"PK\x01\x02")
    struct.pack_into("<I", raw, cd_idx + 24, 64)
    p = tmp_path / "spoof.cfroom"
    p.write_bytes(bytes(raw))
    report = cfroom_cli.validate_cfroom(p)
    assert not report.ok

    # >100:1 compression ratio above 64 KiB.
    compressible = b"0" * (200 * 1024)
    raw_ratio = _build_raw_zip(
        [
            ("manifest.json", json.dumps(_valid_room_manifest()).encode("utf-8"), zipfile.ZIP_STORED, b"", b""),
            ("filler.json", compressible, zipfile.ZIP_DEFLATED, b"", b""),
        ]
    )
    p_ratio = tmp_path / "ratio.cfroom"
    p_ratio.write_bytes(raw_ratio)
    report_ratio = cfroom_cli.validate_cfroom(p_ratio)
    assert not report_ratio.ok

    # NUL filename and CD/LFH mismatch.
    raw_nul = _build_raw_zip([("manifest.json\x00.png", b"{}", zipfile.ZIP_STORED, b"", b"")])
    p_nul = tmp_path / "nul.cfroom"
    p_nul.write_bytes(raw_nul)
    assert not cfroom_cli.validate_cfroom(p_nul).ok

    raw_mm = bytearray(
        _build_raw_zip([("manifest.json", json.dumps(_valid_room_manifest()).encode("utf-8"), zipfile.ZIP_STORED, b"", b"")])
    )
    struct.pack_into("<H", raw_mm, 8, 20)  # LFH method != CD method
    p_mm = tmp_path / "mismatch.cfroom"
    p_mm.write_bytes(bytes(raw_mm))
    assert not cfroom_cli.validate_cfroom(p_mm).ok


def test_creator_kit_audio_playlist_allowlist_and_sanitization() -> None:
    manifest = _valid_room_manifest()
    manifest["audio"] = {
        "default_track_id": "bad track!",
        "playlist": [{"id": "t1", "resource_path": "res://../../etc/passwd"}],
    }
    errors: list[str] = []
    warnings: list[str] = []
    cfroom_cli.validate_manifest_data(manifest, errors, warnings)
    assert any("default_track_id" in e for e in errors)
    assert any("resource_path" in e for e in errors)

    built = blender_markers.extract_manifest_from_nodes(
        [],
        scene_id="My Room!\n",
        display_name="My Room",
        theme_tag="cozy",
        default_track_id="../Evil Track!!",
    )
    safe_tid = built["audio"]["default_track_id"]
    assert cfroom_cli.SCENE_ID_RE.fullmatch(safe_tid)
    assert cfroom_cli.PLAYLIST_RESOURCE_PATH_RE.fullmatch(built["audio"]["playlist"][0]["resource_path"])


def test_export_2d_rejects_symlink_tileset_image(tmp_path: Path) -> None:
    secret_png = tmp_path / "outside.png"
    secret_png.write_bytes(_make_png(16, 16))
    map_dir = tmp_path / "mapdir"
    map_dir.mkdir()
    (map_dir / "tiles.png").symlink_to(secret_png)
    tmj_path = map_dir / "room.tmj"
    tmj_path.write_text(
        json.dumps(
            {
                "width": 4,
                "height": 4,
                "tilewidth": 16,
                "tileheight": 16,
                "layers": [],
                "tilesets": [{"name": "t", "image": "tiles.png"}],
            }
        ),
        encoding="utf-8",
    )
    report, _manifest = export_2d.export_cfroom_2d(
        tmj_path,
        tmp_path / "out.cfroom",
        scene_id="sym_room",
        display_name="Sym Room",
    )
    assert not report.ok
    assert any("symlink" in e.lower() for e in report.errors)


def test_cfroom_glb_depth_and_instanced_scene_bypass() -> None:
    # Reverse-indexed 40-node chain (node 39 is root -> node 38 -> ... -> node 0).
    nodes = [{"children": [i - 1]} if i > 0 else {} for i in range(40)]
    glb_deep = _make_glb({"asset": {"version": "2.0"}, "nodes": nodes, "scenes": [{"nodes": [39]}]})
    errors: list[str] = []
    warnings: list[str] = []
    cfroom_cli.validate_glb_bytes(glb_deep, "deep.glb", errors, warnings)
    assert any("depth" in e.lower() for e in errors)

    # Empty scenes[0] bypass attempt with 10 nodes instancing a 10,000-triangle mesh (> 75,000 cap).
    vert_count = 30_000
    pos_bin = b"\x00" * (vert_count * 12)
    gltf_bypass = {
        "asset": {"version": "2.0"},
        "buffers": [{"byteLength": len(pos_bin)}],
        "bufferViews": [{"buffer": 0, "byteOffset": 0, "byteLength": len(pos_bin)}],
        "accessors": [{"bufferView": 0, "componentType": 5126, "count": vert_count, "type": "VEC3"}],
        "meshes": [{"primitives": [{"attributes": {"POSITION": 0}}]}],
        "nodes": [{"mesh": 0}] * 10,
        "scenes": [{}],
    }
    errors2: list[str] = []
    cfroom_cli.validate_glb_bytes(_make_glb(gltf_bypass, pos_bin), "bypass.glb", errors2, [])
    assert errors2


def test_cfroom_tmj_deep_nesting_standalone_png_newline_and_json_nan(tmp_path: Path) -> None:
    # 1,100-deep nested layers must not raise RecursionError (short-circuits past TILED_MAX_LAYERS).
    layer: dict[str, Any] = {"type": "tilelayer", "name": "leaf"}
    for idx in range(1100):
        layer = {"type": "group", "name": f"g{idx}", "layers": [layer]}
    assert cfroom_cli._count_tmj_layers([layer]) > cfroom_cli.TILED_MAX_LAYERS

    # Trailing newline in scene_id rejected.
    m = _valid_room_manifest(scene_id="valid_id\n")
    m_errs: list[str] = []
    cfroom_cli.validate_manifest_data(m, m_errs, [])
    assert m_errs

    # Colon in TMJ image URI rejected.
    tmj_colon = {
        "width": 4,
        "height": 4,
        "tilewidth": 16,
        "tileheight": 16,
        "layers": [],
        "tilesets": [{"name": "bad", "image": "http://example.com/a.png"}],
    }
    t_errs: list[str] = []
    cfroom_cli.validate_tmj_bytes(json.dumps(tmj_colon).encode("utf-8"), "room.tmj", {}, t_errs, [])
    assert t_errs

    # Oversized standalone preview.png (4096x4096) rejected.
    raw_png = _build_raw_zip(
        [
            ("manifest.json", json.dumps(_valid_room_manifest()).encode("utf-8"), zipfile.ZIP_STORED, b"", b""),
            ("preview.png", _make_png(4096, 4096), zipfile.ZIP_STORED, b"", b""),
        ]
    )
    p_png = tmp_path / "big_preview.cfroom"
    p_png.write_bytes(raw_png)
    assert not cfroom_cli.validate_cfroom(p_png).ok

    # NaN / Infinity JSON constants rejected.
    raw_nan = _build_raw_zip(
        [
            ("manifest.json", b'{"schema_version": 1, "max_occupants": NaN}', zipfile.ZIP_STORED, b"", b""),
        ]
    )
    p_nan = tmp_path / "nan.cfroom"
    p_nan.write_bytes(raw_nan)
    assert not cfroom_cli.validate_cfroom(p_nan).ok
