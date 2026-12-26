# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the Campfire Creator Kit (cfroom_cli, Blender addon, Tiled exporter)."""

from __future__ import annotations

import importlib.util
import json
import py_compile
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest

SDK_ROOT = Path(__file__).resolve().parents[2]
CREATOR_KIT_DIR = SDK_ROOT / "creator-kit"
TILED_DIR = CREATOR_KIT_DIR / "tiled"
BLENDER_ADDON_PATH = CREATOR_KIT_DIR / "blender" / "campfire_room_markers.py"
CFROOM_CLI_PATH = CREATOR_KIT_DIR / "cfroom_cli.py"
EXPORT_2D_PATH = TILED_DIR / "export_cfroom_2d.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cfroom_cli = _load_module("cfroom_cli", CFROOM_CLI_PATH)
export_2d = _load_module("export_cfroom_2d", EXPORT_2D_PATH)
blender_markers = _load_module("campfire_room_markers", BLENDER_ADDON_PATH)


# ---------------------------------------------------------------------------
# Synthetic asset builders (pure stdlib)
# ---------------------------------------------------------------------------


def _make_png(width: int, height: int) -> bytes:
    """Create a minimal valid PNG header + IHDR + IDAT + IEND (no Pillow)."""
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    idat = zlib.compress(b"\x00\x00\x00\x00\x00")
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr_data)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def _make_webp_vp8l(width: int, height: int) -> bytes:
    """Create a minimal valid WebP VP8L header with exact dimensions."""
    bits = ((height - 1) << 14) | (width - 1)
    vp8l_payload = b"\x2f" + struct.pack("<I", bits) + b"\x00\x00\x00"
    riff_size = 4 + 8 + len(vp8l_payload)
    return (
        b"RIFF"
        + struct.pack("<I", riff_size)
        + b"WEBP"
        + b"VP8L"
        + struct.pack("<I", len(vp8l_payload))
        + vp8l_payload
    )


def _pad4(data: bytes, fill: bytes = b"\x00") -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + fill * (4 - rem)


def _make_glb(gltf: dict[str, Any], bin_data: bytes = b"") -> bytes:
    json_bytes = _pad4(json.dumps(gltf).encode("utf-8"), b" ")
    bin_bytes = _pad4(bin_data, b"\x00")
    total_len = 12 + 8 + len(json_bytes) + (8 + len(bin_bytes) if bin_bytes else 0)
    out = bytearray()
    out += struct.pack("<III", 0x46546C67, 2, total_len)
    out += struct.pack("<II", len(json_bytes), 0x4E4F534A)
    out += json_bytes
    if bin_bytes:
        out += struct.pack("<II", len(bin_bytes), 0x004E4942)
        out += bin_bytes
    return bytes(out)


def _valid_manifest(renderer: str = "3d", scene_id: str = "test_room_01") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "scene_id": scene_id,
        "display_name": "Test Room",
        "renderer": renderer,
        "theme_tag": "fantasy",
        "max_occupants": 8,
        "spawns": [{"id": "Spawn_01", "position": [0, 0, 0], "rotation_y": 0}],
        "seats": [],
        "screens": [],
        "audio_zones": [],
    }


def _valid_3d_glb(
    *,
    triangles: int = 12,
    image_dims: list[tuple[int, int]] | None = None,
    use_webp: bool = False,
) -> bytes:
    bin_buf = bytearray()
    buffer_views: list[dict[str, Any]] = []
    images: list[dict[str, Any]] = []

    for w, h in image_dims or []:
        img_bytes = _make_webp_vp8l(w, h) if use_webp else _make_png(w, h)
        offset = len(bin_buf)
        bin_buf.extend(img_bytes)
        bin_buf.extend(b"\x00" * ((4 - len(img_bytes) % 4) % 4))
        buffer_views.append({"buffer": 0, "byteOffset": offset, "byteLength": len(img_bytes)})
        images.append(
            {
                "bufferView": len(buffer_views) - 1,
                "mimeType": "image/webp" if use_webp else "image/png",
            }
        )

    gltf: dict[str, Any] = {
        "asset": {"version": "2.0"},
        "nodes": [{"name": "RoomRoot"}],
        "accessors": [{"count": triangles * 3, "type": "SCALAR"}],
        "meshes": [{"primitives": [{"indices": 0, "mode": 4}]}],
        "materials": [{"name": "Mat_Default"}],
    }
    if bin_buf:
        gltf["buffers"] = [{"byteLength": len(bin_buf)}]
        gltf["bufferViews"] = buffer_views
        gltf["images"] = images
    return _make_glb(gltf, bytes(bin_buf))


def _write_zip(path: Path, entries: list[tuple[str, bytes, int | None]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data)
    return path


def _valid_tmj(
    *,
    tile_size: int = 16,
    width: int = 16,
    height: int = 12,
    image: str = "tileset.png",
) -> dict[str, Any]:
    return {
        "type": "map",
        "width": width,
        "height": height,
        "tilewidth": tile_size,
        "tileheight": tile_size,
        "orientation": "orthogonal",
        "layers": [
            {
                "name": "Ground",
                "type": "tilelayer",
                "width": width,
                "height": height,
                "data": [1] * (width * height),
            },
            {
                "name": "Props",
                "type": "tilelayer",
                "width": width,
                "height": height,
                "data": [0] * (width * height),
            },
            {"name": "Collisions", "type": "objectgroup", "objects": []},
            {"name": "Markers", "type": "objectgroup", "objects": []},
        ],
        "tilesets": [
            {
                "firstgid": 1,
                "name": "main",
                "image": image,
                "imagewidth": 64,
                "imageheight": 64,
                "tilewidth": tile_size,
                "tileheight": tile_size,
            }
        ],
    }


# ---------------------------------------------------------------------------
# 1. Happy paths & CLI subcommands
# ---------------------------------------------------------------------------


def test_pack_validate_inspect_sha384_3d(tmp_path: Path) -> None:
    src = tmp_path / "room3d"
    src.mkdir()
    (src / "manifest.json").write_text(json.dumps(_valid_manifest("3d")), encoding="utf-8")
    glb = _valid_3d_glb(triangles=250, image_dims=[(64, 64), (32, 32)], use_webp=True)
    (src / "room.glb").write_bytes(glb)
    (src / "preview.png").write_bytes(_make_png(128, 72))

    out = tmp_path / "test_room_01.cfroom"
    report = cfroom_cli.pack_cfroom(src, out)
    assert report.ok, report.errors
    assert out.is_file()
    assert report.sha384 == cfroom_cli.compute_sha384(out)
    assert len(report.glb_stats) == 1
    assert report.glb_stats[0].triangles == 250
    assert report.glb_stats[0].vram_bytes == (64 * 64 + 32 * 32) * 4

    # Re-packing same directory produces byte-identical SHA-384
    out2 = tmp_path / "test_room_01_b.cfroom"
    report2 = cfroom_cli.pack_cfroom(src, out2)
    assert report2.ok
    assert report2.sha384 == report.sha384

    # Subprocess CLI checks
    sha_proc = subprocess.run(
        [sys.executable, str(CFROOM_CLI_PATH), "sha384", str(out)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert sha_proc.stdout.strip() == report.sha384

    val_proc = subprocess.run(
        [sys.executable, str(CFROOM_CLI_PATH), "validate", "--json", str(out)],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(val_proc.stdout)
    assert payload["ok"] is True

    insp_proc = subprocess.run(
        [sys.executable, str(CFROOM_CLI_PATH), "inspect", str(out)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "room.glb" in insp_proc.stdout
    assert "VALID" in insp_proc.stdout


def test_pack_validate_2d(tmp_path: Path) -> None:
    src = tmp_path / "room2d"
    src.mkdir()
    manifest_json = json.dumps(_valid_manifest("2d", "tavern_2d"))
    (src / "manifest.json").write_text(manifest_json, encoding="utf-8")
    (src / "map.tmj").write_text(json.dumps(_valid_tmj(tile_size=16)), encoding="utf-8")
    (src / "tileset.png").write_bytes(_make_png(64, 64))

    out = tmp_path / "tavern_2d.cfroom"
    report = cfroom_cli.pack_cfroom(src, out)
    assert report.ok, report.errors
    assert len(report.tmj_stats) == 1
    assert report.tmj_stats[0].tile_size == 16
    assert report.tmj_stats[0].vram_bytes == 64 * 64 * 4


# ---------------------------------------------------------------------------
# 2. Archive security & path validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_path", "expected_substr"),
    [
        ("../escape.json", ".."),
        ("sub/../../escape.png", ".."),
        ("/leading/slash.png", "start with '/'"),
        ("dir\\backslash.png", "backslash"),
        ("bad\nname.png", "control"),
        ("bad\x7fname.png", "control"),
        ("C:/windows/file.png", "drive prefix"),
        ("foo:bar.png", "':'"),
        ("sub/stream:data.json", "':'"),
        ("evil.gd", "Disallowed file extension"),
        ("evil.gdshader", "Disallowed file extension"),
        ("evil.exe", "Disallowed file extension"),
        ("music.ogg", "Disallowed file extension"),
    ],
)
def test_archive_rejects_bad_paths_and_extensions(
    tmp_path: Path, bad_path: str, expected_substr: str
) -> None:
    zpath = _write_zip(
        tmp_path / "bad.cfroom",
        [
            ("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644),
            (bad_path, b"data", 0o100644),
        ],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any(expected_substr in err for err in report.errors), report.errors


def test_validate_entry_path_rejects_null_byte() -> None:
    norm, err = cfroom_cli.validate_entry_path("bad\x00name.png")
    assert norm is None
    assert err is not None and "null" in err.lower()


def test_archive_rejects_zip64_extra_field_and_eocd64(tmp_path: Path) -> None:
    # 1. ZIP64 extra field tag 0x0001 inside Central Directory / Local File Header
    z_extra = tmp_path / "zip64_extra.cfroom"
    with zipfile.ZipFile(z_extra, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("manifest.json")
        info.compress_type = zipfile.ZIP_DEFLATED
        info.extra = struct.pack("<HHQ", 0x0001, 8, 123)
        zf.writestr(info, json.dumps(_valid_manifest()).encode("utf-8"))
    report_extra = cfroom_cli.validate_cfroom(z_extra)
    assert not report_extra.ok
    assert any("0x0001" in err for err in report_extra.errors), report_extra.errors

    # 2. EOCD64 record (0x06064b50) + locator (0x07064b50) injected before standard EOCD
    z_base = _write_zip(
        tmp_path / "base.cfroom",
        [("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644)],
    )
    raw = bytearray(z_base.read_bytes())
    eocd_off = raw.rfind(b"PK\x05\x06")
    assert eocd_off >= 0
    eocd64_record = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1, 0, 0)
    eocd64_locator = struct.pack("<IIQI", 0x07064B50, 0, eocd_off, 1)
    z_eocd64 = tmp_path / "zip64_eocd.cfroom"
    z_eocd64.write_bytes(
        bytes(raw[:eocd_off]) + eocd64_record + eocd64_locator + bytes(raw[eocd_off:])
    )
    report_eocd64 = cfroom_cli.validate_cfroom(z_eocd64)
    assert not report_eocd64.ok
    assert any("0x06064b50" in err or "0x07064b50" in err for err in report_eocd64.errors), (
        report_eocd64.errors
    )


def test_archive_rejects_symlink(tmp_path: Path) -> None:
    zpath = _write_zip(
        tmp_path / "symlink.cfroom",
        [
            ("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644),
            ("link.png", b"/etc/passwd", 0o120777),
        ],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("symlink" in err.lower() for err in report.errors), report.errors


def test_archive_rejects_duplicate_normalized_paths(tmp_path: Path) -> None:
    zpath = _write_zip(
        tmp_path / "dup.cfroom",
        [
            ("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644),
            ("Tiles.png", _make_png(16, 16), 0o100644),
            ("tiles.png", _make_png(16, 16), 0o100644),
        ],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("duplicate" in err.lower() for err in report.errors), report.errors


def test_archive_rejects_too_many_entries(tmp_path: Path) -> None:
    entries = [("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644)]
    for i in range(64):
        entries.append((f"img_{i:02d}.png", _make_png(8, 8), 0o100644))
    zpath = _write_zip(tmp_path / "many.cfroom", entries)
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("exceeds cap of 64" in err for err in report.errors), report.errors


def test_archive_rejects_single_entry_over_32mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Lower cap via monkeypatch for fast deterministic testing
    monkeypatch.setattr(cfroom_cli, "MAX_SINGLE_ENTRY_BYTES", 1024)
    zpath = _write_zip(
        tmp_path / "big_entry.cfroom",
        [
            ("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644),
            ("notes.json", json.dumps({"pad": "x" * 2048}).encode("utf-8"), 0o100644),
        ],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("single-entry cap" in err for err in report.errors), report.errors


def test_archive_rejects_total_uncompressed_over_64mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cfroom_cli, "MAX_UNCOMPRESSED_BYTES", 2048)
    zpath = _write_zip(
        tmp_path / "big_total.cfroom",
        [
            ("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644),
            ("a.json", json.dumps({"pad": "a" * 1200}).encode("utf-8"), 0o100644),
            ("b.json", json.dumps({"pad": "b" * 1200}).encode("utf-8"), 0o100644),
        ],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("total uncompressed" in err.lower() for err in report.errors), report.errors


def test_archive_rejects_compressed_over_32mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cfroom_cli, "MAX_COMPRESSED_BYTES", 128)
    zpath = _write_zip(
        tmp_path / "big_zip.cfroom",
        [("manifest.json", json.dumps(_valid_manifest()).encode("utf-8"), 0o100644)],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("compressed size" in err.lower() for err in report.errors), report.errors


# ---------------------------------------------------------------------------
# 3. Manifest validation
# ---------------------------------------------------------------------------


def test_missing_manifest_rejected(tmp_path: Path) -> None:
    zpath = _write_zip(tmp_path / "nomanifest.cfroom", [("room.glb", _valid_3d_glb(), 0o100644)])
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok
    assert any("manifest.json" in err for err in report.errors)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda m: m.__setitem__("renderer", "vr"),
        lambda m: m.__setitem__("scene_id", "Bad-Upper"),
        lambda m: m.__setitem__("scene_id", "a" * 65),
        lambda m: m.__setitem__("scene_id", ""),
        lambda m: m.__setitem__("max_occupants", 1),
        lambda m: m.__setitem__("max_occupants", 17),
        lambda m: m.__setitem__("max_occupants", True),
        lambda m: m.__setitem__("spawns", [{"id": f"S_{i}"} for i in range(65)]),
        lambda m: m.__setitem__("seats", [{"id": f"S_{i}"} for i in range(65)]),
        lambda m: m.__setitem__("screens", [{"id": f"S_{i}"} for i in range(65)]),
        lambda m: m.__setitem__("audio_zones", [{"id": f"Z_{i}"} for i in range(65)]),
    ],
)
def test_manifest_caps_and_schema(tmp_path: Path, mutator: Any) -> None:
    manifest = _valid_manifest()
    mutator(manifest)
    zpath = _write_zip(
        tmp_path / "bad_manifest.cfroom",
        [("manifest.json", json.dumps(manifest).encode("utf-8"), 0o100644)],
    )
    report = cfroom_cli.validate_cfroom(zpath)
    assert not report.ok


# ---------------------------------------------------------------------------
# 4. GLB v2 validator
# ---------------------------------------------------------------------------


def test_glb_bad_magic_version_and_bounds() -> None:
    errs: list[str] = []
    cfroom_cli.validate_glb_bytes(struct.pack("<III", 0xDEADBEEF, 2, 12), "x.glb", errs, [])
    assert any("magic" in e.lower() for e in errs)

    errs = []
    cfroom_cli.validate_glb_bytes(struct.pack("<III", 0x46546C67, 1, 12), "x.glb", errs, [])
    assert any("version" in e.lower() for e in errs)

    errs = []
    # Header declares 40 bytes, chunk claims 100 bytes
    bad_chunk = struct.pack("<III", 0x46546C67, 2, 20) + struct.pack("<II", 100, 0x4E4F534A)
    cfroom_cli.validate_glb_bytes(bad_chunk, "x.glb", errs, [])
    assert any("bounds" in e.lower() for e in errs)


def test_glb_forbids_external_uris() -> None:
    glb_buf = _make_glb(
        {"asset": {"version": "2.0"}, "buffers": [{"byteLength": 16, "uri": "ext.bin"}]}
    )
    errs: list[str] = []
    cfroom_cli.validate_glb_bytes(glb_buf, "buf.glb", errs, [])
    assert any("buffer[0]" in e and "external URI" in e for e in errs)

    glb_img = _make_glb({"asset": {"version": "2.0"}, "images": [{"uri": "https://evil.example/a.png"}]})
    errs = []
    cfroom_cli.validate_glb_bytes(glb_img, "img.glb", errs, [])
    assert any("image[0]" in e and "external URI" in e for e in errs)


def test_glb_caps_nodes_meshes_materials_images_tris() -> None:
    errs: list[str] = []
    glb = _make_glb({"nodes": [{}] * 513})
    cfroom_cli.validate_glb_bytes(glb, "nodes.glb", errs, [])
    assert any("node count" in e for e in errs)

    errs = []
    glb = _make_glb({"meshes": [{"primitives": []}] * 257})
    cfroom_cli.validate_glb_bytes(glb, "meshes.glb", errs, [])
    assert any("mesh count" in e for e in errs)

    errs = []
    glb = _make_glb({"materials": [{}] * 33})
    cfroom_cli.validate_glb_bytes(glb, "mats.glb", errs, [])
    assert any("material count" in e for e in errs)

    errs = []
    glb = _make_glb({"images": [{}] * 33})
    cfroom_cli.validate_glb_bytes(glb, "imgs.glb", errs, [])
    assert any("image count" in e for e in errs)

    errs = []
    glb = _valid_3d_glb(triangles=75_001)
    cfroom_cli.validate_glb_bytes(glb, "tris.glb", errs, [])
    assert any("triangle count" in e for e in errs)

    # Triangle strip mode check
    errs = []
    glb_strip = _make_glb(
        {
            "accessors": [{"count": 75_003}],
            "meshes": [{"primitives": [{"indices": 0, "mode": 5}]}],
        }
    )
    cfroom_cli.validate_glb_bytes(glb_strip, "strip.glb", errs, [])
    assert any("triangle count" in e for e in errs)


def test_glb_image_dimension_and_vram_caps() -> None:
    errs: list[str] = []
    glb_big_dim = _valid_3d_glb(image_dims=[(2049, 64)])
    cfroom_cli.validate_glb_bytes(glb_big_dim, "bigdim.glb", errs, [])
    assert any("2049x64" in e for e in errs)

    # 5 images of 2048x2048 = 5 * 16 MiB = 80 MiB > 64 MiB cap
    errs = []
    glb_big_vram = _valid_3d_glb(image_dims=[(2048, 2048)] * 5)
    cfroom_cli.validate_glb_bytes(glb_big_vram, "vram.glb", errs, [])
    assert any("VRAM" in e and "64 MiB" in e for e in errs)


# ---------------------------------------------------------------------------
# 5. Tiled .tmj validator
# ---------------------------------------------------------------------------


def test_tmj_validation_caps_and_external_uris() -> None:
    png_ok = _make_png(64, 64)
    entries = {"tileset.png": png_ok}

    # Non-square tiles
    errs: list[str] = []
    bad = _valid_tmj(tile_size=16)
    bad["tileheight"] = 32
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any("must equal" in e for e in errs)

    # Unsupported tile size
    errs = []
    bad = _valid_tmj(tile_size=24)
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any("not allowed" in e for e in errs)

    # Width / height > 128
    errs = []
    bad = _valid_tmj(width=129, height=12)
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any("width" in e for e in errs)

    errs = []
    bad = _valid_tmj(width=12, height=129)
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any("height" in e for e in errs)

    # Layers > 16 (including nested group layers)
    errs = []
    bad = _valid_tmj()
    bad["layers"] = [{"type": "group", "layers": [{"type": "tilelayer"}] * 16}]
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any("layer count" in e for e in errs)

    # Tilesets > 8
    errs = []
    bad = _valid_tmj()
    bad["tilesets"] = [{"firstgid": i + 1, "name": f"ts{i}"} for i in range(9)]
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any("tileset count" in e for e in errs)

    # External .tsx forbidden
    errs = []
    bad = _valid_tmj()
    bad["tilesets"] = [{"firstgid": 1, "source": "external.tsx"}]
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any(".tsx" in e for e in errs)

    # Escaping image URI
    errs = []
    bad = _valid_tmj(image="../outside.png")
    cfroom_cli.validate_tmj_bytes(json.dumps(bad).encode(), "map.tmj", entries, errs, [])
    assert any(".." in e or "escapes" in e for e in errs)

    # Tileset image > 2048x2048
    errs = []
    bad = _valid_tmj(image="huge.png")
    cfroom_cli.validate_tmj_bytes(
        json.dumps(bad).encode(), "map.tmj", {"huge.png": _make_png(2049, 16)}, errs, []
    )
    assert any("2049x16" in e for e in errs)

    # Reject JPEG magic bytes disguised as .png or .webp tileset
    fake_jpeg = (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\xff\xc0\x00\x0b\x08\x00\x10\x00\x10\x01\xff\xd9"
    )
    errs = []
    bad = _valid_tmj(image="disguised.png")
    cfroom_cli.validate_tmj_bytes(
        json.dumps(bad).encode(), "map.tmj", {"disguised.png": fake_jpeg}, errs, []
    )
    assert any("PNG/WebP" in e for e in errs)

    errs = []
    bad = _valid_tmj(image="disguised.webp")
    cfroom_cli.validate_tmj_bytes(
        json.dumps(bad).encode(), "map.tmj", {"disguised.webp": fake_jpeg}, errs, []
    )
    assert any("PNG/WebP" in e for e in errs)

    # Reject WebP magic bytes inside .png tileset
    errs = []
    bad = _valid_tmj(image="mismatch.png")
    cfroom_cli.validate_tmj_bytes(
        json.dumps(bad).encode(), "map.tmj", {"mismatch.png": _make_webp_vp8l(32, 32)}, errs, []
    )
    assert any("PNG/WebP" in e for e in errs)

    # Total RGBA8 VRAM > 32 MiB (3 x 2048x2048 = 48 MiB)
    errs = []
    bad = _valid_tmj()
    bad["tilesets"] = [
        {"firstgid": 1, "image": "a.png"},
        {"firstgid": 2, "image": "b.png"},
        {"firstgid": 3, "image": "c.png"},
    ]
    big = _make_png(2048, 2048)
    cfroom_cli.validate_tmj_bytes(
        json.dumps(bad).encode(),
        "map.tmj",
        {"a.png": big, "b.png": big, "c.png": big},
        errs,
        [],
    )
    assert any("VRAM" in e and "32 MiB" in e for e in errs)


# ---------------------------------------------------------------------------
# 6. Starter templates + export_cfroom_2d.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("template_name", "tileset_name", "expected_tile_size"),
    [
        ("campfire_2d_template.tmj", "tileset_16px.png", 16),
        ("campfire_2d_32px_template.tmj", "tileset_32px.png", 32),
    ],
)
def test_tiled_templates_and_exporter(
    tmp_path: Path, template_name: str, tileset_name: str, expected_tile_size: int
) -> None:
    work = tmp_path / f"tpl_{expected_tile_size}"
    work.mkdir()
    tmj_src = TILED_DIR / template_name
    tmj_dst = work / template_name
    tmj_dst.write_text(tmj_src.read_text(encoding="utf-8"), encoding="utf-8")
    (work / tileset_name).write_bytes(_make_png(expected_tile_size * 4, expected_tile_size * 4))

    out_cfroom = tmp_path / f"room_{expected_tile_size}.cfroom"
    out_manifest = tmp_path / f"room_{expected_tile_size}.manifest.json"
    report, manifest = export_2d.export_cfroom_2d(
        tmj_dst,
        out_cfroom,
        scene_id=f"starter_{expected_tile_size}px",
        display_name=f"Starter {expected_tile_size}px Camp",
        manifest_out=out_manifest,
    )
    assert report.ok, report.errors
    assert out_cfroom.is_file()
    assert out_manifest.is_file()
    assert manifest["renderer"] == "2d"
    assert manifest["tile_size"] == expected_tile_size
    assert len(manifest["spawns"]) == 4
    assert len(manifest["seats"]) == 2
    assert len(manifest["audio_zones"]) == 1
    assert len(manifest["screens"]) == 1
    assert manifest["colliders"] == ["Firepit-col", "ScreenBoard-col"]
    assert manifest["audio"]["ambient_emitters"][0]["sfx_id"] == "campfire"

    # Re-validate via cfroom_cli
    recheck = cfroom_cli.validate_cfroom(out_cfroom)
    assert recheck.ok, recheck.errors
    assert recheck.tmj_stats[0].tile_size == expected_tile_size


def test_export_2d_rejects_external_tsx(tmp_path: Path) -> None:
    bad_tmj = tmp_path / "ext.tmj"
    bad = _valid_tmj()
    bad["tilesets"] = [{"firstgid": 1, "source": "external.tsx"}]
    bad_tmj.write_text(json.dumps(bad), encoding="utf-8")
    report, _ = export_2d.export_cfroom_2d(
        bad_tmj, tmp_path / "out.cfroom", scene_id="bad_ext_tsx"
    )
    assert not report.ok
    assert any(".tsx" in err for err in report.errors)


# ---------------------------------------------------------------------------
# 7. Blender addon (syntax, headless import, pure helpers)
# ---------------------------------------------------------------------------


def test_blender_addon_compiles_and_helpers() -> None:
    py_compile.compile(str(BLENDER_ADDON_PATH), doraise=True)
    assert blender_markers.bl_info["blender"] == (4, 0, 0)
    assert blender_markers.blender_to_godot_pos((1.0, 2.0, 3.0)) == [1.0, 3.0, -2.0]
    assert blender_markers.parse_ambient_sfx_id("Ambient_bridge_hum_01") == "bridge_hum"

    manifest = blender_markers.extract_manifest_from_nodes(
        [
            {"name": "Floor-col", "position": (0, 0, 0), "rotation_z": 0.0, "scale": (10, 10, 1)},
            {"name": "Spawn_01", "position": (0, -4, 0), "rotation_z": 0.0, "scale": (1, 1, 1)},
            {"name": "Spawn_02", "position": (0, 4, 0), "rotation_z": 3.1416, "scale": (1, 1, 1)},
            {
                "name": "Seat_log_01",
                "position": (2, 0, 0),
                "rotation_z": 1.5708,
                "scale": (1, 1, 1),
            },
            {
                "name": "AudioZone_hearth_01",
                "position": (0, 0, 0),
                "rotation_z": 0.0,
                "scale": (6, 6, 3),
            },
            {
                "name": "Screen_main",
                "position": (0, 5, 2),
                "rotation_z": 0.0,
                "scale": (1, 1, 1),
                "screen_size": (4.0, 2.25),
            },
            {
                "name": "Ambient_campfire_01",
                "position": (0, 0, 0.2),
                "rotation_z": 0.0,
                "scale": (1, 1, 1),
            },
        ],
        scene_id="My Cool Room!",
        display_name="My Cool Room",
        triangle_count=4200,
        bounds_min=(-5, -5, 0),
        bounds_max=(5, 5, 4),
    )
    errs: list[str] = []
    cfroom_cli.validate_manifest_data(manifest, errs, [])
    assert errs == []
    assert manifest["scene_id"] == "my_cool_room"
    assert manifest["renderer"] == "3d"
    assert manifest["max_occupants"] == 2
    assert manifest["colliders"] == ["Floor-col"]
    assert manifest["spawns"][0]["position"] == [0.0, 0.0, 4.0]
    assert manifest["audio"]["ambient_emitters"][0]["sfx_id"] == "campfire"
