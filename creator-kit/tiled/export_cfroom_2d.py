#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Convert a Tiled `.tmj` map and its PNG/WebP tilesets into a validated `.cfroom`.

Pure Python 3.12+ standard library utility; imports ``cfroom_cli`` from the
parent ``creator-kit/`` directory for strict archive, manifest, tileset, and
image validation.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import posixpath
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

_CREATOR_KIT_DIR = Path(__file__).resolve().parent.parent
if str(_CREATOR_KIT_DIR) not in sys.path:
    sys.path.insert(0, str(_CREATOR_KIT_DIR))

import cfroom_cli

MANIFEST_SCHEMA_VERSION = 1
DEFAULT_AMBIENT_MAX_DISTANCE_M = 7.5
DEFAULT_AMBIENT_UNIT_SIZE_M = 2.0
MAX_AMBIENT_EMITTERS = 4


def _object_props(obj: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    raw_props = obj.get("properties")
    if isinstance(raw_props, list):
        for prop in raw_props:
            if isinstance(prop, dict) and "name" in prop:
                result[str(prop["name"])] = prop.get("value")
    return result


def _parse_ambient_sfx_id(marker_name: str) -> str:
    parts = marker_name.split("_")
    if len(parts) >= 3:
        return "_".join(parts[1:-1])
    if len(parts) == 2:
        return parts[1]
    return "ambient"


def _iter_layers(layers: list[Any], cap: int = cfroom_cli.TILED_MAX_LAYERS) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    stack: list[Any] = [list(reversed(layers))]
    while stack:
        cur = stack.pop()
        if not isinstance(cur, list):
            continue
        while cur:
            layer = cur.pop()
            if not isinstance(layer, dict):
                continue
            flat.append(layer)
            if len(flat) > cap:
                raise ValueError(f"Tiled .tmj exceeds maximum layer count of {cap}.")
            sub = layer.get("layers")
            if isinstance(sub, list):
                stack.append(cur)
                stack.append(list(reversed(sub)))
                break
    return flat


def _collect_tileset_images(tmj: dict[str, Any], tmj_path: Path) -> list[tuple[str, Path]]:
    """Validate and resolve relative tileset image paths (forbids external .tsx / escapes)."""
    collected: list[tuple[str, Path]] = []
    seen: set[str] = set()
    tilesets = tmj.get("tilesets")
    if not isinstance(tilesets, list):
        raise TypeError("Tiled .tmj 'tilesets' must be a JSON array.")

    errors: list[str] = []
    for idx, ts in enumerate(tilesets):
        label = f"tileset[{idx}]"
        if not isinstance(ts, dict):
            raise TypeError(f"{label} must be a JSON object.")
        if ts.get("source") not in (None, ""):
            raise ValueError(
                f"{label}: External .tsx tileset 'source' is forbidden: {ts['source']!r}."
            )

        uris: list[str] = []
        img = ts.get("image")
        if img not in (None, ""):
            if not isinstance(img, str):
                raise ValueError(f"{label}: 'image' must be a string.")
            uris.append(img)

        tiles = ts.get("tiles")
        if isinstance(tiles, list):
            for tidx, tile in enumerate(tiles):
                if isinstance(tile, dict) and tile.get("image") not in (None, ""):
                    t_img = tile["image"]
                    if not isinstance(t_img, str):
                        raise ValueError(f"{label}.tiles[{tidx}]: 'image' must be a string.")
                    uris.append(t_img)

        for uri in uris:
            resolved = cfroom_cli._resolve_tmj_image_path("map.tmj", uri, errors, label)
            if resolved is None:
                continue
            if resolved in seen:
                continue
            parts = posixpath.normpath(resolved).split("/")
            raw_src = tmj_path.parent
            for comp in parts:
                raw_src = raw_src / comp
                if raw_src.is_symlink():
                    raise ValueError(f"{label}: Tileset image or parent directory must not be a symlink: {uri!r}.")
            src = raw_src.resolve()
            root_resolved = tmj_path.parent.resolve()
            try:
                src.relative_to(root_resolved)
            except ValueError as exc:
                raise ValueError(
                    f"{label}: Tileset image escapes map directory: {uri!r}."
                ) from exc
            if not src.is_file():
                raise ValueError(f"{label}: Tileset image not found: {src}")
            seen.add(resolved)
            collected.append((resolved, src))

    if errors:
        raise ValueError("; ".join(errors))
    return collected


def build_manifest_from_tmj(
    tmj: dict[str, Any],
    *,
    scene_id: str,
    display_name: str = "Custom 2D Room",
    theme_tag: str = "fantasy",
    default_track_id: str = "castle_gates",
    max_occupants: int | None = None,
) -> dict[str, Any]:
    """Extract a Campfire 2D ``manifest.json`` dict from a parsed Tiled ``.tmj``."""
    tw = tmj.get("tilewidth")
    th = tmj.get("tileheight")
    map_w = tmj.get("width")
    map_h = tmj.get("height")
    if not cfroom_cli._is_strict_int(tw) or tw != th or tw not in cfroom_cli.TILED_ALLOWED_TILE_SIZES:
        raise ValueError(f"Expected square tile size in {{16, 32}}, got {tw!r}x{th!r}.")
    if not cfroom_cli._is_strict_int(map_w) or not cfroom_cli._is_strict_int(map_h):
        raise ValueError(f"Map width/height must be integers, got {map_w!r}x{map_h!r}.")

    if not cfroom_cli.SCENE_ID_RE.fullmatch(default_track_id):
        raise ValueError(
            f"default_track_id must match ^[a-z0-9_]{{1,64}}$, got {default_track_id!r}."
        )
    ppm = float(tw)
    half_w_m = (map_w * tw) / (2.0 * ppm)
    half_h_m = (map_h * th) / (2.0 * ppm)

    def px_to_world(px: float, py: float) -> list[float]:
        return [round(px / ppm - half_w_m, 3), 0.0, round(py / ppm - half_h_m, 3)]

    spawns: list[dict[str, Any]] = []
    seats: list[dict[str, Any]] = []
    audio_zones: list[dict[str, Any]] = []
    screens: list[dict[str, Any]] = []
    ambient_emitters: list[dict[str, Any]] = []
    colliders: list[str] = []

    for layer in _iter_layers(tmj.get("layers", [])):
        if layer.get("type") != "objectgroup":
            continue
        layer_name = str(layer.get("name", ""))
        objects = layer.get("objects", [])
        if not isinstance(objects, list):
            continue

        for obj in objects:
            if not isinstance(obj, dict):
                continue
            name = str(obj.get("name", ""))
            ox = float(obj.get("x", 0.0))
            oy = float(obj.get("y", 0.0))
            ow = float(obj.get("width", 0.0))
            oh = float(obj.get("height", 0.0))
            props = _object_props(obj)
            rot_y = round(float(props.get("rotation_y", 0.0)), 4)
            if not all(math.isfinite(v) for v in (ox, oy, ow, oh, rot_y)):
                raise ValueError(f"Non-finite coordinate in Tiled object {name!r}.")

            if name.endswith("-col") or layer_name == "Collisions":
                if name:
                    colliders.append(name)
                if layer_name == "Collisions":
                    continue

            cx = ox + ow * 0.5
            cy = oy + oh * 0.5
            pos = px_to_world(cx, cy)

            if name.startswith("Spawn_"):
                spawns.append({"id": name, "position": pos, "rotation_y": rot_y})
            elif name.startswith("Seat_"):
                parts = name.split("_")
                fallback_type = parts[1] if len(parts) >= 3 else "generic"
                seat_type = str(props.get("seat_type", fallback_type))
                seats.append(
                    {
                        "id": name,
                        "seat_type": seat_type,
                        "position": pos,
                        "rotation_y": rot_y,
                    }
                )
            elif name.startswith("AudioZone_"):
                sw = round(max(ow / ppm, 1.0), 3)
                sd = round(max(oh / ppm, 1.0), 3)
                audio_zones.append(
                    {
                        "id": name,
                        "position": pos,
                        "size": [sw, 2.0, sd],
                        "radius": round(max(sw, sd) * 0.5, 3),
                        "acoustic_only": True,
                    }
                )
            elif name.startswith("Screen_"):
                sw = round(max(ow / ppm, 1.0), 3)
                sh = round(max(oh / ppm, 1.0), 3)
                screens.append(
                    {
                        "id": name,
                        "position": pos,
                        "rotation_y": rot_y,
                        "size": [sw, sh],
                    }
                )
            elif name.startswith("Ambient_"):
                ambient_emitters.append(
                    {
                        "id": name,
                        "sfx_id": _parse_ambient_sfx_id(name),
                        "position": pos,
                        "max_distance_m": DEFAULT_AMBIENT_MAX_DISTANCE_M,
                        "unit_size_m": DEFAULT_AMBIENT_UNIT_SIZE_M,
                        "bus": "AmbienceSFX",
                    }
                )

    spawns.sort(key=lambda item: item["id"])
    seats.sort(key=lambda item: item["id"])
    audio_zones.sort(key=lambda item: item["id"])
    screens.sort(key=lambda item: item["id"])
    ambient_emitters.sort(key=lambda item: item["id"])
    colliders = sorted(set(colliders))

    if max_occupants is None:
        inferred = len(spawns) if spawns else 16
        eff_max_occ = max(cfroom_cli.MIN_OCCUPANTS, min(inferred, cfroom_cli.MAX_OCCUPANTS))
    else:
        eff_max_occ = max_occupants

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "scene_id": scene_id,
        "display_name": display_name,
        "renderer": "2d",
        "theme_tag": theme_tag,
        "tile_size": tw,
        "pixels_per_meter": tw,
        "max_occupants": eff_max_occ,
        "bounds": {
            "min": [round(-half_w_m, 3), 0.0, round(-half_h_m, 3)],
            "max": [round(half_w_m, 3), 2.0, round(half_h_m, 3)],
            "size": [round(half_w_m * 2.0, 3), 2.0, round(half_h_m * 2.0, 3)],
        },
        "spawns": spawns,
        "seats": seats,
        "audio_zones": audio_zones,
        "screens": screens,
        "colliders": colliders,
        "audio": {
            "default_track_id": default_track_id,
            "music_bus": "Music",
            "ambience_bus": "AmbienceSFX",
            "default_music_volume_db": -16.0,
            "default_ambience_volume_db": -18.0,
            "toast_duck_db": -5.0,
            "crossfade_seconds": 1.5,
            "playlist": [
                {
                    "id": default_track_id,
                    "title": display_name,
                    "resource_path": f"res://assets/audio/music/{default_track_id}.ogg",
                    "loop": True,
                }
            ],
            "ambient_emitters": ambient_emitters[:MAX_AMBIENT_EMITTERS],
        },
    }


def export_cfroom_2d(
    tmj_path: str | Path,
    output_cfroom: str | Path,
    *,
    scene_id: str,
    display_name: str = "Custom 2D Room",
    theme_tag: str = "fantasy",
    default_track_id: str = "castle_gates",
    max_occupants: int | None = None,
    preview_path: str | Path | None = None,
    meta_path: str | Path | None = None,
    manifest_out: str | Path | None = None,
) -> tuple[cfroom_cli.ValidationReport, dict[str, Any]]:
    """Export a Tiled ``.tmj`` + tileset PNGs/WebPs into a validated ``.cfroom`` bundle."""
    tmj_file = Path(tmj_path)
    out_file = Path(output_cfroom)
    if not tmj_file.is_file():
        report = cfroom_cli.ValidationReport(path=str(out_file))
        report.errors.append(f"Tiled map not found: {tmj_file}")
        return report, {}

    try:
        with open(tmj_file, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Tiled map is not a regular file: {tmj_file}")
            raw_tmj_bytes = fh.read(cfroom_cli.MAX_SINGLE_ENTRY_BYTES + 1)
        if len(raw_tmj_bytes) > cfroom_cli.MAX_SINGLE_ENTRY_BYTES:
            raise ValueError(
                f"Tiled map exceeds maximum entry size of {cfroom_cli.MAX_SINGLE_ENTRY_BYTES} bytes."
            )
        tmj = cfroom_cli._strict_json_loads(raw_tmj_bytes.decode("utf-8"))
        if not isinstance(tmj, dict):
            raise TypeError("Tiled .tmj root must be a JSON object.")
        tileset_images = _collect_tileset_images(tmj, tmj_file)
        manifest = build_manifest_from_tmj(
            tmj,
            scene_id=scene_id,
            display_name=display_name,
            theme_tag=theme_tag,
            default_track_id=default_track_id,
            max_occupants=max_occupants,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, RecursionError) as exc:
        report = cfroom_cli.ValidationReport(path=str(out_file))
        report.errors.append(str(exc))
        return report, {}

    with tempfile.TemporaryDirectory(prefix="cfroom_2d_") as tmp:
        stage = Path(tmp)
        (stage / "manifest.json").write_text(
            json.dumps(manifest, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
        shutil.copyfile(tmj_file, stage / "map.tmj")

        for arc_rel, src_file in tileset_images:
            dst = stage / Path(*arc_rel.split("/"))
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst)

        if preview_path is not None:
            pv = Path(preview_path)
            if not pv.is_file():
                report = cfroom_cli.ValidationReport(path=str(out_file))
                report.errors.append(f"Preview image not found: {pv}")
                return report, manifest
            ext = pv.suffix.lower()
            if ext not in cfroom_cli.IMAGE_EXTENSIONS:
                report = cfroom_cli.ValidationReport(path=str(out_file))
                report.errors.append(
                    f"Preview image must be .png or .webp, got {ext!r}."
                )
                return report, manifest
            shutil.copyfile(pv, stage / f"preview{ext}")

        if meta_path is not None:
            mp = Path(meta_path)
            if not mp.is_file():
                report = cfroom_cli.ValidationReport(path=str(out_file))
                report.errors.append(f"meta.json not found: {mp}")
                return report, manifest
            shutil.copyfile(mp, stage / "meta.json")

        report = cfroom_cli.pack_cfroom(stage, out_file)

    if report.ok and manifest_out is not None:
        m_out = Path(manifest_out)
        m_out.parent.mkdir(parents=True, exist_ok=True)
        m_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return report, manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="export_cfroom_2d.py",
        description="Convert a Tiled .tmj + PNG/WebP tilesets into a validated .cfroom bundle.",
    )
    parser.add_argument("tmj", help="Input Tiled .tmj map file.")
    parser.add_argument("output", help="Output .cfroom file path.")
    parser.add_argument("--scene-id", required=True, help="Scene ID matching ^[a-z0-9_]{1,64}$.")
    parser.add_argument("--display-name", default="Custom 2D Room", help="Human-readable room name.")
    parser.add_argument("--theme-tag", default="fantasy", help="Theme tag (e.g. fantasy, scifi).")
    parser.add_argument("--default-track", default="castle_gates", help="Default music track ID.")
    parser.add_argument(
        "--max-occupants",
        type=int,
        default=None,
        help="Override max occupants (2..16). Defaults to spawn count clamped to 2..16.",
    )
    parser.add_argument("--preview", default=None, help="Optional preview .png/.webp image.")
    parser.add_argument("--meta", default=None, help="Optional meta.json (author/license credits).")
    parser.add_argument(
        "--manifest-out",
        default=None,
        help="Optional path to also write the generated manifest.json.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    report, _ = export_cfroom_2d(
        args.tmj,
        args.output,
        scene_id=args.scene_id,
        display_name=args.display_name,
        theme_tag=args.theme_tag,
        default_track_id=args.default_track,
        max_occupants=args.max_occupants,
        preview_path=args.preview,
        meta_path=args.meta,
        manifest_out=args.manifest_out,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(cfroom_cli._format_report_text(report, verbose=False))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
