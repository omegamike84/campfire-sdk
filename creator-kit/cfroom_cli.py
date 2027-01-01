#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Campfire `.cfroom` packager, validator, inspector, and SHA-384 utility.

Pure Python 3.12+ standard library implementation with exact validation parity
with Godot's ``CfroomValidator``:

- Data-only ZIP (max 32 MiB compressed, 64 MiB uncompressed, 64 entries,
  32 MiB max single entry).
- Rejects ``..``, leading ``/``, ``\\``, null/control chars, Windows drive
  prefixes, symlinks (``external_attr >> 16`` with ``S_IFLNK``), duplicate
  normalized paths (case-insensitive), encrypted entries, and any extension
  outside ``{.json, .glb, .tmj, .png, .webp}``.
- Validates ``manifest.json`` (``renderer`` in ``{"3d", "2d"}``, ``scene_id``
  matching ``^[a-z0-9_]{1,64}$``, ``max_occupants`` in ``2..16``, and
  ``spawns``/``seats``/``screens``/``audio_zones`` each ``<= 64``).
- GLB v2 binary parser (magic ``0x46546C67``, version ``2``, chunk bounds,
  forbids external ``uri`` on ``buffers``/``images``, caps ``nodes <= 512``,
  ``meshes <= 256``, ``materials <= 32``, ``images <= 32``,
  ``triangles <= 75,000``, image dims ``<= 2048x2048``, total RGBA8 VRAM
  ``<= 64 MiB``).
- Tiled ``.tmj`` validator (``tilewidth == tileheight`` in ``{16, 32}``,
  ``width <= 128``, ``height <= 128``, ``layers <= 16``, ``tilesets <= 8``,
  forbids external ``.tsx`` ``source`` and escaping image URIs, tileset image
  dims ``<= 2048x2048``, total RGBA8 VRAM ``<= 32 MiB``).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import posixpath
import re
import stat
import zlib
import struct
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Validation constants (exact parity with Godot CfroomValidator)
# ---------------------------------------------------------------------------

MIB = 1024 * 1024

MAX_COMPRESSED_BYTES = 32 * MIB
MAX_UNCOMPRESSED_BYTES = 64 * MIB
MAX_ENTRIES = 64
MAX_SINGLE_ENTRY_BYTES = 32 * MIB

ALLOWED_EXTENSIONS = frozenset({".json", ".glb", ".tmj", ".png", ".webp"})
ALLOWED_ZIP_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})

# ZIP / ZIP64 signatures and extra field tag
ZIP_LFH_SIG = b"PK\x03\x04"
ZIP_EOCD_SIG = b"PK\x05\x06"
ZIP64_EOCD_SIG = struct.pack("<I", 0x06064B50)  # b"PK\x06\x06"
ZIP64_LOCATOR_SIG = struct.pack("<I", 0x07064B50)  # b"PK\x06\x07"
ZIP64_EXTRA_TAG = 0x0001

SCENE_ID_RE = re.compile(r"\A[a-z0-9_]{1,64}\Z")
PLAYLIST_RESOURCE_PATH_RE = re.compile(r"\Ares://assets/audio/music/[a-z0-9_]{1,64}\.ogg\Z")
MAX_AUDIO_PLAYLIST_ITEMS = 64
MAX_ZIP_COMPRESSION_RATIO = 100
ZIP_RATIO_CHECK_MIN_BYTES = 64 * 1024
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")

def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {val!r} is forbidden")

def _strict_json_loads(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_json_constant)

VALID_RENDERERS = frozenset({"3d", "2d"})
MIN_OCCUPANTS = 2
MAX_OCCUPANTS = 16
MARKER_LIST_KEYS = ("spawns", "seats", "screens", "audio_zones")
MAX_MARKERS_PER_CATEGORY = 64
MAX_AMBIENT_EMITTERS_WARN = 4

# GLB v2 constants
GLB_MAGIC = 0x46546C67  # b"glTF" little-endian
GLB_VERSION = 2
GLB_CHUNK_JSON = 0x4E4F534A  # b"JSON"
GLB_CHUNK_BIN = 0x004E4942  # b"BIN\x00"

GLB_MAX_NODES = 512
GLB_MAX_DEPTH = 32
GLB_MAX_INSTANCED_NODES = 512
GLB_MAX_MESHES = 256
GLB_MAX_MATERIALS = 32
GLB_MAX_IMAGES = 32
GLB_MAX_TRIANGLES = 75_000
GLB_MAX_VRAM_BYTES = 64 * MIB

# Image limits
MAX_IMAGE_DIMENSION = 2048
IMAGE_EXTENSIONS = frozenset({".png", ".webp"})

# Tiled .tmj constants
TILED_ALLOWED_TILE_SIZES = frozenset({16, 32})
TILED_MAX_WIDTH = 128
TILED_MAX_HEIGHT = 128
TILED_MAX_LAYERS = 16
TILED_MAX_TILESETS = 8
TILED_MAX_VRAM_BYTES = 32 * MIB

# Deterministic ZIP timestamp for reproducible builds
FIXED_ZIP_DATE_TIME = (2026, 1, 1, 0, 0, 0)

# Ignored junk files when packing a directory
IGNORED_PACK_NAMES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})

# ---------------------------------------------------------------------------
# Report dataclasses
# ---------------------------------------------------------------------------


@dataclass
class GlbStats:
    path: str
    nodes: int = 0
    meshes: int = 0
    materials: int = 0
    images: int = 0
    triangles: int = 0
    vram_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "nodes": self.nodes,
            "meshes": self.meshes,
            "materials": self.materials,
            "images": self.images,
            "triangles": self.triangles,
            "vram_bytes": self.vram_bytes,
        }


@dataclass
class TmjStats:
    path: str
    tile_size: int = 0
    width: int = 0
    height: int = 0
    layers: int = 0
    tilesets: int = 0
    images: int = 0
    vram_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "tile_size": self.tile_size,
            "width": self.width,
            "height": self.height,
            "layers": self.layers,
            "tilesets": self.tilesets,
            "images": self.images,
            "vram_bytes": self.vram_bytes,
        }


@dataclass
class ValidationReport:
    path: str
    ok: bool = False
    sha384: str = ""
    compressed_bytes: int = 0
    uncompressed_bytes: int = 0
    entry_count: int = 0
    entries: list[str] = field(default_factory=list)
    manifest: dict[str, Any] | None = None
    glb_stats: list[GlbStats] = field(default_factory=list)
    tmj_stats: list[TmjStats] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "ok": self.ok,
            "sha384": self.sha384,
            "compressed_bytes": self.compressed_bytes,
            "uncompressed_bytes": self.uncompressed_bytes,
            "entry_count": self.entry_count,
            "entries": self.entries,
            "manifest": self.manifest,
            "glb_stats": [g.to_dict() for g in self.glb_stats],
            "tmj_stats": [t.to_dict() for t in self.tmj_stats],
            "errors": self.errors,
            "warnings": self.warnings,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def compute_sha384(path: str | Path) -> str:
    """Compute lowercase hex SHA-384 digest of a file using streaming reads."""
    digest = hashlib.sha384()
    with open(path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Image dimension parsers (pure stdlib: PNG, WebP, JPEG)
# ---------------------------------------------------------------------------


def parse_png_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    chunk_len = struct.unpack(">I", data[8:12])[0]
    chunk_type = data[12:16]
    if chunk_type != b"IHDR" or chunk_len < 13:
        return None
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        return None
    return width, height


def parse_webp_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 25 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    chunk_type = data[12:16]
    if chunk_type == b"VP8X":
        if len(data) < 30:
            return None
        width = int.from_bytes(data[24:27], "little") + 1
        height = int.from_bytes(data[27:30], "little") + 1
        return (width, height) if width > 0 and height > 0 else None
    if chunk_type == b"VP8L":
        if data[20] != 0x2F:
            return None
        bits = struct.unpack("<I", data[21:25])[0]
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return (width, height) if width > 0 and height > 0 else None
    if chunk_type == b"VP8 ":
        if len(data) < 30 or data[23:26] != b"\x9d\x01\x2a":
            return None
        raw_w, raw_h = struct.unpack("<HH", data[26:30])
        width = raw_w & 0x3FFF
        height = raw_h & 0x3FFF
        return (width, height) if width > 0 and height > 0 else None
    return None


def parse_jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    idx = 2
    size = len(data)
    sof_markers = {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
    while idx < size:
        while idx < size and data[idx] != 0xFF:
            idx += 1
        while idx < size and data[idx] == 0xFF:
            idx += 1
        if idx >= size:
            break
        marker = data[idx]
        idx += 1
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            continue
        if idx + 2 > size:
            break
        seg_len = struct.unpack(">H", data[idx : idx + 2])[0]
        if seg_len < 2 or idx + seg_len > size:
            break
        if marker in sof_markers:
            if seg_len < 7:
                return None
            height, width = struct.unpack(">HH", data[idx + 3 : idx + 7])
            return (width, height) if width > 0 and height > 0 else None
        idx += seg_len
    return None


def parse_image_dimensions(
    data: bytes, mime_type: str | None = None
) -> tuple[int, int] | None:
    """Detect image format and return ``(width, height)`` or ``None``."""
    if mime_type == "image/png" or data.startswith(b"\x89PNG\r\n\x1a\n"):
        return parse_png_dimensions(data)
    if mime_type == "image/webp" or (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
        return parse_webp_dimensions(data)
    if mime_type == "image/jpeg" or data.startswith(b"\xff\xd8"):
        return parse_jpeg_dimensions(data)
    return None


# ---------------------------------------------------------------------------
# Path validation
# ---------------------------------------------------------------------------


def validate_entry_path(raw_name: str) -> tuple[str | None, str | None]:
    """Validate and normalize a ZIP entry path.

    Returns ``(normalized_path, error_message)``.
    """
    if not raw_name:
        return None, "Empty archive entry path."
    if "\x00" in raw_name or _has_control_chars(raw_name):
        return None, f"Entry path contains null or control characters: {raw_name!r}"
    if "\\" in raw_name:
        return None, f"Entry path contains forbidden backslash: {raw_name!r}"
    if raw_name.startswith("/"):
        return None, f"Entry path must not start with '/': {raw_name!r}"
    if WINDOWS_DRIVE_RE.match(raw_name):
        return None, f"Entry path must not contain a drive prefix: {raw_name!r}"
    if ":" in raw_name:
        return None, f"Entry path must not contain ':': {raw_name!r}"

    parts = raw_name.split("/")
    for part in parts:
        if part == "..":
            return None, f"Entry path contains forbidden '..' traversal: {raw_name!r}"

    norm = posixpath.normpath(raw_name)
    if norm in ("", ".", "..") or norm.startswith(("../", "/")):
        return None, f"Entry path resolves outside archive root: {raw_name!r}"

    if raw_name.endswith("/"):
        return norm + "/", None

    ext = posixpath.splitext(norm)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return None, (
            f"Disallowed file extension {ext!r} in entry {norm!r}; "
            f"allowed: {sorted(ALLOWED_EXTENSIONS)}"
        )
    return norm, None


def _is_symlink_info(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(unix_mode)


# ---------------------------------------------------------------------------
# Manifest validator
# ---------------------------------------------------------------------------


def validate_manifest_data(
    manifest: Any, errors: list[str], warnings: list[str]
) -> dict[str, Any] | None:
    if not isinstance(manifest, dict):
        errors.append("manifest.json must be a JSON object.")
        return None

    renderer = manifest.get("renderer")
    if renderer not in VALID_RENDERERS:
        errors.append(
            f"manifest.json 'renderer' must be one of {sorted(VALID_RENDERERS)}, got {renderer!r}."
        )

    scene_id = manifest.get("scene_id")
    if not isinstance(scene_id, str) or not SCENE_ID_RE.fullmatch(scene_id):
        errors.append(
            f"manifest.json 'scene_id' must match ^[a-z0-9_]{{1,64}}$, got {scene_id!r}."
        )

    max_occ = manifest.get("max_occupants")
    if not _is_strict_int(max_occ) or not (MIN_OCCUPANTS <= max_occ <= MAX_OCCUPANTS):
        errors.append(
            f"manifest.json 'max_occupants' must be an integer in "
            f"{MIN_OCCUPANTS}..{MAX_OCCUPANTS}, got {max_occ!r}."
        )

    for key in MARKER_LIST_KEYS:
        value = manifest.get(key)
        if value is None:
            errors.append(f"manifest.json missing required list key {key!r}.")
            continue
        if not isinstance(value, list):
            errors.append(f"manifest.json {key!r} must be a JSON array.")
            continue
        if len(value) > MAX_MARKERS_PER_CATEGORY:
            errors.append(
                f"manifest.json {key!r} has {len(value)} entries, "
                f"exceeding cap of {MAX_MARKERS_PER_CATEGORY}."
            )

    if renderer == "2d" and "tile_size" in manifest:
        ts = manifest.get("tile_size")
        if not _is_strict_int(ts) or ts not in TILED_ALLOWED_TILE_SIZES:
            errors.append(
                f"manifest.json 'tile_size' for 2d rooms must be one of "
                f"{sorted(TILED_ALLOWED_TILE_SIZES)}, got {ts!r}."
            )

    audio = manifest.get("audio")
    if isinstance(audio, dict):
        default_track = audio.get("default_track_id")
        if default_track not in (None, "") and (
            not isinstance(default_track, str) or not SCENE_ID_RE.fullmatch(default_track)
        ):
            errors.append(
                f"manifest.json audio.default_track_id must match ^[a-z0-9_]{{1,64}}$, got {default_track!r}."
            )
        playlist = audio.get("playlist")
        if playlist is not None:
            if not isinstance(playlist, list):
                errors.append("manifest.json audio.playlist must be a JSON array.")
            elif len(playlist) > MAX_AUDIO_PLAYLIST_ITEMS:
                errors.append(
                    f"manifest.json audio.playlist has {len(playlist)} entries, "
                    f"exceeding cap of {MAX_AUDIO_PLAYLIST_ITEMS}."
                )
            else:
                for idx, entry in enumerate(playlist):
                    if not isinstance(entry, dict):
                        errors.append(f"manifest.json audio.playlist[{idx}] must be an object.")
                        continue
                    rpath = entry.get("resource_path")
                    if rpath not in (None, "") and (
                        not isinstance(rpath, str) or not PLAYLIST_RESOURCE_PATH_RE.fullmatch(rpath)
                    ):
                        errors.append(
                            f"manifest.json audio.playlist[{idx}].resource_path is disallowed: {rpath!r}."
                        )
        emitters = audio.get("ambient_emitters")
        if isinstance(emitters, list) and len(emitters) > MAX_AMBIENT_EMITTERS_WARN:
            warnings.append(
                f"manifest.json audio.ambient_emitters has {len(emitters)} entries; "
                f"recommended cap is {MAX_AMBIENT_EMITTERS_WARN}."
            )

    return manifest


# ---------------------------------------------------------------------------
# GLB v2 binary validator
# ---------------------------------------------------------------------------


def _count_primitive_triangles(
    primitive: dict[str, Any], accessors: list[Any], path: str, errors: list[str]
) -> int:
    mode = primitive.get("mode", 4)
    if not _is_strict_int(mode):
        errors.append(f"{path}: GLB mesh primitive has non-integer mode {mode!r}.")
        return 0

    if "indices" in primitive:
        idx = primitive["indices"]
        if not _is_strict_int(idx) or not (0 <= idx < len(accessors)):
            errors.append(f"{path}: GLB primitive indices accessor out of bounds: {idx!r}.")
            return 0
        acc = accessors[idx]
        count = acc.get("count", 0) if isinstance(acc, dict) else 0
    else:
        attrs = primitive.get("attributes")
        if not isinstance(attrs, dict) or "POSITION" not in attrs:
            return 0
        pos_idx = attrs["POSITION"]
        if not _is_strict_int(pos_idx) or not (0 <= pos_idx < len(accessors)):
            errors.append(f"{path}: GLB primitive POSITION accessor out of bounds: {pos_idx!r}.")
            return 0
        acc = accessors[pos_idx]
        count = acc.get("count", 0) if isinstance(acc, dict) else 0

    if not _is_strict_int(count) or count < 0:
        errors.append(f"{path}: GLB accessor has invalid count {count!r}.")
        return 0

    if mode == 4:  # TRIANGLES
        return count // 3
    if mode in (5, 6):  # TRIANGLE_STRIP, TRIANGLE_FAN
        return max(0, count - 2)
    return 0


def _validate_glb_scene_graph(
    gltf: dict[str, Any],
    nodes: list[Any],
    mesh_tris: list[int],
    path: str,
    errors: list[str],
) -> tuple[int, int]:
    """Enforce strict GLTF 2.0 single-parent tree DAG topology & instanced budgets.

    Returns ``(instanced_node_count, instanced_triangle_count)``.
    """
    node_count = len(nodes)
    mesh_count = len(mesh_tris)
    children_map: list[list[int]] = [[] for _ in range(node_count)]
    node_mesh_idx: list[int | None] = [None] * node_count
    parent_of: dict[int, int] = {}
    topology_ok = True

    for parent_idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            errors.append(f"{path}: GLB node[{parent_idx}] must be an object.")
            topology_ok = False
            continue
        if "mesh" in node and node["mesh"] is not None:
            m_idx = node["mesh"]
            if not _is_strict_int(m_idx) or not (0 <= m_idx < mesh_count):
                errors.append(
                    f"{path}: GLB node[{parent_idx}] mesh index out of bounds: {m_idx!r}."
                )
            else:
                node_mesh_idx[parent_idx] = m_idx

        raw_children = node.get("children", [])
        if raw_children is None:
            continue
        if not isinstance(raw_children, list):
            errors.append(f"{path}: GLB node[{parent_idx}] 'children' must be an array.")
            topology_ok = False
            continue
        for child_idx in raw_children:
            if not _is_strict_int(child_idx) or not (0 <= child_idx < node_count):
                errors.append(
                    f"{path}: GLB node[{parent_idx}] child index out of bounds: {child_idx!r}."
                )
                topology_ok = False
                continue
            if child_idx == parent_idx:
                errors.append(
                    f"{path}: GLB node graph contains self-cycle at node[{parent_idx}]."
                )
                topology_ok = False
                continue
            if child_idx in parent_of:
                errors.append(
                    f"{path}: GLB node[{child_idx}] has multiple parents / shared child "
                    f"(parents {parent_of[child_idx]} and {parent_idx}); "
                    "strict single-parent tree topology required."
                )
                topology_ok = False
                continue
            parent_of[child_idx] = parent_idx
            children_map[parent_idx].append(child_idx)

    scenes_raw = gltf.get("scenes", [])
    scene_roots: list[int] = []
    if scenes_raw is None:
        scenes_raw = []
    if not isinstance(scenes_raw, list):
        errors.append(f"{path}: GLB 'scenes' must be an array.")
        scenes_raw = []
        topology_ok = False
    seen_roots: set[int] = set()
    for s_idx, scene in enumerate(scenes_raw):
        if not isinstance(scene, dict):
            errors.append(f"{path}: GLB scene[{s_idx}] must be an object.")
            topology_ok = False
            continue
        s_nodes = scene.get("nodes", [])
        if s_nodes is None:
            continue
        if not isinstance(s_nodes, list):
            errors.append(f"{path}: GLB scene[{s_idx}] 'nodes' must be an array.")
            topology_ok = False
            continue
        for r_idx in s_nodes:
            if not _is_strict_int(r_idx) or not (0 <= r_idx < node_count):
                errors.append(
                    f"{path}: GLB scene[{s_idx}] node index out of bounds: {r_idx!r}."
                )
                topology_ok = False
                continue
            if r_idx in seen_roots:
                errors.append(
                    f"{path}: GLB node[{r_idx}] is referenced multiple times as a scene root; "
                    "strict single-parent tree topology required."
                )
                topology_ok = False
                continue
            if r_idx in parent_of:
                errors.append(
                    f"{path}: GLB scene[{s_idx}] root node[{r_idx}] already has parent "
                    f"node[{parent_of[r_idx]}]; strict single-parent tree topology required."
                )
                topology_ok = False
                continue
            seen_roots.add(r_idx)
            scene_roots.append(r_idx)

    # Iterative 3-color DFS for cycle & max-depth checks across all nodes
    # (0 = unvisited, 1 = visiting, 2 = visited).
    # Order roots first so reverse-indexed chains cannot mask true depth.
    has_parent = {kid for kids in children_map for kid in kids}
    unrooted = [i for i in range(node_count) if i not in seen_roots and i not in has_parent]
    remaining = [i for i in range(node_count) if i not in seen_roots and i in has_parent]
    color = [0] * node_count
    cycle_reported = False
    depth_reported = False
    traversal_order = list(scene_roots) + unrooted + remaining
    for start in traversal_order:
        if color[start] != 0:
            continue
        # Stack items: (node_idx, depth, next_child_pos)
        stack: list[list[int]] = [[start, 1, 0]]
        color[start] = 1
        while stack:
            frame = stack[-1]
            cur, depth, c_pos = frame
            if depth > GLB_MAX_DEPTH:
                if not depth_reported:
                    errors.append(
                        f"{path}: GLB node graph depth exceeds cap of {GLB_MAX_DEPTH}."
                    )
                    depth_reported = True
                topology_ok = False
                color[cur] = 2
                stack.pop()
                continue
            kids = children_map[cur]
            if c_pos >= len(kids):
                color[cur] = 2
                stack.pop()
                continue
            frame[2] = c_pos + 1
            nxt = kids[c_pos]
            if color[nxt] == 1:
                if not cycle_reported:
                    errors.append(
                        f"{path}: GLB node graph contains cycle involving node[{nxt}]."
                    )
                    cycle_reported = True
                topology_ok = False
            elif color[nxt] == 0:
                color[nxt] = 1
                stack.append([nxt, depth + 1, 0])

    # Recursive-equivalent iterative instanced node & triangle summation from scenes[*].nodes
    instanced_nodes = 0
    instanced_tris = 0
    if scene_roots and topology_ok:
        walk_stack: list[tuple[int, int]] = [(r, 1) for r in reversed(scene_roots)]
        while walk_stack:
            cur, depth = walk_stack.pop()
            instanced_nodes += 1
            if instanced_nodes > GLB_MAX_INSTANCED_NODES:
                errors.append(
                    f"{path}: GLB total instanced node count exceeds cap of "
                    f"{GLB_MAX_INSTANCED_NODES}."
                )
                break
            if depth > GLB_MAX_DEPTH:
                if not depth_reported:
                    errors.append(
                        f"{path}: GLB node graph depth exceeds cap of {GLB_MAX_DEPTH}."
                    )
                    depth_reported = True
                break
            m_idx = node_mesh_idx[cur]
            if m_idx is not None:
                instanced_tris += mesh_tris[m_idx]
            for kid in reversed(children_map[cur]):
                walk_stack.append((kid, depth + 1))
    elif not scene_roots:
        # Fallback for minimal GLBs omitting scenes or with an empty scenes array:
        # sum mesh triangles across flat node_mesh_idx entries so instanced mesh refs
        # still count toward the triangle budget.
        instanced_nodes = node_count
        for m_idx in node_mesh_idx:
            if m_idx is not None:
                instanced_tris += mesh_tris[m_idx]

    return instanced_nodes, instanced_tris


def validate_glb_bytes(
    data: bytes, path: str, errors: list[str], warnings: list[str]
) -> GlbStats:
    """Validate a binary glTF 2.0 (``.glb``) asset against Campfire safety caps."""
    stats = GlbStats(path=path)

    if len(data) < 12:
        errors.append(f"{path}: GLB file too small ({len(data)} bytes < 12).")
        return stats

    magic, version, declared_length = struct.unpack("<III", data[:12])
    if magic != GLB_MAGIC:
        errors.append(f"{path}: Invalid GLB magic 0x{magic:08X} (expected 0x{GLB_MAGIC:08X}).")
        return stats
    if version != GLB_VERSION:
        errors.append(f"{path}: Unsupported GLB version {version} (expected {GLB_VERSION}).")
        return stats
    if declared_length != len(data) or declared_length < 12:
        errors.append(
            f"{path}: GLB header length mismatch "
            f"(header={declared_length}, actual={len(data)})."
        )
        return stats

    # Parse chunks
    offset = 12
    json_chunk: bytes | None = None
    bin_chunk: bytes = b""
    seen_bin = False
    chunk_index = 0

    while offset < declared_length:
        if offset + 8 > declared_length:
            errors.append(f"{path}: Truncated GLB chunk header at offset {offset}.")
            return stats
        chunk_len, chunk_type = struct.unpack("<II", data[offset : offset + 8])
        offset += 8
        if chunk_len % 4 != 0:
            errors.append(
                f"{path}: GLB chunk {chunk_index} length {chunk_len} is not 4-byte aligned."
            )
            return stats
        if offset + chunk_len > declared_length:
            errors.append(
                f"{path}: GLB chunk {chunk_index} exceeds file bounds "
                f"({offset + chunk_len} > {declared_length})."
            )
            return stats
        payload = data[offset : offset + chunk_len]
        offset += chunk_len

        if chunk_index == 0:
            if chunk_type != GLB_CHUNK_JSON:
                errors.append(
                    f"{path}: First GLB chunk must be JSON (0x{GLB_CHUNK_JSON:08X}), "
                    f"got 0x{chunk_type:08X}."
                )
                return stats
            json_chunk = payload
        elif chunk_type == GLB_CHUNK_BIN:
            if seen_bin:
                errors.append(f"{path}: GLB contains duplicate BIN chunk.")
                return stats
            seen_bin = True
            bin_chunk = payload
        elif chunk_type == GLB_CHUNK_JSON:
            errors.append(f"{path}: GLB contains duplicate JSON chunk.")
            return stats
        else:
            warnings.append(f"{path}: Ignoring unknown GLB chunk type 0x{chunk_type:08X}.")
        chunk_index += 1

    if json_chunk is None:
        errors.append(f"{path}: GLB missing required JSON chunk.")
        return stats

    try:
        gltf = _strict_json_loads(json_chunk.rstrip(b"\x00 ").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        errors.append(f"{path}: Invalid GLB JSON chunk: {exc}")
        return stats

    if not isinstance(gltf, dict):
        errors.append(f"{path}: GLB JSON root must be an object.")
        return stats

    # Forbid external URIs on buffers
    buffers = gltf.get("buffers", [])
    if not isinstance(buffers, list):
        errors.append(f"{path}: GLB 'buffers' must be an array.")
        buffers = []
    for idx, buf in enumerate(buffers):
        if isinstance(buf, dict) and buf.get("uri") not in (None, ""):
            errors.append(
                f"{path}: GLB buffer[{idx}] has forbidden external URI {buf['uri']!r}."
            )

    # Element count caps
    nodes = gltf.get("nodes", [])
    meshes = gltf.get("meshes", [])
    materials = gltf.get("materials", [])
    images = gltf.get("images", [])
    accessors = gltf.get("accessors", [])
    buffer_views = gltf.get("bufferViews", [])

    for name, value in (
        ("nodes", nodes),
        ("meshes", meshes),
        ("materials", materials),
        ("images", images),
        ("accessors", accessors),
        ("bufferViews", buffer_views),
    ):
        if not isinstance(value, list):
            errors.append(f"{path}: GLB '{name}' must be an array.")
            return stats

    stats.nodes = len(nodes)
    stats.meshes = len(meshes)
    stats.materials = len(materials)
    stats.images = len(images)

    if stats.nodes > GLB_MAX_NODES:
        errors.append(f"{path}: GLB node count {stats.nodes} exceeds cap of {GLB_MAX_NODES}.")
    if stats.meshes > GLB_MAX_MESHES:
        errors.append(f"{path}: GLB mesh count {stats.meshes} exceeds cap of {GLB_MAX_MESHES}.")
    if stats.materials > GLB_MAX_MATERIALS:
        errors.append(
            f"{path}: GLB material count {stats.materials} exceeds cap of {GLB_MAX_MATERIALS}."
        )
    if stats.images > GLB_MAX_IMAGES:
        errors.append(f"{path}: GLB image count {stats.images} exceeds cap of {GLB_MAX_IMAGES}.")

    # Triangle count (static mesh totals + strict scene-graph DAG & instanced budget)
    mesh_tris: list[int] = []
    for mesh in meshes:
        m_tris = 0
        if isinstance(mesh, dict):
            prims = mesh.get("primitives", [])
            if isinstance(prims, list):
                for prim in prims:
                    if isinstance(prim, dict):
                        m_tris += _count_primitive_triangles(prim, accessors, path, errors)
        mesh_tris.append(m_tris)
    static_tris = sum(mesh_tris)
    _instanced_nodes, instanced_tris = _validate_glb_scene_graph(
        gltf, nodes, mesh_tris, path, errors
    )
    total_tris = max(static_tris, instanced_tris)
    stats.triangles = total_tris
    if total_tris > GLB_MAX_TRIANGLES:
        errors.append(
            f"{path}: GLB triangle count {total_tris} exceeds cap of {GLB_MAX_TRIANGLES}."
        )

    # Images: forbid external URIs, check dimensions & total RGBA8 VRAM
    total_vram = 0
    for idx, img in enumerate(images):
        if not isinstance(img, dict):
            errors.append(f"{path}: GLB image[{idx}] must be an object.")
            continue
        if img.get("uri") not in (None, ""):
            errors.append(
                f"{path}: GLB image[{idx}] has forbidden external URI {img['uri']!r}."
            )
            continue
        bv_idx = img.get("bufferView")
        if bv_idx is None:
            errors.append(f"{path}: GLB image[{idx}] missing bufferView.")
            continue
        if not _is_strict_int(bv_idx) or not (0 <= bv_idx < len(buffer_views)):
            errors.append(f"{path}: GLB image[{idx}] bufferView out of bounds: {bv_idx!r}.")
            continue
        bv = buffer_views[bv_idx]
        if not isinstance(bv, dict):
            errors.append(f"{path}: GLB bufferView[{bv_idx}] must be an object.")
            continue
        bv_offset = bv.get("byteOffset", 0)
        bv_len = bv.get("byteLength", -1)
        if not _is_strict_int(bv_offset) or not _is_strict_int(bv_len):
            errors.append(f"{path}: GLB bufferView[{bv_idx}] has invalid offset/length.")
            continue
        if bv_offset < 0 or bv_len <= 0 or bv_offset + bv_len > len(bin_chunk):
            errors.append(
                f"{path}: GLB image[{idx}] bufferView[{bv_idx}] exceeds BIN chunk bounds "
                f"({bv_offset}+{bv_len} > {len(bin_chunk)})."
            )
            continue
        img_bytes = bin_chunk[bv_offset : bv_offset + bv_len]
        dims = parse_image_dimensions(img_bytes, img.get("mimeType"))
        if dims is None:
            errors.append(
                f"{path}: GLB image[{idx}] has corrupt or unsupported image header "
                f"(mimeType={img.get('mimeType')!r})."
            )
            continue
        w, h = dims
        if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
            errors.append(
                f"{path}: GLB image[{idx}] dimensions {w}x{h} exceed "
                f"{MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}."
            )
        total_vram += w * h * 4

    stats.vram_bytes = total_vram
    if total_vram > GLB_MAX_VRAM_BYTES:
        errors.append(
            f"{path}: GLB total RGBA8 VRAM {total_vram} bytes exceeds "
            f"cap of {GLB_MAX_VRAM_BYTES} bytes (64 MiB)."
        )

    return stats


# ---------------------------------------------------------------------------
# Tiled .tmj validator
# ---------------------------------------------------------------------------


def _count_tmj_layers(layers: list[Any], cap: int = TILED_MAX_LAYERS) -> int:
    count = 0
    stack: list[Any] = [layers]
    while stack:
        cur = stack.pop()
        if not isinstance(cur, list):
            continue
        for layer in cur:
            count += 1
            if count > cap:
                return count
            if isinstance(layer, dict):
                sublayers = layer.get("layers")
                if isinstance(sublayers, list):
                    stack.append(sublayers)
    return count


def _resolve_tmj_image_path(
    tmj_path: str, raw_image_uri: str, errors: list[str], label: str
) -> str | None:
    if "\x00" in raw_image_uri or _has_control_chars(raw_image_uri):
        errors.append(f"{label}: Image URI contains null/control chars: {raw_image_uri!r}.")
        return None
    if "\\" in raw_image_uri:
        errors.append(f"{label}: Image URI contains forbidden backslash: {raw_image_uri!r}.")
        return None
    if raw_image_uri.startswith("/"):
        errors.append(f"{label}: Image URI must not be absolute: {raw_image_uri!r}.")
        return None
    if ":" in raw_image_uri or WINDOWS_DRIVE_RE.match(raw_image_uri) or URI_SCHEME_RE.match(raw_image_uri):
        errors.append(f"{label}: Image URI must not use external scheme/drive/colon: {raw_image_uri!r}.")
        return None

    base_dir = posixpath.dirname(tmj_path)
    joined = f"{base_dir}/{raw_image_uri}" if base_dir else raw_image_uri
    parts = joined.split("/")
    # Reject any raw '..' escaping above archive root
    norm = posixpath.normpath(joined)
    if norm in ("", ".", "..") or norm.startswith(("../", "/")):
        errors.append(f"{label}: Image URI escapes archive root: {raw_image_uri!r}.")
        return None
    if any(p == ".." for p in raw_image_uri.split("/")) and len(parts) > 0:
        # Even relative backtracking that stays inside could be confusing; reject '..' outright
        errors.append(f"{label}: Image URI contains forbidden '..': {raw_image_uri!r}.")
        return None

    ext = posixpath.splitext(norm)[1].lower()
    if ext not in IMAGE_EXTENSIONS:
        errors.append(
            f"{label}: Tileset image {norm!r} has disallowed extension {ext!r} "
            f"(allowed: {sorted(IMAGE_EXTENSIONS)})."
        )
        return None
    return norm


def validate_tmj_bytes(
    data: bytes,
    path: str,
    entries: dict[str, bytes],
    errors: list[str],
    warnings: list[str],
) -> TmjStats:
    """Validate a Tiled JSON map (``.tmj``) and its referenced tileset images."""
    stats = TmjStats(path=path)

    try:
        tmj = _strict_json_loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        errors.append(f"{path}: Invalid Tiled .tmj JSON: {exc}")
        return stats

    if not isinstance(tmj, dict):
        errors.append(f"{path}: Tiled .tmj root must be a JSON object.")
        return stats

    tw = tmj.get("tilewidth")
    th = tmj.get("tileheight")
    if not _is_strict_int(tw) or not _is_strict_int(th):
        errors.append(f"{path}: tilewidth/tileheight must be integers, got {tw!r}x{th!r}.")
    elif tw != th:
        errors.append(f"{path}: tilewidth ({tw}) must equal tileheight ({th}).")
    elif tw not in TILED_ALLOWED_TILE_SIZES:
        errors.append(
            f"{path}: tile size {tw} not allowed; expected one of "
            f"{sorted(TILED_ALLOWED_TILE_SIZES)}."
        )
    else:
        stats.tile_size = tw

    width = tmj.get("width")
    height = tmj.get("height")
    if not _is_strict_int(width) or width <= 0 or width > TILED_MAX_WIDTH:
        errors.append(f"{path}: map width {width!r} must be an integer in 1..{TILED_MAX_WIDTH}.")
    else:
        stats.width = width
    if not _is_strict_int(height) or height <= 0 or height > TILED_MAX_HEIGHT:
        errors.append(
            f"{path}: map height {height!r} must be an integer in 1..{TILED_MAX_HEIGHT}."
        )
    else:
        stats.height = height

    layers = tmj.get("layers")
    if not isinstance(layers, list):
        errors.append(f"{path}: 'layers' must be a JSON array.")
        layers = []
    stats.layers = _count_tmj_layers(layers)
    if stats.layers > TILED_MAX_LAYERS:
        errors.append(
            f"{path}: layer count {stats.layers} exceeds cap of {TILED_MAX_LAYERS}."
        )

    tilesets = tmj.get("tilesets")
    if not isinstance(tilesets, list):
        errors.append(f"{path}: 'tilesets' must be a JSON array.")
        tilesets = []
    stats.tilesets = len(tilesets)
    if stats.tilesets > TILED_MAX_TILESETS:
        errors.append(
            f"{path}: tileset count {stats.tilesets} exceeds cap of {TILED_MAX_TILESETS}."
        )

    seen_images: set[str] = set()
    total_vram = 0

    def check_image(raw_uri: str, label: str) -> None:
        nonlocal total_vram
        resolved = _resolve_tmj_image_path(path, raw_uri, errors, label)
        if resolved is None:
            return
        if resolved not in entries:
            errors.append(f"{label}: Referenced tileset image missing from archive: {resolved!r}.")
            return
        if resolved in seen_images:
            return
        seen_images.add(resolved)
        img_bytes = entries[resolved]
        ext = posixpath.splitext(resolved)[1].lower()
        if ext == ".png":
            dims = parse_png_dimensions(img_bytes)
        elif ext == ".webp":
            dims = parse_webp_dimensions(img_bytes)
        else:
            dims = None
        if dims is None:
            errors.append(
                f"{label}: Tileset image {resolved!r} has invalid/corrupt or mismatched "
                f"{ext} header (only PNG/WebP allowed)."
            )
            return
        w, h = dims
        if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
            errors.append(
                f"{label}: Tileset image {resolved!r} dimensions {w}x{h} exceed "
                f"{MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}."
            )
        total_vram += w * h * 4

    for idx, ts in enumerate(tilesets):
        label = f"{path}: tileset[{idx}]"
        if not isinstance(ts, dict):
            errors.append(f"{label} must be an object.")
            continue
        if ts.get("source") not in (None, ""):
            errors.append(
                f"{label}: External .tsx tileset 'source' is forbidden: {ts['source']!r}."
            )
            continue
        img_uri = ts.get("image")
        if img_uri not in (None, ""):
            if not isinstance(img_uri, str):
                errors.append(f"{label}: 'image' must be a string.")
            else:
                check_image(img_uri, label)
        # Image-collection tilesets
        tiles = ts.get("tiles")
        if isinstance(tiles, list):
            for tidx, tile in enumerate(tiles):
                if isinstance(tile, dict) and tile.get("image") not in (None, ""):
                    t_img = tile["image"]
                    if not isinstance(t_img, str):
                        errors.append(f"{label}.tiles[{tidx}]: 'image' must be a string.")
                    else:
                        check_image(t_img, f"{label}.tiles[{tidx}]")

    stats.images = len(seen_images)
    stats.vram_bytes = total_vram
    if total_vram > TILED_MAX_VRAM_BYTES:
        errors.append(
            f"{path}: Total tileset RGBA8 VRAM {total_vram} bytes exceeds "
            f"cap of {TILED_MAX_VRAM_BYTES} bytes (32 MiB)."
        )

    if stats.width > 0 and stats.height > 0 and stats.tile_size > 0 and stats.layers == 0:
        warnings.append(f"{path}: Tiled map contains no layers.")

    return stats


# ---------------------------------------------------------------------------
# Full .cfroom archive validator
# ---------------------------------------------------------------------------


def _has_zip64_extra_field(extra: bytes) -> bool:
    """Return True if a ZIP extra-field buffer contains the ZIP64 tag (0x0001)."""
    pos = 0
    total = len(extra)
    while pos + 4 <= total:
        tag, size = struct.unpack("<HH", extra[pos : pos + 4])
        pos += 4
        if tag == ZIP64_EXTRA_TAG:
            return True
        if pos + size > total:
            break
        pos += size
    return False


def _read_entry_bounded_raw(
    archive_bytes: bytes, info: zipfile.ZipInfo, max_bytes: int
) -> tuple[bytes | None, tuple[int, int] | None, str | None]:
    """Validate LFH/CD consistency and decompress ZIP member with a hard streaming byte cap."""
    off = info.header_offset
    if off < 0 or off + 30 > len(archive_bytes):
        return None, None, "has invalid local header offset."
    if archive_bytes[off : off + 4] != ZIP_LFH_SIG:
        return None, None, "is missing local file header signature."
    (
        _ver,
        lfh_flags,
        lfh_method,
        _mod_time,
        _mod_date,
        lfh_crc,
        lfh_comp_size,
        lfh_file_size,
        lfh_name_len,
        lfh_extra_len,
    ) = struct.unpack("<HHHHHIIIHH", archive_bytes[off + 4 : off + 30])
    name_start = off + 30
    extra_start = name_start + lfh_name_len
    data_start = extra_start + lfh_extra_len
    if data_start > len(archive_bytes):
        return None, None, "has truncated local file header."
    lfh_name = archive_bytes[name_start:extra_start]
    lfh_extra = archive_bytes[extra_start:data_start]
    if _has_zip64_extra_field(info.extra) or _has_zip64_extra_field(lfh_extra):
        return None, None, "contains disallowed ZIP64 extra field (0x0001)."
    if (
        info.file_size == 0xFFFFFFFF
        or info.compress_size == 0xFFFFFFFF
        or lfh_file_size == 0xFFFFFFFF
        or lfh_comp_size == 0xFFFFFFFF
        or info.header_offset == 0xFFFFFFFF
    ):
        return None, None, "uses disallowed ZIP64 size/offset sentinel."
    if (lfh_flags & 0x0001) or (info.flag_bits & 0x0001):
        return None, None, "is encrypted (unsupported)."
    if (lfh_flags & 0x0060) or (info.flag_bits & 0x0060):
        return None, None, "uses unsupported ZIP flag bits."
    if lfh_method != info.compress_type or lfh_flags != info.flag_bits:
        return None, None, "has LFH/CD metadata mismatch."
    if not (lfh_flags & 0x0008):
        if lfh_crc != info.CRC or lfh_comp_size != info.compress_size or lfh_file_size != info.file_size:
            return None, None, "has LFH/CD size or CRC mismatch."
    try:
        lfh_name_str = lfh_name.decode("utf-8" if (lfh_flags & 0x0800) else "cp437")
    except UnicodeDecodeError:
        return None, None, "has invalid filename encoding in local header."
    if lfh_name_str != info.filename or "\x00" in lfh_name_str:
        return None, None, "has LFH/CD filename mismatch."
    if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
        return None, None, "has STORED compress_size != file_size."
    data_end = data_start + info.compress_size
    if data_end > len(archive_bytes):
        return None, None, "has truncated payload."
    comp = archive_bytes[data_start:data_end]
    if info.compress_type == zipfile.ZIP_STORED:
        data = comp
        if len(data) > max_bytes:
            return None, None, f"exceeds uncompressed limit of {max_bytes} bytes."
    else:
        try:
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            data = decomp.decompress(comp, max_bytes + 1)
            if len(data) <= max_bytes and not decomp.eof:
                data += decomp.flush(max_bytes + 1 - len(data))
        except zlib.error as exc:
            return None, None, f"has corrupt DEFLATE stream: {exc}"
        if len(data) > max_bytes:
            return None, None, f"exceeds uncompressed limit of {max_bytes} bytes while reading."
        if not decomp.eof or decomp.unconsumed_tail:
            return None, None, "has incomplete or oversized DEFLATE stream."
    if len(data) != info.file_size:
        return None, None, "has decompressed size mismatch vs header."
    if (zlib.crc32(data) & 0xFFFFFFFF) != (info.CRC & 0xFFFFFFFF):
        return None, None, "failed CRC-32 check."
    if (
        len(data) > ZIP_RATIO_CHECK_MIN_BYTES
        and (len(data) > max(1, info.compress_size) * MAX_ZIP_COMPRESSION_RATIO)
    ):
        return None, None, f"exceeds max compression ratio ({MAX_ZIP_COMPRESSION_RATIO}:1)."
    return data, (off, data_end), None


def _detect_zip64_eocd_errors_bytes(archive_bytes: bytes) -> list[str]:
    """Reject ZIP64 EOCD64 records/locators, multi-disk, and trailing bytes in memory."""
    errors: list[str] = []
    file_size = len(archive_bytes)
    if file_size < 22:
        errors.append("Archive is too small to be a valid ZIP file.")
        return errors
    tail_len = min(file_size, 65557 + 128)
    tail_start = file_size - tail_len
    tail = archive_bytes[tail_start:]

    eocd_rel = tail.rfind(ZIP_EOCD_SIG)
    if eocd_rel < 0:
        errors.append("Archive is missing ZIP End of Central Directory record.")
        return errors
    eocd_abs = tail_start + eocd_rel
    if eocd_rel + 22 > len(tail):
        errors.append("Archive has truncated ZIP EOCD record.")
        return errors
    disk_no, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len = struct.unpack(
        "<HHHHIIH", tail[eocd_rel + 4 : eocd_rel + 22]
    )
    if disk_no != 0 or cd_disk != 0 or disk_entries != total_entries:
        errors.append("Multi-disk ZIP archives are disallowed.")
    if (
        total_entries == 0xFFFF
        or disk_entries == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
    ):
        errors.append("Archive uses disallowed ZIP64 EOCD sentinel values.")
    if eocd_abs + 22 + comment_len != file_size:
        errors.append("Archive contains unexpected trailing bytes after EOCD record.")
    if cd_offset != 0xFFFFFFFF and cd_size != 0xFFFFFFFF:
        post_cd_start = cd_offset + cd_size
        if 0 <= post_cd_start <= eocd_abs:
            post_cd = archive_bytes[post_cd_start:file_size]
            if ZIP64_EOCD_SIG in post_cd:
                errors.append("Archive contains disallowed ZIP64 EOCD record (0x06064b50).")
            if ZIP64_LOCATOR_SIG in post_cd:
                errors.append("Archive contains disallowed ZIP64 EOCD locator (0x07064b50).")
    if eocd_rel >= 20 and tail[eocd_rel - 20 : eocd_rel - 16] == ZIP64_LOCATOR_SIG:
        msg = "Archive contains disallowed ZIP64 EOCD locator (0x07064b50)."
        if msg not in errors:
            errors.append(msg)
    return errors


def validate_cfroom(path: str | Path) -> ValidationReport:
    """Validate a ``.cfroom`` bundle and return a detailed :class:`ValidationReport`."""
    p = Path(path)
    report = ValidationReport(path=str(p))

    try:
        with open(p, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                report.errors.append(f"File not found or not a regular file: {p}")
                return report
            archive_bytes = fh.read(MAX_COMPRESSED_BYTES + 1)
    except OSError as exc:
        report.errors.append(f"File not found: {p} ({exc})")
        return report

    report.compressed_bytes = len(archive_bytes)
    if report.compressed_bytes > MAX_COMPRESSED_BYTES:
        report.errors.append(
            f"Archive compressed size exceeds cap of {MAX_COMPRESSED_BYTES} bytes (32 MiB)."
        )
        return report
    report.sha384 = hashlib.sha384(archive_bytes).hexdigest()

    zip64_eocd_errors = _detect_zip64_eocd_errors_bytes(archive_bytes)
    if zip64_eocd_errors:
        report.errors.extend(zip64_eocd_errors)
        return report

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(archive_bytes), "r")
    except (zipfile.BadZipFile, UnicodeDecodeError, NotImplementedError, ValueError, OSError) as exc:
        report.errors.append(f"Invalid ZIP archive: {exc}")
        return report

    entries_data: dict[str, bytes] = {}
    seen_lower: dict[str, str] = {}
    spans: list[tuple[int, int]] = []
    total_uncompressed = 0

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            report.errors.append(
                f"Archive entry count {len(infos)} exceeds cap of {MAX_ENTRIES}."
            )
            return report

        for info in infos:
            if info.filename != info.orig_filename:
                report.errors.append(
                    f"Archive entry filename mismatch/spoofing detected: {info.orig_filename!r}."
                )
                continue

            if _is_symlink_info(info):
                report.errors.append(f"Archive contains forbidden symlink: {info.filename!r}.")
                continue

            if info.flag_bits & 0x1:
                report.errors.append(
                    f"Archive entry is encrypted (unsupported): {info.filename!r}."
                )
                continue

            norm, path_err = validate_entry_path(info.orig_filename)
            if path_err is not None or norm is None:
                report.errors.append(path_err or f"Invalid path: {info.orig_filename!r}")
                continue

            # Reject dir/file collisions and non-empty directory entries.
            low = norm.lower().rstrip("/")
            if norm.endswith("/"):
                if info.file_size != 0 or info.compress_size != 0:
                    report.errors.append(f"Directory entry {norm!r} must be empty.")
                elif low in seen_lower:
                    report.errors.append(
                        f"Duplicate normalized archive path: {norm!r} (conflicts with {seen_lower[low]!r})."
                    )
                else:
                    seen_lower[low] = norm
                continue

            if low in seen_lower:
                report.errors.append(
                    f"Duplicate normalized archive path: {norm!r} (conflicts with "
                    f"{seen_lower[low]!r})."
                )
                continue
            seen_lower[low] = norm

            if info.compress_type not in ALLOWED_ZIP_METHODS:
                report.errors.append(
                    f"Entry {norm!r} uses unsupported compression method {info.compress_type}."
                )
                continue

            if info.file_size > MAX_SINGLE_ENTRY_BYTES:
                report.errors.append(
                    f"Entry {norm!r} declared size {info.file_size} bytes exceeds "
                    f"single-entry cap of {MAX_SINGLE_ENTRY_BYTES} bytes (32 MiB)."
                )
                continue

            remaining_budget = MAX_UNCOMPRESSED_BYTES - total_uncompressed
            if remaining_budget < 0 or info.file_size > remaining_budget:
                report.errors.append(
                    f"Archive total uncompressed size exceeds cap of "
                    f"{MAX_UNCOMPRESSED_BYTES} bytes (64 MiB)."
                )
                continue

            read_limit = min(MAX_SINGLE_ENTRY_BYTES, remaining_budget)
            data, span, read_err = _read_entry_bounded_raw(archive_bytes, info, read_limit)
            if read_err is not None or data is None or span is None:
                report.errors.append(f"Entry {norm!r} {read_err}")
                continue
            overlap = any(span[0] < pe and ps < span[1] for ps, pe in spans)
            if overlap:
                report.errors.append(f"Entry {norm!r} overlaps another archive entry.")
                continue
            spans.append(span)

            total_uncompressed += len(data)
            entries_data[norm] = data

    report.uncompressed_bytes = total_uncompressed
    report.entries = sorted(entries_data.keys())
    report.entry_count = len(entries_data)

    # Validate manifest.json
    if "manifest.json" not in entries_data:
        report.errors.append("Missing required root file 'manifest.json'.")
    else:
        try:
            raw_manifest = _strict_json_loads(entries_data["manifest.json"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            report.errors.append(f"manifest.json is not valid UTF-8 JSON: {exc}")
        else:
            report.manifest = validate_manifest_data(
                raw_manifest, report.errors, report.warnings
            )

    # Validate GLB files and aggregate budgets
    glb_paths = [p_name for p_name in report.entries if p_name.lower().endswith(".glb")]
    total_glb_tris = 0
    total_glb_vram = 0
    for gpath in glb_paths:
        gs = validate_glb_bytes(entries_data[gpath], gpath, report.errors, report.warnings)
        total_glb_tris += gs.triangles
        total_glb_vram += gs.vram_bytes
        report.glb_stats.append(gs)
    if len(glb_paths) > 1 and total_glb_tris > GLB_MAX_TRIANGLES:
        report.errors.append(
            f"Aggregate GLB triangle count ({total_glb_tris}) exceeds cap of {GLB_MAX_TRIANGLES}."
        )
    if len(glb_paths) > 1 and total_glb_vram > GLB_MAX_VRAM_BYTES:
        report.errors.append(
            f"Aggregate GLB VRAM ({total_glb_vram} bytes) exceeds cap of {GLB_MAX_VRAM_BYTES} bytes."
        )

    # Validate Tiled .tmj files and aggregate VRAM budget
    tmj_paths = [p_name for p_name in report.entries if p_name.lower().endswith(".tmj")]
    total_tmj_vram = 0
    for tpath in tmj_paths:
        ts = validate_tmj_bytes(
            entries_data[tpath], tpath, entries_data, report.errors, report.warnings
        )
        total_tmj_vram += ts.vram_bytes
        report.tmj_stats.append(ts)
    if len(tmj_paths) > 1 and total_tmj_vram > TILED_MAX_VRAM_BYTES:
        report.errors.append(
            f"Aggregate Tiled VRAM ({total_tmj_vram} bytes) exceeds cap of {TILED_MAX_VRAM_BYTES} bytes."
        )

    # Validate standalone PNG / WebP entries (e.g. preview.png)
    for ipath in report.entries:
        low_i = ipath.lower()
        if not (low_i.endswith(".png") or low_i.endswith(".webp")):
            continue
        blob = entries_data[ipath]
        dims = parse_png_dimensions(blob) if low_i.endswith(".png") else parse_webp_dimensions(blob)
        if dims is None:
            report.errors.append(f"{ipath}: Invalid or mismatched image file format.")
        elif dims[0] <= 0 or dims[1] <= 0 or dims[0] > MAX_IMAGE_DIMENSION or dims[1] > MAX_IMAGE_DIMENSION:
            report.errors.append(
                f"{ipath}: Image dimensions {dims[0]}x{dims[1]} exceed cap of {MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}."
            )

    # Validate other JSON files are syntactically valid UTF-8 JSON
    for jpath in report.entries:
        if jpath == "manifest.json" or not jpath.lower().endswith(".json"):
            continue
        try:
            _strict_json_loads(entries_data[jpath].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            report.errors.append(f"{jpath}: Invalid JSON: {exc}")

    # Cross-check renderer vs included assets (helpful errors for creators)
    if report.manifest is not None:
        renderer = report.manifest.get("renderer")
        if renderer == "3d" and not glb_paths:
            report.warnings.append("manifest renderer is '3d' but no .glb file is present.")
        if renderer == "2d" and not tmj_paths:
            report.warnings.append("manifest renderer is '2d' but no .tmj file is present.")

    report.ok = len(report.errors) == 0
    return report


# ---------------------------------------------------------------------------
# Packager
# ---------------------------------------------------------------------------


def pack_cfroom(source_dir: str | Path, output_path: str | Path) -> ValidationReport:
    """Pack ``source_dir`` deterministically into ``output_path`` and validate it."""
    src = Path(source_dir)
    out = Path(output_path)

    if not src.is_dir():
        report = ValidationReport(path=str(out))
        report.errors.append(f"Source directory not found: {src}")
        return report

    files_to_pack: list[tuple[str, Path]] = []
    for item in sorted(src.rglob("*"), key=lambda p: p.as_posix()):
        if item.name in IGNORED_PACK_NAMES:
            continue
        if item.is_symlink():
            report = ValidationReport(path=str(out))
            report.errors.append(f"Refusing to pack symlink: {item}")
            return report
        if item.is_dir():
            continue
        rel = item.relative_to(src).as_posix()
        norm, err = validate_entry_path(rel)
        if err is not None or norm is None:
            report = ValidationReport(path=str(out))
            report.errors.append(err or f"Invalid source path: {rel}")
            return report
        files_to_pack.append((norm, item))

    files_to_pack.sort(key=lambda pair: pair[0])

    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=out.parent,
        prefix=f".{out.stem}.",
        suffix=out.suffix + ".tmp",
        delete=False,
    ) as tmp_fh:
        tmp_out = Path(tmp_fh.name)

    try:
        with zipfile.ZipFile(tmp_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for arcname, fpath in files_to_pack:
                info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                zf.writestr(info, fpath.read_bytes())

        report = validate_cfroom(tmp_out)
        report.path = str(out)
        if report.ok:
            tmp_out.replace(out)
        else:
            tmp_out.unlink(missing_ok=True)
        return report
    except Exception:
        tmp_out.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# CLI presentation
# ---------------------------------------------------------------------------


def _format_report_text(report: ValidationReport, *, verbose: bool = False) -> str:
    lines: list[str] = []
    status = "VALID" if report.ok else "INVALID"
    lines.append(f"[{status}] {report.path}")
    if report.sha384:
        lines.append(f"  sha384:       {report.sha384}")
    lines.append(
        f"  size:         {report.compressed_bytes:,} compressed / "
        f"{report.uncompressed_bytes:,} uncompressed bytes ({report.entry_count} files)"
    )

    if report.manifest is not None:
        m = report.manifest
        lines.append(
            f"  manifest:     scene_id={m.get('scene_id')!r} "
            f"renderer={m.get('renderer')!r} max_occupants={m.get('max_occupants')!r}"
        )
        counts = ", ".join(
            f"{k}={len(m[k])}" for k in MARKER_LIST_KEYS if isinstance(m.get(k), list)
        )
        if counts:
            lines.append(f"  markers:      {counts}")

    for g in report.glb_stats:
        vram_mib = g.vram_bytes / MIB
        lines.append(
            f"  glb {g.path}: nodes={g.nodes} meshes={g.meshes} materials={g.materials} "
            f"images={g.images} tris={g.triangles:,} vram={vram_mib:.2f} MiB"
        )

    for t in report.tmj_stats:
        vram_mib = t.vram_bytes / MIB
        lines.append(
            f"  tmj {t.path}: {t.width}x{t.height} ({t.tile_size}px) layers={t.layers} "
            f"tilesets={t.tilesets} images={t.images} vram={vram_mib:.2f} MiB"
        )

    if verbose and report.entries:
        lines.append("  entries:")
        for name in report.entries:
            lines.append(f"    - {name}")

    for warn in report.warnings:
        lines.append(f"  WARNING: {warn}")
    for err in report.errors:
        lines.append(f"  ERROR: {err}")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfroom_cli.py",
        description="Pack, validate, inspect, and hash Campfire .cfroom bundles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="Pack a directory into a validated .cfroom bundle.")
    p_pack.add_argument("source_dir", help="Input directory containing manifest.json and assets.")
    p_pack.add_argument("output", help="Destination .cfroom file path.")
    p_pack.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_val = sub.add_parser("validate", help="Validate an existing .cfroom bundle.")
    p_val.add_argument("file", help="Path to the .cfroom file.")
    p_val.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_insp = sub.add_parser("inspect", help="Inspect contents and metrics of a .cfroom bundle.")
    p_insp.add_argument("file", help="Path to the .cfroom file.")
    p_insp.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_sha = sub.add_parser("sha384", help="Print lowercase hex SHA-384 digest of a file.")
    p_sha.add_argument("file", help="Path to any file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "sha384":
        target = Path(args.file)
        if not target.is_file():
            print(f"ERROR: File not found: {target}", file=sys.stderr)
            return 1
        print(compute_sha384(target))
        return 0

    if args.command == "pack":
        report = pack_cfroom(args.source_dir, args.output)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(_format_report_text(report, verbose=False))
        return 0 if report.ok else 1

    if args.command == "validate":
        report = validate_cfroom(args.file)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(_format_report_text(report, verbose=False))
        return 0 if report.ok else 1

    if args.command == "inspect":
        report = validate_cfroom(args.file)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(_format_report_text(report, verbose=True))
        return 0 if report.ok else 1

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
