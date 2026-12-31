# SPDX-License-Identifier: Apache-2.0
"""Campfire Room Markers — Blender 4.x Addon.

Provides operators and a 3D Viewport sidebar panel ("Campfire") to place
Campfire room markers and export a validated ``.glb`` + ``manifest.json`` pair:

- ``Spawn_01`` .. ``Spawn_16`` (player spawn points; facing ``+Y`` in Blender
  exports to ``-Z`` in Godot)
- ``Seat_<type>_<nn>`` (interactive seating anchors: log, bench, stool, chair,
  stump, generic)
- ``AudioZone_<id>`` (acoustic isolation volume; scale encodes W/H/D)
- ``Screen_<id>`` (clickable live video/game-share surface, default 4.0×2.25 m)
- ``Ambient_<sfx_id>_<nn>`` (positional ambient SFX emitter, recommended <= 4)
- ``*-col`` suffix helper for static collision meshes

Pure-Python coordinate and manifest extraction helpers are kept outside the
``bpy`` guard so this module can be linted, compiled, and unit-tested without
Blender installed.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, ClassVar

bl_info = {
    "name": "Campfire Room Markers",
    "author": "Campfire Contributors",
    "version": (1, 0, 0),
    "blender": (4, 0, 0),
    "location": "View3D > Sidebar > Campfire",
    "description": (
        "Add Campfire Spawn_*, Seat_*, AudioZone_*, Screen_*, Ambient_*, and *-col "
        "markers and export .glb + manifest.json."
    ),
    "category": "Import-Export",
}

MANIFEST_SCHEMA_VERSION = 1
MAX_SPAWNS = 16
MAX_AMBIENT_EMITTERS = 4
DEFAULT_AMBIENT_MAX_DISTANCE_M = 7.5
DEFAULT_AMBIENT_UNIT_SIZE_M = 2.0
MAX_TRIANGLES_BUDGET = 75_000
SCENE_ID_SANITIZE_RE = re.compile(r"[^a-z0-9_]+")

SEAT_TYPE_ITEMS = [
    ("log", "Log", "Log seat around a hearth"),
    ("bench", "Bench", "Bench seat"),
    ("stool", "Stool", "Tavern or bar stool"),
    ("chair", "Chair", "Chair seat"),
    ("stump", "Stump", "Tree stump seat"),
    ("generic", "Generic", "Generic seat"),
]

try:
    import bpy  # type: ignore[import-not-found]
    from bpy.props import (  # type: ignore[import-not-found]
        EnumProperty,
        FloatProperty,
        PointerProperty,
        StringProperty,
    )
    from bpy.types import (  # type: ignore[import-not-found]
        Operator,
        Panel,
        PropertyGroup,
    )

    HAS_BPY = True
except ImportError:
    bpy = None  # type: ignore[assignment]
    HAS_BPY = False


# ---------------------------------------------------------------------------
# Pure-Python helpers (usable without Blender for testing & auditing)
# ---------------------------------------------------------------------------


def sanitize_scene_id(raw: str) -> str:
    """Normalize an arbitrary string into a valid ``^[a-z0-9_]{1,64}$`` scene_id."""
    cleaned = SCENE_ID_SANITIZE_RE.sub("_", raw.strip().lower()).strip("_")
    return (cleaned or "custom_room")[:64]


def blender_to_godot_pos(pos: tuple[float, float, float]) -> list[float]:
    """Convert Blender Z-up ``(x, y, z)`` position to Godot/glTF Y-up ``[x, z, -y]``."""
    bx, by, bz = pos
    return [round(float(bx), 3), round(float(bz), 3), round(float(-by), 3)]


def blender_to_godot_scale(scale: tuple[float, float, float]) -> list[float]:
    """Convert Blender Z-up absolute scale ``(sx, sy, sz)`` to Godot Y-up ``[sx, sz, sy]``."""
    sx, sy, sz = scale
    return [round(abs(float(sx)), 3), round(abs(float(sz)), 3), round(abs(float(sy)), 3)]


def blender_to_godot_rot_y(rot_z_radians: float) -> float:
    """Convert Blender Z-axis rotation (radians) to Godot Y-axis yaw (radians)."""
    return round(float(rot_z_radians), 4)


def parse_ambient_sfx_id(marker_name: str) -> str:
    """Extract ``<sfx_id>`` from ``Ambient_<sfx_id>_<n>`` (parity with Godot)."""
    parts = marker_name.split("_")
    if len(parts) >= 3:
        return "_".join(parts[1:-1])
    if len(parts) == 2:
        return parts[1]
    return "ambient"


def _next_numbered_name(existing_names: set[str], prefix: str, max_index: int = 99) -> str:
    for idx in range(1, max_index + 1):
        candidate = f"{prefix}_{idx:02d}"
        if candidate not in existing_names:
            return candidate
    return f"{prefix}_{max_index + 1:02d}"


def extract_manifest_from_nodes(
    nodes: list[dict[str, Any]],
    *,
    scene_id: str,
    display_name: str = "Custom Room",
    theme_tag: str = "fantasy",
    default_track_id: str = "campfire_hearth_loop",
    triangle_count: int = 0,
    bounds_min: tuple[float, float, float] = (0.0, 0.0, 0.0),
    bounds_max: tuple[float, float, float] = (0.0, 0.0, 0.0),
) -> dict[str, Any]:
    """Build a Campfire ``manifest.json`` dictionary from a list of node dicts.

    Each node dict expects:
      - ``name``: str
      - ``position``: ``(x, y, z)`` in Blender coordinates
      - ``rotation_z``: float (radians around Blender Z axis)
      - ``scale``: ``(sx, sy, sz)`` in Blender coordinates
      - optional ``screen_size``: ``(width, height)`` in meters
    """
    spawns: list[dict[str, Any]] = []
    seats: list[dict[str, Any]] = []
    audio_zones: list[dict[str, Any]] = []
    screens: list[dict[str, Any]] = []
    ambient_emitters: list[dict[str, Any]] = []
    colliders: list[str] = []

    for node in nodes:
        name = str(node.get("name", ""))
        pos = tuple(node.get("position", (0.0, 0.0, 0.0)))
        rot_z = float(node.get("rotation_z", 0.0))
        scale = tuple(node.get("scale", (1.0, 1.0, 1.0)))

        g_pos = blender_to_godot_pos(pos)
        g_rot_y = blender_to_godot_rot_y(rot_z)
        g_scale = blender_to_godot_scale(scale)

        if name.endswith("-col"):
            colliders.append(name)

        if name.startswith("Spawn_"):
            spawns.append({"id": name, "position": g_pos, "rotation_y": g_rot_y})
        elif name.startswith("Seat_"):
            parts = name.split("_")
            seat_type = parts[1] if len(parts) >= 3 else "generic"
            seats.append(
                {
                    "id": name,
                    "seat_type": seat_type,
                    "position": g_pos,
                    "rotation_y": g_rot_y,
                }
            )
        elif name.startswith("AudioZone_"):
            radius = round(max(g_scale[0], g_scale[2]) * 0.5, 3)
            audio_zones.append(
                {
                    "id": name,
                    "position": g_pos,
                    "size": g_scale,
                    "radius": radius,
                    "acoustic_only": True,
                }
            )
        elif name.startswith("Screen_"):
            raw_size = node.get("screen_size", (4.0 * g_scale[0], 2.25 * g_scale[1]))
            screens.append(
                {
                    "id": name,
                    "position": g_pos,
                    "rotation_y": g_rot_y,
                    "size": [round(abs(float(raw_size[0])), 3), round(abs(float(raw_size[1])), 3)],
                }
            )
        elif name.startswith("Ambient_"):
            ambient_emitters.append(
                {
                    "id": name,
                    "sfx_id": parse_ambient_sfx_id(name),
                    "position": g_pos,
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
    colliders.sort()

    bmin = blender_to_godot_pos(bounds_min)
    bmax = blender_to_godot_pos(bounds_max)
    # Normalize min/max after Z-axis sign flip (-y)
    gmin = [round(min(bmin[i], bmax[i]), 3) for i in range(3)]
    gmax = [round(max(bmin[i], bmax[i]), 3) for i in range(3)]
    gsize = [round(gmax[i] - gmin[i], 3) for i in range(3)]

    safe_scene_id = sanitize_scene_id(scene_id)
    max_occupants = max(2, min(len(spawns) if spawns else 16, MAX_SPAWNS))

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "scene_id": safe_scene_id,
        "display_name": display_name,
        "renderer": "3d",
        "theme_tag": theme_tag,
        "max_occupants": max_occupants,
        "triangle_count": int(triangle_count),
        "bounds": {"min": gmin, "max": gmax, "size": gsize},
        "spawns": spawns,
        "seats": seats,
        "audio_zones": audio_zones,
        "screens": screens,
        "colliders": colliders,
        "audio": {
            "default_track_id": sanitize_scene_id(default_track_id),
            "music_bus": "Music",
            "ambience_bus": "AmbienceSFX",
            "default_music_volume_db": -16.0,
            "default_ambience_volume_db": -18.0,
            "toast_duck_db": -5.0,
            "crossfade_seconds": 1.5,
            "playlist": [
                {
                    "id": sanitize_scene_id(default_track_id),
                    "title": display_name,
                    "resource_path": f"res://assets/audio/music/{sanitize_scene_id(default_track_id)}.ogg",
                    "loop": True,
                }
            ],
            "ambient_emitters": ambient_emitters[:MAX_AMBIENT_EMITTERS],
        },
    }


# ---------------------------------------------------------------------------
# Blender 4.x addon classes (only defined when running inside Blender)
# ---------------------------------------------------------------------------

if HAS_BPY:

    def _get_or_create_marker_collection():
        col = bpy.data.collections.get("CampfireMarkers")
        if col is None:
            col = bpy.data.collections.new("CampfireMarkers")
            bpy.context.scene.collection.children.link(col)
        return col

    def _create_empty_marker(
        name: str,
        display_type: str,
        size: float = 0.5,
        scale: tuple[float, float, float] = (1.0, 1.0, 1.0),
    ):
        obj = bpy.data.objects.new(name, None)
        obj.empty_display_type = display_type
        obj.empty_display_size = size
        obj.location = bpy.context.scene.cursor.location.copy()
        obj.scale = scale
        _get_or_create_marker_collection().objects.link(obj)
        bpy.ops.object.select_all(action="DESELECT")
        obj.select_set(True)
        bpy.context.view_layer.objects.active = obj
        return obj

    def _count_scene_triangles() -> int:
        depsgraph = bpy.context.evaluated_depsgraph_get()
        total = 0
        for obj in bpy.context.scene.objects:
            if obj.type != "MESH":
                continue
            eval_obj = obj.evaluated_get(depsgraph)
            mesh = eval_obj.to_mesh()
            if mesh is not None:
                mesh.calc_loop_triangles()
                total += len(mesh.loop_triangles)
                eval_obj.to_mesh_clear()
        return total

    def _vec3(coords: Any):
        from mathutils import Vector  # type: ignore[import-not-found]

        return Vector((coords[0], coords[1], coords[2]))

    def _safe_scene_bounds() -> tuple[tuple[float, float, float], tuple[float, float, float]]:
        xs: list[float] = []
        ys: list[float] = []
        zs: list[float] = []
        for obj in bpy.context.scene.objects:
            if obj.type != "MESH":
                continue
            for corner in obj.bound_box:
                wc = obj.matrix_world @ _vec3(corner)
                xs.append(wc.x)
                ys.append(wc.y)
                zs.append(wc.z)
        if not xs:
            return (0.0, 0.0, 0.0), (0.0, 0.0, 0.0)
        return (min(xs), min(ys), min(zs)), (max(xs), max(ys), max(zs))

    class CampfireRoomSettings(PropertyGroup):
        scene_id: StringProperty(  # type: ignore[valid-type]
            name="Scene ID",
            description="Lowercase snake_case identifier (^[a-z0-9_]{1,64}$)",
            default="my_custom_room",
        )
        display_name: StringProperty(  # type: ignore[valid-type]
            name="Display Name",
            default="My Custom Room",
        )
        theme_tag: StringProperty(  # type: ignore[valid-type]
            name="Theme Tag",
            default="fantasy",
        )
        default_track_id: StringProperty(  # type: ignore[valid-type]
            name="Default Track",
            default="campfire_hearth_loop",
        )
        export_dir: StringProperty(  # type: ignore[valid-type]
            name="Export Folder",
            subtype="DIR_PATH",
            default="//campfire_export/",
        )
        seat_type: EnumProperty(  # type: ignore[valid-type]
            name="Seat Type",
            items=SEAT_TYPE_ITEMS,
            default="log",
        )
        audio_zone_id: StringProperty(  # type: ignore[valid-type]
            name="Zone ID",
            default="hearth_01",
        )
        audio_zone_radius: FloatProperty(  # type: ignore[valid-type]
            name="Zone Diameter",
            default=6.0,
            min=1.0,
            max=64.0,
        )
        ambient_sfx_id: StringProperty(  # type: ignore[valid-type]
            name="Ambient SFX",
            default="campfire",
        )

    class CAMPFIRE_OT_add_spawn(Operator):
        bl_idname = "campfire.add_spawn"
        bl_label = "Add Spawn"
        bl_description = "Add the next Spawn_01..16 marker at the 3D cursor"
        bl_options: ClassVar[set[str]] = {"REGISTER", "UNDO"}

        def execute(self, context):
            existing = {obj.name for obj in bpy.data.objects if obj.name.startswith("Spawn_")}
            if len(existing) >= MAX_SPAWNS:
                self.report({"WARNING"}, f"Maximum of {MAX_SPAWNS} Spawn_* markers reached.")
                return {"CANCELLED"}
            name = _next_numbered_name(existing, "Spawn", MAX_SPAWNS)
            obj = _create_empty_marker(name, "SINGLE_ARROW", size=0.6)
            obj.rotation_euler = (math.pi * 0.5, 0.0, 0.0)
            self.report({"INFO"}, f"Added {name}")
            return {"FINISHED"}

    class CAMPFIRE_OT_add_seat(Operator):
        bl_idname = "campfire.add_seat"
        bl_label = "Add Seat"
        bl_description = "Add a Seat_<type>_<nn> marker at the 3D cursor"
        bl_options: ClassVar[set[str]] = {"REGISTER", "UNDO"}

        def execute(self, context):
            stype = context.scene.campfire_room.seat_type
            prefix = f"Seat_{stype}"
            existing = {obj.name for obj in bpy.data.objects if obj.name.startswith(prefix)}
            name = _next_numbered_name(existing, prefix)
            _create_empty_marker(name, "ARROWS", size=0.45)
            self.report({"INFO"}, f"Added {name}")
            return {"FINISHED"}

    class CAMPFIRE_OT_add_audio_zone(Operator):
        bl_idname = "campfire.add_audio_zone"
        bl_label = "Add AudioZone"
        bl_description = "Add an AudioZone_<id> acoustic volume at the 3D cursor"
        bl_options: ClassVar[set[str]] = {"REGISTER", "UNDO"}

        def execute(self, context):
            cfg = context.scene.campfire_room
            zid = sanitize_scene_id(cfg.audio_zone_id)
            name = f"AudioZone_{zid}"
            diam = float(cfg.audio_zone_radius)
            _create_empty_marker(name, "CUBE", size=0.5, scale=(diam, diam, 3.0))
            self.report({"INFO"}, f"Added {name}")
            return {"FINISHED"}

    class CAMPFIRE_OT_add_screen(Operator):
        bl_idname = "campfire.add_screen"
        bl_label = "Add Screen"
        bl_description = "Add a 16:9 Screen_<id> plane (4.0m x 2.25m) at the 3D cursor"
        bl_options: ClassVar[set[str]] = {"REGISTER", "UNDO"}

        def execute(self, context):
            existing = {obj.name for obj in bpy.data.objects if obj.name.startswith("Screen_")}
            name = "Screen_main" if "Screen_main" not in existing else _next_numbered_name(
                existing, "Screen"
            )
            bpy.ops.mesh.primitive_plane_add(
                size=1.0,
                location=context.scene.cursor.location.copy(),
                rotation=(math.pi * 0.5, 0.0, 0.0),
            )
            obj = context.active_object
            obj.name = name
            obj.scale = (4.0, 2.25, 1.0)
            self.report({"INFO"}, f"Added {name}")
            return {"FINISHED"}

    class CAMPFIRE_OT_add_ambient(Operator):
        bl_idname = "campfire.add_ambient"
        bl_label = "Add Ambient"
        bl_description = "Add an Ambient_<sfx_id>_<nn> positional SFX marker"
        bl_options: ClassVar[set[str]] = {"REGISTER", "UNDO"}

        def execute(self, context):
            existing_all = [o.name for o in bpy.data.objects if o.name.startswith("Ambient_")]
            if len(existing_all) >= MAX_AMBIENT_EMITTERS:
                self.report(
                    {"WARNING"},
                    f"Room already has {len(existing_all)} Ambient_* markers "
                    f"(recommended cap: {MAX_AMBIENT_EMITTERS}).",
                )
            sfx = sanitize_scene_id(context.scene.campfire_room.ambient_sfx_id)
            prefix = f"Ambient_{sfx}"
            existing = {n for n in existing_all if n.startswith(prefix)}
            name = _next_numbered_name(existing, prefix)
            _create_empty_marker(name, "SPHERE", size=0.4)
            self.report({"INFO"}, f"Added {name}")
            return {"FINISHED"}

    class CAMPFIRE_OT_mark_collider(Operator):
        bl_idname = "campfire.mark_collider"
        bl_label = "Mark Selected as -col"
        bl_description = "Append '-col' suffix to selected mesh objects for static collision"
        bl_options: ClassVar[set[str]] = {"REGISTER", "UNDO"}

        def execute(self, context):
            count = 0
            for obj in context.selected_objects:
                if obj.type == "MESH" and not obj.name.endswith("-col"):
                    obj.name = f"{obj.name}-col"
                    count += 1
            if count == 0:
                self.report({"INFO"}, "No unmarked mesh objects selected.")
            else:
                self.report({"INFO"}, f"Marked {count} object(s) with '-col'.")
            return {"FINISHED"}

    class CAMPFIRE_OT_export_room(Operator):
        bl_idname = "campfire.export_room"
        bl_label = "Export .glb + manifest.json"
        bl_description = "Export the scene as room.glb and manifest.json for cfroom_cli.py"

        def execute(self, context):
            cfg = context.scene.campfire_room
            scene_id = sanitize_scene_id(cfg.scene_id)
            out_dir = Path(bpy.path.abspath(cfg.export_dir))
            out_dir.mkdir(parents=True, exist_ok=True)

            glb_path = out_dir / f"{scene_id}.glb"
            manifest_path = out_dir / "manifest.json"

            nodes: list[dict[str, Any]] = []
            for obj in context.scene.objects:
                loc, rot, scl = obj.matrix_world.decompose()
                euler = rot.to_euler("XYZ")
                entry: dict[str, Any] = {
                    "name": obj.name,
                    "position": (loc.x, loc.y, loc.z),
                    "rotation_z": euler.z,
                    "scale": (scl.x, scl.y, scl.z),
                }
                if obj.name.startswith("Screen_") and obj.type == "MESH":
                    dims = obj.dimensions
                    entry["screen_size"] = (dims.x, dims.y if dims.y > 0.01 else dims.z)
                nodes.append(entry)

            tri_count = _count_scene_triangles()
            bmin, bmax = _safe_scene_bounds()
            manifest = extract_manifest_from_nodes(
                nodes,
                scene_id=scene_id,
                display_name=cfg.display_name,
                theme_tag=cfg.theme_tag,
                default_track_id=cfg.default_track_id,
                triangle_count=tri_count,
                bounds_min=bmin,
                bounds_max=bmax,
            )

            bpy.ops.export_scene.gltf(
                filepath=str(glb_path),
                export_format="GLB",
                export_yup=True,
                export_apply=True,
                export_texcoords=True,
                export_normals=True,
                export_materials="EXPORT",
            )
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            if tri_count > MAX_TRIANGLES_BUDGET:
                self.report(
                    {"WARNING"},
                    f"Exported {glb_path.name}, but triangles ({tri_count}) exceed "
                    f"Campfire cap ({MAX_TRIANGLES_BUDGET})!",
                )
            else:
                self.report(
                    {"INFO"},
                    f"Exported {glb_path.name} ({tri_count} tris) + manifest.json to {out_dir}",
                )
            return {"FINISHED"}

    class CAMPFIRE_PT_room_markers(Panel):
        bl_label = "Campfire Room"
        bl_idname = "CAMPFIRE_PT_room_markers"
        bl_space_type = "VIEW_3D"
        bl_region_type = "UI"
        bl_category = "Campfire"

        def draw(self, context):
            layout = self.layout
            cfg = context.scene.campfire_room

            box = layout.box()
            box.label(text="Room Metadata", icon="WORLD")
            box.prop(cfg, "scene_id")
            box.prop(cfg, "display_name")
            box.prop(cfg, "theme_tag")
            box.prop(cfg, "default_track_id")

            mbox = layout.box()
            mbox.label(text="Markers", icon="EMPTY_AXIS")
            mbox.operator("campfire.add_spawn", icon="ORIENTATION_CURSOR")
            row = mbox.row(align=True)
            row.prop(cfg, "seat_type", text="")
            row.operator("campfire.add_seat", icon="MOD_SIMPLIFY")
            row = mbox.row(align=True)
            row.prop(cfg, "audio_zone_id", text="")
            row.prop(cfg, "audio_zone_radius", text="Ø")
            mbox.operator("campfire.add_audio_zone", icon="SPEAKER")
            mbox.operator("campfire.add_screen", icon="SEQ_PREVIEW")
            row = mbox.row(align=True)
            row.prop(cfg, "ambient_sfx_id", text="")
            row.operator("campfire.add_ambient", icon="LIGHT_POINT")
            mbox.operator("campfire.mark_collider", icon="MESH_CUBE")

            objs = bpy.data.objects
            n_spawns = sum(1 for o in objs if o.name.startswith("Spawn_"))
            n_seats = sum(1 for o in objs if o.name.startswith("Seat_"))
            n_zones = sum(1 for o in objs if o.name.startswith("AudioZone_"))
            n_screens = sum(1 for o in objs if o.name.startswith("Screen_"))
            n_amb = sum(1 for o in objs if o.name.startswith("Ambient_"))
            n_col = sum(1 for o in objs if o.name.endswith("-col"))
            sbox = layout.box()
            sbox.label(text="Summary", icon="INFO")
            sbox.label(text=f"Spawns: {n_spawns}/{MAX_SPAWNS}   Seats: {n_seats}")
            sbox.label(text=f"Zones: {n_zones}   Screens: {n_screens}")
            sbox.label(text=f"Ambient: {n_amb}/{MAX_AMBIENT_EMITTERS}   Colliders: {n_col}")

            ebox = layout.box()
            ebox.label(text="Export", icon="EXPORT")
            ebox.prop(cfg, "export_dir")
            ebox.operator("campfire.export_room", icon="FILE_3D")

    _CLASSES = (
        CampfireRoomSettings,
        CAMPFIRE_OT_add_spawn,
        CAMPFIRE_OT_add_seat,
        CAMPFIRE_OT_add_audio_zone,
        CAMPFIRE_OT_add_screen,
        CAMPFIRE_OT_add_ambient,
        CAMPFIRE_OT_mark_collider,
        CAMPFIRE_OT_export_room,
        CAMPFIRE_PT_room_markers,
    )

    def register() -> None:
        for cls in _CLASSES:
            bpy.utils.register_class(cls)
        bpy.types.Scene.campfire_room = PointerProperty(type=CampfireRoomSettings)

    def unregister() -> None:
        if hasattr(bpy.types.Scene, "campfire_room"):
            del bpy.types.Scene.campfire_room
        for cls in reversed(_CLASSES):
            bpy.utils.unregister_class(cls)

else:

    def register() -> None:
        raise RuntimeError("campfire_room_markers requires Blender's bpy module.")

    def unregister() -> None:
        raise RuntimeError("campfire_room_markers requires Blender's bpy module.")
