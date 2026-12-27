# Campfire Creator Kit

Free, open-source (`Apache-2.0`) tools for building, validating, and packaging custom **3D (`.glb`)** and **2D (Tiled `.tmj`)** Campfire room bundles (`.cfroom`).

Zero Blender or Godot installation is required to run `cfroom_cli.py` or `tiled/export_cfroom_2d.py` — both use **pure Python 3.12+ standard library** only.

## Contents

| Path | Purpose |
| :--- | :--- |
| `cfroom_cli.py` | Pure-stdlib CLI: `pack`, `validate`, `inspect`, and `sha384` (exact parity with Godot `CfroomValidator`) |
| `blender/campfire_room_markers.py` | Blender 4.x addon for placing `Spawn_*`, `Seat_*`, `AudioZone_*`, `Screen_*`, `Ambient_*`, and `*-col` markers and exporting `.glb` + `manifest.json` |
| `tiled/campfire_2d_template.tmj` | Starter `16×16` px Tiled JSON map (`Ground`, `Props`, `Collisions`, `Markers`) |
| `tiled/campfire_2d_32px_template.tmj` | Starter `32×32` px Tiled JSON map (same layer and marker conventions) |
| `tiled/export_cfroom_2d.py` | Converts a Tiled `.tmj` + PNG/WebP tilesets into a validated `.cfroom` + `manifest.json` |

---

## Quick Start (`cfroom_cli.py`)

```bash
# Pack a folder containing manifest.json + assets into a deterministic, validated .cfroom
python3 creator-kit/cfroom_cli.py pack ./my_room_export ./my_room.cfroom

# Validate an existing .cfroom bundle (exit code 0 = valid, 1 = invalid)
python3 creator-kit/cfroom_cli.py validate ./my_room.cfroom

# Inspect manifest, GLB/TMJ stats, file list, VRAM estimate, and SHA-384
python3 creator-kit/cfroom_cli.py inspect ./my_room.cfroom

# Compute SHA-384 digest for pinning scene_sha384
python3 creator-kit/cfroom_cli.py sha384 ./my_room.cfroom
```

Pass `--json` to `pack`, `validate`, or `inspect` for machine-readable CI output.

---

## 3D Room Packaging (Blender 4.x)

1. **Install the Addon:**
   - Open Blender 4.x → **Edit → Preferences → Add-ons → Install...**
   - Select `creator-kit/blender/campfire_room_markers.py` and enable **Campfire Room Markers**.
   - Open the 3D Viewport sidebar (`N`) and switch to the **Campfire** tab.
2. **Build & Optimize Geometry:**
   - Keep total scene triangles **`<= 75,000`**.
   - Keep embedded textures **`<= 2048×2048`** and total RGBA8 texture VRAM **`<= 64 MiB`**.
   - Embed all textures and buffers directly inside the `.glb` (external URIs are rejected).
3. **Add Markers** (at the 3D cursor):
   - **Spawns:** Click **Add Spawn** to create `Spawn_01` .. `Spawn_16`.
   - **Seats:** Choose a seat type (`log`, `bench`, `stool`, `chair`, `stump`, `generic`) and click **Add Seat** (`Seat_<type>_<nn>`).
   - **Audio Zones:** Set Zone ID & diameter, then click **Add AudioZone** (`AudioZone_<id>`). Scale encodes width/depth/height.
   - **Screens:** Click **Add Screen** to create a 16:9 `Screen_main` plane (`4.0m × 2.25m`).
   - **Ambient SFX:** Click **Add Ambient** (`Ambient_<sfx_id>_<nn>`, recommended `<= 4` per room).
   - **Colliders:** Select static floor/wall/table meshes and click **Mark Selected as -col**.
4. **Export `.glb` + `manifest.json`:**
   - Fill in `Scene ID` (lowercase `^[a-z0-9_]{1,64}$`), `Display Name`, `Theme Tag`, and `Export Folder`.
   - Click **Export .glb + manifest.json**.
   - *(Optional)* Add `preview.png` (or `.webp`) and `meta.json` (author & license credits) to the export folder.
5. **Pack & Validate:**
   ```bash
   python3 creator-kit/cfroom_cli.py pack ./campfire_export ./my_custom_room.cfroom
   python3 creator-kit/cfroom_cli.py sha384 ./my_custom_room.cfroom
   ```

> **Coordinate Note:** Blender is Z-up (`+Y` forward, `+Z` up). Exporting with glTF `Y-up` maps `(x, y, z)` in Blender to `(x, z, -y)` in Godot. The addon automatically converts coordinates in `manifest.json`.

---

## 2D Room Packaging (Tiled JSON `.tmj`)

1. **Copy a Starter Template:**
   - `tiled/campfire_2d_template.tmj` for `16×16` px tiles (default Campfire style), or
   - `tiled/campfire_2d_32px_template.tmj` for `32×32` px tiles.
2. **Keep the Standard Layer Conventions:**
   - `Ground` (`tilelayer`): Floor, terrain, rugs, paths.
   - `Props` (`tilelayer`): Decorative tiles above the ground.
   - `Collisions` (`objectgroup`): Blocking rectangles named `*-col` (e.g., `Firepit-col`, `Table-col`).
   - `Markers` (`objectgroup`): Point/rectangle objects matching Campfire marker names:
     - `Spawn_01` .. `Spawn_16` (points; optional float property `rotation_y`)
     - `Seat_<type>_<nn>` (points; optional string property `seat_type` and float `rotation_y`)
     - `AudioZone_<id>` (rectangle)
     - `Screen_<id>` (rectangle, e.g., `Screen_main`)
     - `Ambient_<sfx_id>_<nn>` (point, e.g., `Ambient_campfire_01`)
3. **Embed Tileset Definitions:**
   - Save tilesets **inside** the `.tmj` JSON (do **not** use external `.tsx` files via `source`).
   - Place `.png` or `.webp` tileset images alongside the `.tmj` using safe relative paths (no `..`, leading `/`, backslashes, or URLs).
4. **Export & Validate:**
   ```bash
   python3 creator-kit/tiled/export_cfroom_2d.py \
     ./my_map.tmj \
     ./my_2d_room.cfroom \
     --scene-id my_2d_room \
     --display-name "My Cozy Clearing" \
     --theme-tag fantasy \
     --manifest-out ./my_2d_room.manifest.json
   ```
   Optional flags: `--preview preview.png`, `--meta meta.json`, `--max-occupants 12`, `--default-track castle_gates`, `--json`.

---

## Marker Naming Reference

| Prefix / Suffix | Purpose | Notes |
| :--- | :--- | :--- |
| `Spawn_01` .. `Spawn_16` | Player spawn points | At least 2, up to 16 occupants |
| `Seat_<type>_<nn>` | Interactive seat anchor | Examples: `Seat_log_01`, `Seat_stool_02` |
| `AudioZone_<id>` | Acoustic voice-isolation bubble | Size controls radius |
| `Screen_<id>` | Live video / game-share surface | `Screen_main` is the primary display |
| `Ambient_<sfx_id>_<nn>` | Positional ambient SFX emitter | Recommended `<= 4` emitters per room |
| `*-col` | Static collision shape | Applied to blocking walls, props, tables |

---

## Validation & Safety Caps Table

All checks below are enforced identically by `cfroom_cli.py` and Godot's `CfroomValidator`:

| Scope | Rule / Limit |
| :--- | :--- |
| **Archive format** | Data-only ZIP (`STORED` or `DEFLATED`, unencrypted, ZIP64 disallowed, CD/LFH header & `flags` exact match, max `100:1` ratio above `64 KiB`) |
| **Max compressed size** | `32 MiB` |
| **Max uncompressed size** | `64 MiB` (enforced against both header and streamed bytes) |
| **Max entries** | `64` files |
| **Max single entry** | `32 MiB` |
| **Allowed extensions** | `.json`, `.glb`, `.tmj`, `.png`, `.webp` only (zero scripts, shaders, or binaries) |
| **Path & symlink rules** | Reject `..`, leading `/`, `\`, null/control chars, Windows drive prefixes (`C:`), symlinks (`S_IFLNK`), and case-insensitive duplicate paths |
| **`manifest.json`** | Required at root; `renderer` in `{"3d", "2d"}`; `scene_id` matches `^[a-z0-9_]{1,64}$`; `max_occupants` integer in `2..16`; `spawns`, `seats`, `screens`, `audio_zones` each `<= 64` |
| **GLB v2 header & chunks** | Magic `0x46546C67`, version `2`, exact file length, 4-byte aligned in-bounds chunks (`JSON` first, optional `BIN`) |
| **GLB URIs** | Zero external `uri` fields on `buffers` or `images` |
| **GLB geometry & scene caps** | Strict single-parent tree DAG (no cycles, no shared child nodes, no duplicate/parented scene roots), max tree depth `<= 32`, total instanced nodes `<= 512`, `nodes <= 512`, `meshes <= 256`, `materials <= 32`, `images <= 32`, recursive triangle sum from `scenes[*].nodes` `<= 75,000` (with flat node-mesh fallback on scene-less GLBs) |
| **GLB image caps** | Each image `<= 2048×2048`, total RGBA8 VRAM (`sum(w * h * 4)`) `<= 64 MiB` |
| **Tiled `.tmj` dimensions** | `tilewidth == tileheight` in `{16, 32}`, `width <= 128`, `height <= 128` |
| **Tiled `.tmj` structure** | `layers <= 16` (including nested groups), `tilesets <= 8` |
| **Tiled `.tmj` URIs** | Reject external `.tsx` (`source`), absolute paths, `..`, backslashes, or URL schemes |
| **Tiled `.tmj` image caps** | Each tileset image present in archive, `<= 2048×2048`, total RGBA8 VRAM `<= 32 MiB` |

---

## Workshop & Community Licensing Rules

Every `.cfroom` pack published to the Campfire Workshop or shared in public community hubs **must** comply with these rules:

1. **Accepted Asset Licenses Only:**
   - **Original Work** created by you,
   - **`CC0-1.0`** (Public Domain Dedication), or
   - **`CC-BY-4.0` / `CC-BY-3.0`** (with full author attribution, source URL, and license name included in `meta.json`).
2. **Prohibited Content:**
   - No ripped, extracted, or redistributed proprietary game assets or copyrighted music/textures without explicit written permission.
   - No non-commercial (`NC`), no-derivatives (`ND`), or restrictive-redistribution assets unless explicitly permitted by the distribution hub.
   - No embedded code, scripts (`.gd`, `.py`, `.js`), custom shaders (`.gdshader`), executables, or external network references.
3. **Recommended `meta.json` Attribution Format:**
   ```json
   {
     "name": "Cozy Clearing",
     "author": "Your Name",
     "version": "1.0.0",
     "license": "CC-BY-4.0",
     "credits": [
       {
         "asset": "Example Tileset",
         "author": "Artist Name",
         "license": "CC-BY-4.0",
         "url": "https://example.org/tileset"
       }
     ]
   }
   ```
