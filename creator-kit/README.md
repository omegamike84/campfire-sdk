# Campfire Creator Kit

Free, open-source (`Apache-2.0`) tools to build, validate, and pack custom **3D (`.glb`)** and **2D (Tiled `.tmj`)** Campfire rooms (`.cfroom`).

You do not need Blender or Godot to run `cfroom_cli.py` or `tiled/export_cfroom_2d.py`. Both scripts use only the **Python 3.12+ standard library**.

---

## Contents

| Path | Purpose |
| :--- | :--- |
| `cfroom_cli.py` | Pure-stdlib CLI: `pack`, `validate`, `inspect`, and `sha384` (matches Godot `CfroomValidator`). |
| `blender/campfire_room_markers.py` | Blender 4.x addon that places markers and exports `.glb` and `manifest.json`. |
| `tiled/campfire_2d_template.tmj` | Starter `16×16` px Tiled JSON map (`Ground`, `Props`, `Collisions`, `Markers`). |
| `tiled/campfire_2d_32px_template.tmj` | Starter `32×32` px Tiled JSON map with the same layers and markers. |
| `tiled/export_cfroom_2d.py` | Converts a Tiled `.tmj` and PNG/WebP tilesets into a validated `.cfroom` and `manifest.json`. |

---

## Clone the Repository

Clone `campfire-sdk` (`main` for releases, or `dev` for active development):

```bash
git clone --branch main https://github.com/omegamike84/campfire-sdk.git
cd campfire-sdk
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

---

## Install and Compile

### CLI Tools

Install Python `3.12+`. No compile or `pip install` step is needed.

Check your Python version:

```bash
python3 --version
```

### Blender 4.x Addon

1. Open Blender 4.x.
2. Select **Edit → Preferences → Add-ons → Install...**.
3. Select `creator-kit/blender/campfire_room_markers.py`.
4. Enable **Campfire Room Markers**.
5. Open the 3D Viewport sidebar (`N`) and select the **Campfire** tab.

### Tiled 2D Templates

Open `creator-kit/tiled/campfire_2d_template.tmj` (`16×16` px) or `creator-kit/tiled/campfire_2d_32px_template.tmj` (`32×32` px) in Tiled.

---

## Upgrade After a Release

1. Fetch and pull the latest `main` branch in `campfire-sdk` (or check out a release tag):

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

To upgrade to a tagged release instead, run `git checkout <release-tag>`.

2. CLI scripts update immediately after `git pull`.
3. If you use the Blender addon:
   - Open Blender → **Edit → Preferences → Add-ons**.
   - Remove the old **Campfire Room Markers** addon.
   - Install the updated `creator-kit/blender/campfire_room_markers.py` and enable it.
4. Validate existing `.cfroom` bundles against any updated rules:

```bash
python3 creator-kit/cfroom_cli.py validate ./my_room.cfroom
```

---

## Quick Start (`cfroom_cli.py`)

```bash
# Pack a folder containing manifest.json and assets into a validated .cfroom
python3 creator-kit/cfroom_cli.py pack ./my_room_export ./my_room.cfroom

# Validate an existing .cfroom bundle (exit code 0 = valid, 1 = invalid)
python3 creator-kit/cfroom_cli.py validate ./my_room.cfroom

# Inspect manifest, GLB/TMJ stats, file list, VRAM estimate, and SHA-384
python3 creator-kit/cfroom_cli.py inspect ./my_room.cfroom

# Compute the SHA-384 digest for pinning scene_sha384
python3 creator-kit/cfroom_cli.py sha384 ./my_room.cfroom
```

Pass `--json` to `pack`, `validate`, or `inspect` for machine-readable CI output.

---

## 3D Room Packaging (Blender 4.x)

1. Build your geometry within these limits:
   - Keep total scene triangles at **`<= 75,000`**.
   - Keep each embedded texture at **`<= 2048×2048`**.
   - Keep total RGBA8 texture VRAM at **`<= 64 MiB`**.
   - Embed all textures and buffers inside the `.glb`. Do not use external URIs.
2. Add markers at the 3D cursor:
   - **Spawns:** Click **Add Spawn** to create `Spawn_01` .. `Spawn_16`.
   - **Seats:** Pick a type (`log`, `bench`, `stool`, `chair`, `stump`, `generic`) and click **Add Seat**.
   - **Audio Zones:** Set Zone ID and diameter, then click **Add AudioZone**. Scale sets width, depth, and height.
   - **Screens:** Click **Add Screen** to add a 16:9 `Screen_main` plane (`4.0m × 2.25m`).
   - **Ambient SFX:** Click **Add Ambient** (`Ambient_<sfx_id>_<nn>`, recommended `<= 4` per room).
   - **Colliders:** Select static floor, wall, or table meshes and click **Mark Selected as -col**.
3. Fill in `Scene ID` (lowercase `^[a-z0-9_]{1,64}$`), `Display Name`, `Theme Tag`, and `Export Folder`.
4. Click **Export .glb + manifest.json**.
5. Optional: Add `preview.png` (or `.webp`) and `meta.json` (author and license credits) to the export folder.
6. Pack the room and compute its digest:

```bash
python3 creator-kit/cfroom_cli.py pack ./campfire_export ./my_custom_room.cfroom
python3 creator-kit/cfroom_cli.py sha384 ./my_custom_room.cfroom
```

**Note:** Blender is Z-up (`+Y` forward, `+Z` up). glTF `Y-up` export maps `(x, y, z)` in Blender to `(x, z, -y)` in Godot. The addon converts marker coordinates in `manifest.json` on export.

---

## 2D Room Packaging (Tiled JSON `.tmj`)

1. Copy a starter template:
   - `tiled/campfire_2d_template.tmj` for `16×16` px tiles (default style).
   - `tiled/campfire_2d_32px_template.tmj` for `32×32` px tiles.
2. Keep these layer names:
   - `Ground` (`tilelayer`): Floor, terrain, rugs, and paths.
   - `Props` (`tilelayer`): Decorative tiles above the ground.
   - `Collisions` (`objectgroup`): Blocking rectangles named `*-col` (for example, `Firepit-col`, `Table-col`).
   - `Markers` (`objectgroup`): Point or rectangle objects:
     - `Spawn_01` .. `Spawn_16` (point; optional float `rotation_y`).
     - `Seat_<type>_<nn>` (point; optional string `seat_type` and float `rotation_y`).
     - `AudioZone_<id>` (rectangle).
     - `Screen_<id>` (rectangle, for example `Screen_main`).
     - `Ambient_<sfx_id>_<nn>` (point, for example `Ambient_campfire_01`).
3. Embed all tileset definitions inside the `.tmj` JSON. Do not use external `.tsx` files (`source`).
4. Place `.png` or `.webp` tileset images next to the `.tmj`. Use safe relative paths only (no `..`, leading `/`, backslashes, or URLs).
5. Export and validate the bundle:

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

| Prefix or Suffix | Purpose | Notes |
| :--- | :--- | :--- |
| `Spawn_01` .. `Spawn_16` | Player spawn points | At least 2, up to 16 occupants. |
| `Seat_<type>_<nn>` | Interactive seat anchor | For example: `Seat_log_01`, `Seat_stool_02`. |
| `AudioZone_<id>` | Acoustic voice-isolation bubble | Size controls radius. |
| `Screen_<id>` | Live video or game-share surface | `Screen_main` is the primary display. |
| `Ambient_<sfx_id>_<nn>` | Positional ambient SFX emitter | Recommended `<= 4` per room. |
| `*-col` | Static collision shape | Applied to blocking walls, props, and tables. |

---

## Validation and Safety Caps

`cfroom_cli.py` and Godot `CfroomValidator` enforce these exact checks:

| Scope | Rule or Limit |
| :--- | :--- |
| **Archive format** | Data-only ZIP (`STORED` or `DEFLATED`, unencrypted, no ZIP64, exact CD/LFH header and `flags` match, max `100:1` ratio above `64 KiB`). |
| **Max compressed size** | `32 MiB`. |
| **Max uncompressed size** | `64 MiB` (checked against both header and streamed bytes). |
| **Max entries** | `64` files. |
| **Max single entry** | `32 MiB`. |
| **Allowed extensions** | `.json`, `.glb`, `.tmj`, `.png`, `.webp` only (no scripts, shaders, or binaries). |
| **Path and symlink rules** | Reject `..`, leading `/`, `\`, null/control chars, Windows drive prefixes (`C:`), symlinks (`S_IFLNK`), and case-insensitive duplicates. |
| **`manifest.json`** | Required at root; `renderer` in `{"3d", "2d"}`; `scene_id` matches `^[a-z0-9_]{1,64}$`; `max_occupants` in `2..16`; `spawns`, `seats`, `screens`, `audio_zones` each `<= 64`. |
| **GLB v2 header and chunks** | Magic `0x46546C67`, version `2`, exact file length, 4-byte aligned in-bounds chunks (`JSON` first, optional `BIN`). |
| **GLB URIs** | No external `uri` fields on `buffers` or `images`. |
| **GLB geometry and scene caps** | Single-parent tree DAG (no cycles, no shared child nodes, no duplicate or parented scene roots), max depth `<= 32`, total instanced nodes `<= 512`, `nodes <= 512`, `meshes <= 256`, `materials <= 32`, `images <= 32`, recursive triangle sum `<= 75,000`. |
| **GLB image caps** | Each image `<= 2048×2048`; total RGBA8 VRAM (`sum(w * h * 4)`) `<= 64 MiB`. |
| **Tiled `.tmj` dimensions** | `tilewidth == tileheight` in `{16, 32}`, `width <= 128`, `height <= 128`. |
| **Tiled `.tmj` structure** | `layers <= 16` (including nested groups), `tilesets <= 8`. |
| **Tiled `.tmj` URIs** | Reject external `.tsx` (`source`), absolute paths, `..`, backslashes, or URL schemes. |
| **Tiled `.tmj` image caps** | Each tileset image must exist in the archive, `<= 2048×2048`, total RGBA8 VRAM `<= 32 MiB`. |

---

## Workshop and Community Licensing Rules

Every `.cfroom` pack shared in the Campfire Workshop or public hubs must obey these rules:

1. **Accepted asset licenses only:**
   - **Original Work** you made.
   - **`CC0-1.0`** (Public Domain Dedication).
   - **`CC-BY-4.0` or `CC-BY-3.0`** with author name, source URL, and license name in `meta.json`.
2. **Prohibited content:**
   - No ripped or copyrighted game assets, music, or textures without written permission.
   - No non-commercial (`NC`), no-derivatives (`ND`), or restricted assets unless the hub allows them.
   - No embedded code, scripts (`.gd`, `.py`, `.js`), custom shaders (`.gdshader`), binaries, or external network references.
3. **Recommended `meta.json` format:**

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

---

## License

Apache License 2.0 — see [`../LICENSE`](../LICENSE).
