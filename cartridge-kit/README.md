# Campfire `.cfcart` Cartridge Creator Kit

Build zero-trust, deterministic WebAssembly 1.0 MVP multiplayer tabletop cartridges
that execute identically in both **`campfire-client` (Godot Desktop)** and
**`campfire-web` (Browser/PWA)**.

## Package Structure (`.cfcart`)

A `.cfcart` file is a reproducible ZIP archive (`<= 2 MiB` / `2_097_152` bytes)
containing **strictly 3 files** with no subdirectories, symlinks, or path traversal:

| File | Max Size | Purpose |
| --- | --- | --- |
| `manifest.json` | `16 KiB` | Schema v1 metadata, seat bounds, canvas size, capabilities, `wasm_sha384` |
| `cartridge.wasm` | `2 MiB` | WASM 1.0 MVP binary importing only `"campfire"` ABI functions |
| `signature.json` | `16 KiB` | Hybrid `Ed25519 + ML-DSA-65` signature over `CARTRIDGE_PACK_SIG_DOMAIN` |

### `manifest.json` Schema (v1)

```json
{
  "schema_version": 1,
  "cartridge_id": "tavern_demo",
  "name": "Tavern Demo",
  "version": "1.0.0",
  "author": "campfire",
  "min_seats": 1,
  "max_seats": 4,
  "canvas_width": 256,
  "canvas_height": 256,
  "wasm_sha384": "<96 lowercase hex chars>",
  "capabilities": ["canvas2d", "input", "sfx", "commit_reveal_rng", "private_seat_slice"]
}
```

Allowed `capabilities`: `canvas2d`, `input`, `sfx`, `commit_reveal_rng`, `private_seat_slice`.

## Hard Capability Sandbox Limits

- **No WASI**, filesystem, network, clock, thread, or OS imports.
- Only imports from module `"campfire"` matching the **exact 10 ABI functions** below.
- Exactly **1 linear memory** with an explicit maximum limit `<= 256` pages (`16 MiB`).
- Per-tick instruction/fuel metering aborts runaway execution in `< 4 ms`.
- All multiplayer state deltas are PQ E2EE (`AES-256-GCM` + `Ed25519 + ML-DSA-65`).
- Private seat hands use per-seat `ML-KEM-768`-wrapped slices (`private_seat_slice`).
- Shared randomness uses commit-reveal `HMAC-SHA384` seeds (`commit_reveal_rng`).

## Host Imports (module `"campfire"`)

| Function | Signature | Description |
| --- | --- | --- |
| `clear` | `(color_slot: i32) -> void` | Clear the virtual canvas to a semantic palette slot |
| `draw_rect` | `(x, y, w, h, color_slot, filled: i32) -> void` | Draw a filled or outlined rectangle |
| `draw_circle` | `(cx, cy, r, color_slot, filled: i32) -> void` | Draw a filled or outlined circle |
| `draw_line` | `(x0, y0, x1, y1, color_slot, thickness: i32) -> void` | Draw a line segment |
| `draw_text` | `(x, y, ptr, len, color_slot, size: i32) -> void` | Draw UTF-8 text from linear memory |
| `draw_pixel` | `(x, y, color_slot: i32) -> void` | Set a single pixel (great for `64x64` coasters) |
| `play_sfx` | `(sfx_id: i32) -> void` | Trigger a built-in UI sound cue |
| `emit_state` | `(ptr, len: i32) -> void` | Emit an updated canonical state buffer to host |
| `get_private_slice` | `(seat_index, dst_ptr, max_len: i32) -> i32` | Copy this seat's private hand bytes into linear memory |
| `get_rng_u32` | `(index: i32) -> i32` | Read deterministic `SHA-384(round_seed \|\| u32_be(index))` |

## Required Module Exports

- `memory` (linear memory, `max <= 256` pages)
- `cf_io_buf() -> i32` (or exported global): pointer to shared I/O scratch buffer
- `cf_io_cap() -> i32` (or exported global): byte capacity of `cf_io_buf`
- `cf_init(seat_count: i32, local_seat: i32) -> void`
- `cf_on_input(ptr: i32, len: i32) -> void`
- `cf_on_state_sync(ptr: i32, len: i32) -> void`
- `cf_render() -> void`

## Semantic Palette Slots (`0..15`)

Colors use theme-aware semantic slots so cartridges look cohesive across every Campfire theme:

| Slot | Role | Slot | Role |
| --- | --- | --- | --- |
| `0` | Background / Table Surface | `8` | Highlight / Selection |
| `1` | Surface Alt / Panel | `9` | Suit Red / Alert |
| `2` | Border / Grid Line | `10` | Suit Dark / Shadow |
| `3` | Primary Text | `11` | Token Blue |
| `4` | Muted Text | `12` | Token Green |
| `5` | Accent / Ember | `13` | Token Amber |
| `6` | Success / Valid Move | `14` | Token Violet |
| `7` | Danger / Error | `15` | Card Face / Paper |

## Build Commands

### C (clang / wasi-sdk or llvm-wasm)

```bash
clang --target=wasm32 -nostdlib -O2 -Icartridge-kit/include \
  -Wl,--no-entry \
  -Wl,--export=memory -Wl,--export=cf_io_buf -Wl,--export=cf_io_cap \
  -Wl,--export=cf_init -Wl,--export=cf_on_input -Wl,--export=cf_on_state_sync \
  -Wl,--export=cf_render \
  -Wl,--max-memory=1048576 -Wl,--allow-undefined \
  -o cartridge.wasm cartridge-kit/templates/c/starter.c
```

### Rust

```bash
cd cartridge-kit/templates/rust
cargo build --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/campfire_cartridge_starter.wasm ../../../cartridge.wasm
```

### TinyGo

```bash
tinygo build -target=wasm -no-debug -panic=trap \
  -o cartridge.wasm cartridge-kit/templates/tinygo/main.go
```

### AssemblyScript

```bash
npx asc cartridge-kit/templates/assemblyscript/index.ts \
  --target release --runtime stub --exportRuntime \
  --maximumMemory 16 -o cartridge.wasm
```

## Pack, Sign, Verify, Inspect & Replay

```bash
python3 tools/cfcart_cli.py pack \
  --manifest manifest.json --wasm cartridge.wasm --key signer_key.json \
  --output tavern_demo.cfcart

python3 tools/cfcart_cli.py verify tavern_demo.cfcart
python3 tools/cfcart_cli.py inspect tavern_demo.cfcart
python3 tools/cfcart_cli.py replay tavern_demo.cfcart --seats 2 --local-seat 0
```
