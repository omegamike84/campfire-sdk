#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Campfire `.cfcart` cartridge CLI: pack, sign, verify, inspect, and replay.

The ``replay`` subcommand executes ``cartridge.wasm`` deterministically inside
Node.js ``WebAssembly`` with strictly the 10 ``"campfire"`` host ABI imports
and zero WASI / filesystem / network / clock capabilities.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# Allow running directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "python" / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from campfire_sdk import cfcart, crypto

_REPLAY_NODE_SCRIPT = r"""
import { readFileSync } from "node:fs";

const args = JSON.parse(readFileSync(process.argv[2], "utf8"));
const wasmBytes = readFileSync(args.wasmPath);
const inputs = Array.isArray(args.inputs) ? args.inputs : [];
const rngValues = Array.isArray(args.rngValues) ? args.rngValues : [];
const privateSlices = args.privateSlices && typeof args.privateSlices === "object"
  ? args.privateSlices
  : {};
const seatCount = Number.isInteger(args.seatCount) ? args.seatCount : 2;
const localSeat = Number.isInteger(args.localSeat) ? args.localSeat : 0;

let memory = null;
const drawLog = [];
const sfxLog = [];
const emittedStates = [];

function readMemBytes(ptr, len) {
  const view = new Uint8Array(memory.buffer);
  if (ptr < 0 || len < 0 || ptr + len > view.length) {
    throw new Error(`Out-of-bounds memory read: ptr=${ptr} len=${len} size=${view.length}`);
  }
  return view.subarray(ptr, ptr + len);
}

function writeMemBytes(ptr, bytes) {
  const view = new Uint8Array(memory.buffer);
  if (ptr < 0 || ptr + bytes.length > view.length) {
    throw new Error(`Out-of-bounds memory write: ptr=${ptr} len=${bytes.length} size=${view.length}`);
  }
  view.set(bytes, ptr);
}

const campfireImports = {
  clear(colorSlot) {
    drawLog.push({ op: "clear", color: colorSlot >>> 0 });
  },
  draw_rect(x, y, w, h, colorSlot, filled) {
    drawLog.push({ op: "draw_rect", x, y, w, h, color: colorSlot >>> 0, filled: filled !== 0 });
  },
  draw_circle(cx, cy, r, colorSlot, filled) {
    drawLog.push({ op: "draw_circle", cx, cy, r, color: colorSlot >>> 0, filled: filled !== 0 });
  },
  draw_line(x0, y0, x1, y1, colorSlot, thickness) {
    drawLog.push({ op: "draw_line", x0, y0, x1, y1, color: colorSlot >>> 0, thickness });
  },
  draw_text(x, y, ptr, len, colorSlot, size) {
    const text = new TextDecoder("utf-8").decode(readMemBytes(ptr, len));
    drawLog.push({ op: "draw_text", x, y, text, color: colorSlot >>> 0, size });
  },
  draw_pixel(x, y, colorSlot) {
    drawLog.push({ op: "draw_pixel", x, y, color: colorSlot >>> 0 });
  },
  play_sfx(sfxId) {
    sfxLog.push(sfxId >>> 0);
  },
  emit_state(ptr, len) {
    const raw = readMemBytes(ptr, len);
    emittedStates.push(Buffer.from(raw).toString("base64"));
  },
  get_private_slice(seatIndex, dstPtr, maxLen) {
    const key = String(seatIndex >>> 0);
    const b64 = privateSlices[key];
    if (typeof b64 !== "string") return 0;
    const raw = Buffer.from(b64, "base64");
    const n = Math.min(raw.length, maxLen >>> 0);
    writeMemBytes(dstPtr, raw.subarray(0, n));
    return n;
  },
  get_rng_u32(index) {
    const idx = index >>> 0;
    if (idx < rngValues.length) return rngValues[idx] >>> 0;
    return 0;
  },
};

const { instance } = await WebAssembly.instantiate(wasmBytes, { campfire: campfireImports });
const ex = instance.exports;
memory = ex.memory;

const ioBufPtr = typeof ex.cf_io_buf === "function" ? ex.cf_io_buf() : ex.cf_io_buf.value;
const ioCap = typeof ex.cf_io_cap === "function" ? ex.cf_io_cap() : ex.cf_io_cap.value;

if (typeof ex.cf_init === "function") {
  ex.cf_init(seatCount, localSeat);
}

for (const ev of inputs) {
  const payload = Buffer.from(
    typeof ev === "string" ? ev : JSON.stringify(ev),
    "utf8",
  );
  if (payload.length > ioCap) {
    throw new Error(`Input event (${payload.length} B) exceeds cf_io_cap (${ioCap} B)`);
  }
  writeMemBytes(ioBufPtr, payload);
  ex.cf_on_input(ioBufPtr, payload.length);
}

if (typeof ex.cf_render === "function") {
  ex.cf_render();
}

console.log(JSON.stringify({
  ok: true,
  io_buf: ioBufPtr,
  io_cap: ioCap,
  draw_count: drawLog.length,
  draw_log: drawLog,
  sfx_log: sfxLog,
  emitted_states: emittedStates,
}));
"""


def _load_keypair(key_path: str | Path) -> tuple[bytes, bytes]:
    data = json.loads(Path(key_path).read_text(encoding="utf-8"))
    priv_b64 = data.get("ik_sig_priv_b64") or data.get("sig_priv_b64")
    pub_b64 = data.get("ik_sig_pub_b64") or data.get("sig_pub_b64")
    if not isinstance(priv_b64, str) or not priv_b64:
        raise cfcart.CfcartError("Key JSON must contain 'ik_sig_priv_b64' (or 'sig_priv_b64')")
    sig_priv = crypto.b64_decode(priv_b64)
    sig_pub = crypto.b64_decode(pub_b64) if isinstance(pub_b64, str) and pub_b64 else None
    if sig_pub is None:
        sig_pub = crypto.sig_public_from_private(sig_priv)
    return sig_priv, sig_pub


def _cmd_pack(args: argparse.Namespace) -> int:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    wasm_bytes = Path(args.wasm).read_bytes()
    sig_priv, sig_pub = _load_keypair(args.key)
    verified = cfcart.pack_cfcart(
        manifest,
        wasm_bytes,
        args.output,
        sig_priv=sig_priv,
        sig_pub=sig_pub,
    )
    print(
        json.dumps(
            {
                "status": "packed",
                "output": str(args.output),
                "cartridge_id": verified.manifest.cartridge_id,
                "version": verified.manifest.version,
                "wasm_sha384": verified.wasm_sha384,
                "signer_fp_sha384": verified.signature.signer_fp_sha384,
            },
            indent=2,
        )
    )
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    sig_priv, sig_pub = _load_keypair(args.key)
    out = args.output or args.input
    verified = cfcart.sign_cfcart(args.input, out, sig_priv=sig_priv, sig_pub=sig_pub)
    print(
        json.dumps(
            {
                "status": "signed",
                "output": str(out),
                "signer_fp_sha384": verified.signature.signer_fp_sha384,
                "archive_sha384": verified.archive_sha384,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    trusted = args.trust_fp if args.trust_fp else None
    verified = cfcart.verify_cfcart(args.input, trusted_fingerprints=trusted)
    print(
        json.dumps(
            {
                "status": "valid",
                "cartridge_id": verified.manifest.cartridge_id,
                "version": verified.manifest.version,
                "wasm_sha384": verified.wasm_sha384,
                "manifest_sha384": verified.manifest_sha384,
                "signer_fp_sha384": verified.signature.signer_fp_sha384,
            },
            indent=2,
        )
    )
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    info = cfcart.inspect_cfcart(args.input)
    print(json.dumps(info, indent=2))
    return 0


def _run_replay(
    wasm_bytes: bytes,
    *,
    inputs: list[Any],
    round_seed_hex: str | None = None,
    seat_count: int = 2,
    local_seat: int = 0,
    private_slices: dict[str, str] | None = None,
) -> dict[str, Any]:
    cfcart.validate_wasm_module(wasm_bytes)
    rng_values: list[int] = []
    if round_seed_hex:
        seed_bytes = bytes.fromhex(round_seed_hex)
        rng_values = [crypto.derive_rng_u32(seed_bytes, i) for i in range(64)]

    with tempfile.TemporaryDirectory(prefix="cfcart_replay_") as tmp:
        tmp_dir = Path(tmp)
        wasm_path = tmp_dir / "cartridge.wasm"
        cfg_path = tmp_dir / "config.json"
        runner_path = tmp_dir / "replay.mjs"
        wasm_path.write_bytes(wasm_bytes)
        runner_path.write_text(_REPLAY_NODE_SCRIPT, encoding="utf-8")
        cfg_path.write_text(
            json.dumps(
                {
                    "wasmPath": str(wasm_path),
                    "inputs": inputs,
                    "rngValues": rng_values,
                    "seatCount": seat_count,
                    "localSeat": local_seat,
                    "privateSlices": private_slices or {},
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["node", str(runner_path), str(cfg_path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            raise cfcart.CfcartError(f"Replay failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return dict(json.loads(proc.stdout))


def _cmd_replay(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    if in_path.suffix == ".cfcart":
        verified = cfcart.verify_cfcart(in_path)
        wasm_bytes = verified.wasm_bytes
    else:
        wasm_bytes = in_path.read_bytes()

    inputs: list[Any] = []
    if args.events:
        loaded = json.loads(Path(args.events).read_text(encoding="utf-8"))
        if not isinstance(loaded, list):
            raise cfcart.CfcartError("--events JSON file must contain a JSON array")
        inputs = loaded

    private_slices: dict[str, str] = {}
    if args.private_slices:
        loaded_slices = json.loads(Path(args.private_slices).read_text(encoding="utf-8"))
        if not isinstance(loaded_slices, dict):
            raise cfcart.CfcartError("--private-slices JSON file must contain a JSON object")
        private_slices = {str(k): str(v) for k, v in loaded_slices.items()}

    result = _run_replay(
        wasm_bytes,
        inputs=inputs,
        round_seed_hex=args.round_seed_hex,
        seat_count=args.seats,
        local_seat=args.local_seat,
        private_slices=private_slices,
    )
    print(json.dumps(result, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfcart_cli.py",
        description="Pack, PQ-sign, verify, inspect, and replay Campfire .cfcart cartridges.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="Validate, PQ-sign, and pack a .cfcart archive")
    p_pack.add_argument("--manifest", required=True, help="Path to manifest.json")
    p_pack.add_argument("--wasm", required=True, help="Path to cartridge.wasm")
    p_pack.add_argument("--key", required=True, help="Path to signing keypair JSON")
    p_pack.add_argument("--output", required=True, help="Output .cfcart file path")
    p_pack.set_defaults(func=_cmd_pack)

    p_sign = sub.add_parser("sign", help="Re-sign an existing .cfcart archive")
    p_sign.add_argument("input", help="Input .cfcart path")
    p_sign.add_argument("--key", required=True, help="Path to signing keypair JSON")
    p_sign.add_argument("--output", help="Output .cfcart path (defaults to in-place)")
    p_sign.set_defaults(func=_cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify a .cfcart archive")
    p_verify.add_argument("input", help="Path to .cfcart archive")
    p_verify.add_argument(
        "--trust-fp",
        action="append",
        help="Trusted signer SHA-384 fingerprint (repeatable)",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_inspect = sub.add_parser("inspect", help="Inspect a verified .cfcart archive")
    p_inspect.add_argument("input", help="Path to .cfcart archive")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_replay = sub.add_parser("replay", help="Headless deterministic WASM replay via Node.js")
    p_replay.add_argument("input", help="Path to .cfcart archive or raw .wasm file")
    p_replay.add_argument("--events", help="Optional JSON array of input event payloads")
    p_replay.add_argument("--round-seed-hex", help="Optional 48-byte round seed hex for RNG")
    p_replay.add_argument("--seats", type=int, default=2, help="Seat count passed to cf_init")
    p_replay.add_argument("--local-seat", type=int, default=0, help="Local seat index for cf_init")
    p_replay.add_argument("--private-slices", help="Optional JSON map of seat_index -> base64")
    p_replay.set_defaults(func=_cmd_replay)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except cfcart.CfcartError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
