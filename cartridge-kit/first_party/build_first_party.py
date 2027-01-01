#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile, PQ-sign, verify, install, and replay Campfire's 5 first-party cartridges."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
KIT_DIR = HERE.parent
SDK_DIR = KIT_DIR.parent
REPO_ROOT = SDK_DIR.parent
SRC_DIR = SDK_DIR / "python" / "src"
CLI_PATH = SDK_DIR / "tools" / "cfcart_cli.py"
INCLUDE_DIR = KIT_DIR / "include"
DIST_DIR = HERE / "dist"
PUB_OUT = HERE / "first_party_signer_pub.json"
DEFAULT_DEV_KEY = Path.home() / ".config" / "campfire" / "first_party_dev_signer.json"

CLIENT_INSTALL_DIR = REPO_ROOT / "campfire-client" / "assets" / "cartridges"
WEB_INSTALL_DIR = REPO_ROOT / "campfire-web" / "public" / "cartridges"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from campfire_sdk import cfcart, crypto

MAX_DRAW_COMMANDS = 2048
TEST_ROUND_SEED_HEX = "ab" * 48

CARTRIDGES: list[dict[str, Any]] = [
    {
        "source": "deck_52.c",
        "manifest": {
            "schema_version": 1,
            "cartridge_id": "deck_52",
            "name": "52-Card Deck Sandbox",
            "version": "1.0.0",
            "author": "campfire",
            "min_seats": 1,
            "max_seats": 8,
            "canvas_width": 320,
            "canvas_height": 240,
            "capabilities": [
                "canvas2d",
                "input",
                "sfx",
                "commit_reveal_rng",
                "private_seat_slice",
            ],
        },
        "replay": {
            "seats": 4,
            "local_seat": 0,
            "events": [
                {"action": "shuffle"},
                {"action": "deal", "all": 1},
                {"action": "draw", "seat": 0},
                {"action": "flip"},
                {"action": "pass", "from": 0, "to": 1},
            ],
            "private_slices": {
                "0": base64.b64encode(bytes([0, 14, 28, 42, 51])).decode("ascii"),
            },
        },
    },
    {
        "source": "liars_dice.c",
        "manifest": {
            "schema_version": 1,
            "cartridge_id": "liars_dice",
            "name": "Liar's Dice (Tavern Cup)",
            "version": "1.0.0",
            "author": "campfire",
            "min_seats": 2,
            "max_seats": 8,
            "canvas_width": 320,
            "canvas_height": 240,
            "capabilities": [
                "canvas2d",
                "input",
                "sfx",
                "commit_reveal_rng",
                "private_seat_slice",
            ],
        },
        "replay": {
            "seats": 4,
            "local_seat": 0,
            "events": [
                {"action": "bid", "seat": 0, "qty": 3, "face": 4},
                {"action": "liar", "seat": 1},
            ],
            "private_slices": {
                "0": base64.b64encode(bytes([1, 4, 4, 2, 6])).decode("ascii"),
            },
        },
    },
    {
        "source": "tavern_chess.c",
        "manifest": {
            "schema_version": 1,
            "cartridge_id": "tavern_chess",
            "name": "Tavern Chess & Checkers",
            "version": "1.0.0",
            "author": "campfire",
            "min_seats": 2,
            "max_seats": 2,
            "canvas_width": 320,
            "canvas_height": 240,
            "capabilities": ["canvas2d", "input", "sfx"],
        },
        "replay": {
            "seats": 2,
            "local_seat": 0,
            "events": [
                {"action": "move", "fx": 4, "fy": 6, "tx": 4, "ty": 4},
                {"action": "move", "fx": 4, "fy": 1, "tx": 4, "ty": 3},
                {"action": "toggle_mode"},
                {"action": "move", "fx": 2, "fy": 5, "tx": 3, "ty": 4},
            ],
            "private_slices": {},
        },
    },
    {
        "source": "hearth_battlemap.c",
        "manifest": {
            "schema_version": 1,
            "cartridge_id": "hearth_battlemap",
            "name": "Tactical Hearth Battlemap",
            "version": "1.0.0",
            "author": "campfire",
            "min_seats": 1,
            "max_seats": 8,
            "canvas_width": 320,
            "canvas_height": 240,
            "capabilities": ["canvas2d", "input", "sfx", "private_seat_slice"],
        },
        "replay": {
            "seats": 4,
            "local_seat": 0,
            "events": [
                {"action": "move", "token": 0, "x": 3, "y": 2},
                {"action": "toggle_grid"},
                {"action": "toggle_dice_tray"},
                {"action": "toggle_turn_tracker"},
                {"action": "fog", "x": 6, "y": 3, "hidden": 1},
            ],
            "private_slices": {
                "0": base64.b64encode(bytes([0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])).decode("ascii"),
            },
        },
    },
    {
        "source": "pixel_coaster.c",
        "manifest": {
            "schema_version": 1,
            "cartridge_id": "pixel_coaster",
            "name": "Shared 64x64 Pixel Coaster",
            "version": "1.0.0",
            "author": "campfire",
            "min_seats": 1,
            "max_seats": 8,
            "canvas_width": 256,
            "canvas_height": 256,
            "capabilities": ["canvas2d", "input", "sfx"],
        },
        "replay": {
            "seats": 4,
            "local_seat": 0,
            "events": [
                {"action": "color", "slot": 11},
                {"action": "paint", "x": 10, "y": 10},
                {"action": "paint", "x": 11, "y": 10},
                {"action": "tool", "tool": "eraser"},
                {"action": "paint", "x": 10, "y": 10},
            ],
            "private_slices": {},
        },
    },
]


def load_or_create_keypair(key_path: Path) -> tuple[bytes, bytes, str]:
    flags_r = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if key_path.exists() or key_path.is_symlink():
        fd = os.open(str(key_path), flags_r)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"Signer key path is not a regular file: {key_path}")
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise RuntimeError(f"Signer key file is not owned by current user: {key_path}")
            if (st.st_mode & 0o077) != 0:
                raise RuntimeError(
                    f"Signer key file permissions are too open ({oct(st.st_mode & 0o777)}); expected 0o600: {key_path}"
                )
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = -1
                data = json.load(fh)
        finally:
            if fd >= 0:
                os.close(fd)
        sig_priv = crypto.b64_decode(data["sig_priv_b64"])
        sig_pub = crypto.b64_decode(data["sig_pub_b64"])
    else:
        kp = crypto.sig_keygen()
        sig_priv = kp.private_key
        sig_pub = kp.public_key
        fp = hashlib.sha384(sig_pub).hexdigest()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(key_path.parent, 0o700)
        except OSError:
            pass
        payload = {
            "suite": crypto.PQC_SUITE_VERSION,
            "note": "Dev-only first-party signer private key. DO NOT COMMIT.",
            "sig_pub_b64": crypto.b64_encode(sig_pub),
            "sig_priv_b64": crypto.b64_encode(sig_priv),
            "signer_fp_sha384": fp,
        }
        flags_w = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(key_path), flags_w, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = -1
                fh.write(json.dumps(payload, indent=2) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if fd >= 0:
                os.close(fd)

    fp = hashlib.sha384(sig_pub).hexdigest()
    pub_record = {
        "suite": crypto.PQC_SUITE_VERSION,
        "first_party_cartridge_signer_fp_sha384": fp,
        "first_party_cartridge_signer_pub_b64": crypto.b64_encode(sig_pub),
    }
    PUB_OUT.write_text(json.dumps(pub_record, indent=2) + "\n", encoding="utf-8")
    return sig_priv, sig_pub, fp


def compile_wasm(src_path: Path, wasm_path: Path) -> bytes:
    cmd = [
        "clang",
        "--target=wasm32",
        "-O2",
        "-nostdlib",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-mcpu=mvp",
        "-mno-bulk-memory",
        "-mno-sign-ext",
        "-mno-nontrapping-fptoint",
        "-mno-simd128",
        f"-I{INCLUDE_DIR}",
        f"-I{HERE}",
        "-Wl,--no-entry",
        "-Wl,--export=memory",
        "-Wl,--export=cf_io_buf",
        "-Wl,--export=cf_io_cap",
        "-Wl,--export=cf_init",
        "-Wl,--export=cf_on_input",
        "-Wl,--export=cf_on_state_sync",
        "-Wl,--export=cf_render",
        "-Wl,--max-memory=1048576",
        "-Wl,--allow-undefined",
        "-o",
        str(wasm_path),
        str(src_path),
    ]
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang failed for {src_path.name}:\n{proc.stderr or proc.stdout}")
    return wasm_path.read_bytes()


def replay_cartridge(archive_path: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cf_fp_replay_") as tmp:
        tmp_dir = Path(tmp)
        events_path = tmp_dir / "events.json"
        slices_path = tmp_dir / "slices.json"
        events_path.write_text(json.dumps(cfg["events"]), encoding="utf-8")
        cmd = [
            sys.executable,
            str(CLI_PATH),
            "replay",
            str(archive_path),
            "--events",
            str(events_path),
            "--round-seed-hex",
            TEST_ROUND_SEED_HEX,
            "--seats",
            str(cfg["seats"]),
            "--local-seat",
            str(cfg["local_seat"]),
        ]
        if cfg["private_slices"]:
            slices_path.write_text(json.dumps(cfg["private_slices"]), encoding="utf-8")
            cmd.extend(["--private-slices", str(slices_path)])
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"cfcart_cli replay failed for {archive_path.name}:\n{proc.stderr or proc.stdout}"
            )
        result = json.loads(proc.stdout)
        if not result.get("ok"):
            raise RuntimeError(f"Replay returned not ok for {archive_path.name}")
        if result["draw_count"] > MAX_DRAW_COMMANDS:
            raise RuntimeError(
                f"{archive_path.name} exceeded draw cap: {result['draw_count']} > {MAX_DRAW_COMMANDS}"
            )
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & PQ-sign first-party .cfcart cartridges.")
    parser.add_argument(
        "--key-file",
        type=Path,
        default=DEFAULT_DEV_KEY,
        help="Path to dev Hybrid PQ signing keypair JSON (kept outside repo by default).",
    )
    args = parser.parse_args()

    sig_priv, sig_pub, signer_fp = load_or_create_keypair(args.key_file)
    signer_pub_b64 = crypto.b64_encode(sig_pub)

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    CLIENT_INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    WEB_INSTALL_DIR.mkdir(parents=True, exist_ok=True)

    summary: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="cf_fp_build_") as tmp:
        tmp_dir = Path(tmp)
        for entry in CARTRIDGES:
            manifest = entry["manifest"]
            cid = manifest["cartridge_id"]
            src_path = HERE / entry["source"]
            wasm_path = tmp_dir / f"{cid}.wasm"
            out_path = DIST_DIR / f"{cid}.cfcart"

            wasm_bytes = compile_wasm(src_path, wasm_path)
            cfcart.pack_cfcart(
                manifest,
                wasm_bytes,
                out_path,
                sig_priv=sig_priv,
                sig_pub=sig_pub,
            )
            verified = cfcart.verify_cfcart(out_path, trusted_fingerprints=[signer_fp])
            replay = replay_cartridge(out_path, entry["replay"])

            shutil.copy2(out_path, CLIENT_INSTALL_DIR / out_path.name)
            shutil.copy2(out_path, WEB_INSTALL_DIR / out_path.name)

            summary.append(
                {
                    "cartridge_id": cid,
                    "archive_bytes": out_path.stat().st_size,
                    "wasm_bytes": verified.wasm_report.size_bytes,
                    "memory_pages": f"{verified.wasm_report.memory_min_pages}/{verified.wasm_report.memory_max_pages}",
                    "imports": [f"{m}.{n}" for m, n in verified.wasm_report.imports],
                    "draw_count": replay["draw_count"],
                    "sfx_count": len(replay["sfx_log"]),
                    "emitted_states": len(replay["emitted_states"]),
                    "archive_sha384": verified.archive_sha384,
                    "wasm_sha384": verified.wasm_sha384,
                    "manifest_sha384": verified.manifest_sha384,
                }
            )

    print(
        json.dumps(
            {
                "status": "ok",
                "FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384": signer_fp,
                "FIRST_PARTY_CARTRIDGE_SIGNER_PUB_B64": signer_pub_b64,
                "pub_file": str(PUB_OUT),
                "installed_dirs": [str(CLIENT_INSTALL_DIR), str(WEB_INSTALL_DIR)],
                "cartridges": summary,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
