"""Campfire `.cfcart` cartridge validator, packer, and PQ signer (Apache-2.0).

Enforces the Phase 13 zero-trust capability sandbox for WebAssembly 1.0 MVP
cartridges executed identically across ``campfire-client`` (Godot) and
``campfire-web`` (browser):

- Archive size ``<= 2 MiB`` (``2_097_152`` bytes), strictly 3 files:
  ``manifest.json``, ``cartridge.wasm``, ``signature.json``.
- No path traversal, symlinks, encrypted entries, duplicate entries, or
  unbounded decompression.
- ``manifest.json`` (``<= 16 KiB``) schema v1 validation and SHA-384 binding.
- Static WASM 1.0 MVP binary validator:
  - Magic ``\\0asm`` + version ``1``.
  - Only function imports from module ``"campfire"`` matching the exact 10 ABI
    imports (no WASI, no filesystem/network/clock/thread/OS syscalls).
  - Exactly 1 linear memory with an explicit maximum ``<= 256`` pages (16 MiB).
  - All 7 required exports present (``memory``, ``cf_io_buf``, ``cf_io_cap``,
    ``cf_init``, ``cf_on_input``, ``cf_on_state_sync``, ``cf_render``).
- ``signature.json`` (``<= 16 KiB``) Hybrid Ed25519 + ML-DSA-65 signature
  verified under ``CARTRIDGE_PACK_SIG_DOMAIN``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import os
import re
import stat
import struct
import tempfile
import zipfile
import zlib
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from campfire_sdk import crypto

CFCART_MAX_ARCHIVE_BYTES: Final[int] = 2 * 1024 * 1024  # 2_097_152 B
CFCART_MAX_MANIFEST_BYTES: Final[int] = 16 * 1024  # 16_384 B
CFCART_MAX_SIGNATURE_BYTES: Final[int] = 16 * 1024  # 16_384 B
CFCART_MAX_WASM_BYTES: Final[int] = 2 * 1024 * 1024  # 2_097_152 B
CFCART_MAX_MEMORY_PAGES: Final[int] = 256  # 16 MiB (64 KiB / page)
CFCART_SCHEMA_VERSION: Final[int] = 1

CFCART_REQUIRED_FILES: Final[frozenset[str]] = frozenset(
    {"manifest.json", "cartridge.wasm", "signature.json"}
)
CFCART_ALLOWED_CAPABILITIES: Final[frozenset[str]] = frozenset(
    {"canvas2d", "input", "sfx", "commit_reveal_rng", "private_seat_slice"}
)
CFCART_ALLOWED_IMPORT_MODULE: Final[str] = "campfire"
CFCART_ALLOWED_IMPORTS: Final[frozenset[str]] = frozenset(
    {
        "clear",
        "draw_rect",
        "draw_circle",
        "draw_line",
        "draw_text",
        "draw_pixel",
        "play_sfx",
        "emit_state",
        "get_private_slice",
        "get_rng_u32",
    }
)
CFCART_REQUIRED_EXPORTS: Final[frozenset[str]] = frozenset(
    {
        "memory",
        "cf_io_buf",
        "cf_io_cap",
        "cf_init",
        "cf_on_input",
        "cf_on_state_sync",
        "cf_render",
    }
)

_WASM_MAGIC_HEADER: Final[bytes] = b"\x00asm\x01\x00\x00\x00"
_CARTRIDGE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9_]{1,48}$")
_HEX_SHA384_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")
_CONTROL_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")
_ALLOWED_ZIP_METHODS: Final[frozenset[int]] = frozenset(
    {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
)
_REPRODUCIBLE_ZIP_DATE: Final[tuple[int, int, int, int, int, int]] = (2026, 1, 1, 0, 0, 0)

# WASM binary section IDs
_SEC_CUSTOM: Final[int] = 0
_SEC_TYPE: Final[int] = 1
_SEC_IMPORT: Final[int] = 2
_SEC_FUNCTION: Final[int] = 3
_SEC_MEMORY: Final[int] = 5
_SEC_GLOBAL: Final[int] = 6
_SEC_EXPORT: Final[int] = 7
_SEC_START: Final[int] = 8
_SEC_DATACOUNT: Final[int] = 12
_SEC_MAX_KNOWN: Final[int] = 12

# WASM value / import / export tags
_VAL_I32: Final[int] = 0x7F
_KIND_FUNC: Final[int] = 0x00
_KIND_MEMORY: Final[int] = 0x02
_KIND_GLOBAL: Final[int] = 0x03

# Exact 10 ABI import signatures matching campfire_cart.h, wasm_runtime.cpp & wasm_cartridge_host.js
_WasmFuncSig = tuple[tuple[int, ...], tuple[int, ...]]

CFCART_ABI_IMPORT_SIGNATURES: Final[dict[str, _WasmFuncSig]] = {
    "clear": ((_VAL_I32,), ()),
    "draw_rect": ((_VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32), ()),
    "draw_circle": ((_VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32), ()),
    "draw_line": ((_VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32), ()),
    "draw_text": ((_VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32, _VAL_I32), ()),
    "draw_pixel": ((_VAL_I32, _VAL_I32, _VAL_I32), ()),
    "play_sfx": ((_VAL_I32,), ()),
    "emit_state": ((_VAL_I32, _VAL_I32), ()),
    "get_private_slice": ((_VAL_I32, _VAL_I32, _VAL_I32), (_VAL_I32,)),
    "get_rng_u32": ((_VAL_I32,), (_VAL_I32,)),
}

_REQUIRED_FUNC_EXPORT_SIGNATURES: Final[dict[str, _WasmFuncSig]] = {
    "cf_init": ((_VAL_I32, _VAL_I32), ()),
    "cf_on_input": ((_VAL_I32, _VAL_I32), ()),
    "cf_on_state_sync": ((_VAL_I32, _VAL_I32), ()),
    "cf_render": ((), ()),
}
_IO_FUNC_SIGNATURE: Final[_WasmFuncSig] = ((), (_VAL_I32,))


class CfcartError(ValueError):
    """Raised when a `.cfcart` package, manifest, WASM binary, or signature is invalid."""


@dataclass(frozen=True, slots=True)
class CfcartManifest:
    schema_version: int
    cartridge_id: str
    name: str
    version: str
    author: str
    min_seats: int
    max_seats: int
    canvas_width: int
    canvas_height: int
    wasm_sha384: str
    capabilities: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "cartridge_id": self.cartridge_id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "min_seats": self.min_seats,
            "max_seats": self.max_seats,
            "canvas_width": self.canvas_width,
            "canvas_height": self.canvas_height,
            "wasm_sha384": self.wasm_sha384,
            "capabilities": list(self.capabilities),
        }


@dataclass(frozen=True, slots=True)
class CfcartSignature:
    suite: str
    signer_pub_b64: str
    signer_fp_sha384: str
    sig_b64: str

    def to_dict(self) -> dict[str, str]:
        return {
            "suite": self.suite,
            "signer_pub_b64": self.signer_pub_b64,
            "signer_fp_sha384": self.signer_fp_sha384,
            "sig_b64": self.sig_b64,
        }


@dataclass(frozen=True, slots=True)
class WasmValidationReport:
    size_bytes: int
    sha384: str
    imports: tuple[tuple[str, str], ...]
    exports: tuple[tuple[str, int], ...]
    memory_min_pages: int
    memory_max_pages: int


@dataclass(frozen=True, slots=True)
class VerifiedCfcart:
    manifest: CfcartManifest
    signature: CfcartSignature
    wasm_report: WasmValidationReport
    manifest_bytes: bytes
    wasm_bytes: bytes
    signature_bytes: bytes
    manifest_sha384: str
    wasm_sha384: str
    archive_sha384: str


# ---------------------------------------------------------------------------
# Strict binary reader / LEB128 helpers for WASM 1.0 MVP
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _read_u32_leb(data: bytes, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= end:
            raise CfcartError("Truncated LEB128 u32 in cartridge.wasm")
        byte = data[pos]
        pos += 1
        if shift == 28 and (byte & 0xF0) != 0:
            raise CfcartError("Overflowing LEB128 u32 in cartridge.wasm")
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise CfcartError("Overlong LEB128 u32 in cartridge.wasm")


def _read_wasm_name(data: bytes, pos: int, end: int) -> tuple[str, int]:
    length, pos = _read_u32_leb(data, pos, end)
    if pos + length > end:
        raise CfcartError("Truncated UTF-8 name in cartridge.wasm")
    raw = data[pos : pos + length]
    pos += length
    try:
        return raw.decode("utf-8"), pos
    except UnicodeDecodeError as exc:
        raise CfcartError("Invalid UTF-8 name in cartridge.wasm") from exc


def _skip_leb(data: bytes, pos: int, end: int, max_bytes: int) -> int:
    for _ in range(max_bytes):
        if pos >= end:
            raise CfcartError("Truncated LEB128 in cartridge.wasm")
        byte = data[pos]
        pos += 1
        if (byte & 0x80) == 0:
            return pos
    raise CfcartError("Overlong LEB128 in cartridge.wasm")


def _walk_init_expr(data: bytes, pos: int, end: int) -> int:
    while pos < end:
        op = data[pos]
        pos += 1
        if op == 0x0B:
            return pos
        if op in (0x23, 0x41):  # global.get / i32.const
            pos = _skip_leb(data, pos, end, 5)
        elif op == 0x42:  # i64.const
            pos = _skip_leb(data, pos, end, 10)
        elif op == 0x43:  # f32.const
            pos += 4
        elif op == 0x44:  # f64.const
            pos += 8
        else:
            raise CfcartError(f"Unsupported init expression opcode 0x{op:02x} in cartridge.wasm")
        if pos > end:
            raise CfcartError("Truncated init expression in cartridge.wasm")
    raise CfcartError("Unterminated init expression in cartridge.wasm")


def _parse_wasm_types(data: bytes, start: int, end: int) -> list[_WasmFuncSig]:
    pos = start
    count, pos = _read_u32_leb(data, pos, end)
    types: list[_WasmFuncSig] = []
    for _ in range(count):
        if pos >= end or data[pos] != 0x60:
            raise CfcartError("Invalid function type form in WASM type section")
        pos += 1
        param_count, pos = _read_u32_leb(data, pos, end)
        if pos + param_count > end:
            raise CfcartError("Truncated params in WASM type section")
        params = tuple(data[pos : pos + param_count])
        pos += param_count
        result_count, pos = _read_u32_leb(data, pos, end)
        if pos + result_count > end:
            raise CfcartError("Truncated results in WASM type section")
        results = tuple(data[pos : pos + result_count])
        pos += result_count
        types.append((params, results))
    if pos != end:
        raise CfcartError("Trailing bytes in WASM type section")
    return types


def _parse_wasm_functions(data: bytes, start: int, end: int) -> list[int]:
    pos = start
    count, pos = _read_u32_leb(data, pos, end)
    func_type_indices: list[int] = []
    for _ in range(count):
        type_idx, pos = _read_u32_leb(data, pos, end)
        func_type_indices.append(type_idx)
    if pos != end:
        raise CfcartError("Trailing bytes in WASM function section")
    return func_type_indices


def _parse_wasm_globals(data: bytes, start: int, end: int) -> list[tuple[int, int]]:
    pos = start
    count, pos = _read_u32_leb(data, pos, end)
    globals_list: list[tuple[int, int]] = []
    for _ in range(count):
        if pos + 2 > end:
            raise CfcartError("Truncated global entry in WASM global section")
        val_type = data[pos]
        mutability = data[pos + 1]
        pos += 2
        if mutability not in (0, 1):
            raise CfcartError("Invalid global mutability flag in cartridge.wasm")
        pos = _walk_init_expr(data, pos, end)
        globals_list.append((val_type, mutability))
    if pos != end:
        raise CfcartError("Trailing bytes in WASM global section")
    return globals_list


def _validate_wasm_imports(
    data: bytes,
    start: int,
    end: int,
    types: list[_WasmFuncSig],
) -> list[tuple[str, str]]:
    pos = start
    count, pos = _read_u32_leb(data, pos, end)
    imports: list[tuple[str, str]] = []
    for _ in range(count):
        module_name, pos = _read_wasm_name(data, pos, end)
        field_name, pos = _read_wasm_name(data, pos, end)
        if pos >= end:
            raise CfcartError("Truncated import kind in cartridge.wasm")
        kind = data[pos]
        pos += 1
        if module_name != CFCART_ALLOWED_IMPORT_MODULE:
            raise CfcartError(
                f"Unauthorized WASM import module {module_name!r}; "
                f"only {CFCART_ALLOWED_IMPORT_MODULE!r} is allowed"
            )
        if kind != _KIND_FUNC:
            raise CfcartError(
                f"Unauthorized WASM import kind 0x{kind:02x} for "
                f"{module_name}.{field_name}; only function imports are allowed"
            )
        if field_name not in CFCART_ABI_IMPORT_SIGNATURES:
            raise CfcartError(
                f"Unauthorized WASM import {module_name}.{field_name!r}"
            )
        type_idx, pos = _read_u32_leb(data, pos, end)
        actual_sig = types[type_idx] if 0 <= type_idx < len(types) else None
        expected_sig = CFCART_ABI_IMPORT_SIGNATURES[field_name]
        if actual_sig != expected_sig:
            raise CfcartError(
                f"Mismatched ABI signature for import {module_name}.{field_name}"
            )
        imports.append((module_name, field_name))
    if pos != end:
        raise CfcartError("Trailing bytes in WASM import section")
    return imports


def _validate_wasm_memory(data: bytes, start: int, end: int) -> tuple[int, int]:
    pos = start
    count, pos = _read_u32_leb(data, pos, end)
    if count != 1:
        raise CfcartError(f"WASM must declare exactly 1 linear memory, found {count}")
    if pos >= end:
        raise CfcartError("Truncated memory limits flags in cartridge.wasm")
    flags = data[pos]
    pos += 1
    if flags != 0x01:
        raise CfcartError(
            "WASM linear memory must declare an explicit maximum limit (flags == 0x01); "
            f"got 0x{flags:02x}"
        )
    min_pages, pos = _read_u32_leb(data, pos, end)
    max_pages, pos = _read_u32_leb(data, pos, end)
    if max_pages > CFCART_MAX_MEMORY_PAGES:
        raise CfcartError(
            f"WASM linear memory max ({max_pages} pages) exceeds cap "
            f"({CFCART_MAX_MEMORY_PAGES} pages / 16 MiB)"
        )
    if min_pages > max_pages:
        raise CfcartError(
            f"WASM linear memory min ({min_pages}) exceeds max ({max_pages})"
        )
    if pos != end:
        raise CfcartError("Trailing bytes in WASM memory section")
    return min_pages, max_pages


def _validate_wasm_exports(data: bytes, start: int, end: int) -> list[tuple[str, int, int]]:
    pos = start
    count, pos = _read_u32_leb(data, pos, end)
    exports: list[tuple[str, int, int]] = []
    seen_names: set[str] = set()
    for _ in range(count):
        export_name, pos = _read_wasm_name(data, pos, end)
        if pos >= end:
            raise CfcartError("Truncated export kind in cartridge.wasm")
        kind = data[pos]
        pos += 1
        index, pos = _read_u32_leb(data, pos, end)
        if export_name in seen_names:
            raise CfcartError(f"Duplicate WASM export name {export_name!r}")
        seen_names.add(export_name)
        exports.append((export_name, kind, index))
    if pos != end:
        raise CfcartError("Trailing bytes in WASM export section")
    return exports


def validate_wasm_module(wasm_bytes: bytes) -> WasmValidationReport:
    """Statically validate a WASM 1.0 MVP binary against the `.cfcart` capability sandbox."""
    if not isinstance(wasm_bytes, (bytes, bytearray)):
        raise CfcartError("wasm_bytes must be bytes")
    data = bytes(wasm_bytes)
    size = len(data)
    if size > CFCART_MAX_WASM_BYTES:
        raise CfcartError(
            f"cartridge.wasm size ({size} B) exceeds maximum {CFCART_MAX_WASM_BYTES} B"
        )
    if size < 8 or data[:8] != _WASM_MAGIC_HEADER:
        raise CfcartError(
            "cartridge.wasm must start with WASM 1.0 MVP header (\\0asm\\x01\\x00\\x00\\x00)"
        )

    pos = 8
    last_standard_sec = 0.0
    seen_standard_secs: set[int] = set()
    types: list[_WasmFuncSig] = []
    imports: list[tuple[str, str]] = []
    func_type_indices: list[int] = []
    globals_list: list[tuple[int, int]] = []
    exports: list[tuple[str, int, int]] = []
    memory_bounds: tuple[int, int] | None = None

    while pos < size:
        sec_id = data[pos]
        pos += 1
        if sec_id > _SEC_MAX_KNOWN:
            raise CfcartError(f"Unknown WASM section id {sec_id}")
        sec_size, pos = _read_u32_leb(data, pos, size)
        sec_end = pos + sec_size
        if sec_end > size:
            raise CfcartError(f"Truncated WASM section {sec_id}")

        if sec_id == _SEC_START:
            raise CfcartError("WASM start section (8) is forbidden")

        if sec_id != _SEC_CUSTOM:
            # WASM 1.0 MVP section ordering (DataCount=12 precedes Code=10).
            if sec_id in seen_standard_secs:
                raise CfcartError(f"Duplicate WASM section id {sec_id}")
            seen_standard_secs.add(sec_id)
            order_key = 9.5 if sec_id == _SEC_DATACOUNT else float(sec_id)
            if order_key < last_standard_sec:
                raise CfcartError(f"Out-of-order WASM section id {sec_id}")
            last_standard_sec = order_key

        if sec_id == _SEC_TYPE:
            types = _parse_wasm_types(data, pos, sec_end)
        elif sec_id == _SEC_IMPORT:
            imports = _validate_wasm_imports(data, pos, sec_end, types)
        elif sec_id == _SEC_FUNCTION:
            func_type_indices = _parse_wasm_functions(data, pos, sec_end)
        elif sec_id == _SEC_MEMORY:
            memory_bounds = _validate_wasm_memory(data, pos, sec_end)
        elif sec_id == _SEC_GLOBAL:
            globals_list = _parse_wasm_globals(data, pos, sec_end)
        elif sec_id == _SEC_EXPORT:
            exports = _validate_wasm_exports(data, pos, sec_end)
        pos = sec_end

    if memory_bounds is None:
        raise CfcartError("cartridge.wasm is missing required memory section")

    export_map = {name: (kind, idx) for name, kind, idx in exports}
    missing = sorted(CFCART_REQUIRED_EXPORTS - export_map.keys())
    if missing:
        raise CfcartError(f"cartridge.wasm missing required exports: {', '.join(missing)}")

    mem_kind, mem_idx = export_map["memory"]
    if mem_kind != _KIND_MEMORY or mem_idx != 0:
        raise CfcartError("WASM export 'memory' must refer to linear memory 0")

    func_import_count = len(imports)

    def _lookup_func_sig(func_idx: int) -> _WasmFuncSig | None:
        if func_idx < 0:
            return None
        if func_idx < func_import_count:
            return CFCART_ABI_IMPORT_SIGNATURES[imports[func_idx][1]]
        local_idx = func_idx - func_import_count
        if local_idx >= len(func_type_indices):
            return None
        type_idx = func_type_indices[local_idx]
        return types[type_idx] if 0 <= type_idx < len(types) else None

    for fn_name, expected_sig in _REQUIRED_FUNC_EXPORT_SIGNATURES.items():
        exp_kind, exp_idx = export_map[fn_name]
        if exp_kind != _KIND_FUNC:
            raise CfcartError(f"WASM export {fn_name!r} must be a function export")
        if _lookup_func_sig(exp_idx) != expected_sig:
            raise CfcartError(f"WASM export {fn_name!r} has mismatched ABI signature")

    for io_name in ("cf_io_buf", "cf_io_cap"):
        exp_kind, exp_idx = export_map[io_name]
        if exp_kind == _KIND_FUNC:
            if _lookup_func_sig(exp_idx) != _IO_FUNC_SIGNATURE:
                raise CfcartError(f"WASM export {io_name!r} must have signature () -> i32")
        elif exp_kind == _KIND_GLOBAL:
            if not (0 <= exp_idx < len(globals_list)) or globals_list[exp_idx][0] != _VAL_I32:
                raise CfcartError(f"WASM global export {io_name!r} must be i32")
        else:
            raise CfcartError(
                f"WASM export {io_name!r} must be a function or global export"
            )

    return WasmValidationReport(
        size_bytes=size,
        sha384=hashlib.sha384(data).hexdigest(),
        imports=tuple(imports),
        exports=tuple((name, kind) for name, kind, _ in exports),
        memory_min_pages=memory_bounds[0],
        memory_max_pages=memory_bounds[1],
    )


# ---------------------------------------------------------------------------
# Manifest & signature validation / signing
# ---------------------------------------------------------------------------


def _validate_manifest_str(
    data: Mapping[str, Any],
    key: str,
    min_len: int,
    max_len: int,
) -> str:
    val = data.get(key)
    if not isinstance(val, str):
        raise CfcartError(f"manifest.{key} must be a string")
    if _CONTROL_CHAR_RE.search(val) or "|" in val:
        raise CfcartError(f"manifest.{key} must not contain '|' or control characters")
    if not val.strip() or val != val.strip():
        raise CfcartError(
            f"manifest.{key} must not be empty or have leading/trailing whitespace"
        )
    if not (min_len <= len(val) <= max_len):
        raise CfcartError(
            f"manifest.{key} length must be in [{min_len}, {max_len}], got {len(val)}"
        )
    return val


def validate_manifest(
    manifest_bytes: bytes,
    *,
    wasm_bytes: bytes | None = None,
) -> CfcartManifest:
    """Validate raw ``manifest.json`` bytes against the `.cfcart` schema v1 rules."""
    if len(manifest_bytes) > CFCART_MAX_MANIFEST_BYTES:
        raise CfcartError(
            f"manifest.json size ({len(manifest_bytes)} B) exceeds maximum "
            f"{CFCART_MAX_MANIFEST_BYTES} B"
        )
    try:
        parsed = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CfcartError("manifest.json is not valid UTF-8 JSON") from exc
    if not isinstance(parsed, dict):
        raise CfcartError("manifest.json root must be a JSON object")

    schema_version = parsed.get("schema_version")
    if not _is_strict_int(schema_version) or schema_version != CFCART_SCHEMA_VERSION:
        raise CfcartError(
            f"manifest.schema_version must be {CFCART_SCHEMA_VERSION}, got {schema_version!r}"
        )

    cartridge_id = _validate_manifest_str(parsed, "cartridge_id", 1, 48)
    if not _CARTRIDGE_ID_RE.fullmatch(cartridge_id):
        raise CfcartError(
            f"manifest.cartridge_id {cartridge_id!r} must match ^[a-z0-9_]{{1,48}}$"
        )

    name = _validate_manifest_str(parsed, "name", 1, 64)
    version = _validate_manifest_str(parsed, "version", 1, 32)
    author = _validate_manifest_str(parsed, "author", 1, 64)

    min_seats = parsed.get("min_seats")
    max_seats = parsed.get("max_seats")
    if not _is_strict_int(min_seats) or not (1 <= min_seats <= 8):
        raise CfcartError(f"manifest.min_seats must be an integer in [1, 8], got {min_seats!r}")
    if not _is_strict_int(max_seats) or not (1 <= max_seats <= 8):
        raise CfcartError(f"manifest.max_seats must be an integer in [1, 8], got {max_seats!r}")
    if max_seats < min_seats:
        raise CfcartError(
            f"manifest.max_seats ({max_seats}) must be >= min_seats ({min_seats})"
        )

    canvas_width = parsed.get("canvas_width")
    canvas_height = parsed.get("canvas_height")
    if not _is_strict_int(canvas_width) or not (64 <= canvas_width <= 512):
        raise CfcartError(
            f"manifest.canvas_width must be an integer in [64, 512], got {canvas_width!r}"
        )
    if not _is_strict_int(canvas_height) or not (64 <= canvas_height <= 512):
        raise CfcartError(
            f"manifest.canvas_height must be an integer in [64, 512], got {canvas_height!r}"
        )

    wasm_sha384 = parsed.get("wasm_sha384")
    if not isinstance(wasm_sha384, str) or not _HEX_SHA384_LOWER_RE.fullmatch(wasm_sha384):
        raise CfcartError("manifest.wasm_sha384 must be 96 lowercase hex characters")

    if wasm_bytes is not None:
        actual_sha = hashlib.sha384(wasm_bytes).hexdigest()
        if actual_sha != wasm_sha384:
            raise CfcartError(
                f"manifest.wasm_sha384 ({wasm_sha384}) does not match "
                f"cartridge.wasm SHA-384 ({actual_sha})"
            )

    raw_caps = parsed.get("capabilities")
    if not isinstance(raw_caps, list):
        raise CfcartError("manifest.capabilities must be a list of strings")
    caps: list[str] = []
    seen_caps: set[str] = set()
    for cap in raw_caps:
        if not isinstance(cap, str) or cap not in CFCART_ALLOWED_CAPABILITIES:
            raise CfcartError(
                f"Invalid capability {cap!r}; allowed: {sorted(CFCART_ALLOWED_CAPABILITIES)}"
            )
        if cap not in seen_caps:
            seen_caps.add(cap)
            caps.append(cap)

    return CfcartManifest(
        schema_version=schema_version,
        cartridge_id=cartridge_id,
        name=name,
        version=version,
        author=author,
        min_seats=min_seats,
        max_seats=max_seats,
        canvas_width=canvas_width,
        canvas_height=canvas_height,
        wasm_sha384=wasm_sha384,
        capabilities=tuple(caps),
    )


def _strict_b64_decode(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise CfcartError(f"signature.{field_name} must be a non-empty base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise CfcartError(f"signature.{field_name} is not valid base64") from exc


def sign_cartridge_bytes(
    manifest_bytes: bytes,
    wasm_bytes: bytes,
    sig_priv: bytes,
    sig_pub: bytes | None = None,
) -> CfcartSignature:
    """Validate and PQ-sign raw ``manifest.json`` + ``cartridge.wasm`` bytes."""
    validate_wasm_module(wasm_bytes)
    manifest = validate_manifest(manifest_bytes, wasm_bytes=wasm_bytes)
    if len(sig_priv) != crypto.HYBRID_SIG_PRIV_LEN:
        raise CfcartError(
            f"sig_priv must be {crypto.HYBRID_SIG_PRIV_LEN} bytes, got {len(sig_priv)}"
        )
    derived_pub = crypto.sig_public_from_private(sig_priv) if sig_pub is None else sig_pub
    if len(derived_pub) != crypto.HYBRID_SIG_PUB_LEN:
        raise CfcartError(
            f"sig_pub must be {crypto.HYBRID_SIG_PUB_LEN} bytes, got {len(derived_pub)}"
        )
    manifest_sha384 = hashlib.sha384(manifest_bytes).hexdigest()
    wasm_sha384 = hashlib.sha384(wasm_bytes).hexdigest()
    try:
        payload = crypto.build_cartridge_pack_sig_payload(
            manifest.cartridge_id,
            manifest.version,
            wasm_sha384,
            manifest_sha384,
        )
    except ValueError as exc:
        raise CfcartError(f"Invalid cartridge signature payload: {exc}") from exc
    sig = crypto.sig_sign(sig_priv, payload, domain_prefix=b"")
    fp = hashlib.sha384(derived_pub).hexdigest()
    return CfcartSignature(
        suite=crypto.PQC_SUITE_VERSION,
        signer_pub_b64=crypto.b64_encode(derived_pub),
        signer_fp_sha384=fp,
        sig_b64=crypto.b64_encode(sig),
    )


def verify_signature(
    sig_bytes: bytes,
    manifest: CfcartManifest,
    manifest_bytes: bytes,
    wasm_bytes: bytes,
    *,
    trusted_fingerprints: Collection[str] | None = None,
) -> CfcartSignature:
    """Validate ``signature.json`` and verify Hybrid Ed25519 + ML-DSA-65 signature."""
    if len(sig_bytes) > CFCART_MAX_SIGNATURE_BYTES:
        raise CfcartError(
            f"signature.json size ({len(sig_bytes)} B) exceeds maximum "
            f"{CFCART_MAX_SIGNATURE_BYTES} B"
        )
    try:
        parsed = json.loads(sig_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CfcartError("signature.json is not valid UTF-8 JSON") from exc
    if not isinstance(parsed, dict):
        raise CfcartError("signature.json root must be a JSON object")

    suite = parsed.get("suite")
    if suite != crypto.PQC_SUITE_VERSION:
        raise CfcartError(
            f"signature.suite must be {crypto.PQC_SUITE_VERSION!r}, got {suite!r}"
        )

    signer_pub = _strict_b64_decode(parsed.get("signer_pub_b64"), "signer_pub_b64")
    if len(signer_pub) != crypto.HYBRID_SIG_PUB_LEN:
        raise CfcartError(
            f"signature.signer_pub_b64 must decode to {crypto.HYBRID_SIG_PUB_LEN} bytes, "
            f"got {len(signer_pub)}"
        )

    signer_fp = parsed.get("signer_fp_sha384")
    if not isinstance(signer_fp, str) or not _HEX_SHA384_LOWER_RE.fullmatch(signer_fp):
        raise CfcartError("signature.signer_fp_sha384 must be 96 lowercase hex characters")
    actual_fp = hashlib.sha384(signer_pub).hexdigest()
    if actual_fp != signer_fp:
        raise CfcartError(
            f"signature.signer_fp_sha384 ({signer_fp}) does not match "
            f"SHA-384(signer_pub) ({actual_fp})"
        )

    if trusted_fingerprints is not None:
        allowed = {fp.strip().lower() for fp in trusted_fingerprints}
        if actual_fp not in allowed:
            raise CfcartError(f"Signer fingerprint {actual_fp} is not in trusted allowlist")

    sig_raw = _strict_b64_decode(parsed.get("sig_b64"), "sig_b64")
    if len(sig_raw) != crypto.HYBRID_SIG_LEN:
        raise CfcartError(
            f"signature.sig_b64 must decode to {crypto.HYBRID_SIG_LEN} bytes, got {len(sig_raw)}"
        )

    manifest_sha384 = hashlib.sha384(manifest_bytes).hexdigest()
    wasm_sha384 = hashlib.sha384(wasm_bytes).hexdigest()
    try:
        payload = crypto.build_cartridge_pack_sig_payload(
            manifest.cartridge_id,
            manifest.version,
            wasm_sha384,
            manifest_sha384,
        )
    except ValueError as exc:
        raise CfcartError(f"Invalid cartridge signature payload: {exc}") from exc
    if not crypto.sig_verify(signer_pub, payload, sig_raw, domain_prefix=b""):
        raise CfcartError("Invalid Hybrid Ed25519 + ML-DSA-65 cartridge signature")

    return CfcartSignature(
        suite=suite,
        signer_pub_b64=parsed["signer_pub_b64"],
        signer_fp_sha384=signer_fp,
        sig_b64=parsed["sig_b64"],
    )


# ---------------------------------------------------------------------------
# ZIP archive read / write / pack / sign / verify / inspect
# ---------------------------------------------------------------------------


def _validate_zip_entry_name(name: str) -> None:
    if (
        not name
        or name.startswith("/")
        or "\\" in name
        or ".." in name.split("/")
        or _CONTROL_CHAR_RE.search(name)
        or _WINDOWS_DRIVE_RE.match(name)
    ):
        raise CfcartError(f"Unsafe ZIP entry path {name!r}")


def _read_archive_bounded(path: str | Path) -> bytes:
    p = Path(path)
    try:
        with open(p, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise CfcartError(f".cfcart path is not a regular file: {p}")
            data = fh.read(CFCART_MAX_ARCHIVE_BYTES + 1)
    except OSError as exc:
        raise CfcartError(f"Failed to read .cfcart archive {p}: {exc}") from exc
    if len(data) > CFCART_MAX_ARCHIVE_BYTES:
        raise CfcartError(
            f".cfcart archive size exceeds maximum {CFCART_MAX_ARCHIVE_BYTES} B"
        )
    return data


def _has_zip64_extra(extra: bytes) -> bool:
    pos = 0
    total = len(extra)
    while pos + 4 <= total:
        tag, size = struct.unpack("<HH", extra[pos : pos + 4])
        pos += 4
        if tag == 0x0001:
            return True
        if pos + size > total:
            break
        pos += size
    return False


def _validate_zip_structure_and_read(
    archive_bytes: bytes,
    info: zipfile.ZipInfo,
    limit: int,
) -> tuple[bytes, int, int]:
    """Validate LFH/CD consistency and inflate strictly bounded raw bytes."""
    off = info.header_offset
    if off < 0 or off + 30 > len(archive_bytes):
        raise CfcartError(f"Invalid local header offset for {info.filename!r}")
    if archive_bytes[off : off + 4] != b"PK\x03\x04":
        raise CfcartError(f"Missing local file header signature for {info.filename!r}")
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
        raise CfcartError(f"Truncated local file header for {info.filename!r}")
    lfh_name = archive_bytes[name_start:extra_start]
    lfh_extra = archive_bytes[extra_start:data_start]
    if _has_zip64_extra(info.extra) or _has_zip64_extra(lfh_extra):
        raise CfcartError(f"ZIP64 extra field forbidden in {info.filename!r}")
    if (
        info.file_size == 0xFFFFFFFF
        or info.compress_size == 0xFFFFFFFF
        or lfh_file_size == 0xFFFFFFFF
        or lfh_comp_size == 0xFFFFFFFF
        or info.header_offset == 0xFFFFFFFF
    ):
        raise CfcartError(f"ZIP64 size sentinel forbidden in {info.filename!r}")
    if lfh_flags & 0x0001 or info.flag_bits & 0x0001:
        raise CfcartError(f".cfcart entry {info.filename!r} must not be encrypted")
    if (lfh_flags & 0x0060) or (info.flag_bits & 0x0060):
        raise CfcartError(f".cfcart entry {info.filename!r} uses unsupported ZIP flags")
    if lfh_method != info.compress_type:
        raise CfcartError(f"LFH/CD compression method mismatch for {info.filename!r}")
    if lfh_flags != info.flag_bits:
        raise CfcartError(f"LFH/CD flags mismatch for {info.filename!r}")
    if not (lfh_flags & 0x0008):
        if lfh_crc != info.CRC or lfh_comp_size != info.compress_size or lfh_file_size != info.file_size:
            raise CfcartError(f"LFH/CD metadata mismatch for {info.filename!r}")
    try:
        lfh_name_str = lfh_name.decode("utf-8" if (lfh_flags & 0x0800) else "cp437")
    except UnicodeDecodeError as exc:
        raise CfcartError(f"Invalid filename encoding in LFH for {info.filename!r}") from exc
    if lfh_name_str != info.filename or "\x00" in lfh_name_str:
        raise CfcartError(f"LFH/CD filename mismatch for {info.filename!r}")
    if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
        raise CfcartError(f"STORED size mismatch for {info.filename!r}")
    data_end = data_start + info.compress_size
    if data_end > len(archive_bytes):
        raise CfcartError(f"Truncated payload for {info.filename!r}")
    comp = archive_bytes[data_start:data_end]
    if info.compress_type == zipfile.ZIP_STORED:
        raw = comp
        if len(raw) > limit:
            raise CfcartError(
                f".cfcart entry {info.filename!r} decompressed size exceeds limit ({limit} B)"
            )
    else:
        try:
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            raw = decomp.decompress(comp, limit + 1)
            if len(raw) <= limit and not decomp.eof:
                raw += decomp.flush(limit + 1 - len(raw))
        except zlib.error as exc:
            raise CfcartError(f"Corrupt DEFLATE stream in {info.filename!r}: {exc}") from exc
        if len(raw) > limit:
            raise CfcartError(
                f".cfcart entry {info.filename!r} decompressed size exceeds limit ({limit} B)"
            )
        if not decomp.eof or decomp.unconsumed_tail:
            raise CfcartError(f"Incomplete or oversized DEFLATE stream in {info.filename!r}")
    if len(raw) != info.file_size:
        raise CfcartError(f"Decompressed size mismatch for {info.filename!r}")
    if (zlib.crc32(raw) & 0xFFFFFFFF) != (info.CRC & 0xFFFFFFFF):
        raise CfcartError(f"CRC-32 mismatch for {info.filename!r}")
    return raw, off, data_end


def _extract_archive_entries(archive_bytes: bytes) -> dict[str, bytes]:
    if len(archive_bytes) > CFCART_MAX_ARCHIVE_BYTES:
        raise CfcartError(
            f".cfcart archive size ({len(archive_bytes)} B) exceeds maximum "
            f"{CFCART_MAX_ARCHIVE_BYTES} B"
        )
    eocd_off = archive_bytes.rfind(b"PK\x05\x06")
    if eocd_off < 0 or eocd_off + 22 > len(archive_bytes):
        raise CfcartError("Not a valid ZIP/.cfcart archive")
    disk_no, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len = struct.unpack(
        "<HHHHIIH", archive_bytes[eocd_off + 4 : eocd_off + 22]
    )
    if (
        disk_no != 0
        or cd_disk != 0
        or disk_entries != total_entries
        or total_entries == 0xFFFF
        or disk_entries == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
    ):
        raise CfcartError("Multi-disk or ZIP64 .cfcart archives are forbidden")
    if eocd_off + 22 + comment_len != len(archive_bytes):
        raise CfcartError("Unexpected trailing data after ZIP EOCD record")
    if eocd_off >= 20 and archive_bytes[eocd_off - 20 : eocd_off - 16] == b"PK\x06\x07":
        raise CfcartError("ZIP64 locator forbidden in .cfcart archive")

    try:
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes), mode="r")
    except (zipfile.BadZipFile, UnicodeDecodeError, NotImplementedError, ValueError, OSError) as exc:
        raise CfcartError("Not a valid ZIP/.cfcart archive") from exc

    limits = {
        "manifest.json": CFCART_MAX_MANIFEST_BYTES,
        "signature.json": CFCART_MAX_SIGNATURE_BYTES,
        "cartridge.wasm": CFCART_MAX_WASM_BYTES,
    }
    extracted: dict[str, bytes] = {}
    spans: list[tuple[int, int]] = []
    with zf:
        infos = zf.infolist()
        if len(infos) != len(CFCART_REQUIRED_FILES):
            raise CfcartError(
                f".cfcart must contain strictly {len(CFCART_REQUIRED_FILES)} files "
                f"({sorted(CFCART_REQUIRED_FILES)}), found {len(infos)}"
            )
        seen: set[str] = set()
        for info in infos:
            if info.filename != info.orig_filename:
                raise CfcartError(f"ZIP entry filename mismatch/spoofing detected: {info.orig_filename!r}")
            _validate_zip_entry_name(info.orig_filename)
            if info.is_dir():
                raise CfcartError(f".cfcart must not contain directories: {info.filename!r}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise CfcartError(f".cfcart must not contain symlinks: {info.filename!r}")
            if info.flag_bits & 0x1:
                raise CfcartError(f".cfcart entry {info.filename!r} must not be encrypted")
            if info.compress_type not in _ALLOWED_ZIP_METHODS:
                raise CfcartError(
                    f".cfcart entry {info.filename!r} uses unsupported compression "
                    f"method {info.compress_type}"
                )
            if info.filename in seen:
                raise CfcartError(f"Duplicate ZIP entry {info.filename!r}")
            if info.filename not in CFCART_REQUIRED_FILES:
                raise CfcartError(
                    f"Unexpected entry {info.filename!r} in .cfcart; "
                    f"allowed: {sorted(CFCART_REQUIRED_FILES)}"
                )
            seen.add(info.filename)
            limit = limits[info.filename]
            if info.file_size > limit:
                raise CfcartError(
                    f".cfcart entry {info.filename!r} declared size ({info.file_size} B) "
                    f"exceeds limit ({limit} B)"
                )
            raw, span_start, span_end = _validate_zip_structure_and_read(archive_bytes, info, limit)
            for prev_start, prev_end in spans:
                if span_start < prev_end and prev_start < span_end:
                    raise CfcartError(f"Overlapping ZIP entry payload detected for {info.filename!r}")
            spans.append((span_start, span_end))
            extracted[info.filename] = raw

    if set(extracted.keys()) != CFCART_REQUIRED_FILES:
        missing = sorted(CFCART_REQUIRED_FILES - set(extracted.keys()))
        raise CfcartError(f".cfcart missing required files: {', '.join(missing)}")
    return extracted


def _build_archive_bytes(
    manifest_bytes: bytes,
    wasm_bytes: bytes,
    sig_bytes: bytes,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, payload in (
            ("cartridge.wasm", wasm_bytes),
            ("manifest.json", manifest_bytes),
            ("signature.json", sig_bytes),
        ):
            info = zipfile.ZipInfo(filename=name, date_time=_REPRODUCIBLE_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, payload)
    archive_bytes = buf.getvalue()
    if len(archive_bytes) > CFCART_MAX_ARCHIVE_BYTES:
        raise CfcartError(
            f"Packed .cfcart size ({len(archive_bytes)} B) exceeds maximum "
            f"{CFCART_MAX_ARCHIVE_BYTES} B"
        )
    return archive_bytes


def _write_archive_atomic(output_path: str | Path, archive_bytes: bytes) -> None:
    out = Path(output_path)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=str(out.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(archive_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, out)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_archive(
    output_path: str | Path,
    manifest_bytes: bytes,
    wasm_bytes: bytes,
    sig_bytes: bytes,
) -> bytes:
    archive_bytes = _build_archive_bytes(manifest_bytes, wasm_bytes, sig_bytes)
    _write_archive_atomic(output_path, archive_bytes)
    return archive_bytes


def pack_cfcart(
    manifest_dict: Mapping[str, Any],
    wasm_bytes: bytes,
    output_path: str | Path,
    *,
    sig_priv: bytes,
    sig_pub: bytes | None = None,
) -> VerifiedCfcart:
    """Validate, canonicalize, PQ-sign, verify in memory, and atomically write a `.cfcart`."""
    wasm_report = validate_wasm_module(wasm_bytes)
    enriched = dict(manifest_dict)
    enriched.setdefault("schema_version", CFCART_SCHEMA_VERSION)
    enriched["wasm_sha384"] = wasm_report.sha384
    manifest_bytes = json.dumps(enriched, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    validate_manifest(manifest_bytes, wasm_bytes=wasm_bytes)
    sig_obj = sign_cartridge_bytes(manifest_bytes, wasm_bytes, sig_priv, sig_pub=sig_pub)
    sig_bytes = json.dumps(sig_obj.to_dict(), sort_keys=True, indent=2).encode("utf-8") + b"\n"
    archive_bytes = _build_archive_bytes(manifest_bytes, wasm_bytes, sig_bytes)
    verified = verify_cfcart(archive_bytes)
    _write_archive_atomic(output_path, archive_bytes)
    return verified


def sign_cfcart(
    input_path: str | Path,
    output_path: str | Path,
    *,
    sig_priv: bytes,
    sig_pub: bytes | None = None,
) -> VerifiedCfcart:
    """Re-sign an existing `.cfcart` archive, self-verifying before atomically overwriting."""
    archive_bytes = _read_archive_bounded(input_path)
    entries = _extract_archive_entries(archive_bytes)
    manifest_bytes = entries["manifest.json"]
    wasm_bytes = entries["cartridge.wasm"]
    sig_obj = sign_cartridge_bytes(manifest_bytes, wasm_bytes, sig_priv, sig_pub=sig_pub)
    sig_bytes = json.dumps(sig_obj.to_dict(), sort_keys=True, indent=2).encode("utf-8") + b"\n"
    signed_bytes = _build_archive_bytes(manifest_bytes, wasm_bytes, sig_bytes)
    verified = verify_cfcart(signed_bytes)
    _write_archive_atomic(output_path, signed_bytes)
    return verified


def verify_cfcart(
    source: str | Path | bytes,
    *,
    trusted_fingerprints: Collection[str] | None = None,
) -> VerifiedCfcart:
    """Strictly verify a `.cfcart` archive (ZIP limits, manifest, PQ signature, then WASM ABI)."""
    archive_bytes = (
        bytes(source) if isinstance(source, (bytes, bytearray)) else _read_archive_bounded(source)
    )
    entries = _extract_archive_entries(archive_bytes)
    manifest_bytes = entries["manifest.json"]
    wasm_bytes = entries["cartridge.wasm"]
    sig_bytes = entries["signature.json"]

    manifest = validate_manifest(manifest_bytes, wasm_bytes=wasm_bytes)
    signature = verify_signature(
        sig_bytes,
        manifest,
        manifest_bytes,
        wasm_bytes,
        trusted_fingerprints=trusted_fingerprints,
    )
    # Parse untrusted WASM binary strictly AFTER manifest & PQ signature verification.
    wasm_report = validate_wasm_module(wasm_bytes)
    return VerifiedCfcart(
        manifest=manifest,
        signature=signature,
        wasm_report=wasm_report,
        manifest_bytes=manifest_bytes,
        wasm_bytes=wasm_bytes,
        signature_bytes=sig_bytes,
        manifest_sha384=hashlib.sha384(manifest_bytes).hexdigest(),
        wasm_sha384=wasm_report.sha384,
        archive_sha384=hashlib.sha384(archive_bytes).hexdigest(),
    )


def inspect_cfcart(source: str | Path | bytes) -> dict[str, Any]:
    """Verify and return a structured JSON-serializable summary of a `.cfcart` package."""
    verified = verify_cfcart(source)
    return {
        "archive_sha384": verified.archive_sha384,
        "manifest_sha384": verified.manifest_sha384,
        "wasm_sha384": verified.wasm_sha384,
        "manifest": verified.manifest.to_dict(),
        "signature": {
            "suite": verified.signature.suite,
            "signer_fp_sha384": verified.signature.signer_fp_sha384,
        },
        "wasm": {
            "size_bytes": verified.wasm_report.size_bytes,
            "memory_min_pages": verified.wasm_report.memory_min_pages,
            "memory_max_pages": verified.wasm_report.memory_max_pages,
            "imports": [f"{m}.{n}" for m, n in verified.wasm_report.imports],
            "exports": [n for n, _ in verified.wasm_report.exports],
        },
    }
