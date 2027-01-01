"""CampfireCrypto v1 — Post-Quantum Hybrid Cryptographic Primitives.

Implements ``pqc_suite_version = "mlkem768-mldsa65-aes256gcm-v1"`` byte-for-byte
matching ``campfire-server`` and ``vectors/pqc_v1_vectors.json`` using:

- OpenSSL 3.5+ / 4.x ``libcrypto`` (via ``ctypes``) for NIST FIPS 203
  ``ML-KEM-768`` and NIST FIPS 204 ``ML-DSA-65`` (zero external binary deps)
- ``cryptography`` (OpenSSL-backed) for ``X25519``, ``Ed25519``,
  ``AES-256-GCM``, ``HKDF-SHA384``, and ``SHA-384``
- ``argon2-cffi`` for ``Argon2id`` password/recovery KDF

Apache-2.0 License.
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit
from uuid import UUID, uuid5

from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Protocol & Wire-Format Constants (byte-for-byte match with campfire-server)
# ---------------------------------------------------------------------------

PQC_SUITE_VERSION: Final[str] = "mlkem768-mldsa65-aes256gcm-v1"

# Hybrid KEM: X25519 (RFC 7748) + ML-KEM-768 (NIST FIPS 203)
X25519_PUB_LEN: Final[int] = 32
X25519_PRIV_LEN: Final[int] = 32
X25519_SS_LEN: Final[int] = 32

MLKEM768_PUB_LEN: Final[int] = 1184
MLKEM768_PRIV_LEN: Final[int] = 2400
MLKEM768_CT_LEN: Final[int] = 1088
MLKEM768_SS_LEN: Final[int] = 32

HYBRID_KEM_PUB_LEN: Final[int] = X25519_PUB_LEN + MLKEM768_PUB_LEN  # 1216 B
HYBRID_KEM_PRIV_LEN: Final[int] = X25519_PRIV_LEN + MLKEM768_PRIV_LEN  # 2432 B
HYBRID_KEM_CT_LEN: Final[int] = X25519_PUB_LEN + MLKEM768_CT_LEN  # 1120 B
HYBRID_KEM_SS_LEN: Final[int] = 32

# Hybrid Signatures: Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204)
ED25519_PUB_LEN: Final[int] = 32
ED25519_PRIV_LEN: Final[int] = 32
ED25519_SIG_LEN: Final[int] = 64

MLDSA65_PUB_LEN: Final[int] = 1952
MLDSA65_PRIV_LEN: Final[int] = 4032
MLDSA65_SIG_LEN: Final[int] = 3309

HYBRID_SIG_PUB_LEN: Final[int] = ED25519_PUB_LEN + MLDSA65_PUB_LEN  # 1984 B
HYBRID_SIG_PRIV_LEN: Final[int] = ED25519_PRIV_LEN + MLDSA65_PRIV_LEN  # 4064 B
HYBRID_SIG_LEN: Final[int] = ED25519_SIG_LEN + MLDSA65_SIG_LEN  # 3373 B

# Symmetric AEAD & Digests
AES256GCM_KEY_LEN: Final[int] = 32
AES256GCM_NONCE_LEN: Final[int] = 12
AES256GCM_TAG_LEN: Final[int] = 16
FINGERPRINT_SHA384_LEN: Final[int] = 48

# Argon2id Client Password/Recovery KDF Parameters & Bounds
ARGON2_MEMORY_KIB: Final[int] = 65536
ARGON2_TIME_COST: Final[int] = 3
ARGON2_PARALLELISM: Final[int] = 4
ARGON2_MIN_MEMORY_KIB: Final[int] = 65536
ARGON2_MAX_MEMORY_KIB: Final[int] = 1_048_576
ARGON2_MIN_TIME_COST: Final[int] = 3
ARGON2_MAX_TIME_COST: Final[int] = 20
ARGON2_MIN_PARALLELISM: Final[int] = 1
ARGON2_MAX_PARALLELISM: Final[int] = 16
ARGON2_HASH_LEN: Final[int] = 32
ARGON2_SALT_LEN: Final[int] = 16

_ZERO_X25519_BYTES: Final[bytes] = b"\x00" * X25519_SS_LEN

# Phase 16.5 — Bucketed Ciphertext Padding (cf_pad_v1) & Deniable 1:1 DMs
CF_PAD_MAGIC: Final[bytes] = b"CFP1"
CF_PAD_HEADER_LEN: Final[int] = 8  # 4B magic + 4B big-endian uint32 payload_len
CF_PAD_VERSION: Final[int] = 1
MESSAGE_PAD_BUCKETS: Final[tuple[int, ...]] = (
    256,
    512,
    1024,
    2048,
    4096,
    8192,
    16384,
    32768,
    65520,
)
MAX_MESSAGE_PAD_PLAINTEXT: Final[int] = 65520 - CF_PAD_HEADER_LEN  # 65512 B (<= 65536 w/ tag)
ATTACHMENT_SMALL_BUCKETS: Final[tuple[int, ...]] = (4096, 16384, 65536)
ATTACHMENT_BLOCK_SIZE: Final[int] = 65536

CAPABILITY_DENIABLE_DM: Final[str] = "deniable_dm_v1"
CAPABILITY_CF_PAD: Final[str] = "cf_pad_v1"
CAPABILITY_DM_DELETE_ON_DELIVERY: Final[str] = "dm_delete_on_delivery"

# Domain Separation Labels
KEM_HKDF_SALT: Final[bytes] = b"campfire-hybrid-kem-v1"
OBJ_KEY_INFO_PREFIX: Final[bytes] = b"campfire-obj-key-v1:"
MSG_AAD_PREFIX: Final[bytes] = b"campfire-msg-aad-v1|"
MSG_SIG_DOMAIN: Final[bytes] = b"campfire-msg-sig-v1|"
MSG_EDIT_AAD_PREFIX: Final[bytes] = b"campfire-msg-edit-aad-v1|"
MSG_EDIT_SIG_DOMAIN: Final[bytes] = b"campfire-msg-edit-sig-v1|"
DEVICE_SELF_SIG_DOMAIN: Final[bytes] = b"campfire-device-sig-v1|"
POLL_QUESTION_AAD_PREFIX: Final[bytes] = b"campfire-poll-q-aad-v1|"
POLL_OPTION_AAD_PREFIX: Final[bytes] = b"campfire-poll-opt-aad-v1|"
POLL_SIG_DOMAIN: Final[bytes] = b"campfire-poll-sig-v1|"
SPARK_NOTE_AAD_PREFIX: Final[bytes] = b"campfire-spark-note-v1|"
SPARK_SIG_DOMAIN: Final[bytes] = b"campfire-spark-sig-v1|"
TRACE_META_AAD_PREFIX: Final[bytes] = b"campfire-trace-meta-v1|"
TRACE_BLOB_AAD_PREFIX: Final[bytes] = b"campfire-trace-blob-v1|"
TRACE_SIG_DOMAIN: Final[bytes] = b"campfire-trace-sig-v1|"
TRACE_META_MIN_CIPHERTEXT_LEN: Final[int] = AES256GCM_TAG_LEN
TRACE_META_MAX_CIPHERTEXT_LEN: Final[int] = 4096
TRACE_AUDIO_MAX_DURATION_MS: Final[int] = 15000
EMOJI_BLOB_AAD_PREFIX: Final[bytes] = b"campfire-emoji-blob-aad-v1|"
EMOJI_FEK_AAD_PREFIX: Final[bytes] = b"campfire-emoji-fek-aad-v1|"
EMOJI_SIG_DOMAIN: Final[bytes] = b"campfire-emoji-sig-v1|"
MEK_INFO_PREFIX: Final[bytes] = b"campfire-livekit-e2ee-v1|"
BOOTH_KEY_AAD_PREFIX: Final[bytes] = b"campfire-booth-key-v1|"
BOOTH_KEY_SIG_DOMAIN: Final[bytes] = b"campfire-booth-key-sig-v1|"
BOOTH_MEK_INFO_PREFIX: Final[bytes] = b"campfire-booth-mek-v1|"
CARTRIDGE_PACK_SIG_DOMAIN: Final[bytes] = b"campfire-cartridge-pack-sig-v1|"
TABLE_STATE_AAD_PREFIX: Final[bytes] = b"campfire-table-state-v1|"
TABLE_STATE_SIG_DOMAIN: Final[bytes] = b"campfire-table-sig-v1|"
TABLE_SLICE_AAD_PREFIX: Final[bytes] = b"campfire-table-slice-v1|"
TABLE_SLICE_SIG_DOMAIN: Final[bytes] = b"campfire-table-slice-sig-v1|"
RNG_COMMIT_PREFIX: Final[bytes] = b"campfire-table-rng-commit-v1|"
RNG_SEED_PREFIX: Final[bytes] = b"campfire-table-rng-seed-v1|"
PARTY_WHISPER_AAD_PREFIX: Final[bytes] = b"campfire-party-whisper-v1|"
PARTY_WHISPER_SIG_DOMAIN: Final[bytes] = b"campfire-party-whisper-sig-v1|"
VISIT_KEY_AAD_PREFIX: Final[bytes] = b"campfire-visit-key-v1|"
VISIT_KEY_SIG_DOMAIN: Final[bytes] = b"campfire-visit-key-sig-v1|"
COMMUNITY_ROOT_DOMAIN: Final[bytes] = b"campfire-community-root-v1|"
COMMUNITY_MIGRATION_SIG_DOMAIN: Final[bytes] = b"campfire-community-migration-v1|"
COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN: Final[bytes] = b"campfire-community-quorum-update-v1|"
REPLICATION_LOG_SIG_DOMAIN: Final[bytes] = b"campfire-replication-log-v1|"
REPLICATION_LOG_GENESIS_PREV_HASH: Final[str] = "0" * 96
MAX_COMMUNITY_STEWARDS: Final[int] = 16
ALLOWED_REPLICATION_ENTRY_TYPES: Final[frozenset[str]] = frozenset(
    {
        "channel_state",
        "identity_key",
        "cek_envelope",
        "message_ciphertext",
        "message_tombstone",
        "blob_manifest",
        "poll_ciphertext",
        "trace_ciphertext",
    }
)
TABLE_MIN_SEAT_INDEX: Final[int] = 0
TABLE_MAX_SEAT_INDEX: Final[int] = 7
TABLE_RNG_SALT_LEN: Final[int] = 32
TABLE_RNG_SEED_LEN: Final[int] = 32
TABLE_RNG_COMMIT_LEN: Final[int] = 48
TABLE_RNG_ROUND_SEED_LEN: Final[int] = 48
AUTH_SECRET_INFO: Final[bytes] = b"campfire-auth-v1"
VAULT_KEY_INFO: Final[bytes] = b"campfire-vault-v1"
VAULT_AAD_PASSWORD: Final[bytes] = b"campfire-vault-wrap-v1|password"
VAULT_AAD_RECOVERY: Final[bytes] = b"campfire-vault-wrap-v1|recovery"
DEVICE_LABEL_AAD_PREFIX: Final[bytes] = b"campfire-device-label-v1|"
BOT_DEVICE_LABEL_KEY_INFO: Final[bytes] = b"campfire-bot-device-label-key-v1"
RECOVERY_AUTH_INFO: Final[bytes] = b"campfire-recovery-auth-v1"
RECOVERY_VAULT_INFO: Final[bytes] = b"campfire-recovery-vault-v1"
RECOVERY_RESET_SIG_DOMAIN: Final[bytes] = b"campfire-recovery-reset-v1|"
RECOVERY_RESET_SIG_DOMAIN_V2: Final[bytes] = b"campfire-recovery-reset-v2|"
CEK_ENVELOPE_AAD_PREFIX: Final[bytes] = b"campfire-cek-env-aad-v1|"
CEK_ENVELOPE_SIG_DOMAIN: Final[bytes] = b"campfire-cek-env-sig-v1|"
FED_S2S_SIG_DOMAIN: Final[bytes] = b"campfire-fed-s2s-v1|"
GUEST_PASSPORT_SIG_DOMAIN: Final[bytes] = b"campfire-guest-passport-v1|"
SERVER_CARD_SIG_DOMAIN: Final[bytes] = b"campfire-server-card-v1|"
FEDERATED_DM_NAMESPACE_UUID: Final[UUID] = UUID("6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f")

# Phase 9.8: Attachment Encryption & campfire-p2p-file-v1
FILE_AAD_PREFIX: Final[bytes] = b"campfire-file-v1|"
PREVIEW_AAD_PREFIX: Final[bytes] = b"campfire-file-preview-v1|"
P2P_SIG_DOMAIN: Final[bytes] = b"campfire-p2p-sig-v1|"
P2P_SIGNAL_INFO_PREFIX: Final[bytes] = b"campfire-p2p-signal-v1|"
P2P_SIGNAL_AAD_PREFIX: Final[bytes] = b"campfire-p2p-signal-v1|"
P2P_CHUNK_MAGIC: Final[bytes] = b"CFP2"
P2P_CHUNK_AAD_PREFIX: Final[bytes] = b"campfire-p2p-chunk-v1|"
P2P_FLAG_DATA: Final[int] = 0
P2P_FLAG_FINAL: Final[int] = 1
P2P_CHUNK_HEADER_LEN: Final[int] = 13  # 4B magic + 1B flags + 8B big-endian uint64
P2P_DEFAULT_CHUNK_SIZE: Final[int] = 65536
P2P_MIN_CIPHERTEXT_LEN: Final[int] = AES256GCM_TAG_LEN
P2P_MAX_CIPHERTEXT_LEN: Final[int] = 32 * 1024
P2P_VALID_SIGNAL_TYPES: Final[frozenset[str]] = frozenset(
    {
        "offer",
        "accept",
        "decline",
        "cancel",
        "sdp_offer",
        "sdp_answer",
        "ice_candidate",
    }
)

S2S_MAX_CLOCK_SKEW_SECONDS: Final[int] = 300
PASSPORT_PREFIX: Final[str] = "cfp1"
PASSPORT_MAX_TTL_SECONDS: Final[int] = 300
PASSPORT_ALG: Final[str] = "Ed25519+ML-DSA-65"
PASSPORT_TYP: Final[str] = "cf-passport+jwt"

SERVER_CARD_SCHEMA_VERSION: Final[int] = 1
SERVER_CARD_MAX_TTL_SECONDS: Final[int] = 86400
SERVER_CARD_MAX_CLOCK_SKEW_SECONDS: Final[int] = 300
SERVER_CARD_MAX_COMMUNITY_NAME_LEN: Final[int] = 120
SERVER_CARD_MAX_DESCRIPTION_LEN: Final[int] = 500
SERVER_CARD_MAX_TAGS: Final[int] = 12
SERVER_CARD_MAX_ROOMS: Final[int] = 32
SERVER_CARD_MAX_PORTALS: Final[int] = 64
SERVER_CARD_MAX_PUBLIC_LINK_LEN: Final[int] = 512
DISCOVERY_MAX_HOP_DISTANCE: Final[int] = 2

S2S_HEADER_ORIGIN: Final[str] = "X-Campfire-Origin-Domain"
S2S_HEADER_TARGET: Final[str] = "X-Campfire-Target-Domain"
S2S_HEADER_TIMESTAMP: Final[str] = "X-Campfire-Timestamp"
S2S_HEADER_NONCE: Final[str] = "X-Campfire-Nonce"
S2S_HEADER_KEY_ID: Final[str] = "X-Campfire-Key-Id"
S2S_HEADER_SIGNATURE: Final[str] = "X-Campfire-Signature"

_B64URL_CHARS: Final[frozenset[str]] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


class CampfireCryptoError(Exception):
    """Base error for CampfireCrypto operations."""


class PqcBackendError(CampfireCryptoError):
    """Raised when the native OpenSSL 3.5+ PQC backend is unavailable or fails."""


class DecryptionError(CampfireCryptoError):
    """Raised when AES-256-GCM authenticated decryption fails."""


@dataclass(frozen=True, slots=True)
class HybridKemKeypair:
    """Raw Hybrid X25519 + ML-KEM-768 keypair."""

    public_key: bytes  # 1216 B: x25519_pub (32 B) || mlkem768_pub (1184 B)
    private_key: bytes  # 2432 B: x25519_priv (32 B) || mlkem768_priv (2400 B)


@dataclass(frozen=True, slots=True)
class HybridSigKeypair:
    """Raw Hybrid Ed25519 + ML-DSA-65 keypair."""

    public_key: bytes  # 1984 B: ed25519_pub (32 B) || mldsa65_pub (1952 B)
    private_key: bytes  # 4064 B: ed25519_priv (32 B) || mldsa65_priv (4032 B)


@dataclass(frozen=True, slots=True)
class PasswordDerivedKeys:
    """Client-side Argon2id + HKDF-SHA384 separated auth and vault keys."""

    master: bytes  # 32 B
    auth_secret: bytes  # 32 B
    vault_key: bytes  # 32 B


@dataclass(frozen=True, slots=True)
class RecoveryDerivedKeys:
    """Client-side Argon2id + HKDF-SHA384 separated recovery auth and vault keys."""

    master: bytes  # 32 B
    recovery_auth_secret: bytes  # 32 B
    recovery_vault_key: bytes  # 32 B


@dataclass(frozen=True, slots=True)
class EncryptedMessage:
    """AES-256-GCM encrypted message payload bound to canonical AAD."""

    nonce: bytes  # 12 B
    ciphertext: bytes  # plaintext_len + 16 B GCM tag
    aad: bytes


@dataclass(frozen=True, slots=True)
class WrappedCekEnvelope:
    """PQ-wrapped and hybrid-signed CEK envelope."""

    kem_ciphertext: bytes  # 1120 B
    wrapped_cek: bytes  # 12 B nonce || 32 B cek || 16 B tag (60 B)
    sender_sig: bytes  # 3373 B
    aad: bytes


@dataclass(frozen=True, slots=True)
class WrappedBoothKeyEnvelope:
    """PQ-wrapped and hybrid-signed 32-byte booth sub-key secret envelope."""

    kem_ciphertext: bytes  # 1120 B
    wrapped_booth_key: bytes  # 12 B nonce || 32 B booth_secret || 16 B tag (60 B)
    sender_sig: bytes  # 3373 B
    aad: bytes


# ---------------------------------------------------------------------------
# Base64 Helpers
# ---------------------------------------------------------------------------


def b64_encode(data: bytes) -> str:
    """Standard RFC 4648 base64 encoding as ASCII string."""
    return base64.b64encode(data).decode("ascii")


def b64_decode(value: str) -> bytes:
    """Strict RFC 4648 base64 decoding."""
    return base64.b64decode(value.encode("ascii"), validate=True)


def b64url_encode(data: bytes) -> str:
    """Unpadded RFC 4648 base64url encoding as ASCII string."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Strict unpadded RFC 4648 base64url decoding."""
    if not value or any(ch not in _B64URL_CHARS for ch in value):
        raise CampfireCryptoError("Invalid base64url encoding")
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


# ---------------------------------------------------------------------------
# Native OpenSSL 3.5+ / 4.x libcrypto Backend
# ---------------------------------------------------------------------------


def _candidate_libcrypto_paths(
    platform: str | None = None,
    env_path: str | None = None,
    conda_prefix: str | None = None,
) -> list[str]:
    """Return ordered OpenSSL 3.5+ ``libcrypto`` candidate paths for the target platform.

    On macOS (``darwin``), never calls ``ctypes.util.find_library("crypto")`` and never
    includes unversioned ``libcrypto.dylib`` because macOS resolves those to LibreSSL.
    """
    plat = sys.platform if platform is None else platform
    explicit_env = os.environ.get("CAMPFIRE_LIBCRYPTO_PATH") if env_path is None else env_path
    conda = os.environ.get("CONDA_PREFIX") if conda_prefix is None else conda_prefix

    raw: list[str] = []
    if explicit_env and explicit_env.strip():
        raw.append(explicit_env.strip())

    if plat == "darwin":
        raw.extend(
            [
                "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
                "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
                "/opt/local/lib/libcrypto.3.dylib",
            ]
        )
        if conda and conda.strip():
            raw.append(os.path.join(conda.strip(), "lib", "libcrypto.3.dylib"))
        raw.append("libcrypto.3.dylib")
    elif plat == "win32":
        raw.extend(["libcrypto-3-x64.dll", "libcrypto-3.dll"])
    else:
        raw.extend(["libcrypto.so.4", "libcrypto.so.3"])
        found = ctypes.util.find_library("crypto")
        if found:
            raw.append(found)
        raw.append("libcrypto.so")

    deduped: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if item and item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def _try_load_wheel_pqc_backend() -> Any | None:
    """Extension hook for an optional prebuilt native PQC wheel backend.

    Returns ``None`` when no compatible wheel backend is installed so OpenSSL 3.5+
    ``libcrypto`` remains the primary zero-dependency backend.
    """
    return None


class _OpenSslPqcBackend:
    """Thin ctypes binding to OpenSSL 3.5+ / 4.x EVP ML-KEM-768 and ML-DSA-65."""

    def __init__(self) -> None:
        errors: list[str] = []
        loaded = False
        for name in _candidate_libcrypto_paths():
            try:
                self._lib = ctypes.CDLL(name)
                self._bind_symbols()
                raw_ver = self._lib.OpenSSL_version(0)
                self.version: str = (
                    raw_ver.decode("utf-8", errors="replace") if raw_ver else "unknown"
                )
                self._verify_pqc_support()
                loaded = True
                break
            except (OSError, AttributeError, PqcBackendError) as exc:
                errors.append(f"{name}: {exc}")
        if not loaded:
            hint = (
                "Install OpenSSL 3.5+ (on macOS: `brew install openssl@3`; "
                "on Linux: upgrade distro openssl/libcrypto) or set CAMPFIRE_LIBCRYPTO_PATH "
                "to a libcrypto supporting ML-KEM-768 and ML-DSA-65."
            )
            raise PqcBackendError(
                "Unable to load OpenSSL 3.5+ libcrypto for ML-KEM-768/ML-DSA-65. "
                + hint
                + " Tried: "
                + "; ".join(errors)
            )

    def _bind_symbols(self) -> None:
        lib = self._lib
        c_void_p = ctypes.c_void_p
        c_char_p = ctypes.c_char_p
        c_size_t = ctypes.c_size_t
        c_int = ctypes.c_int
        c_ulong = ctypes.c_ulong
        size_p = ctypes.POINTER(c_size_t)

        lib.OpenSSL_version.argtypes = [c_int]
        lib.OpenSSL_version.restype = c_char_p

        lib.ERR_clear_error.argtypes = []
        lib.ERR_clear_error.restype = None
        lib.ERR_get_error.argtypes = []
        lib.ERR_get_error.restype = c_ulong
        lib.ERR_error_string_n.argtypes = [c_ulong, c_char_p, c_size_t]
        lib.ERR_error_string_n.restype = None

        lib.EVP_PKEY_Q_keygen.argtypes = [c_void_p, c_char_p, c_char_p]
        lib.EVP_PKEY_Q_keygen.restype = c_void_p
        lib.EVP_PKEY_free.argtypes = [c_void_p]
        lib.EVP_PKEY_free.restype = None

        lib.EVP_PKEY_get_octet_string_param.argtypes = [
            c_void_p,
            c_char_p,
            c_void_p,
            c_size_t,
            size_p,
        ]
        lib.EVP_PKEY_get_octet_string_param.restype = c_int

        lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key_ex.restype = c_void_p

        lib.EVP_PKEY_new_raw_private_key_ex.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key_ex.restype = c_void_p

        lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [c_void_p, c_void_p, c_char_p]
        lib.EVP_PKEY_CTX_new_from_pkey.restype = c_void_p
        lib.EVP_PKEY_CTX_free.argtypes = [c_void_p]
        lib.EVP_PKEY_CTX_free.restype = None

        lib.EVP_PKEY_encapsulate_init.argtypes = [c_void_p, c_void_p]
        lib.EVP_PKEY_encapsulate_init.restype = c_int
        lib.EVP_PKEY_encapsulate.argtypes = [c_void_p, c_void_p, size_p, c_void_p, size_p]
        lib.EVP_PKEY_encapsulate.restype = c_int

        lib.EVP_PKEY_decapsulate_init.argtypes = [c_void_p, c_void_p]
        lib.EVP_PKEY_decapsulate_init.restype = c_int
        lib.EVP_PKEY_decapsulate.argtypes = [c_void_p, c_void_p, size_p, c_void_p, c_size_t]
        lib.EVP_PKEY_decapsulate.restype = c_int

        lib.EVP_MD_CTX_new.argtypes = []
        lib.EVP_MD_CTX_new.restype = c_void_p
        lib.EVP_MD_CTX_free.argtypes = [c_void_p]
        lib.EVP_MD_CTX_free.restype = None

        lib.EVP_DigestSignInit_ex.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        lib.EVP_DigestSignInit_ex.restype = c_int
        lib.EVP_DigestSign.argtypes = [c_void_p, c_void_p, size_p, c_void_p, c_size_t]
        lib.EVP_DigestSign.restype = c_int

        lib.EVP_DigestVerifyInit_ex.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        lib.EVP_DigestVerifyInit_ex.restype = c_int
        lib.EVP_DigestVerify.argtypes = [c_void_p, c_void_p, c_size_t, c_void_p, c_size_t]
        lib.EVP_DigestVerify.restype = c_int

    def _drain_errors(self) -> str:
        messages: list[str] = []
        buf = ctypes.create_string_buffer(256)
        while True:
            code = self._lib.ERR_get_error()
            if code == 0:
                break
            self._lib.ERR_error_string_n(code, buf, len(buf))
            messages.append(buf.value.decode("utf-8", errors="replace"))
        return "; ".join(messages) if messages else "unknown OpenSSL error"

    def _verify_pqc_support(self) -> None:
        self._lib.ERR_clear_error()
        for alg in (b"ML-KEM-768", b"ML-DSA-65"):
            pkey = self._lib.EVP_PKEY_Q_keygen(None, None, alg)
            if not pkey:
                raise PqcBackendError(
                    f"Loaded OpenSSL ({self.version}) does not support {alg.decode()}: "
                    f"{self._drain_errors()}. OpenSSL 3.5+ is required."
                )
            self._lib.EVP_PKEY_free(pkey)

    def _get_param_bytes(self, pkey: int, param: bytes, expected_len: int) -> bytes:
        out_len = ctypes.c_size_t(0)
        rc = self._lib.EVP_PKEY_get_octet_string_param(
            pkey, param, None, 0, ctypes.byref(out_len)
        )
        if rc != 1 or out_len.value != expected_len:
            raise PqcBackendError(
                f"Failed to query {param.decode()} length (rc={rc}, got={out_len.value}, "
                f"expected={expected_len}): {self._drain_errors()}"
            )
        buf = ctypes.create_string_buffer(out_len.value)
        rc = self._lib.EVP_PKEY_get_octet_string_param(
            pkey, param, buf, out_len.value, ctypes.byref(out_len)
        )
        if rc != 1 or out_len.value != expected_len:
            raise PqcBackendError(
                f"Failed to extract {param.decode()} bytes: {self._drain_errors()}"
            )
        return buf.raw

    def mlkem768_keygen(self) -> tuple[bytes, bytes]:
        self._lib.ERR_clear_error()
        pkey = self._lib.EVP_PKEY_Q_keygen(None, None, b"ML-KEM-768")
        if not pkey:
            raise PqcBackendError(f"ML-KEM-768 keygen failed: {self._drain_errors()}")
        try:
            return (
                self._get_param_bytes(pkey, b"pub", MLKEM768_PUB_LEN),
                self._get_param_bytes(pkey, b"priv", MLKEM768_PRIV_LEN),
            )
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mlkem768_public_from_private(self, priv_bytes: bytes) -> bytes:
        self._lib.ERR_clear_error()
        if len(priv_bytes) != MLKEM768_PRIV_LEN:
            raise ValueError(
                f"ML-KEM-768 private key must be {MLKEM768_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-KEM-768", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(
                f"Failed to load ML-KEM-768 private key: {self._drain_errors()}"
            )
        try:
            return self._get_param_bytes(pkey, b"pub", MLKEM768_PUB_LEN)
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mlkem768_encapsulate(self, pub_bytes: bytes) -> tuple[bytes, bytes]:
        self._lib.ERR_clear_error()
        if len(pub_bytes) != MLKEM768_PUB_LEN:
            raise ValueError(
                f"ML-KEM-768 public key must be {MLKEM768_PUB_LEN} bytes, got {len(pub_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_public_key_ex(
            None, b"ML-KEM-768", None, pub_bytes, len(pub_bytes)
        )
        if not pkey:
            raise PqcBackendError(f"Invalid ML-KEM-768 public key: {self._drain_errors()}")
        ctx = None
        try:
            ctx = self._lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
            if not ctx:
                raise PqcBackendError(
                    f"EVP_PKEY_CTX_new_from_pkey failed: {self._drain_errors()}"
                )
            if self._lib.EVP_PKEY_encapsulate_init(ctx, None) != 1:
                raise PqcBackendError(
                    f"ML-KEM-768 encapsulate_init failed: {self._drain_errors()}"
                )
            ct_len = ctypes.c_size_t(0)
            ss_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_PKEY_encapsulate(
                    ctx, None, ctypes.byref(ct_len), None, ctypes.byref(ss_len)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-KEM-768 encapsulate size query failed: {self._drain_errors()}"
                )
            if ct_len.value != MLKEM768_CT_LEN or ss_len.value != MLKEM768_SS_LEN:
                raise PqcBackendError(
                    f"Unexpected ML-KEM-768 sizes: ct={ct_len.value}, ss={ss_len.value}"
                )
            ct_buf = ctypes.create_string_buffer(ct_len.value)
            ss_buf = ctypes.create_string_buffer(ss_len.value)
            if (
                self._lib.EVP_PKEY_encapsulate(
                    ctx, ct_buf, ctypes.byref(ct_len), ss_buf, ctypes.byref(ss_len)
                )
                != 1
            ):
                raise PqcBackendError(f"ML-KEM-768 encapsulate failed: {self._drain_errors()}")
            return ct_buf.raw[: ct_len.value], ss_buf.raw[: ss_len.value]
        finally:
            if ctx:
                self._lib.EVP_PKEY_CTX_free(ctx)
            self._lib.EVP_PKEY_free(pkey)

    def mlkem768_decapsulate(self, priv_bytes: bytes, ct_bytes: bytes) -> bytes:
        self._lib.ERR_clear_error()
        if len(priv_bytes) != MLKEM768_PRIV_LEN:
            raise ValueError(
                f"ML-KEM-768 private key must be {MLKEM768_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        if len(ct_bytes) != MLKEM768_CT_LEN:
            raise ValueError(
                f"ML-KEM-768 ciphertext must be {MLKEM768_CT_LEN} bytes, got {len(ct_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-KEM-768", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(f"Invalid ML-KEM-768 private key: {self._drain_errors()}")
        ctx = None
        try:
            ctx = self._lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
            if not ctx:
                raise PqcBackendError(
                    f"EVP_PKEY_CTX_new_from_pkey failed: {self._drain_errors()}"
                )
            if self._lib.EVP_PKEY_decapsulate_init(ctx, None) != 1:
                raise PqcBackendError(
                    f"ML-KEM-768 decapsulate_init failed: {self._drain_errors()}"
                )
            ss_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_PKEY_decapsulate(
                    ctx, None, ctypes.byref(ss_len), ct_bytes, len(ct_bytes)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-KEM-768 decapsulate size query failed: {self._drain_errors()}"
                )
            if ss_len.value != MLKEM768_SS_LEN:
                raise PqcBackendError(f"Unexpected ML-KEM-768 ss size: {ss_len.value}")
            ss_buf = ctypes.create_string_buffer(ss_len.value)
            if (
                self._lib.EVP_PKEY_decapsulate(
                    ctx, ss_buf, ctypes.byref(ss_len), ct_bytes, len(ct_bytes)
                )
                != 1
            ):
                raise PqcBackendError(f"ML-KEM-768 decapsulate failed: {self._drain_errors()}")
            return ss_buf.raw[: ss_len.value]
        finally:
            if ctx:
                self._lib.EVP_PKEY_CTX_free(ctx)
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_keygen(self) -> tuple[bytes, bytes]:
        self._lib.ERR_clear_error()
        pkey = self._lib.EVP_PKEY_Q_keygen(None, None, b"ML-DSA-65")
        if not pkey:
            raise PqcBackendError(f"ML-DSA-65 keygen failed: {self._drain_errors()}")
        try:
            return (
                self._get_param_bytes(pkey, b"pub", MLDSA65_PUB_LEN),
                self._get_param_bytes(pkey, b"priv", MLDSA65_PRIV_LEN),
            )
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_public_from_private(self, priv_bytes: bytes) -> bytes:
        self._lib.ERR_clear_error()
        if len(priv_bytes) != MLDSA65_PRIV_LEN:
            raise ValueError(
                f"ML-DSA-65 private key must be {MLDSA65_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-DSA-65", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(f"Failed to load ML-DSA-65 private key: {self._drain_errors()}")
        try:
            return self._get_param_bytes(pkey, b"pub", MLDSA65_PUB_LEN)
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_sign(self, priv_bytes: bytes, message: bytes) -> bytes:
        self._lib.ERR_clear_error()
        if len(priv_bytes) != MLDSA65_PRIV_LEN:
            raise ValueError(
                f"ML-DSA-65 private key must be {MLDSA65_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-DSA-65", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(f"Invalid ML-DSA-65 private key: {self._drain_errors()}")
        mctx = None
        try:
            mctx = self._lib.EVP_MD_CTX_new()
            if not mctx:
                raise PqcBackendError(f"EVP_MD_CTX_new failed: {self._drain_errors()}")
            if self._lib.EVP_DigestSignInit_ex(mctx, None, None, None, None, pkey, None) != 1:
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSignInit_ex failed: {self._drain_errors()}"
                )
            sig_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_DigestSign(
                    mctx, None, ctypes.byref(sig_len), message, len(message)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSign size query failed: {self._drain_errors()}"
                )
            if sig_len.value != MLDSA65_SIG_LEN:
                raise PqcBackendError(f"Unexpected ML-DSA-65 signature size: {sig_len.value}")
            sig_buf = ctypes.create_string_buffer(sig_len.value)
            if (
                self._lib.EVP_DigestSign(
                    mctx, sig_buf, ctypes.byref(sig_len), message, len(message)
                )
                != 1
            ):
                raise PqcBackendError(f"ML-DSA-65 DigestSign failed: {self._drain_errors()}")
            return sig_buf.raw[: sig_len.value]
        finally:
            if mctx:
                self._lib.EVP_MD_CTX_free(mctx)
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_verify(self, pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
        self._lib.ERR_clear_error()
        if len(pub_bytes) != MLDSA65_PUB_LEN or len(sig_bytes) != MLDSA65_SIG_LEN:
            return False
        pkey = self._lib.EVP_PKEY_new_raw_public_key_ex(
            None, b"ML-DSA-65", None, pub_bytes, len(pub_bytes)
        )
        if not pkey:
            self._drain_errors()
            return False
        mctx = None
        try:
            mctx = self._lib.EVP_MD_CTX_new()
            if not mctx:
                self._drain_errors()
                return False
            if self._lib.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pkey, None) != 1:
                self._drain_errors()
                return False
            rc = self._lib.EVP_DigestVerify(
                mctx, sig_bytes, len(sig_bytes), message, len(message)
            )
            if rc != 1:
                self._drain_errors()
                return False
            return True
        finally:
            if mctx:
                self._lib.EVP_MD_CTX_free(mctx)
            self._lib.EVP_PKEY_free(pkey)


_BACKEND: _OpenSslPqcBackend | None = None
_BACKEND_LOCK = threading.Lock()


def get_pqc_backend() -> _OpenSslPqcBackend:
    """Return the process-wide initialized OpenSSL 3.5+ PQC backend."""
    global _BACKEND
    if _BACKEND is None:
        with _BACKEND_LOCK:
            if _BACKEND is None:
                _BACKEND = _OpenSslPqcBackend()
    return _BACKEND


# ---------------------------------------------------------------------------
# HKDF-SHA384 & HMAC-SHA384 Helpers
# ---------------------------------------------------------------------------


def hkdf_sha384(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive ``length`` bytes using RFC 5869 HKDF-SHA384."""
    if not ikm:
        raise ValueError("HKDF IKM must be non-empty")
    if length <= 0 or length > 255 * 48:
        raise ValueError(f"Invalid HKDF-SHA384 output length: {length}")
    hkdf = HKDF(
        algorithm=hashes.SHA384(),
        length=length,
        salt=salt if salt else None,
        info=info,
    )
    return hkdf.derive(ikm)


def hmac_sha384(key: bytes, message: bytes) -> bytes:
    """Compute RFC 2104 HMAC-SHA384 (48 B)."""
    return hmac.new(key, message, hashlib.sha384).digest()


# ---------------------------------------------------------------------------
# 1. Hybrid KEM: X25519 + ML-KEM-768
# ---------------------------------------------------------------------------


def kem_keygen() -> HybridKemKeypair:
    """Generate a Hybrid X25519 + ML-KEM-768 keypair."""
    backend = get_pqc_backend()
    x_priv_obj = X25519PrivateKey.generate()
    x_priv = x_priv_obj.private_bytes_raw()
    x_pub = x_priv_obj.public_key().public_bytes_raw()
    ml_pub, ml_priv = backend.mlkem768_keygen()
    return HybridKemKeypair(public_key=x_pub + ml_pub, private_key=x_priv + ml_priv)


def kem_public_from_private(dk_kem_priv: bytes) -> bytes:
    """Derive the 1216-byte Hybrid KEM public key from a 2432-byte private key."""
    if len(dk_kem_priv) != HYBRID_KEM_PRIV_LEN:
        raise ValueError(f"dk_kem_priv must be {HYBRID_KEM_PRIV_LEN} bytes, got {len(dk_kem_priv)}")
    backend = get_pqc_backend()
    x_pub = X25519PrivateKey.from_private_bytes(
        dk_kem_priv[:X25519_PRIV_LEN]
    ).public_key().public_bytes_raw()
    ml_pub = backend.mlkem768_public_from_private(dk_kem_priv[X25519_PRIV_LEN:])
    return x_pub + ml_pub


def kem_encapsulate(dk_kem_pub: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a 32-byte shared secret to a recipient's 1216-byte Hybrid KEM public key."""
    if len(dk_kem_pub) != HYBRID_KEM_PUB_LEN:
        raise ValueError(f"dk_kem_pub must be {HYBRID_KEM_PUB_LEN} bytes, got {len(dk_kem_pub)}")
    backend = get_pqc_backend()
    x_peer_pub = X25519PublicKey.from_public_bytes(dk_kem_pub[:X25519_PUB_LEN])
    ml_peer_pub = dk_kem_pub[X25519_PUB_LEN:]

    x_ephem_priv = X25519PrivateKey.generate()
    x_ephem_pub = x_ephem_priv.public_key().public_bytes_raw()
    x_ss = x_ephem_priv.exchange(x_peer_pub)
    if x_ss == _ZERO_X25519_BYTES:
        raise ValueError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)")

    ml_ct, ml_ss = backend.mlkem768_encapsulate(ml_peer_pub)
    kem_ciphertext = x_ephem_pub + ml_ct
    shared_secret = hkdf_sha384(
        ikm=x_ss + ml_ss,
        salt=KEM_HKDF_SALT,
        info=kem_ciphertext + dk_kem_pub,
        length=HYBRID_KEM_SS_LEN,
    )
    return kem_ciphertext, shared_secret


def kem_decapsulate(
    dk_kem_priv: bytes,
    kem_ciphertext: bytes,
    dk_kem_pub: bytes | None = None,
) -> bytes:
    """Decapsulate a 1120-byte Hybrid KEM ciphertext using the 2432-byte private key."""
    if len(dk_kem_priv) != HYBRID_KEM_PRIV_LEN:
        raise ValueError(f"dk_kem_priv must be {HYBRID_KEM_PRIV_LEN} bytes, got {len(dk_kem_priv)}")
    if len(kem_ciphertext) != HYBRID_KEM_CT_LEN:
        raise ValueError(
            f"kem_ciphertext must be {HYBRID_KEM_CT_LEN} bytes, got {len(kem_ciphertext)}"
        )
    if dk_kem_pub is None:
        dk_kem_pub = kem_public_from_private(dk_kem_priv)
    elif len(dk_kem_pub) != HYBRID_KEM_PUB_LEN:
        raise ValueError(f"dk_kem_pub must be {HYBRID_KEM_PUB_LEN} bytes, got {len(dk_kem_pub)}")

    backend = get_pqc_backend()
    x_priv_obj = X25519PrivateKey.from_private_bytes(dk_kem_priv[:X25519_PRIV_LEN])
    ml_priv = dk_kem_priv[X25519_PRIV_LEN:]

    x_ephem_pub = X25519PublicKey.from_public_bytes(kem_ciphertext[:X25519_PUB_LEN])
    ml_ct = kem_ciphertext[X25519_PUB_LEN:]

    x_ss = x_priv_obj.exchange(x_ephem_pub)
    if x_ss == _ZERO_X25519_BYTES:
        raise ValueError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)")
    ml_ss = backend.mlkem768_decapsulate(ml_priv, ml_ct)

    return hkdf_sha384(
        ikm=x_ss + ml_ss,
        salt=KEM_HKDF_SALT,
        info=kem_ciphertext + dk_kem_pub,
        length=HYBRID_KEM_SS_LEN,
    )


async def kem_keygen_async() -> HybridKemKeypair:
    """Async thread-offloaded wrapper for :func:`kem_keygen`."""
    return await asyncio.to_thread(kem_keygen)


async def kem_encapsulate_async(dk_kem_pub: bytes) -> tuple[bytes, bytes]:
    """Async thread-offloaded wrapper for :func:`kem_encapsulate`."""
    return await asyncio.to_thread(kem_encapsulate, dk_kem_pub)


async def kem_decapsulate_async(
    dk_kem_priv: bytes,
    kem_ciphertext: bytes,
    dk_kem_pub: bytes | None = None,
) -> bytes:
    """Async thread-offloaded wrapper for :func:`kem_decapsulate`."""
    return await asyncio.to_thread(kem_decapsulate, dk_kem_priv, kem_ciphertext, dk_kem_pub)


# ---------------------------------------------------------------------------
# 2. Hybrid Signatures: Ed25519 + ML-DSA-65
# ---------------------------------------------------------------------------


def sig_keygen() -> HybridSigKeypair:
    """Generate a Hybrid Ed25519 + ML-DSA-65 signing keypair."""
    backend = get_pqc_backend()
    ed_priv_obj = Ed25519PrivateKey.generate()
    ed_priv = ed_priv_obj.private_bytes_raw()
    ed_pub = ed_priv_obj.public_key().public_bytes_raw()
    ml_pub, ml_priv = backend.mldsa65_keygen()
    return HybridSigKeypair(public_key=ed_pub + ml_pub, private_key=ed_priv + ml_priv)


def sig_public_from_private(ik_sig_priv: bytes) -> bytes:
    """Derive the 1984-byte Hybrid Signature public key from a 4064-byte private key."""
    if len(ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(f"ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(ik_sig_priv)}")
    backend = get_pqc_backend()
    ed_pub = Ed25519PrivateKey.from_private_bytes(
        ik_sig_priv[:ED25519_PRIV_LEN]
    ).public_key().public_bytes_raw()
    ml_pub = backend.mldsa65_public_from_private(ik_sig_priv[ED25519_PRIV_LEN:])
    return ed_pub + ml_pub


def sig_sign(
    ik_sig_priv: bytes,
    message: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bytes:
    """Sign ``domain_prefix || message`` with BOTH Ed25519 and ML-DSA-65 (3373 B)."""
    if len(ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(f"ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(ik_sig_priv)}")
    backend = get_pqc_backend()
    signing_input = domain_prefix + message
    ed_sig = Ed25519PrivateKey.from_private_bytes(ik_sig_priv[:ED25519_PRIV_LEN]).sign(
        signing_input
    )
    ml_sig = backend.mldsa65_sign(ik_sig_priv[ED25519_PRIV_LEN:], signing_input)
    return ed_sig + ml_sig


def sig_verify(
    ik_sig_pub: bytes,
    message: bytes,
    signature: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bool:
    """Verify BOTH Ed25519 and ML-DSA-65 signatures over ``domain_prefix || message``."""
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN or len(signature) != HYBRID_SIG_LEN:
        return False
    backend = get_pqc_backend()
    signing_input = domain_prefix + message
    ed_ok = False
    try:
        Ed25519PublicKey.from_public_bytes(ik_sig_pub[:ED25519_PUB_LEN]).verify(
            signature[:ED25519_SIG_LEN], signing_input
        )
        ed_ok = True
    except (InvalidSignature, ValueError):
        ed_ok = False
    ml_ok = backend.mldsa65_verify(
        ik_sig_pub[ED25519_PUB_LEN:], signing_input, signature[ED25519_SIG_LEN:]
    )
    return ed_ok and ml_ok


async def sig_keygen_async() -> HybridSigKeypair:
    """Async thread-offloaded wrapper for :func:`sig_keygen`."""
    return await asyncio.to_thread(sig_keygen)


async def sig_sign_async(
    ik_sig_priv: bytes,
    message: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bytes:
    """Async thread-offloaded wrapper for :func:`sig_sign`."""
    return await asyncio.to_thread(sig_sign, ik_sig_priv, message, domain_prefix)


async def sig_verify_async(
    ik_sig_pub: bytes,
    message: bytes,
    signature: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bool:
    """Async thread-offloaded wrapper for :func:`sig_verify`."""
    return await asyncio.to_thread(sig_verify, ik_sig_pub, message, signature, domain_prefix)


def sig_fingerprint_sha384(ik_sig_pub: bytes) -> bytes:
    """Compute the 48-byte SHA-384 fingerprint of a 1984-byte Hybrid identity public key."""
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise ValueError(f"ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(ik_sig_pub)}")
    return hashlib.sha384(ik_sig_pub).digest()


# ---------------------------------------------------------------------------
# 3. Canonical AADs, Message/Edit/Device/CEK Signatures & AEAD
# ---------------------------------------------------------------------------


def _to_utf8_no_pipe(value: str | bytes, field_name: str) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    if b"|" in raw:
        raise ValueError(f"AAD field {field_name!r} must not contain '|'")
    return raw


def build_device_self_sig_message(
    device_id: str | bytes,
    ik_sig_pub: bytes,
    dk_kem_pub: bytes,
) -> bytes:
    """Build canonical device self-signature payload (signed under ``DEVICE_SELF_SIG_DOMAIN``)."""
    did = (
        device_id.lower().encode("utf-8") if isinstance(device_id, str) else device_id.lower()
    )
    if b"|" in did or not did:
        raise ValueError("device_id must be non-empty and must not contain '|'")
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise ValueError(f"ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes")
    if len(dk_kem_pub) != HYBRID_KEM_PUB_LEN:
        raise ValueError(f"dk_kem_pub must be {HYBRID_KEM_PUB_LEN} bytes")
    return did + b"|" + ik_sig_pub + b"|" + dk_kem_pub


def sign_device_self_sig(
    ik_sig_priv: bytes,
    device_id: str | bytes,
    ik_sig_pub: bytes,
    dk_kem_pub: bytes,
) -> bytes:
    """Sign a device key registration proof."""
    payload = build_device_self_sig_message(device_id, ik_sig_pub, dk_kem_pub)
    return sig_sign(ik_sig_priv, payload, domain_prefix=DEVICE_SELF_SIG_DOMAIN)


def verify_device_self_sig(
    device_id: str | bytes,
    ik_sig_pub: bytes,
    dk_kem_pub: bytes,
    device_self_sig: bytes,
) -> bool:
    """Verify a peer device's self-signature before pinning or wrapping CEKs."""
    try:
        payload = build_device_self_sig_message(device_id, ik_sig_pub, dk_kem_pub)
    except ValueError:
        return False
    return sig_verify(ik_sig_pub, payload, device_self_sig, domain_prefix=DEVICE_SELF_SIG_DOMAIN)


def derive_object_key(cek: bytes, nonce: bytes, obj_uuid: str | bytes) -> bytes:
    """Derive per-object 256-bit key."""
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"CEK must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(f"Nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}")
    obj_uuid_bytes = obj_uuid.encode("utf-8") if isinstance(obj_uuid, str) else obj_uuid
    if not obj_uuid_bytes:
        raise ValueError("obj_uuid must be non-empty")
    return hkdf_sha384(
        ikm=cek,
        salt=nonce,
        info=OBJ_KEY_INFO_PREFIX + obj_uuid_bytes,
        length=AES256GCM_KEY_LEN,
    )


def build_message_aad(
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    reply_to_id: str | bytes | None = None,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a channel message."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    obj = _to_utf8_no_pipe(obj_uuid, "obj_uuid")
    auth = _to_utf8_no_pipe(author_id, "author_id")
    if not ch or not obj or not auth:
        raise ValueError("channel_id, obj_uuid, and author_id must be non-empty")
    rep = b"" if reply_to_id is None else _to_utf8_no_pipe(reply_to_id, "reply_to_id")
    return (
        MSG_AAD_PREFIX
        + ch
        + b"|"
        + obj
        + b"|"
        + auth
        + b"|"
        + str(epoch).encode("ascii")
        + b"|"
        + rep
    )


def build_message_edit_aad(
    channel_id: str | bytes,
    message_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an edited channel message."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    mid = _to_utf8_no_pipe(message_id, "message_id")
    auth = _to_utf8_no_pipe(author_id, "author_id")
    if not ch or not mid or not auth:
        raise ValueError("channel_id, message_id, and author_id must be non-empty")
    return (
        MSG_EDIT_AAD_PREFIX + ch + b"|" + mid + b"|" + auth + b"|" + str(epoch).encode("ascii")
    )


def build_device_label_aad(device_id: str | bytes) -> bytes:
    """Build canonical AES-256-GCM AAD for an encrypted device label."""
    did = device_id.lower().encode("utf-8") if isinstance(device_id, str) else device_id.lower()
    if b"|" in did or not did:
        raise ValueError("device_id must be non-empty and must not contain '|'")
    return DEVICE_LABEL_AAD_PREFIX + did


def derive_bot_device_label_key(dk_kem_priv: bytes) -> bytes:
    """Derive a deterministic 32-byte AES-256-GCM key for encrypting bot device labels."""
    return hkdf_sha384(
        ikm=dk_kem_priv,
        salt=b"",
        info=BOT_DEVICE_LABEL_KEY_INFO,
        length=AES256GCM_KEY_LEN,
    )


class VaultManager:
    """Aligned AAD helpers for zero-knowledge vault wraps and device labels."""

    VAULT_AAD_PASSWORD: Final[bytes] = VAULT_AAD_PASSWORD
    VAULT_AAD_RECOVERY: Final[bytes] = VAULT_AAD_RECOVERY
    DEVICE_LABEL_AAD_PREFIX: Final[bytes] = DEVICE_LABEL_AAD_PREFIX

    @staticmethod
    def build_device_label_aad(device_id: str | bytes) -> bytes:
        return build_device_label_aad(device_id)

    @staticmethod
    def wrap_vault(
        key: bytes,
        plaintext: bytes,
        aad: bytes,
        *,
        nonce: bytes | None = None,
    ) -> bytes:
        """Encrypt a vault payload returning ``nonce_12b || ciphertext || tag_16b``."""
        actual_nonce = os.urandom(AES256GCM_NONCE_LEN) if nonce is None else nonce
        return actual_nonce + aead_encrypt(key, actual_nonce, plaintext, aad)

    @staticmethod
    def unwrap_vault(
        key: bytes,
        blob: bytes,
        aad: bytes,
        *,
        allow_legacy_empty_aad: bool = True,
    ) -> bytes:
        """Decrypt a vault blob with aligned AAD, falling back to ``b''`` for legacy vaults."""
        if len(blob) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
            raise DecryptionError("Vault blob shorter than nonce + GCM tag")
        nonce = blob[:AES256GCM_NONCE_LEN]
        ct = blob[AES256GCM_NONCE_LEN:]
        try:
            return aead_decrypt(key, nonce, ct, aad)
        except DecryptionError:
            if allow_legacy_empty_aad and aad:
                return aead_decrypt(key, nonce, ct, b"")
            raise

    @staticmethod
    def encrypt_device_label(
        key: bytes,
        device_id: str | bytes,
        label: str,
        *,
        nonce: bytes | None = None,
    ) -> bytes:
        """Encrypt a device label bound to ``DEVICE_LABEL_AAD_PREFIX + device_id.lower()``."""
        actual_nonce = os.urandom(AES256GCM_NONCE_LEN) if nonce is None else nonce
        aad = build_device_label_aad(device_id)
        return actual_nonce + aead_encrypt(key, actual_nonce, label.encode("utf-8"), aad)

    @staticmethod
    def decrypt_device_label(
        key: bytes,
        device_id: str | bytes,
        blob: bytes,
        *,
        allow_legacy_empty_aad: bool = True,
    ) -> str:
        """Decrypt a device label with aligned AAD, falling back to ``b''`` for legacy labels."""
        if len(blob) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
            raise DecryptionError("Device label blob shorter than nonce + GCM tag")
        nonce = blob[:AES256GCM_NONCE_LEN]
        ct = blob[AES256GCM_NONCE_LEN:]
        aad = build_device_label_aad(device_id)
        try:
            plain = aead_decrypt(key, nonce, ct, aad)
        except DecryptionError:
            if allow_legacy_empty_aad and aad:
                plain = aead_decrypt(key, nonce, ct, b"")
            else:
                raise
        return plain.decode("utf-8")


def build_cek_envelope_aad(
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a wrapped CEK envelope."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    sender = _to_utf8_no_pipe(sender_device_id, "sender_device_id")
    recipient = _to_utf8_no_pipe(recipient_device_id, "recipient_device_id")
    if not ch or not sender or not recipient:
        raise ValueError("channel_id, sender_device_id, and recipient_device_id must be non-empty")
    return (
        CEK_ENVELOPE_AAD_PREFIX
        + ch
        + b"|"
        + str(epoch).encode("ascii")
        + b"|"
        + sender
        + b"|"
        + recipient
    )


def build_poll_question_aad(
    channel_id: str | bytes,
    poll_id: str | bytes,
    message_id: str | bytes,
    epoch: int,
) -> bytes:
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    pid = _to_utf8_no_pipe(poll_id, "poll_id")
    mid = _to_utf8_no_pipe(message_id, "message_id")
    if not ch or not pid or not mid:
        raise ValueError("channel_id, poll_id, and message_id must be non-empty")
    return (
        POLL_QUESTION_AAD_PREFIX + ch + b"|" + pid + b"|" + mid + b"|" + str(epoch).encode("ascii")
    )


def build_poll_option_aad(
    channel_id: str | bytes,
    poll_id: str | bytes,
    option_id: str | bytes,
    position: int,
    epoch: int,
) -> bytes:
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    if position < 0:
        raise ValueError(f"position must be >= 0, got {position}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    pid = _to_utf8_no_pipe(poll_id, "poll_id")
    oid = _to_utf8_no_pipe(option_id, "option_id")
    if not ch or not pid or not oid:
        raise ValueError("channel_id, poll_id, and option_id must be non-empty")
    return (
        POLL_OPTION_AAD_PREFIX
        + ch
        + b"|"
        + pid
        + b"|"
        + oid
        + b"|"
        + str(position).encode("ascii")
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_poll_sig_payload(
    channel_id: str | bytes,
    poll_id: str | bytes,
    message_id: str | bytes,
    epoch: int,
    question_nonce: bytes,
    question_ciphertext: bytes,
    options: list[tuple[str | bytes, int, bytes, bytes]],
    *,
    allows_multi_select: bool = False,
    closes_at_iso: str = "",
) -> bytes:
    question_aad = build_poll_question_aad(channel_id, poll_id, message_id, epoch)
    closes_bytes = _to_utf8_no_pipe(closes_at_iso, "closes_at_iso")
    normalized: list[tuple[bytes, int, bytes, bytes]] = []
    for opt_id, position, opt_nonce, opt_ct in options:
        if position < 0:
            raise ValueError(f"position must be >= 0, got {position}")
        oid_raw = opt_id.encode("utf-8") if isinstance(opt_id, str) else opt_id
        oid = _to_utf8_no_pipe(oid_raw.lower(), "option_id")
        if not oid:
            raise ValueError("option_id must be non-empty")
        normalized.append((oid, position, opt_nonce, opt_ct))
    normalized.sort(key=lambda item: item[0])
    hasher = hashlib.sha384()
    for oid, position, opt_nonce, opt_ct in normalized:
        hasher.update(oid)
        hasher.update(b"|")
        hasher.update(struct.pack(">I", position))
        hasher.update(b"|")
        hasher.update(opt_nonce)
        hasher.update(struct.pack(">I", len(opt_ct)))
        hasher.update(opt_ct)
    options_hash = hasher.digest()
    multi_flag = b"1" if allows_multi_select else b"0"
    return (
        question_aad
        + b"|"
        + multi_flag
        + b"|"
        + closes_bytes
        + b"|"
        + question_nonce
        + struct.pack(">I", len(question_ciphertext))
        + question_ciphertext
        + b"|"
        + options_hash
    )


def build_emoji_fek_aad(
    emoji_id: str | bytes,
    shortcode: str | bytes,
    sender_device_id: str | bytes,
    epoch: int,
) -> bytes:
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    eid = _to_utf8_no_pipe(emoji_id, "emoji_id")
    sc = _to_utf8_no_pipe(shortcode, "shortcode")
    sdid = _to_utf8_no_pipe(sender_device_id, "sender_device_id")
    if not eid or not sc or not sdid:
        raise ValueError("emoji_id, shortcode, and sender_device_id must be non-empty")
    return (
        EMOJI_FEK_AAD_PREFIX + eid + b"|" + sc + b"|" + sdid + b"|" + str(epoch).encode("ascii")
    )


def build_emoji_sig_payload(
    emoji_id: str | bytes,
    shortcode: str | bytes,
    sender_device_id: str | bytes,
    epoch: int,
    nonce: bytes,
    wrapped_fek: bytes,
    blob_sha384: bytes,
) -> bytes:
    if len(blob_sha384) != FINGERPRINT_SHA384_LEN:
        raise ValueError(
            f"blob_sha384 must be {FINGERPRINT_SHA384_LEN} bytes, got {len(blob_sha384)}"
        )
    fek_aad = build_emoji_fek_aad(emoji_id, shortcode, sender_device_id, epoch)
    return fek_aad + b"|" + nonce + wrapped_fek + b"|" + blob_sha384


def build_emoji_blob_aad(
    emoji_id: str | bytes,
    shortcode: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a custom emoji image blob (PROTOCOL.md §3.7)."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    eid = _to_utf8_no_pipe(emoji_id, "emoji_id")
    sc = _to_utf8_no_pipe(shortcode, "shortcode")
    if not eid or not sc:
        raise ValueError("emoji_id and shortcode must be non-empty")
    return EMOJI_BLOB_AAD_PREFIX + eid + b"|" + sc + b"|" + str(epoch).encode("ascii")


def decrypt_custom_emoji(
    *,
    emoji_key: bytes,
    emoji_id: str,
    shortcode: str,
    sender_device_id: str,
    epoch: int,
    fek_nonce: bytes,
    wrapped_fek: bytes,
    sender_sig: bytes,
    blob_bytes: bytes,
    sender_ik_sig_pub: bytes,
) -> bytes:
    """Verify Hybrid PQ signature and decrypt a custom emoji blob (fail-closed)."""
    if len(emoji_key) != AES256GCM_KEY_LEN:
        raise ValueError(f"emoji_key must be {AES256GCM_KEY_LEN} bytes")
    if len(sender_ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise ValueError(f"sender_ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes")
    if len(fek_nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(f"fek_nonce must be {AES256GCM_NONCE_LEN} bytes")
    if len(blob_bytes) <= AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise ValueError("custom emoji blob truncated")
    norm_sc = shortcode.strip().lower()
    blob_sha384 = hashlib.sha384(blob_bytes).digest()
    sig_payload = build_emoji_sig_payload(
        emoji_id, norm_sc, sender_device_id, epoch, fek_nonce, wrapped_fek, blob_sha384
    )
    if not sig_verify(
        sender_ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=EMOJI_SIG_DOMAIN,
    ):
        raise ValueError("Invalid Hybrid PQ signature on custom emoji envelope")
    fek_aad = build_emoji_fek_aad(emoji_id, norm_sc, sender_device_id, epoch)
    fek = aead_decrypt(emoji_key, fek_nonce, wrapped_fek, fek_aad)
    blob_aad = build_emoji_blob_aad(emoji_id, norm_sc, epoch)
    blob_nonce = blob_bytes[:AES256GCM_NONCE_LEN]
    blob_ct = blob_bytes[AES256GCM_NONCE_LEN:]
    return aead_decrypt(fek, blob_nonce, blob_ct, blob_aad)


def build_recovery_reset_message(
    challenge_id: str | bytes,
    challenge_nonce_b64: str | bytes,
    new_auth_salt_b64: str | bytes,
    new_auth_secret_b64: str | bytes,
) -> bytes:
    ch_id = _to_utf8_no_pipe(challenge_id, "challenge_id")
    nonce_b64 = _to_utf8_no_pipe(challenge_nonce_b64, "challenge_nonce_b64")
    salt_b64 = _to_utf8_no_pipe(new_auth_salt_b64, "new_auth_salt_b64")
    secret_b64 = _to_utf8_no_pipe(new_auth_secret_b64, "new_auth_secret_b64")
    if not ch_id or not nonce_b64 or not salt_b64 or not secret_b64:
        raise ValueError("Recovery reset message fields must be non-empty")
    return ch_id + b"|" + nonce_b64 + b"|" + salt_b64 + b"|" + secret_b64


def build_recovery_reset_message_v2(
    challenge_id: str | bytes,
    challenge_nonce_b64: str | bytes,
    new_auth_salt_b64: str | bytes,
    new_auth_secret_b64: str | bytes,
    new_password_wrapped_vault: bytes,
    kdf_params: dict[str, object],
) -> bytes:
    base = build_recovery_reset_message(
        challenge_id, challenge_nonce_b64, new_auth_salt_b64, new_auth_secret_b64
    )
    if not new_password_wrapped_vault:
        raise ValueError("new_password_wrapped_vault must be non-empty")
    memory_kib = kdf_params.get("memory_kib")
    parallelism = kdf_params.get("parallelism")
    time_cost = kdf_params.get("time_cost")
    for field_name, val in (
        ("memory_kib", memory_kib),
        ("parallelism", parallelism),
        ("time_cost", time_cost),
    ):
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"kdf_params[{field_name!r}] must be an integer")
    vault_sha384_hex = hashlib.sha384(new_password_wrapped_vault).hexdigest().encode("ascii")
    canonical_kdf_json = json.dumps(
        {
            "memory_kib": memory_kib,
            "parallelism": parallelism,
            "time_cost": time_cost,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return base + b"|" + vault_sha384_hex + b"|" + canonical_kdf_json


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with AES-256-GCM (returns ``ciphertext || tag_16b``)."""
    if len(key) != AES256GCM_KEY_LEN:
        raise ValueError(f"AES-256-GCM key must be {AES256GCM_KEY_LEN} bytes, got {len(key)}")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(f"AES-256-GCM nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}")
    return AESGCM(key).encrypt(nonce, plaintext, aad if aad else None)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Decrypt AES-256-GCM (``ciphertext || tag_16b``)."""
    if len(key) != AES256GCM_KEY_LEN:
        raise ValueError(f"AES-256-GCM key must be {AES256GCM_KEY_LEN} bytes, got {len(key)}")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(f"AES-256-GCM nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}")
    if len(ciphertext) < AES256GCM_TAG_LEN:
        raise DecryptionError("Ciphertext shorter than 16-byte GCM tag")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad if aad else None)
    except InvalidTag as exc:
        raise DecryptionError("AES-256-GCM authentication failed") from exc


def has_cf_pad_magic(data: bytes | bytearray) -> bool:
    """Return True if ``data`` starts with the 4-byte ``CFP1`` padding magic."""
    return len(data) >= len(CF_PAD_MAGIC) and bytes(data[:4]) == CF_PAD_MAGIC


def select_message_pad_bucket(payload_len: int) -> int:
    """Pick the smallest ``cf_pad_v1`` message bucket holding header + payload."""
    if isinstance(payload_len, bool) or not isinstance(payload_len, int) or payload_len < 0:
        raise ValueError(f"payload_len must be a non-negative integer, got {payload_len!r}")
    needed = CF_PAD_HEADER_LEN + payload_len
    for bucket in MESSAGE_PAD_BUCKETS:
        if needed <= bucket:
            return bucket
    raise ValueError(
        f"Message payload ({payload_len} B) exceeds cf_pad_v1 max plaintext "
        f"({MAX_MESSAGE_PAD_PLAINTEXT} B)"
    )


def pad_message_payload(raw: bytes | bytearray) -> bytes:
    """Pad raw message plaintext into a ``cf_pad_v1`` power-of-two bucket."""
    raw_bytes = bytes(raw)
    bucket = select_message_pad_bucket(len(raw_bytes))
    pad_len = bucket - CF_PAD_HEADER_LEN - len(raw_bytes)
    return CF_PAD_MAGIC + struct.pack(">I", len(raw_bytes)) + raw_bytes + (b"\x00" * pad_len)


def unpad_message_payload(data: bytes | bytearray) -> bytes:
    """Unpad a ``cf_pad_v1`` message payload; pass legacy non-CFP1 bytes through unchanged."""
    raw = bytes(data)
    if not has_cf_pad_magic(raw):
        return raw
    if len(raw) < CF_PAD_HEADER_LEN:
        raise DecryptionError("Truncated cf_pad_v1 message header")
    if len(raw) not in MESSAGE_PAD_BUCKETS:
        raise DecryptionError(f"Invalid cf_pad_v1 message bucket size: {len(raw)}")
    payload_len = struct.unpack(">I", raw[4:8])[0]
    if CF_PAD_HEADER_LEN + payload_len > len(raw):
        raise DecryptionError(
            f"cf_pad_v1 message payload_len ({payload_len}) exceeds bucket ({len(raw)})"
        )
    expected_bucket = select_message_pad_bucket(payload_len)
    if len(raw) != expected_bucket:
        raise DecryptionError(
            f"Non-minimal cf_pad_v1 message bucket: got {len(raw)}, "
            f"expected {expected_bucket} for payload_len {payload_len}"
        )
    pad_or = 0
    for b in raw[CF_PAD_HEADER_LEN + payload_len :]:
        pad_or |= b
    if pad_or != 0:
        raise DecryptionError("Non-zero padding byte detected in cf_pad_v1 message")
    return raw[CF_PAD_HEADER_LEN : CF_PAD_HEADER_LEN + payload_len]


def select_attachment_pad_bucket(
    payload_len: int,
    max_plaintext_bytes: int | None = None,
) -> int:
    """Pick the smallest ``cf_pad_v1`` attachment/preview bucket."""
    if isinstance(payload_len, bool) or not isinstance(payload_len, int) or payload_len < 0:
        raise ValueError(f"payload_len must be a non-negative integer, got {payload_len!r}")
    needed = CF_PAD_HEADER_LEN + payload_len
    if max_plaintext_bytes is not None:
        if (
            isinstance(max_plaintext_bytes, bool)
            or not isinstance(max_plaintext_bytes, int)
            or max_plaintext_bytes < CF_PAD_HEADER_LEN
        ):
            raise ValueError(f"Invalid max_plaintext_bytes: {max_plaintext_bytes!r}")
        if needed > max_plaintext_bytes:
            raise ValueError(
                f"Attachment payload ({payload_len} B + {CF_PAD_HEADER_LEN} B header) "
                f"exceeds max_plaintext_bytes ({max_plaintext_bytes})"
            )
    bucket: int | None = None
    for small in ATTACHMENT_SMALL_BUCKETS:
        if needed <= small:
            bucket = small
            break
    if bucket is None:
        blocks = (needed + ATTACHMENT_BLOCK_SIZE - 1) // ATTACHMENT_BLOCK_SIZE
        bucket = blocks * ATTACHMENT_BLOCK_SIZE
    if max_plaintext_bytes is not None and bucket > max_plaintext_bytes:
        bucket = max_plaintext_bytes
    return bucket


def pad_attachment_payload(
    raw: bytes | bytearray,
    *,
    max_plaintext_bytes: int | None = None,
) -> bytes:
    """Pad raw attachment/preview bytes into a ``cf_pad_v1`` bucket."""
    raw_bytes = bytes(raw)
    bucket = select_attachment_pad_bucket(len(raw_bytes), max_plaintext_bytes=max_plaintext_bytes)
    pad_len = bucket - CF_PAD_HEADER_LEN - len(raw_bytes)
    return CF_PAD_MAGIC + struct.pack(">I", len(raw_bytes)) + raw_bytes + (b"\x00" * pad_len)


def unpad_attachment_payload(
    data: bytes | bytearray,
    *,
    max_plaintext_bytes: int | None = None,
) -> bytes:
    """Strictly unpad a ``cf_pad_v1`` attachment/preview frame (fail-closed)."""
    raw = bytes(data)
    if len(raw) < CF_PAD_HEADER_LEN:
        raise DecryptionError("Truncated cf_pad_v1 attachment header")
    if not hmac.compare_digest(raw[:4], CF_PAD_MAGIC):
        raise DecryptionError("Invalid cf_pad_v1 attachment magic")
    payload_len = struct.unpack(">I", raw[4:8])[0]
    if CF_PAD_HEADER_LEN + payload_len > len(raw):
        raise DecryptionError(
            f"cf_pad_v1 attachment payload_len ({payload_len}) exceeds frame ({len(raw)})"
        )
    expected_bucket = select_attachment_pad_bucket(
        payload_len, max_plaintext_bytes=max_plaintext_bytes
    )
    if len(raw) != expected_bucket:
        raise DecryptionError(
            f"Non-minimal cf_pad_v1 attachment bucket: got {len(raw)}, "
            f"expected {expected_bucket} for payload_len {payload_len}"
        )
    pad_start = CF_PAD_HEADER_LEN + payload_len
    pad_len = len(raw) - pad_start
    if pad_len > 0 and not hmac.compare_digest(memoryview(raw)[pad_start:], bytes(pad_len)):
        raise DecryptionError("Non-zero padding byte detected in cf_pad_v1 attachment")
    return raw[CF_PAD_HEADER_LEN:pad_start]


def encrypt_message(
    *,
    cek: bytes,
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    plaintext: bytes,
    reply_to_id: str | bytes | None = None,
    nonce: bytes | None = None,
    pad: bool = False,
) -> EncryptedMessage:
    """Encrypt a message payload using per-object HKDF key and canonical message AAD."""
    actual_nonce = os.urandom(AES256GCM_NONCE_LEN) if nonce is None else nonce
    k_obj = derive_object_key(cek, actual_nonce, obj_uuid)
    aad = build_message_aad(channel_id, obj_uuid, author_id, epoch, reply_to_id)
    pt_bytes = pad_message_payload(plaintext) if pad else plaintext
    ct = aead_encrypt(k_obj, actual_nonce, pt_bytes, aad)
    return EncryptedMessage(nonce=actual_nonce, ciphertext=ct, aad=aad)


def decrypt_message(
    *,
    cek: bytes,
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    nonce: bytes,
    ciphertext: bytes,
    reply_to_id: str | bytes | None = None,
) -> bytes:
    """Decrypt a message payload using per-object HKDF key and canonical message AAD."""
    k_obj = derive_object_key(cek, nonce, obj_uuid)
    aad = build_message_aad(channel_id, obj_uuid, author_id, epoch, reply_to_id)
    return unpad_message_payload(aead_decrypt(k_obj, nonce, ciphertext, aad))


def sign_message(ik_sig_priv: bytes, aad: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Sign message: ``HybridSig.Sign(priv, AAD || '|' || nonce || ct, MSG_SIG_DOMAIN)``."""
    return sig_sign(ik_sig_priv, aad + b"|" + nonce + ciphertext, domain_prefix=MSG_SIG_DOMAIN)


def verify_message_sig(
    ik_sig_pub: bytes, aad: bytes, nonce: bytes, ciphertext: bytes, sender_sig: bytes
) -> bool:
    """Verify a message envelope's hybrid signature."""
    return sig_verify(
        ik_sig_pub, aad + b"|" + nonce + ciphertext, sender_sig, domain_prefix=MSG_SIG_DOMAIN
    )


def encrypt_message_edit(
    *,
    cek: bytes,
    channel_id: str | bytes,
    message_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
    plaintext: bytes,
    nonce: bytes | None = None,
    pad: bool = False,
) -> EncryptedMessage:
    """Encrypt an edited message payload using canonical edit AAD."""
    actual_nonce = os.urandom(AES256GCM_NONCE_LEN) if nonce is None else nonce
    k_obj = derive_object_key(cek, actual_nonce, message_id)
    aad = build_message_edit_aad(channel_id, message_id, author_id, epoch)
    pt_bytes = pad_message_payload(plaintext) if pad else plaintext
    ct = aead_encrypt(k_obj, actual_nonce, pt_bytes, aad)
    return EncryptedMessage(nonce=actual_nonce, ciphertext=ct, aad=aad)


def decrypt_message_edit(
    *,
    cek: bytes,
    channel_id: str | bytes,
    message_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """Decrypt an edited message payload using canonical edit AAD."""
    k_obj = derive_object_key(cek, nonce, message_id)
    aad = build_message_edit_aad(channel_id, message_id, author_id, epoch)
    return unpad_message_payload(aead_decrypt(k_obj, nonce, ciphertext, aad))


def sign_message_edit(ik_sig_priv: bytes, aad: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return sig_sign(
        ik_sig_priv, aad + b"|" + nonce + ciphertext, domain_prefix=MSG_EDIT_SIG_DOMAIN
    )


def verify_message_edit_sig(
    ik_sig_pub: bytes, aad: bytes, nonce: bytes, ciphertext: bytes, sender_sig: bytes
) -> bool:
    return sig_verify(
        ik_sig_pub, aad + b"|" + nonce + ciphertext, sender_sig, domain_prefix=MSG_EDIT_SIG_DOMAIN
    )


def wrap_cek_envelope(
    *,
    cek: bytes,
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    recipient_dk_kem_pub: bytes,
    sender_ik_sig_priv: bytes,
    wrap_nonce: bytes | None = None,
) -> WrappedCekEnvelope:
    """PQ-wrap and hybrid-sign a 32-byte CEK for a recipient device."""
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"CEK must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    kem_ct, ss = kem_encapsulate(recipient_dk_kem_pub)
    aad = build_cek_envelope_aad(channel_id, epoch, sender_device_id, recipient_device_id)
    nonce = os.urandom(AES256GCM_NONCE_LEN) if wrap_nonce is None else wrap_nonce
    wrapped_cek = nonce + aead_encrypt(ss, nonce, cek, aad)
    sig_payload = aad + b"|" + kem_ct + wrapped_cek
    sender_sig = sig_sign(sender_ik_sig_priv, sig_payload, domain_prefix=CEK_ENVELOPE_SIG_DOMAIN)
    return WrappedCekEnvelope(
        kem_ciphertext=kem_ct,
        wrapped_cek=wrapped_cek,
        sender_sig=sender_sig,
        aad=aad,
    )


def unwrap_cek_envelope(
    *,
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    recipient_dk_kem_priv: bytes,
    sender_ik_sig_pub: bytes,
    kem_ciphertext: bytes,
    wrapped_cek: bytes,
    sender_sig: bytes,
    recipient_dk_kem_pub: bytes | None = None,
) -> bytes:
    """Verify hybrid sender signature and PQ-unwrap a 32-byte CEK envelope."""
    if len(wrapped_cek) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise DecryptionError("wrapped_cek shorter than nonce + GCM tag")
    aad = build_cek_envelope_aad(channel_id, epoch, sender_device_id, recipient_device_id)
    sig_payload = aad + b"|" + kem_ciphertext + wrapped_cek
    if not sig_verify(
        sender_ik_sig_pub, sig_payload, sender_sig, domain_prefix=CEK_ENVELOPE_SIG_DOMAIN
    ):
        raise DecryptionError("CEK envelope hybrid signature verification failed")
    ss = kem_decapsulate(recipient_dk_kem_priv, kem_ciphertext, recipient_dk_kem_pub)
    nonce = wrapped_cek[:AES256GCM_NONCE_LEN]
    ct = wrapped_cek[AES256GCM_NONCE_LEN:]
    cek = aead_decrypt(ss, nonce, ct, aad)
    if len(cek) != AES256GCM_KEY_LEN:
        raise DecryptionError(f"Unwrapped CEK has unexpected length: {len(cek)}")
    return cek


# ---------------------------------------------------------------------------
# 4. Media Epoch Key (MEK) Derivation
# ---------------------------------------------------------------------------


def derive_mek(cek: bytes, channel_id: str | bytes, epoch: int) -> bytes:
    """Derive 32-byte LiveKit SFrame Media Epoch Key (MEK)."""
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"CEK must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    if not ch:
        raise ValueError("channel_id must be non-empty")
    return hkdf_sha384(
        ikm=cek,
        salt=b"",
        info=MEK_INFO_PREFIX + ch + b"|" + str(epoch).encode("ascii"),
        length=AES256GCM_KEY_LEN,
    )


# ---------------------------------------------------------------------------
# 4b. Phase 11 Wave 1: Spatial Booth Sub-Key Exchange & MEK_booth Derivation
# ---------------------------------------------------------------------------


def _norm_booth_uuid(value: str | bytes, field_name: str) -> str:
    raw = _to_utf8_no_pipe(value, field_name)
    norm = raw.decode("utf-8").strip().lower()
    if not norm:
        raise ValueError(f"{field_name} must be non-empty")
    return norm


def _norm_booth_id(value: str | bytes, field_name: str = "booth_id") -> str:
    raw = _to_utf8_no_pipe(value, field_name)
    norm = raw.decode("utf-8").strip()
    if not norm:
        raise ValueError(f"{field_name} must be non-empty")
    return norm


def build_booth_key_aad(
    channel_id: str | bytes,
    booth_id: str | bytes,
    booth_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
) -> bytes:
    """Build canonical AAD for a wrapped spatial booth sub-key envelope.

    Format:
    ``campfire-booth-key-v1|<channel_id>|<booth_id>|<booth_epoch>|<sender_device_id>|<recipient_device_id>``
    with lowercase UUIDs, exact-case trimmed ``booth_id``, no ``|``, and ``booth_epoch >= 1``.
    """
    if isinstance(booth_epoch, bool) or not isinstance(booth_epoch, int) or booth_epoch < 1:
        raise ValueError(f"booth_epoch must be an integer >= 1, got {booth_epoch!r}")
    cid = _norm_booth_uuid(channel_id, "channel_id")
    bid = _norm_booth_id(booth_id, "booth_id")
    sender_dev = _norm_booth_uuid(sender_device_id, "sender_device_id")
    recip_dev = _norm_booth_uuid(recipient_device_id, "recipient_device_id")
    return BOOTH_KEY_AAD_PREFIX + f"{cid}|{bid}|{booth_epoch}|{sender_dev}|{recip_dev}".encode()


def derive_booth_mek(
    booth_secret: bytes,
    channel_id: str | bytes,
    booth_id: str | bytes,
    booth_epoch: int,
) -> bytes:
    """Derive a 32-byte LiveKit SFrame Media Epoch Key scoped to a spatial booth."""
    if len(booth_secret) != AES256GCM_KEY_LEN:
        raise ValueError(
            f"booth_secret must be {AES256GCM_KEY_LEN} bytes, got {len(booth_secret)}"
        )
    if isinstance(booth_epoch, bool) or not isinstance(booth_epoch, int) or booth_epoch < 1:
        raise ValueError(f"booth_epoch must be an integer >= 1, got {booth_epoch!r}")
    cid = _norm_booth_uuid(channel_id, "channel_id")
    bid = _norm_booth_id(booth_id, "booth_id")
    info = BOOTH_MEK_INFO_PREFIX + f"{cid}|{bid}|{booth_epoch}".encode()
    return hkdf_sha384(
        ikm=booth_secret,
        salt=b"",
        info=info,
        length=AES256GCM_KEY_LEN,
    )


def wrap_booth_key(
    *,
    booth_secret: bytes,
    channel_id: str | bytes,
    booth_id: str | bytes,
    booth_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    recipient_dk_kem_pub: bytes,
    sender_ik_sig_priv: bytes,
    wrap_nonce: bytes | None = None,
) -> WrappedBoothKeyEnvelope:
    """PQ-wrap and hybrid-sign a 32-byte CSPRNG ``booth_secret`` for a booth member device."""
    if len(booth_secret) != AES256GCM_KEY_LEN:
        raise ValueError(
            f"booth_secret must be {AES256GCM_KEY_LEN} bytes, got {len(booth_secret)}"
        )
    aad = build_booth_key_aad(
        channel_id, booth_id, booth_epoch, sender_device_id, recipient_device_id
    )
    kem_ct, ss = kem_encapsulate(recipient_dk_kem_pub)
    nonce = os.urandom(AES256GCM_NONCE_LEN) if wrap_nonce is None else wrap_nonce
    wrapped_booth_key = nonce + aead_encrypt(ss, nonce, booth_secret, aad)
    sig_payload = aad + b"|" + kem_ct + wrapped_booth_key
    sender_sig = sig_sign(sender_ik_sig_priv, sig_payload, domain_prefix=BOOTH_KEY_SIG_DOMAIN)
    return WrappedBoothKeyEnvelope(
        kem_ciphertext=kem_ct,
        wrapped_booth_key=wrapped_booth_key,
        sender_sig=sender_sig,
        aad=aad,
    )


def unwrap_booth_key(
    *,
    channel_id: str | bytes,
    booth_id: str | bytes,
    booth_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    recipient_dk_kem_priv: bytes,
    sender_ik_sig_pub: bytes,
    kem_ciphertext: bytes,
    wrapped_booth_key: bytes,
    sender_sig: bytes,
    recipient_dk_kem_pub: bytes | None = None,
) -> bytes:
    """Verify hybrid PQ signature BEFORE decapsulating and decrypting a booth secret."""
    if len(wrapped_booth_key) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise DecryptionError("wrapped_booth_key shorter than nonce + GCM tag")
    aad = build_booth_key_aad(
        channel_id, booth_id, booth_epoch, sender_device_id, recipient_device_id
    )
    sig_payload = aad + b"|" + kem_ciphertext + wrapped_booth_key
    if not sig_verify(
        sender_ik_sig_pub, sig_payload, sender_sig, domain_prefix=BOOTH_KEY_SIG_DOMAIN
    ):
        raise DecryptionError("Booth key envelope hybrid signature verification failed")
    ss = kem_decapsulate(recipient_dk_kem_priv, kem_ciphertext, recipient_dk_kem_pub)
    nonce = wrapped_booth_key[:AES256GCM_NONCE_LEN]
    ct = wrapped_booth_key[AES256GCM_NONCE_LEN:]
    booth_secret = aead_decrypt(ss, nonce, ct, aad)
    if len(booth_secret) != AES256GCM_KEY_LEN:
        raise DecryptionError(
            f"Unwrapped booth_secret has unexpected length: {len(booth_secret)}"
        )
    return booth_secret


async def wrap_booth_key_async(
    *,
    booth_secret: bytes,
    channel_id: str | bytes,
    booth_id: str | bytes,
    booth_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    recipient_dk_kem_pub: bytes,
    sender_ik_sig_priv: bytes,
    wrap_nonce: bytes | None = None,
) -> WrappedBoothKeyEnvelope:
    """Async thread-offloaded wrapper for :func:`wrap_booth_key`."""
    return await asyncio.to_thread(
        wrap_booth_key,
        booth_secret=booth_secret,
        channel_id=channel_id,
        booth_id=booth_id,
        booth_epoch=booth_epoch,
        sender_device_id=sender_device_id,
        recipient_device_id=recipient_device_id,
        recipient_dk_kem_pub=recipient_dk_kem_pub,
        sender_ik_sig_priv=sender_ik_sig_priv,
        wrap_nonce=wrap_nonce,
    )


async def unwrap_booth_key_async(
    *,
    channel_id: str | bytes,
    booth_id: str | bytes,
    booth_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    recipient_dk_kem_priv: bytes,
    sender_ik_sig_pub: bytes,
    kem_ciphertext: bytes,
    wrapped_booth_key: bytes,
    sender_sig: bytes,
    recipient_dk_kem_pub: bytes | None = None,
) -> bytes:
    """Async thread-offloaded wrapper for :func:`unwrap_booth_key`."""
    return await asyncio.to_thread(
        unwrap_booth_key,
        channel_id=channel_id,
        booth_id=booth_id,
        booth_epoch=booth_epoch,
        sender_device_id=sender_device_id,
        recipient_device_id=recipient_device_id,
        recipient_dk_kem_priv=recipient_dk_kem_priv,
        sender_ik_sig_pub=sender_ik_sig_pub,
        kem_ciphertext=kem_ciphertext,
        wrapped_booth_key=wrapped_booth_key,
        sender_sig=sender_sig,
        recipient_dk_kem_pub=recipient_dk_kem_pub,
    )


# ---------------------------------------------------------------------------
# 5. Password & Recovery KDF (Argon2id + HKDF-SHA384)
# ---------------------------------------------------------------------------


def _derive_argon2id_master(
    secret_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> bytes:
    if len(salt) != ARGON2_SALT_LEN:
        raise ValueError(f"Argon2id salt must be {ARGON2_SALT_LEN} bytes, got {len(salt)}")
    if not (ARGON2_MIN_MEMORY_KIB <= memory_kib <= ARGON2_MAX_MEMORY_KIB):
        raise ValueError(f"Argon2id memory_kib out of bounds: {memory_kib}")
    if not (ARGON2_MIN_TIME_COST <= time_cost <= ARGON2_MAX_TIME_COST):
        raise ValueError(f"Argon2id time_cost out of bounds: {time_cost}")
    if not (ARGON2_MIN_PARALLELISM <= parallelism <= ARGON2_MAX_PARALLELISM):
        raise ValueError(f"Argon2id parallelism out of bounds: {parallelism}")
    return hash_secret_raw(
        secret=secret_bytes,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=ARGON2_HASH_LEN,
        type=Argon2Type.ID,
    )


def derive_password_keys(
    password_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> PasswordDerivedKeys:
    """Derive separated ``auth_secret`` and ``vault_key`` from a password."""
    master = _derive_argon2id_master(
        password_bytes,
        salt,
        memory_kib=memory_kib,
        time_cost=time_cost,
        parallelism=parallelism,
    )
    return PasswordDerivedKeys(
        master=master,
        auth_secret=hkdf_sha384(
            ikm=master, salt=b"", info=AUTH_SECRET_INFO, length=ARGON2_HASH_LEN
        ),
        vault_key=hkdf_sha384(ikm=master, salt=b"", info=VAULT_KEY_INFO, length=ARGON2_HASH_LEN),
    )


def derive_recovery_keys(
    recovery_key_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> RecoveryDerivedKeys:
    """Derive separated ``recovery_auth_secret`` and ``recovery_vault_key``."""
    master = _derive_argon2id_master(
        recovery_key_bytes,
        salt,
        memory_kib=memory_kib,
        time_cost=time_cost,
        parallelism=parallelism,
    )
    return RecoveryDerivedKeys(
        master=master,
        recovery_auth_secret=hkdf_sha384(
            ikm=master, salt=b"", info=RECOVERY_AUTH_INFO, length=ARGON2_HASH_LEN
        ),
        recovery_vault_key=hkdf_sha384(
            ikm=master, salt=b"", info=RECOVERY_VAULT_INFO, length=ARGON2_HASH_LEN
        ),
    )


async def derive_password_keys_async(
    password_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> PasswordDerivedKeys:
    """Async thread-offloaded wrapper for :func:`derive_password_keys`."""
    return await asyncio.to_thread(
        lambda: derive_password_keys(
            password_bytes,
            salt,
            memory_kib=memory_kib,
            time_cost=time_cost,
            parallelism=parallelism,
        )
    )


async def derive_recovery_keys_async(
    recovery_key_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> RecoveryDerivedKeys:
    """Async thread-offloaded wrapper for :func:`derive_recovery_keys`."""
    return await asyncio.to_thread(
        lambda: derive_recovery_keys(
            recovery_key_bytes,
            salt,
            memory_kib=memory_kib,
            time_cost=time_cost,
            parallelism=parallelism,
        )
    )


# ---------------------------------------------------------------------------
# 6. Cross-Language Test Vector Verification
# ---------------------------------------------------------------------------


def verify_pqc_vectors(source: str | Path | dict[str, Any]) -> dict[str, bool]:
    """Verify all CampfireCrypto v1 test vectors in ``pqc_v1_vectors.json``."""
    if isinstance(source, dict):
        vectors = source
    else:
        vectors = json.loads(Path(source).read_text(encoding="utf-8"))

    if vectors.get("pqc_suite_version") != PQC_SUITE_VERSION:
        raise CampfireCryptoError(
            f"Unexpected pqc_suite_version: {vectors.get('pqc_suite_version')!r}"
        )

    results: dict[str, bool] = {}

    # 1. Hybrid KEM
    hk = vectors["hybrid_kem"]
    dk_pub = bytes.fromhex(hk["dk_kem_pub_hex"])
    dk_priv = bytes.fromhex(hk["dk_kem_priv_hex"])
    kem_ct = bytes.fromhex(hk["kem_ciphertext_hex"])
    expected_ss = bytes.fromhex(hk["shared_secret_hex"])
    results["hybrid_kem_pub_from_priv"] = kem_public_from_private(dk_priv) == dk_pub
    results["hybrid_kem_decapsulate"] = kem_decapsulate(dk_priv, kem_ct, dk_pub) == expected_ss

    # 2. Hybrid Signature
    hs = vectors["hybrid_sig"]
    ik_pub = bytes.fromhex(hs["ik_sig_pub_hex"])
    ik_priv = bytes.fromhex(hs["ik_sig_priv_hex"])
    msg = bytes.fromhex(hs["message_hex"])
    sig = bytes.fromhex(hs["signature_hex"])
    domain = hs["domain_prefix_utf8"].encode("utf-8")
    results["hybrid_sig_pub_from_priv"] = sig_public_from_private(ik_priv) == ik_pub
    results["hybrid_sig_verify"] = sig_verify(ik_pub, msg, sig, domain_prefix=domain)
    results["hybrid_sig_fingerprint"] = (
        sig_fingerprint_sha384(ik_pub).hex() == hs["fingerprint_sha384_hex"]
    )

    # 3. AEAD Messages
    am = vectors["aead_message"]
    cek = bytes.fromhex(am["cek_hex"])
    for key_name in ("root_message", "reply_message"):
        case = am[key_name]
        nonce = bytes.fromhex(case["nonce_hex"])
        pt = bytes.fromhex(case["plaintext_hex"])
        expected_ct = bytes.fromhex(case["ciphertext_with_tag_hex"])
        expected_aad = bytes.fromhex(case["aad_hex"])
        expected_kobj = bytes.fromhex(case["k_obj_hex"])
        k_obj = derive_object_key(cek, nonce, case["obj_uuid"])
        enc = encrypt_message(
            cek=cek,
            channel_id=case["channel_id"],
            obj_uuid=case["obj_uuid"],
            author_id=case["author_id"],
            epoch=case["epoch"],
            plaintext=pt,
            reply_to_id=case["reply_to_id"],
            nonce=nonce,
        )
        dec = decrypt_message(
            cek=cek,
            channel_id=case["channel_id"],
            obj_uuid=case["obj_uuid"],
            author_id=case["author_id"],
            epoch=case["epoch"],
            nonce=nonce,
            ciphertext=expected_ct,
            reply_to_id=case["reply_to_id"],
        )
        results[f"aead_{key_name}"] = (
            k_obj == expected_kobj
            and enc.aad == expected_aad
            and enc.ciphertext == expected_ct
            and dec == pt
        )

    # 4. MEK
    mek_vec = vectors["mek"]
    mek_cek = bytes.fromhex(mek_vec["cek_hex"])
    for case in mek_vec["cases"]:
        derived = derive_mek(mek_cek, mek_vec["channel_id"], case["epoch"])
        results[f"mek_epoch_{case['epoch']}"] = derived.hex() == case["mek_hex"]

    # 5. Password KDF
    pk = vectors["password_kdf"]
    p_params = pk["argon2id_params"]
    pw_keys = derive_password_keys(
        pk["password_utf8"].encode("utf-8"),
        bytes.fromhex(pk["salt_hex"]),
        memory_kib=p_params["memory_kib"],
        time_cost=p_params["time_cost"],
        parallelism=p_params["parallelism"],
    )
    results["password_kdf"] = (
        pw_keys.master.hex() == pk["master_hex"]
        and pw_keys.auth_secret.hex() == pk["auth_secret_hex"]
        and pw_keys.vault_key.hex() == pk["vault_key_hex"]
    )

    # 6. Recovery KDF
    rk = vectors["recovery_kdf"]
    r_params = rk["argon2id_params"]
    rec_keys = derive_recovery_keys(
        rk["recovery_key_utf8"].encode("utf-8"),
        bytes.fromhex(rk["salt_hex"]),
        memory_kib=r_params["memory_kib"],
        time_cost=r_params["time_cost"],
        parallelism=r_params["parallelism"],
    )
    rs = rk["reset_challenge_sample"]
    reset_msg = build_recovery_reset_message(
        rs["challenge_id"],
        rs["challenge_nonce_b64"],
        rs["new_auth_salt_b64"],
        rs["new_auth_secret_b64"],
    )
    results["recovery_kdf"] = (
        rec_keys.master.hex() == rk["master_hex"]
        and rec_keys.recovery_auth_secret.hex() == rk["recovery_auth_secret_hex"]
        and rec_keys.recovery_vault_key.hex() == rk["recovery_vault_key_hex"]
        and reset_msg.decode("utf-8") == rs["message_utf8"]
    )

    # 7. CEK Envelope
    ce = vectors["cek_envelope"]
    ce_aad = build_cek_envelope_aad(
        ce["channel_id"], ce["epoch"], ce["sender_device_id"], ce["recipient_device_id"]
    )
    unwrapped = unwrap_cek_envelope(
        channel_id=ce["channel_id"],
        epoch=ce["epoch"],
        sender_device_id=ce["sender_device_id"],
        recipient_device_id=ce["recipient_device_id"],
        recipient_dk_kem_priv=dk_priv,
        sender_ik_sig_pub=ik_pub,
        kem_ciphertext=bytes.fromhex(ce["kem_ciphertext_hex"]),
        wrapped_cek=bytes.fromhex(ce["wrapped_cek_hex"]),
        sender_sig=bytes.fromhex(ce["sender_sig_hex"]),
        recipient_dk_kem_pub=dk_pub,
    )
    results["cek_envelope"] = (
        ce_aad.hex() == ce["aad_hex"] and unwrapped.hex() == ce["cek_hex"]
    )

    return results


# ---------------------------------------------------------------------------
# 7. Phase 8 Federation: Deterministic DM IDs, S2S Signatures & Guest Passports
# ---------------------------------------------------------------------------


def derive_federated_dm_id(handle_a: str, handle_b: str) -> str:
    """Compute the deterministic cross-server 1:1 DM UUID matching both servers."""
    norm_a = handle_a.strip().lower()
    norm_b = handle_b.strip().lower()
    if not norm_a or not norm_b:
        raise ValueError("Handles must be non-empty")
    h_low, h_high = sorted((norm_a, norm_b))
    return str(uuid5(FEDERATED_DM_NAMESPACE_UUID, f"campfire-fed-dm-v1|{h_low}|{h_high}"))


def build_s2s_canonical_message(
    *,
    method: str,
    path_with_query: str,
    origin_domain: str,
    target_domain: str,
    timestamp: int | str,
    nonce: str,
    raw_body: bytes,
) -> bytes:
    """Build canonical signing bytes for S2S requests per PROTOCOL.md v0.10."""
    body_hash = hashlib.sha384(raw_body).hexdigest()
    canonical = (
        f"{method.upper()}|{path_with_query}|{origin_domain.strip().lower()}|"
        f"{target_domain.strip().lower()}|{timestamp}|{nonce}|{body_hash}"
    )
    return canonical.encode("utf-8")


def verify_s2s_signature(
    server_sig_pub: bytes,
    canonical_message: bytes,
    signature: bytes,
) -> bool:
    """Verify a hybrid Ed25519+ML-DSA-65 S2S signature with ``FED_S2S_SIG_DOMAIN``."""
    return sig_verify(
        server_sig_pub,
        canonical_message,
        signature,
        domain_prefix=FED_S2S_SIG_DOMAIN,
    )


def verify_guest_passport(
    token: str,
    peer_sig_public_key: bytes,
    *,
    expected_aud: str | None = None,
    expected_kid: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Parse and strictly verify a compact PQ Guest Passport ``cfp1.<hdr>.<pld>.<sig>``."""
    parts = token.strip().split(".")
    if len(parts) != 4 or parts[0] != PASSPORT_PREFIX:
        raise CampfireCryptoError("Malformed guest passport format")

    _, hdr_b64, pld_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(hdr_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(pld_b64).decode("utf-8"))
        sig_bytes = b64url_decode(sig_b64)
    except CampfireCryptoError:
        raise
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampfireCryptoError("Malformed guest passport encoding") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise CampfireCryptoError("Invalid guest passport JSON structure")
    if header.get("alg") != PASSPORT_ALG or header.get("typ") != PASSPORT_TYP:
        raise CampfireCryptoError("Unsupported guest passport algorithm or type")
    if len(peer_sig_public_key) != HYBRID_SIG_PUB_LEN:
        raise CampfireCryptoError("Invalid peer server signing public key length")

    actual_fp = sig_fingerprint_sha384(peer_sig_public_key).hex().lower()
    if expected_kid is not None and not hmac.compare_digest(expected_kid.lower(), actual_fp):
        raise CampfireCryptoError("Peer key fingerprint mismatch")
    kid = str(header.get("kid") or "").lower()
    if not kid or not hmac.compare_digest(kid, actual_fp):
        raise CampfireCryptoError("Guest passport kid mismatch")
    if len(sig_bytes) != HYBRID_SIG_LEN:
        raise CampfireCryptoError("Invalid guest passport signature length")

    signing_input = f"{hdr_b64}.{pld_b64}".encode("ascii")
    if not sig_verify(
        peer_sig_public_key,
        signing_input,
        sig_bytes,
        domain_prefix=GUEST_PASSPORT_SIG_DOMAIN,
    ):
        raise CampfireCryptoError("Invalid guest passport hybrid signature")

    if expected_aud is not None:
        aud = str(payload.get("aud") or "").strip().lower()
        if aud != expected_aud.strip().lower():
            raise CampfireCryptoError("Guest passport audience mismatch")

    raw_iat = payload.get("iat")
    raw_exp = payload.get("exp")
    if (
        isinstance(raw_iat, bool)
        or isinstance(raw_exp, bool)
        or not isinstance(raw_iat, int)
        or not isinstance(raw_exp, int)
    ):
        raise CampfireCryptoError("Guest passport missing valid integer iat/exp")
    iat, exp = raw_iat, raw_exp
    if exp <= iat or (exp - iat) > PASSPORT_MAX_TTL_SECONDS:
        raise CampfireCryptoError("Guest passport TTL exceeds maximum 300 seconds")

    ref_now = int(time.time()) if now_ts is None else int(now_ts)
    if iat > ref_now + S2S_MAX_CLOCK_SKEW_SECONDS or exp <= ref_now:
        raise CampfireCryptoError("Guest passport is expired or not yet valid")

    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti.strip():
        raise CampfireCryptoError("Guest passport missing jti")

    return payload


# ---------------------------------------------------------------------------
# 8. Phase 9 Discovery: Canonical JSON & PQ-Signed Server Card Verification
# ---------------------------------------------------------------------------

_CARD_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_CARD_TAG_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9-]{1,24}$")
_HEX_SHA384_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")
_CARD_ALLOWED_ROOM_TYPES: Final[frozenset[str]] = frozenset({"text", "video", "campfire"})
_CARD_ALLOWED_FED_ACCESS: Final[frozenset[str]] = frozenset(
    {"federated_public", "federated_allowlist", "peered_only", "open_guests"}
)
_CARD_REQUIRED_ROOM_KEYS: Final[frozenset[str]] = frozenset(
    {
        "channel_id",
        "name",
        "type",
        "scene_id",
        "theme_tag",
        "federation_access",
        "occupant_count",
        "max_occupants",
    }
)
_CARD_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})


def canonical_json_compact(obj: Any) -> str:
    """Serialize ``obj`` to canonical compact ASCII JSON with sorted keys (PROTOCOL.md v0.11)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _card_has_control_or_ws(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _card_normalize_host(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def _card_parse_utc_iso(raw: Any, *, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise CampfireCryptoError(f"{field_name} must be a non-empty ISO-8601 UTC string")
    text = raw.strip()
    if text.endswith("Z"):
        iso_text = text[:-1] + "+00:00"
    elif text.endswith("+00:00"):
        iso_text = text
    else:
        raise CampfireCryptoError(
            f"{field_name} must be UTC ISO-8601 (ending in Z or +00:00)"
        )
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError as exc:
        raise CampfireCryptoError(f"{field_name} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise CampfireCryptoError(f"{field_name} must be UTC")
    return parsed.astimezone(UTC)


def _validate_card_tags(tags: Any) -> None:
    if not isinstance(tags, list):
        raise CampfireCryptoError("tags must be a list of strings")
    if len(tags) > SERVER_CARD_MAX_TAGS:
        raise CampfireCryptoError(f"tags may contain at most {SERVER_CARD_MAX_TAGS} entries")
    for raw_tag in tags:
        if not isinstance(raw_tag, str) or not _CARD_TAG_RE.fullmatch(raw_tag):
            raise CampfireCryptoError(
                f"invalid tag {raw_tag!r}; must match ^[a-z0-9-]{{1,24}}$"
            )


def _validate_card_public_link(raw_link: Any) -> None:
    if raw_link is None:
        return
    if not isinstance(raw_link, str):
        raise CampfireCryptoError("public_link must be a string or null")
    if not raw_link:
        return
    if len(raw_link) > SERVER_CARD_MAX_PUBLIC_LINK_LEN:
        raise CampfireCryptoError(
            f"public_link exceeds {SERVER_CARD_MAX_PUBLIC_LINK_LEN} characters"
        )
    if _card_has_control_or_ws(raw_link):
        raise CampfireCryptoError("public_link must not contain whitespace or control chars")
    if "#" in raw_link:
        raise CampfireCryptoError("public_link must not contain fragments (#)")
    try:
        parsed = urlsplit(raw_link)
    except ValueError as exc:
        raise CampfireCryptoError("public_link is malformed") from exc
    if parsed.scheme.lower() != "https":
        raise CampfireCryptoError("public_link must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CampfireCryptoError("public_link must not contain userinfo credentials")
    if not parsed.hostname:
        raise CampfireCryptoError("public_link must include a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise CampfireCryptoError("public_link contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise CampfireCryptoError("public_link contains an invalid port")


def _validate_card_listed_rooms(raw_rooms: Any) -> None:
    if not isinstance(raw_rooms, list):
        raise CampfireCryptoError("listed_rooms must be a list")
    if len(raw_rooms) > SERVER_CARD_MAX_ROOMS:
        raise CampfireCryptoError(f"listed_rooms exceeds max {SERVER_CARD_MAX_ROOMS}")
    for room in raw_rooms:
        if not isinstance(room, dict):
            raise CampfireCryptoError("each listed_rooms entry must be an object")
        if not _CARD_REQUIRED_ROOM_KEYS.issubset(room.keys()):
            raise CampfireCryptoError("listed_rooms entry is missing required fields")
        if not isinstance(room["channel_id"], str) or not room["channel_id"]:
            raise CampfireCryptoError("listed_rooms.channel_id must be a non-empty string")
        if not isinstance(room["name"], str) or not (1 <= len(room["name"]) <= 100):
            raise CampfireCryptoError("listed_rooms.name must be 1..100 chars")
        if room["type"] not in _CARD_ALLOWED_ROOM_TYPES:
            raise CampfireCryptoError("listed_rooms.type must be text, video, or campfire")
        if room["scene_id"] is not None and not isinstance(room["scene_id"], str):
            raise CampfireCryptoError("listed_rooms.scene_id must be a string or null")
        if room["theme_tag"] is not None and not isinstance(room["theme_tag"], str):
            raise CampfireCryptoError("listed_rooms.theme_tag must be a string or null")
        if room["federation_access"] not in _CARD_ALLOWED_FED_ACCESS:
            raise CampfireCryptoError(
                "listed_rooms.federation_access must be federated_public, "
                "federated_allowlist, peered_only, or open_guests"
            )
        occ = room["occupant_count"]
        max_occ = room["max_occupants"]
        if isinstance(occ, bool) or not isinstance(occ, int) or occ < 0:
            raise CampfireCryptoError("listed_rooms.occupant_count must be a non-negative int")
        if isinstance(max_occ, bool) or not isinstance(max_occ, int) or not (2 <= max_occ <= 16):
            raise CampfireCryptoError("listed_rooms.max_occupants must be in 2..16")


def _validate_card_linked_portals(raw_portals: Any) -> None:
    if not isinstance(raw_portals, list):
        raise CampfireCryptoError("linked_portals must be a list")
    if len(raw_portals) > SERVER_CARD_MAX_PORTALS:
        raise CampfireCryptoError(f"linked_portals exceeds max {SERVER_CARD_MAX_PORTALS}")
    for entry in raw_portals:
        if (
            not isinstance(entry, str)
            or entry != entry.lower()
            or not _CARD_DOMAIN_RE.fullmatch(entry)
        ):
            raise CampfireCryptoError(f"invalid linked_portals domain: {entry!r}")


def _decode_b64_exact(raw: Any, *, field_name: str, exact_len: int) -> bytes:
    if not isinstance(raw, str) or not raw.strip():
        raise CampfireCryptoError(f"{field_name} must be a non-empty base64 string")
    try:
        decoded = b64_decode(raw.strip())
    except Exception as exc:
        raise CampfireCryptoError(f"{field_name} is not valid base64") from exc
    if len(decoded) != exact_len:
        raise CampfireCryptoError(f"{field_name} must decode to exactly {exact_len} bytes")
    return decoded


def verify_server_card_envelope(
    envelope: Any,
    *,
    expected_domain: str | None = None,
    expected_fingerprint: str | None = None,
    allow_loopback_http: bool = False,
    allowlist_hosts: tuple[str, ...] | list[str] = (),
    now: datetime | int | float | None = None,
) -> Any:
    """Strictly verify a PQ-signed Server Card envelope per PROTOCOL.md v0.11.

    Returns a :class:`campfire_sdk.models.VerifiedServerCard`.
    Raises :class:`CampfireCryptoError` on any schema, origin, TTL, fingerprint,
    or Hybrid Ed25519+ML-DSA-65 signature failure.
    """
    from campfire_sdk.models import ServerCard, VerifiedServerCard

    if not isinstance(envelope, dict):
        raise CampfireCryptoError("Server card envelope must be a JSON object")
    card = envelope.get("card")
    sig_b64 = envelope.get("signature")
    if not isinstance(card, dict):
        raise CampfireCryptoError("Server card envelope missing 'card' object")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise CampfireCryptoError("Server card envelope missing 'signature' string")

    schema_ver = card.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != SERVER_CARD_SCHEMA_VERSION:
        raise CampfireCryptoError("Unsupported server card schema_version")

    domain = card.get("domain")
    if (
        not isinstance(domain, str)
        or domain != domain.lower()
        or not _CARD_DOMAIN_RE.fullmatch(domain)
    ):
        raise CampfireCryptoError("Invalid server card domain")
    if expected_domain is not None and domain != expected_domain.strip().lower():
        raise CampfireCryptoError(
            f"Server card domain mismatch: got {domain!r}, expected {expected_domain!r}"
        )

    api_base_url = card.get("api_base_url")
    if not isinstance(api_base_url, str) or not api_base_url.strip():
        raise CampfireCryptoError("Server card missing api_base_url")
    cleaned_api = api_base_url.strip()
    if _card_has_control_or_ws(cleaned_api):
        raise CampfireCryptoError("api_base_url must not contain whitespace or control chars")
    if "#" in cleaned_api:
        raise CampfireCryptoError("api_base_url must not contain fragments")
    try:
        parsed_api = urlsplit(cleaned_api)
    except ValueError as exc:
        raise CampfireCryptoError("api_base_url is malformed") from exc
    if (
        parsed_api.username is not None
        or parsed_api.password is not None
        or "@" in parsed_api.netloc
    ):
        raise CampfireCryptoError("api_base_url must not contain userinfo credentials")
    base_host = _card_normalize_host(parsed_api.hostname or "")
    if not base_host or (base_host != domain and not base_host.endswith(f".{domain}")):
        raise CampfireCryptoError(
            f"api_base_url host {base_host!r} does not match domain {domain!r}"
        )
    allow_set = {_card_normalize_host(h) for h in allowlist_hosts if h and h.strip()}
    api_scheme = parsed_api.scheme.lower()
    if api_scheme == "http":
        is_allowed_loopback = allow_loopback_http and base_host in _CARD_LOOPBACK_HOSTS
        if not is_allowed_loopback and base_host not in allow_set:
            raise CampfireCryptoError(
                f"Insecure api_base_url scheme {api_scheme!r} for host {base_host!r}; "
                "https:// is required"
            )
    elif api_scheme != "https":
        raise CampfireCryptoError(
            f"Unsupported api_base_url scheme {api_scheme!r}; https:// is required"
        )
    try:
        port = parsed_api.port
    except ValueError as exc:
        raise CampfireCryptoError("api_base_url contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise CampfireCryptoError("api_base_url contains an invalid port")

    community_name = card.get("community_name")
    if (
        not isinstance(community_name, str)
        or not (1 <= len(community_name) <= SERVER_CARD_MAX_COMMUNITY_NAME_LEN)
    ):
        raise CampfireCryptoError(
            f"community_name must be 1..{SERVER_CARD_MAX_COMMUNITY_NAME_LEN} chars"
        )

    description = card.get("description")
    if not isinstance(description, str) or len(description) > SERVER_CARD_MAX_DESCRIPTION_LEN:
        raise CampfireCryptoError(
            f"description must be 0..{SERVER_CARD_MAX_DESCRIPTION_LEN} chars"
        )

    _validate_card_tags(card.get("tags"))
    _validate_card_public_link(card.get("public_link"))

    if not isinstance(card.get("require_invite"), bool):
        raise CampfireCryptoError("require_invite must be a boolean")

    _validate_card_listed_rooms(card.get("listed_rooms"))
    _validate_card_linked_portals(card.get("linked_portals"))

    pub_bytes = _decode_b64_exact(
        card.get("server_sig_public_key"),
        field_name="server_sig_public_key",
        exact_len=HYBRID_SIG_PUB_LEN,
    )
    fp_hex = card.get("server_sig_fingerprint_sha384")
    if not isinstance(fp_hex, str) or not _HEX_SHA384_LOWER_RE.fullmatch(fp_hex):
        raise CampfireCryptoError(
            "server_sig_fingerprint_sha384 must be 96 lowercase hex chars"
        )
    actual_fp = sig_fingerprint_sha384(pub_bytes).hex().lower()
    if not hmac.compare_digest(actual_fp, fp_hex):
        raise CampfireCryptoError("server_sig_fingerprint_sha384 does not match public key")
    if expected_fingerprint is not None and not hmac.compare_digest(
        actual_fp, expected_fingerprint.strip().lower()
    ):
        raise CampfireCryptoError("Server card signing key does not match expected fingerprint")

    issued_at = _card_parse_utc_iso(card.get("issued_at"), field_name="issued_at")
    expires_at = _card_parse_utc_iso(card.get("expires_at"), field_name="expires_at")
    if now is None:
        ref_now = datetime.now(UTC)
    elif isinstance(now, datetime):
        ref_now = now.astimezone(UTC) if now.tzinfo is not None else now.replace(tzinfo=UTC)
    else:
        ref_now = datetime.fromtimestamp(float(now), tz=UTC)

    ttl = (expires_at - issued_at).total_seconds()
    if ttl <= 0 or ttl > SERVER_CARD_MAX_TTL_SECONDS:
        raise CampfireCryptoError(
            f"Server card TTL must be in (0, {SERVER_CARD_MAX_TTL_SECONDS}] seconds"
        )
    if issued_at > ref_now + timedelta(seconds=SERVER_CARD_MAX_CLOCK_SKEW_SECONDS):
        raise CampfireCryptoError("Server card issued_at is too far in the future")
    if expires_at <= ref_now:
        raise CampfireCryptoError("Server card has expired")

    sig_bytes = _decode_b64_exact(sig_b64, field_name="signature", exact_len=HYBRID_SIG_LEN)
    canonical_bytes = canonical_json_compact(card).encode("utf-8")
    if not sig_verify(
        pub_bytes,
        canonical_bytes,
        sig_bytes,
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    ):
        raise CampfireCryptoError("Invalid hybrid Ed25519+ML-DSA-65 server card signature")

    return VerifiedServerCard(
        domain=domain,
        card=ServerCard.from_dict(card),
        signature=sig_b64.strip(),
        fingerprint_sha384=actual_fp,
        issued_at=issued_at,
        expires_at=expires_at,
        raw_card=dict(card),
        signature_verified=True,
    )


# ---------------------------------------------------------------------------
# 9. Phase 9.8: Attachment Encryption & campfire-p2p-file-v1
# ---------------------------------------------------------------------------


def _zero_bytearray(buf: bytearray) -> None:
    """Overwrite mutable sensitive key material in-place."""
    for i in range(len(buf)):
        buf[i] = 0


@dataclass(frozen=True, slots=True)
class EncryptedAttachment:
    """AES-256-GCM encrypted attachment blob matching ``AttachmentCrypto``."""

    ciphertext: bytes
    file_key: bytes
    nonce: bytes
    sha384: str
    aad: bytes
    pad_v: int = 0


@dataclass(frozen=True, slots=True)
class EncryptedP2pSignal:
    """AES-256-GCM encrypted and Hybrid PQ-signed P2P signaling payload."""

    nonce: bytes  # 12 B
    ciphertext: bytes  # 16..32768 B
    sender_sig: bytes  # 3373 B
    aad: bytes


@dataclass(frozen=True, slots=True)
class EncryptedSparkNote:
    """AES-256-GCM encrypted and Hybrid PQ-signed Hearth spark status note."""

    nonce: bytes  # 12 B
    ciphertext: bytes  # plaintext_len + 16 B GCM tag
    sender_sig: bytes  # 3373 B
    aad: bytes


def _norm_spark_id(value: str | bytes, field_name: str) -> str:
    raw = _to_utf8_no_pipe(value, field_name)
    norm = raw.decode("utf-8").lower()
    if not norm:
        raise ValueError(f"{field_name} must be non-empty")
    return norm


def build_spark_note_aad(
    channel_id: str | bytes,
    spark_id: str | bytes,
    user_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AAD for a Hearth spark note.

    Format: ``campfire-spark-note-v1|<channel_id>|<spark_id>|<user_id>|<epoch>``
    with lowercase UUIDs, no ``|`` in any field, and ``epoch >= 1``.
    """
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
    ch = _norm_spark_id(channel_id, "channel_id").encode("utf-8")
    sid = _norm_spark_id(spark_id, "spark_id").encode("utf-8")
    uid = _norm_spark_id(user_id, "user_id").encode("utf-8")
    return (
        SPARK_NOTE_AAD_PREFIX
        + ch
        + b"|"
        + sid
        + b"|"
        + uid
        + b"|"
        + str(epoch).encode("ascii")
    )


def encrypt_spark_note(
    *,
    cek: bytes,
    channel_id: str | bytes,
    spark_id: str | bytes,
    user_id: str | bytes,
    epoch: int,
    note_text: str,
    sender_ik_sig_priv: bytes,
    nonce: bytes | None = None,
) -> EncryptedSparkNote:
    """Encrypt and Hybrid PQ-sign a Hearth spark status note."""
    if not isinstance(note_text, str):
        raise TypeError(f"note_text must be str, got {type(note_text).__name__}")
    iv = os.urandom(AES256GCM_NONCE_LEN) if nonce is None else nonce
    if len(iv) != AES256GCM_NONCE_LEN:
        raise ValueError(f"nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(iv)}")
    norm_spark_id = _norm_spark_id(spark_id, "spark_id")
    aad = build_spark_note_aad(channel_id, norm_spark_id, user_id, epoch)
    plaintext = json.dumps(
        {"v": 1, "note": note_text},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    k_obj = derive_object_key(cek, iv, norm_spark_id)
    ct = aead_encrypt(k_obj, iv, plaintext, aad)
    sender_sig = sig_sign(
        sender_ik_sig_priv,
        aad + b"|" + iv + ct,
        domain_prefix=SPARK_SIG_DOMAIN,
    )
    return EncryptedSparkNote(nonce=iv, ciphertext=ct, sender_sig=sender_sig, aad=aad)


def decrypt_spark_note(
    *,
    cek: bytes,
    channel_id: str | bytes,
    spark_id: str | bytes,
    user_id: str | bytes,
    epoch: int,
    nonce: bytes,
    ciphertext: bytes,
    sender_sig: bytes,
    sender_ik_sig_pub: bytes,
) -> str:
    """Verify Hybrid PQ ``sender_sig`` BEFORE decrypting a Hearth spark note (fail-closed)."""
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise DecryptionError(
            f"spark note nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}"
        )
    if len(ciphertext) < AES256GCM_TAG_LEN:
        raise DecryptionError("spark note ciphertext shorter than 16-byte GCM tag")
    if len(sender_sig) != HYBRID_SIG_LEN:
        raise DecryptionError(
            f"spark note sender_sig must be {HYBRID_SIG_LEN} bytes, got {len(sender_sig)}"
        )
    if len(sender_ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise DecryptionError(
            f"sender_ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(sender_ik_sig_pub)}"
        )
    try:
        norm_spark_id = _norm_spark_id(spark_id, "spark_id")
        aad = build_spark_note_aad(channel_id, norm_spark_id, user_id, epoch)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DecryptionError(str(exc)) from exc
    if not sig_verify(
        sender_ik_sig_pub,
        aad + b"|" + nonce + ciphertext,
        sender_sig,
        domain_prefix=SPARK_SIG_DOMAIN,
    ):
        raise DecryptionError("Invalid hybrid sender_sig over spark note")
    k_obj = derive_object_key(cek, nonce, norm_spark_id)
    plaintext = aead_decrypt(k_obj, nonce, ciphertext, aad)
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("spark note plaintext is not valid UTF-8 JSON") from exc
    if (
        not isinstance(payload, dict)
        or isinstance(payload.get("v"), bool)
        or payload.get("v") != 1
        or not isinstance(payload.get("note"), str)
    ):
        raise DecryptionError("spark note payload must be a v=1 JSON object with string 'note'")
    return payload["note"]


@dataclass(frozen=True, slots=True)
class EncryptedTrace:
    """AES-256-GCM encrypted and Hybrid PQ-signed Hearth Trace envelope (+ optional blob)."""

    meta_nonce: bytes  # 12 B
    meta_ciphertext: bytes  # 16..4096 B
    sender_sig: bytes  # 3373 B
    meta_aad: bytes
    expected_blob_bytes: int
    blob_nonce: bytes | None = None  # 12 B when raw_media provided
    blob_ciphertext: bytes | None = None  # raw_media_len + 16 B when raw_media provided
    blob_aad: bytes | None = None
    fek: bytes | None = None  # 32 B when raw_media provided
    blob_sha384: str | None = None  # 96 lowercase hex chars when raw_media provided


def _norm_trace_id(value: str | bytes, field_name: str) -> str:
    raw = _to_utf8_no_pipe(value, field_name)
    norm = raw.decode("utf-8").strip().lower()
    if not norm:
        raise ValueError(f"{field_name} must be non-empty")
    return norm


def _norm_trace_surface_id(value: str | bytes, field_name: str = "surface_id") -> str:
    raw = _to_utf8_no_pipe(value, field_name)
    norm = raw.decode("utf-8").strip()
    if not norm:
        raise ValueError(f"{field_name} must be non-empty")
    return norm


def _validate_trace_duration_ms(
    value: Any,
    *,
    exc_cls: type[Exception] = ValueError,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise exc_cls(f"duration_ms must be an integer, got {value!r}")
    if value < 0 or value > TRACE_AUDIO_MAX_DURATION_MS:
        raise exc_cls(
            f"duration_ms must be in 0..{TRACE_AUDIO_MAX_DURATION_MS}, got {value}"
        )
    return value


def build_trace_meta_aad(
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AAD for Hearth Trace encrypted metadata.

    Format: ``campfire-trace-meta-v1|<channel_id>|<trace_id>|<surface_id>|<author_id>|<epoch>``
    with lowercase UUIDs, exact-case ``surface_id``, no ``|`` in any field, and ``epoch >= 1``.
    """
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
    ch = _norm_trace_id(channel_id, "channel_id").encode("utf-8")
    tid = _norm_trace_id(trace_id, "trace_id").encode("utf-8")
    sid = _norm_trace_surface_id(surface_id, "surface_id").encode("utf-8")
    aid = _norm_trace_id(author_id, "author_id").encode("utf-8")
    return (
        TRACE_META_AAD_PREFIX
        + ch
        + b"|"
        + tid
        + b"|"
        + sid
        + b"|"
        + aid
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_trace_blob_aad(
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
) -> bytes:
    """Build canonical AAD for a Hearth Trace encrypted media blob.

    Format: ``campfire-trace-blob-v1|<channel_id>|<trace_id>|<surface_id>``
    with lowercase UUIDs, exact-case ``surface_id``, and no ``|`` in any field.
    """
    ch = _norm_trace_id(channel_id, "channel_id").encode("utf-8")
    tid = _norm_trace_id(trace_id, "trace_id").encode("utf-8")
    sid = _norm_trace_surface_id(surface_id, "surface_id").encode("utf-8")
    return TRACE_BLOB_AAD_PREFIX + ch + b"|" + tid + b"|" + sid


def encrypt_trace(
    *,
    cek: bytes,
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
    meta: dict[str, Any],
    sender_ik_sig_priv: bytes,
    raw_media: bytes | None = None,
    meta_nonce: bytes | None = None,
    blob_nonce: bytes | None = None,
    fek: bytes | None = None,
) -> EncryptedTrace:
    """Encrypt and Hybrid PQ-sign a Hearth Trace metadata envelope (and optional blob)."""
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"cek must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if not isinstance(meta, dict):
        raise TypeError(f"meta must be a dict, got {type(meta).__name__}")
    meta_obj: dict[str, Any] = dict(meta)
    if "duration_ms" in meta_obj and meta_obj["duration_ms"] is not None:
        _validate_trace_duration_ms(meta_obj["duration_ms"], exc_cls=ValueError)

    norm_trace_id = _norm_trace_id(trace_id, "trace_id")
    meta_aad = build_trace_meta_aad(channel_id, norm_trace_id, surface_id, author_id, epoch)

    out_blob_nonce: bytes | None = None
    out_blob_ct: bytes | None = None
    out_blob_aad: bytes | None = None
    out_fek: bytes | None = None
    out_blob_sha384: str | None = None
    expected_blob_bytes = 0

    if raw_media is not None:
        if not isinstance(raw_media, (bytes, bytearray)):
            raise TypeError(f"raw_media must be bytes, got {type(raw_media).__name__}")
        media_bytes = bytes(raw_media)
        out_fek = os.urandom(AES256GCM_KEY_LEN) if fek is None else fek
        out_blob_nonce = os.urandom(AES256GCM_NONCE_LEN) if blob_nonce is None else blob_nonce
        if len(out_fek) != AES256GCM_KEY_LEN:
            raise ValueError(f"fek must be {AES256GCM_KEY_LEN} bytes, got {len(out_fek)}")
        if len(out_blob_nonce) != AES256GCM_NONCE_LEN:
            raise ValueError(
                f"blob_nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(out_blob_nonce)}"
            )
        out_blob_aad = build_trace_blob_aad(channel_id, norm_trace_id, surface_id)
        out_blob_ct = aead_encrypt(out_fek, out_blob_nonce, media_bytes, out_blob_aad)
        out_blob_sha384 = hashlib.sha384(media_bytes).hexdigest()
        expected_blob_bytes = len(out_blob_ct)
        meta_obj["fek_b64"] = b64_encode(out_fek)
        meta_obj["blob_nonce_b64"] = b64_encode(out_blob_nonce)
        meta_obj["blob_sha384"] = out_blob_sha384
        meta_obj["blob_bytes"] = expected_blob_bytes

    iv = os.urandom(AES256GCM_NONCE_LEN) if meta_nonce is None else meta_nonce
    if len(iv) != AES256GCM_NONCE_LEN:
        raise ValueError(f"meta_nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(iv)}")
    meta_plaintext = json.dumps(meta_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    meta_key = derive_object_key(cek, iv, norm_trace_id)
    meta_ct = aead_encrypt(meta_key, iv, meta_plaintext, meta_aad)
    if not (TRACE_META_MIN_CIPHERTEXT_LEN <= len(meta_ct) <= TRACE_META_MAX_CIPHERTEXT_LEN):
        raise ValueError(
            f"trace meta_ciphertext must be {TRACE_META_MIN_CIPHERTEXT_LEN}.."
            f"{TRACE_META_MAX_CIPHERTEXT_LEN} bytes, got {len(meta_ct)}"
        )
    sig_input = (
        meta_aad + b"|" + iv + meta_ct + b"|" + str(expected_blob_bytes).encode("ascii")
    )
    sender_sig = sig_sign(
        sender_ik_sig_priv,
        sig_input,
        domain_prefix=TRACE_SIG_DOMAIN,
    )
    return EncryptedTrace(
        meta_nonce=iv,
        meta_ciphertext=meta_ct,
        sender_sig=sender_sig,
        meta_aad=meta_aad,
        expected_blob_bytes=expected_blob_bytes,
        blob_nonce=out_blob_nonce,
        blob_ciphertext=out_blob_ct,
        blob_aad=out_blob_aad,
        fek=out_fek,
        blob_sha384=out_blob_sha384,
    )


def decrypt_trace_meta(
    *,
    cek: bytes,
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
    meta_nonce: bytes,
    meta_ciphertext: bytes,
    sender_sig: bytes,
    expected_blob_bytes: int,
    sender_ik_sig_pub: bytes,
) -> dict[str, Any]:
    """Verify Hybrid PQ ``sender_sig`` BEFORE decrypting Hearth Trace metadata (fail-closed)."""
    if len(cek) != AES256GCM_KEY_LEN:
        raise DecryptionError(f"cek must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if len(meta_nonce) != AES256GCM_NONCE_LEN:
        raise DecryptionError(
            f"trace meta_nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(meta_nonce)}"
        )
    if (
        len(meta_ciphertext) < TRACE_META_MIN_CIPHERTEXT_LEN
        or len(meta_ciphertext) > TRACE_META_MAX_CIPHERTEXT_LEN
    ):
        raise DecryptionError(
            f"trace meta_ciphertext must be {TRACE_META_MIN_CIPHERTEXT_LEN}.."
            f"{TRACE_META_MAX_CIPHERTEXT_LEN} bytes, got {len(meta_ciphertext)}"
        )
    if len(sender_sig) != HYBRID_SIG_LEN:
        raise DecryptionError(
            f"trace sender_sig must be {HYBRID_SIG_LEN} bytes, got {len(sender_sig)}"
        )
    if len(sender_ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise DecryptionError(
            f"sender_ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(sender_ik_sig_pub)}"
        )
    if (
        isinstance(expected_blob_bytes, bool)
        or not isinstance(expected_blob_bytes, int)
        or expected_blob_bytes < 0
    ):
        raise DecryptionError(
            f"expected_blob_bytes must be a non-negative integer, got {expected_blob_bytes!r}"
        )
    try:
        norm_trace_id = _norm_trace_id(trace_id, "trace_id")
        meta_aad = build_trace_meta_aad(channel_id, norm_trace_id, surface_id, author_id, epoch)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DecryptionError(str(exc)) from exc
    sig_input = (
        meta_aad
        + b"|"
        + meta_nonce
        + meta_ciphertext
        + b"|"
        + str(expected_blob_bytes).encode("ascii")
    )
    if not sig_verify(
        sender_ik_sig_pub,
        sig_input,
        sender_sig,
        domain_prefix=TRACE_SIG_DOMAIN,
    ):
        raise DecryptionError("Invalid hybrid sender_sig over trace metadata")
    meta_key = derive_object_key(cek, meta_nonce, norm_trace_id)
    plaintext = aead_decrypt(meta_key, meta_nonce, meta_ciphertext, meta_aad)
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("trace metadata plaintext is not valid UTF-8 JSON") from exc
    if not isinstance(payload, dict):
        raise DecryptionError("trace metadata payload must be a JSON object")
    if "duration_ms" in payload and payload["duration_ms"] is not None:
        _validate_trace_duration_ms(payload["duration_ms"], exc_cls=DecryptionError)
    if "blob_bytes" in payload and payload["blob_bytes"] is not None:
        blob_bytes = payload["blob_bytes"]
        if isinstance(blob_bytes, bool) or not isinstance(blob_bytes, int):
            raise DecryptionError("trace metadata blob_bytes must be an integer")
        if blob_bytes != expected_blob_bytes:
            raise DecryptionError(
                f"trace metadata blob_bytes ({blob_bytes}) does not match "
                f"expected_blob_bytes ({expected_blob_bytes})"
            )
    return payload


def decrypt_trace_blob(
    *,
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
    fek: bytes,
    blob_nonce: bytes,
    blob_ciphertext: bytes,
    expected_sha384: str,
    expected_blob_bytes: int | None = None,
    duration_ms: int | None = None,
) -> bytes:
    """Decrypt a Hearth Trace media blob and verify its SHA-384 digest and size/duration."""
    if len(fek) != AES256GCM_KEY_LEN:
        raise DecryptionError(f"fek must be {AES256GCM_KEY_LEN} bytes, got {len(fek)}")
    if len(blob_nonce) != AES256GCM_NONCE_LEN:
        raise DecryptionError(
            f"blob_nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(blob_nonce)}"
        )
    if len(blob_ciphertext) < AES256GCM_TAG_LEN:
        raise DecryptionError("trace blob_ciphertext shorter than 16-byte GCM tag")
    if expected_blob_bytes is not None:
        if (
            isinstance(expected_blob_bytes, bool)
            or not isinstance(expected_blob_bytes, int)
            or expected_blob_bytes < 0
        ):
            raise DecryptionError(
                f"expected_blob_bytes must be a non-negative integer, got {expected_blob_bytes!r}"
            )
        if len(blob_ciphertext) != expected_blob_bytes:
            raise DecryptionError(
                f"trace blob_ciphertext size ({len(blob_ciphertext)}) does not match "
                f"expected_blob_bytes ({expected_blob_bytes})"
            )
    if duration_ms is not None:
        _validate_trace_duration_ms(duration_ms, exc_cls=DecryptionError)
    if not isinstance(expected_sha384, str):
        raise DecryptionError("expected_sha384 must be a 96-char hex string")
    exp = expected_sha384.strip().lower()
    if not _HEX_SHA384_LOWER_RE.fullmatch(exp):
        raise DecryptionError("expected_sha384 must be 96 hex chars")
    try:
        blob_aad = build_trace_blob_aad(channel_id, trace_id, surface_id)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DecryptionError(str(exc)) from exc
    plaintext = aead_decrypt(fek, blob_nonce, blob_ciphertext, blob_aad)
    actual = hashlib.sha384(plaintext).hexdigest()
    if not hmac.compare_digest(actual, exp):
        raise DecryptionError("Trace blob SHA-384 integrity check failed")
    return plaintext


def build_attachment_aad(
    channel_id: str | bytes,
    attachment_id: str | bytes,
    *,
    is_preview: bool = False,
) -> bytes:
    """Build canonical attachment AES-256-GCM AAD matching ``AttachmentCrypto``."""
    cid = _to_utf8_no_pipe(channel_id, "channel_id").lower()
    aid = _to_utf8_no_pipe(attachment_id, "attachment_id").lower()
    if not cid or not aid:
        raise ValueError("channel_id and attachment_id must be non-empty")
    prefix = PREVIEW_AAD_PREFIX if is_preview else FILE_AAD_PREFIX
    return prefix + cid + b"|" + aid


def encrypt_attachment_blob(
    *,
    plaintext: bytes,
    channel_id: str | bytes,
    attachment_id: str | bytes,
    file_key: bytes | None = None,
    nonce: bytes | None = None,
    is_preview: bool = False,
    pad: bool = False,
    max_plaintext_bytes: int | None = None,
) -> EncryptedAttachment:
    """Encrypt an attachment or preview blob with AES-256-GCM + SHA-384 digest.

    When ``pad=True``, computes ``sha384`` over the raw unpadded bytes, pads with
    ``cf_pad_v1``, and records ``pad_v=1`` on the returned object.
    """
    key = file_key if file_key is not None else os.urandom(AES256GCM_KEY_LEN)
    iv = nonce if nonce is not None else os.urandom(AES256GCM_NONCE_LEN)
    if len(key) != AES256GCM_KEY_LEN:
        raise ValueError(f"file_key must be {AES256GCM_KEY_LEN} bytes, got {len(key)}")
    if len(iv) != AES256GCM_NONCE_LEN:
        raise ValueError(f"nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(iv)}")
    aad = build_attachment_aad(channel_id, attachment_id, is_preview=is_preview)
    digest_hex = hashlib.sha384(plaintext).hexdigest()
    to_encrypt = (
        pad_attachment_payload(plaintext, max_plaintext_bytes=max_plaintext_bytes)
        if pad
        else plaintext
    )
    ct = aead_encrypt(key, iv, to_encrypt, aad)
    return EncryptedAttachment(
        ciphertext=ct,
        file_key=key,
        nonce=iv,
        sha384=digest_hex,
        aad=aad,
        pad_v=CF_PAD_VERSION if pad else 0,
    )


def decrypt_attachment_blob(
    *,
    ciphertext: bytes,
    channel_id: str | bytes,
    attachment_id: str | bytes,
    file_key: bytes,
    nonce: bytes,
    expected_sha384: str | None = None,
    is_preview: bool = False,
    pad_v: int = 0,
    max_plaintext_bytes: int | None = None,
) -> bytes:
    """Decrypt an attachment blob and verify its constant-time SHA-384 digest."""
    if len(ciphertext) < AES256GCM_TAG_LEN:
        raise DecryptionError("Encrypted attachment shorter than 16-byte GCM tag")
    if len(file_key) != AES256GCM_KEY_LEN:
        raise DecryptionError(f"file_key must be {AES256GCM_KEY_LEN} bytes")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise DecryptionError(f"nonce must be {AES256GCM_NONCE_LEN} bytes")
    if isinstance(pad_v, bool) or pad_v not in (0, CF_PAD_VERSION):
        raise DecryptionError(f"Unsupported attachment pad_v: {pad_v!r}")
    aad = build_attachment_aad(channel_id, attachment_id, is_preview=is_preview)
    decrypted = aead_decrypt(file_key, nonce, ciphertext, aad)
    plaintext = (
        unpad_attachment_payload(decrypted, max_plaintext_bytes=max_plaintext_bytes)
        if pad_v == CF_PAD_VERSION
        else decrypted
    )
    if expected_sha384 is not None:
        exp = expected_sha384.strip().lower()
        if not _HEX_SHA384_LOWER_RE.fullmatch(exp):
            raise DecryptionError("expected_sha384 must be 96 hex chars")
        actual = hashlib.sha384(plaintext).hexdigest()
        if not hmac.compare_digest(actual, exp):
            raise DecryptionError("Attachment SHA-384 integrity check failed")
    return plaintext


def derive_p2p_signal_key(cek: bytes, dm_id: str | bytes, epoch: int) -> bytes:
    """Derive 32-byte ``campfire-p2p-file-v1`` signaling key via HKDF-SHA384."""
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"CEK must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch!r}")
    dm = _to_utf8_no_pipe(dm_id, "dm_id").lower()
    if not dm:
        raise ValueError("dm_id must be non-empty")
    return hkdf_sha384(
        ikm=cek,
        salt=b"",
        info=P2P_SIGNAL_INFO_PREFIX + dm + b"|" + str(epoch).encode("ascii"),
        length=AES256GCM_KEY_LEN,
    )


def build_p2p_signal_aad(
    dm_id: str | bytes,
    transfer_id: str | bytes,
    sender_user_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an ephemeral P2P signaling envelope."""
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch!r}")
    dm = _to_utf8_no_pipe(dm_id, "dm_id").lower()
    tx = _to_utf8_no_pipe(transfer_id, "transfer_id").lower()
    sender = _to_utf8_no_pipe(sender_user_id, "sender_user_id").lower()
    if not dm or not tx or not sender:
        raise ValueError("dm_id, transfer_id, and sender_user_id must be non-empty")
    return (
        P2P_SIGNAL_AAD_PREFIX
        + dm
        + b"|"
        + tx
        + b"|"
        + sender
        + b"|"
        + str(epoch).encode("ascii")
    )


def encrypt_p2p_signal(
    *,
    cek: bytes,
    dm_id: str | bytes,
    transfer_id: str | bytes,
    sender_user_id: str | bytes,
    epoch: int,
    plaintext: bytes,
    sender_ik_sig_priv: bytes,
    nonce: bytes | None = None,
) -> EncryptedP2pSignal:
    """Encrypt and Hybrid PQ-sign a ``campfire-p2p-file-v1`` signaling frame."""
    iv = nonce if nonce is not None else os.urandom(AES256GCM_NONCE_LEN)
    if len(iv) != AES256GCM_NONCE_LEN:
        raise ValueError(f"nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(iv)}")
    max_pt_len = P2P_MAX_CIPHERTEXT_LEN - AES256GCM_TAG_LEN
    if len(plaintext) > max_pt_len:
        raise ValueError(
            f"P2P signal plaintext exceeds maximum {max_pt_len} bytes, got {len(plaintext)}"
        )
    sig_key = derive_p2p_signal_key(cek, dm_id, epoch)
    aad = build_p2p_signal_aad(dm_id, transfer_id, sender_user_id, epoch)
    ct = aead_encrypt(sig_key, iv, plaintext, aad)
    sender_sig = sig_sign(
        sender_ik_sig_priv,
        aad + b"|" + iv + ct,
        domain_prefix=P2P_SIG_DOMAIN,
    )
    return EncryptedP2pSignal(nonce=iv, ciphertext=ct, sender_sig=sender_sig, aad=aad)


def decrypt_p2p_signal(
    *,
    cek: bytes,
    dm_id: str | bytes,
    transfer_id: str | bytes,
    sender_user_id: str | bytes,
    epoch: int,
    nonce: bytes,
    ciphertext: bytes,
    sender_sig: bytes,
    sender_ik_sig_pub: bytes,
) -> bytes:
    """Fail-closed verify Hybrid PQ ``sender_sig`` BEFORE decrypting P2P signal."""
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise DecryptionError(f"P2P signal nonce must be {AES256GCM_NONCE_LEN} bytes")
    if not (P2P_MIN_CIPHERTEXT_LEN <= len(ciphertext) <= P2P_MAX_CIPHERTEXT_LEN):
        raise DecryptionError("P2P signal ciphertext length out of bounds")
    if len(sender_sig) != HYBRID_SIG_LEN:
        raise DecryptionError(f"P2P signal sender_sig must be {HYBRID_SIG_LEN} bytes")
    try:
        aad = build_p2p_signal_aad(dm_id, transfer_id, sender_user_id, epoch)
    except ValueError as exc:
        raise DecryptionError(str(exc)) from exc
    if not sig_verify(
        sender_ik_sig_pub,
        aad + b"|" + nonce + ciphertext,
        sender_sig,
        domain_prefix=P2P_SIG_DOMAIN,
    ):
        raise DecryptionError("Invalid hybrid sender_sig over P2P signal")
    sig_key = derive_p2p_signal_key(cek, dm_id, epoch)
    return aead_decrypt(sig_key, nonce, ciphertext, aad)


def build_p2p_chunk_aad(
    transfer_id: str | bytes,
    flags: int,
    chunk_index: int,
) -> bytes:
    """Build canonical AAD for a ``CFP2`` binary DataChannel chunk frame."""
    if isinstance(flags, bool) or flags not in (P2P_FLAG_DATA, P2P_FLAG_FINAL):
        raise ValueError(f"Invalid P2P chunk flags: {flags!r}")
    if (
        isinstance(chunk_index, bool)
        or not isinstance(chunk_index, int)
        or not (0 <= chunk_index <= 0xFFFFFFFFFFFFFFFF)
    ):
        raise ValueError(f"Invalid P2P chunk_index: {chunk_index!r}")
    tx = _to_utf8_no_pipe(transfer_id, "transfer_id").lower()
    if not tx:
        raise ValueError("transfer_id must be non-empty")
    return (
        P2P_CHUNK_AAD_PREFIX
        + tx
        + b"|"
        + str(flags).encode("ascii")
        + b"|"
        + str(chunk_index).encode("ascii")
    )


def encrypt_p2p_chunk(
    *,
    file_key: bytes,
    transfer_id: str | bytes,
    chunk_index: int,
    plaintext_chunk: bytes,
    is_final: bool = False,
    nonce: bytes | None = None,
) -> bytes:
    """Encrypt a single ``CFP2`` binary DataChannel chunk frame."""
    if len(file_key) != AES256GCM_KEY_LEN:
        raise ValueError(f"file_key must be {AES256GCM_KEY_LEN} bytes, got {len(file_key)}")
    iv = nonce if nonce is not None else os.urandom(AES256GCM_NONCE_LEN)
    if len(iv) != AES256GCM_NONCE_LEN:
        raise ValueError(f"nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(iv)}")
    flags = P2P_FLAG_FINAL if is_final else P2P_FLAG_DATA
    aad = build_p2p_chunk_aad(transfer_id, flags, chunk_index)
    header = P2P_CHUNK_MAGIC + struct.pack(">BQ", flags, chunk_index)
    ct = aead_encrypt(file_key, iv, plaintext_chunk, aad)
    return header + iv + ct


def decrypt_p2p_chunk(
    *,
    file_key: bytes,
    transfer_id: str | bytes,
    frame: bytes,
    expected_index: int | None = None,
) -> tuple[int, int, bytes]:
    """Parse and authenticate a single ``CFP2`` binary DataChannel chunk frame."""
    if len(file_key) != AES256GCM_KEY_LEN:
        raise DecryptionError(f"file_key must be {AES256GCM_KEY_LEN} bytes")
    min_len = P2P_CHUNK_HEADER_LEN + AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN
    if len(frame) < min_len:
        raise DecryptionError("CFP2 chunk frame truncated")
    if frame[:4] != P2P_CHUNK_MAGIC:
        raise DecryptionError("Invalid CFP2 chunk magic")
    flags, chunk_index = struct.unpack(">BQ", frame[4:P2P_CHUNK_HEADER_LEN])
    if flags not in (P2P_FLAG_DATA, P2P_FLAG_FINAL):
        raise DecryptionError(f"Invalid CFP2 chunk flags: {flags}")
    if expected_index is not None and chunk_index != expected_index:
        raise DecryptionError(
            f"Out-of-order CFP2 chunk_index: expected {expected_index}, got {chunk_index}"
        )
    iv_end = P2P_CHUNK_HEADER_LEN + AES256GCM_NONCE_LEN
    nonce = frame[P2P_CHUNK_HEADER_LEN:iv_end]
    ciphertext = frame[iv_end:]
    try:
        aad = build_p2p_chunk_aad(transfer_id, flags, chunk_index)
    except ValueError as exc:
        raise DecryptionError(str(exc)) from exc
    plaintext = aead_decrypt(file_key, nonce, ciphertext, aad)
    return flags, chunk_index, plaintext


class P2pFileTransferSender:
    """Streaming ``CFP2`` chunk encryptor with SHA-384 digest and key zeroization."""

    def __init__(
        self,
        *,
        transfer_id: str,
        file_key: bytes,
        size_bytes: int,
        chunk_size: int = P2P_DEFAULT_CHUNK_SIZE,
    ) -> None:
        if len(file_key) != AES256GCM_KEY_LEN:
            raise ValueError(f"file_key must be {AES256GCM_KEY_LEN} bytes, got {len(file_key)}")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            raise ValueError(f"size_bytes must be >= 0, got {size_bytes!r}")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
            raise ValueError(f"chunk_size must be >= 1, got {chunk_size!r}")
        _to_utf8_no_pipe(transfer_id, "transfer_id")
        self.transfer_id = transfer_id.lower()
        self.size_bytes = size_bytes
        self.chunk_size = chunk_size
        self._key = bytearray(file_key)
        self.next_index = 0
        self.bytes_sent = 0
        self._hasher = hashlib.sha384()
        self._done = False
        self._sha384_hex: str | None = None

    @property
    def is_done(self) -> bool:
        return self._done

    @property
    def sha384_hex(self) -> str | None:
        return self._sha384_hex

    def encrypt_next_chunk(
        self,
        plaintext_chunk: bytes,
        *,
        is_final: bool | None = None,
        nonce: bytes | None = None,
    ) -> bytes:
        if self._done:
            raise CampfireCryptoError("P2P file transfer sender is already finalized or cancelled")
        new_total = self.bytes_sent + len(plaintext_chunk)
        if new_total > self.size_bytes:
            self.cancel()
            raise CampfireCryptoError("P2P chunk exceeds declared size_bytes")
        final = is_final if is_final is not None else (new_total == self.size_bytes)
        if final and new_total != self.size_bytes:
            self.cancel()
            raise CampfireCryptoError("Final P2P chunk does not reach declared size_bytes")
        try:
            frame = encrypt_p2p_chunk(
                file_key=bytes(self._key),
                transfer_id=self.transfer_id,
                chunk_index=self.next_index,
                plaintext_chunk=plaintext_chunk,
                is_final=final,
                nonce=nonce,
            )
        except Exception:
            self.cancel()
            raise
        self._hasher.update(plaintext_chunk)
        self.bytes_sent = new_total
        self.next_index += 1
        if final:
            self._sha384_hex = self._hasher.hexdigest()
            self._done = True
            _zero_bytearray(self._key)
        return frame

    def encrypt_all_chunks(self, data: bytes) -> list[bytes]:
        if len(data) != self.size_bytes:
            self.cancel()
            raise CampfireCryptoError(
                f"Data length ({len(data)}) does not match size_bytes ({self.size_bytes})"
            )
        if self.size_bytes == 0:
            return [self.encrypt_next_chunk(b"", is_final=True)]
        frames: list[bytes] = []
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + self.chunk_size]
            offset += len(chunk)
            frames.append(self.encrypt_next_chunk(chunk, is_final=(offset == len(data))))
        return frames

    def cancel(self) -> None:
        self._done = True
        _zero_bytearray(self._key)


class P2pFileTransferReceiver:
    """Streaming ``CFP2`` chunk verifier with strict monotonic index, SHA-384, & key zeroing."""

    def __init__(
        self,
        *,
        transfer_id: str,
        file_key: bytes,
        size_bytes: int,
        expected_sha384: str,
    ) -> None:
        if len(file_key) != AES256GCM_KEY_LEN:
            raise ValueError(f"file_key must be {AES256GCM_KEY_LEN} bytes, got {len(file_key)}")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            raise ValueError(f"size_bytes must be >= 0, got {size_bytes!r}")
        if not isinstance(expected_sha384, str) or not _HEX_SHA384_LOWER_RE.fullmatch(
            expected_sha384
        ):
            raise ValueError("expected_sha384 must be 96 lowercase hex chars")
        _to_utf8_no_pipe(transfer_id, "transfer_id")
        self.transfer_id = transfer_id.lower()
        self.size_bytes = size_bytes
        self.expected_sha384 = expected_sha384
        self._key = bytearray(file_key)
        self.expected_index = 0
        self.bytes_received = 0
        self._hasher = hashlib.sha384()
        self._done = False
        self._failed = False

    @property
    def is_done(self) -> bool:
        return self._done

    @property
    def is_failed(self) -> bool:
        return self._failed

    def receive_chunk(self, frame: bytes) -> tuple[bytes, bool]:
        if self._done or self._failed:
            raise DecryptionError("P2P file transfer receiver is closed")
        try:
            flags, _chunk_index, plaintext = decrypt_p2p_chunk(
                file_key=bytes(self._key),
                transfer_id=self.transfer_id,
                frame=frame,
                expected_index=self.expected_index,
            )
            new_total = self.bytes_received + len(plaintext)
            if new_total > self.size_bytes:
                raise DecryptionError("Cumulative P2P decrypted bytes exceed declared size_bytes")
            self._hasher.update(plaintext)
            self.bytes_received = new_total
            self.expected_index += 1
            is_final = flags == P2P_FLAG_FINAL
            if is_final:
                if self.bytes_received != self.size_bytes:
                    raise DecryptionError("Final P2P chunk byte count does not match size_bytes")
                actual_sha = self._hasher.hexdigest()
                if not hmac.compare_digest(actual_sha, self.expected_sha384):
                    raise DecryptionError("P2P file transfer SHA-384 verification failed")
                self._done = True
                _zero_bytearray(self._key)
            return plaintext, is_final
        except Exception:
            self.cancel()
            raise

    def cancel(self) -> None:
        self._failed = True
        _zero_bytearray(self._key)


def verify_p2p_file_vectors(source: str | Path | dict[str, Any]) -> dict[str, bool]:
    """Verify all ``campfire-p2p-file-v1`` cross-language test vectors."""
    if isinstance(source, dict):
        vectors = source
    else:
        vectors = json.loads(Path(source).read_text(encoding="utf-8"))

    if vectors.get("protocol") != "campfire-p2p-file-v1":
        raise CampfireCryptoError(f"Unexpected P2P vector protocol: {vectors.get('protocol')!r}")

    results: dict[str, bool] = {}

    # 1. Signal derivation, AAD, AES-256-GCM, and Hybrid PQ signature
    sig_vec = vectors["signal"]
    cek = bytes.fromhex(sig_vec["cek_hex"])
    expected_sig_key = bytes.fromhex(sig_vec["signal_key_hex"])
    actual_sig_key = derive_p2p_signal_key(cek, sig_vec["dm_id"], sig_vec["epoch"])
    results["p2p_signal_key"] = actual_sig_key == expected_sig_key

    expected_aad = bytes.fromhex(sig_vec["aad_hex"])
    actual_aad = build_p2p_signal_aad(
        sig_vec["dm_id"],
        sig_vec["transfer_id"],
        sig_vec["sender_user_id"],
        sig_vec["epoch"],
    )
    results["p2p_signal_aad"] = actual_aad == expected_aad

    ik_pub = bytes.fromhex(sig_vec["sender_ik_sig_pub_hex"])
    ik_priv = bytes.fromhex(sig_vec["sender_ik_sig_priv_hex"])
    nonce = bytes.fromhex(sig_vec["nonce_hex"])
    pt = bytes.fromhex(sig_vec["plaintext_hex"])
    expected_ct = bytes.fromhex(sig_vec["ciphertext_with_tag_hex"])
    expected_sig = bytes.fromhex(sig_vec["sender_sig_hex"])

    enc = encrypt_p2p_signal(
        cek=cek,
        dm_id=sig_vec["dm_id"],
        transfer_id=sig_vec["transfer_id"],
        sender_user_id=sig_vec["sender_user_id"],
        epoch=sig_vec["epoch"],
        plaintext=pt,
        sender_ik_sig_priv=ik_priv,
        nonce=nonce,
    )
    results["p2p_signal_encrypt"] = (
        enc.aad == expected_aad
        and enc.ciphertext == expected_ct
        and len(enc.sender_sig) == HYBRID_SIG_LEN
    )
    results["p2p_signal_sig_verify"] = sig_verify(
        ik_pub,
        expected_aad + b"|" + nonce + expected_ct,
        expected_sig,
        domain_prefix=P2P_SIG_DOMAIN,
    )
    dec_pt = decrypt_p2p_signal(
        cek=cek,
        dm_id=sig_vec["dm_id"],
        transfer_id=sig_vec["transfer_id"],
        sender_user_id=sig_vec["sender_user_id"],
        epoch=sig_vec["epoch"],
        nonce=nonce,
        ciphertext=expected_ct,
        sender_sig=expected_sig,
        sender_ik_sig_pub=ik_pub,
    )
    results["p2p_signal_decrypt"] = dec_pt == pt

    # 2. Streaming CFP2 DATA + FINAL chunk transfer + SHA-384
    xfer = vectors["chunk_transfer"]
    file_key = bytes.fromhex(xfer["file_key_hex"])
    expected_sha = str(xfer["expected_sha384_hex"])
    receiver = P2pFileTransferReceiver(
        transfer_id=xfer["transfer_id"],
        file_key=file_key,
        size_bytes=int(xfer["size_bytes"]),
        expected_sha384=expected_sha,
    )
    reassembled = bytearray()
    chunks_ok = True
    for ch in xfer["chunks"]:
        ch_nonce = bytes.fromhex(ch["nonce_hex"])
        ch_pt = bytes.fromhex(ch["plaintext_hex"])
        ch_aad = bytes.fromhex(ch["aad_hex"])
        ch_frame = bytes.fromhex(ch["frame_hex"])
        is_final = int(ch["flags"]) == P2P_FLAG_FINAL
        actual_ch_aad = build_p2p_chunk_aad(
            xfer["transfer_id"], int(ch["flags"]), int(ch["chunk_index"])
        )
        built_frame = encrypt_p2p_chunk(
            file_key=file_key,
            transfer_id=xfer["transfer_id"],
            chunk_index=int(ch["chunk_index"]),
            plaintext_chunk=ch_pt,
            is_final=is_final,
            nonce=ch_nonce,
        )
        if actual_ch_aad != ch_aad or built_frame != ch_frame:
            chunks_ok = False
            break
        dec_chunk, got_final = receiver.receive_chunk(ch_frame)
        if dec_chunk != ch_pt or got_final != is_final:
            chunks_ok = False
            break
        reassembled.extend(dec_chunk)

    results["p2p_chunk_transfer"] = (
        chunks_ok
        and receiver.is_done
        and len(reassembled) == int(xfer["size_bytes"])
        and hashlib.sha384(reassembled).hexdigest() == expected_sha
    )

    # 3. Attachment blob encryption/decryption (optional block for compatibility)
    if "attachment" in vectors:
        att = vectors["attachment"]
        att_key = bytes.fromhex(att["file_key_hex"])
        att_nonce = bytes.fromhex(att["nonce_hex"])
        att_pt = bytes.fromhex(att["plaintext_hex"])
        att_aad = bytes.fromhex(att["aad_hex"])
        att_ct = bytes.fromhex(att["ciphertext_with_tag_hex"])
        att_enc = encrypt_attachment_blob(
            plaintext=att_pt,
            channel_id=att["channel_id"],
            attachment_id=att["attachment_id"],
            file_key=att_key,
            nonce=att_nonce,
            is_preview=bool(att.get("is_preview", False)),
        )
        att_dec = decrypt_attachment_blob(
            ciphertext=att_ct,
            channel_id=att["channel_id"],
            attachment_id=att["attachment_id"],
            file_key=att_key,
            nonce=att_nonce,
            expected_sha384=att["expected_sha384_hex"],
            is_preview=bool(att.get("is_preview", False)),
        )
        results["p2p_attachment_blob"] = (
            att_enc.aad == att_aad
            and att_enc.ciphertext == att_ct
            and att_enc.sha384 == att["expected_sha384_hex"]
            and att_dec == att_pt
        )

    return results


# ---------------------------------------------------------------------------
# Phase 13: Tabletop OS (.cfcart) PQ Domain Labels, AADs & Commit-Reveal RNG
# ---------------------------------------------------------------------------

_TABLE_CONTROL_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _norm_table_field(
    value: str | bytes,
    field_name: str,
    *,
    lowercase: bool = False,
) -> str:
    raw = value.decode("utf-8") if isinstance(value, (bytes, bytearray)) else str(value)
    if "|" in raw:
        raise ValueError(f"{field_name} must not contain '|'")
    if _TABLE_CONTROL_CHAR_RE.search(raw):
        raise ValueError(f"{field_name} must not contain control characters")
    norm = raw.strip()
    if lowercase:
        norm = norm.lower()
    if not norm:
        raise ValueError(f"{field_name} must be non-empty")
    return norm


def _norm_table_sha384(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a 96-character hex SHA-384 string")
    if "|" in value or _TABLE_CONTROL_CHAR_RE.search(value):
        raise ValueError(f"{field_name} must not contain '|' or control characters")
    norm = value.strip().lower()
    if not _HEX_SHA384_LOWER_RE.fullmatch(norm):
        raise ValueError(f"{field_name} must be exactly 96 hex characters")
    return norm


def _validate_seat_index(seat_index: int) -> int:
    if (
        isinstance(seat_index, bool)
        or not isinstance(seat_index, int)
        or not (TABLE_MIN_SEAT_INDEX <= seat_index <= TABLE_MAX_SEAT_INDEX)
    ):
        raise ValueError(
            f"seat_index must be an integer in "
            f"[{TABLE_MIN_SEAT_INDEX}, {TABLE_MAX_SEAT_INDEX}], got {seat_index!r}"
        )
    return seat_index


def _norm_round_id(round_id: int | str | bytes) -> str:
    if isinstance(round_id, bool):
        raise ValueError("round_id must not be a boolean")
    if isinstance(round_id, int):
        if round_id < 0:
            raise ValueError(f"round_id must be >= 0, got {round_id!r}")
        return str(round_id)
    return _norm_table_field(round_id, "round_id")


def build_cartridge_pack_sig_payload(
    cartridge_id: str | bytes,
    version: str | bytes,
    wasm_sha384: str,
    manifest_sha384: str,
) -> bytes:
    """Build canonical `.cfcart` package signature payload bytes.

    Format:
    ``campfire-cartridge-pack-sig-v1|<cartridge_id>|<version>|<wasm_sha384>|<manifest_sha384>``

    Note: the returned bytes already include ``CARTRIDGE_PACK_SIG_DOMAIN``.
    Pass ``domain_prefix=b""`` when calling ``sig_sign`` / ``sig_verify``.
    """
    cid = _norm_table_field(cartridge_id, "cartridge_id")
    ver = _norm_table_field(version, "version")
    w_sha = _norm_table_sha384(wasm_sha384, "wasm_sha384")
    m_sha = _norm_table_sha384(manifest_sha384, "manifest_sha384")
    return CARTRIDGE_PACK_SIG_DOMAIN + f"{cid}|{ver}|{w_sha}|{m_sha}".encode()


def build_table_state_aad(
    channel_id: str | bytes,
    table_id: str | bytes,
    cartridge_id: str | bytes,
    table_epoch: int,
    seq: int,
    sender_device_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a tabletop state delta envelope.

    Format:
    ``campfire-table-state-v1|<channel_id>|<table_id>|<cartridge_id>|<table_epoch>|<seq>|<sender_device_id>``
    Preserves exact ``table_id`` case and lowercases UUID fields.
    """
    if isinstance(table_epoch, bool) or not isinstance(table_epoch, int) or table_epoch < 1:
        raise ValueError(f"table_epoch must be an integer >= 1, got {table_epoch!r}")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ValueError(f"seq must be an integer >= 0, got {seq!r}")
    cid = _norm_table_field(channel_id, "channel_id", lowercase=True)
    tid = _norm_table_field(table_id, "table_id", lowercase=False)
    cart_id = _norm_table_field(cartridge_id, "cartridge_id", lowercase=False)
    sender_dev = _norm_table_field(sender_device_id, "sender_device_id", lowercase=True)
    return (
        TABLE_STATE_AAD_PREFIX
        + f"{cid}|{tid}|{cart_id}|{table_epoch}|{seq}|{sender_dev}".encode()
    )


def build_table_slice_aad(
    channel_id: str | bytes,
    table_id: str | bytes,
    table_epoch: int,
    seat_index: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a per-seat private tabletop slice envelope.

    Format:
    ``campfire-table-slice-v1|<channel_id>|<table_id>|<table_epoch>|<seat_index>|<sender_device_id>|<recipient_device_id>``
    Preserves exact ``table_id`` case and lowercases UUID fields.
    """
    if isinstance(table_epoch, bool) or not isinstance(table_epoch, int) or table_epoch < 1:
        raise ValueError(f"table_epoch must be an integer >= 1, got {table_epoch!r}")
    seat = _validate_seat_index(seat_index)
    cid = _norm_table_field(channel_id, "channel_id", lowercase=True)
    tid = _norm_table_field(table_id, "table_id", lowercase=False)
    sender_dev = _norm_table_field(sender_device_id, "sender_device_id", lowercase=True)
    recip_dev = _norm_table_field(recipient_device_id, "recipient_device_id", lowercase=True)
    return (
        TABLE_SLICE_AAD_PREFIX
        + f"{cid}|{tid}|{table_epoch}|{seat}|{sender_dev}|{recip_dev}".encode()
    )


def compute_rng_commit(
    channel_id: str | bytes,
    table_id: str | bytes,
    round_id: int | str | bytes,
    seat_index: int,
    salt_32b: bytes,
    seed_32b: bytes,
) -> bytes:
    """Compute a 48-byte HMAC-SHA384 commit-reveal commitment for a seat's RNG seed.

    ``HMAC-SHA384(key=salt_32b, msg=RNG_COMMIT_PREFIX || channel_id || "|" ||
    table_id || "|" || round_id || "|" || seat_index || "|" || seed_32b)``
    """
    cid = _norm_table_field(channel_id, "channel_id", lowercase=True)
    tid = _norm_table_field(table_id, "table_id", lowercase=False)
    rid = _norm_round_id(round_id)
    seat = _validate_seat_index(seat_index)
    if not isinstance(salt_32b, (bytes, bytearray)) or len(salt_32b) != TABLE_RNG_SALT_LEN:
        raise ValueError(f"salt_32b must be {TABLE_RNG_SALT_LEN} bytes")
    if not isinstance(seed_32b, (bytes, bytearray)) or len(seed_32b) != TABLE_RNG_SEED_LEN:
        raise ValueError(f"seed_32b must be {TABLE_RNG_SEED_LEN} bytes")
    msg = RNG_COMMIT_PREFIX + f"{cid}|{tid}|{rid}|{seat}|".encode() + bytes(seed_32b)
    return hmac.new(bytes(salt_32b), msg, hashlib.sha384).digest()


def verify_rng_commit(
    channel_id: str | bytes,
    table_id: str | bytes,
    round_id: int | str | bytes,
    seat_index: int,
    salt_32b: bytes,
    seed_32b: bytes,
    expected_commit: bytes,
) -> bool:
    """Constant-time verification of a 48-byte HMAC-SHA384 RNG seed commitment."""
    if (
        not isinstance(expected_commit, (bytes, bytearray))
        or len(expected_commit) != TABLE_RNG_COMMIT_LEN
    ):
        return False
    try:
        actual = compute_rng_commit(
            channel_id, table_id, round_id, seat_index, salt_32b, seed_32b
        )
    except ValueError:
        return False
    return hmac.compare_digest(actual, bytes(expected_commit))


def derive_rng_round_seed(
    channel_id: str | bytes,
    table_id: str | bytes,
    round_id: int | str | bytes,
    seat_seeds: Mapping[int, bytes] | Sequence[tuple[int, bytes]],
) -> bytes:
    """Derive a 48-byte round seed via HMAC-SHA384 over seats sorted ascending by ``seat_index``.

    ``HMAC-SHA384(key=RNG_SEED_PREFIX || channel_id || "|" || table_id || "|" || round_id,
    msg=concat(u8(seat_index) || seed_32b for seat_index in sorted asc))``
    """
    cid = _norm_table_field(channel_id, "channel_id", lowercase=True)
    tid = _norm_table_field(table_id, "table_id", lowercase=False)
    rid = _norm_round_id(round_id)
    raw_items = (
        list(seat_seeds.items()) if isinstance(seat_seeds, Mapping) else list(seat_seeds)
    )
    if not raw_items:
        raise ValueError("seat_seeds must not be empty")
    seen: dict[int, bytes] = {}
    for seat_idx, seed_bytes in raw_items:
        validated_seat = _validate_seat_index(seat_idx)
        if validated_seat in seen:
            raise ValueError(f"Duplicate seat_index in seat_seeds: {validated_seat}")
        if (
            not isinstance(seed_bytes, (bytes, bytearray))
            or len(seed_bytes) != TABLE_RNG_SEED_LEN
        ):
            raise ValueError(
                f"seed for seat {validated_seat} must be {TABLE_RNG_SEED_LEN} bytes"
            )
        seen[validated_seat] = bytes(seed_bytes)
    key = RNG_SEED_PREFIX + f"{cid}|{tid}|{rid}".encode()
    msg = b"".join(bytes([seat_idx]) + seen[seat_idx] for seat_idx in sorted(seen))
    return hmac.new(key, msg, hashlib.sha384).digest()


def derive_rng_u32(round_seed: bytes, index: int) -> int:
    """Derive an unsigned 32-bit integer from ``SHA-384(round_seed || u32_be(index))[:4]``."""
    if (
        not isinstance(round_seed, (bytes, bytearray))
        or len(round_seed) != TABLE_RNG_ROUND_SEED_LEN
    ):
        raise ValueError(f"round_seed must be {TABLE_RNG_ROUND_SEED_LEN} bytes")
    if isinstance(index, bool) or not isinstance(index, int) or not (0 <= index <= 0xFFFFFFFF):
        raise ValueError(f"index must be an integer in [0, 2^32-1], got {index!r}")
    digest = hashlib.sha384(bytes(round_seed) + struct.pack(">I", index)).digest()
    return int(struct.unpack(">I", digest[:4])[0])


# ---------------------------------------------------------------------------
# Phase 14: Diegetic Federation, Party Whispers, Visit Keys & Contact Cards
# ---------------------------------------------------------------------------

_CONTACT_CARD_LOCAL_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9._-]{1,64}$")
_CONTACT_CARD_INTRO_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{8,256}$")
_CONTACT_CARD_URI_RE: Final[re.Pattern[str]] = re.compile(
    r"^campfire://contact/([^/?#\s]+)\?([^#\s]+)$"
)
_CONTACT_CARD_MAX_URI_LEN: Final[int] = 512


@dataclass(frozen=True, slots=True)
class ParsedContactCardUri:
    """Validated components of a ``campfire://contact/<handle>?fp=<96-hex>&intro=<token>`` URI."""

    handle: str
    fp_sha384: str
    intro_token: str


def _norm_contact_handle(handle: str) -> str:
    if not isinstance(handle, str):
        raise ValueError("handle must be a string")
    if _TABLE_CONTROL_CHAR_RE.search(handle) or any(c in handle for c in " /?#&=%|"):
        raise ValueError(f"Invalid contact card handle: {handle!r}")
    norm = handle.strip().lower()
    parts = norm.split("@")
    if len(parts) != 2:
        raise ValueError(f"Contact card handle must be 'user@domain', got {handle!r}")
    local, domain = parts
    if not _CONTACT_CARD_LOCAL_RE.fullmatch(local):
        raise ValueError(f"Invalid contact card username in handle: {handle!r}")
    if not _CARD_DOMAIN_RE.fullmatch(domain):
        raise ValueError(f"Invalid contact card domain in handle: {handle!r}")
    return f"{local}@{domain}"


def _validate_contact_intro_token(intro_token: str) -> str:
    if not isinstance(intro_token, str) or not _CONTACT_CARD_INTRO_RE.fullmatch(intro_token):
        raise ValueError(
            "intro_token must be an 8..256 character URL-safe token matching [A-Za-z0-9_-]"
        )
    return intro_token


def build_party_whisper_aad(
    channel_id: str | bytes,
    party_id: str | bytes,
    party_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a wrapped Party Whisper key envelope.

    Format:
    ``campfire-party-whisper-v1|<channel_id>|<party_id>|<party_epoch>|<sender_device_id>|<recipient_device_id>``
    """
    if isinstance(party_epoch, bool) or not isinstance(party_epoch, int) or party_epoch < 1:
        raise ValueError(f"party_epoch must be an integer >= 1, got {party_epoch!r}")
    cid = _norm_table_field(channel_id, "channel_id", lowercase=True)
    pid = _norm_table_field(party_id, "party_id", lowercase=True)
    sender_dev = _norm_table_field(sender_device_id, "sender_device_id", lowercase=True)
    recip_dev = _norm_table_field(recipient_device_id, "recipient_device_id", lowercase=True)
    return (
        PARTY_WHISPER_AAD_PREFIX
        + f"{cid}|{pid}|{party_epoch}|{sender_dev}|{recip_dev}".encode()
    )


def build_visit_key_aad(
    channel_id: str | bytes,
    visit_epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a wrapped ephemeral portal ``CEK_visit`` envelope.

    Format:
    ``campfire-visit-key-v1|<channel_id>|<visit_epoch>|<sender_device_id>|<recipient_device_id>``
    """
    if isinstance(visit_epoch, bool) or not isinstance(visit_epoch, int) or visit_epoch < 1:
        raise ValueError(f"visit_epoch must be an integer >= 1, got {visit_epoch!r}")
    cid = _norm_table_field(channel_id, "channel_id", lowercase=True)
    sender_dev = _norm_table_field(sender_device_id, "sender_device_id", lowercase=True)
    recip_dev = _norm_table_field(recipient_device_id, "recipient_device_id", lowercase=True)
    return (
        VISIT_KEY_AAD_PREFIX
        + f"{cid}|{visit_epoch}|{sender_dev}|{recip_dev}".encode()
    )


def build_contact_card_uri(handle: str, fp_sha384: str, intro_token: str) -> str:
    """Build a canonical ``campfire://contact/<handle>?fp=<96-hex>&intro=<urlsafe-token>`` URI."""
    norm_handle = _norm_contact_handle(handle)
    norm_fp = _norm_table_sha384(fp_sha384, "fp_sha384")
    norm_intro = _validate_contact_intro_token(intro_token)
    return f"campfire://contact/{norm_handle}?fp={norm_fp}&intro={norm_intro}"


def parse_contact_card_uri(uri: str) -> ParsedContactCardUri:
    """Strictly parse and validate a ``campfire://contact/<handle>?fp=<96-hex>&intro=<tok>`` URI."""
    if not isinstance(uri, str):
        raise ValueError("Contact card URI must be a string")
    if len(uri) > _CONTACT_CARD_MAX_URI_LEN:
        raise ValueError(f"Contact card URI exceeds max length of {_CONTACT_CARD_MAX_URI_LEN}")
    if _TABLE_CONTROL_CHAR_RE.search(uri):
        raise ValueError("Contact card URI must not contain control characters")
    if uri != uri.strip():
        raise ValueError("Contact card URI must not have leading or trailing whitespace")
    match = _CONTACT_CARD_URI_RE.fullmatch(uri)
    if match is None:
        raise ValueError(
            "Invalid contact card URI; expected campfire://contact/<handle>?fp=<96-hex>&intro=<token>"
        )
    raw_handle, raw_query = match.group(1), match.group(2)
    norm_handle = _norm_contact_handle(raw_handle)
    params: dict[str, str] = {}
    for segment in raw_query.split("&"):
        if not segment or "=" not in segment:
            raise ValueError("Invalid query parameter in contact card URI")
        key, sep, val = segment.partition("=")
        if "=" in val or not sep:
            raise ValueError("Invalid query parameter syntax in contact card URI")
        if key not in ("fp", "intro"):
            raise ValueError(f"Unexpected query parameter in contact card URI: {key!r}")
        if key in params:
            raise ValueError(f"Duplicate query parameter in contact card URI: {key!r}")
        params[key] = val
    if set(params.keys()) != {"fp", "intro"}:
        raise ValueError("Contact card URI must include both 'fp' and 'intro' query parameters")
    norm_fp = _norm_table_sha384(params["fp"], "fp")
    norm_intro = _validate_contact_intro_token(params["intro"])
    return ParsedContactCardUri(handle=norm_handle, fp_sha384=norm_fp, intro_token=norm_intro)


# ---------------------------------------------------------------------------
# Phase 15: Immortal Communities, Migration Certs, Quorum Updates & Rep Log
# ---------------------------------------------------------------------------

_MIGRATION_CERT_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "community_id",
        "issued_at",
        "monotonic_seq",
        "new_api_base_url",
        "new_domain",
        "new_server_sig_fp",
        "new_server_sig_pub",
        "old_domain",
        "reason",
        "threshold",
    }
)
_QUORUM_UPDATE_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "community_id",
        "issued_at",
        "new_stewards",
        "new_threshold",
        "quorum_seq",
    }
)
_HEX_SHA384_ANY_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{96}$")
_MAX_MIGRATION_REASON_LEN: Final[int] = 256
_MAX_STEWARD_LABEL_LEN: Final[int] = 120


def _validate_issued_at_p15(value: Any) -> int | str:
    if _is_strict_int_p15(value):
        if value <= 0:
            raise CampfireCryptoError("issued_at must be a positive integer")
        return value
    if isinstance(value, str):
        if not value or value != value.strip():
            raise CampfireCryptoError(
                "issued_at ISO-8601 string must be non-empty without surrounding whitespace"
            )
        _card_parse_utc_iso(value, field_name="issued_at")
        return value
    raise CampfireCryptoError(
        f"issued_at must be a positive integer or valid UTC ISO-8601 string, got {value!r}"
    )


def canonical_json_utf8(obj: Any) -> bytes:
    """Serialize ``obj`` to canonical compact UTF-8 JSON with sorted keys (Phase 15)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _is_strict_int_p15(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _norm_steward_fp(entry: bytes | bytearray | str | Mapping[str, Any]) -> str:
    if isinstance(entry, (bytes, bytearray)):
        raw = bytes(entry)
        if len(raw) != HYBRID_SIG_PUB_LEN:
            raise CampfireCryptoError(
                f"Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {len(raw)}"
            )
        return hashlib.sha384(raw).hexdigest()
    if isinstance(entry, Mapping):
        fp_raw = entry.get("steward_sig_fp")
        pub_raw = entry.get("steward_sig_pub")
        computed_fp: str | None = None
        if pub_raw is not None:
            pub_bytes = (
                bytes(pub_raw)
                if isinstance(pub_raw, (bytes, bytearray))
                else b64_decode(str(pub_raw))
            )
            if len(pub_bytes) != HYBRID_SIG_PUB_LEN:
                raise CampfireCryptoError(
                    f"Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub_bytes)}"
                )
            computed_fp = hashlib.sha384(pub_bytes).hexdigest()
        if fp_raw is not None:
            if not isinstance(fp_raw, str) or not _HEX_SHA384_ANY_RE.fullmatch(fp_raw):
                raise CampfireCryptoError(f"Invalid steward_sig_fp: {fp_raw!r}")
            norm_fp = fp_raw.lower()
            if computed_fp is not None and norm_fp != computed_fp:
                raise CampfireCryptoError("steward_sig_fp does not match steward_sig_pub")
            return norm_fp
        if computed_fp is not None:
            return computed_fp
        raise CampfireCryptoError("Steward entry missing steward_sig_fp / steward_sig_pub")
    if isinstance(entry, str):
        if _HEX_SHA384_ANY_RE.fullmatch(entry):
            return entry.lower()
        try:
            raw = b64_decode(entry)
        except Exception as exc:
            raise CampfireCryptoError(
                f"Steward entry must be 96-hex SHA-384 fingerprint or base64 pubkey: {exc}"
            ) from exc
        if len(raw) != HYBRID_SIG_PUB_LEN:
            raise CampfireCryptoError(
                f"Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {len(raw)}"
            )
        return hashlib.sha384(raw).hexdigest()
    raise CampfireCryptoError(f"Unsupported steward entry type: {type(entry).__name__}")


def _decode_steward_pubkey_map(
    stewards: Mapping[str, bytes | bytearray | str]
    | Sequence[Mapping[str, Any] | bytes | bytearray],
) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if isinstance(stewards, Mapping):
        for raw_fp, raw_pub in stewards.items():
            if not isinstance(raw_fp, str) or not _HEX_SHA384_ANY_RE.fullmatch(raw_fp):
                raise CampfireCryptoError(f"Invalid steward fingerprint key: {raw_fp!r}")
            fp = raw_fp.lower()
            if fp in out:
                raise CampfireCryptoError(f"Duplicate steward fingerprint: {fp}")
            pub = (
                bytes(raw_pub)
                if isinstance(raw_pub, (bytes, bytearray))
                else b64_decode(str(raw_pub))
            )
            if len(pub) != HYBRID_SIG_PUB_LEN:
                raise CampfireCryptoError(
                    f"Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub)}"
                )
            actual_fp = hashlib.sha384(pub).hexdigest()
            if actual_fp != fp:
                raise CampfireCryptoError(
                    f"Steward fingerprint mismatch for {fp}: pub hashes to {actual_fp}"
                )
            out[fp] = pub
        return out
    for item in stewards:
        if isinstance(item, (bytes, bytearray)):
            pub = bytes(item)
            if len(pub) != HYBRID_SIG_PUB_LEN:
                raise CampfireCryptoError(
                    f"Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub)}"
                )
            fp = hashlib.sha384(pub).hexdigest()
        elif isinstance(item, Mapping):
            raw_pub = item.get("steward_sig_pub")
            if raw_pub is None:
                raise CampfireCryptoError("Steward object missing steward_sig_pub")
            pub = (
                bytes(raw_pub)
                if isinstance(raw_pub, (bytes, bytearray))
                else b64_decode(str(raw_pub))
            )
            if len(pub) != HYBRID_SIG_PUB_LEN:
                raise CampfireCryptoError(
                    f"Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub)}"
                )
            actual_fp = hashlib.sha384(pub).hexdigest()
            raw_fp = item.get("steward_sig_fp")
            if raw_fp is not None:
                if not isinstance(raw_fp, str) or not _HEX_SHA384_ANY_RE.fullmatch(raw_fp):
                    raise CampfireCryptoError(f"Invalid steward_sig_fp: {raw_fp!r}")
                if raw_fp.lower() != actual_fp:
                    raise CampfireCryptoError("steward_sig_fp does not match steward_sig_pub")
            fp = actual_fp
        else:
            raise CampfireCryptoError(
                f"Active steward entry must be bytes or mapping, got {type(item).__name__}"
            )
        if fp in out:
            raise CampfireCryptoError(f"Duplicate steward fingerprint: {fp}")
        out[fp] = pub
    return out


def _validate_migration_domain(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or value != value.lower()
        or not _CARD_DOMAIN_RE.fullmatch(value)
    ):
        raise CampfireCryptoError(f"Invalid lowercase domain for {field_name}: {value!r}")
    return value


def _validate_migration_api_base_url(
    value: Any,
    *,
    allow_loopback_http: bool = False,
    allowlist_http_hosts: Sequence[str] = (),
) -> str:
    if not isinstance(value, str) or not value:
        raise CampfireCryptoError("new_api_base_url must be a non-empty string")
    if value != value.strip() or _card_has_control_or_ws(value):
        raise CampfireCryptoError(
            "new_api_base_url must not contain leading/trailing whitespace or control chars"
        )
    if "?" in value or "#" in value:
        raise CampfireCryptoError("new_api_base_url must not contain query or fragment")
    parsed = urlsplit(value)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CampfireCryptoError("new_api_base_url must not contain userinfo")
    if not parsed.hostname:
        raise CampfireCryptoError("new_api_base_url must include a hostname")
    host = _card_normalize_host(parsed.hostname)
    scheme = parsed.scheme.lower()
    allowed_http = {h.strip().lower().rstrip(".") for h in allowlist_http_hosts if h.strip()}
    if scheme == "https":
        pass
    elif scheme == "http":
        if not (
            (allow_loopback_http and host in _CARD_LOOPBACK_HOSTS) or host in allowed_http
        ):
            raise CampfireCryptoError(
                f"new_api_base_url must use https:// (got http:// for host {host!r})"
            )
    else:
        raise CampfireCryptoError(
            f"new_api_base_url scheme must be https (got {parsed.scheme!r})"
        )
    return value


def compute_community_id(
    threshold: int,
    steward_sig_pubs_or_fps: Sequence[bytes | bytearray | str | Mapping[str, Any]],
) -> str:
    """Compute the deterministic 96-hex SHA-384 ``community_id`` for a Steward quorum."""
    if not _is_strict_int_p15(threshold):
        raise CampfireCryptoError("threshold must be an integer")
    count = len(steward_sig_pubs_or_fps)
    if not (1 <= threshold <= count <= MAX_COMMUNITY_STEWARDS):
        raise CampfireCryptoError(
            f"Must satisfy 1 <= threshold <= len(stewards) <= {MAX_COMMUNITY_STEWARDS}, "
            f"got threshold={threshold}, count={count}"
        )
    fps: list[str] = []
    seen: set[str] = set()
    for entry in steward_sig_pubs_or_fps:
        fp = _norm_steward_fp(entry)
        if fp in seen:
            raise CampfireCryptoError(f"Duplicate steward fingerprint: {fp}")
        seen.add(fp)
        fps.append(fp)
    sorted_fps = sorted(fps)
    digest = hashlib.sha384(
        COMMUNITY_ROOT_DOMAIN
        + canonical_json_utf8({"steward_fingerprints": sorted_fps, "threshold": threshold})
    ).hexdigest()
    return digest


def build_migration_cert_payload(
    *,
    community_id: str,
    old_domain: str,
    new_domain: str,
    new_api_base_url: str,
    new_server_sig_pub: bytes | bytearray | str,
    new_server_sig_fp: str | None = None,
    monotonic_seq: int,
    threshold: int,
    issued_at: int | str,
    reason: str = "",
    allow_loopback_http: bool = False,
    allowlist_http_hosts: Sequence[str] = (),
) -> dict[str, Any]:
    """Build the exact canonical payload dict for a ``DomainMigrationCertificate``."""
    if not isinstance(community_id, str) or not _HEX_SHA384_LOWER_RE.fullmatch(community_id):
        raise CampfireCryptoError("community_id must be a lowercase 96-hex SHA-384 digest")
    old_dom = _validate_migration_domain(old_domain, "old_domain")
    new_dom = _validate_migration_domain(new_domain, "new_domain")
    api_url = _validate_migration_api_base_url(
        new_api_base_url,
        allow_loopback_http=allow_loopback_http,
        allowlist_http_hosts=allowlist_http_hosts,
    )
    pub_bytes = (
        bytes(new_server_sig_pub)
        if isinstance(new_server_sig_pub, (bytes, bytearray))
        else b64_decode(str(new_server_sig_pub))
    )
    if len(pub_bytes) != HYBRID_SIG_PUB_LEN:
        raise CampfireCryptoError(
            f"new_server_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub_bytes)}"
        )
    computed_fp = hashlib.sha384(pub_bytes).hexdigest()
    if new_server_sig_fp is not None:
        if not isinstance(new_server_sig_fp, str) or not _HEX_SHA384_LOWER_RE.fullmatch(
            new_server_sig_fp
        ):
            raise CampfireCryptoError("new_server_sig_fp must be lowercase 96-hex SHA-384")
        if new_server_sig_fp != computed_fp:
            raise CampfireCryptoError("new_server_sig_fp does not match new_server_sig_pub")
    if not _is_strict_int_p15(monotonic_seq) or monotonic_seq < 1:
        raise CampfireCryptoError("monotonic_seq must be an integer >= 1")
    if not _is_strict_int_p15(threshold) or not (1 <= threshold <= MAX_COMMUNITY_STEWARDS):
        raise CampfireCryptoError(f"threshold must be an integer in [1, {MAX_COMMUNITY_STEWARDS}]")
    issued_at_val = _validate_issued_at_p15(issued_at)
    if not isinstance(reason, str) or len(reason) > _MAX_MIGRATION_REASON_LEN:
        raise CampfireCryptoError(
            f"reason must be a string with length <= {_MAX_MIGRATION_REASON_LEN}"
        )
    return {
        "community_id": community_id,
        "issued_at": issued_at_val,
        "monotonic_seq": monotonic_seq,
        "new_api_base_url": api_url,
        "new_domain": new_dom,
        "new_server_sig_fp": computed_fp,
        "new_server_sig_pub": b64_encode(pub_bytes),
        "old_domain": old_dom,
        "reason": reason,
        "threshold": threshold,
    }


def _extract_migration_payload(cert_or_payload: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(cert_or_payload, Mapping):
        raise CampfireCryptoError("Migration certificate payload must be a mapping")
    keys = set(cert_or_payload.keys())
    if keys == _MIGRATION_CERT_PAYLOAD_KEYS:
        return dict(cert_or_payload)
    if keys == (_MIGRATION_CERT_PAYLOAD_KEYS | {"quorum_sigs"}):
        return {k: cert_or_payload[k] for k in _MIGRATION_CERT_PAYLOAD_KEYS}
    missing = sorted(_MIGRATION_CERT_PAYLOAD_KEYS - keys)
    extra = sorted(keys - (_MIGRATION_CERT_PAYLOAD_KEYS | {"quorum_sigs"}))
    raise CampfireCryptoError(
        f"Invalid migration cert payload keys (missing={missing}, extra={extra})"
    )


def sign_migration_cert(
    payload: Mapping[str, Any],
    steward_sig_priv: bytes,
) -> dict[str, str]:
    """Sign a ``DomainMigrationCertificate`` payload with one Steward hybrid private key."""
    clean_payload = _extract_migration_payload(payload)
    pub = sig_public_from_private(steward_sig_priv)
    fp = hashlib.sha384(pub).hexdigest()
    sig = sig_sign(
        steward_sig_priv,
        canonical_json_utf8(clean_payload),
        domain_prefix=COMMUNITY_MIGRATION_SIG_DOMAIN,
    )
    return {"steward_fp": fp, "signature": b64_encode(sig)}


def _verify_quorum_sigs(
    *,
    domain_prefix: bytes,
    message: bytes,
    quorum_sigs: Any,
    steward_pub_map: dict[str, bytes],
    required_threshold: int,
    label: str,
) -> list[str]:
    if not isinstance(quorum_sigs, list) or not quorum_sigs:
        raise CampfireCryptoError(f"{label} quorum_sigs must be a non-empty list")
    if len(quorum_sigs) > MAX_COMMUNITY_STEWARDS:
        raise CampfireCryptoError(
            f"{label} quorum_sigs exceeds max stewards ({MAX_COMMUNITY_STEWARDS})"
        )
    seen_fps: set[str] = set()
    valid_fps: list[str] = []
    for item in quorum_sigs:
        if not isinstance(item, Mapping):
            raise CampfireCryptoError(f"{label} quorum_sigs entries must be objects")
        if set(item.keys()) != {"steward_fp", "signature"}:
            raise CampfireCryptoError(
                f"{label} quorum_sigs entry must have exact keys steward_fp and signature"
            )
        fp = item["steward_fp"]
        sig_b64 = item["signature"]
        if not isinstance(fp, str) or not _HEX_SHA384_LOWER_RE.fullmatch(fp):
            raise CampfireCryptoError(f"{label} invalid steward_fp: {fp!r}")
        if fp in seen_fps:
            raise CampfireCryptoError(f"{label} duplicate steward_fp in quorum_sigs: {fp}")
        seen_fps.add(fp)
        if fp not in steward_pub_map:
            raise CampfireCryptoError(f"{label} unknown steward_fp in quorum_sigs: {fp}")
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            raise CampfireCryptoError(f"{label} missing signature for steward {fp}")
        try:
            sig_bytes = b64_decode(sig_b64)
        except Exception as exc:
            raise CampfireCryptoError(
                f"{label} invalid base64 signature for steward {fp}"
            ) from exc
        if len(sig_bytes) != HYBRID_SIG_LEN:
            raise CampfireCryptoError(
                f"{label} signature for {fp} must be {HYBRID_SIG_LEN} bytes, got {len(sig_bytes)}"
            )
        if not sig_verify(
            steward_pub_map[fp],
            message,
            sig_bytes,
            domain_prefix=domain_prefix,
        ):
            raise CampfireCryptoError(
                f"{label} invalid Hybrid Ed25519+ML-DSA-65 signature from steward {fp}"
            )
        valid_fps.append(fp)
    if len(valid_fps) < required_threshold:
        raise CampfireCryptoError(
            f"{label} insufficient quorum signatures: got {len(valid_fps)}, "
            f"need {required_threshold}"
        )
    return sorted(valid_fps)


def verify_migration_cert(
    cert: Mapping[str, Any],
    active_stewards: Mapping[str, bytes | bytearray | str]
    | Sequence[Mapping[str, Any] | bytes | bytearray],
    *,
    expected_threshold: int | None = None,
    prev_seq: int | None = None,
    expected_community_id: str | None = None,
    expected_old_domain: str | None = None,
    allow_loopback_http: bool = False,
    allowlist_http_hosts: Sequence[str] = (),
) -> dict[str, Any]:
    """Strictly verify a ``DomainMigrationCertificate`` against an active Steward quorum."""
    if not isinstance(cert, Mapping):
        raise CampfireCryptoError("Migration certificate must be a mapping")
    if set(cert.keys()) != (_MIGRATION_CERT_PAYLOAD_KEYS | {"quorum_sigs"}):
        missing = sorted((_MIGRATION_CERT_PAYLOAD_KEYS | {"quorum_sigs"}) - set(cert.keys()))
        extra = sorted(set(cert.keys()) - (_MIGRATION_CERT_PAYLOAD_KEYS | {"quorum_sigs"}))
        raise CampfireCryptoError(
            f"Invalid migration cert keys (missing={missing}, extra={extra})"
        )
    steward_map = _decode_steward_pubkey_map(active_stewards)
    threshold = cert["threshold"]
    if not _is_strict_int_p15(threshold):
        raise CampfireCryptoError("threshold must be an integer")
    if expected_threshold is not None and threshold != expected_threshold:
        raise CampfireCryptoError(
            f"Migration cert threshold mismatch: got {threshold}, expected {expected_threshold}"
        )
    computed_cid = compute_community_id(threshold, list(steward_map.keys()))
    if cert["community_id"] != computed_cid:
        raise CampfireCryptoError(
            f"Migration cert community_id mismatch: got {cert['community_id']!r}, "
            f"expected {computed_cid!r}"
        )
    if expected_community_id is not None and cert["community_id"] != expected_community_id.lower():
        raise CampfireCryptoError("Migration cert community_id does not match expected root")

    payload = build_migration_cert_payload(
        community_id=cert["community_id"],
        old_domain=cert["old_domain"],
        new_domain=cert["new_domain"],
        new_api_base_url=cert["new_api_base_url"],
        new_server_sig_pub=cert["new_server_sig_pub"],
        new_server_sig_fp=cert["new_server_sig_fp"],
        monotonic_seq=cert["monotonic_seq"],
        threshold=threshold,
        issued_at=cert["issued_at"],
        reason=cert["reason"],
        allow_loopback_http=allow_loopback_http,
        allowlist_http_hosts=allowlist_http_hosts,
    )
    if expected_old_domain is not None and payload["old_domain"] != expected_old_domain.lower():
        raise CampfireCryptoError(
            f"Migration cert old_domain mismatch: got {payload['old_domain']!r}, "
            f"expected {expected_old_domain.lower()!r}"
        )
    if prev_seq is not None:
        if not _is_strict_int_p15(prev_seq) or prev_seq < 0:
            raise CampfireCryptoError("prev_seq must be an integer >= 0")
        if payload["monotonic_seq"] <= prev_seq:
            raise CampfireCryptoError(
                f"Migration cert monotonic_seq must be > {prev_seq}, "
                f"got {payload['monotonic_seq']}"
            )
    valid_signers = _verify_quorum_sigs(
        domain_prefix=COMMUNITY_MIGRATION_SIG_DOMAIN,
        message=canonical_json_utf8(payload),
        quorum_sigs=cert["quorum_sigs"],
        steward_pub_map=steward_map,
        required_threshold=threshold,
        label="Migration cert",
    )
    return {
        "valid": True,
        "community_id": payload["community_id"],
        "old_domain": payload["old_domain"],
        "new_domain": payload["new_domain"],
        "new_api_base_url": payload["new_api_base_url"],
        "new_server_sig_fp": payload["new_server_sig_fp"],
        "monotonic_seq": payload["monotonic_seq"],
        "threshold": threshold,
        "issued_at": payload["issued_at"],
        "reason": payload["reason"],
        "valid_signers": valid_signers,
    }


def build_quorum_update_payload(
    *,
    community_id: str,
    quorum_seq: int,
    new_threshold: int,
    new_stewards: Sequence[Mapping[str, Any]],
    issued_at: int | str,
) -> dict[str, Any]:
    """Build the canonical payload dict for a Steward quorum rotation update."""
    if not isinstance(community_id, str) or not _HEX_SHA384_LOWER_RE.fullmatch(community_id):
        raise CampfireCryptoError("community_id must be a lowercase 96-hex SHA-384 digest")
    if not _is_strict_int_p15(quorum_seq) or quorum_seq < 1:
        raise CampfireCryptoError("quorum_seq must be an integer >= 1")
    issued_at_val = _validate_issued_at_p15(issued_at)
    if not _is_strict_int_p15(new_threshold):
        raise CampfireCryptoError("new_threshold must be an integer")
    if not isinstance(new_stewards, Sequence) or isinstance(new_stewards, (str, bytes)):
        raise CampfireCryptoError("new_stewards must be a list of steward objects")
    if not (1 <= new_threshold <= len(new_stewards) <= MAX_COMMUNITY_STEWARDS):
        raise CampfireCryptoError(
            f"Must satisfy 1 <= new_threshold <= len(new_stewards) <= {MAX_COMMUNITY_STEWARDS}"
        )
    normalized: list[dict[str, str]] = []
    seen_fps: set[str] = set()
    for item in new_stewards:
        if not isinstance(item, Mapping):
            raise CampfireCryptoError("Each entry in new_stewards must be a mapping")
        label = item.get("label", "")
        if not isinstance(label, str) or len(label) > _MAX_STEWARD_LABEL_LEN:
            raise CampfireCryptoError(
                f"steward label must be a string with length <= {_MAX_STEWARD_LABEL_LEN}"
            )
        raw_pub = item.get("steward_sig_pub")
        if raw_pub is None:
            raise CampfireCryptoError("new_stewards entry missing steward_sig_pub")
        pub_bytes = (
            bytes(raw_pub)
            if isinstance(raw_pub, (bytes, bytearray))
            else b64_decode(str(raw_pub))
        )
        if len(pub_bytes) != HYBRID_SIG_PUB_LEN:
            raise CampfireCryptoError(
                f"steward_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub_bytes)}"
            )
        computed_fp = hashlib.sha384(pub_bytes).hexdigest()
        raw_fp = item.get("steward_sig_fp")
        if raw_fp is not None:
            if not isinstance(raw_fp, str) or not _HEX_SHA384_ANY_RE.fullmatch(raw_fp):
                raise CampfireCryptoError(f"Invalid steward_sig_fp: {raw_fp!r}")
            if raw_fp.lower() != computed_fp:
                raise CampfireCryptoError("steward_sig_fp does not match steward_sig_pub")
        if computed_fp in seen_fps:
            raise CampfireCryptoError(f"Duplicate steward_sig_fp in new_stewards: {computed_fp}")
        seen_fps.add(computed_fp)
        normalized.append(
            {
                "label": label,
                "steward_sig_fp": computed_fp,
                "steward_sig_pub": b64_encode(pub_bytes),
            }
        )
    normalized.sort(key=lambda entry: entry["steward_sig_fp"])
    return {
        "community_id": community_id,
        "issued_at": issued_at_val,
        "new_stewards": normalized,
        "new_threshold": new_threshold,
        "quorum_seq": quorum_seq,
    }


def _extract_quorum_update_payload(update_or_payload: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(update_or_payload, Mapping):
        raise CampfireCryptoError("Quorum update payload must be a mapping")
    keys = set(update_or_payload.keys())
    if keys == _QUORUM_UPDATE_PAYLOAD_KEYS:
        return dict(update_or_payload)
    if keys == (_QUORUM_UPDATE_PAYLOAD_KEYS | {"quorum_sigs"}):
        return {k: update_or_payload[k] for k in _QUORUM_UPDATE_PAYLOAD_KEYS}
    missing = sorted(_QUORUM_UPDATE_PAYLOAD_KEYS - keys)
    extra = sorted(keys - (_QUORUM_UPDATE_PAYLOAD_KEYS | {"quorum_sigs"}))
    raise CampfireCryptoError(
        f"Invalid quorum update payload keys (missing={missing}, extra={extra})"
    )


def sign_quorum_update(
    payload: Mapping[str, Any],
    steward_sig_priv: bytes,
) -> dict[str, str]:
    """Sign a Steward quorum update payload with one current Steward hybrid private key."""
    clean_payload = _extract_quorum_update_payload(payload)
    pub = sig_public_from_private(steward_sig_priv)
    fp = hashlib.sha384(pub).hexdigest()
    sig = sig_sign(
        steward_sig_priv,
        canonical_json_utf8(clean_payload),
        domain_prefix=COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
    )
    return {"steward_fp": fp, "signature": b64_encode(sig)}


def verify_quorum_update(
    update: Mapping[str, Any],
    current_stewards: Mapping[str, bytes | bytearray | str]
    | Sequence[Mapping[str, Any] | bytes | bytearray],
    old_threshold: int,
    *,
    prev_quorum_seq: int | None = None,
    expected_community_id: str | None = None,
) -> dict[str, Any]:
    """Strictly verify a Steward quorum update against the current Steward quorum."""
    if not isinstance(update, Mapping):
        raise CampfireCryptoError("Quorum update must be a mapping")
    if set(update.keys()) != (_QUORUM_UPDATE_PAYLOAD_KEYS | {"quorum_sigs"}):
        missing = sorted((_QUORUM_UPDATE_PAYLOAD_KEYS | {"quorum_sigs"}) - set(update.keys()))
        extra = sorted(set(update.keys()) - (_QUORUM_UPDATE_PAYLOAD_KEYS | {"quorum_sigs"}))
        raise CampfireCryptoError(
            f"Invalid quorum update keys (missing={missing}, extra={extra})"
        )
    steward_map = _decode_steward_pubkey_map(current_stewards)
    computed_cid = compute_community_id(old_threshold, list(steward_map.keys()))
    if update["community_id"] != computed_cid:
        raise CampfireCryptoError("Quorum update community_id mismatch")
    if (
        expected_community_id is not None
        and update["community_id"] != expected_community_id.lower()
    ):
        raise CampfireCryptoError("Quorum update community_id does not match expected root")
    raw_new_stewards = update["new_stewards"]
    if not isinstance(raw_new_stewards, list):
        raise CampfireCryptoError("new_stewards must be a list")
    for item in raw_new_stewards:
        if not isinstance(item, Mapping) or set(item.keys()) != {
            "label",
            "steward_sig_fp",
            "steward_sig_pub",
        }:
            raise CampfireCryptoError(
                "Each new_stewards entry must have exact keys "
                "label, steward_sig_fp, steward_sig_pub"
            )
        if not _HEX_SHA384_LOWER_RE.fullmatch(str(item["steward_sig_fp"])):
            raise CampfireCryptoError("new_stewards steward_sig_fp must be lowercase 96-hex")
    fps_order = [str(item["steward_sig_fp"]) for item in raw_new_stewards]
    if fps_order != sorted(fps_order):
        raise CampfireCryptoError("new_stewards must be sorted ascending by steward_sig_fp")
    payload = build_quorum_update_payload(
        community_id=update["community_id"],
        quorum_seq=update["quorum_seq"],
        new_threshold=update["new_threshold"],
        new_stewards=raw_new_stewards,
        issued_at=update["issued_at"],
    )
    if prev_quorum_seq is not None:
        if not _is_strict_int_p15(prev_quorum_seq) or prev_quorum_seq < 0:
            raise CampfireCryptoError("prev_quorum_seq must be an integer >= 0")
        if payload["quorum_seq"] <= prev_quorum_seq:
            raise CampfireCryptoError(
                f"quorum_seq must be > {prev_quorum_seq}, got {payload['quorum_seq']}"
            )
    valid_signers = _verify_quorum_sigs(
        domain_prefix=COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
        message=canonical_json_utf8(payload),
        quorum_sigs=update["quorum_sigs"],
        steward_pub_map=steward_map,
        required_threshold=old_threshold,
        label="Quorum update",
    )
    return {
        "valid": True,
        "community_id": payload["community_id"],
        "quorum_seq": payload["quorum_seq"],
        "new_threshold": payload["new_threshold"],
        "new_stewards": payload["new_stewards"],
        "issued_at": payload["issued_at"],
        "valid_signers": valid_signers,
    }


def compute_replication_entry_hash(
    prev_entry_hash: str,
    seq: int,
    entry_type: str,
    entity_id: str,
    payload_json: Any,
) -> str:
    """Compute the 96-hex SHA-384 hash-chain digest for a replication log entry."""
    if not isinstance(prev_entry_hash, str) or not _HEX_SHA384_LOWER_RE.fullmatch(prev_entry_hash):
        raise CampfireCryptoError("prev_entry_hash must be a lowercase 96-hex SHA-384 string")
    if not _is_strict_int_p15(seq) or seq < 1:
        raise CampfireCryptoError("seq must be an integer >= 1")
    if not isinstance(entry_type, str) or entry_type not in ALLOWED_REPLICATION_ENTRY_TYPES:
        raise CampfireCryptoError(
            f"Unsupported replication entry_type {entry_type!r}; "
            f"allowed={sorted(ALLOWED_REPLICATION_ENTRY_TYPES)}"
        )
    if not isinstance(entity_id, str) or not entity_id:
        raise CampfireCryptoError("entity_id must be a non-empty string")
    if "|" in entity_id:
        raise CampfireCryptoError("entity_id must not contain '|'")
    prefix = f"{prev_entry_hash}|{seq}|{entry_type}|{entity_id}|".encode()
    return hashlib.sha384(prefix + canonical_json_utf8(payload_json)).hexdigest()


def sign_replication_entry(entry_hash: str, server_sig_priv: bytes) -> str:
    """Sign a 96-hex replication log ``entry_hash`` with the server hybrid identity key."""
    if not isinstance(entry_hash, str) or not _HEX_SHA384_LOWER_RE.fullmatch(entry_hash):
        raise CampfireCryptoError("entry_hash must be a lowercase 96-hex SHA-384 string")
    return b64_encode(
        sig_sign(
            server_sig_priv,
            entry_hash.encode("ascii"),
            domain_prefix=REPLICATION_LOG_SIG_DOMAIN,
        )
    )


def verify_replication_log_chain(
    entries: Sequence[Mapping[str, Any]],
    server_sig_pub: bytes | bytearray | str,
    *,
    expected_prev_hash: str = REPLICATION_LOG_GENESIS_PREV_HASH,
    expected_start_seq: int | None = None,
) -> dict[str, Any]:
    """Verify hash chaining and Hybrid server signatures for a sequence of replication entries."""
    if not isinstance(expected_prev_hash, str) or not _HEX_SHA384_LOWER_RE.fullmatch(
        expected_prev_hash
    ):
        raise CampfireCryptoError("expected_prev_hash must be lowercase 96-hex SHA-384")
    pub_bytes = (
        bytes(server_sig_pub)
        if isinstance(server_sig_pub, (bytes, bytearray))
        else b64_decode(str(server_sig_pub))
    )
    if len(pub_bytes) != HYBRID_SIG_PUB_LEN:
        raise CampfireCryptoError(
            f"server_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(pub_bytes)}"
        )
    if not entries:
        return {"valid": True, "count": 0, "last_seq": None, "last_entry_hash": expected_prev_hash}

    prev_hash = expected_prev_hash
    expected_seq: int | None = expected_start_seq
    if expected_seq is None and expected_prev_hash == REPLICATION_LOG_GENESIS_PREV_HASH:
        expected_seq = 1

    last_seq: int = 0
    for idx, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise CampfireCryptoError(f"Replication entry at index {idx} must be a mapping")
        seq = entry.get("seq")
        if not _is_strict_int_p15(seq) or seq < 1:
            raise CampfireCryptoError(f"Replication entry {idx} has invalid seq: {seq!r}")
        if expected_seq is not None and seq != expected_seq:
            raise CampfireCryptoError(
                f"Replication entry {idx} seq discontinuity: got {seq}, expected {expected_seq}"
            )
        entry_prev = entry.get("prev_entry_hash")
        if entry_prev != prev_hash:
            raise CampfireCryptoError(
                f"Replication entry seq={seq} prev_entry_hash mismatch: "
                f"got {entry_prev!r}, expected {prev_hash!r}"
            )
        entry_type = entry.get("entry_type")
        entity_id = entry.get("entity_id")
        if "payload_json" not in entry:
            raise CampfireCryptoError(f"Replication entry seq={seq} missing payload_json")
        payload_json = entry["payload_json"]
        entry_hash = entry.get("entry_hash")
        sig_b64 = entry.get("server_sig")
        recomputed = compute_replication_entry_hash(
            entry_prev, seq, str(entry_type), str(entity_id), payload_json
        )
        if not isinstance(entry_hash, str) or entry_hash != recomputed:
            raise CampfireCryptoError(
                f"Replication entry seq={seq} entry_hash mismatch: "
                f"got {entry_hash!r}, expected {recomputed!r}"
            )
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            raise CampfireCryptoError(f"Replication entry seq={seq} missing server_sig")
        try:
            sig_bytes = b64_decode(sig_b64)
        except Exception as exc:
            raise CampfireCryptoError(
                f"Replication entry seq={seq} has invalid base64 server_sig"
            ) from exc
        if len(sig_bytes) != HYBRID_SIG_LEN:
            raise CampfireCryptoError(
                f"Replication entry seq={seq} server_sig must be {HYBRID_SIG_LEN} bytes"
            )
        if not sig_verify(
            pub_bytes,
            entry_hash.encode("ascii"),
            sig_bytes,
            domain_prefix=REPLICATION_LOG_SIG_DOMAIN,
        ):
            raise CampfireCryptoError(
                f"Replication entry seq={seq} failed Hybrid Ed25519+ML-DSA-65 signature check"
            )
        prev_hash = entry_hash
        expected_seq = seq + 1
        last_seq = seq

    return {
        "valid": True,
        "count": len(entries),
        "last_seq": last_seq,
        "last_entry_hash": prev_hash,
    }
