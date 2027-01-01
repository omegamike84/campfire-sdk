"""Phase 14.5 Post-Quantum Ratchets for Campfire (PQ-Megolm, PQXDH, SPQR Double Ratchet).

Implements the locked Phase 14.5 normative specification matching
``vectors/pqc_ratchet_v1_vectors.json`` byte-for-byte:

- ``SenderChainRatchet`` (PQ-Megolm): per-sender symmetric ``HKDF-SHA384`` hash
  ratchet inside a channel ``CEK`` epoch with bounded skipped-key cache
  (``MAX_SKIPPED_CHAIN_KEYS = 256``) and immediate ``bytearray`` zeroization.
- ``PqxdhPrekeyManager``: signed ``X25519 + ML-KEM-768`` prekey bundle
  generation (``Ed25519 + ML-DSA-65`` signature under ``PREKEY_SIG_DOMAIN``),
  upload payload serialization, and offline-capable ``PQXDH`` initiate/respond
  with and without one-time prekeys (OPKs).
- ``SpqrDoubleRatchet``: Sparse Post-Quantum Double Ratchet for 1:1 DMs with
  per-message symmetric ``HKDF-SHA384`` chain stepping, turn-by-turn
  ``X25519`` DH ratcheting, automatic sparse ``ML-KEM-768`` PQ ratcheting
  every ``SPQR_KEM_INTERVAL = 16`` turns, and manual ``rekey_pq()``.

Apache-2.0 License.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from campfire_sdk.crypto import (
    AES256GCM_NONCE_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    MLKEM768_CT_LEN,
    MLKEM768_PRIV_LEN,
    MLKEM768_PUB_LEN,
    MLKEM768_SS_LEN,
    X25519_PRIV_LEN,
    X25519_PUB_LEN,
    X25519_SS_LEN,
    DecryptionError,
    aead_decrypt,
    aead_encrypt,
    get_pqc_backend,
    hkdf_sha384,
    sig_sign,
    sig_verify,
)

# ---------------------------------------------------------------------------
# Locked Phase 14.5 Normative Constants
# ---------------------------------------------------------------------------

SENDER_CHAIN_INIT_PREFIX: Final[bytes] = b"campfire-sender-chain-v1|"
MSG_RATCHET_STEP_INFO: Final[bytes] = b"campfire-msg-ratchet-v1"
MSG_RATCHET_AAD_PREFIX: Final[bytes] = b"campfire-msg-ratchet-aad-v1|"
MAX_SKIPPED_CHAIN_KEYS: Final[int] = 256

PREKEY_SIG_DOMAIN: Final[bytes] = b"campfire-prekey-sig-v1|"
PQXDH_SALT: Final[bytes] = b"campfire-pqxdh-v1"

SPQR_DH_RATCHET_INFO: Final[bytes] = b"campfire-dm-dh-ratchet-v1"
SPQR_PQ_RATCHET_INFO: Final[bytes] = b"campfire-dm-pq-ratchet-v1"
SPQR_CHAIN_STEP_INFO: Final[bytes] = b"campfire-dm-chain-v1"
SPQR_KEM_INTERVAL: Final[int] = 16
SPQR_AAD_PREFIX: Final[bytes] = b"campfire-dm-ratchet-aad-v1|"

_ZERO_X25519: Final[bytes] = b"\x00" * X25519_SS_LEN
_KEY_LEN: Final[int] = 32


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class RatchetError(ValueError):
    """Base error for Phase 14.5 ratchet validation, state, or decryption failures."""


class SkippedKeyLimitError(RatchetError):
    """Raised when an out-of-order message exceeds ``MAX_SKIPPED_CHAIN_KEYS``."""


class ReplayOrExpiredKeyError(RatchetError):
    """Raised when attempting to decrypt with an already-consumed/ratcheted key."""


class _SpqrAeadAuthError(RatchetError):
    """Internal signal distinguishing AEAD failures for previous-PQ-key fallback."""


# ---------------------------------------------------------------------------
# Internal Helpers (Zeroization & Validation)
# ---------------------------------------------------------------------------


def _wipe(buf: bytearray | None) -> None:
    """Overwrite a mutable bytearray with zero bytes in place."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def _wipe_mapping(mapping: dict[Any, bytearray]) -> None:
    for buf in mapping.values():
        _wipe(buf)
    mapping.clear()


def _strict_int(value: Any, name: str, *, min_value: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise RatchetError(f"{name} must be an integer >= {min_value}, got {value!r}")
    return value


def _norm_id(value: str | bytes, name: str, *, allow_empty: bool = False) -> str:
    if isinstance(value, bytes):
        text = value.decode("utf-8")
    elif isinstance(value, str):
        text = value
    else:
        raise RatchetError(f"{name} must be str or bytes")
    if "|" in text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise RatchetError(f"{name} must not contain '|' or control characters")
    norm = text.strip().lower()
    if not allow_empty and not norm:
        raise RatchetError(f"{name} must be non-empty")
    return norm


def _require_len(data: bytes | bytearray, expected: int, name: str) -> bytes:
    raw = bytes(data)
    if len(raw) != expected:
        raise RatchetError(f"{name} must be {expected} bytes, got {len(raw)}")
    return raw


def _b64e(data: bytes | bytearray) -> str:
    return base64.b64encode(bytes(data)).decode("ascii")


def _b64d(value: str, expected_len: int | None = None, name: str = "field") -> bytes:
    if not isinstance(value, str):
        raise RatchetError(f"{name} must be a base64 string")
    raw = base64.b64decode(value.encode("ascii"), validate=True)
    if expected_len is not None and len(raw) != expected_len:
        raise RatchetError(f"{name} must decode to {expected_len} bytes, got {len(raw)}")
    return raw


def _x25519_keygen() -> tuple[bytes, bytearray]:
    priv_obj = X25519PrivateKey.generate()
    pub = priv_obj.public_key().public_bytes_raw()
    priv = bytearray(priv_obj.private_bytes_raw())
    return pub, priv


def _x25519_pub_from_priv(priv_bytes: bytes | bytearray) -> bytes:
    priv = _require_len(priv_bytes, X25519_PRIV_LEN, "x25519_priv")
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes_raw()


def _x25519_dh(priv_bytes: bytes | bytearray, peer_pub_bytes: bytes | bytearray) -> bytearray:
    priv = _require_len(priv_bytes, X25519_PRIV_LEN, "x25519_priv")
    peer_pub = _require_len(peer_pub_bytes, X25519_PUB_LEN, "x25519_pub")
    ss = X25519PrivateKey.from_private_bytes(priv).exchange(
        X25519PublicKey.from_public_bytes(peer_pub)
    )
    if ss == _ZERO_X25519:
        raise RatchetError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)")
    return bytearray(ss)


# ---------------------------------------------------------------------------
# Normative Primitive Derivations (Cross-Language Vector Entrypoints)
# ---------------------------------------------------------------------------


def derive_sender_chain_key_0(
    cek: bytes | bytearray,
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
) -> bytes:
    """Derive ``ChainKey_0`` for a sender device inside ``(channel_id, epoch)``."""
    cek_bytes = _require_len(cek, _KEY_LEN, "cek")
    ep = _strict_int(epoch, "epoch", min_value=1)
    ch = _norm_id(channel_id, "channel_id")
    dev = _norm_id(sender_device_id, "sender_device_id")
    info = SENDER_CHAIN_INIT_PREFIX + f"{ch}|{ep}|{dev}".encode()
    return hkdf_sha384(cek_bytes, salt=b"", info=info, length=_KEY_LEN)


def step_sender_chain_key(chain_key: bytes | bytearray) -> tuple[bytes, bytes]:
    """Advance ``chain_key_n`` -> ``(next_chain_key, message_key_n)``."""
    ck = _require_len(chain_key, _KEY_LEN, "chain_key")
    okm = bytearray(hkdf_sha384(ck, salt=b"", info=MSG_RATCHET_STEP_INFO, length=64))
    try:
        next_ck = bytes(okm[:32])
        msg_key = bytes(okm[32:64])
        return next_ck, msg_key
    finally:
        _wipe(okm)


def build_msg_ratchet_aad(
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    chain_index: int,
    reply_to_id: str | bytes | None = None,
) -> bytes:
    """Build canonical Phase 14.5 PQ-Megolm AES-256-GCM AAD."""
    ep = _strict_int(epoch, "epoch", min_value=1)
    idx = _strict_int(chain_index, "chain_index", min_value=0)
    ch = _norm_id(channel_id, "channel_id")
    obj = _norm_id(obj_uuid, "obj_uuid")
    auth = _norm_id(author_id, "author_id")
    dev = _norm_id(sender_device_id, "sender_device_id")
    rep = "" if reply_to_id is None else _norm_id(reply_to_id, "reply_to_id", allow_empty=True)
    body = f"{ch}|{obj}|{auth}|{ep}|{dev}|{idx}|{rep}".encode()
    return MSG_RATCHET_AAD_PREFIX + body


def build_prekey_sig_payload(
    device_id: str | bytes,
    signed_prekey_id: int,
    spk_x25519_pub: bytes | bytearray,
    spk_mlkem_pub: bytes | bytearray,
) -> bytes:
    """Build the canonical payload signed under ``PREKEY_SIG_DOMAIN``."""
    dev = _norm_id(device_id, "device_id")
    spk_id = _strict_int(signed_prekey_id, "signed_prekey_id", min_value=1)
    x_pub = _require_len(spk_x25519_pub, X25519_PUB_LEN, "spk_x25519_pub")
    ml_pub = _require_len(spk_mlkem_pub, MLKEM768_PUB_LEN, "spk_mlkem_pub")
    return f"{dev}|{spk_id}|".encode() + x_pub + ml_pub


def derive_pqxdh_sk(
    dh_ek_spk: bytes | bytearray,
    dh_ik_spk: bytes | bytearray,
    kem_ss_spk: bytes | bytearray,
    dm_id: str | bytes,
    init_device_id: str | bytes,
    resp_device_id: str | bytes,
    *,
    dh_ek_opk: bytes | bytearray | None = None,
    kem_ss_opk: bytes | bytearray | None = None,
) -> bytes:
    """Derive the 32-byte ``PQXDH`` shared secret ``SK``."""
    d1 = _require_len(dh_ek_spk, X25519_SS_LEN, "dh_ek_spk")
    d2 = _require_len(dh_ik_spk, X25519_SS_LEN, "dh_ik_spk")
    k1 = _require_len(kem_ss_spk, MLKEM768_SS_LEN, "kem_ss_spk")
    if d1 == _ZERO_X25519 or d2 == _ZERO_X25519:
        raise RatchetError("Rejected all-zero X25519 shared secret in PQXDH")
    if (dh_ek_opk is None) != (kem_ss_opk is None):
        raise RatchetError("dh_ek_opk and kem_ss_opk must both be provided or both omitted")
    ikm_buf = bytearray(d1 + d2 + k1)
    if dh_ek_opk is not None and kem_ss_opk is not None:
        d3 = _require_len(dh_ek_opk, X25519_SS_LEN, "dh_ek_opk")
        if d3 == _ZERO_X25519:
            _wipe(ikm_buf)
            raise RatchetError("Rejected all-zero X25519 OPK shared secret in PQXDH")
        k2 = _require_len(kem_ss_opk, MLKEM768_SS_LEN, "kem_ss_opk")
        ikm_buf.extend(d3)
        ikm_buf.extend(k2)
    dm = _norm_id(dm_id, "dm_id")
    init_dev = _norm_id(init_device_id, "init_device_id")
    resp_dev = _norm_id(resp_device_id, "resp_device_id")
    info = f"{dm}|{init_dev}|{resp_dev}".encode()
    try:
        return hkdf_sha384(bytes(ikm_buf), salt=PQXDH_SALT, info=info, length=_KEY_LEN)
    finally:
        _wipe(ikm_buf)


def step_spqr_dh_ratchet(
    root_key: bytes | bytearray,
    x25519_dh: bytes | bytearray,
) -> tuple[bytes, bytes]:
    """Mix an X25519 DH secret into the SPQR root key -> ``(next_root_key, new_chain_key)``."""
    rk = _require_len(root_key, _KEY_LEN, "root_key")
    dh = _require_len(x25519_dh, X25519_SS_LEN, "x25519_dh")
    if dh == _ZERO_X25519:
        raise RatchetError("Rejected all-zero X25519 shared secret in SPQR DH ratchet")
    ikm_buf = bytearray(rk + dh)
    try:
        okm = bytearray(hkdf_sha384(bytes(ikm_buf), salt=b"", info=SPQR_DH_RATCHET_INFO, length=64))
        try:
            return bytes(okm[:32]), bytes(okm[32:64])
        finally:
            _wipe(okm)
    finally:
        _wipe(ikm_buf)


def step_spqr_pq_ratchet(
    root_key: bytes | bytearray,
    kem_ss: bytes | bytearray,
) -> tuple[bytes, bytes]:
    """Mix an ML-KEM-768 shared secret into SPQR root key -> ``(next_rk, new_ck)``."""
    rk = _require_len(root_key, _KEY_LEN, "root_key")
    ss = _require_len(kem_ss, MLKEM768_SS_LEN, "kem_ss")
    ikm_buf = bytearray(rk + ss)
    try:
        okm = bytearray(hkdf_sha384(bytes(ikm_buf), salt=b"", info=SPQR_PQ_RATCHET_INFO, length=64))
        try:
            return bytes(okm[:32]), bytes(okm[32:64])
        finally:
            _wipe(okm)
    finally:
        _wipe(ikm_buf)


def step_spqr_chain(chain_key: bytes | bytearray) -> tuple[bytes, bytes]:
    """Advance an SPQR symmetric chain key -> ``(next_chain_key, msg_key)``."""
    ck = _require_len(chain_key, _KEY_LEN, "chain_key")
    okm = bytearray(hkdf_sha384(ck, salt=b"", info=SPQR_CHAIN_STEP_INFO, length=64))
    try:
        return bytes(okm[:32]), bytes(okm[32:64])
    finally:
        _wipe(okm)


# ---------------------------------------------------------------------------
# 1. SenderChainRatchet (PQ-Megolm for Channels & Group DMs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RatchetedMessage:
    """Output of :meth:`SenderChainRatchet.encrypt_next`."""

    channel_id: str
    epoch: int
    sender_device_id: str
    chain_index: int
    nonce: bytes
    ciphertext: bytes
    aad: bytes


class SenderChainRatchet:
    """Per-sender symmetric HKDF-SHA384 ratchet with bounded skipped-key cache."""

    def __init__(
        self,
        chain_key: bytes | bytearray,
        channel_id: str,
        epoch: int,
        sender_device_id: str,
        *,
        next_index: int = 0,
        skipped_keys: Mapping[int, bytes | bytearray] | None = None,
    ) -> None:
        self._chain_key = bytearray(_require_len(chain_key, _KEY_LEN, "chain_key"))
        self.channel_id = _norm_id(channel_id, "channel_id")
        self.epoch = _strict_int(epoch, "epoch", min_value=1)
        self.sender_device_id = _norm_id(sender_device_id, "sender_device_id")
        self.next_index = _strict_int(next_index, "next_index", min_value=0)
        self._skipped_keys: dict[int, bytearray] = {}
        self._wiped = False
        if skipped_keys:
            if len(skipped_keys) > MAX_SKIPPED_CHAIN_KEYS:
                _wipe(self._chain_key)
                raise SkippedKeyLimitError(
                    f"skipped_keys count {len(skipped_keys)} exceeds "
                    f"MAX_SKIPPED_CHAIN_KEYS ({MAX_SKIPPED_CHAIN_KEYS})"
                )
            for idx, key_bytes in skipped_keys.items():
                norm_idx = _strict_int(idx, "skipped_key_index", min_value=0)
                if norm_idx >= self.next_index:
                    self.wipe()
                    raise RatchetError(
                        f"skipped_key index {norm_idx} must be < next_index ({self.next_index})"
                    )
                self._skipped_keys[norm_idx] = bytearray(
                    _require_len(key_bytes, _KEY_LEN, "skipped_message_key")
                )

    @classmethod
    def from_cek(
        cls,
        cek: bytes | bytearray,
        channel_id: str,
        epoch: int,
        sender_device_id: str,
    ) -> SenderChainRatchet:
        """Initialize a sender chain at index ``0`` from the epoch ``CEK``."""
        ck0 = bytearray(derive_sender_chain_key_0(cek, channel_id, epoch, sender_device_id))
        try:
            return cls(ck0, channel_id, epoch, sender_device_id, next_index=0)
        finally:
            _wipe(ck0)

    @classmethod
    def from_chain_key(
        cls,
        chain_key: bytes | bytearray,
        channel_id: str,
        epoch: int,
        sender_device_id: str,
        *,
        next_index: int = 0,
    ) -> SenderChainRatchet:
        """Initialize directly from a live ``ChainKey_n`` at ``next_index``."""
        return cls(chain_key, channel_id, epoch, sender_device_id, next_index=next_index)

    def _ensure_alive(self) -> None:
        if self._wiped:
            raise RatchetError("SenderChainRatchet has been wiped")

    @property
    def skipped_key_count(self) -> int:
        return len(self._skipped_keys)

    def chain_key_snapshot(self) -> bytes:
        """Return an immutable copy of the current live ``ChainKey_n`` (for testing/persistence)."""
        self._ensure_alive()
        return bytes(self._chain_key)

    def encrypt_next(
        self,
        obj_uuid: str | bytes,
        author_id: str | bytes,
        plaintext: bytes,
        *,
        reply_to_id: str | bytes | None = None,
        nonce: bytes | None = None,
    ) -> RatchetedMessage:
        """Advance the sender chain by 1 step, encrypt plaintext, and zeroize consumed keys."""
        self._ensure_alive()
        idx = self.next_index
        aad = build_msg_ratchet_aad(
            self.channel_id,
            obj_uuid,
            author_id,
            self.epoch,
            self.sender_device_id,
            idx,
            reply_to_id,
        )
        msg_nonce = (
            os.urandom(AES256GCM_NONCE_LEN)
            if nonce is None
            else _require_len(nonce, AES256GCM_NONCE_LEN, "nonce")
        )
        okm = bytearray(
            hkdf_sha384(bytes(self._chain_key), salt=b"", info=MSG_RATCHET_STEP_INFO, length=64)
        )
        msg_key = bytearray(okm[32:64])
        try:
            ciphertext = aead_encrypt(bytes(msg_key), msg_nonce, plaintext, aad)
            # Wipe prior chain key and install next chain key.
            _wipe(self._chain_key)
            self._chain_key[:] = okm[:32]
            self.next_index = idx + 1
            return RatchetedMessage(
                channel_id=self.channel_id,
                epoch=self.epoch,
                sender_device_id=self.sender_device_id,
                chain_index=idx,
                nonce=msg_nonce,
                ciphertext=ciphertext,
                aad=aad,
            )
        finally:
            _wipe(msg_key)
            _wipe(okm)

    def decrypt_at(
        self,
        chain_index: int,
        obj_uuid: str | bytes,
        author_id: str | bytes,
        nonce: bytes,
        ciphertext: bytes,
        *,
        reply_to_id: str | bytes | None = None,
    ) -> bytes:
        """Decrypt a message at ``chain_index`` (supports bounded out-of-order delivery)."""
        self._ensure_alive()
        idx = _strict_int(chain_index, "chain_index", min_value=0)
        msg_nonce = _require_len(nonce, AES256GCM_NONCE_LEN, "nonce")
        aad = build_msg_ratchet_aad(
            self.channel_id,
            obj_uuid,
            author_id,
            self.epoch,
            self.sender_device_id,
            idx,
            reply_to_id,
        )

        # Case 1: Already skipped and cached.
        if idx in self._skipped_keys:
            cached = self._skipped_keys[idx]
            try:
                plaintext = aead_decrypt(bytes(cached), msg_nonce, ciphertext, aad)
            except (InvalidTag, DecryptionError) as exc:
                raise RatchetError("AEAD authentication failed for skipped message key") from exc
            # Consume and zeroize only after AEAD verification succeeds.
            popped = self._skipped_keys.pop(idx)
            _wipe(popped)
            return plaintext

        # Case 2: Behind current chain index and not cached -> consumed/forward-secret.
        if idx < self.next_index:
            raise ReplayOrExpiredKeyError(
                f"Chain index {idx} is behind current next_index {self.next_index} and not cached"
            )

        # Case 3: At or ahead of current chain index -> enforce skip window.
        skip_count = idx - self.next_index
        if skip_count > MAX_SKIPPED_CHAIN_KEYS:
            raise SkippedKeyLimitError(
                f"Cannot skip {skip_count} keys (max {MAX_SKIPPED_CHAIN_KEYS})"
            )

        # Derive into temporary state so forged ciphertexts never mutate the live chain.
        temp_ck = bytearray(self._chain_key)
        temp_skipped: dict[int, bytearray] = {}
        target_mk: bytearray | None = None
        try:
            cursor = self.next_index
            while cursor <= idx:
                okm = bytearray(
                    hkdf_sha384(bytes(temp_ck), salt=b"", info=MSG_RATCHET_STEP_INFO, length=64)
                )
                _wipe(temp_ck)
                temp_ck[:] = okm[:32]
                if cursor < idx:
                    temp_skipped[cursor] = bytearray(okm[32:64])
                else:
                    target_mk = bytearray(okm[32:64])
                _wipe(okm)
                cursor += 1

            assert target_mk is not None
            try:
                plaintext = aead_decrypt(bytes(target_mk), msg_nonce, ciphertext, aad)
            except (InvalidTag, DecryptionError) as exc:
                raise RatchetError("AEAD authentication failed for ratcheted message") from exc

            # Commit state transition now that ciphertext authenticated cleanly.
            _wipe(self._chain_key)
            self._chain_key[:] = temp_ck
            self.next_index = idx + 1
            for s_idx, s_key in temp_skipped.items():
                self._skipped_keys[s_idx] = s_key
            temp_skipped.clear()

            # Bound total cached skipped keys (evict & wipe oldest if overflow).
            while len(self._skipped_keys) > MAX_SKIPPED_CHAIN_KEYS:
                oldest = min(self._skipped_keys)
                _wipe(self._skipped_keys.pop(oldest))

            return plaintext
        finally:
            _wipe(target_mk)
            _wipe(temp_ck)
            _wipe_mapping(temp_skipped)

    def export_state(self) -> dict[str, Any]:
        """Serialize ratchet state for encrypted local persistence."""
        self._ensure_alive()
        return {
            "channel_id": self.channel_id,
            "epoch": self.epoch,
            "sender_device_id": self.sender_device_id,
            "next_index": self.next_index,
            "chain_key": _b64e(self._chain_key),
            "skipped_keys": {str(k): _b64e(v) for k, v in sorted(self._skipped_keys.items())},
        }

    @classmethod
    def import_state(cls, state: Mapping[str, Any]) -> SenderChainRatchet:
        """Restore a :class:`SenderChainRatchet` from serialized state."""
        raw_skipped = state.get("skipped_keys") or {}
        if not isinstance(raw_skipped, Mapping):
            raise RatchetError("skipped_keys must be a mapping")
        skipped: dict[int, bytes] = {}
        for k, v in raw_skipped.items():
            skipped[int(k)] = _b64d(str(v), _KEY_LEN, f"skipped_keys[{k}]")
        return cls(
            chain_key=_b64d(str(state["chain_key"]), _KEY_LEN, "chain_key"),
            channel_id=str(state["channel_id"]),
            epoch=int(state["epoch"]),
            sender_device_id=str(state["sender_device_id"]),
            next_index=int(state["next_index"]),
            skipped_keys=skipped,
        )

    def wipe(self) -> None:
        """Zeroize live chain key and all cached skipped message keys."""
        _wipe(self._chain_key)
        _wipe_mapping(self._skipped_keys)
        self._wiped = True


# ---------------------------------------------------------------------------
# 2. PqxdhPrekeyManager (Offline 1:1 DM Handshake)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class OneTimePrekeyRecord:
    """Private + public X25519 + ML-KEM-768 one-time prekey."""

    opk_id: int
    x25519_pub: bytes
    x25519_priv: bytearray
    mlkem_pub: bytes
    mlkem_priv: bytearray

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "opk_id": self.opk_id,
            "opk_x25519_pub_b64": _b64e(self.x25519_pub),
            "opk_mlkem_pub_b64": _b64e(self.mlkem_pub),
        }

    def wipe(self) -> None:
        _wipe(self.x25519_priv)
        _wipe(self.mlkem_priv)


@dataclass(slots=True)
class PqxdhBundle:
    """Local device's private+public PQXDH prekey bundle."""

    device_id: str
    signed_prekey_id: int
    spk_x25519_pub: bytes
    spk_x25519_priv: bytearray
    spk_mlkem_pub: bytes
    spk_mlkem_priv: bytearray
    signed_prekey_sig: bytes
    one_time_prekeys: dict[int, OneTimePrekeyRecord] = field(default_factory=dict)

    def to_upload_payload(self, *, max_opks: int | None = None) -> dict[str, Any]:
        opks = list(self.one_time_prekeys.values())
        if max_opks is not None:
            opks = opks[: _strict_int(max_opks, "max_opks", min_value=0)]
        return {
            "device_id": self.device_id,
            "signed_prekey_id": self.signed_prekey_id,
            "spk_x25519_pub_b64": _b64e(self.spk_x25519_pub),
            "spk_mlkem_pub_b64": _b64e(self.spk_mlkem_pub),
            "spk_sig_b64": _b64e(self.signed_prekey_sig),
            "one_time_prekeys": [opk.to_public_dict() for opk in opks],
        }

    def wipe(self) -> None:
        _wipe(self.spk_x25519_priv)
        _wipe(self.spk_mlkem_priv)
        for opk in self.one_time_prekeys.values():
            opk.wipe()
        self.one_time_prekeys.clear()


@dataclass(frozen=True, slots=True)
class PqxdhInitHeader:
    """Public header transmitted by the PQXDH initiator with the first DM message."""

    dm_id: str
    init_device_id: str
    resp_device_id: str
    signed_prekey_id: int
    one_time_prekey_id: int | None
    ek_x25519_pub: bytes
    kem_ct_spk: bytes
    kem_ct_opk: bytes | None = None
    ik_x25519_pub: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "dm_id": self.dm_id,
            "init_device_id": self.init_device_id,
            "resp_device_id": self.resp_device_id,
            "signed_prekey_id": self.signed_prekey_id,
            "one_time_prekey_id": self.one_time_prekey_id,
            "ek_x25519_pub": _b64e(self.ek_x25519_pub),
            "kem_ct_spk": _b64e(self.kem_ct_spk),
        }
        if self.kem_ct_opk is not None:
            out["kem_ct_opk"] = _b64e(self.kem_ct_opk)
        if self.ik_x25519_pub is not None:
            out["ik_x25519_pub"] = _b64e(self.ik_x25519_pub)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PqxdhInitHeader:
        def _pick_b64(a: str, b: str, *, required: bool) -> str | None:
            has_a = data.get(a) is not None
            has_b = data.get(b) is not None
            if has_a and has_b and str(data[a]) != str(data[b]):
                raise RatchetError(f"Conflicting pqxdh_init fields '{a}' and '{b}'")
            val = data[a] if has_a else (data[b] if has_b else None)
            if val is None or str(val).strip() == "":
                if required:
                    raise RatchetError(f"Missing pqxdh_init field '{a}'")
                return None
            return str(val).strip()

        has_opk_a = data.get("one_time_prekey_id") is not None
        has_opk_b = data.get("opk_id") is not None
        if has_opk_a and has_opk_b and data["one_time_prekey_id"] != data["opk_id"]:
            raise RatchetError("Conflicting pqxdh_init fields 'one_time_prekey_id' and 'opk_id'")
        opk_id_raw = data["one_time_prekey_id"] if has_opk_a else (data["opk_id"] if has_opk_b else None)
        opk_id = None if opk_id_raw is None else _strict_int(opk_id_raw, "one_time_prekey_id", min_value=1)

        ek_b64 = _pick_b64("ek_x25519_pub", "ek_x25519_pub_b64", required=True)
        spk_ct_b64 = _pick_b64("kem_ct_spk", "spk_kem_ct_b64", required=True)
        opk_ct_b64 = _pick_b64("kem_ct_opk", "opk_kem_ct_b64", required=False)
        ik_b64 = _pick_b64("ik_x25519_pub", "ik_x25519_pub_b64", required=False)
        assert ek_b64 is not None and spk_ct_b64 is not None
        return cls(
            dm_id=_norm_id(str(data["dm_id"]), "dm_id"),
            init_device_id=_norm_id(str(data["init_device_id"]), "init_device_id"),
            resp_device_id=_norm_id(str(data["resp_device_id"]), "resp_device_id"),
            signed_prekey_id=_strict_int(data["signed_prekey_id"], "signed_prekey_id", min_value=1),
            one_time_prekey_id=opk_id,
            ek_x25519_pub=_b64d(ek_b64, X25519_PUB_LEN, "ek_x25519_pub"),
            kem_ct_spk=_b64d(spk_ct_b64, MLKEM768_CT_LEN, "kem_ct_spk"),
            kem_ct_opk=(
                None
                if opk_ct_b64 is None
                else _b64d(opk_ct_b64, MLKEM768_CT_LEN, "kem_ct_opk")
            ),
            ik_x25519_pub=(
                None
                if ik_b64 is None
                else _b64d(ik_b64, X25519_PUB_LEN, "ik_x25519_pub")
            ),
        )


@dataclass(frozen=True, slots=True)
class PqxdhInitResult:
    """Initiator output: derived 32-byte ``SK`` and wire header."""

    shared_secret: bytes
    header: PqxdhInitHeader


class PqxdhPrekeyManager:
    """Generates, uploads, verifies, initiates, and responds to ``PQXDH`` bundles."""

    def __init__(self, bundle: PqxdhBundle | None = None) -> None:
        self._bundle = bundle

    @property
    def bundle(self) -> PqxdhBundle | None:
        return self._bundle

    @staticmethod
    def generate_bundle(
        device_id: str,
        ik_sig_priv: bytes,
        *,
        signed_prekey_id: int = 1,
        opk_count: int = 10,
        start_opk_id: int = 1,
    ) -> PqxdhBundle:
        """Generate a signed ``X25519 + ML-KEM-768`` prekey bundle with ``opk_count`` OPKs."""
        norm_dev = _norm_id(device_id, "device_id")
        spk_id = _strict_int(signed_prekey_id, "signed_prekey_id", min_value=1)
        count = _strict_int(opk_count, "opk_count", min_value=0)
        first_id = _strict_int(start_opk_id, "start_opk_id", min_value=0)

        backend = get_pqc_backend()
        spk_x_pub, spk_x_priv = _x25519_keygen()
        spk_ml_pub, spk_ml_priv_raw = backend.mlkem768_keygen()
        payload = build_prekey_sig_payload(norm_dev, spk_id, spk_x_pub, spk_ml_pub)
        spk_sig = sig_sign(ik_sig_priv, payload, domain_prefix=PREKEY_SIG_DOMAIN)

        opks: dict[int, OneTimePrekeyRecord] = {}
        for i in range(count):
            opk_id = first_id + i
            ox_pub, ox_priv = _x25519_keygen()
            oml_pub, oml_priv_raw = backend.mlkem768_keygen()
            opks[opk_id] = OneTimePrekeyRecord(
                opk_id=opk_id,
                x25519_pub=ox_pub,
                x25519_priv=ox_priv,
                mlkem_pub=oml_pub,
                mlkem_priv=bytearray(oml_priv_raw),
            )

        return PqxdhBundle(
            device_id=norm_dev,
            signed_prekey_id=spk_id,
            spk_x25519_pub=spk_x_pub,
            spk_x25519_priv=spk_x_priv,
            spk_mlkem_pub=spk_ml_pub,
            spk_mlkem_priv=bytearray(spk_ml_priv_raw),
            signed_prekey_sig=spk_sig,
            one_time_prekeys=opks,
        )

    def create_and_store_bundle(
        self,
        device_id: str,
        ik_sig_priv: bytes,
        *,
        signed_prekey_id: int = 1,
        opk_count: int = 10,
        start_opk_id: int = 1,
    ) -> PqxdhBundle:
        if self._bundle is not None:
            self._bundle.wipe()
        self._bundle = self.generate_bundle(
            device_id,
            ik_sig_priv,
            signed_prekey_id=signed_prekey_id,
            opk_count=opk_count,
            start_opk_id=start_opk_id,
        )
        return self._bundle

    def build_upload_payload(
        self,
        bundle: PqxdhBundle | None = None,
        *,
        max_opks: int | None = None,
    ) -> dict[str, Any]:
        """Build the JSON-safe public prekey upload payload for ``POST /api/v1/keys/prekeys``."""
        target = bundle or self._bundle
        if target is None:
            raise RatchetError("No PqxdhBundle available to build upload payload")
        return target.to_upload_payload(max_opks=max_opks)

    @staticmethod
    def verify_remote_bundle(
        remote_bundle: Mapping[str, Any],
        resp_ik_sig_pub: bytes,
    ) -> tuple[str, int, bytes, bytes, dict[str, Any] | None]:
        """Verify a peer's signed prekey bundle signature under ``PREKEY_SIG_DOMAIN``."""
        if len(resp_ik_sig_pub) != HYBRID_SIG_PUB_LEN:
            raise RatchetError(f"resp_ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes")
        resp_device_id = _norm_id(str(remote_bundle["device_id"]), "device_id")
        spk_id = _strict_int(remote_bundle["signed_prekey_id"], "signed_prekey_id", min_value=1)
        spk_x_pub = _b64d(
            str(remote_bundle["spk_x25519_pub_b64"]), X25519_PUB_LEN, "spk_x25519_pub_b64"
        )
        spk_ml_pub = _b64d(
            str(remote_bundle["spk_mlkem_pub_b64"]), MLKEM768_PUB_LEN, "spk_mlkem_pub_b64"
        )
        spk_sig = _b64d(str(remote_bundle["spk_sig_b64"]), HYBRID_SIG_LEN, "spk_sig_b64")

        payload = build_prekey_sig_payload(resp_device_id, spk_id, spk_x_pub, spk_ml_pub)
        if not sig_verify(resp_ik_sig_pub, payload, spk_sig, domain_prefix=PREKEY_SIG_DOMAIN):
            raise RatchetError(f"Invalid spk_sig_b64 for device {resp_device_id}")

        opk: dict[str, Any] | None = None
        raw_opk = remote_bundle.get("one_time_prekey")
        if raw_opk is None:
            raw_list = remote_bundle.get("one_time_prekeys")
            if isinstance(raw_list, list) and raw_list:
                raw_opk = raw_list[0]
        if isinstance(raw_opk, Mapping):
            opk = {
                "opk_id": _strict_int(raw_opk["opk_id"], "opk_id"),
                "x25519_pub": _b64d(
                    str(raw_opk["opk_x25519_pub_b64"]), X25519_PUB_LEN, "opk_x25519_pub_b64"
                ),
                "mlkem_pub": _b64d(
                    str(raw_opk["opk_mlkem_pub_b64"]), MLKEM768_PUB_LEN, "opk_mlkem_pub_b64"
                ),
            }
        return resp_device_id, spk_id, spk_x_pub, spk_ml_pub, opk

    @classmethod
    def initiate(
        cls,
        *,
        dm_id: str,
        init_device_id: str,
        init_ik_x25519_priv: bytes | bytearray,
        remote_bundle: Mapping[str, Any],
        resp_ik_sig_pub: bytes,
        use_opk: bool = True,
    ) -> PqxdhInitResult:
        """Initiate an offline ``PQXDH`` session to a responder's signed prekey bundle."""
        resp_device_id, spk_id, spk_x_pub, spk_ml_pub, opk = cls.verify_remote_bundle(
            remote_bundle, resp_ik_sig_pub
        )
        norm_dm = _norm_id(dm_id, "dm_id")
        norm_init = _norm_id(init_device_id, "init_device_id")

        backend = get_pqc_backend()
        ek_pub, ek_priv = _x25519_keygen()
        dh_ek_spk: bytearray | None = None
        dh_ik_spk: bytearray | None = None
        kem_ss_spk: bytearray | None = None
        dh_ek_opk: bytearray | None = None
        kem_ss_opk: bytearray | None = None
        try:
            dh_ek_spk = _x25519_dh(ek_priv, spk_x_pub)
            dh_ik_spk = _x25519_dh(init_ik_x25519_priv, spk_x_pub)
            kem_ct_spk, kem_ss_spk_raw = backend.mlkem768_encapsulate(spk_ml_pub)
            kem_ss_spk = bytearray(kem_ss_spk_raw)

            opk_id: int | None = None
            kem_ct_opk: bytes | None = None
            if use_opk and opk is not None:
                opk_id = int(opk["opk_id"])
                dh_ek_opk = _x25519_dh(ek_priv, opk["x25519_pub"])
                kem_ct_opk, kem_ss_opk_raw = backend.mlkem768_encapsulate(opk["mlkem_pub"])
                kem_ss_opk = bytearray(kem_ss_opk_raw)

            sk = derive_pqxdh_sk(
                dh_ek_spk,
                dh_ik_spk,
                kem_ss_spk,
                norm_dm,
                norm_init,
                resp_device_id,
                dh_ek_opk=dh_ek_opk,
                kem_ss_opk=kem_ss_opk,
            )
            header = PqxdhInitHeader(
                dm_id=norm_dm,
                init_device_id=norm_init,
                resp_device_id=resp_device_id,
                signed_prekey_id=spk_id,
                one_time_prekey_id=opk_id,
                ek_x25519_pub=ek_pub,
                kem_ct_spk=kem_ct_spk,
                kem_ct_opk=kem_ct_opk,
                ik_x25519_pub=_x25519_pub_from_priv(init_ik_x25519_priv),
            )
            return PqxdhInitResult(shared_secret=sk, header=header)
        finally:
            _wipe(ek_priv)
            _wipe(dh_ek_spk)
            _wipe(dh_ik_spk)
            _wipe(kem_ss_spk)
            _wipe(dh_ek_opk)
            _wipe(kem_ss_opk)

    def respond(
        self,
        *,
        header: PqxdhInitHeader,
        init_ik_x25519_pub: bytes | bytearray | None = None,
        bundle: PqxdhBundle | None = None,
    ) -> bytes:
        """Complete a ``PQXDH`` handshake on the responder side, consuming any used OPK."""
        target = bundle or self._bundle
        if target is None:
            raise RatchetError("No PqxdhBundle available to respond to PQXDH")
        resolved_init_ik_pub = (
            init_ik_x25519_pub if init_ik_x25519_pub is not None else header.ik_x25519_pub
        )
        if resolved_init_ik_pub is None:
            raise RatchetError("Missing init_ik_x25519_pub for PQXDH respond()")
        if header.resp_device_id != target.device_id:
            raise RatchetError(
                f"Header resp_device_id {header.resp_device_id} "
                f"does not match bundle {target.device_id}"
            )
        if header.signed_prekey_id != target.signed_prekey_id:
            raise RatchetError(
                f"Unknown signed_prekey_id {header.signed_prekey_id} "
                f"(expected {target.signed_prekey_id})"
            )

        opk_record: OneTimePrekeyRecord | None = None
        if header.one_time_prekey_id is not None:
            if header.kem_ct_opk is None:
                raise RatchetError("Header includes one_time_prekey_id without kem_ct_opk")
            opk_record = target.one_time_prekeys.pop(header.one_time_prekey_id, None)
            if opk_record is None:
                raise ReplayOrExpiredKeyError(
                    f"One-time prekey {header.one_time_prekey_id} missing or already consumed"
                )
        elif header.kem_ct_opk is not None:
            raise RatchetError("Header includes kem_ct_opk without one_time_prekey_id")

        backend = get_pqc_backend()
        dh_ek_spk: bytearray | None = None
        dh_ik_spk: bytearray | None = None
        kem_ss_spk: bytearray | None = None
        dh_ek_opk: bytearray | None = None
        kem_ss_opk: bytearray | None = None
        try:
            dh_ek_spk = _x25519_dh(target.spk_x25519_priv, header.ek_x25519_pub)
            dh_ik_spk = _x25519_dh(target.spk_x25519_priv, resolved_init_ik_pub)
            kem_ss_spk = bytearray(
                backend.mlkem768_decapsulate(bytes(target.spk_mlkem_priv), header.kem_ct_spk)
            )
            if opk_record is not None and header.kem_ct_opk is not None:
                dh_ek_opk = _x25519_dh(opk_record.x25519_priv, header.ek_x25519_pub)
                kem_ss_opk = bytearray(
                    backend.mlkem768_decapsulate(bytes(opk_record.mlkem_priv), header.kem_ct_opk)
                )
            return derive_pqxdh_sk(
                dh_ek_spk,
                dh_ik_spk,
                kem_ss_spk,
                header.dm_id,
                header.init_device_id,
                header.resp_device_id,
                dh_ek_opk=dh_ek_opk,
                kem_ss_opk=kem_ss_opk,
            )
        finally:
            _wipe(dh_ek_spk)
            _wipe(dh_ik_spk)
            _wipe(kem_ss_spk)
            _wipe(dh_ek_opk)
            _wipe(kem_ss_opk)
            if opk_record is not None:
                opk_record.wipe()

    def wipe(self) -> None:
        if self._bundle is not None:
            self._bundle.wipe()
            self._bundle = None


# ---------------------------------------------------------------------------
# 3. SpqrDoubleRatchet (Sparse Post-Quantum Double Ratchet for 1:1 DMs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SpqrHeader:
    """Wire header for a single :class:`SpqrDoubleRatchet` message."""

    dh_pub: bytes
    prev_chain_len: int
    msg_index: int
    dh_turn: int
    pq_epoch: int
    pq_pub: bytes | None = None
    pq_ct: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "dh_pub": _b64e(self.dh_pub),
            "prev_chain_len": self.prev_chain_len,
            "msg_index": self.msg_index,
            "dh_turn": self.dh_turn,
            "pq_epoch": self.pq_epoch,
        }
        if self.pq_pub is not None:
            out["pq_pub"] = _b64e(self.pq_pub)
        if self.pq_ct is not None:
            out["pq_ct"] = _b64e(self.pq_ct)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SpqrHeader:
        pq_pub_raw = data.get("pq_pub")
        pq_ct_raw = data.get("pq_ct")
        return cls(
            dh_pub=_b64d(str(data["dh_pub"]), X25519_PUB_LEN, "dh_pub"),
            prev_chain_len=_strict_int(data["prev_chain_len"], "prev_chain_len"),
            msg_index=_strict_int(data["msg_index"], "msg_index"),
            dh_turn=_strict_int(data["dh_turn"], "dh_turn"),
            pq_epoch=_strict_int(data["pq_epoch"], "pq_epoch"),
            pq_pub=None
            if pq_pub_raw is None
            else _b64d(str(pq_pub_raw), MLKEM768_PUB_LEN, "pq_pub"),
            pq_ct=None if pq_ct_raw is None else _b64d(str(pq_ct_raw), MLKEM768_CT_LEN, "pq_ct"),
        )


@dataclass(frozen=True, slots=True)
class SpqrCiphertext:
    """Encrypted DM frame emitted by :meth:`SpqrDoubleRatchet.encrypt`."""

    header: SpqrHeader
    nonce: bytes
    ciphertext: bytes
    aad: bytes


def _build_spqr_aad(dm_id: str, header: SpqrHeader) -> bytes:
    extra = hashlib.sha384((header.pq_ct or b"") + (header.pq_pub or b"")).digest().hex()
    fields = (
        f"{dm_id}|{header.dh_pub.hex()}|{header.prev_chain_len}|"
        f"{header.msg_index}|{header.dh_turn}|{header.pq_epoch}|{extra}"
    )
    return SPQR_AAD_PREFIX + fields.encode()


class SpqrDoubleRatchet:
    """Sparse Post-Quantum Double Ratchet (symmetric chain + X25519 DH + sparse ML-KEM-768)."""

    def __init__(
        self,
        *,
        dm_id: str,
        root_key: bytes | bytearray,
        local_dh_priv: bytes | bytearray,
        local_dh_pub: bytes,
        local_pq_priv: bytes | bytearray,
        local_pq_pub: bytes,
        prev_local_pq_priv: bytes | bytearray | None = None,
        remote_dh_pub: bytes | None = None,
        remote_pq_pub: bytes | None = None,
        send_chain_key: bytes | bytearray | None = None,
        recv_chain_key: bytes | bytearray | None = None,
        send_n: int = 0,
        recv_n: int = 0,
        prev_chain_len: int = 0,
        dh_turn: int = 0,
        turns_since_pq: int = 0,
        pq_epoch: int = 0,
        remote_pq_epoch: int = 0,
        kem_interval: int = SPQR_KEM_INTERVAL,
        skipped_keys: Mapping[tuple[bytes, int, int], bytes | bytearray] | None = None,
        pending_pqxdh_init: Mapping[str, Any] | None = None,
    ) -> None:
        self.dm_id = _norm_id(dm_id, "dm_id")
        self._root_key = bytearray(_require_len(root_key, _KEY_LEN, "root_key"))
        self._local_dh_priv = bytearray(
            _require_len(local_dh_priv, X25519_PRIV_LEN, "local_dh_priv")
        )
        self._local_dh_pub = _require_len(local_dh_pub, X25519_PUB_LEN, "local_dh_pub")
        self._local_pq_priv = bytearray(
            _require_len(local_pq_priv, MLKEM768_PRIV_LEN, "local_pq_priv")
        )
        self._local_pq_pub = _require_len(local_pq_pub, MLKEM768_PUB_LEN, "local_pq_pub")
        self._prev_local_pq_priv: bytearray | None = (
            None
            if prev_local_pq_priv is None
            else bytearray(
                _require_len(prev_local_pq_priv, MLKEM768_PRIV_LEN, "prev_local_pq_priv")
            )
        )
        self._remote_dh_pub = (
            None
            if remote_dh_pub is None
            else _require_len(remote_dh_pub, X25519_PUB_LEN, "remote_dh_pub")
        )
        self._remote_pq_pub = (
            None
            if remote_pq_pub is None
            else _require_len(remote_pq_pub, MLKEM768_PUB_LEN, "remote_pq_pub")
        )
        self._send_chain_key = (
            None
            if send_chain_key is None
            else bytearray(_require_len(send_chain_key, _KEY_LEN, "send_chain_key"))
        )
        self._recv_chain_key = (
            None
            if recv_chain_key is None
            else bytearray(_require_len(recv_chain_key, _KEY_LEN, "recv_chain_key"))
        )
        self.send_n = _strict_int(send_n, "send_n")
        self.recv_n = _strict_int(recv_n, "recv_n")
        self.prev_chain_len = _strict_int(prev_chain_len, "prev_chain_len")
        self.dh_turn = _strict_int(dh_turn, "dh_turn")
        self.turns_since_pq = _strict_int(turns_since_pq, "turns_since_pq")
        self.pq_epoch = _strict_int(pq_epoch, "pq_epoch")
        self.remote_pq_epoch = _strict_int(remote_pq_epoch, "remote_pq_epoch")
        self.kem_interval = _strict_int(kem_interval, "kem_interval", min_value=1)
        self.pending_pqxdh_init: dict[str, Any] | None = (
            dict(pending_pqxdh_init) if isinstance(pending_pqxdh_init, Mapping) else None
        )
        self._pending_pq_rekey = False
        self._wiped = False
        self._skipped_keys: dict[tuple[bytes, int, int], bytearray] = {}
        if skipped_keys:
            if len(skipped_keys) > MAX_SKIPPED_CHAIN_KEYS:
                self.wipe()
                raise SkippedKeyLimitError(
                    f"skipped_keys count {len(skipped_keys)} exceeds MAX_SKIPPED_CHAIN_KEYS"
                )
            for k, v in skipped_keys.items():
                dh_b, pq_ep, idx = k
                self._skipped_keys[
                    (_require_len(dh_b, X25519_PUB_LEN, "dh_pub"), int(pq_ep), int(idx))
                ] = bytearray(_require_len(v, _KEY_LEN, "skipped_key"))

    @classmethod
    def init_alice(
        cls,
        *,
        dm_id: str,
        shared_secret: bytes | bytearray,
        remote_dh_pub: bytes,
        remote_pq_pub: bytes,
        kem_interval: int = SPQR_KEM_INTERVAL,
    ) -> SpqrDoubleRatchet:
        """Initialize the initiator (Alice) session ready to send immediately."""
        backend = get_pqc_backend()
        dh_pub, dh_priv = _x25519_keygen()
        pq_pub, pq_priv_raw = backend.mlkem768_keygen()
        dh_ss: bytearray | None = None
        try:
            dh_ss = _x25519_dh(dh_priv, remote_dh_pub)
            rk, send_ck = step_spqr_dh_ratchet(shared_secret, dh_ss)
            return cls(
                dm_id=dm_id,
                root_key=rk,
                local_dh_priv=dh_priv,
                local_dh_pub=dh_pub,
                local_pq_priv=pq_priv_raw,
                local_pq_pub=pq_pub,
                remote_dh_pub=remote_dh_pub,
                remote_pq_pub=remote_pq_pub,
                send_chain_key=send_ck,
                recv_chain_key=None,
                dh_turn=0,
                turns_since_pq=0,
                pq_epoch=0,
                remote_pq_epoch=0,
                kem_interval=kem_interval,
            )
        finally:
            _wipe(dh_ss)
            _wipe(dh_priv)

    @classmethod
    def init_bob(
        cls,
        *,
        dm_id: str,
        shared_secret: bytes | bytearray,
        local_dh_priv: bytes | bytearray,
        local_dh_pub: bytes,
        local_pq_priv: bytes | bytearray,
        local_pq_pub: bytes,
        kem_interval: int = SPQR_KEM_INTERVAL,
    ) -> SpqrDoubleRatchet:
        """Initialize the responder (Bob) session waiting for Alice's first message."""
        return cls(
            dm_id=dm_id,
            root_key=shared_secret,
            local_dh_priv=local_dh_priv,
            local_dh_pub=local_dh_pub,
            local_pq_priv=local_pq_priv,
            local_pq_pub=local_pq_pub,
            remote_dh_pub=None,
            remote_pq_pub=None,
            send_chain_key=None,
            recv_chain_key=None,
            dh_turn=0,
            turns_since_pq=0,
            pq_epoch=0,
            remote_pq_epoch=0,
            kem_interval=kem_interval,
        )

    def _ensure_alive(self) -> None:
        if self._wiped:
            raise RatchetError("SpqrDoubleRatchet has been wiped")

    @property
    def local_dh_pub(self) -> bytes:
        return self._local_dh_pub

    @property
    def local_pq_pub(self) -> bytes:
        return self._local_pq_pub

    @property
    def skipped_key_count(self) -> int:
        return len(self._skipped_keys)

    def rekey_pq(self) -> None:
        """Schedule an immediate ``ML-KEM-768`` PQ ratchet step on the next outbound message."""
        self._ensure_alive()
        if self._remote_pq_pub is None:
            raise RatchetError(
                "Cannot execute PQ rekey before receiving remote ML-KEM-768 public key"
            )
        self._pending_pq_rekey = True

    def encrypt(self, plaintext: bytes, *, nonce: bytes | None = None) -> SpqrCiphertext:
        """Encrypt an outbound DM message, performing a sparse PQ ratchet when due."""
        self._ensure_alive()
        if self._send_chain_key is None:
            raise RatchetError("Send chain is not initialized; receive the peer's message first")

        should_pq_ratchet = self._remote_pq_pub is not None and (
            self._pending_pq_rekey or self.turns_since_pq >= self.kem_interval
        )
        pq_ct: bytes | None = None
        new_pq_epoch = self.pq_epoch
        new_send_n = self.send_n

        # Execute PQ ratchet into temporary buffers when triggered.
        working_rk = bytearray(self._root_key)
        working_ck = bytearray(self._send_chain_key)
        new_pq_pub: bytes | None = self._local_pq_pub
        new_pq_priv: bytearray | None = None
        kem_ss_buf: bytearray | None = None
        try:
            if should_pq_ratchet:
                assert self._remote_pq_pub is not None
                backend = get_pqc_backend()
                pq_ct, kem_ss_raw = backend.mlkem768_encapsulate(self._remote_pq_pub)
                kem_ss_buf = bytearray(kem_ss_raw)
                next_rk, next_ck = step_spqr_pq_ratchet(working_rk, kem_ss_buf)
                _wipe(working_rk)
                _wipe(working_ck)
                working_rk[:] = next_rk
                working_ck[:] = next_ck
                new_pq_pub, fresh_priv_raw = backend.mlkem768_keygen()
                new_pq_priv = bytearray(fresh_priv_raw)
                new_pq_epoch = self.pq_epoch + 1
                new_send_n = 0

            # Symmetric chain step.
            next_send_ck, msg_key_raw = step_spqr_chain(working_ck)
            msg_key = bytearray(msg_key_raw)
            try:
                header = SpqrHeader(
                    dh_pub=self._local_dh_pub,
                    prev_chain_len=self.prev_chain_len,
                    msg_index=new_send_n,
                    dh_turn=self.dh_turn,
                    pq_epoch=new_pq_epoch,
                    pq_pub=new_pq_pub,
                    pq_ct=pq_ct,
                )
                aad = _build_spqr_aad(self.dm_id, header)
                msg_nonce = (
                    os.urandom(AES256GCM_NONCE_LEN)
                    if nonce is None
                    else _require_len(nonce, AES256GCM_NONCE_LEN, "nonce")
                )
                ciphertext = aead_encrypt(bytes(msg_key), msg_nonce, plaintext, aad)
            finally:
                _wipe(msg_key)

            # Commit state after encrypt succeeds.
            _wipe(self._root_key)
            self._root_key[:] = working_rk
            _wipe(self._send_chain_key)
            self._send_chain_key[:] = next_send_ck
            self.send_n = new_send_n + 1
            if should_pq_ratchet and new_pq_priv is not None and new_pq_pub is not None:
                # Retain 1 previous local_pq_priv so in-flight pq_ct frames
                # encapsulated to the old pq_pub do not fail closed prematurely.
                _wipe(self._prev_local_pq_priv)
                self._prev_local_pq_priv = self._local_pq_priv
                self._local_pq_priv = bytearray(new_pq_priv)
                self._local_pq_pub = new_pq_pub
                self.pq_epoch = new_pq_epoch
                self.turns_since_pq = 0
                self._pending_pq_rekey = False
            return SpqrCiphertext(header=header, nonce=msg_nonce, ciphertext=ciphertext, aad=aad)
        finally:
            _wipe(working_rk)
            _wipe(working_ck)
            _wipe(kem_ss_buf)
            _wipe(new_pq_priv)

    def _skip_chain(
        self,
        dh_pub: bytes,
        pq_epoch: int,
        chain_key: bytearray,
        start_n: int,
        until_n: int,
        dest: dict[tuple[bytes, int, int], bytearray],
    ) -> None:
        if until_n < start_n:
            return
        if until_n - start_n > MAX_SKIPPED_CHAIN_KEYS:
            raise SkippedKeyLimitError(
                f"Cannot skip {until_n - start_n} SPQR keys (max {MAX_SKIPPED_CHAIN_KEYS})"
            )
        cursor = start_n
        while cursor < until_n:
            next_ck, mk = step_spqr_chain(chain_key)
            _wipe(chain_key)
            chain_key[:] = next_ck
            dest[(dh_pub, pq_epoch, cursor)] = bytearray(mk)
            cursor += 1

    def decrypt(self, frame: SpqrCiphertext) -> bytes:
        """Decrypt an inbound SPQR message (DH turns, PQ steps, out-of-order)."""
        self._ensure_alive()
        header = frame.header
        msg_nonce = _require_len(frame.nonce, AES256GCM_NONCE_LEN, "nonce")
        aad = _build_spqr_aad(self.dm_id, header)

        # Case 1: Cached skipped message key.
        cache_key = (header.dh_pub, header.pq_epoch, header.msg_index)
        if cache_key in self._skipped_keys:
            mk_buf = self._skipped_keys[cache_key]
            try:
                plaintext = aead_decrypt(bytes(mk_buf), msg_nonce, frame.ciphertext, aad)
            except (InvalidTag, DecryptionError) as exc:
                raise RatchetError("AEAD authentication failed for skipped SPQR key") from exc
            _wipe(self._skipped_keys.pop(cache_key))
            self.pending_pqxdh_init = None
            return plaintext

        # Try current local_pq_priv first; if a peer's in-flight pq_ct was
        # encapsulated to our immediately previous pq_pub, retry once with
        # _prev_local_pq_priv without mutating live state on failure.
        candidates: list[tuple[bytearray, bool]] = [(self._local_pq_priv, False)]
        if header.pq_ct is not None and self._prev_local_pq_priv is not None:
            candidates.append((self._prev_local_pq_priv, True))

        last_aead_err: RatchetError | None = None
        for pq_priv_candidate, used_prev in candidates:
            try:
                return self._decrypt_attempt(frame, msg_nonce, aad, pq_priv_candidate, used_prev)
            except _SpqrAeadAuthError as exc:
                last_aead_err = RatchetError(str(exc))
        assert last_aead_err is not None
        raise last_aead_err

    def _decrypt_attempt(
        self,
        frame: SpqrCiphertext,
        msg_nonce: bytes,
        aad: bytes,
        pq_priv: bytearray,
        used_prev: bool,
    ) -> bytes:
        header = frame.header
        # Prepare transactional working copies so forged frames never corrupt live state.
        rk_tmp = bytearray(self._root_key)
        recv_ck_tmp: bytearray | None = (
            None if self._recv_chain_key is None else bytearray(self._recv_chain_key)
        )
        send_ck_tmp: bytearray | None = (
            None if self._send_chain_key is None else bytearray(self._send_chain_key)
        )
        local_dh_priv_tmp = bytearray(self._local_dh_priv)
        local_dh_pub_tmp = self._local_dh_pub
        remote_dh_pub_tmp = self._remote_dh_pub
        remote_pq_pub_tmp = self._remote_pq_pub
        recv_n_tmp = self.recv_n
        send_n_tmp = self.send_n
        prev_len_tmp = self.prev_chain_len
        dh_turn_tmp = self.dh_turn
        turns_since_pq_tmp = self.turns_since_pq
        remote_pq_epoch_tmp = self.remote_pq_epoch
        temp_skipped: dict[tuple[bytes, int, int], bytearray] = {}
        dh_ss1: bytearray | None = None
        dh_ss2: bytearray | None = None
        kem_ss_buf: bytearray | None = None
        mk_buf: bytearray | None = None
        rotated_dh = False
        did_pq_recv = False

        try:
            # Step A1: Receive-side X25519 DH ratchet when peer advertises a new DH pubkey.
            if remote_dh_pub_tmp is None or header.dh_pub != remote_dh_pub_tmp:
                if recv_ck_tmp is not None and remote_dh_pub_tmp is not None:
                    self._skip_chain(
                        remote_dh_pub_tmp,
                        remote_pq_epoch_tmp,
                        recv_ck_tmp,
                        recv_n_tmp,
                        header.prev_chain_len,
                        temp_skipped,
                    )
                prev_len_tmp = send_n_tmp
                send_n_tmp = 0
                recv_n_tmp = 0
                remote_dh_pub_tmp = header.dh_pub

                dh_ss1 = _x25519_dh(local_dh_priv_tmp, remote_dh_pub_tmp)
                next_rk, next_recv_ck = step_spqr_dh_ratchet(rk_tmp, dh_ss1)
                _wipe(rk_tmp)
                rk_tmp[:] = next_rk
                _wipe(recv_ck_tmp)
                recv_ck_tmp = bytearray(next_recv_ck)
                rotated_dh = True

            # Step B: Sparse ML-KEM-768 PQ ratchet step (must run BEFORE reply DH step 2
            # so root_key matches the sender's pre-PQ root_key).
            if header.pq_ct is not None:
                if header.pq_epoch <= remote_pq_epoch_tmp:
                    raise ReplayOrExpiredKeyError(
                        f"Replayed or stale PQ epoch {header.pq_epoch} "
                        f"(current {remote_pq_epoch_tmp})"
                    )
                backend = get_pqc_backend()
                kem_ss_buf = bytearray(
                    backend.mlkem768_decapsulate(bytes(pq_priv), header.pq_ct)
                )
                next_rk_pq, next_recv_ck_pq = step_spqr_pq_ratchet(rk_tmp, kem_ss_buf)
                _wipe(rk_tmp)
                rk_tmp[:] = next_rk_pq
                _wipe(recv_ck_tmp)
                recv_ck_tmp = bytearray(next_recv_ck_pq)
                recv_n_tmp = 0
                remote_pq_epoch_tmp = header.pq_epoch
                turns_since_pq_tmp = 0
                did_pq_recv = True

            # Step A2: Rotate local DH keypair and derive new outbound send chain from rk_tmp.
            if rotated_dh:
                fresh_pub, fresh_priv = _x25519_keygen()
                _wipe(local_dh_priv_tmp)
                local_dh_priv_tmp[:] = fresh_priv
                _wipe(fresh_priv)
                local_dh_pub_tmp = fresh_pub
                dh_ss2 = _x25519_dh(local_dh_priv_tmp, remote_dh_pub_tmp)
                next_rk2, next_send_ck = step_spqr_dh_ratchet(rk_tmp, dh_ss2)
                _wipe(rk_tmp)
                rk_tmp[:] = next_rk2
                _wipe(send_ck_tmp)
                send_ck_tmp = bytearray(next_send_ck)
                dh_turn_tmp += 1
                turns_since_pq_tmp = 0 if did_pq_recv else turns_since_pq_tmp + 1

            if header.pq_pub is not None:
                remote_pq_pub_tmp = header.pq_pub

            if recv_ck_tmp is None:
                raise RatchetError("Receive chain is not initialized")

            # Step C: Reject already-consumed message indices.
            if header.msg_index < recv_n_tmp:
                raise ReplayOrExpiredKeyError(
                    f"SPQR message index {header.msg_index} behind recv_n {recv_n_tmp} "
                    "and not cached"
                )

            self._skip_chain(
                remote_dh_pub_tmp,
                remote_pq_epoch_tmp,
                recv_ck_tmp,
                recv_n_tmp,
                header.msg_index,
                temp_skipped,
            )
            next_recv_ck_final, mk_raw = step_spqr_chain(recv_ck_tmp)
            mk_buf = bytearray(mk_raw)
            try:
                plaintext = aead_decrypt(bytes(mk_buf), msg_nonce, frame.ciphertext, aad)
            except (InvalidTag, DecryptionError) as exc:
                raise _SpqrAeadAuthError("AEAD authentication failed for SPQR message") from exc

            # Commit all state transitions strictly AFTER AEAD succeeds.
            _wipe(self._root_key)
            self._root_key[:] = rk_tmp
            _wipe(self._recv_chain_key)
            self._recv_chain_key = bytearray(next_recv_ck_final)
            if send_ck_tmp is not None:
                _wipe(self._send_chain_key)
                self._send_chain_key = bytearray(send_ck_tmp)
            _wipe(self._local_dh_priv)
            self._local_dh_priv[:] = local_dh_priv_tmp
            self._local_dh_pub = local_dh_pub_tmp
            self._remote_dh_pub = remote_dh_pub_tmp
            self._remote_pq_pub = remote_pq_pub_tmp
            self.recv_n = header.msg_index + 1
            self.send_n = send_n_tmp
            self.prev_chain_len = prev_len_tmp
            self.dh_turn = dh_turn_tmp
            self.turns_since_pq = turns_since_pq_tmp
            self.remote_pq_epoch = remote_pq_epoch_tmp
            self.pending_pqxdh_init = None
            if did_pq_recv:
                self._pending_pq_rekey = False
            # Wipe the retained previous PQ private key once the peer confirms
            # our current pq_pub (either by encapsulating to it or by completing
            # a DH turn authenticated under our post-rekey root_key).
            if (
                not used_prev
                and self._prev_local_pq_priv is not None
                and (did_pq_recv or rotated_dh)
            ):
                _wipe(self._prev_local_pq_priv)
                self._prev_local_pq_priv = None

            for k, v in temp_skipped.items():
                self._skipped_keys[k] = v
            temp_skipped.clear()
            while len(self._skipped_keys) > MAX_SKIPPED_CHAIN_KEYS:
                oldest_key = next(iter(self._skipped_keys))
                _wipe(self._skipped_keys.pop(oldest_key))

            return plaintext
        finally:
            _wipe(rk_tmp)
            _wipe(recv_ck_tmp)
            _wipe(send_ck_tmp)
            _wipe(local_dh_priv_tmp)
            _wipe(dh_ss1)
            _wipe(dh_ss2)
            _wipe(kem_ss_buf)
            _wipe(mk_buf)
            _wipe_mapping(temp_skipped)

    def export_state(self) -> dict[str, Any]:
        """Serialize session state for encrypted local persistence."""
        self._ensure_alive()
        return {
            "dm_id": self.dm_id,
            "root_key": _b64e(self._root_key),
            "local_dh_priv": _b64e(self._local_dh_priv),
            "local_dh_pub": _b64e(self._local_dh_pub),
            "local_pq_priv": _b64e(self._local_pq_priv),
            "local_pq_pub": _b64e(self._local_pq_pub),
            "prev_local_pq_priv": (
                None
                if self._prev_local_pq_priv is None
                else _b64e(self._prev_local_pq_priv)
            ),
            "remote_dh_pub": None if self._remote_dh_pub is None else _b64e(self._remote_dh_pub),
            "remote_pq_pub": None if self._remote_pq_pub is None else _b64e(self._remote_pq_pub),
            "send_chain_key": None if self._send_chain_key is None else _b64e(self._send_chain_key),
            "recv_chain_key": None if self._recv_chain_key is None else _b64e(self._recv_chain_key),
            "send_n": self.send_n,
            "recv_n": self.recv_n,
            "prev_chain_len": self.prev_chain_len,
            "dh_turn": self.dh_turn,
            "turns_since_pq": self.turns_since_pq,
            "pq_epoch": self.pq_epoch,
            "remote_pq_epoch": self.remote_pq_epoch,
            "kem_interval": self.kem_interval,
            "skipped_keys": [
                {
                    "dh_pub": _b64e(k[0]),
                    "pq_epoch": k[1],
                    "msg_index": k[2],
                    "key": _b64e(v),
                }
                for k, v in self._skipped_keys.items()
            ],
            "pending_pqxdh_init": (
                dict(self.pending_pqxdh_init) if self.pending_pqxdh_init is not None else None
            ),
        }

    @classmethod
    def import_state(cls, state: Mapping[str, Any]) -> SpqrDoubleRatchet:
        """Restore a :class:`SpqrDoubleRatchet` from serialized state."""
        skipped: dict[tuple[bytes, int, int], bytes] = {}
        for item in state.get("skipped_keys") or []:
            k = (
                _b64d(str(item["dh_pub"]), X25519_PUB_LEN, "skipped_key.dh_pub"),
                int(item["pq_epoch"]),
                int(item["msg_index"]),
            )
            skipped[k] = _b64d(str(item["key"]), _KEY_LEN, "skipped_key.key")
        return cls(
            dm_id=str(state["dm_id"]),
            root_key=_b64d(str(state["root_key"]), _KEY_LEN, "root_key"),
            local_dh_priv=_b64d(str(state["local_dh_priv"]), X25519_PRIV_LEN, "local_dh_priv"),
            local_dh_pub=_b64d(str(state["local_dh_pub"]), X25519_PUB_LEN, "local_dh_pub"),
            local_pq_priv=_b64d(str(state["local_pq_priv"]), MLKEM768_PRIV_LEN, "local_pq_priv"),
            local_pq_pub=_b64d(str(state["local_pq_pub"]), MLKEM768_PUB_LEN, "local_pq_pub"),
            prev_local_pq_priv=(
                None
                if state.get("prev_local_pq_priv") is None
                else _b64d(
                    str(state["prev_local_pq_priv"]),
                    MLKEM768_PRIV_LEN,
                    "prev_local_pq_priv",
                )
            ),
            remote_dh_pub=(
                None
                if state.get("remote_dh_pub") is None
                else _b64d(str(state["remote_dh_pub"]), X25519_PUB_LEN, "remote_dh_pub")
            ),
            remote_pq_pub=(
                None
                if state.get("remote_pq_pub") is None
                else _b64d(str(state["remote_pq_pub"]), MLKEM768_PUB_LEN, "remote_pq_pub")
            ),
            send_chain_key=(
                None
                if state.get("send_chain_key") is None
                else _b64d(str(state["send_chain_key"]), _KEY_LEN, "send_chain_key")
            ),
            recv_chain_key=(
                None
                if state.get("recv_chain_key") is None
                else _b64d(str(state["recv_chain_key"]), _KEY_LEN, "recv_chain_key")
            ),
            send_n=int(state["send_n"]),
            recv_n=int(state["recv_n"]),
            prev_chain_len=int(state["prev_chain_len"]),
            dh_turn=int(state["dh_turn"]),
            turns_since_pq=int(state["turns_since_pq"]),
            pq_epoch=int(state["pq_epoch"]),
            remote_pq_epoch=int(state["remote_pq_epoch"]),
            kem_interval=int(state["kem_interval"]),
            skipped_keys=skipped,
            pending_pqxdh_init=(
                state.get("pending_pqxdh_init")
                if isinstance(state.get("pending_pqxdh_init"), Mapping)
                else None
            ),
        )

    def wipe(self) -> None:
        """Zeroize all secret material held by the ratchet session."""
        _wipe(self._root_key)
        _wipe(self._local_dh_priv)
        _wipe(self._local_pq_priv)
        _wipe(self._prev_local_pq_priv)
        self._prev_local_pq_priv = None
        _wipe(self._send_chain_key)
        _wipe(self._recv_chain_key)
        _wipe_mapping(self._skipped_keys)
        self._wiped = True


__all__ = [
    "MAX_SKIPPED_CHAIN_KEYS",
    "MSG_RATCHET_AAD_PREFIX",
    "MSG_RATCHET_STEP_INFO",
    "PQXDH_SALT",
    "PREKEY_SIG_DOMAIN",
    "SENDER_CHAIN_INIT_PREFIX",
    "SPQR_CHAIN_STEP_INFO",
    "SPQR_DH_RATCHET_INFO",
    "SPQR_KEM_INTERVAL",
    "SPQR_PQ_RATCHET_INFO",
    "OneTimePrekeyRecord",
    "PqxdhBundle",
    "PqxdhInitHeader",
    "PqxdhInitResult",
    "PqxdhPrekeyManager",
    "RatchetError",
    "RatchetedMessage",
    "ReplayOrExpiredKeyError",
    "SenderChainRatchet",
    "SkippedKeyLimitError",
    "SpqrCiphertext",
    "SpqrDoubleRatchet",
    "SpqrHeader",
    "build_msg_ratchet_aad",
    "build_prekey_sig_payload",
    "derive_pqxdh_sk",
    "derive_sender_chain_key_0",
    "step_sender_chain_key",
    "step_spqr_chain",
    "step_spqr_dh_ratchet",
    "step_spqr_pq_ratchet",
]
