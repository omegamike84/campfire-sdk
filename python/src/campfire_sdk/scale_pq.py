"""Phase 16 Wave 16.1 — Post-Quantum Scaling Primitives for Campfire.

Implements the canonical Phase 16 wire & cryptographic spec matching
``vectors/pqc_scale_v2_vectors.json`` byte-for-byte:

1. **Merkle-Batch CEK Envelope Signing** (``pqc_merkle_batch_v1``):
   - Aggregates ``N`` CEK envelopes into a SHA-384 Merkle tree with strict
     domain separation and odd-trailing-node promotion (no duplication).
   - Signs the 92-byte root payload ONCE with Hybrid ``Ed25519 + ML-DSA-65``
     under ``CEK_MERKLE_BATCH_SIG_DOMAIN`` (single domain prefix — never
     double-prefixed with ``MSG_SIG_DOMAIN``).
   - Strict proof depth/format checks and constant-time root comparison.

2. **Hybrid PQ-TreeKEM (``O(log D)``)** (``mlkem768-mldsa65-aes256gcm-treekem-v2``):
   - Left-balanced complete binary tree array indexing (root=0, left=2*i+1,
     right=2*i+2, parent=(i-1)//2, leaf k at (capacity-1)+k).
   - Path updates derive ancestor secrets via ``HKDF-SHA384``, generate fresh
     Hybrid ``X25519 + ML-KEM-768`` node keypairs encrypted with ``AES-256-GCM``,
     and wrap ancestor ``path_secret``s to the minimal non-blank uncontaminated
     resolution of each copath sibling.
   - Single Hybrid ``Ed25519 + ML-DSA-65`` commit signature over canonical
     JSON under ``TREEKEM_COMMIT_SIG_DOMAIN`` (single domain prefix).

Apache-2.0 License.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from uuid import UUID

from campfire_sdk.crypto import (
    AES256GCM_KEY_LEN,
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PRIV_LEN,
    HYBRID_KEM_PUB_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PRIV_LEN,
    HYBRID_SIG_PUB_LEN,
    CampfireCryptoError,
    DecryptionError,
    _zero_bytearray,
    aead_decrypt,
    aead_encrypt,
    b64_decode,
    b64_encode,
    build_cek_envelope_aad,
    canonical_json_utf8,
    hkdf_sha384,
    kem_decapsulate,
    kem_encapsulate,
    kem_keygen,
    kem_public_from_private,
    sig_sign,
    sig_verify,
)

# ---------------------------------------------------------------------------
# Canonical Phase 16 Constants
# ---------------------------------------------------------------------------

PQC_MERKLE_BATCH_PROFILE: Final[str] = "pqc_merkle_batch_v1"
CEK_MERKLE_LEAF_DOMAIN: Final[bytes] = b"campfire-cek-merkle-leaf-v1|"
CEK_MERKLE_NODE_DOMAIN: Final[bytes] = b"campfire-cek-merkle-node-v1|"
CEK_MERKLE_BATCH_SIG_DOMAIN: Final[bytes] = b"campfire-cek-merkle-batch-sig-v1|"

SHA384_DIGEST_LEN: Final[int] = 48
SHA384_HEX_LEN: Final[int] = 96
MAX_MERKLE_PROOF_DEPTH: Final[int] = 32
_HEX96_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")

PQC_SUITE_TREEKEM_V2: Final[str] = "mlkem768-mldsa65-aes256gcm-treekem-v2"
TREEKEM_PATH_INFO: Final[bytes] = b"campfire-treekem-path-v2|"
TREEKEM_CEK_INFO: Final[bytes] = b"campfire-treekem-cek-v2|"
TREEKEM_NODE_PRIV_INFO: Final[bytes] = b"campfire-treekem-node-priv-key-v2|"
TREEKEM_NODE_PRIV_AAD_PREFIX: Final[bytes] = b"campfire-treekem-node-priv-v2|"
TREEKEM_WRAP_INFO: Final[bytes] = b"campfire-treekem-wrap-v2|"
TREEKEM_WRAP_AAD_PREFIX: Final[bytes] = b"campfire-treekem-wrap-aad-v2|"
TREEKEM_COMMIT_SIG_DOMAIN: Final[bytes] = b"campfire-treekem-commit-sig-v2|"

_EXACT_PROOF_STEP_KEYS: Final[frozenset[str]] = frozenset({"hash", "side"})
_EXACT_UPDATED_NODE_KEYS: Final[frozenset[str]] = frozenset(
    {"node_idx", "node_pub_b64", "encrypted_node_priv_b64"}
)
_EXACT_COPATH_CT_KEYS: Final[frozenset[str]] = frozenset(
    {"node_idx", "target_node_idx", "kem_ciphertext_b64", "wrapped_path_secret_b64"}
)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _uuid_to_bytes16(value: str | bytes, field_name: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 16:
            raise ValueError(f"{field_name} bytes must be 16 bytes, got {len(raw)}")
        return raw
    if isinstance(value, str):
        return UUID(value.strip()).bytes
    raise TypeError(f"{field_name} must be a UUID string or 16 bytes")


def _extract_bytes(
    value: bytes | bytearray | str, field_name: str, *, is_b64: bool = True
) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str) and is_b64:
        return b64_decode(value)
    raise TypeError(f"{field_name} must be bytes or base64 str")


# ---------------------------------------------------------------------------
# 1. Merkle-Batch CEK Envelope Signing (pqc_merkle_batch_v1)
# ---------------------------------------------------------------------------


def build_cek_envelope_sig_payload(
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    kem_ciphertext: bytes,
    wrapped_cek: bytes,
) -> bytes:
    """Build the canonical per-envelope signature payload matching ``crypto.py`` & ``pqc.py``."""
    aad = build_cek_envelope_aad(channel_id, epoch, sender_device_id, recipient_device_id)
    return aad + b"|" + kem_ciphertext + wrapped_cek


def compute_merkle_leaf_hash(envelope_sig_payload: bytes) -> bytes:
    """Compute the 48-byte domain-separated SHA-384 Merkle leaf hash."""
    return hashlib.sha384(CEK_MERKLE_LEAF_DOMAIN + envelope_sig_payload).digest()


def compute_merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute the 48-byte domain-separated SHA-384 Merkle internal node hash."""
    if len(left) != SHA384_DIGEST_LEN or len(right) != SHA384_DIGEST_LEN:
        raise ValueError("Merkle node inputs must both be 48 bytes")
    return hashlib.sha384(CEK_MERKLE_NODE_DOMAIN + left + right).digest()


def build_merkle_root_sig_payload(
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    merkle_root: bytes,
    leaf_count: int,
) -> bytes:
    """Build the canonical 92-byte Merkle-batch root signature payload."""
    if not _is_strict_int(epoch) or epoch < 1 or epoch > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"epoch must be an integer in [1, 2^64-1], got {epoch!r}")
    if not _is_strict_int(leaf_count) or leaf_count < 1 or leaf_count > 0xFFFFFFFF:
        raise ValueError(f"leaf_count must be an integer in [1, 2^32-1], got {leaf_count!r}")
    if len(merkle_root) != SHA384_DIGEST_LEN:
        raise ValueError(f"merkle_root must be {SHA384_DIGEST_LEN} bytes, got {len(merkle_root)}")
    ch_bytes = _uuid_to_bytes16(channel_id, "channel_id")
    sender_bytes = _uuid_to_bytes16(sender_device_id, "sender_device_id")
    return (
        ch_bytes
        + struct.pack(">Q", epoch)
        + sender_bytes
        + merkle_root
        + struct.pack(">I", leaf_count)
    )


def max_merkle_proof_depth(leaf_count: int) -> int:
    """Return maximum valid Merkle proof length for ``leaf_count`` leaves."""
    if not _is_strict_int(leaf_count) or leaf_count < 1:
        raise ValueError(f"leaf_count must be a positive integer, got {leaf_count!r}")
    return (leaf_count - 1).bit_length()


def _compute_tree_and_proofs(
    leaf_hashes: Sequence[bytes],
) -> tuple[bytes, list[list[dict[str, str]]]]:
    """Build Merkle tree with odd trailing node promotion (never duplicated)."""
    n = len(leaf_hashes)
    if n < 1:
        raise ValueError("leaf_hashes must be non-empty")
    for h in leaf_hashes:
        if len(h) != SHA384_DIGEST_LEN:
            raise ValueError(f"Each leaf hash must be {SHA384_DIGEST_LEN} bytes")

    levels: list[list[bytes]] = [list(leaf_hashes)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt: list[bytes] = []
        i = 0
        while i < len(cur):
            if i + 1 < len(cur):
                nxt.append(compute_merkle_node_hash(cur[i], cur[i + 1]))
            else:
                # Odd trailing node promoted as-is (do NOT duplicate).
                nxt.append(cur[i])
            i += 2
        levels.append(nxt)

    root = levels[-1][0]
    proofs: list[list[dict[str, str]]] = []
    for leaf_idx in range(n):
        idx = leaf_idx
        proof: list[dict[str, str]] = []
        for level in levels[:-1]:
            if idx % 2 == 0:
                if idx + 1 < len(level):
                    proof.append({"hash": level[idx + 1].hex(), "side": "R"})
            else:
                proof.append({"hash": level[idx - 1].hex(), "side": "L"})
            idx //= 2
        proofs.append(proof)
    return root, proofs


def _parse_envelope_fields(env: Mapping[str, Any]) -> tuple[str, bytes, bytes]:
    rec_raw = env.get("recipient_device_id")
    if not isinstance(rec_raw, str) or not rec_raw.strip():
        raise ValueError("Envelope missing non-empty recipient_device_id")
    rec_id = rec_raw.strip().lower()

    if "kem_ciphertext" in env:
        kem_ct = _extract_bytes(env["kem_ciphertext"], "kem_ciphertext")
    elif "kem_ciphertext_b64" in env:
        kem_ct = _extract_bytes(env["kem_ciphertext_b64"], "kem_ciphertext_b64")
    else:
        raise ValueError("Envelope missing kem_ciphertext / kem_ciphertext_b64")

    if "wrapped_cek" in env:
        wrapped = _extract_bytes(env["wrapped_cek"], "wrapped_cek")
    elif "wrapped_cek_b64" in env:
        wrapped = _extract_bytes(env["wrapped_cek_b64"], "wrapped_cek_b64")
    else:
        raise ValueError("Envelope missing wrapped_cek / wrapped_cek_b64")

    if len(kem_ct) != HYBRID_KEM_CT_LEN:
        raise ValueError(f"kem_ciphertext must be {HYBRID_KEM_CT_LEN} bytes, got {len(kem_ct)}")
    if len(wrapped) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise ValueError("wrapped_cek shorter than nonce + GCM tag")
    return rec_id, kem_ct, wrapped


def build_merkle_envelope_batch(
    *,
    channel_id: str,
    epoch: int,
    sender_device_id: str,
    envelopes: Sequence[Mapping[str, Any]],
    sender_ik_sig_priv: bytes,
) -> dict[str, Any]:
    """Build and single-sign a ``pqc_merkle_batch_v1`` CEK envelope batch."""
    if not envelopes:
        raise ValueError("envelopes must be non-empty")
    if not _is_strict_int(epoch) or epoch < 1:
        raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
    if len(sender_ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(
            f"sender_ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(sender_ik_sig_priv)}"
        )
    ch_norm = channel_id.strip().lower()
    sender_norm = sender_device_id.strip().lower()

    seen_recipients: set[str] = set()
    leaf_hashes: list[bytes] = []
    out_envelopes: list[dict[str, Any]] = []

    for env in envelopes:
        rec_id, kem_ct, wrapped = _parse_envelope_fields(env)
        if rec_id in seen_recipients:
            raise ValueError(f"Duplicate recipient_device_id in Merkle batch: {rec_id}")
        seen_recipients.add(rec_id)
        sig_payload = build_cek_envelope_sig_payload(
            ch_norm, epoch, sender_norm, rec_id, kem_ct, wrapped
        )
        leaf_hash = compute_merkle_leaf_hash(sig_payload)
        leaf_hashes.append(leaf_hash)
        out_envelopes.append(
            {
                "recipient_device_id": rec_id,
                "kem_ciphertext_b64": b64_encode(kem_ct),
                "wrapped_cek_b64": b64_encode(wrapped),
                "leaf_hash_hex": leaf_hash.hex(),
            }
        )

    leaf_count = len(leaf_hashes)
    merkle_root, proofs = _compute_tree_and_proofs(leaf_hashes)
    for item, proof in zip(out_envelopes, proofs, strict=True):
        item["merkle_proof"] = proof

    root_sig_payload = build_merkle_root_sig_payload(
        ch_norm, epoch, sender_norm, merkle_root, leaf_count
    )
    # Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
    batch_sig = sig_sign(
        sender_ik_sig_priv, root_sig_payload, domain_prefix=CEK_MERKLE_BATCH_SIG_DOMAIN
    )

    return {
        "profile": PQC_MERKLE_BATCH_PROFILE,
        "mode": "merkle_batch",
        "channel_id": ch_norm,
        "epoch": epoch,
        "sender_device_id": sender_norm,
        "leaf_count": leaf_count,
        "merkle_root_hex": merkle_root.hex(),
        "batch_sig_b64": b64_encode(batch_sig),
        "envelopes": out_envelopes,
    }


def _normalize_expected_root(merkle_root: bytes | str) -> bytes | None:
    if isinstance(merkle_root, (bytes, bytearray)):
        raw = bytes(merkle_root)
        return raw if len(raw) == SHA384_DIGEST_LEN else None
    if isinstance(merkle_root, str) and _HEX96_LOWER_RE.match(merkle_root):
        return bytes.fromhex(merkle_root)
    return None


def verify_merkle_envelope_proof(
    envelope_sig_payload: bytes,
    merkle_proof: Sequence[Mapping[str, Any]],
    merkle_root: bytes | str,
    *,
    leaf_count: int | None = None,
) -> bool:
    """Verify a single CEK envelope's Merkle inclusion proof strictly and in constant time."""
    expected_root = _normalize_expected_root(merkle_root)
    if expected_root is None:
        return False
    if not isinstance(merkle_proof, Sequence) or isinstance(merkle_proof, (str, bytes, bytearray)):
        return False
    if len(merkle_proof) > MAX_MERKLE_PROOF_DEPTH:
        return False
    if leaf_count is not None:
        if not _is_strict_int(leaf_count) or leaf_count < 1:
            return False
        if len(merkle_proof) > max_merkle_proof_depth(leaf_count):
            return False

    cur = compute_merkle_leaf_hash(envelope_sig_payload)
    for step in merkle_proof:
        if not isinstance(step, Mapping) or set(step.keys()) != _EXACT_PROOF_STEP_KEYS:
            return False
        sib_hex = step.get("hash")
        side = step.get("side")
        if not isinstance(sib_hex, str) or not _HEX96_LOWER_RE.match(sib_hex):
            return False
        if side not in ("L", "R"):
            return False
        sibling = bytes.fromhex(sib_hex)
        if side == "L":
            cur = compute_merkle_node_hash(sibling, cur)
        else:
            cur = compute_merkle_node_hash(cur, sibling)

    return hmac.compare_digest(cur, expected_root)


def verify_merkle_envelope_batch(
    *,
    channel_id: str,
    epoch: int,
    sender_device_id: str,
    merkle_root: bytes | str,
    batch_sig: bytes | str,
    leaf_count: int,
    sender_ik_sig_pub: bytes,
    envelopes: Sequence[Mapping[str, Any]] | None = None,
) -> bool:
    """Verify a Merkle batch root signature and (if provided) every envelope proof & root."""
    if len(sender_ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        return False
    expected_root = _normalize_expected_root(merkle_root)
    if expected_root is None:
        return False
    try:
        sig_bytes = _extract_bytes(batch_sig, "batch_sig")
    except (ValueError, TypeError):
        return False
    if len(sig_bytes) != HYBRID_SIG_LEN:
        return False
    try:
        root_sig_payload = build_merkle_root_sig_payload(
            channel_id, epoch, sender_device_id, expected_root, leaf_count
        )
    except (ValueError, TypeError):
        return False

    # Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
    if not sig_verify(
        sender_ik_sig_pub,
        root_sig_payload,
        sig_bytes,
        domain_prefix=CEK_MERKLE_BATCH_SIG_DOMAIN,
    ):
        return False

    if envelopes is None:
        return True

    if len(envelopes) != leaf_count:
        return False

    ch_norm = channel_id.strip().lower()
    sender_norm = sender_device_id.strip().lower()
    seen_recipients: set[str] = set()
    leaf_hashes: list[bytes] = []

    for env in envelopes:
        try:
            rec_id, kem_ct, wrapped = _parse_envelope_fields(env)
        except (ValueError, TypeError):
            return False
        if rec_id in seen_recipients:
            return False
        seen_recipients.add(rec_id)
        sig_payload = build_cek_envelope_sig_payload(
            ch_norm, epoch, sender_norm, rec_id, kem_ct, wrapped
        )
        proof = env.get("merkle_proof")
        if proof is not None and not verify_merkle_envelope_proof(
            sig_payload, proof, expected_root, leaf_count=leaf_count
        ):
            return False
        leaf_hashes.append(compute_merkle_leaf_hash(sig_payload))

    computed_root, _ = _compute_tree_and_proofs(leaf_hashes)
    return hmac.compare_digest(computed_root, expected_root)


# ---------------------------------------------------------------------------
# 2. Hybrid PQ-TreeKEM (O(log D)) Profile
# ---------------------------------------------------------------------------


def treekem_capacity(leaf_count: int) -> int:
    """Return power-of-two capacity for a left-balanced complete binary tree."""
    if not _is_strict_int(leaf_count) or leaf_count < 1:
        raise ValueError(f"leaf_count must be an integer >= 1, got {leaf_count!r}")
    return 1 if leaf_count <= 1 else (1 << (leaf_count - 1).bit_length())


def treekem_max_node_index(leaf_count: int) -> int:
    """Return inclusive maximum node index ``2*capacity - 2``."""
    return 2 * treekem_capacity(leaf_count) - 2


def treekem_leaf_node_index(leaf_idx: int, leaf_count: int) -> int:
    """Return array node index for leaf ``leaf_idx`` (``0 <= leaf_idx < leaf_count``)."""
    if not _is_strict_int(leaf_idx) or leaf_idx < 0 or leaf_idx >= leaf_count:
        raise ValueError(f"leaf_idx must be in [0, {leaf_count - 1}], got {leaf_idx!r}")
    return (treekem_capacity(leaf_count) - 1) + leaf_idx


def treekem_parent(node_idx: int) -> int:
    if node_idx <= 0:
        raise ValueError("Root node 0 has no parent")
    return (node_idx - 1) // 2


def treekem_left(node_idx: int) -> int:
    return 2 * node_idx + 1


def treekem_right(node_idx: int) -> int:
    return 2 * node_idx + 2


def treekem_sibling(node_idx: int) -> int:
    if node_idx <= 0:
        raise ValueError("Root node 0 has no sibling")
    return node_idx + 1 if (node_idx % 2 == 1) else node_idx - 1


def treekem_direct_path(leaf_node_idx: int) -> list[int]:
    """Return ancestor node indices from ``leaf_node_idx``'s parent up to root ``0``."""
    path: list[int] = []
    curr = leaf_node_idx
    while curr > 0:
        curr = treekem_parent(curr)
        path.append(curr)
    return path


def _derive_path_secret(prev_secret: bytes, channel_id: str, epoch: int, node_idx: int) -> bytes:
    info = TREEKEM_PATH_INFO + f"{channel_id}|{epoch}|{node_idx}".encode("ascii")
    return hkdf_sha384(ikm=prev_secret, salt=b"", info=info, length=AES256GCM_KEY_LEN)


def _derive_node_priv_key(path_secret: bytes) -> bytes:
    return hkdf_sha384(
        ikm=path_secret, salt=b"", info=TREEKEM_NODE_PRIV_INFO, length=AES256GCM_KEY_LEN
    )


def _node_priv_aad(channel_id: str, epoch: int, node_idx: int) -> bytes:
    return TREEKEM_NODE_PRIV_AAD_PREFIX + f"{channel_id}|{epoch}|{node_idx}".encode("ascii")


def _wrap_aad(channel_id: str, epoch: int, node_idx: int, target_node_idx: int) -> bytes:
    return (
        TREEKEM_WRAP_AAD_PREFIX
        + f"{channel_id}|{epoch}|{node_idx}|{target_node_idx}".encode("ascii")
    )


def _derive_treekem_cek(root_secret: bytes, channel_id: str, epoch: int) -> bytes:
    info = TREEKEM_CEK_INFO + f"{channel_id}|{epoch}".encode("ascii")
    return hkdf_sha384(ikm=root_secret, salt=b"", info=info, length=AES256GCM_KEY_LEN)


def _dirty_nodes_for_removals(removed_leaf_indices: Sequence[int], leaf_count: int) -> set[int]:
    dirty: set[int] = set()
    for r_leaf in removed_leaf_indices:
        node = treekem_leaf_node_index(r_leaf, leaf_count)
        while True:
            if node in dirty:
                break
            dirty.add(node)
            if node == 0:
                break
            node = treekem_parent(node)
    return dirty


def resolve_copath_node(
    node_idx: int,
    *,
    leaf_count: int,
    node_pubs: Mapping[int, bytes],
    dirty_nodes: set[int],
) -> list[int]:
    """Return minimal non-blank uncontaminated resolution node indices under ``node_idx``."""
    max_idx = treekem_max_node_index(leaf_count)
    capacity = treekem_capacity(leaf_count)
    if node_idx < 0 or node_idx > max_idx:
        return []

    out: list[int] = []
    stack: list[int] = [node_idx]
    while stack:
        curr = stack.pop()
        if curr > max_idx:
            continue
        is_leaf = curr >= capacity - 1
        if is_leaf:
            leaf_idx = curr - (capacity - 1)
            if leaf_idx >= leaf_count:
                continue
            if curr in dirty_nodes:
                continue
            if curr in node_pubs:
                out.append(curr)
            continue
        if curr not in dirty_nodes and curr in node_pubs:
            out.append(curr)
            continue
        # Push right first so left is popped first (deterministic left-to-right order).
        stack.append(treekem_right(curr))
        stack.append(treekem_left(curr))
    return out


def build_treekem_commit_sig_payload(
    *,
    channel_id: str,
    epoch: int,
    leaf_count: int,
    sender_device_id: str,
    removed_leaf_indices: Sequence[int],
    updated_nodes: Sequence[Mapping[str, Any]],
    copath_ciphertexts: Sequence[Mapping[str, Any]],
) -> bytes:
    """Build canonical UTF-8 JSON bytes signed under ``TREEKEM_COMMIT_SIG_DOMAIN``."""
    sorted_updated = sorted(
        (
            {
                "encrypted_node_priv_b64": str(n["encrypted_node_priv_b64"]),
                "node_idx": int(n["node_idx"]),
                "node_pub_b64": str(n["node_pub_b64"]),
            }
            for n in updated_nodes
        ),
        key=lambda item: item["node_idx"],
    )
    sorted_copath = sorted(
        (
            {
                "kem_ciphertext_b64": str(c["kem_ciphertext_b64"]),
                "node_idx": int(c["node_idx"]),
                "target_node_idx": int(c["target_node_idx"]),
                "wrapped_path_secret_b64": str(c["wrapped_path_secret_b64"]),
            }
            for c in copath_ciphertexts
        ),
        key=lambda item: (item["node_idx"], item["target_node_idx"]),
    )
    canonical_obj = {
        "channel_id": channel_id,
        "copath_ciphertexts": sorted_copath,
        "epoch": epoch,
        "leaf_count": leaf_count,
        "removed_leaf_indices": sorted(set(int(i) for i in removed_leaf_indices)),
        "sender_device_id": sender_device_id,
        "updated_nodes": sorted_updated,
    }
    return canonical_json_utf8(canonical_obj)


@dataclass
class TreeKemState:
    """Local state for a channel's Hybrid PQ-TreeKEM group."""

    channel_id: str
    epoch: int
    leaf_count: int
    node_pubs: dict[int, bytes] = field(default_factory=dict)
    own_leaf_idx: int | None = None
    node_privs: dict[int, bytes] = field(default_factory=dict)

    def clone(self) -> TreeKemState:
        return TreeKemState(
            channel_id=self.channel_id,
            epoch=self.epoch,
            leaf_count=self.leaf_count,
            node_pubs=dict(self.node_pubs),
            own_leaf_idx=self.own_leaf_idx,
            node_privs=dict(self.node_privs),
        )


def _apply_blanking_and_updates(
    state: TreeKemState,
    *,
    epoch: int,
    leaf_count: int,
    removed_leaf_indices: Sequence[int],
    updated_node_pubs: Mapping[int, bytes],
) -> TreeKemState:
    new_state = state.clone()
    new_state.epoch = epoch
    new_state.leaf_count = leaf_count
    dirty = _dirty_nodes_for_removals(removed_leaf_indices, leaf_count)
    for idx in dirty:
        new_state.node_pubs.pop(idx, None)
        new_state.node_privs.pop(idx, None)
    for idx, pub in updated_node_pubs.items():
        new_state.node_pubs[idx] = pub
    return new_state


def create_treekem_commit(
    state: TreeKemState,
    *,
    updater_leaf_idx: int,
    epoch: int,
    sender_device_id: str,
    sender_ik_sig_priv: bytes,
    removed_leaf_indices: Sequence[int] = (),
    leaf_secret: bytes | None = None,
) -> tuple[dict[str, Any], bytes, TreeKemState]:
    """Create a signed Hybrid PQ-TreeKEM commit, returning ``(commit_payload, cek, new_state)``."""
    ch_norm = state.channel_id.strip().lower()
    sender_norm = sender_device_id.strip().lower()
    if not ch_norm or not sender_norm:
        raise ValueError("channel_id and sender_device_id must be non-empty")
    if not _is_strict_int(epoch) or epoch < 1:
        raise ValueError(f"epoch must be an integer >= 1, got {epoch!r}")
    if len(sender_ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(
            f"sender_ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(sender_ik_sig_priv)}"
        )

    leaf_count = state.leaf_count
    updater_node_idx = treekem_leaf_node_index(updater_leaf_idx, leaf_count)

    removed_set: set[int] = set()
    for r in removed_leaf_indices:
        if not _is_strict_int(r) or r < 0 or r >= leaf_count:
            raise ValueError(f"removed leaf index out of range: {r!r}")
        if r == updater_leaf_idx:
            raise ValueError("Updater leaf cannot remove itself")
        removed_set.add(r)

    if leaf_secret is None:
        curr_secret = os.urandom(AES256GCM_KEY_LEN)
    else:
        if len(leaf_secret) != AES256GCM_KEY_LEN:
            raise ValueError(f"leaf_secret must be {AES256GCM_KEY_LEN} bytes")
        curr_secret = bytes(leaf_secret)

    # Note: CPython `bytes` returned by underlying crypto primitives are immutable
    # and cannot be overwritten in-place; we mirror intermediate secrets into mutable
    # `bytearray` buffers and zeroize those before returning or on error.
    curr_secret_buf = bytearray(curr_secret)
    dirty = _dirty_nodes_for_removals(sorted(removed_set), leaf_count)

    updated_nodes: list[dict[str, Any]] = []
    copath_ciphertexts: list[dict[str, Any]] = []
    new_node_pubs: dict[int, bytes] = {}
    new_node_privs: dict[int, bytes] = {}

    try:
        child = updater_node_idx
        while child > 0:
            u = treekem_parent(child)
            sib = treekem_sibling(child)

            next_secret = _derive_path_secret(bytes(curr_secret_buf), ch_norm, epoch, u)
            _zero_bytearray(curr_secret_buf)
            curr_secret_buf = bytearray(next_secret)

            # Generate fresh Hybrid X25519 + ML-KEM-768 keypair for ancestor node u.
            kp = kem_keygen()
            new_node_pubs[u] = kp.public_key
            new_node_privs[u] = kp.private_key

            enc_key_buf = bytearray(_derive_node_priv_key(bytes(curr_secret_buf)))
            try:
                nonce = os.urandom(AES256GCM_NONCE_LEN)
                enc_priv = nonce + aead_encrypt(
                    bytes(enc_key_buf), nonce, kp.private_key, _node_priv_aad(ch_norm, epoch, u)
                )
            finally:
                _zero_bytearray(enc_key_buf)
            updated_nodes.append(
                {
                    "node_idx": u,
                    "node_pub_b64": b64_encode(kp.public_key),
                    "encrypted_node_priv_b64": b64_encode(enc_priv),
                }
            )

            targets = resolve_copath_node(
                sib, leaf_count=leaf_count, node_pubs=state.node_pubs, dirty_nodes=dirty
            )
            for target in targets:
                target_pub = state.node_pubs[target]
                kem_ct, kem_ss = kem_encapsulate(target_pub)
                kem_ss_buf = bytearray(kem_ss)
                wrap_key_buf = bytearray()
                try:
                    wrap_key_buf = bytearray(
                        hkdf_sha384(
                            ikm=bytes(kem_ss_buf),
                            salt=b"",
                            info=TREEKEM_WRAP_INFO,
                            length=AES256GCM_KEY_LEN,
                        )
                    )
                    wrap_nonce = os.urandom(AES256GCM_NONCE_LEN)
                    wrapped_secret = wrap_nonce + aead_encrypt(
                        bytes(wrap_key_buf),
                        wrap_nonce,
                        bytes(curr_secret_buf),
                        _wrap_aad(ch_norm, epoch, u, target),
                    )
                finally:
                    _zero_bytearray(kem_ss_buf)
                    _zero_bytearray(wrap_key_buf)
                copath_ciphertexts.append(
                    {
                        "node_idx": u,
                        "target_node_idx": target,
                        "kem_ciphertext_b64": b64_encode(kem_ct),
                        "wrapped_path_secret_b64": b64_encode(wrapped_secret),
                    }
                )

            child = u

        cek = _derive_treekem_cek(bytes(curr_secret_buf), ch_norm, epoch)
    finally:
        _zero_bytearray(curr_secret_buf)

    updated_nodes.sort(key=lambda item: item["node_idx"])
    copath_ciphertexts.sort(key=lambda item: (item["node_idx"], item["target_node_idx"]))
    sorted_removed = sorted(removed_set)

    sig_payload = build_treekem_commit_sig_payload(
        channel_id=ch_norm,
        epoch=epoch,
        leaf_count=leaf_count,
        sender_device_id=sender_norm,
        removed_leaf_indices=sorted_removed,
        updated_nodes=updated_nodes,
        copath_ciphertexts=copath_ciphertexts,
    )
    # Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
    sig = sig_sign(sender_ik_sig_priv, sig_payload, domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN)

    commit_payload: dict[str, Any] = {
        "pqc_suite_version": PQC_SUITE_TREEKEM_V2,
        "channel_id": ch_norm,
        "epoch": epoch,
        "leaf_count": leaf_count,
        "sender_device_id": sender_norm,
        "removed_leaf_indices": sorted_removed,
        "updated_nodes": updated_nodes,
        "copath_ciphertexts": copath_ciphertexts,
        "sender_sig_b64": b64_encode(sig),
    }

    new_state = _apply_blanking_and_updates(
        state,
        epoch=epoch,
        leaf_count=leaf_count,
        removed_leaf_indices=sorted_removed,
        updated_node_pubs=new_node_pubs,
    )
    new_state.node_privs.update(new_node_privs)
    return commit_payload, cek, new_state


def _find_reinserted_removed_leaf_node(
    removed_leaf_indices: Sequence[int],
    updated_nodes: Sequence[Mapping[str, Any]],
    leaf_count: int,
) -> int | None:
    """Return first leaf node index in both ``removed_leaf_indices`` and ``updated_nodes``."""
    if not removed_leaf_indices:
        return None
    capacity = treekem_capacity(leaf_count)
    removed_nodes = {(capacity - 1) + r for r in removed_leaf_indices}
    for item in updated_nodes:
        n_idx = item.get("node_idx")
        if _is_strict_int(n_idx) and n_idx in removed_nodes:
            return n_idx
    return None


def _validate_commit_structure(
    commit_payload: Mapping[str, Any], *, check_removed_updates: bool = True
) -> bool:
    if not isinstance(commit_payload, Mapping):
        return False
    ch = commit_payload.get("channel_id")
    sender = commit_payload.get("sender_device_id")
    epoch = commit_payload.get("epoch")
    leaf_count = commit_payload.get("leaf_count")
    removed = commit_payload.get("removed_leaf_indices")
    updated = commit_payload.get("updated_nodes")
    copath = commit_payload.get("copath_ciphertexts")
    sig_b64 = commit_payload.get("sender_sig_b64")

    if (
        not isinstance(ch, str)
        or not ch.strip()
        or not isinstance(sender, str)
        or not sender.strip()
    ):
        return False
    if not _is_strict_int(epoch) or epoch < 1:
        return False
    if not _is_strict_int(leaf_count) or leaf_count < 1:
        return False
    if (
        not isinstance(removed, list)
        or not isinstance(updated, list)
        or not isinstance(copath, list)
    ):
        return False
    if not isinstance(sig_b64, str):
        return False

    max_idx = treekem_max_node_index(leaf_count)
    seen_removed: set[int] = set()
    for r in removed:
        if not _is_strict_int(r) or r < 0 or r >= leaf_count or r in seen_removed:
            return False
        seen_removed.add(r)

    seen_updated: set[int] = set()
    for item in updated:
        if not isinstance(item, Mapping) or set(item.keys()) != _EXACT_UPDATED_NODE_KEYS:
            return False
        n_idx = item.get("node_idx")
        if not _is_strict_int(n_idx) or n_idx < 0 or n_idx > max_idx or n_idx in seen_updated:
            return False
        seen_updated.add(n_idx)
        if not isinstance(item.get("node_pub_b64"), str) or not isinstance(
            item.get("encrypted_node_priv_b64"), str
        ):
            return False

    seen_pairs: set[tuple[int, int]] = set()
    for ct in copath:
        if not isinstance(ct, Mapping) or set(ct.keys()) != _EXACT_COPATH_CT_KEYS:
            return False
        n_idx = ct.get("node_idx")
        t_idx = ct.get("target_node_idx")
        if (
            not _is_strict_int(n_idx)
            or not _is_strict_int(t_idx)
            or n_idx < 0
            or n_idx > max_idx
            or t_idx < 0
            or t_idx > max_idx
        ):
            return False
        pair = (n_idx, t_idx)
        if pair in seen_pairs:
            return False
        seen_pairs.add(pair)
        if not isinstance(ct.get("kem_ciphertext_b64"), str) or not isinstance(
            ct.get("wrapped_path_secret_b64"), str
        ):
            return False
    return not (
        check_removed_updates
        and _find_reinserted_removed_leaf_node(removed, updated, leaf_count) is not None
    )


def _verify_treekem_commit_sig_internal(
    commit_payload: Mapping[str, Any],
    sender_ik_sig_pub: bytes,
    *,
    check_removed_updates: bool,
) -> bool:
    if len(sender_ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        return False
    if not _validate_commit_structure(
        commit_payload, check_removed_updates=check_removed_updates
    ):
        return False
    try:
        sig = b64_decode(commit_payload["sender_sig_b64"])
    except (ValueError, TypeError):
        return False
    if len(sig) != HYBRID_SIG_LEN:
        return False

    sig_payload = build_treekem_commit_sig_payload(
        channel_id=commit_payload["channel_id"],
        epoch=commit_payload["epoch"],
        leaf_count=commit_payload["leaf_count"],
        sender_device_id=commit_payload["sender_device_id"],
        removed_leaf_indices=commit_payload["removed_leaf_indices"],
        updated_nodes=commit_payload["updated_nodes"],
        copath_ciphertexts=commit_payload["copath_ciphertexts"],
    )
    # Single domain prefix — NEVER double-prefix with MSG_SIG_DOMAIN!
    return sig_verify(
        sender_ik_sig_pub, sig_payload, sig, domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN
    )


def verify_treekem_commit_sig(
    commit_payload: Mapping[str, Any],
    sender_ik_sig_pub: bytes,
) -> bool:
    """Verify a TreeKEM commit's structural invariants and single Hybrid signature."""
    return _verify_treekem_commit_sig_internal(
        commit_payload, sender_ik_sig_pub, check_removed_updates=True
    )


def apply_treekem_commit(
    state: TreeKemState,
    commit_payload: Mapping[str, Any],
    sender_ik_sig_pub: bytes,
    *,
    verify_node_pub_binding: bool = True,
) -> tuple[bytes, TreeKemState]:
    """Verify and apply a TreeKEM commit for a remaining member, returning ``(cek, new_state)``."""
    if not _verify_treekem_commit_sig_internal(
        commit_payload, sender_ik_sig_pub, check_removed_updates=False
    ):
        raise DecryptionError("TreeKEM commit signature verification failed")

    ch_norm = str(commit_payload["channel_id"]).strip().lower()
    if ch_norm != state.channel_id.strip().lower():
        raise DecryptionError("TreeKEM commit channel_id mismatch")
    epoch = int(commit_payload["epoch"])
    if epoch <= state.epoch:
        raise DecryptionError(
            f"TreeKEM commit epoch {epoch} must be greater than current epoch {state.epoch}"
        )
    leaf_count = int(commit_payload["leaf_count"])
    removed_list = [int(i) for i in commit_payload["removed_leaf_indices"]]

    if state.own_leaf_idx is None:
        raise DecryptionError("TreeKemState.own_leaf_idx is required to apply commit")
    if state.own_leaf_idx in removed_list:
        raise DecryptionError(f"Leaf {state.own_leaf_idx} was removed in epoch {epoch}")

    reinserted_node = _find_reinserted_removed_leaf_node(
        removed_list, commit_payload["updated_nodes"], leaf_count
    )
    if reinserted_node is not None:
        raise DecryptionError(
            f"TreeKEM commit cannot re-insert removed leaf node {reinserted_node}"
        )

    updated_by_idx: dict[int, tuple[bytes, bytes]] = {}
    updated_pubs: dict[int, bytes] = {}
    for item in commit_payload["updated_nodes"]:
        n_idx = int(item["node_idx"])
        pub = b64_decode(item["node_pub_b64"])
        enc_priv = b64_decode(item["encrypted_node_priv_b64"])
        if len(pub) != HYBRID_KEM_PUB_LEN:
            raise DecryptionError(f"Invalid node_pub length at node {n_idx}")
        if len(enc_priv) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
            raise DecryptionError(f"Invalid encrypted_node_priv length at node {n_idx}")
        updated_by_idx[n_idx] = (pub, enc_priv)
        updated_pubs[n_idx] = pub

    my_node_idx = treekem_leaf_node_index(state.own_leaf_idx, leaf_count)
    my_path = [my_node_idx, *treekem_direct_path(my_node_idx)]
    path_pos = {node: idx for idx, node in enumerate(my_path)}

    # Index copath ciphertexts by (node_idx, target_node_idx).
    matched: tuple[int, int, Mapping[str, Any]] | None = None
    best_pos = len(my_path) + 1
    for ct in commit_payload["copath_ciphertexts"]:
        u = int(ct["node_idx"])
        target = int(ct["target_node_idx"])
        # Target must be strictly below u on our direct path.
        if (
            target in state.node_privs
            and target in path_pos
            and u in path_pos
            and path_pos[target] < path_pos[u]
            and path_pos[target] < best_pos
        ):
            best_pos = path_pos[target]
            matched = (u, target, ct)

    if matched is None:
        raise DecryptionError("No matching TreeKEM copath ciphertext found for member leaf")

    u, target, ct_entry = matched
    kem_ct = b64_decode(ct_entry["kem_ciphertext_b64"])
    wrapped_secret = b64_decode(ct_entry["wrapped_path_secret_b64"])
    if len(kem_ct) != HYBRID_KEM_CT_LEN:
        raise DecryptionError("Invalid TreeKEM copath kem_ciphertext length")
    if len(wrapped_secret) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise DecryptionError("Invalid TreeKEM wrapped_path_secret length")

    # Single O(1) Hybrid-KEM decapsulation + AES-GCM decrypt.
    # Mirror intermediate secrets into mutable bytearrays and zeroize on exit
    # (note: CPython immutable `bytes` returned by crypto primitives cannot be wiped in-place).
    target_priv = state.node_privs[target]
    target_pub = state.node_pubs.get(target)
    kem_ss_buf = bytearray(kem_decapsulate(target_priv, kem_ct, target_pub))
    wrap_key_buf = bytearray()
    curr_secret_buf = bytearray()
    try:
        wrap_key_buf = bytearray(
            hkdf_sha384(
                ikm=bytes(kem_ss_buf),
                salt=b"",
                info=TREEKEM_WRAP_INFO,
                length=AES256GCM_KEY_LEN,
            )
        )
        w_nonce = wrapped_secret[:AES256GCM_NONCE_LEN]
        w_ct = wrapped_secret[AES256GCM_NONCE_LEN:]
        curr_secret_buf = bytearray(
            aead_decrypt(bytes(wrap_key_buf), w_nonce, w_ct, _wrap_aad(ch_norm, epoch, u, target))
        )
    finally:
        _zero_bytearray(kem_ss_buf)
        _zero_bytearray(wrap_key_buf)

    if len(curr_secret_buf) != AES256GCM_KEY_LEN:
        _zero_bytearray(curr_secret_buf)
        raise DecryptionError(f"Unexpected TreeKEM path_secret length: {len(curr_secret_buf)}")

    # Advance O(log D) HKDF steps from u up to root 0 and decrypt ancestor node privkeys.
    new_node_privs: dict[int, bytes] = {}
    try:
        curr = u
        while True:
            if curr in updated_by_idx:
                pub, enc_priv = updated_by_idx[curr]
                enc_key_buf = bytearray(_derive_node_priv_key(bytes(curr_secret_buf)))
                try:
                    p_nonce = enc_priv[:AES256GCM_NONCE_LEN]
                    p_ct = enc_priv[AES256GCM_NONCE_LEN:]
                    node_priv = aead_decrypt(
                        bytes(enc_key_buf), p_nonce, p_ct, _node_priv_aad(ch_norm, epoch, curr)
                    )
                finally:
                    _zero_bytearray(enc_key_buf)
                if len(node_priv) != HYBRID_KEM_PRIV_LEN:
                    raise DecryptionError(f"Invalid decrypted node_priv length at node {curr}")
                if verify_node_pub_binding and not hmac.compare_digest(
                    kem_public_from_private(node_priv), pub
                ):
                    raise DecryptionError(
                        f"Decrypted node_priv does not match node_pub at node {curr}"
                    )
                new_node_privs[curr] = node_priv

            if curr == 0:
                break
            curr = treekem_parent(curr)
            next_secret = _derive_path_secret(bytes(curr_secret_buf), ch_norm, epoch, curr)
            _zero_bytearray(curr_secret_buf)
            curr_secret_buf = bytearray(next_secret)

        cek = _derive_treekem_cek(bytes(curr_secret_buf), ch_norm, epoch)
    finally:
        _zero_bytearray(curr_secret_buf)

    new_state = _apply_blanking_and_updates(
        state,
        epoch=epoch,
        leaf_count=leaf_count,
        removed_leaf_indices=removed_list,
        updated_node_pubs=updated_pubs,
    )
    new_state.node_privs.update(new_node_privs)
    return cek, new_state


__all__ = [
    "CEK_MERKLE_BATCH_SIG_DOMAIN",
    "CEK_MERKLE_LEAF_DOMAIN",
    "CEK_MERKLE_NODE_DOMAIN",
    "MAX_MERKLE_PROOF_DEPTH",
    "PQC_MERKLE_BATCH_PROFILE",
    "PQC_SUITE_TREEKEM_V2",
    "TREEKEM_CEK_INFO",
    "TREEKEM_COMMIT_SIG_DOMAIN",
    "TREEKEM_NODE_PRIV_AAD_PREFIX",
    "TREEKEM_NODE_PRIV_INFO",
    "TREEKEM_PATH_INFO",
    "TREEKEM_WRAP_AAD_PREFIX",
    "TREEKEM_WRAP_INFO",
    "CampfireCryptoError",
    "TreeKemState",
    "apply_treekem_commit",
    "build_cek_envelope_sig_payload",
    "build_merkle_envelope_batch",
    "build_merkle_root_sig_payload",
    "build_treekem_commit_sig_payload",
    "compute_merkle_leaf_hash",
    "compute_merkle_node_hash",
    "create_treekem_commit",
    "max_merkle_proof_depth",
    "resolve_copath_node",
    "treekem_capacity",
    "treekem_direct_path",
    "treekem_leaf_node_index",
    "treekem_left",
    "treekem_max_node_index",
    "treekem_parent",
    "treekem_right",
    "treekem_sibling",
    "verify_merkle_envelope_batch",
    "verify_merkle_envelope_proof",
    "verify_treekem_commit_sig",
]
