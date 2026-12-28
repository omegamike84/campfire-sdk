"""Local encrypted Hearth Keeper mirror with bounded quota and PQ integrity verification.

Apache-2.0 License.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from campfire_sdk import crypto

KEEPER_MIN_QUOTA_BYTES: Final[int] = 1 * 1024 * 1024 * 1024  # 1 GiB
KEEPER_MAX_QUOTA_BYTES: Final[int] = 50 * 1024 * 1024 * 1024  # 50 GiB
DEFAULT_KEEPER_QUOTA_BYTES: Final[int] = 5 * 1024 * 1024 * 1024  # 5 GiB

_SAFE_BLOB_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_HEX_SHA384_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{96}$")


class KeeperError(Exception):
    """Base error for Hearth Keeper mirror operations."""


class KeeperQuotaExceededError(KeeperError):
    """Raised when storing a log batch or encrypted blob would exceed the disk quota."""


class KeeperIntegrityError(KeeperError):
    """Raised when a replication log entry or encrypted blob fails integrity verification."""


def _validate_blob_id(blob_id: str) -> str:
    if (
        not isinstance(blob_id, str)
        or not blob_id
        or ".." in blob_id
        or "/" in blob_id
        or "\\" in blob_id
        or not _SAFE_BLOB_ID_RE.fullmatch(blob_id)
    ):
        raise KeeperError(f"Unsafe or invalid blob_id: {blob_id!r}")
    return blob_id


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class HearthKeeperMirror:
    """Zero-knowledge local mirror storing verified hash-chained logs and ``.enc`` blobs."""

    def __init__(
        self,
        root_dir: str | Path,
        *,
        quota_bytes: int = DEFAULT_KEEPER_QUOTA_BYTES,
        min_quota_bytes: int = KEEPER_MIN_QUOTA_BYTES,
        max_quota_bytes: int = KEEPER_MAX_QUOTA_BYTES,
        community_id: str | None = None,
        server_sig_pub: bytes | str | None = None,
    ) -> None:
        if (
            isinstance(min_quota_bytes, bool)
            or not isinstance(min_quota_bytes, int)
            or min_quota_bytes < 1
        ):
            raise ValueError("min_quota_bytes must be a positive integer")
        if (
            isinstance(max_quota_bytes, bool)
            or not isinstance(max_quota_bytes, int)
            or max_quota_bytes < min_quota_bytes
        ):
            raise ValueError("max_quota_bytes must be an integer >= min_quota_bytes")
        if (
            isinstance(quota_bytes, bool)
            or not isinstance(quota_bytes, int)
            or not (min_quota_bytes <= quota_bytes <= max_quota_bytes)
        ):
            raise ValueError(
                f"quota_bytes must be in [{min_quota_bytes}, {max_quota_bytes}], "
                f"got {quota_bytes!r}"
            )

        self.root_dir = Path(root_dir)
        self.blobs_dir = self.root_dir / "blobs"
        self.log_path = self.root_dir / "log.jsonl"
        self.state_path = self.root_dir / "state.json"

        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root_dir, 0o700)
            os.chmod(self.blobs_dir, 0o700)
        except OSError:
            pass

        self.quota_bytes = quota_bytes
        self._state: dict[str, Any] = self._load_or_init_state(
            community_id=community_id,
            server_sig_pub=server_sig_pub,
        )

    def _load_or_init_state(
        self,
        *,
        community_id: str | None,
        server_sig_pub: bytes | str | None,
    ) -> dict[str, Any]:
        pub_b64: str | None = None
        if server_sig_pub is not None:
            raw_pub = (
                bytes(server_sig_pub)
                if isinstance(server_sig_pub, (bytes, bytearray))
                else crypto.b64_decode(str(server_sig_pub))
            )
            if len(raw_pub) != crypto.HYBRID_SIG_PUB_LEN:
                raise KeeperIntegrityError(
                    f"server_sig_pub must be {crypto.HYBRID_SIG_PUB_LEN} bytes"
                )
            pub_b64 = crypto.b64_encode(raw_pub)

        if self.state_path.is_file():
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise KeeperIntegrityError("Corrupt keeper state.json")
            state["quota_bytes"] = self.quota_bytes
            if community_id is not None:
                norm_cid = community_id.strip().lower()
                if state.get("community_id") and state["community_id"] != norm_cid:
                    raise KeeperIntegrityError(
                        "community_id mismatch against existing keeper state"
                    )
                state["community_id"] = norm_cid
            if pub_b64 is not None:
                if state.get("server_sig_pub_b64") and state["server_sig_pub_b64"] != pub_b64:
                    raise KeeperIntegrityError(
                        "server_sig_pub mismatch against existing keeper state"
                    )
                state["server_sig_pub_b64"] = pub_b64
            state.setdefault("blobs", {})
            state.setdefault("last_seq", 0)
            state.setdefault("last_entry_hash", crypto.REPLICATION_LOG_GENESIS_PREV_HASH)
            state.setdefault(
                "log_bytes",
                self.log_path.stat().st_size if self.log_path.is_file() else 0,
            )
            self._save_state(state)
            return state

        state = {
            "community_id": community_id.strip().lower() if community_id else None,
            "server_sig_pub_b64": pub_b64,
            "quota_bytes": self.quota_bytes,
            "last_seq": 0,
            "last_entry_hash": crypto.REPLICATION_LOG_GENESIS_PREV_HASH,
            "log_bytes": self.log_path.stat().st_size if self.log_path.is_file() else 0,
            "blobs": {},
        }
        self._save_state(state)
        return state

    def _save_state(self, state: dict[str, Any] | None = None) -> None:
        data = state if state is not None else self._state
        encoded = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _atomic_write_bytes(self.state_path, encoded)

    @property
    def last_seq(self) -> int:
        return int(self._state.get("last_seq", 0))

    @property
    def last_entry_hash(self) -> str:
        return str(self._state.get("last_entry_hash", crypto.REPLICATION_LOG_GENESIS_PREV_HASH))

    @property
    def community_id(self) -> str | None:
        val = self._state.get("community_id")
        return str(val) if val is not None else None

    @property
    def server_sig_pub_b64(self) -> str | None:
        val = self._state.get("server_sig_pub_b64")
        return str(val) if val is not None else None

    @property
    def blobs_used_bytes(self) -> int:
        blobs = self._state.get("blobs", {})
        return sum(int(meta.get("size", 0)) for meta in blobs.values())

    @property
    def blob_count(self) -> int:
        return len(self._state.get("blobs", {}))

    @property
    def log_used_bytes(self) -> int:
        return int(self._state.get("log_bytes", 0))

    @property
    def used_bytes(self) -> int:
        return self.log_used_bytes + self.blobs_used_bytes

    def append_verified_entries(
        self,
        entries: Sequence[Mapping[str, Any]],
        *,
        server_sig_pub: bytes | str | None = None,
    ) -> dict[str, Any]:
        """Verify and append a contiguous batch of hash-chained replication log entries."""
        if not entries:
            return {
                "appended": 0,
                "last_seq": self.last_seq,
                "last_entry_hash": self.last_entry_hash,
                "used_bytes": self.used_bytes,
            }

        pub_source: bytes | str | None = server_sig_pub or self.server_sig_pub_b64
        if pub_source is None:
            raise KeeperIntegrityError("server_sig_pub is required to verify replication log")

        pub_bytes = (
            bytes(pub_source)
            if isinstance(pub_source, (bytes, bytearray))
            else crypto.b64_decode(str(pub_source))
        )
        pub_b64 = crypto.b64_encode(pub_bytes)
        if self.server_sig_pub_b64 and self.server_sig_pub_b64 != pub_b64:
            raise KeeperIntegrityError("server_sig_pub does not match pinned mirror key")

        expected_start_seq = self.last_seq + 1
        try:
            verified = crypto.verify_replication_log_chain(
                entries,
                pub_bytes,
                expected_prev_hash=self.last_entry_hash,
                expected_start_seq=expected_start_seq,
            )
        except crypto.CampfireCryptoError as exc:
            raise KeeperIntegrityError(f"Replication log verification failed: {exc}") from exc

        serialized_lines = [
            json.dumps(dict(entry), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n"
            for entry in entries
        ]
        chunk = "".join(serialized_lines).encode("utf-8")
        projected = self.used_bytes + len(chunk)
        if projected > self.quota_bytes:
            raise KeeperQuotaExceededError(
                f"Appending {len(chunk)} log bytes would exceed quota "
                f"({projected} > {self.quota_bytes})"
            )

        with self.log_path.open("ab") as handle:
            handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            os.chmod(self.log_path, 0o600)

        self._state["server_sig_pub_b64"] = pub_b64
        self._state["last_seq"] = verified["last_seq"]
        self._state["last_entry_hash"] = verified["last_entry_hash"]
        self._state["log_bytes"] = self.log_used_bytes + len(chunk)
        self._save_state()

        return {
            "appended": verified["count"],
            "last_seq": self.last_seq,
            "last_entry_hash": self.last_entry_hash,
            "used_bytes": self.used_bytes,
        }

    def store_blob(
        self,
        blob_id: str,
        data: bytes,
        *,
        header_sha384: str | None = None,
        expected_sha384: str | None = None,
    ) -> dict[str, Any]:
        """Verify SHA-384 integrity, enforce disk quota, and store ``<blob_id>.enc``."""
        safe_id = _validate_blob_id(blob_id)
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("blob data must be bytes")
        raw = bytes(data)
        actual_sha = hashlib.sha384(raw).hexdigest()

        if header_sha384 is None and expected_sha384 is None:
            raise KeeperIntegrityError(
                f"Missing required SHA-384 digest for blob {safe_id}"
            )
        if header_sha384 is not None:
            if not isinstance(header_sha384, str) or not _HEX_SHA384_RE.fullmatch(
                header_sha384.strip()
            ):
                raise KeeperIntegrityError(
                    f"Invalid X-Campfire-Blob-Sha384 header for {safe_id}: {header_sha384!r}"
                )
            if header_sha384.strip().lower() != actual_sha:
                raise KeeperIntegrityError(
                    f"Blob {safe_id} SHA-384 mismatch against X-Campfire-Blob-Sha384: "
                    f"expected {header_sha384.strip().lower()}, got {actual_sha}"
                )
        if expected_sha384 is not None:
            if not isinstance(expected_sha384, str) or not _HEX_SHA384_RE.fullmatch(
                expected_sha384.strip()
            ):
                raise KeeperIntegrityError(
                    f"Invalid expected_sha384 for {safe_id}: {expected_sha384!r}"
                )
            if expected_sha384.strip().lower() != actual_sha:
                raise KeeperIntegrityError(
                    f"Blob {safe_id} SHA-384 mismatch: "
                    f"expected {expected_sha384.strip().lower()}, got {actual_sha}"
                )

        blobs: dict[str, Any] = self._state.setdefault("blobs", {})
        old_size = int(blobs.get(safe_id, {}).get("size", 0))
        projected = self.used_bytes - old_size + len(raw)
        if projected > self.quota_bytes:
            raise KeeperQuotaExceededError(
                f"Storing blob {safe_id} ({len(raw)} B) would exceed quota "
                f"({projected} > {self.quota_bytes})"
            )

        blob_path = self.blobs_dir / f"{safe_id}.enc"
        _atomic_write_bytes(blob_path, raw)
        blobs[safe_id] = {"sha384": actual_sha, "size": len(raw), "filename": blob_path.name}
        self._save_state()
        return {
            "blob_id": safe_id,
            "sha384": actual_sha,
            "size": len(raw),
            "path": str(blob_path),
            "used_bytes": self.used_bytes,
        }

    def get_blob(self, blob_id: str) -> bytes:
        """Read and integrity-check a locally stored encrypted blob."""
        safe_id = _validate_blob_id(blob_id)
        meta = self._state.get("blobs", {}).get(safe_id)
        if meta is None:
            raise FileNotFoundError(f"Blob not found in keeper mirror: {safe_id}")
        blob_path = self.blobs_dir / f"{safe_id}.enc"
        raw = blob_path.read_bytes()
        actual_sha = hashlib.sha384(raw).hexdigest()
        expected = str(meta.get("sha384", "")).lower()
        if actual_sha != expected:
            raise KeeperIntegrityError(
                f"Stored blob {safe_id} failed SHA-384 integrity check: "
                f"expected {expected}, got {actual_sha}"
            )
        return raw

    def read_log_entries(self, *, after_seq: int = 0) -> list[dict[str, Any]]:
        """Read stored replication log entries with ``seq > after_seq``."""
        if not self.log_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        with self.log_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                entry = json.loads(stripped)
                if isinstance(entry, dict) and int(entry.get("seq", 0)) > after_seq:
                    entries.append(entry)
        return entries

    async def sync_from_client(
        self,
        client: Any,
        *,
        server_sig_pub: bytes | str | None = None,
        sync_blobs: bool = True,
        page_limit: int = 500,
    ) -> dict[str, Any]:
        """Pull, verify, and persist new replication log entries and encrypted blobs."""
        if (
            isinstance(page_limit, bool)
            or not isinstance(page_limit, int)
            or not (1 <= page_limit <= 500)
        ):
            raise ValueError(f"page_limit must be an integer in [1, 500], got {page_limit!r}")
        total_entries = 0
        total_blobs = 0
        pending_blobs: list[tuple[str, str]] = []

        while True:
            page = await client.get_keeper_log(since_seq=self.last_seq, limit=page_limit)
            entries = page.get("entries") or []
            if not isinstance(entries, list):
                raise KeeperIntegrityError("Invalid GET /keeper/log response: entries must be list")
            if not entries:
                break
            page_pub = server_sig_pub or page.get("server_sig_pub") or self.server_sig_pub_b64
            res = self.append_verified_entries(entries, server_sig_pub=page_pub)
            total_entries += int(res["appended"])
            if sync_blobs:
                for entry in entries:
                    if isinstance(entry, Mapping) and entry.get("entry_type") == "blob_manifest":
                        payload = entry.get("payload_json")
                        if isinstance(payload, Mapping):
                            bid = payload.get("blob_id") or entry.get("entity_id")
                            sha = payload.get("sha384") or payload.get("ciphertext_sha384")
                            if isinstance(bid, str) and bid:
                                if not isinstance(sha, str) or not _HEX_SHA384_RE.fullmatch(
                                    sha.strip()
                                ):
                                    raise KeeperIntegrityError(
                                        f"Blob manifest {bid} missing valid SHA-384 digest"
                                    )
                                pending_blobs.append((bid, sha.strip().lower()))
            if not page.get("has_more") and len(entries) < page_limit:
                break

        known_blobs = self._state.get("blobs", {})
        for blob_id, expected_sha in pending_blobs:
            if blob_id in known_blobs:
                continue
            blob_bytes, hdr_sha = await client.download_keeper_blob(
                blob_id,
                expected_sha384=expected_sha,
            )
            self.store_blob(
                blob_id,
                blob_bytes,
                header_sha384=hdr_sha,
                expected_sha384=expected_sha,
            )
            total_blobs += 1

        return {
            "entries_synced": total_entries,
            "blobs_synced": total_blobs,
            "last_seq": self.last_seq,
            "last_entry_hash": self.last_entry_hash,
            "used_bytes": self.used_bytes,
            "quota_bytes": self.quota_bytes,
        }

    def export_repitch_bundle(self, *, include_blobs: bool = False) -> dict[str, Any]:
        """Export a JSON-serializable ``RepitchRequest`` bundle for restoring a community."""
        entries = self.read_log_entries(after_seq=0)
        blobs_meta = dict(self._state.get("blobs", {}))
        bundle: dict[str, Any] = {
            "source_server_sig_pub": self.server_sig_pub_b64,
            "entries": entries,
        }
        if include_blobs:
            blobs_map: dict[str, str] = {}
            for blob_id in sorted(blobs_meta):
                blobs_map[blob_id] = crypto.b64_encode(self.get_blob(blob_id))
            bundle["blobs"] = blobs_map
        return bundle
