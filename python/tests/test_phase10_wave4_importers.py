"""Phase 10 Wave 4 tests: archive importers, zero-knowledge import-batch, CLI dry-run."""

from __future__ import annotations

import json
import stat
import uuid
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from campfire_sdk import (
    ArchivedOrigin,
    ArchiveImportError,
    CampfireClient,
    Channel,
    build_text_envelope,
    chunk_message_body,
    crypto,
    detect_archive_format,
    deterministic_archive_message_id,
    import_archive,
    parse_discord_export,
    parse_matrix_export,
    parse_message_envelope,
    resolve_archived_origin,
)
from campfire_sdk.cli import main as cli_main
from campfire_sdk.importers import _safe_load_zip


def _sample_discord_exporter_payload() -> dict[str, Any]:
    return {
        "guild": {"id": "100", "name": "Old Guild"},
        "channel": {"id": "200", "name": "general-lore"},
        "messages": [
            {
                "id": "1234567890123456789",
                "type": "Default",
                "timestamp": "2024-06-15T18:42:10+00:00",
                "content": "First secret archive message from Alice!",
                "author": {
                    "id": "1",
                    "name": "alice",
                    "discriminator": "1234",
                    "nickname": "Alice",
                },
                "attachments": [
                    {
                        "fileName": "secret-map.png",
                        "url": "media/secret-map.png",
                        "fileSizeBytes": 16,
                    }
                ],
            },
            {
                "id": "1234567890123456790",
                "type": "Reply",
                "timestamp": "2024-06-15T20:43:00+02:00",
                "content": "Replying to Alice with love",
                "author": {
                    "id": "2",
                    "name": "bob",
                    "discriminator": "0000",
                    "nickname": "Bob",
                },
                "reference": {"messageId": "1234567890123456789"},
                "attachments": [],
            },
            {
                "id": "1234567890123456791",
                "type": "ChannelPinnedMessage",
                "timestamp": "2024-06-15T18:44:00Z",
                "content": "Pinned a message.",
                "author": {"id": "1", "name": "alice", "discriminator": "1234"},
            },
        ],
    }


def _sample_matrix_payload() -> dict[str, Any]:
    return {
        "room_id": "!abc:example.org",
        "room_name": "fireside-matrix",
        "messages": [
            {
                "event_id": "$ev1",
                "type": "m.room.message",
                "sender": "@alice:example.org",
                "origin_server_ts": 1718476930000,
                "content": {"msgtype": "m.text", "body": "Hello from Matrix!"},
            },
            {
                "event_id": "$ev2",
                "type": "m.room.message",
                "sender": "@bob:example.org",
                "origin_server_ts": 1718476990000,
                "content": {
                    "msgtype": "m.text",
                    "body": "> <@alice:example.org> Hello from Matrix!\n\nReply without fallback",
                    "m.relates_to": {"m.in_reply_to": {"event_id": "$ev1"}},
                },
            },
            {
                "event_id": "$ev3",
                "type": "m.room.message",
                "sender": "@carol:example.org",
                "origin_server_ts": 1718477000000,
                "content": {"msgtype": "m.emote", "body": "waves by the fire"},
            },
            {
                "event_id": "$ev4",
                "type": "m.room.message",
                "sender": "@dave:example.org",
                "origin_server_ts": 1718477010000,
                "content": {
                    "msgtype": "m.image",
                    "body": "camp.jpg",
                    "info": {"mimetype": "image/jpeg", "size": 12},
                },
            },
            {
                "event_id": "$ev5",
                "type": "m.room.message",
                "sender": "@eve:example.org",
                "origin_server_ts": 1718477020000,
                "content": {"msgtype": "m.notice", "body": "System notice"},
            },
            {
                "event_id": "$state1",
                "type": "m.room.member",
                "sender": "@alice:example.org",
                "origin_server_ts": 1718477030000,
                "content": {"membership": "join"},
            },
        ],
    }


def test_channel_is_archived_and_envelope_roundtrip_and_antispoof() -> None:
    ch_default = Channel.from_dict(
        {
            "id": str(uuid.uuid4()),
            "name": "general",
            "type": "text",
            "position": 0,
            "is_private": False,
            "current_key_epoch": 1,
        }
    )
    assert ch_default.is_archived is False

    ch_archived = Channel.from_dict(
        {
            "id": str(uuid.uuid4()),
            "name": "[Archived] general",
            "type": "text",
            "position": 1,
            "is_private": False,
            "current_key_epoch": 1,
            "is_archived": True,
        }
    )
    assert ch_archived.is_archived is True

    origin = ArchivedOrigin(
        source="discord",
        original_author="alice#1234",
        original_author_name="Alice",
        original_timestamp="2024-06-15T18:42:10Z",
        original_message_id="1234567890123456789",
    )
    env = build_text_envelope("hello archive", archived_origin=origin, attachments=[])
    raw_bytes = env.to_bytes()
    decoded_json = json.loads(raw_bytes.decode("utf-8"))
    assert decoded_json["v"] == 1
    assert decoded_json["kind"] == "text"
    assert decoded_json["archived_origin"] == origin.to_dict()
    assert decoded_json["attachments"] == []

    parsed = parse_message_envelope(raw_bytes)
    assert parsed.archived_origin == origin
    assert resolve_archived_origin(parsed, channel_is_archived=True) == origin
    assert resolve_archived_origin(parsed, channel_is_archived=False) is None


def test_parse_discord_exporter_json(tmp_path: Path) -> None:
    media_dir = tmp_path / "media"
    media_dir.mkdir()
    img_path = media_dir / "secret-map.png"
    img_path.write_bytes(b"SECRET_PNG_BYTES")

    export_file = tmp_path / "discord_export.json"
    export_file.write_text(json.dumps(_sample_discord_exporter_payload()), encoding="utf-8")

    assert detect_archive_format(export_file) == "discord"
    archive = parse_discord_export(export_file, media_root=tmp_path)
    assert archive.source == "discord"
    assert archive.channel_name == "general-lore"
    assert len(archive.messages) == 3

    m0 = archive.messages[0]
    assert m0.original_message_id == "1234567890123456789"
    assert m0.author == "alice#1234"
    assert m0.author_name == "Alice"
    assert m0.timestamp == "2024-06-15T18:42:10Z"
    assert len(m0.attachments) == 1
    assert m0.attachments[0].filename == "secret-map.png"
    assert m0.attachments[0].local_path == str(img_path.resolve())

    m1 = archive.messages[1]
    assert m1.author == "bob"
    assert m1.timestamp == "2024-06-15T18:43:00Z"
    assert m1.reply_to_original_id == "1234567890123456789"

    assert archive.messages[2].message_type == "system"


def test_parse_discord_data_package_folder_and_zip(tmp_path: Path) -> None:
    pkg_ch = tmp_path / "pkg" / "messages" / "c123456"
    pkg_ch.mkdir(parents=True)
    (pkg_ch / "channel.json").write_text(json.dumps({"name": "old-dm"}), encoding="utf-8")
    (pkg_ch / "messages.json").write_text(
        json.dumps(
            [
                {
                    "ID": "9001",
                    "Timestamp": "2024-01-02 03:04:05",
                    "Contents": "Package hello",
                    "Attachments": "note.txt",
                }
            ]
        ),
        encoding="utf-8",
    )
    (pkg_ch / "note.txt").write_bytes(b"note content")

    assert detect_archive_format(tmp_path / "pkg") == "discord"
    folder_arch = parse_discord_export(tmp_path / "pkg")
    assert folder_arch.channel_name == "old-dm"
    assert len(folder_arch.messages) == 1
    assert folder_arch.messages[0].original_message_id == "9001"
    assert folder_arch.messages[0].timestamp == "2024-01-02T03:04:05Z"
    assert folder_arch.messages[0].attachments[0].local_path == str((pkg_ch / "note.txt").resolve())

    zip_path = tmp_path / "discord_pkg.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("messages/c123456/channel.json", json.dumps({"name": "zip-channel"}))
        zf.writestr(
            "messages/c123456/messages.json",
            json.dumps(
                [
                    {
                        "ID": "9002",
                        "Timestamp": "2024-05-06T07:08:09Z",
                        "Contents": "From zip!",
                        "Attachments": "clip.bin",
                    }
                ]
            ),
        )
        zf.writestr("messages/c123456/clip.bin", b"ZIP_BINARY_DATA")

    assert detect_archive_format(zip_path) == "discord"
    zip_arch = parse_discord_export(zip_path)
    assert zip_arch.channel_name == "zip-channel"
    assert zip_arch.messages[0].attachments[0].content_bytes == b"ZIP_BINARY_DATA"


def test_parse_matrix_json_raw_list_and_zip(tmp_path: Path) -> None:
    payload = _sample_matrix_payload()
    json_path = tmp_path / "matrix.json"
    json_path.write_text(json.dumps(payload), encoding="utf-8")

    assert detect_archive_format(json_path) == "matrix"
    arch = parse_matrix_export(json_path)
    assert arch.source == "matrix"
    assert arch.channel_name == "fireside-matrix"
    assert len(arch.messages) == 5
    assert arch.messages[0].timestamp == "2024-06-15T18:42:10Z"
    assert arch.messages[1].reply_to_original_id == "$ev1"
    assert arch.messages[1].body == "Reply without fallback"
    assert arch.messages[2].body == "* waves by the fire"
    assert arch.messages[3].attachments[0].filename == "camp.jpg"
    assert arch.messages[3].attachments[0].content_type == "image/jpeg"
    assert arch.messages[4].body == "System notice"

    raw_list_path = tmp_path / "matrix_raw.json"
    raw_list_path.write_text(json.dumps(payload["messages"]), encoding="utf-8")
    assert detect_archive_format(raw_list_path) == "matrix"
    raw_arch = parse_matrix_export(raw_list_path)
    assert len(raw_arch.messages) == 5

    zip_path = tmp_path / "matrix.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("export.json", json.dumps(payload))
        zf.writestr("camp.jpg", b"FAKE_JPEG_DATA")
    assert detect_archive_format(zip_path) == "matrix"
    zip_arch = parse_matrix_export(zip_path)
    assert zip_arch.messages[3].attachments[0].content_bytes == b"FAKE_JPEG_DATA"


def test_zip_security_guards_reject_traversal_symlink_and_bomb(tmp_path: Path) -> None:
    # Zip-slip traversal
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../escape.json", "{}")
    with pytest.raises(ArchiveImportError, match="traversal"):
        _safe_load_zip(slip_zip)

    # Absolute path
    abs_zip = tmp_path / "abs.zip"
    with zipfile.ZipFile(abs_zip, "w") as zf:
        zf.writestr("/etc/passwd", "root:x:0:0")
    with pytest.raises(ArchiveImportError, match="absolute"):
        _safe_load_zip(abs_zip)

    # POSIX symlink
    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("messages.json")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ArchiveImportError, match="symlink"):
        _safe_load_zip(sym_zip)

    # Zip bomb: high compression ratio
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("messages.json", b"A" * (2 * 1024 * 1024))
    with pytest.raises(ArchiveImportError, match="ratio"):
        _safe_load_zip(bomb_zip, max_ratio=50.0)

    # Zip bomb: entry count cap
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(5):
            zf.writestr(f"f{i}.txt", "x")
    with pytest.raises(ArchiveImportError, match="entry count"):
        _safe_load_zip(many_zip, max_entries=3)

    # Zip bomb: total uncompressed size cap
    big_zip = tmp_path / "big.zip"
    with zipfile.ZipFile(big_zip, "w") as zf:
        zf.writestr("a.json", b"x" * 2048)
    with pytest.raises(ArchiveImportError, match="per-entry|total"):
        _safe_load_zip(big_zip, max_entry_bytes=1024, max_total_bytes=1024)


def test_chunking_and_deterministic_uuid5() -> None:
    long_body = ("alpha beta gamma delta\n" * 300).strip()
    assert len(long_body) > 4000
    chunks = chunk_message_body(long_body, max_chars=4000)
    assert len(chunks) >= 2
    assert all(len(c) <= 4000 for c in chunks)

    ch_id = str(uuid.uuid4())
    id0 = deterministic_archive_message_id(ch_id, "discord", "123456", 0)
    id0_again = deterministic_archive_message_id(ch_id, "discord", "123456", 0)
    id1 = deterministic_archive_message_id(ch_id, "discord", "123456", 1)
    expected = str(uuid.uuid5(uuid.NAMESPACE_URL, f"campfire-archive:{ch_id}:discord:123456"))
    assert id0 == expected
    assert id0 == id0_again
    assert id1 != id0


@pytest.mark.asyncio
async def test_import_archive_zero_plaintext_and_valid_pq_sigs(tmp_path: Path) -> None:
    media_dir = tmp_path / "media"
    media_dir.mkdir()
    secret_file = media_dir / "secret-map.png"
    secret_file.write_bytes(b"SECRET_PNG_BYTES_123456")

    export_file = tmp_path / "discord_export.json"
    export_file.write_text(json.dumps(_sample_discord_exporter_payload()), encoding="utf-8")
    archive = parse_discord_export(export_file, media_root=tmp_path)

    sig_kp = crypto.sig_keygen()
    kem_kp = crypto.kem_keygen()
    user_id = str(uuid.uuid4())
    device_id = str(uuid.uuid4())
    channel_id = str(uuid.uuid4())
    device_self_sig = crypto.sign_device_self_sig(
        sig_kp.private_key, device_id, sig_kp.public_key, kem_kp.public_key
    )
    device_fp = crypto.sig_fingerprint_sha384(sig_kp.public_key).hex()

    captured_requests: list[tuple[str, str, bytes]] = []
    stored_messages: dict[str, dict[str, Any]] = {}
    stored_attachments: dict[str, bytes] = {}
    created_channels: list[dict[str, Any]] = []
    uploaded_envelopes: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body_bytes = request.content
        captured_requests.append((request.method, path, body_bytes))

        if request.method == "POST" and path == "/api/v1/channels":
            payload = json.loads(body_bytes.decode("utf-8"))
            created_channels.append(payload)
            return httpx.Response(
                201,
                json={
                    "id": channel_id,
                    "name": payload["name"],
                    "type": payload["type"],
                    "position": payload.get("position", 0),
                    "is_private": payload.get("is_private", False),
                    "is_archived": payload.get("is_archived", False),
                    "current_key_epoch": 1,
                    "max_occupants": 16,
                    "occupant_count": 0,
                },
            )
        if request.method == "GET" and path == f"/api/v1/channels/{channel_id}/keys":
            return httpx.Response(
                200,
                json=[
                    {
                        "user_id": user_id,
                        "username": "importer",
                        "device_id": device_id,
                        "ik_sig_pub": crypto.b64_encode(sig_kp.public_key),
                        "dk_kem_pub": crypto.b64_encode(kem_kp.public_key),
                        "device_self_sig": crypto.b64_encode(device_self_sig),
                        "fingerprint_sha384": device_fp,
                    }
                ],
            )
        if request.method == "POST" and path == f"/api/v1/channels/{channel_id}/envelopes":
            uploaded_envelopes.append(json.loads(body_bytes.decode("utf-8")))
            return httpx.Response(201, json={"uploaded": 1})
        if request.method == "POST" and path == f"/api/v1/channels/{channel_id}/attachments":
            att_id = request.headers.get("X-Attachment-Id", str(uuid.uuid4()))
            stored_attachments[att_id] = body_bytes
            return httpx.Response(
                201,
                json={
                    "attachment_id": att_id,
                    "channel_id": channel_id,
                    "ciphertext_byte_size": len(body_bytes),
                    "has_preview": False,
                    "created_at": "2024-06-15T18:42:10Z",
                },
            )
        if (
            request.method == "POST"
            and path == f"/api/v1/channels/{channel_id}/messages/import-batch"
        ):
            payload = json.loads(body_bytes.decode("utf-8"))
            assert set(payload.keys()) == {"sender_device_id", "messages"}
            assert payload["sender_device_id"] == device_id
            imported_ids: list[str] = []
            skipped = 0
            for m in payload["messages"]:
                allowed_keys = {
                    "id",
                    "epoch",
                    "reply_to_id",
                    "message_type",
                    "nonce",
                    "ciphertext",
                    "sender_sig",
                    "created_at",
                    "attachment_ids",
                }
                assert set(m.keys()) <= allowed_keys
                if m["id"] in stored_messages:
                    skipped += 1
                else:
                    row = dict(m)
                    row["channel_id"] = channel_id
                    row["author_id"] = user_id
                    row["sender_device_id"] = device_id
                    stored_messages[m["id"]] = row
                    imported_ids.append(m["id"])
            return httpx.Response(
                201,
                json={
                    "channel_id": channel_id,
                    "imported_count": len(imported_ids),
                    "skipped_duplicate_count": skipped,
                    "imported_ids": imported_ids,
                },
            )
        return httpx.Response(404, json={"detail": f"unhandled {request.method} {path}"})

    transport = httpx.MockTransport(handler)
    progress: list[tuple[int, int]] = []

    async with CampfireClient(
        "https://campfire.test",
        access_token="tok-test",
        user_id=user_id,
        device_id=device_id,
        sig_keypair=sig_kp,
        kem_keypair=kem_kp,
        transport=transport,
    ) as client:
        summary1 = await import_archive(
            client,
            archive,
            batch_size=2,
            progress_cb=lambda done, total: progress.append((done, total)),
        )
        assert summary1.channel_id == channel_id
        assert summary1.channel_name == "[Archived] general-lore"
        assert summary1.total_messages == 3
        assert summary1.imported_count == 3
        assert summary1.skipped_duplicate_count == 0
        assert summary1.uploaded_attachments == 1
        assert summary1.failed_attachments == 0
        assert progress[-1] == (3, 3)

        assert created_channels[0]["is_archived"] is True
        assert created_channels[0]["name"] == "[Archived] general-lore"
        assert len(uploaded_envelopes) == 1

        # Zero plaintext leak check across EVERY import-batch & attachment request!
        forbidden_tokens = [
            b"First secret archive message from Alice!",
            b"Replying to Alice with love",
            b"alice#1234",
            b"secret-map.png",
            b"SECRET_PNG_BYTES_123456",
            b"archived_origin",
            b"original_author",
        ]
        for method, path, raw in captured_requests:
            if method == "POST" and ("import-batch" in path or "attachments" in path):
                for tok in forbidden_tokens:
                    assert tok not in raw, f"Plaintext leak {tok!r} found in {path}"

        # Decrypt and verify Hybrid PQ signatures + anti-spoofing gate
        for msg_id, row in stored_messages.items():
            dec_archived = await client.decrypt_message_payload(
                row, require_valid_signature=True, channel_is_archived=True
            )
            assert dec_archived.signature_valid is True
            assert dec_archived.archived_origin is not None
            assert dec_archived.archived_origin.source == "discord"

            dec_live = await client.decrypt_message_payload(
                row, require_valid_signature=True, channel_is_archived=False
            )
            assert dec_live.archived_origin is None

            assert msg_id == deterministic_archive_message_id(
                channel_id,
                "discord",
                dec_archived.archived_origin.original_message_id or "",
                0,
            )

        # Idempotent resume re-import skips all 3 duplicates
        summary2 = await import_archive(
            client,
            archive,
            channel_id=channel_id,
            include_attachments=False,
        )
        assert summary2.imported_count == 0
        assert summary2.skipped_duplicate_count == 3


def test_cli_import_archive_dry_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    discord_file = tmp_path / "discord.json"
    discord_file.write_text(json.dumps(_sample_discord_exporter_payload()), encoding="utf-8")
    rc = cli_main(
        [
            "import-archive",
            "--input",
            str(discord_file),
            "--format",
            "auto",
            "--dry-run",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["format"] == "discord"
    assert out["channel_name"] == "[Archived] general-lore"
    assert out["message_count"] == 3
    assert out["attachment_count"] == 1

    matrix_file = tmp_path / "matrix.json"
    matrix_file.write_text(json.dumps(_sample_matrix_payload()), encoding="utf-8")
    rc2 = cli_main(
        [
            "import-archive",
            "--input",
            str(matrix_file),
            "--format",
            "matrix",
            "--channel-name",
            "Camp Matrix",
            "--no-attachments",
            "--dry-run",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["format"] == "matrix"
    assert out2["channel_name"] == "[Archived] Camp Matrix"
    assert out2["include_attachments"] is False
    assert out2["message_count"] == 5
