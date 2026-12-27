"""CLI entrypoint for campfire-sdk (info, keygen, vectors, send, listen, bot-run, import)."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import os
import sys
from pathlib import Path

from campfire_sdk import crypto
from campfire_sdk.bot import CampfireBot
from campfire_sdk.bridge.cli import run_bridge_from_config
from campfire_sdk.client import CampfireClient
from campfire_sdk.importers import (
    MAX_IMPORT_CHUNK_CHARS,
    ArchiveImportError,
    chunk_message_body,
    detect_archive_format,
    import_archive,
    parse_discord_export,
    parse_matrix_export,
)


def _default_vectors_path() -> Path:
    return Path(__file__).resolve().parents[3] / "vectors" / "pqc_v1_vectors.json"


def _default_p2p_vectors_path() -> Path:
    return Path(__file__).resolve().parents[3] / "vectors" / "p2p_file_v1_vectors.json"


async def _cmd_info(args: argparse.Namespace) -> int:
    async with CampfireClient(args.server) as client:
        info = await client.get_info(verify_tofu=not args.no_tofu)
        print(
            json.dumps(
                {
                    "server_version": info.server_version,
                    "api_version": info.api_version,
                    "pqc_suite_version": info.pqc_suite_version,
                    "server_sig_fingerprint_sha384": info.server_sig_fingerprint_sha384,
                    "community_name": info.community_name,
                    "capabilities": list(info.capabilities),
                },
                indent=2,
            )
        )
    return 0


def _cmd_keygen(_: argparse.Namespace) -> int:
    sig_kp = crypto.sig_keygen()
    kem_kp = crypto.kem_keygen()
    print(
        json.dumps(
            {
                "pqc_suite_version": crypto.PQC_SUITE_VERSION,
                "fingerprint_sha384": crypto.sig_fingerprint_sha384(sig_kp.public_key).hex(),
                "ik_sig_pub_b64": crypto.b64_encode(sig_kp.public_key),
                "ik_sig_priv_b64": crypto.b64_encode(sig_kp.private_key),
                "dk_kem_pub_b64": crypto.b64_encode(kem_kp.public_key),
                "dk_kem_priv_b64": crypto.b64_encode(kem_kp.private_key),
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify_vectors(args: argparse.Namespace) -> int:
    if args.vectors:
        path = Path(args.vectors)
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("protocol") == "campfire-p2p-file-v1":
            results = crypto.verify_p2p_file_vectors(raw)
        else:
            results = crypto.verify_pqc_vectors(raw)
        all_ok = all(results.values())
        print(
            json.dumps(
                {"vectors_path": str(path), "all_passed": all_ok, "checks": results},
                indent=2,
            )
        )
        return 0 if all_ok else 1

    path = _default_vectors_path()
    results = crypto.verify_pqc_vectors(path)
    p2p_path = _default_p2p_vectors_path()
    payload: dict[str, object] = {"vectors_path": str(path)}
    if p2p_path.is_file():
        p2p_results = crypto.verify_p2p_file_vectors(p2p_path)
        results.update(p2p_results)
        payload["p2p_vectors_path"] = str(p2p_path)
    all_ok = all(results.values())
    payload["all_passed"] = all_ok
    payload["checks"] = results
    print(json.dumps(payload, indent=2))
    return 0 if all_ok else 1


def _resolve_token(args: argparse.Namespace) -> str | None:
    if args.token_file:
        return Path(args.token_file).read_text(encoding="utf-8").strip()
    if args.token_env:
        return os.environ.get(args.token_env)
    env_tok = os.environ.get("CAMPFIRE_TOKEN")
    if args.token:
        print(
            "Warning: passing --token on the command line exposes secrets in process listings; "
            "prefer CAMPFIRE_TOKEN, --token-env, or --token-file.",
            file=sys.stderr,
        )
        return str(args.token)
    return env_tok


def _resolve_cek_hex(args: argparse.Namespace) -> str | None:
    env_cek = os.environ.get("CAMPFIRE_CEK_HEX")
    if args.cek_hex:
        print(
            "Warning: passing --cek-hex on the command line exposes secrets in process listings; "
            "prefer CAMPFIRE_CEK_HEX.",
            file=sys.stderr,
        )
        return str(args.cek_hex)
    return env_cek


async def _cmd_send(args: argparse.Namespace) -> int:
    token = _resolve_token(args)
    if not token:
        print(
            "Error: CAMPFIRE_TOKEN, --token-env, --token-file, or --token is required",
            file=sys.stderr,
        )
        return 2
    sig_priv_b64 = os.environ.get("CAMPFIRE_IK_SIG_PRIV_B64")
    if not sig_priv_b64:
        print("Error: CAMPFIRE_IK_SIG_PRIV_B64 is required to sign messages", file=sys.stderr)
        return 2
    sig_priv = crypto.b64_decode(sig_priv_b64)
    sig_kp = crypto.HybridSigKeypair(crypto.sig_public_from_private(sig_priv), sig_priv)
    cek_hex = _resolve_cek_hex(args)
    async with CampfireClient(args.server, bot_token=token, sig_keypair=sig_kp) as client:
        if cek_hex:
            client.set_channel_cek(args.channel, args.epoch, bytes.fromhex(cek_hex))
        res = await client.send_message(args.channel, args.message, epoch=args.epoch)
        print(
            json.dumps(
                {"sent_id": res.get("id"), "channel_id": args.channel, "epoch": args.epoch}
            )
        )
    return 0


async def _cmd_listen(args: argparse.Namespace) -> int:
    token = _resolve_token(args)
    if not token:
        print(
            "Error: CAMPFIRE_TOKEN, --token-env, --token-file, or --token is required",
            file=sys.stderr,
        )
        return 2
    async with CampfireClient(args.server, bot_token=token) as client:
        async for event in client.listen_ws():
            print(json.dumps({"type": event.get("type"), "ts": event.get("ts")}), flush=True)
    return 0


async def _cmd_bot_run(args: argparse.Namespace) -> int:
    spec = importlib.util.spec_from_file_location("campfire_bot_module", args.script)
    if spec is None or spec.loader is None:
        print(f"Error: cannot load bot script {args.script}", file=sys.stderr)
        return 2
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    token = _resolve_token(args)
    if not token:
        print(
            "Error: CAMPFIRE_TOKEN, --token-env, --token-file, or --token is required",
            file=sys.stderr,
        )
        return 2
    async with CampfireClient(args.server, bot_token=token) as client:
        bot = CampfireBot(client)
        if hasattr(module, "register"):
            module.register(bot)
        else:
            print("Error: bot script must define register(bot: CampfireBot)", file=sys.stderr)
            return 2
        await bot.run()
    return 0


async def _cmd_import_archive(args: argparse.Namespace) -> int:
    try:
        fmt = args.format
        if fmt == "auto":
            fmt = detect_archive_format(args.input)
        if fmt == "discord":
            archive = parse_discord_export(args.input)
        elif fmt == "matrix":
            archive = parse_matrix_export(args.input)
        else:
            print(f"Error: unsupported archive format {fmt!r}", file=sys.stderr)
            return 2
    except ArchiveImportError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    total_chunks = sum(
        len(chunk_message_body(m.body, MAX_IMPORT_CHUNK_CHARS)) for m in archive.messages
    )
    total_attachments = sum(len(m.attachments) for m in archive.messages)
    if args.dry_run:
        target_name = args.channel_name or archive.channel_name
        if not target_name.startswith("[Archived]"):
            target_name = f"[Archived] {target_name}"
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "format": archive.source,
                    "channel_name": target_name[:100],
                    "channel_id": args.channel_id,
                    "is_private": bool(args.private),
                    "include_attachments": not bool(args.no_attachments),
                    "batch_size": int(args.batch_size),
                    "message_count": len(archive.messages),
                    "chunk_count": total_chunks,
                    "attachment_count": total_attachments,
                },
                indent=2,
            )
        )
        return 0

    if not args.server:
        print("Error: --server is required unless --dry-run is set", file=sys.stderr)
        return 2

    token = _resolve_token(args)
    if not token:
        print(
            "Error: CAMPFIRE_TOKEN, --token-env, --token-file, or --token is required",
            file=sys.stderr,
        )
        return 2
    sig_priv_b64 = os.environ.get("CAMPFIRE_IK_SIG_PRIV_B64")
    if not sig_priv_b64:
        print(
            "Error: CAMPFIRE_IK_SIG_PRIV_B64 is required to sign imported messages",
            file=sys.stderr,
        )
        return 2
    sig_priv = crypto.b64_decode(sig_priv_b64)
    sig_kp = crypto.HybridSigKeypair(crypto.sig_public_from_private(sig_priv), sig_priv)
    kem_kp = None
    kem_priv_b64 = os.environ.get("CAMPFIRE_DK_KEM_PRIV_B64")
    if kem_priv_b64:
        kem_priv = crypto.b64_decode(kem_priv_b64)
        kem_kp = crypto.HybridKemKeypair(crypto.kem_public_from_private(kem_priv), kem_priv)

    async with CampfireClient(
        args.server,
        access_token=token,
        sig_keypair=sig_kp,
        kem_keypair=kem_kp,
    ) as client:
        summary = await import_archive(
            client,
            archive,
            channel_name=args.channel_name,
            channel_id=args.channel_id,
            is_private=bool(args.private),
            include_attachments=not bool(args.no_attachments),
            batch_size=int(args.batch_size),
        )
        print(
            json.dumps(
                {
                    "dry_run": False,
                    "format": summary.source,
                    "channel_id": summary.channel_id,
                    "channel_name": summary.channel_name,
                    "total_messages": summary.total_messages,
                    "message_chunks_created": summary.message_chunks_created,
                    "imported_count": summary.imported_count,
                    "skipped_duplicate_count": summary.skipped_duplicate_count,
                    "uploaded_attachments": summary.uploaded_attachments,
                    "failed_attachments": summary.failed_attachments,
                },
                indent=2,
            )
        )
    return 0


async def _cmd_bridge_run(args: argparse.Namespace) -> int:
    return await run_bridge_from_config(
        args.config,
        validate_only=bool(args.validate_only),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campfire-sdk",
        description="Campfire E2EE Client & Bot SDK CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Fetch server /api/v1/info")
    p_info.add_argument("--server", required=True)
    p_info.add_argument("--no-tofu", action="store_true")

    sub.add_parser("keygen", help="Generate Hybrid Ed25519+ML-DSA-65 and X25519+ML-KEM-768 keys")

    p_vec = sub.add_parser("verify-vectors", help="Verify vectors/pqc_v1_vectors.json")
    p_vec.add_argument("--vectors", default=None)

    def _add_token_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--token-env", default=None, help="Env var holding bot/access token")
        p.add_argument("--token-file", default=None, help="File containing bot/access token")
        p.add_argument(
            "--token",
            default=None,
            help="Deprecated: exposes token in process args (prefer CAMPFIRE_TOKEN)",
        )

    p_send = sub.add_parser("send", help="Send an E2EE text message")
    p_send.add_argument("--server", required=True)
    p_send.add_argument("--channel", required=True)
    p_send.add_argument("--message", required=True)
    p_send.add_argument("--epoch", type=int, default=1)
    _add_token_args(p_send)
    p_send.add_argument(
        "--cek-hex",
        default=None,
        help="Deprecated: exposes CEK in process args (prefer CAMPFIRE_CEK_HEX)",
    )

    p_listen = sub.add_parser("listen", help="Stream WebSocket event metadata (first-frame auth)")
    p_listen.add_argument("--server", required=True)
    _add_token_args(p_listen)

    p_bot = sub.add_parser("bot-run", help="Run a bot script exporting register(bot)")
    p_bot.add_argument("--server", required=True)
    p_bot.add_argument("--script", required=True)
    _add_token_args(p_bot)

    p_imp = sub.add_parser(
        "import-archive",
        help="Parse, encrypt on-device, and import a Discord or Matrix export",
    )
    p_imp.add_argument("--server", default=None, help="Campfire server base URL")
    p_imp.add_argument("--input", required=True, help="Export JSON, directory, or .zip path")
    p_imp.add_argument(
        "--format",
        choices=("auto", "discord", "matrix"),
        default="auto",
        help="Export format (default: auto)",
    )
    p_imp.add_argument("--channel-name", default=None, help="Target archived channel name")
    p_imp.add_argument("--channel-id", default=None, help="Existing channel UUID to resume into")
    p_imp.add_argument("--private", action="store_true", help="Create channel as private")
    p_imp.add_argument(
        "--no-attachments",
        action="store_true",
        help="Skip encrypting and uploading local attachment files",
    )
    p_imp.add_argument(
        "--batch-size",
        type=int,
        default=50,
        help="Batch size for import-batch requests (1..100, default: 50)",
    )
    p_imp.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse and validate locally without making network requests",
    )
    _add_token_args(p_imp)

    p_br = sub.add_parser(
        "bridge-run",
        help="Run or validate the zero-knowledge external chat bridge sidecar",
    )
    p_br.add_argument("--config", required=True, help="Path to bridge JSON config file")
    p_br.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate config JSON without connecting or requiring tokens",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "keygen":
        return _cmd_keygen(args)
    if args.command == "verify-vectors":
        return _cmd_verify_vectors(args)
    if args.command == "info":
        return asyncio.run(_cmd_info(args))
    if args.command == "send":
        return asyncio.run(_cmd_send(args))
    if args.command == "listen":
        return asyncio.run(_cmd_listen(args))
    if args.command == "bot-run":
        return asyncio.run(_cmd_bot_run(args))
    if args.command == "import-archive":
        return asyncio.run(_cmd_import_archive(args))
    if args.command == "bridge-run":
        return asyncio.run(_cmd_bridge_run(args))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
