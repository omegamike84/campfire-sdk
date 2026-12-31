"""Standalone CLI entrypoint for ``campfire-bridge`` sidecar daemon."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from campfire_sdk import crypto
from campfire_sdk.bridge.adapters import (
    DiscordBridgeAdapter,
    IrcBridgeAdapter,
    MatrixBridgeAdapter,
    XmppBridgeAdapter,
)
from campfire_sdk.bridge.base import BridgeAdapter, BridgeError
from campfire_sdk.bridge.runner import BridgeRunner
from campfire_sdk.bridge.types import BridgeConfig, load_bridge_config
from campfire_sdk.client import CampfireClient


def _strict_bool_opt(opts: dict[str, object], key: str, default: bool) -> bool:
    if key not in opts or opts[key] is None:
        return default
    val = opts[key]
    if not isinstance(val, bool):
        raise BridgeError(f"adapter_options.{key} must be a boolean")
    return val


def _build_adapter(config: BridgeConfig) -> BridgeAdapter:
    opts = config.adapter_options
    secret = config.resolve_adapter_secret()
    rooms = [m.external_room_id for m in config.mappings]
    common = {
        "max_attachment_bytes": config.max_attachment_bytes,
        "allow_private_attachment_urls": config.allow_private_attachment_urls,
    }
    if config.network == "matrix":
        homeserver_url = str(opts.get("homeserver_url") or "")
        return MatrixBridgeAdapter(
            homeserver_url,
            access_token=secret,
            bot_user_id=str(opts["bot_user_id"]) if opts.get("bot_user_id") else None,
            room_ids=rooms,
            **common,
        )
    if config.network == "xmpp":
        return XmppBridgeAdapter(
            str(opts.get("host") or ""),
            int(opts.get("port", 5222)),
            component_jid=str(opts["component_jid"]) if opts.get("component_jid") else None,
            nick=str(opts.get("nick") or "campfire-bridge"),
            secret=secret,
            room_jids=rooms,
            use_tls=_strict_bool_opt(opts, "use_tls", True),
            **common,
        )
    if config.network == "discord":
        return DiscordBridgeAdapter(
            secret,
            bot_user_id=str(opts["bot_user_id"]) if opts.get("bot_user_id") else None,
            channel_ids=rooms,
            ignore_bots=_strict_bool_opt(opts, "ignore_bots", True),
            **common,
        )
    if config.network == "irc":
        return IrcBridgeAdapter(
            str(opts.get("host") or ""),
            int(opts.get("port", 6697)),
            nick=str(opts.get("nick") or "campfire-bridge"),
            username=str(opts.get("username") or "campfire"),
            realname=str(opts.get("realname") or "Campfire Bridge"),
            password=secret,
            channels=rooms,
            use_tls=_strict_bool_opt(opts, "use_tls", True),
            **common,
        )
    raise BridgeError(f"Unsupported bridge network: {config.network!r}")


async def run_bridge_from_config(config_path: str | Path, *, validate_only: bool = False) -> int:
    try:
        config = load_bridge_config(config_path)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if validate_only:
        print(
            json.dumps(
                {
                    "valid": True,
                    "network": config.network,
                    "campfire_url": config.campfire_url,
                    "mapping_count": len(config.mappings),
                    "bot_token_env": config.bot_token_env,
                    "max_attachment_bytes": config.max_attachment_bytes,
                },
                indent=2,
            )
        )
        return 0

    bot_token = config.resolve_bot_token()
    if not bot_token:
        print(f"Error: environment variable {config.bot_token_env} is required", file=sys.stderr)
        return 2

    sig_priv_b64 = os.environ.get(config.sig_priv_b64_env)
    if not sig_priv_b64:
        print(f"Error: environment variable {config.sig_priv_b64_env} is required", file=sys.stderr)
        return 2
    sig_priv = crypto.b64_decode(sig_priv_b64)
    sig_kp = crypto.HybridSigKeypair(crypto.sig_public_from_private(sig_priv), sig_priv)

    kem_kp = None
    kem_priv_b64 = os.environ.get(config.kem_priv_b64_env)
    if kem_priv_b64:
        kem_priv = crypto.b64_decode(kem_priv_b64)
        kem_kp = crypto.HybridKemKeypair(crypto.kem_public_from_private(kem_priv), kem_priv)

    adapter = _build_adapter(config)
    async with CampfireClient(
        config.campfire_url,
        bot_token=bot_token,
        sig_keypair=sig_kp,
        kem_keypair=kem_kp,
    ) as client:
        runner = BridgeRunner(client, adapter, config)
        await runner.run()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campfire-bridge",
        description="Zero-knowledge external chat bridge sidecar for Campfire",
    )
    parser.add_argument("--config", required=True, help="Path to bridge JSON config file")
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate config JSON without connecting or requiring tokens",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(
        run_bridge_from_config(args.config, validate_only=bool(args.validate_only))
    )


if __name__ == "__main__":
    raise SystemExit(main())
