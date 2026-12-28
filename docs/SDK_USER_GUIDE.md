# Campfire SDK User Guide

This guide tells developers how to install, test, and use `campfire-sdk`.
The guide uses simple active sentences modeled after ASD-STE100.

The SDK supports post-quantum end-to-end encryption (`mlkem768-mldsa65-aes256gcm-v1`):

- **Hybrid KEM:** `X25519 + ML-KEM-768` with `HKDF-SHA384`
- **Hybrid Signature:** `Ed25519 + ML-DSA-65`
- **Symmetric AEAD:** `AES-256-GCM` with canonical AAD
- **Password and Recovery KDF:** `Argon2id` (`64 MiB`, `t=3`, `p=4`)
- **WebSocket Auth:** First-frame JSON auth only (query-string tokens are rejected)

---

## 1. Prerequisites

Install these tools before you start:

- **Python:** 3.12 or newer (for `campfire-sdk/python`)
- **Node.js:** 24.0 or newer with OpenSSL 4.x / 3.5+ (for `campfire-sdk/ts`)
- **OpenSSL:** 3.5 or newer (for Python `ML-KEM-768` and `ML-DSA-65`)
- **Campfire Server:** Running instance at `https://<your-server>`

Check your tool versions:

```bash
python3 --version
node --version
openssl version
```

---

## 2. Install the SDK

### Python SDK

1. Open a terminal in the `campfire-sdk/python` directory.
2. Create a virtual environment.
3. Install the package in editable mode.

```bash
cd /home/michael/Projects/campfire/campfire-sdk/python
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### TypeScript SDK

The TypeScript SDK has zero runtime npm dependencies.
Node.js 24 runs TypeScript files directly.

1. Open a terminal in the `campfire-sdk/ts` directory.
2. Check the package directory.

```bash
cd /home/michael/Projects/campfire/campfire-sdk/ts
ls src test
```

---

## 3. Verify the Post-Quantum Test Vectors

Run the vector tests before you connect to a server.
These tests confirm that your runtime matches `vectors/pqc_v1_vectors.json` byte for byte.

### Python Vector Test

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m campfire_sdk.cli verify-vectors
```

Expected output contains `"all_passed": true`.

Run the full Python test suite:

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m pytest -v python/tests
```

### TypeScript Vector Test

```bash
cd /home/michael/Projects/campfire/campfire-sdk/ts
node --test test/*.test.ts
```

Expected output shows all tests passed and zero failures.

---

## 4. Check Server Information and Generate Keys

### Fetch Server Info

Use `info` to check the server PQC suite and SHA-384 fingerprint.

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m campfire_sdk.cli info \
  --server https://camp.example.org
```

The output shows:

- `server_version`
- `api_version`
- `pqc_suite_version`
- `server_sig_fingerprint_sha384`
- `capabilities` (look for `bots_e2ee` and `slash_commands`)

### Generate a Local Keypair

Use `keygen` to generate a Hybrid `Ed25519 + ML-DSA-65` and `X25519 + ML-KEM-768` keypair.

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m campfire_sdk.cli keygen > bot_keys_preview.json
chmod 600 bot_keys_preview.json
```

**Caution:** Do not commit key files to Git. Keep key file permissions at `0600`.

---

## 5. Create a Bot and Grant Channel Access

A bot has no access to any channel by default.
An owner or admin must create the bot and grant each channel explicitly.
A bot cannot join Direct Messages, Friends endpoints, or LiveKit voice rooms.

### Option A: Use the Desktop Client Admin Panel

1. Open Campfire Desktop and sign in as an Owner or Admin.
2. Open **Admin Panel**.
3. Select **Bots**.
4. Enter a lowercase username and a display name.
5. Select **Create Bot**.
6. Copy the one-time `cfb_` bot token. The server will not show it again.
7. Select a channel and click **Grant Channel** so the bot can read and write that channel.

### Option B: Use the REST API (`curl`)

Set your server URL and admin access token:

```bash
export CAMPFIRE_SERVER_URL="https://camp.example.org"
export ADMIN_JWT="<your-admin-access-token>"
```

1. Create the bot:

```bash
curl -sS -X POST "$CAMPFIRE_SERVER_URL/api/v1/admin/bots" \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "dicebot",
    "display_name": "Dice Bot",
    "token_label": "production"
  }' | jq .
```

Save the returned `token` (`cfb_...`), `device_id`, and `bot.id`.

2. List channels to find the target `channel_id`:

```bash
curl -sS "$CAMPFIRE_SERVER_URL/api/v1/channels" \
  -H "Authorization: Bearer $ADMIN_JWT" | jq '.[] | {id, name, type}'
```

3. Grant the channel to the bot:

```bash
export BOT_ID="<bot.id>"
export CHANNEL_ID="<channel_id>"

curl -sS -X POST "$CAMPFIRE_SERVER_URL/api/v1/admin/bots/$BOT_ID/channels/$CHANNEL_ID" \
  -H "Authorization: Bearer $ADMIN_JWT" | jq .
```

4. After the bot registers its PQ device key (Step 6), wrap the channel's `CEK` to the bot from an active member client.
   Desktop clients do this automatically when the channel epoch updates or an admin rotates the channel key.

---

## 6. Run the Reference Example Bots

Both example bots load or create a `0600` key file (`CAMPFIRE_KEY_FILE`), verify `/api/v1/users/me`, register the bot device key, and sync commands via `PUT /api/v1/bots/me/commands`.

### Set Environment Variables

```bash
export CAMPFIRE_SERVER_URL="https://camp.example.org"
export CAMPFIRE_TOKEN="cfb_<your-bot-token>"
export CAMPFIRE_KEY_FILE="./dicebot_keys.json"
```

Do not put `CAMPFIRE_TOKEN` directly on the command line. Use environment variables or `--token-file`.

### Run the Tabletop Dice Roller Bot

Python:

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 examples/python/dice_roller_bot.py
```

TypeScript (Node 24+):

```bash
cd /home/michael/Projects/campfire/campfire-sdk/ts
node ../examples/ts/dice_roller_bot.ts
```

Test commands in the granted channel:

- `/roll 1d20`
- `/roll 4d6kh3+2`
- Click **Roll Again** on the E2EE embed card.

Limits enforced by the Dice Roller bot:

- Dice count: `1` to `100`
- Sides per die: `2` to `1000`
- No `eval()` is used; random values use the OS CSPRNG.

### Run the Scheduled Reminders Bot

Python:

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 examples/python/reminders_bot.py
```

TypeScript (Node 24+):

```bash
cd /home/michael/Projects/campfire/campfire-sdk/ts
node ../examples/ts/reminders_bot.ts
```

Test commands in the granted channel:

- `/remind 30s Check the oven`
- `/remind 15m Start the session`
- `/reminders`
- Click **Cancel** on the reminder embed card.

Limits enforced by the Reminders bot:

- Duration range: `10s` to `30d`
- Maximum message length: `240` characters
- Maximum active reminders per user: `20`
- Delivery uses the latest cached `CEK` epoch so reminders survive key rotation.

---

## 7. Write a Custom E2EE Bot

A custom bot registers commands, handles button interactions, and replies with encrypted embeds.
The SDK drops any incoming message whose Hybrid PQ signature is invalid.

### Python Example (`ping_bot.py`)

Create `ping_bot.py`:

```python
import asyncio
import os

from campfire_sdk import (
    ActionButton,
    BotCommandInvocation,
    BotContext,
    BotInteraction,
    CampfireBot,
    CampfireClient,
    CommandOption,
    Embed,
    EmbedField,
    load_or_generate_bot_keys,
)


def register(bot: CampfireBot) -> None:
    @bot.command(
        "ping",
        "Check bot latency and status",
        options=(
            CommandOption(name="note", description="Optional text", required=False),
        ),
    )
    async def cmd_ping(ctx: BotContext, inv: BotCommandInvocation) -> None:
        note = str(inv.args.get("note") or inv.raw_args or "Ready")
        embed = Embed(
            title="Pong",
            description="Bot received your encrypted command.",
            fields=(EmbedField(name="Note", value=note, inline=True),),
            footer="Signed with Ed25519 + ML-DSA-65",
            buttons=(
                ActionButton(id="ping_again", label="Ping Again", style="accent"),
            ),
        )
        await ctx.reply(embed, quote=True)

    @bot.on_interaction("ping_again")
    async def on_ping_again(ctx: BotContext, interaction: BotInteraction) -> None:
        await ctx.reply(f"Button {interaction.action_id} pressed.")


async def main() -> None:
    server = os.environ["CAMPFIRE_SERVER_URL"]
    token = os.environ["CAMPFIRE_TOKEN"]
    keys = load_or_generate_bot_keys(os.environ.get("CAMPFIRE_KEY_FILE", "./bot_keys.json"))
    async with CampfireClient(
        server,
        bot_token=token,
        device_id=keys.device_id,
        sig_keypair=keys.sig_keypair,
        kem_keypair=keys.kem_keypair,
    ) as client:
        await client.get_me()
        await client.ensure_bot_device_registered(device_id=keys.device_id)
        bot = CampfireBot(client)
        register(bot)
        await bot.run()


if __name__ == "__main__":
    asyncio.run(main())
```

Run it:

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 ping_bot.py
```

Or run a script that defines `register(bot)` with the CLI:

```bash
export CAMPFIRE_TOKEN="cfb_<your-bot-token>"
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m campfire_sdk.cli bot-run \
  --server "$CAMPFIRE_SERVER_URL" \
  --script ./ping_bot.py
```

### TypeScript Example (`ping_bot.ts`)

Create `ping_bot.ts`:

```ts
import {
  CampfireBot,
  CampfireClient,
  loadOrGenerateBotKeys,
} from "./src/index.ts";

const keys = loadOrGenerateBotKeys(process.env.CAMPFIRE_KEY_FILE ?? "./bot_keys.json");
const client = new CampfireClient(process.env.CAMPFIRE_SERVER_URL!, {
  botToken: process.env.CAMPFIRE_TOKEN!,
  deviceId: keys.deviceId,
  sigKeypair: keys.sigKeypair,
  kemKeypair: keys.kemKeypair,
});

await client.getMe();
await client.ensureBotDeviceRegistered(keys.deviceId);

const bot = new CampfireBot(client);

bot.command(
  {
    name: "ping",
    description: "Check bot status",
    options: [{ name: "note", description: "Optional text", type: "string", required: false }],
  },
  async (ctx, inv) => {
    const note = String(inv.args.note ?? (inv.raw_args || "Ready"));
    await ctx.reply(
      {
        title: "Pong",
        description: "Bot received your encrypted command.",
        fields: [{ name: "Note", value: note, inline: true }],
        footer: "Signed with Ed25519 + ML-DSA-65",
        buttons: [{ id: "ping_again", label: "Ping Again", style: "accent" }],
      },
      true,
    );
  },
);

bot.onInteraction("ping_again", async (ctx, interaction) => {
  await ctx.reply(`Button ${interaction.action_id} pressed.`);
});

await bot.run();
```

Run it:

```bash
cd /home/michael/Projects/campfire/campfire-sdk/ts
node ping_bot.ts
```

---

## 8. Send Messages and Listen to Events from the CLI

Use `--token-file` or `CAMPFIRE_TOKEN` so secrets do not appear in shell history or process lists.

```bash
printf '%s' 'cfb_<your-bot-token>' > ~/.campfire_token
chmod 600 ~/.campfire_token
```

Stream WebSocket event types (uses first-frame auth):

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m campfire_sdk.cli listen \
  --server https://camp.example.org \
  --token-file ~/.campfire_token
```

Send an encrypted message when you already have the channel `CEK` and signing key:

```bash
export CAMPFIRE_IK_SIG_PRIV_B64="<base64-private-sig-key>"
export CAMPFIRE_CEK_HEX="<64-hex-char-cek>"

cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 -m campfire_sdk.cli send \
  --server https://camp.example.org \
  --token-file ~/.campfire_token \
  --channel "<channel_id>" \
  --epoch 1 \
  --message "Hello from the SDK"
```

---

## 9. Canonical E2EE Message Formats

All bot messages are encrypted with `AES-256-GCM` and signed with `Ed25519 + ML-DSA-65`.
The server stores only ciphertext.

### Command Message (`kind: "command"`)

```json
{
  "v": 1,
  "kind": "command",
  "body": "/roll 2d6+3",
  "command": "roll",
  "args": "2d6+3"
}
```

### Embed Message (`kind: "embed"`)

Limits: maximum `25` fields and maximum `5` buttons.
Allowed button styles: `accent`, `default`, `danger`.

```json
{
  "v": 1,
  "kind": "embed",
  "body": "Roll Result: 11",
  "embed": {
    "title": "Roll Result",
    "description": "Rolled `2d6+3`",
    "fields": [
      { "name": "Total", "value": "11", "inline": true }
    ],
    "footer": "Campfire Dice Bot"
  },
  "buttons": [
    { "id": "roll_again:2d6+3", "label": "Roll Again", "style": "accent" }
  ]
}
```

### Interactive Button Click (`kind: "interactive"`)

```json
{
  "v": 1,
  "kind": "interactive",
  "body": "Roll Again",
  "interaction": {
    "action_id": "roll_again:2d6+3",
    "target_message_id": "<message-uuid>"
  }
}
```

---

## 10. Rotate Tokens, Revoke Channels, and Delete a Bot

### Mint a New Token

```bash
curl -sS -X POST "$CAMPFIRE_SERVER_URL/api/v1/admin/bots/$BOT_ID/tokens" \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{"label": "rotated-2026-12"}' | jq .
```

### Revoke an Old Token

This disconnects the bot WebSocket immediately.

```bash
curl -sS -X DELETE "$CAMPFIRE_SERVER_URL/api/v1/admin/bots/$BOT_ID/tokens/<token_id>" \
  -H "Authorization: Bearer $ADMIN_JWT" | jq .
```

### Remove a Bot from a Channel

This marks the channel for `CEK` rotation (`cek_rotation_pending = true`) and emits `cek_rotation_required` with reason `"bot_removed"`.

```bash
curl -sS -X DELETE "$CAMPFIRE_SERVER_URL/api/v1/admin/bots/$BOT_ID/channels/$CHANNEL_ID" \
  -H "Authorization: Bearer $ADMIN_JWT" | jq .
```

### Delete a Bot

This revokes all tokens and keys, removes all channel grants, triggers `CEK` rotation on every affected channel, and disconnects active sockets.

```bash
curl -sS -X DELETE "$CAMPFIRE_SERVER_URL/api/v1/admin/bots/$BOT_ID" \
  -H "Authorization: Bearer $ADMIN_JWT" | jq .
```

---

## 11. Room Toys (`toy_event`)

Room Toys send interactive state as encrypted `toy_event` messages.
The server never parses or stores plaintext toy data.

Supported `toy_id` values and actions:

| `toy_id` | Allowed `action` values |
| :--- | :--- |
| `dice_tray` | `roll`, `clear` |
| `turn_tracker` | `start`, `advance`, `set`, `reset` |
| `whiteboard` | `stroke`, `erase`, `clear` |
| `timer` | `start`, `pause`, `resume`, `reset` |

Validation limits enforced by both SDKs:

- Maximum `action` length: `32` characters (`[a-z0-9_-]`)
- Maximum `summary_body` length: `512` characters
- Maximum JSON `data` size: `8192` bytes
- Maximum JSON `data` nesting depth: `4`

### Send and Receive a `toy_event` in Python

1. Import `ToyEvent` from `campfire_sdk`.
2. Build a validated `ToyEvent` object.
3. Call `client.send_toy_event` or `ctx.send_toy_event`.
4. Register `@bot.on_toy_event` to handle verified incoming events.

```python
from campfire_sdk import BotContext, CampfireBot, DecryptedMessage, ToyEvent

event = ToyEvent(
    toy_id="dice_tray",
    action="roll",
    data={
        "roll_id": "01950000-0000-7000-8000-000000000010",
        "notation": "2d6+3",
        "results": [4, 6],
        "modifier": 3,
        "total": 13,
    },
    summary_body="Rolled 2d6+3 = 13",
)

await client.send_toy_event(channel_id, event)


def register(bot: CampfireBot) -> None:
    @bot.on_toy_event("dice_tray")
    async def on_dice_tray(ctx: BotContext, msg: DecryptedMessage, ev: ToyEvent) -> None:
        await ctx.reply(f"Received {ev.toy_id}:{ev.action} ({ev.summary_body})")
```

The bot drops any `toy_event` whose Hybrid PQ signature fails verification.

Run the Dice Roller bot with `--tray` to emit `dice_tray` events:

```bash
cd /home/michael/Projects/campfire/campfire-sdk
PYTHONPATH=python/src python3 examples/python/dice_roller_bot.py --tray
```

### Send and Receive a `toy_event` in TypeScript

```ts
import { type ToyEvent } from "./src/index.ts";

const event: ToyEvent = {
  toy_id: "timer",
  action: "start",
  data: {
    timer_id: "01950000-0000-7000-8000-000000000020",
    duration_ms: 300000,
    remaining_ms: 300000,
    ends_at: null,
  },
  summary_body: "Timer started (5m)",
};

await client.sendToyEvent(channelId, event);

bot.onToyEvent("timer", async (ctx, _msg, ev) => {
  await ctx.reply(`Timer ${ev.action}: ${ev.summary_body ?? ""}`);
});
```

Run the TypeScript Dice Roller bot with `--tray`:

```bash
cd /home/michael/Projects/campfire/campfire-sdk/ts
node ../examples/ts/dice_roller_bot.ts --tray
```

---

## 12. Creator Kit (`cfroom_cli.py`)

Use the Creator Kit to pack, validate, inspect, and hash `.cfroom` room bundles.
Both CLI scripts use Python 3.12+ standard library only.

### Pack and Verify a 3D or 2D Room Bundle

1. Prepare a folder with `manifest.json` and room assets.
2. Run `pack` to build a validated `.cfroom` archive.
3. Run `validate` to confirm archive integrity and safety limits.
4. Run `inspect` to review manifest metadata, file list, and VRAM use.
5. Run `sha384` to get the digest for `scene_sha384` pinning.

```bash
cd /home/michael/Projects/campfire/campfire-sdk

# Pack a directory into a validated .cfroom bundle
python3 creator-kit/cfroom_cli.py pack ./my_room_export ./my_room.cfroom

# Validate an existing .cfroom bundle (exit 0 = valid)
python3 creator-kit/cfroom_cli.py validate ./my_room.cfroom

# Inspect bundle contents, metrics, and SHA-384
python3 creator-kit/cfroom_cli.py inspect ./my_room.cfroom

# Print the lowercase SHA-384 digest
python3 creator-kit/cfroom_cli.py sha384 ./my_room.cfroom
```

Add `--json` to `pack`, `validate`, or `inspect` for machine-readable output.

### Export a 2D Tiled Room (`export_cfroom_2d.py`)

1. Copy a starter template from `creator-kit/tiled/`.
2. Save all tilesets inside the `.tmj` file (do not use external `.tsx` files).
3. Run `export_cfroom_2d.py` to build and validate the `.cfroom` bundle.

```bash
cd /home/michael/Projects/campfire/campfire-sdk

python3 creator-kit/tiled/export_cfroom_2d.py \
  ./my_map.tmj \
  ./my_2d_room.cfroom \
  --scene-id my_2d_room \
  --display-name "My Cozy Clearing" \
  --theme-tag fantasy \
  --manifest-out ./my_2d_room.manifest.json
```

See [creator-kit/README.md](../creator-kit/README.md) for marker names, asset caps, and licensing rules.

---

## 13. Run a Personal BYOK AI Agent

Use the personal BYOK AI agent example to connect your own local or cloud model to a Campfire **text channel**.
The agent runs as a user-operated `users.is_bot = true` bot with full Hybrid PQ E2EE.
It does not join voice rooms, 2D/3D Campfire spaces, or Direct Messages.

### Privacy Note

- **Local Ollama:** Prompts stay on your computer when you use `http://localhost:11434`.
- **Cloud Providers:** When you invoke the agent, the scrubbed prompt leaves end-to-end encryption and goes to your chosen provider (`openai`, `openai_compat`, `anthropic`, or `gemini`) over HTTPS.
- The Campfire server still stores only encrypted ciphertext.

### Option A: Run with Local Ollama

1. Start Ollama on your computer (`http://localhost:11434`) and pull a model.
2. Export the required environment variables.
3. Set `CAMPFIRE_OLLAMA_ALLOW_LOCAL=1` explicitly to permit loopback HTTP.
4. Start the Python or TypeScript agent.

```bash
export CAMPFIRE_SERVER_URL="https://camp.example.org"
export CAMPFIRE_TOKEN="cfb_<your-bot-token>"
export CAMPFIRE_KEY_FILE="./ai_agent_keys.json"
export CAMPFIRE_AI_PROVIDER="ollama"
export CAMPFIRE_AI_MODEL="llama3.2"
export CAMPFIRE_OLLAMA_ALLOW_LOCAL="1"
```

This standalone example reads `CAMPFIRE_TOKEN` (unlike the companion app wrapper, which uses `CAMPFIRE_BOT_TOKEN`).

Python:

```bash
cd campfire-sdk
PYTHONPATH=python/src python3 examples/python/personal_ai_agent.py
```

TypeScript (Node 24+):

```bash
cd campfire-sdk/ts
node ../examples/ts/personal_ai_agent.ts
```

### Option B: Run with a Cloud BYOK Provider

Set `CAMPFIRE_AI_PROVIDER`, `CAMPFIRE_AI_MODEL`, and `CAMPFIRE_AI_API_KEY`.
Keep `CAMPFIRE_OLLAMA_ALLOW_LOCAL` unset.
Use `CAMPFIRE_AI_ENDPOINT` only for `openai_compat` (must use `https://`).

```bash
export CAMPFIRE_SERVER_URL="https://camp.example.org"
export CAMPFIRE_TOKEN="cfb_<your-bot-token>"
export CAMPFIRE_KEY_FILE="./ai_agent_keys.json"
export CAMPFIRE_AI_PROVIDER="openai"          # or anthropic, gemini, openai_compat
export CAMPFIRE_AI_MODEL="gpt-4o-mini"
export CAMPFIRE_AI_API_KEY="<your-api-key>"
# For openai_compat only:
# export CAMPFIRE_AI_ENDPOINT="https://openrouter.ai/api/v1/chat/completions"
```

Python:

```bash
cd campfire-sdk
PYTHONPATH=python/src python3 examples/python/personal_ai_agent.py
```

TypeScript (Node 24+):

```bash
cd campfire-sdk/ts
node ../examples/ts/personal_ai_agent.ts
```

### Invoke the Agent

Passive background listening is **OFF** by default.
In a granted text channel, invoke the agent explicitly:

- `/ask Summarize the last three meeting decisions.`
- `@agent Explain how AES-256-GCM AAD works.`

Optional environment variables:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CAMPFIRE_AI_HANDLE` | `agent` | Mention trigger (`@<handle>`) |
| `CAMPFIRE_AI_COMMAND` | `ask` | Slash command trigger (`/<command>`) |
| `CAMPFIRE_AI_SOUL_FILE` | unset | Path to optional `SOUL.md` persona file (Gate 3) |
| `CAMPFIRE_AI_MAX_TOKENS` | `512` | Output token cap (`32` to `2048`) |
| `CAMPFIRE_AI_COOLDOWN_SECONDS` | `10` | Per-user cooldown between calls |
| `CAMPFIRE_AI_DAILY_TOKEN_BUDGET` | `25000` | Daily UTC token budget |

### Security Limits

- **Signature Gate:** Messages with invalid or missing Hybrid PQ signatures are dropped before processing.
- **SSRF Guard:** Cloud endpoints must use `https://`. Private, loopback, link-local (`169.254.169.254`), `.local`, and `.internal` hosts are blocked. Local `http://localhost:11434` requires both `CAMPFIRE_AI_PROVIDER=ollama` and `CAMPFIRE_OLLAMA_ALLOW_LOCAL=1`.
- **3-Gate Prompt:** Gate 1 locks safety rules and wraps user text in escaped `<untrusted_data>` tags. Gate 2 limits scope to text-channel replies. Gate 3 places optional `SOUL.md` preferences below Gate 1 and Gate 2.
- **No Code Execution:** The agent returns plain text only and has no shell, file, or tool execution.
- **Secret Scrubbing:** Common API keys, tokens, JWTs, bearer headers, and private keys are redacted before any provider request.
- **No Secret Logging:** The agent never writes `CAMPFIRE_TOKEN`, `CAMPFIRE_AI_API_KEY`, raw prompts, or raw replies to logs.

---

## 14. Federation and Guest Passports

Use the Phase 8 federation APIs to connect trusted Campfire servers ("Campfire Portals") and federated 1:1 Direct Messages.
All server-to-server (S2S) signatures and Guest Passports use Hybrid `Ed25519 + ML-DSA-65` keys.

### Protocol Constants

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `FED_S2S_SIG_DOMAIN` | `campfire-fed-s2s-v1|` | Domain prefix for signed S2S HTTP requests. |
| `GUEST_PASSPORT_SIG_DOMAIN` | `campfire-guest-passport-v1|` | Domain prefix for `cfp1.` Guest Passports. |
| `FEDERATED_DM_NAMESPACE_UUID` | `6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f` | UUIDv5 namespace for deterministic 1:1 DM IDs. |
| `PASSPORT_MAX_TTL_SECONDS` | `300` | Maximum allowed lifetime of a Guest Passport. |

### Discover a Server and Check Capabilities

Call `discover_well_known()` (`discoverWellKnown()`) to read `GET /.well-known/campfire-server`.
Call `get_info()` (`getInfo()`) to read `home_domain`, `federation_enabled`, `dm_federation_policy`, and `"federation_v1"` in `capabilities`.

### Visit a Peered Server with a Guest Passport (Python)

1. List peered servers on your home server.
2. Mint a short-lived `cfp1.` Guest Passport (TTL `<= 300` seconds).
3. Verify the passport locally with `crypto.verify_guest_passport()` and the home server public key.
4. Exchange the passport on the remote server for a non-refreshable guest token.
5. Call `guest_enter_channel()` to get a zero-history grant.
6. Call `guest_leave_channel()` when you leave to revoke the grant and rotate the channel key.

```python
import asyncio
from campfire_sdk import CampfireClient, crypto


async def visit_portal(home_token: str, home_url: str, peer_url: str, peer_domain: str, channel_id: str) -> None:
    async with CampfireClient(home_url, access_token=home_token) as home:
        home_info = await home.get_info()
        well_known = await home.discover_well_known(peer_url)
        peers = await home.list_federation_peers()
        print("Peer enabled:", well_known.federation_enabled, "Peers:", [p.domain for p in peers])

        # 1. Mint a short-lived Guest Passport (<= 300s).
        minted = await home.mint_guest_passport(peer_domain, channel_id=channel_id, ttl_seconds=120)

        # 2. Verify the compact cfp1. token offline against the home server key.
        home_pub = crypto.b64_decode(home_info.server_sig_public_key)
        claims = crypto.verify_guest_passport(
            minted.passport,
            home_pub,
            expected_aud=peer_domain,
            expected_kid=home_info.server_sig_fingerprint_sha384,
        )
        print("Verified passport for:", claims["handle"])

    # 3. Exchange the passport on the peer server and enter/leave a channel.
    async with CampfireClient(peer_url) as guest:
        exchanged = await guest.exchange_guest_passport(minted.passport)
        print("Guest role:", exchanged.user.role, "is_remote:", exchanged.user.is_remote)

        entered = await guest.guest_enter_channel(channel_id)
        print("Entered at min_epoch:", entered.min_epoch)

        left = await guest.guest_leave_channel(channel_id)
        print("Left:", left.left, "CEK rotation needed:", left.cek_rotation_required)


# Derive the deterministic 1:1 DM UUID shared by both servers.
dm_id = crypto.derive_federated_dm_id("alice@camp-a.example", "bob@camp-b.example")
```

### Visit a Peered Server with a Guest Passport (TypeScript)

```ts
import { CampfireClient, crypto } from "./src/index.ts";

const home = new CampfireClient("https://camp-a.example", { accessToken: homeToken });
const homeInfo = await home.getInfo();
const peerWellKnown = await home.discoverWellKnown("https://camp-b.example");
const peers = await home.listFederationPeers();
console.log("Peer enabled:", peerWellKnown.federation_enabled, "Peers:", peers.length);

// 1. Mint and verify a short-lived cfp1. Guest Passport (<= 300s).
const minted = await home.mintGuestPassport("camp-b.example", {
  channelId,
  ttlSeconds: 120,
});
const homePub = crypto.b64Decode(homeInfo.server_sig_public_key);
const claims = crypto.verifyGuestPassport(minted.passport, homePub, {
  expectedAud: "camp-b.example",
  expectedKid: homeInfo.server_sig_fingerprint_sha384,
});
console.log("Verified passport for:", claims.handle);

// 2. Exchange on the peer server, then enter and leave the federated channel.
const guest = new CampfireClient("https://camp-b.example");
const exchanged = await guest.exchangeGuestPassport(minted.passport);
console.log("Guest handle:", exchanged.user.handle, "is_remote:", exchanged.user.is_remote);

const entered = await guest.guestEnterChannel(channelId);
console.log("Entered at min_epoch:", entered.min_epoch);

const left = await guest.guestLeaveChannel(channelId);
console.log("Left:", left.left, "CEK rotation needed:", left.cek_rotation_required);

// 3. Send a federated friend request or open a deterministic 1:1 DM.
await home.sendFriendRequest("bob@camp-b.example");
const dm = await home.createDm({ peerHandle: "bob@camp-b.example" });
const expectedDmId = crypto.deriveFederatedDmId("alice@camp-a.example", "bob@camp-b.example");
console.log("DM ID:", dm.dm_id, "Deterministic ID:", expectedDmId);
```

### Verify S2S Request Signatures

Use `build_s2s_canonical_message()` and `verify_s2s_signature()` in Python (or `buildS2sCanonicalMessage()` and `verifyS2sSignature()` in TypeScript) to build or verify signed `X-Campfire-*` server-to-server requests:

- `X-Campfire-Origin-Domain`
- `X-Campfire-Target-Domain`
- `X-Campfire-Timestamp` (within `+-300` seconds)
- `X-Campfire-Nonce`
- `X-Campfire-Key-Id` (lowercase SHA-384 hex fingerprint)
- `X-Campfire-Signature` (base64 Hybrid `Ed25519 + ML-DSA-65` signature)

---

## 15. Server Discovery and The Campsite

Phase 9 adds post-quantum signed Server Cards, 1–2 hop peer gossip directories, and opt-in Nexus directory discovery (`PROTOCOL.md` v0.11).

Discovery is opt-in and off by default. A Server Card contains only public server metadata, listed non-private federated rooms, and peered portal domains. It never contains user identities, message plaintext, or encryption keys.

### Protocol Constants and Canonical JSON

- **Signature Domain:** `b"campfire-server-card-v1|"` (`SERVER_CARD_SIG_DOMAIN`)
- **Envelope Shape:** `{"card": { ... }, "signature": "<base64 3373 bytes>"}`
- **Canonical Bytes:** Compact ASCII JSON with keys sorted by Unicode code point and no spaces (`canonical_json_compact()` in Python, `canonicalJsonCompact()` in TypeScript). ASCII control characters (`\x00`–`\x1f` and DEL `\x7f`) and non-ASCII characters (including emoji) are escaped as lowercase `\uXXXX` (except standard escapes `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`; UTF-16 surrogate pairs are used for astral characters).
- **Card Bounds:** `schema_version == 1`, `0 < (expires_at - issued_at) <= 86400`, `issued_at <= now + 300s`, `tags <= 12`, `listed_rooms <= 32`, `linked_portals <= 64`, `public_link` is `null` or `https://` (`<= 512` chars).
- **Origin & PQ Checks:** `api_base_url` host must match `domain` and use `https://` (unless explicitly allowlisted). `server_sig_public_key` must decode to 1984 bytes and match the 96-char lowercase hex `server_sig_fingerprint_sha384`.

### Fetch and Verify Discovery Data (Python)

```python
from campfire_sdk import CampfireClient, crypto

async def discover_campsite() -> None:
    async with CampfireClient("https://alpha.example", access_token="<local-token>") as client:
        # 1. Fetch and PQ-verify the server's public Server Card.
        verified_card = await client.get_server_card()
        print("Community:", verified_card.card.community_name)
        print("Fingerprint:", verified_card.fingerprint_sha384)
        print("Listed rooms:", len(verified_card.card.listed_rooms))

        # 2. Fetch the local 1-2 hop gossip directory (requires local non-guest auth).
        directory = await client.get_federation_directory()
        for entry in directory.cards:
            print(f"Hop {entry.hop_distance}: {entry.card.domain} ({entry.card.community_name})")

        # 3. Query an opt-in Nexus relay.
        # The SDK enforces https:// (except loopback) and NEVER sends your home Bearer token.
        nexus = await client.fetch_nexus_directory(
            "https://nexus.example",
            tag="retro-gaming",
            theme="forest",
            min_open_seats=1,
            limit=50,
        )
        print(f"Found {nexus.total} listed servers and {len(nexus.edges)} mutual portal edges.")
        for item in nexus.cards:
            print("-", item.domain, item.card.tags)

# Verify any standalone Server Card envelope offline:
# verified = crypto.verify_server_card_envelope(envelope, expected_domain="alpha.example")
```

### Fetch and Verify Discovery Data (TypeScript)

```ts
import { CampfireClient, crypto } from "@campfire/sdk";

const client = new CampfireClient("https://alpha.example", {
  accessToken: "<local-token>",
});

// 1. Fetch and PQ-verify the server's public Server Card.
const verifiedCard = await client.getServerCard();
console.log("Community:", verifiedCard.card.community_name);
console.log("Fingerprint:", verifiedCard.fingerprint_sha384);

// 2. Fetch the local 1-2 hop gossip directory (local non-guest Bearer auth).
const directory = await client.getFederationDirectory();
for (const entry of directory.cards) {
  console.log(`Hop ${entry.hop_distance}: ${entry.card.domain} (${entry.card.community_name})`);
}

// 3. Query an opt-in Nexus relay.
// Enforces https:// (except loopback) and NEVER sends your home Bearer token.
const nexus = await client.fetchNexusDirectory("https://nexus.example", {
  tag: "retro-gaming",
  theme: "forest",
  minOpenSeats: 1,
  limit: 50,
});
console.log(`Found ${nexus.total} listed servers and ${nexus.edges.length} mutual portal edges.`);

// Produce Python-compatible canonical signing bytes or verify offline:
const canonical = crypto.canonicalJsonCompact(verifiedCard.raw_card);
console.log("Canonical bytes length:", Buffer.byteLength(canonical, "utf8"));
```

### Security Rules for Discovery Clients

- Always verify the Hybrid `Ed25519 + ML-DSA-65` signature before showing a server card in a UI or trusting its `api_base_url`.
- `get_federation_directory()` and `fetch_nexus_directory()` skip tampered, expired, or invalid peer cards when verification is enabled (default).
- `fetch_nexus_directory()` rejects non-HTTPS relay URLs (except `localhost`, `127.0.0.1`, and `::1`), disables redirects, uses an isolated HTTP client (`credentials: "omit"` in TypeScript, fresh `httpx.AsyncClient` in Python), and never sends your home server `Authorization` header or cookies to the Nexus relay. When verification is disabled (`verify_cards=False` / `verifyCards: false`), returned card records set `signature_verified` to `false`.

---

## 16. Security Hardening, Scaling Defaults, and Localhost TLS

Phase 9.1 enforces these defaults in both Python and TypeScript:

- **Fail-Closed Signatures:** `decrypt_message_payload` / `decryptMessagePayload` verifies the sender's Hybrid `Ed25519 + ML-DSA-65` signature *before* `HKDF`/`AES-256-GCM` decryption (`require_valid_signature=True` / `requireValidSignature: true` by default). Missing, malformed, or invalid signatures raise `CampfireCryptoError`.
- **Live `CEK` Rotation:** `CampfireBot` listens for `"cek_envelope_available"` (and keeps `"cek_envelope_created"` as an alias) and requests envelopes with `since_epoch = max_cached_epoch + 1` on forward cache misses.
- **Chunked `CEK` Uploads & `429` Backoff:** `wrap_and_upload_cek` / `wrapAndUploadCek` splits uploads into batches of `<= 200` envelopes, verifies each device key once per call, flushes `TofuPinStore` once per batch, and honors HTTP `429 Retry-After` (capped at 30s) with exponential backoff.
- **Aligned Vault AADs & Encrypted Bot Device Labels:** `VaultManager` binds AADs (`campfire-vault-wrap-v1|password`, `campfire-vault-wrap-v1|recovery`, `campfire-device-label-v1|<device_id>`) while keeping legacy `b""` decrypt fallback. Bot device labels are encrypted with `HKDF-SHA384` + `AES-256-GCM` before upload.
- **Scoped Server TOFU & Transport Read Caps:** Server identity pins are scoped to `server:<base_url>` (migrating legacy `server:identity` entries on exact match). External/default HTTP reads are capped at `2 MiB` (`16 MiB` for `/keys`), and WebSocket frames are capped at `256 KiB`.
- **Localhost Dev TLS (`tls internal`):** Extract Caddy's local root CA once (`docker compose -f docker-compose.dev.yml cp caddy:/data/caddy/pki/authorities/local/root.crt /tmp/campfire-caddy-root.crt`) and pass `SSL_CERT_FILE=/tmp/campfire-caddy-root.crt` (Python) or `NODE_EXTRA_CA_CERTS=/tmp/campfire-caddy-root.crt` (Node 24+).

---

## 17. DM Calling, Federated Attachments & P2P File Transfers (Phase 9.8)

Both Python and TypeScript SDKs provide 1:1 APIs for custom desktop, mobile, and KDE Plasma/Qt6 apps implementing `PROTOCOL.md` v0.12 (`dm_calling_v1`, `federated_dm_attachments_v1`, `p2p_file_transfer_v1`):

### E2EE 1:1, Group, and Federated DM Voice/Video Calling

```python
call = await client.ring_dm_call(dm_id, call_type="video")
accepted = await client.accept_dm_call(dm_id, call.call_id)
join = await client.join_dm_call(dm_id, federated_join=accepted.federated_join)
# join.livekit_url, join.token, join.mek (256-bit SFrame key derived from DM CEK)
await client.start_stream(dm_id, preset="720p30")
await client.stop_stream(dm_id)
await client.end_dm_call(dm_id, call_id=call.call_id)
```

For federated calls, `join_dm_call` / `joinDmCall` exchanges `federated_join.passport` against a fresh isolated host client so your home server bearer token is never sent cross-origin.

### Local & Federated Encrypted Attachments

```python
enc = crypto.encrypt_attachment_blob(plaintext=raw_bytes, channel_id=dm_id, attachment_id=att_id)
await client.upload_attachment(dm_id, enc.ciphertext, attachment_id=att_id)
blob = await client.download_attachment(att_id)  # transparently proxies federated DM blobs
pt = crypto.decrypt_attachment_blob(
    ciphertext=blob,
    channel_id=dm_id,
    attachment_id=att_id,
    file_key=enc.file_key,
    nonce=enc.nonce,
    expected_sha384=enc.sha384,
)
```

### Direct P2P Large-File Transfers (`campfire-p2p-file-v1`)

```python
ice = await client.get_ice_servers()
await client.send_p2p_signal_encrypted(
    dm_id,
    transfer_id=tx_id,
    target_user_id=peer_user_id,
    signal_type="offer",
    epoch=epoch,
    payload=offer.to_dict(),
)
# On WS `dm_p2p_signal`: verifies Hybrid Ed25519+ML-DSA-65 sender_sig BEFORE AES-256-GCM decrypt
plaintext_signal = await client.decrypt_p2p_signal_event(event["payload"])

# Stream 64 KiB CFP2 binary DataChannel frames with monotonic index + SHA-384 + key zeroing
sender = crypto.P2pFileTransferSender(transfer_id=tx_id, file_key=file_key, size_bytes=len(data))
frames = sender.encrypt_all_chunks(data)
receiver = crypto.P2pFileTransferReceiver(
    transfer_id=tx_id, file_key=file_key, size_bytes=len(data), expected_sha384=sender.sha384_hex
)
for frame in frames:
    chunk_bytes, is_final = receiver.receive_chunk(frame)
```

TypeScript (`@campfire/sdk`) provides exact 1:1 camelCase equivalents (`ringDmCall`, `acceptDmCall`, `joinDmCall`, `uploadAttachment`, `downloadAttachment`, `getIceServers`, `sendP2pSignalEncrypted`, `decryptP2pSignalEvent`, `crypto.encryptAttachmentBlob`, `crypto.decryptAttachmentBlob`, `crypto.P2pFileTransferSender`, `crypto.P2pFileTransferReceiver`, `crypto.verifyP2pFileVectors`).

---

## 18. Building a Human Multi-Account Client (`@campfire/sdk/browser`)

In addition to bots, `campfire-sdk` supports full human desktop, pager, and WebView clients via Python `CampfireClient`, Node 24+ `CampfireClient`, and the zero-`node:*`, zero-`Buffer` `@campfire/sdk/browser` entrypoint (`CampfirePortableClient`).

### Pluggable Runtime Adapters (Tauri / Browser / Electron)

Import from `@campfire/sdk/browser` and inject platform adapters:

- `cryptoProvider: CampfireCryptoProvider` — backs Hybrid ML-KEM-768+X25519, ML-DSA-65+Ed25519, AES-256-GCM, Argon2id, and CFP2 P2P chunk framing (for example, pure-Rust `fips203`/`fips204` commands via Tauri IPC).
- `fetchImpl` — custom HTTP transport (essential for desktop WebViews because `campfire-server` emits zero CORS headers and LAN deployments may pin a custom CA PEM).
- `wsFactory` — custom WebSocket transport supporting first-frame auth (`{type: "auth", token}`) without query-string tokens.
- `pinStorage: PinStorage` — async `load()` / `save(pins)` persistence for `PortableTofuPinStore` (for example, encrypted SQLite).

```ts
import {
  CampfirePortableClient,
  PortableTofuPinStore,
  generateMnemonic24,
  pickSpotCheckIndices,
} from "@campfire/sdk/browser";

const tofuStore = new PortableTofuPinStore(myCryptoProvider, myPinStorage);
const client = new CampfirePortableClient("https://family.example.org", {
  cryptoProvider: myCryptoProvider,
  fetchImpl: myTauriFetch,
  wsFactory: myTauriWsFactory,
  tofuStore,
});
```

### Server Discovery & Explicit First-Contact TOFU

Call `client.getInfo(false)` during onboarding so you can inspect `server_sig_fingerprint_sha384` and prompt the user before pinning via `await tofuStore.verifyServerInfo(info, serverUrl)`. Hard-block if an existing pin differs from the server's reported fingerprint.

### Human Auth: Sign In (MFA + New Device), Invite-Code Register & Claim

- **Sign In:** `client.login({ username, password, registerDeviceIfNew: true, totpCode, backupCode, deviceLabel })` automatically performs `loginChallenge`, Argon2id key derivation, and new-device PQ bundle submission. Catch `MfaRequiredError` / `PortableMfaRequiredError` to prompt for a 6-digit TOTP code or single-use backup code.
- **Register (Open or Invite-Only):** Generate a 24-word BIP-39 recovery key (`generateMnemonic24()` / `bip39.generate_mnemonic_24()`), display it with Copy/Printable Backup export, enforce a 3-word spot check (`pickSpotCheckIndices(3)`), and call `client.register({ username, displayName, password, recoveryKey, inviteCode, serverPassword })`.
- **Admin-Provisioned Claim:** Reuse the same BIP-39 backup + spot check flow with `client.claimAccount({ claimToken, password, recoveryKey })`.
- **Multi-Account Isolation:** Key saved accounts by `(normalized_server_url, username)` — never send credentials across servers, and run one isolated client + WebSocket per enabled account (Campfire permits up to 8 concurrent WebSockets per user).

### Friends, DMs, Read States & Outbound WS Control Frames

- **Friends:** `listFriends`, `sendFriendRequest`, `acceptFriendRequest`, `removeFriend`, `blockUser`, `unblockUser`. Note that federated remote peers return `presence: null` — display them as *unknown* (hollow dot), never misleadingly as offline.
- **DMs & Channels:** `listDms`, `createDm`, `createGroupDm`, `addGroupDmMember`, `removeGroupDmMember`, `updateGroupDmName` (encrypt the group name client-side before sending), `listChannels`.
- **Read States:** `listReadStates` returns non-DM channels (DM `unread_count` and `muted` come from `listDms`), while `markChannelRead(channelId)` and `setChannelMute(channelId, muted)` work for both regular channels and DM channels.
- **WS Control Frames:** `setPresence("online" | "idle" | "dnd")`, `reauthWs()` after proactive `refreshSession()`, and `sendWsPing()`.

### User Directory, ETag Avatars & Encrypted Custom Emojis

- **Users & Avatars:** `listUsers({ paginated, limit, afterId })`, `getUserAvatar(userId, { ifNoneMatch })` (returns `{ notModified: true }` on HTTP `304`), `uploadAvatar(bytes)` (PNG/WebP, 16–256 px, `<= 256 KiB`), and `deleteAvatar()`.
- **Encrypted Custom Emojis (PROTOCOL.md §3.7):** `listCustomEmojis()` and `downloadCustomEmojiBlob(emojiId)` paired with `decryptCustomEmoji()` (Python: `crypto.decrypt_custom_emoji`). Verification of the Hybrid PQ `sender_sig` over `fek_aad || "|" || fek_nonce || wrapped_fek || "|" || sha384(blob_bytes)` **always** happens before unwrapping the FEK and decrypting the image blob (`blob_bytes[0:12]` nonce + `blob_bytes[12:]` ciphertext). Clients should also sniff PNG/WebP magic bytes before rendering.

Python (`CampfireClient`) provides 1:1 snake_case equivalents for every method listed above.

### Fault-Tolerant Message History, Reconnect Catch-Up & Cursor Pagination

Use `listMessagesPage` / `list_messages_page` instead of assuming every historical row on a channel can be decrypted by a newly added device. By default (`skipUndecryptable: true`, `autoFetchEnvelopes: true`), one undecryptable older message (for example, from an earlier key epoch created before this device joined) never aborts the entire page:

- **TypeScript (`@campfire/sdk` and `@campfire/sdk/browser`):**
  ```ts
  const page = await client.listMessagesPage(channelId, {
    limit: 50, // clamped to 1..100
    beforeId: prevPage?.next_before_id ?? undefined,
    beforeCreatedAt: prevPage?.next_before_created_at ?? undefined,
    skipUndecryptable: true,   // default; TOFU mismatches STILL throw hard
    autoFetchEnvelopes: true,  // fetches /envelopes/me at most once per page
  });
  // page.messages (DESC newest-first), page.has_more, page.next_before_id,
  // page.next_before_created_at, page.skipped (UndecryptableMessageEntry[]),
  // page.missing_epochs (sorted unique epoch numbers)
  ```
- **Python (`campfire_sdk`):**
  ```python
  page = await client.list_messages_page(
      channel_id,
      limit=50,
      before_id=prev_page.next_before_id if prev_page else None,
      before_created_at=prev_page.next_before_created_at if prev_page else None,
      skip_undecryptable=True,
      auto_fetch_envelopes=True,
  )
  ```

`listMessages` / `list_messages` delegate to `listMessagesPage` / `list_messages_page` and return `page.messages` for backward compatibility.

**Security & zero-knowledge behavior:**
- `TofuKeyMismatchError` / `PortableTofuMismatchError` is **never** swallowed, even when `skipUndecryptable` is `true`.
- Messages sent while a client was disconnected (same epoch, or any epoch whose CEK was wrapped for this device) catch up automatically when the client re-syncs on WS `auth_ok` reconnect, conversation open, or `cek_envelope_available`.
- Messages from older epochs created *before* a device was linked remain unreadable on that device until an existing logged-in device shares those historical epoch CEKs — surface a single collapsed notice using `page.skipped` and `page.missing_epochs` rather than dropping newer messages.

---

## 19. Troubleshooting

| Symptom | Cause | Action |
| :--- | :--- | :--- |
| `401 Unauthorized` | Token is revoked, expired, or bot has no registered device key yet. | Call `GET /api/v1/users/me` and `POST /api/v1/keys/devices` first, or mint a new token. |
| `403 Forbidden` on channel | Bot does not have a channel grant. | Grant the channel via **Admin Panel → Bots** or `POST /api/v1/admin/bots/{id}/channels/{channel_id}`. |
| `403 Forbidden` on DM / Friends / Join | Bots cannot access DMs, Friends, or LiveKit voice rooms by design. | Use granted `text` (or message-only `campfire`/`video`) channels. |
| `403 Forbidden` on `/users` or `/federation/directory` | Bots are blocked from local user listings and peer gossip directories. | Use `GET /api/v1/channels/{id}/keys` for granted channel recipients. |
| `422 Unprocessable Entity` on `/bots/me/commands` | Command payload exceeds 25 commands, `args_schema` > 4096 bytes, depth > 4, or extra field present. | Use `name`, `description`, and `args_schema` only. Keep schema small and flat. |
| `503 Service Unavailable` (`Retry-After: 2`) on auth | Server `Argon2id` worker queue is temporarily saturated. | Wait for `Retry-After` seconds and retry the request. |
| Bot receives ciphertext but cannot decrypt | No `CEK` envelope was wrapped to the bot device yet. | Wait for an active channel member or admin client to rotate/share the channel `CEK`. |
| `TofuKeyMismatchError` | Server or peer identity key changed after first pin. | Stop the bot. Confirm the key change with the server admin out of band before updating the TOFU pin file. |
| `CampfireCryptoError` on incoming message | `sender_sig` is missing, malformed, or fails `Ed25519 + ML-DSA-65` verification. | Confirm the sender registered a valid Hybrid PQ device key with `device_self_sig`. |
| Node.js `ERR_CRYPTO_INVALID_ARG_VALUE` | Node.js is older than 24 or lacks OpenSSL PQ support. | Upgrade to Node.js 24+ and re-run `npm test` in `ts/`. |
| History shows only new messages after linking a device | Older rows belong to earlier key epochs this device does not hold (zero-knowledge E2EE), or a caller aborted on the first undecryptable row. | Use `listMessagesPage` / `list_messages_page` to keep decryptable messages visible, display `page.skipped` / `page.missing_epochs`, and share historical epoch CEKs from an existing device if needed. |
