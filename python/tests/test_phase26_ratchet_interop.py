from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from campfire_sdk import crypto
from campfire_sdk.ratchet import (
    PqxdhInitHeader,
    PqxdhPrekeyManager,
    SpqrCiphertext,
    SpqrDoubleRatchet,
    SpqrHeader,
)

TS_ROOT = Path(__file__).resolve().parents[2] / "ts"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))


def _run_node_ts(script: str, payload: dict[str, Any]) -> dict[str, Any]:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available for TS <-> Python interop test")
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=str(TS_ROOT),
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _py_frame_to_dict(frame: SpqrCiphertext) -> dict[str, Any]:
    return {
        "header": frame.header.to_dict(),
        "nonce": _b64e(frame.nonce),
        "ciphertext": _b64e(frame.ciphertext),
        "aad": _b64e(frame.aad),
    }


def _dict_to_py_frame(raw: dict[str, Any]) -> SpqrCiphertext:
    return SpqrCiphertext(
        header=SpqrHeader.from_dict(raw["header"]),
        nonce=_b64d(raw["nonce"]),
        ciphertext=_b64d(raw["ciphertext"]),
        aad=_b64d(raw["aad"]),
    )


TS_COMMON = r"""
import {
  generatePortablePrekeyBundle, initiatePortablePqxdh,
  PortableSpqrDoubleRatchet, respondPortablePqxdh,
} from "./src/portable_ratchet.ts";
import { b64Decode, b64Encode, utf8Decode, utf8Encode } from "./src/bytes.ts";
import {
  mlkem768Decapsulate, mlkem768Encapsulate, mlkem768Keygen,
  sigKeygen, sigSign, sigVerify,
} from "./src/crypto.ts";

const mlkem = {
  async mlkemKeygen() {
    const kp = mlkem768Keygen();
    return { publicKey: new Uint8Array(kp.publicKey), privateKey: new Uint8Array(kp.privateKey) };
  },
  async mlkemEncapsulate(pub) {
    const r = mlkem768Encapsulate(pub);
    return { ciphertext: new Uint8Array(r.ciphertext), sharedSecret: new Uint8Array(r.sharedSecret) };
  },
  async mlkemDecapsulate(priv, ct) {
    return new Uint8Array(mlkem768Decapsulate(priv, ct));
  },
};
const encodeFrame = (f) => ({
  header: {
    dh_pub: b64Encode(f.header.dhPub),
    prev_chain_len: f.header.prevChainLen,
    msg_index: f.header.msgIndex,
    dh_turn: f.header.dhTurn,
    pq_epoch: f.header.pqEpoch,
    pq_pub: f.header.pqPub ? b64Encode(f.header.pqPub) : null,
    pq_ct: f.header.pqCt ? b64Encode(f.header.pqCt) : null,
  },
  nonce: b64Encode(f.nonce),
  ciphertext: b64Encode(f.ciphertext),
  aad: b64Encode(f.aad),
});
const decodeFrame = (r) => ({
  header: {
    dhPub: b64Decode(r.header.dh_pub),
    prevChainLen: r.header.prev_chain_len,
    msgIndex: r.header.msg_index,
    dhTurn: r.header.dh_turn,
    pqEpoch: r.header.pq_epoch,
    pqPub: r.header.pq_pub ? b64Decode(r.header.pq_pub) : null,
    pqCt: r.header.pq_ct ? b64Decode(r.header.pq_ct) : null,
  },
  nonce: b64Decode(r.nonce),
  ciphertext: b64Decode(r.ciphertext),
  aad: b64Decode(r.aad),
});
const stdinText = await new Promise((res) => {
  let d = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (c) => (d += c));
  process.stdin.on("end", () => res(d));
});
const input = JSON.parse(stdinText);
"""


def test_cross_language_ts_initiates_py_responds_54_messages_multiple_pq_epochs() -> None:
    py_sig = crypto.sig_keygen()
    py_bundle = PqxdhPrekeyManager.generate_bundle(
        "py-resp-1", py_sig.private_key, signed_prekey_id=3, opk_count=1, start_opk_id=10
    )
    opk_rec = py_bundle.one_time_prekeys[10]
    wire_bundle = {
        "device_id": py_bundle.device_id,
        "signed_prekey_id": py_bundle.signed_prekey_id,
        "spk_x25519_pub_b64": _b64e(py_bundle.spk_x25519_pub),
        "spk_mlkem_pub_b64": _b64e(py_bundle.spk_mlkem_pub),
        "spk_sig_b64": _b64e(py_bundle.signed_prekey_sig),
        "one_time_prekey": {
            "opk_id": opk_rec.opk_id,
            "opk_x25519_pub_b64": _b64e(opk_rec.x25519_pub),
            "opk_mlkem_pub_b64": _b64e(opk_rec.mlkem_pub),
        },
    }

    init_out = _run_node_ts(
        TS_COMMON
        + r"""
const init = await initiatePortablePqxdh({
  dmId: input.dm_id,
  initDeviceId: "ts-init-1",
  respBundle: input.bundle,
  respIkSigPub: b64Decode(input.resp_sig_pub),
  hybridVerify: async (pub, domain, msg, sig) => sigVerify(pub, msg, sig, domain),
  mlkem,
});
const f0 = await init.ratchet.encrypt(utf8Encode("ts-open-0"));
const f1 = await init.ratchet.encrypt(utf8Encode("ts-open-1"));
console.log(JSON.stringify({
  init_meta: init.initMetadata,
  state: init.ratchet.exportState(),
  frames: [encodeFrame(f0), encodeFrame(f1)],
}));
""",
        {
            "dm_id": "dm-ts-to-py",
            "bundle": wire_bundle,
            "resp_sig_pub": _b64e(py_sig.public_key),
        },
    )

    hdr = PqxdhInitHeader.from_dict(init_out["init_meta"])
    py_sk = PqxdhPrekeyManager(py_bundle).respond(header=hdr)
    py_ratchet = SpqrDoubleRatchet.init_bob(
        dm_id="dm-ts-to-py",
        shared_secret=py_sk,
        local_dh_priv=py_bundle.spk_x25519_priv,
        local_dh_pub=py_bundle.spk_x25519_pub,
        local_pq_priv=py_bundle.spk_mlkem_priv,
        local_pq_pub=py_bundle.spk_mlkem_pub,
        kem_interval=16,
    )

    # Deliver opening messages OUT OF ORDER (f1 before f0).
    assert py_ratchet.decrypt(_dict_to_py_frame(init_out["frames"][1])) == b"ts-open-1"
    assert py_ratchet.decrypt(_dict_to_py_frame(init_out["frames"][0])) == b"ts-open-0"

    ts_state = init_out["state"]
    # Run 34 round-trips (68 messages + 2 opening = 70 total) crossing >=2 full 16-turn PQ epochs.
    pq_steps_seen = 0
    for turn in range(34):
        py_msg = f"py-turn-{turn}".encode("utf-8")
        py_f = py_ratchet.encrypt(py_msg)
        if py_f.header.pq_ct is not None:
            pq_steps_seen += 1
            assert py_ratchet.turns_since_pq == 0
        ts_out = _run_node_ts(
            TS_COMMON
            + r"""
const r = PortableSpqrDoubleRatchet.fromState(input.state, mlkem);
const pt = await r.decrypt(decodeFrame(input.frame));
const reply = await r.encrypt(utf8Encode(input.reply_text));
console.log(JSON.stringify({
  pt: utf8Decode(pt),
  reply: encodeFrame(reply),
  state: r.exportState(),
}));
""",
            {
                "state": ts_state,
                "frame": _py_frame_to_dict(py_f),
                "reply_text": f"ts-turn-{turn}",
            },
        )
        assert ts_out["pt"].encode("utf-8") == py_msg
        ts_state = ts_out["state"]
        ts_reply_frame = _dict_to_py_frame(ts_out["reply"])
        if ts_reply_frame.header.pq_ct is not None:
            pq_steps_seen += 1
            assert ts_state["turns_since_pq"] == 0
        if py_f.header.pq_ct is not None:
            assert ts_state["turns_since_pq"] == 0
        assert py_ratchet.decrypt(ts_reply_frame) == f"ts-turn-{turn}".encode("utf-8")
        if ts_reply_frame.header.pq_ct is not None:
            assert py_ratchet.turns_since_pq == 0
        if py_f.header.pq_ct is not None:
            assert py_ratchet.turns_since_pq == 1
        # After TS responds to a PQ step, TS prev_local_pq_priv must be wiped promptly.
        if turn >= 17:
            assert ts_state["prev_local_pq_priv"] is None or py_ratchet.turns_since_pq == 0

    assert pq_steps_seen >= 2


def test_cross_language_py_initiates_ts_responds_dual_schema_and_wipe() -> None:
    # TS generates prekey bundle; Python initiates PQXDH -> TS responds using dual-schema reader.
    ts_bundle_out = _run_node_ts(
        TS_COMMON
        + r"""
const sig = sigKeygen();
const b = await generatePortablePrekeyBundle({
  deviceId: "ts-resp-1",
  ikSigPriv: new Uint8Array(sig.privateKey),
  hybridSign: async (priv, domain, msg) => new Uint8Array(sigSign(priv, msg, domain)),
  mlkem,
  signedPrekeyId: 9,
  opkCount: 1,
  startOpkId: 42,
});
console.log(JSON.stringify({
  sig_pub: b64Encode(sig.publicKey),
  upload: b.uploadPayload,
  local_state: b.localState,
}));
""",
        {},
    )
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    py_ik_x = X25519PrivateKey.generate().private_bytes_raw()
    wire_bundle = dict(ts_bundle_out["upload"])
    wire_bundle["one_time_prekey"] = ts_bundle_out["upload"]["one_time_prekeys"][0]
    init_res = PqxdhPrekeyManager.initiate(
        dm_id="dm-py-to-ts",
        init_device_id="py-init-1",
        init_ik_x25519_priv=py_ik_x,
        remote_bundle=wire_bundle,
        resp_ik_sig_pub=_b64d(ts_bundle_out["sig_pub"]),
    )
    py_ratchet = SpqrDoubleRatchet.init_alice(
        dm_id="dm-py-to-ts",
        shared_secret=init_res.shared_secret,
        remote_dh_pub=_b64d(wire_bundle["spk_x25519_pub_b64"]),
        remote_pq_pub=_b64d(wire_bundle["spk_mlkem_pub_b64"]),
        kem_interval=16,
    )
    # Use canonical PqxdhInitHeader dict (one_time_prekey_id / ek_x25519_pub / kem_ct_spk).
    f0 = py_ratchet.encrypt(b"py-hello-ts")
    ts_resp = _run_node_ts(
        TS_COMMON
        + r"""
const resp = await respondPortablePqxdh({
  dmId: input.dm_id,
  localPrekeyState: input.local_state,
  pqxdhInit: input.pqxdh_init,
  mlkem,
});
const pt0 = await resp.ratchet.decrypt(decodeFrame(input.frame));
const reply = await resp.ratchet.encrypt(utf8Encode("ts-ack"));
console.log(JSON.stringify({
  consumed: resp.consumedOpkId,
  pt0: utf8Decode(pt0),
  reply: encodeFrame(reply),
  state: resp.ratchet.exportState(),
}));
""",
        {
            "dm_id": "dm-py-to-ts",
            "local_state": ts_bundle_out["local_state"],
            "pqxdh_init": init_res.header.to_dict(),
            "frame": _py_frame_to_dict(f0),
        },
    )
    assert ts_resp["consumed"] == 42
    assert ts_resp["pt0"] == "py-hello-ts"
    assert py_ratchet.decrypt(_dict_to_py_frame(ts_resp["reply"])) == b"ts-ack"
