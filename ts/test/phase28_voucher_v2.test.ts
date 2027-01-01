import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ConstellationVerificationError,
  VOUCHER_V2_PREFIX,
  decodeConstellationVoucherHeader,
  defaultSha384Hex,
  encodeConstellationVoucherV2,
  verifyConstellationVoucher,
  type ConstellationVerifierDeps,
} from "../src/constellation.ts";
import { b64Decode, b64Encode, utf8Encode } from "../src/bytes.ts";
import { sigVerify } from "../src/crypto.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(__dirname, "../../vectors/pqc_constellation_v1_vectors.json");

const deps: ConstellationVerifierDeps = {
  verifyHybridSignature: (pubKey, message, signature, domainPrefix) =>
    sigVerify(pubKey, message, signature, domainPrefix),
  sha384Hex: defaultSha384Hex,
};

test("Phase 28 TS SDK cfv2. voucher roundtrip and size (< 4900 B)", async () => {
  const v = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const issuerPub = b64Decode(v.issuer.nexus_sig_pub_b64);
  const env = v.voucher_valid.envelope;

  const cfv2 = encodeConstellationVoucherV2(env);
  assert.ok(cfv2.startsWith(VOUCHER_V2_PREFIX));
  // 4.8 KiB = 4915 bytes (vector includes optional 96-hex community_id).
  assert.ok(cfv2.length < 4915, `expected < 4915 bytes (4.8 KiB), got ${cfv2.length}`);

  const decoded = decodeConstellationVoucherHeader(cfv2);
  const verified = await verifyConstellationVoucher(decoded, issuerPub, deps, { now: v.now });
  assert.deepEqual(verified, env.voucher);

  const v1 = b64Encode(utf8Encode(JSON.stringify(env)));
  assert.deepEqual(decodeConstellationVoucherHeader(v1).voucher, env.voucher);

  assert.throws(() => decodeConstellationVoucherHeader("cfv2.bad"), ConstellationVerificationError);
});
