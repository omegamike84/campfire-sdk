/**
 * Runtime-agnostic Sparse Post-Quantum Double Ratchet (SPQR) for browsers & Tauri WebViews.
 * Zero `node:*` imports and zero `Buffer` references.
 *
 * Uses WebCrypto (`globalThis.crypto.subtle`) for `HKDF-SHA384`, `X25519`, and `AES-256-GCM`,
 * delegating `ML-KEM-768` operations to a caller-supplied `PortableMlkemProvider`
 * (e.g. Tauri pure-Rust `fips203` IPC commands or Node native crypto in tests).
 * Matches `campfire-sdk/vectors/pqc_ratchet_v1_vectors.json` byte-for-byte.
 *
 * Apache-2.0 License.
 */

import { b64Decode, b64Encode, concatBytes, hexDecode, hexEncode, utf8Encode, zeroBytes } from "./bytes.ts";

export const PORTABLE_SPQR_DH_RATCHET_INFO = utf8Encode("campfire-dm-dh-ratchet-v1");
export const PORTABLE_SPQR_PQ_RATCHET_INFO = utf8Encode("campfire-dm-pq-ratchet-v1");
export const PORTABLE_SPQR_CHAIN_STEP_INFO = utf8Encode("campfire-dm-chain-v1");
export const PORTABLE_SPQR_AAD_PREFIX = utf8Encode("campfire-dm-ratchet-aad-v1|");
export const PORTABLE_PREKEY_SIG_DOMAIN = utf8Encode("campfire-prekey-sig-v1|");
export const PORTABLE_PQXDH_SALT = utf8Encode("campfire-pqxdh-v1");
export const PORTABLE_SPQR_KEM_INTERVAL = 16;
export const PORTABLE_MAX_SKIPPED_CHAIN_KEYS = 256;

const KEY_LEN = 32;
const NONCE_LEN = 12;
const X25519_LEN = 32;
const MLKEM768_PUB_LEN = 1184;
const ZERO_X25519 = new Uint8Array(X25519_LEN);
const X25519_PKCS8_PREFIX = hexDecode("302e020100300506032b656e04220420");

export interface PortableMlkemProvider {
  mlkemKeygen(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }>;
  mlkemEncapsulate(publicKey: Uint8Array): Promise<{ ciphertext: Uint8Array; sharedSecret: Uint8Array }>;
  mlkemDecapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>;
}

export interface PortableSpqrHeader {
  dhPub: Uint8Array;
  prevChainLen: number;
  msgIndex: number;
  dhTurn: number;
  pqEpoch: number;
  pqPub?: Uint8Array | null;
  pqCt?: Uint8Array | null;
}

export interface PortableSpqrCiphertext {
  header: PortableSpqrHeader;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  aad: Uint8Array;
}

function clone(u: Uint8Array): Uint8Array {
  const out = new Uint8Array(u.byteLength);
  out.set(u);
  return out;
}

function toBuf(u: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(u.byteLength);
  copy.set(u);
  return copy.buffer;
}

function isAllZero(u: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < u.byteLength; i += 1) acc |= u[i];
  return acc === 0;
}

async function hkdf384(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, len: number): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey("raw", toBuf(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-384", salt: toBuf(salt), info: toBuf(info) },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

async function aeadEncrypt(key: Uint8Array, nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const k = await globalThis.crypto.subtle.importKey("raw", toBuf(key), "AES-GCM", false, ["encrypt"]);
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toBuf(nonce), additionalData: toBuf(aad) },
    k,
    toBuf(pt),
  );
  return new Uint8Array(ct);
}

async function aeadDecrypt(key: Uint8Array, nonce: Uint8Array, ct: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const k = await globalThis.crypto.subtle.importKey("raw", toBuf(key), "AES-GCM", false, ["decrypt"]);
  const pt = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toBuf(nonce), additionalData: toBuf(aad) },
    k,
    toBuf(ct),
  );
  return new Uint8Array(pt);
}

async function x25519Keygen(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }> {
  const kp = (await globalThis.crypto.subtle.generateKey("X25519", true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const pub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const priv = clone(pkcs8.subarray(pkcs8.byteLength - X25519_LEN));
  zeroBytes(pkcs8);
  return { publicKey: pub, privateKey: priv };
}

async function x25519Dh(priv: Uint8Array, peerPub: Uint8Array): Promise<Uint8Array> {
  const pkcs8 = concatBytes(X25519_PKCS8_PREFIX, priv);
  const privKey = await globalThis.crypto.subtle.importKey("pkcs8", toBuf(pkcs8), "X25519", false, ["deriveBits"]);
  zeroBytes(pkcs8);
  const pubKey = await globalThis.crypto.subtle.importKey("raw", toBuf(peerPub), "X25519", false, []);
  const bits = new Uint8Array(
    await globalThis.crypto.subtle.deriveBits({ name: "X25519", public: pubKey }, privKey, 256),
  );
  if (isAllZero(bits)) throw new Error("X25519 low-order point rejected");
  return bits;
}

export function buildPortablePrekeySigPayload(
  deviceId: string,
  signedPrekeyId: number,
  spkX25519Pub: Uint8Array,
  spkMlkemPub: Uint8Array,
): Uint8Array {
  const dev = deviceId.trim().toLowerCase();
  if (!dev || dev.includes("|")) throw new Error("Invalid device_id in prekey payload");
  if (!Number.isInteger(signedPrekeyId) || signedPrekeyId < 1) {
    throw new Error(`signed_prekey_id must be >= 1, got ${String(signedPrekeyId)}`);
  }
  if (spkX25519Pub.byteLength !== X25519_LEN) {
    throw new Error(`spk_x25519_pub must be ${X25519_LEN} bytes`);
  }
  if (spkMlkemPub.byteLength !== MLKEM768_PUB_LEN) {
    throw new Error(`spk_mlkem_pub must be ${MLKEM768_PUB_LEN} bytes`);
  }
  return concatBytes(utf8Encode(`${dev}|${signedPrekeyId}|`), spkX25519Pub, spkMlkemPub);
}

export async function derivePortablePqxdhSk(params: {
  dhEkSpk: Uint8Array;
  dhIkSpk: Uint8Array;
  kemSsSpk: Uint8Array;
  dmId: string;
  initDeviceId: string;
  respDeviceId: string;
  dhEkOpk?: Uint8Array | null;
  kemSsOpk?: Uint8Array | null;
}): Promise<Uint8Array> {
  if (isAllZero(params.dhEkSpk) || isAllZero(params.dhIkSpk)) {
    throw new Error("Rejected all-zero X25519 shared secret in PQXDH");
  }
  const hasOpkDh = params.dhEkOpk !== undefined && params.dhEkOpk !== null;
  const hasOpkKem = params.kemSsOpk !== undefined && params.kemSsOpk !== null;
  if (hasOpkDh !== hasOpkKem) {
    throw new Error("dhEkOpk and kemSsOpk must both be provided or both omitted");
  }
  let ikm: Uint8Array;
  if (hasOpkDh && hasOpkKem) {
    if (isAllZero(params.dhEkOpk!)) {
      throw new Error("Rejected all-zero X25519 OPK shared secret in PQXDH");
    }
    ikm = concatBytes(params.dhEkSpk, params.dhIkSpk, params.kemSsSpk, params.dhEkOpk!, params.kemSsOpk!);
  } else {
    ikm = concatBytes(params.dhEkSpk, params.dhIkSpk, params.kemSsSpk);
  }
  const info = utf8Encode(
    `${params.dmId.trim().toLowerCase()}|${params.initDeviceId.trim().toLowerCase()}|${params.respDeviceId.trim().toLowerCase()}`,
  );
  try {
    return await hkdf384(ikm, PORTABLE_PQXDH_SALT, info, KEY_LEN);
  } finally {
    zeroBytes(ikm);
  }
}

export interface PortablePrekeyLocalState {
  device_id: string;
  signed_prekey_id: number;
  spk_x25519_pub_b64: string;
  spk_x25519_priv_b64: string;
  spk_mlkem_pub_b64: string;
  spk_mlkem_priv_b64: string;
  one_time_prekeys: Record<
    string,
    {
      opk_id: number;
      x25519_pub_b64: string;
      x25519_priv_b64: string;
      mlkem_pub_b64: string;
      mlkem_priv_b64: string;
    }
  >;
}

export async function generatePortablePrekeyBundle(params: {
  deviceId: string;
  ikSigPriv: Uint8Array;
  hybridSign: (ikSigPriv: Uint8Array, domain: Uint8Array, message: Uint8Array) => Promise<Uint8Array>;
  mlkem: PortableMlkemProvider;
  signedPrekeyId?: number;
  opkCount?: number;
  startOpkId?: number;
}): Promise<{ uploadPayload: Record<string, any>; localState: PortablePrekeyLocalState }> {
  const dev = params.deviceId.trim().toLowerCase();
  const spkId = params.signedPrekeyId ?? 1;
  const opkCount = params.opkCount ?? 32;
  const startOpkId = params.startOpkId ?? 1;
  if (!Number.isInteger(spkId) || spkId < 1) throw new RangeError("signedPrekeyId must be >= 1");
  if (!Number.isInteger(opkCount) || opkCount < 0 || opkCount > 200) {
    throw new RangeError("opkCount must be in [0, 200]");
  }
  const spkX = await x25519Keygen();
  const spkMl = await params.mlkem.mlkemKeygen();
  const sigPayload = buildPortablePrekeySigPayload(dev, spkId, spkX.publicKey, spkMl.publicKey);
  const spkSig = await params.hybridSign(params.ikSigPriv, PORTABLE_PREKEY_SIG_DOMAIN, sigPayload);

  const uploadOpks: Array<Record<string, any>> = [];
  const localOpks: PortablePrekeyLocalState["one_time_prekeys"] = {};
  for (let i = 0; i < opkCount; i += 1) {
    const opkId = startOpkId + i;
    const ox = await x25519Keygen();
    const oml = await params.mlkem.mlkemKeygen();
    uploadOpks.push({
      opk_id: opkId,
      opk_x25519_pub_b64: b64Encode(ox.publicKey),
      opk_mlkem_pub_b64: b64Encode(oml.publicKey),
    });
    localOpks[String(opkId)] = {
      opk_id: opkId,
      x25519_pub_b64: b64Encode(ox.publicKey),
      x25519_priv_b64: b64Encode(ox.privateKey),
      mlkem_pub_b64: b64Encode(oml.publicKey),
      mlkem_priv_b64: b64Encode(oml.privateKey),
    };
  }

  return {
    uploadPayload: {
      device_id: dev,
      signed_prekey_id: spkId,
      spk_x25519_pub_b64: b64Encode(spkX.publicKey),
      spk_mlkem_pub_b64: b64Encode(spkMl.publicKey),
      spk_sig_b64: b64Encode(spkSig),
      one_time_prekeys: uploadOpks,
    },
    localState: {
      device_id: dev,
      signed_prekey_id: spkId,
      spk_x25519_pub_b64: b64Encode(spkX.publicKey),
      spk_x25519_priv_b64: b64Encode(spkX.privateKey),
      spk_mlkem_pub_b64: b64Encode(spkMl.publicKey),
      spk_mlkem_priv_b64: b64Encode(spkMl.privateKey),
      one_time_prekeys: localOpks,
    },
  };
}

export async function initiatePortablePqxdh(params: {
  dmId: string;
  initDeviceId: string;
  respBundle: Record<string, any>;
  respIkSigPub: Uint8Array;
  hybridVerify: (
    ikSigPub: Uint8Array,
    domain: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ) => Promise<boolean>;
  mlkem: PortableMlkemProvider;
}): Promise<{
  ratchet: PortableSpqrDoubleRatchet;
  initMetadata: Record<string, any>;
}> {
  const respDeviceId = String(params.respBundle.device_id ?? "").trim().toLowerCase();
  const spkId = Number(params.respBundle.signed_prekey_id);
  const spkXPub = b64Decode(String(params.respBundle.spk_x25519_pub_b64 ?? ""));
  const spkMlPub = b64Decode(String(params.respBundle.spk_mlkem_pub_b64 ?? ""));
  const spkSig = b64Decode(String(params.respBundle.spk_sig_b64 ?? ""));
  const payload = buildPortablePrekeySigPayload(respDeviceId, spkId, spkXPub, spkMlPub);
  const ok = await params.hybridVerify(
    params.respIkSigPub,
    PORTABLE_PREKEY_SIG_DOMAIN,
    payload,
    spkSig,
  );
  if (!ok) {
    throw new Error(`Invalid signed prekey signature for device ${respDeviceId}`);
  }
  let ekX: { publicKey: Uint8Array; privateKey: Uint8Array } | null = null;
  let ikEphemeralX: { publicKey: Uint8Array; privateKey: Uint8Array } | null = null;
  let dhEkSpk: Uint8Array | null = null;
  let dhIkSpk: Uint8Array | null = null;
  let spkEncap: { ciphertext: Uint8Array; sharedSecret: Uint8Array } | null = null;
  let opkId: number | null = null;
  let opkKemCtB64: string | null = null;
  let dhEkOpk: Uint8Array | null = null;
  let kemSsOpk: Uint8Array | null = null;
  let rootKey: Uint8Array;
  try {
    ekX = await x25519Keygen();
    ikEphemeralX = await x25519Keygen();
    dhEkSpk = await x25519Dh(ekX.privateKey, spkXPub);
    dhIkSpk = await x25519Dh(ikEphemeralX.privateKey, spkXPub);
    spkEncap = await params.mlkem.mlkemEncapsulate(spkMlPub);

    const rawOpk =
      params.respBundle.one_time_prekey ??
      (Array.isArray(params.respBundle.one_time_prekeys)
        ? params.respBundle.one_time_prekeys[0]
        : null);
    if (rawOpk && typeof rawOpk === "object") {
      const candidateOpkId = Number(rawOpk.opk_id);
      if (!Number.isInteger(candidateOpkId) || candidateOpkId < 1) {
        throw new Error(`Invalid one-time prekey id: ${String(rawOpk.opk_id)}`);
      }
      const opkXPub = b64Decode(String(rawOpk.opk_x25519_pub_b64 ?? ""));
      const opkMlPub = b64Decode(String(rawOpk.opk_mlkem_pub_b64 ?? ""));
      if (opkXPub.byteLength !== 32 || opkMlPub.byteLength !== 1184) {
        throw new Error("Invalid one-time prekey public key length");
      }
      opkId = candidateOpkId;
      dhEkOpk = await x25519Dh(ekX.privateKey, opkXPub);
      const opkEncap = await params.mlkem.mlkemEncapsulate(opkMlPub);
      opkKemCtB64 = b64Encode(opkEncap.ciphertext);
      kemSsOpk = opkEncap.sharedSecret;
    }

    rootKey = await derivePortablePqxdhSk({
      dhEkSpk,
      dhIkSpk,
      kemSsSpk: spkEncap.sharedSecret,
      dmId: params.dmId,
      initDeviceId: params.initDeviceId,
      respDeviceId,
      dhEkOpk,
      kemSsOpk,
    });
  } finally {
    if (ekX) zeroBytes(ekX.privateKey);
    if (ikEphemeralX) zeroBytes(ikEphemeralX.privateKey);
    if (dhEkSpk) zeroBytes(dhEkSpk);
    if (dhIkSpk) zeroBytes(dhIkSpk);
    if (spkEncap) zeroBytes(spkEncap.sharedSecret);
    if (dhEkOpk) zeroBytes(dhEkOpk);
    if (kemSsOpk) zeroBytes(kemSsOpk);
  }

  const ratchet = await PortableSpqrDoubleRatchet.initAlice({
    dmId: params.dmId,
    mlkem: params.mlkem,
    sharedSecret: rootKey,
    remoteDhPub: spkXPub,
    remotePqPub: spkMlPub,
  });
  zeroBytes(rootKey);

  return {
    ratchet,
    initMetadata: {
      dm_id: params.dmId.trim().toLowerCase(),
      init_device_id: params.initDeviceId.trim().toLowerCase(),
      resp_device_id: respDeviceId,
      signed_prekey_id: spkId,
      opk_id: opkId,
      ek_x25519_pub_b64: b64Encode(ekX.publicKey),
      ik_x25519_pub_b64: b64Encode(ikEphemeralX.publicKey),
      spk_kem_ct_b64: b64Encode(spkEncap.ciphertext),
      opk_kem_ct_b64: opkKemCtB64,
    },
  };
}

export async function stepPortableSpqrDhRatchet(
  rootKey: Uint8Array,
  dhShared: Uint8Array,
): Promise<{ nextRootKey: Uint8Array; newChainKey: Uint8Array }> {
  if (isAllZero(dhShared)) throw new Error("Rejected all-zero X25519 shared secret");
  const ikm = concatBytes(rootKey, dhShared);
  const okm = await hkdf384(ikm, new Uint8Array(0), PORTABLE_SPQR_DH_RATCHET_INFO, 64);
  zeroBytes(ikm);
  const out = { nextRootKey: clone(okm.subarray(0, 32)), newChainKey: clone(okm.subarray(32, 64)) };
  zeroBytes(okm);
  return out;
}

export async function stepPortableSpqrPqRatchet(
  rootKey: Uint8Array,
  kemShared: Uint8Array,
): Promise<{ nextRootKey: Uint8Array; newChainKey: Uint8Array }> {
  const ikm = concatBytes(rootKey, kemShared);
  const okm = await hkdf384(ikm, new Uint8Array(0), PORTABLE_SPQR_PQ_RATCHET_INFO, 64);
  zeroBytes(ikm);
  const out = { nextRootKey: clone(okm.subarray(0, 32)), newChainKey: clone(okm.subarray(32, 64)) };
  zeroBytes(okm);
  return out;
}

export async function stepPortableSpqrChain(
  chainKey: Uint8Array,
): Promise<{ nextChainKey: Uint8Array; messageKey: Uint8Array }> {
  const okm = await hkdf384(chainKey, new Uint8Array(0), PORTABLE_SPQR_CHAIN_STEP_INFO, 64);
  const out = { nextChainKey: clone(okm.subarray(0, 32)), messageKey: clone(okm.subarray(32, 64)) };
  zeroBytes(okm);
  return out;
}

export async function buildPortableSpqrAad(dmId: string, header: PortableSpqrHeader): Promise<Uint8Array> {
  const extra = concatBytes(header.pqCt ?? new Uint8Array(0), header.pqPub ?? new Uint8Array(0));
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-384", toBuf(extra)));
  return concatBytes(
    PORTABLE_SPQR_AAD_PREFIX,
    utf8Encode(
      `${dmId}|${hexEncode(header.dhPub)}|${header.prevChainLen}|${header.msgIndex}|${header.dhTurn}|${header.pqEpoch}|${hexEncode(digest)}`,
    ),
  );
}

export class PortableSpqrDoubleRatchet {
  readonly dmId: string;
  private rootKey: Uint8Array;
  private localDhPriv: Uint8Array;
  private _localDhPub: Uint8Array;
  private localPqPriv: Uint8Array;
  private _localPqPub: Uint8Array;
  private prevLocalPqPriv: Uint8Array | null;
  private remoteDhPub: Uint8Array | null;
  private remotePqPub: Uint8Array | null;
  private sendChainKey: Uint8Array | null;
  private recvChainKey: Uint8Array | null;
  sendN: number;
  recvN: number;
  prevChainLen: number;
  dhTurn: number;
  turnsSincePq: number;
  pqEpoch: number;
  remotePqEpoch: number;
  readonly kemInterval: number;
  private pendingPqRekey = false;
  private wiped = false;
  private readonly skippedKeys = new Map<string, Uint8Array>();
  private readonly mlkem: PortableMlkemProvider;

  constructor(params: {
    dmId: string;
    mlkem: PortableMlkemProvider;
    rootKey: Uint8Array;
    localDhPriv: Uint8Array;
    localDhPub: Uint8Array;
    localPqPriv: Uint8Array;
    localPqPub: Uint8Array;
    prevLocalPqPriv?: Uint8Array | null;
    remoteDhPub?: Uint8Array | null;
    remotePqPub?: Uint8Array | null;
    sendChainKey?: Uint8Array | null;
    recvChainKey?: Uint8Array | null;
    sendN?: number;
    recvN?: number;
    prevChainLen?: number;
    dhTurn?: number;
    turnsSincePq?: number;
    pqEpoch?: number;
    remotePqEpoch?: number;
    kemInterval?: number;
    skippedKeys?: Record<string, string>;
  }) {
    this.dmId = params.dmId.trim().toLowerCase();
    this.mlkem = params.mlkem;
    this.rootKey = clone(params.rootKey);
    this.localDhPriv = clone(params.localDhPriv);
    this._localDhPub = clone(params.localDhPub);
    this.localPqPriv = clone(params.localPqPriv);
    this._localPqPub = clone(params.localPqPub);
    this.prevLocalPqPriv = params.prevLocalPqPriv ? clone(params.prevLocalPqPriv) : null;
    this.remoteDhPub = params.remoteDhPub ? clone(params.remoteDhPub) : null;
    this.remotePqPub = params.remotePqPub ? clone(params.remotePqPub) : null;
    this.sendChainKey = params.sendChainKey ? clone(params.sendChainKey) : null;
    this.recvChainKey = params.recvChainKey ? clone(params.recvChainKey) : null;
    this.sendN = params.sendN ?? 0;
    this.recvN = params.recvN ?? 0;
    this.prevChainLen = params.prevChainLen ?? 0;
    this.dhTurn = params.dhTurn ?? 0;
    this.turnsSincePq = params.turnsSincePq ?? 0;
    this.pqEpoch = params.pqEpoch ?? 0;
    this.remotePqEpoch = params.remotePqEpoch ?? 0;
    this.kemInterval = params.kemInterval ?? PORTABLE_SPQR_KEM_INTERVAL;
    if (params.skippedKeys) {
      for (const [k, v] of Object.entries(params.skippedKeys)) {
        if (this.skippedKeys.size >= PORTABLE_MAX_SKIPPED_CHAIN_KEYS) break;
        this.skippedKeys.set(k, b64Decode(v));
      }
    }
    void ZERO_X25519;
  }

  get localDhPub(): Uint8Array {
    return clone(this._localDhPub);
  }

  get localPqPub(): Uint8Array {
    return clone(this._localPqPub);
  }

  static async initAlice(params: {
    dmId: string;
    mlkem: PortableMlkemProvider;
    sharedSecret: Uint8Array;
    remoteDhPub: Uint8Array;
    remotePqPub: Uint8Array;
    kemInterval?: number;
  }): Promise<PortableSpqrDoubleRatchet> {
    const dh = await x25519Keygen();
    const pq = await params.mlkem.mlkemKeygen();
    const dhSs = await x25519Dh(dh.privateKey, params.remoteDhPub);
    const { nextRootKey, newChainKey } = await stepPortableSpqrDhRatchet(params.sharedSecret, dhSs);
    zeroBytes(dhSs);
    const sess = new PortableSpqrDoubleRatchet({
      dmId: params.dmId,
      mlkem: params.mlkem,
      rootKey: nextRootKey,
      localDhPriv: dh.privateKey,
      localDhPub: dh.publicKey,
      localPqPriv: pq.privateKey,
      localPqPub: pq.publicKey,
      remoteDhPub: params.remoteDhPub,
      remotePqPub: params.remotePqPub,
      sendChainKey: newChainKey,
      kemInterval: params.kemInterval,
    });
    zeroBytes(dh.privateKey);
    zeroBytes(pq.privateKey);
    zeroBytes(nextRootKey);
    zeroBytes(newChainKey);
    return sess;
  }

  static initBob(params: {
    dmId: string;
    mlkem: PortableMlkemProvider;
    sharedSecret: Uint8Array;
    localDhPriv: Uint8Array;
    localDhPub: Uint8Array;
    localPqPriv: Uint8Array;
    localPqPub: Uint8Array;
    kemInterval?: number;
  }): PortableSpqrDoubleRatchet {
    return new PortableSpqrDoubleRatchet({
      dmId: params.dmId,
      mlkem: params.mlkem,
      rootKey: params.sharedSecret,
      localDhPriv: params.localDhPriv,
      localDhPub: params.localDhPub,
      localPqPriv: params.localPqPriv,
      localPqPub: params.localPqPub,
      kemInterval: params.kemInterval,
    });
  }

  async encrypt(plaintext: Uint8Array, nonceOverride?: Uint8Array): Promise<PortableSpqrCiphertext> {
    if (this.wiped) throw new Error("PortableSpqrDoubleRatchet wiped");
    if (!this.sendChainKey) throw new Error("Send chain not initialized");
    const shouldPq =
      this.remotePqPub !== null && (this.pendingPqRekey || this.turnsSincePq >= this.kemInterval);
    let workingRk = clone(this.rootKey);
    let workingCk = clone(this.sendChainKey);
    let pqCt: Uint8Array | null = null;
    let newPqEpoch = this.pqEpoch;
    let newSendN = this.sendN;
    let newPqPub = this._localPqPub;
    let newPqPriv: Uint8Array | null = null;
    try {
      if (shouldPq) {
        const enc = await this.mlkem.mlkemEncapsulate(this.remotePqPub!);
        pqCt = enc.ciphertext;
        const pqStep = await stepPortableSpqrPqRatchet(workingRk, enc.sharedSecret);
        zeroBytes(enc.sharedSecret);
        zeroBytes(workingRk);
        zeroBytes(workingCk);
        workingRk = pqStep.nextRootKey;
        workingCk = pqStep.newChainKey;
        const freshPq = await this.mlkem.mlkemKeygen();
        newPqPub = freshPq.publicKey;
        newPqPriv = freshPq.privateKey;
        newPqEpoch = this.pqEpoch + 1;
        newSendN = 0;
      }
      const step = await stepPortableSpqrChain(workingCk);
      const header: PortableSpqrHeader = {
        dhPub: clone(this._localDhPub),
        prevChainLen: this.prevChainLen,
        msgIndex: newSendN,
        dhTurn: this.dhTurn,
        pqEpoch: newPqEpoch,
        pqPub: clone(newPqPub),
        pqCt,
      };
      const aad = await buildPortableSpqrAad(this.dmId, header);
      const nonce = nonceOverride
        ? clone(nonceOverride)
        : globalThis.crypto.getRandomValues(new Uint8Array(NONCE_LEN));
      const ciphertext = await aeadEncrypt(step.messageKey, nonce, plaintext, aad);
      zeroBytes(step.messageKey);

      zeroBytes(this.rootKey);
      this.rootKey = clone(workingRk);
      zeroBytes(this.sendChainKey);
      this.sendChainKey = step.nextChainKey;
      this.sendN = newSendN + 1;
      if (shouldPq && newPqPriv) {
        zeroBytes(this.prevLocalPqPriv);
        this.prevLocalPqPriv = this.localPqPriv;
        this.localPqPriv = clone(newPqPriv);
        this._localPqPub = newPqPub;
        this.pqEpoch = newPqEpoch;
        this.turnsSincePq = 0;
        this.pendingPqRekey = false;
      }
      return { header, nonce, ciphertext, aad };
    } finally {
      zeroBytes(workingRk);
      zeroBytes(workingCk);
      zeroBytes(newPqPriv);
    }
  }

  private async skipChain(
    dhPub: Uint8Array,
    pqEpoch: number,
    chainKey: Uint8Array,
    startN: number,
    untilN: number,
    dest: Map<string, Uint8Array>,
  ): Promise<Uint8Array> {
    if (untilN - startN > PORTABLE_MAX_SKIPPED_CHAIN_KEYS) {
      throw new Error("Exceeded MAX_SKIPPED_CHAIN_KEYS");
    }
    let ck = chainKey;
    for (let i = startN; i < untilN; i += 1) {
      const step = await stepPortableSpqrChain(ck);
      zeroBytes(ck);
      ck = step.nextChainKey;
      dest.set(`${hexEncode(dhPub)}:${pqEpoch}:${i}`, step.messageKey);
    }
    return ck;
  }

  async decrypt(frame: PortableSpqrCiphertext): Promise<Uint8Array> {
    if (this.wiped) throw new Error("PortableSpqrDoubleRatchet wiped");
    const { header } = frame;
    const aad = await buildPortableSpqrAad(this.dmId, header);
    if (!Number.isInteger(header.msgIndex) || header.msgIndex < 0) {
      throw new Error(`Invalid msgIndex: ${header.msgIndex}`);
    }
    const cacheKey = `${hexEncode(header.dhPub)}:${header.pqEpoch}:${header.msgIndex}`;
    const cached = this.skippedKeys.get(cacheKey);
    if (cached) {
      const pt = await aeadDecrypt(cached, frame.nonce, frame.ciphertext, aad);
      this.skippedKeys.delete(cacheKey);
      zeroBytes(cached);
      return pt;
    }
    const candidates: Array<{ priv: Uint8Array; usedPrev: boolean }> = [
      { priv: this.localPqPriv, usedPrev: false },
    ];
    if (header.pqCt && this.prevLocalPqPriv) {
      candidates.push({ priv: this.prevLocalPqPriv, usedPrev: true });
    }
    let lastErr: unknown = null;
    for (const cand of candidates) {
      try {
        return await this.decryptAttempt(frame, aad, cand.priv, cand.usedPrev);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr;
  }

  private async decryptAttempt(
    frame: PortableSpqrCiphertext,
    aad: Uint8Array,
    pqPriv: Uint8Array,
    usedPrev: boolean,
  ): Promise<Uint8Array> {
    const { header } = frame;
    let rkTmp = clone(this.rootKey);
    let recvCkTmp = this.recvChainKey ? clone(this.recvChainKey) : null;
    let sendCkTmp = this.sendChainKey ? clone(this.sendChainKey) : null;
    let localDhPrivTmp = clone(this.localDhPriv);
    let localDhPubTmp = this._localDhPub;
    let remoteDhPubTmp = this.remoteDhPub;
    let remotePqPubTmp = this.remotePqPub;
    let recvNTmp = this.recvN;
    let sendNTmp = this.sendN;
    let prevLenTmp = this.prevChainLen;
    let dhTurnTmp = this.dhTurn;
    let turnsSincePqTmp = this.turnsSincePq;
    let remotePqEpochTmp = this.remotePqEpoch;
    const tempSkipped = new Map<string, Uint8Array>();
    let rotatedDh = false;
    let didPq = false;

    try {
      const dhChanged =
        remoteDhPubTmp === null || hexEncode(header.dhPub) !== hexEncode(remoteDhPubTmp);
      if (dhChanged) {
        if (recvCkTmp && remoteDhPubTmp) {
          recvCkTmp = await this.skipChain(
            remoteDhPubTmp,
            remotePqEpochTmp,
            recvCkTmp,
            recvNTmp,
            header.prevChainLen,
            tempSkipped,
          );
        }
        prevLenTmp = sendNTmp;
        sendNTmp = 0;
        recvNTmp = 0;
        remoteDhPubTmp = clone(header.dhPub);
        const ss1 = await x25519Dh(localDhPrivTmp, remoteDhPubTmp);
        const s1 = await stepPortableSpqrDhRatchet(rkTmp, ss1);
        zeroBytes(ss1);
        zeroBytes(rkTmp);
        rkTmp = s1.nextRootKey;
        zeroBytes(recvCkTmp);
        recvCkTmp = s1.newChainKey;
        rotatedDh = true;
      }

      if (header.pqCt) {
        if (header.pqEpoch <= remotePqEpochTmp) {
          throw new Error(`Replayed PQ epoch ${header.pqEpoch}`);
        }
        const kemSs = await this.mlkem.mlkemDecapsulate(pqPriv, header.pqCt);
        const pqS = await stepPortableSpqrPqRatchet(rkTmp, kemSs);
        zeroBytes(kemSs);
        zeroBytes(rkTmp);
        rkTmp = pqS.nextRootKey;
        zeroBytes(recvCkTmp);
        recvCkTmp = pqS.newChainKey;
        recvNTmp = 0;
        remotePqEpochTmp = header.pqEpoch;
        turnsSincePqTmp = 0;
        didPq = true;
      }

      if (rotatedDh) {
        const freshDh = await x25519Keygen();
        const ss2 = await x25519Dh(freshDh.privateKey, remoteDhPubTmp!);
        const s2 = await stepPortableSpqrDhRatchet(rkTmp, ss2);
        zeroBytes(ss2);
        zeroBytes(rkTmp);
        rkTmp = s2.nextRootKey;
        zeroBytes(sendCkTmp);
        sendCkTmp = s2.newChainKey;
        zeroBytes(localDhPrivTmp);
        localDhPrivTmp = freshDh.privateKey;
        localDhPubTmp = freshDh.publicKey;
        dhTurnTmp += 1;
        turnsSincePqTmp = didPq ? 0 : turnsSincePqTmp + 1;
      }

      if (header.pqPub && header.pqPub.byteLength === MLKEM768_PUB_LEN) {
        remotePqPubTmp = clone(header.pqPub);
      }
      if (!recvCkTmp) throw new Error("Receive chain not initialized");
      if (header.msgIndex < recvNTmp) {
        throw new Error(`Replayed message index ${header.msgIndex}`);
      }
      recvCkTmp = await this.skipChain(
        header.dhPub,
        header.pqEpoch,
        recvCkTmp,
        recvNTmp,
        header.msgIndex,
        tempSkipped,
      );
      const msgStep = await stepPortableSpqrChain(recvCkTmp);
      zeroBytes(recvCkTmp);
      recvCkTmp = msgStep.nextChainKey;
      let pt: Uint8Array;
      try {
        pt = await aeadDecrypt(msgStep.messageKey, frame.nonce, frame.ciphertext, aad);
      } finally {
        zeroBytes(msgStep.messageKey);
      }

      // Commit atomically after AEAD passes
      zeroBytes(this.rootKey);
      this.rootKey = clone(rkTmp);
      zeroBytes(this.recvChainKey);
      this.recvChainKey = clone(recvCkTmp);
      zeroBytes(this.sendChainKey);
      this.sendChainKey = sendCkTmp ? clone(sendCkTmp) : null;
      zeroBytes(this.localDhPriv);
      this.localDhPriv = clone(localDhPrivTmp);
      this._localDhPub = localDhPubTmp;
      this.remoteDhPub = remoteDhPubTmp;
      this.remotePqPub = remotePqPubTmp;
      this.recvN = header.msgIndex + 1;
      this.sendN = sendNTmp;
      this.prevChainLen = prevLenTmp;
      this.dhTurn = dhTurnTmp;
      this.turnsSincePq = turnsSincePqTmp;
      this.remotePqEpoch = remotePqEpochTmp;
      if (usedPrev) {
        zeroBytes(this.prevLocalPqPriv);
        this.prevLocalPqPriv = null;
      }
      for (const [k, v] of tempSkipped.entries()) {
        if (this.skippedKeys.size >= PORTABLE_MAX_SKIPPED_CHAIN_KEYS) {
          const oldest = this.skippedKeys.keys().next().value;
          if (oldest !== undefined) {
            zeroBytes(this.skippedKeys.get(oldest));
            this.skippedKeys.delete(oldest);
          }
        }
        this.skippedKeys.set(k, v);
      }
      return pt;
    } finally {
      zeroBytes(rkTmp);
      zeroBytes(recvCkTmp);
      zeroBytes(sendCkTmp);
      zeroBytes(localDhPrivTmp);
      if (tempSkipped.size > 0) {
        for (const [k, v] of tempSkipped.entries()) {
          if (this.skippedKeys.get(k) !== v) zeroBytes(v);
        }
      }
      void KEY_LEN;
    }
  }

  exportState(): Record<string, any> {
    const skipped: Record<string, string> = {};
    for (const [k, v] of this.skippedKeys.entries()) skipped[k] = b64Encode(v);
    return {
      dm_id: this.dmId,
      root_key: b64Encode(this.rootKey),
      local_dh_priv: b64Encode(this.localDhPriv),
      local_dh_pub: b64Encode(this._localDhPub),
      local_pq_priv: b64Encode(this.localPqPriv),
      local_pq_pub: b64Encode(this._localPqPub),
      prev_local_pq_priv: this.prevLocalPqPriv ? b64Encode(this.prevLocalPqPriv) : null,
      remote_dh_pub: this.remoteDhPub ? b64Encode(this.remoteDhPub) : null,
      remote_pq_pub: this.remotePqPub ? b64Encode(this.remotePqPub) : null,
      send_chain_key: this.sendChainKey ? b64Encode(this.sendChainKey) : null,
      recv_chain_key: this.recvChainKey ? b64Encode(this.recvChainKey) : null,
      send_n: this.sendN,
      recv_n: this.recvN,
      prev_chain_len: this.prevChainLen,
      dh_turn: this.dhTurn,
      turns_since_pq: this.turnsSincePq,
      pq_epoch: this.pqEpoch,
      remote_pq_epoch: this.remotePqEpoch,
      kem_interval: this.kemInterval,
      skipped_keys: skipped,
    };
  }

  static fromState(state: Record<string, any>, mlkem: PortableMlkemProvider): PortableSpqrDoubleRatchet {
    return new PortableSpqrDoubleRatchet({
      dmId: String(state.dm_id),
      mlkem,
      rootKey: b64Decode(String(state.root_key)),
      localDhPriv: b64Decode(String(state.local_dh_priv)),
      localDhPub: b64Decode(String(state.local_dh_pub)),
      localPqPriv: b64Decode(String(state.local_pq_priv)),
      localPqPub: b64Decode(String(state.local_pq_pub)),
      prevLocalPqPriv: state.prev_local_pq_priv ? b64Decode(String(state.prev_local_pq_priv)) : null,
      remoteDhPub: state.remote_dh_pub ? b64Decode(String(state.remote_dh_pub)) : null,
      remotePqPub: state.remote_pq_pub ? b64Decode(String(state.remote_pq_pub)) : null,
      sendChainKey: state.send_chain_key ? b64Decode(String(state.send_chain_key)) : null,
      recvChainKey: state.recv_chain_key ? b64Decode(String(state.recv_chain_key)) : null,
      sendN: Number(state.send_n ?? 0),
      recvN: Number(state.recv_n ?? 0),
      prevChainLen: Number(state.prev_chain_len ?? 0),
      dhTurn: Number(state.dh_turn ?? 0),
      turnsSincePq: Number(state.turns_since_pq ?? 0),
      pqEpoch: Number(state.pq_epoch ?? 0),
      remotePqEpoch: Number(state.remote_pq_epoch ?? 0),
      kemInterval: Number(state.kem_interval ?? PORTABLE_SPQR_KEM_INTERVAL),
      skippedKeys: state.skipped_keys ?? {},
    });
  }

  wipe(): void {
    this.wiped = true;
    zeroBytes(this.rootKey);
    zeroBytes(this.localDhPriv);
    zeroBytes(this.localPqPriv);
    zeroBytes(this.prevLocalPqPriv);
    zeroBytes(this.sendChainKey);
    zeroBytes(this.recvChainKey);
    for (const v of this.skippedKeys.values()) zeroBytes(v);
    this.skippedKeys.clear();
  }
}
