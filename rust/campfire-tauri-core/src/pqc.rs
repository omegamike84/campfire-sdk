//! Pure-Rust CampfireCrypto v1 (`mlkem768-mldsa65-aes256gcm-v1`) implementation.
//!
//! Uses pure-Rust FIPS 203 (`fips203::ml_kem_768`), FIPS 204 (`fips204::ml_dsa_65`),
//! `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `hkdf`, `hmac`, `sha2`, `argon2`,
//! and `zeroize` — zero C/`liboqs`/system OpenSSL dependency across Win/macOS/Linux.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MAX_PQC_SMALL_BYTES: usize = 256 * 1024;
const MAX_PQC_BLOB_BYTES: usize = 64 * 1024 * 1024;

pub const X25519_PUB_LEN: usize = 32;
pub const X25519_PRIV_LEN: usize = 32;
pub const MLKEM768_PUB_LEN: usize = 1184;
pub const MLKEM768_PRIV_LEN: usize = 2400;
pub const MLKEM768_SEED_LEN: usize = 64;
pub const MLKEM768_CT_LEN: usize = 1088;

pub const HYBRID_KEM_PUB_LEN: usize = X25519_PUB_LEN + MLKEM768_PUB_LEN; // 1216 B
pub const HYBRID_KEM_PRIV_LEN: usize = X25519_PRIV_LEN + MLKEM768_PRIV_LEN; // 2432 B
pub const HYBRID_KEM_SEED_PRIV_LEN: usize = X25519_PRIV_LEN + MLKEM768_SEED_LEN; // 96 B
pub const HYBRID_KEM_CT_LEN: usize = X25519_PUB_LEN + MLKEM768_CT_LEN; // 1120 B

pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_PRIV_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PUB_LEN: usize = 1952;
pub const MLDSA65_PRIV_LEN: usize = 4032;
pub const MLDSA65_SEED_LEN: usize = 32;
pub const MLDSA65_SIG_LEN: usize = 3309;

pub const HYBRID_SIG_PUB_LEN: usize = ED25519_PUB_LEN + MLDSA65_PUB_LEN; // 1984 B
pub const HYBRID_SIG_PRIV_LEN: usize = ED25519_PRIV_LEN + MLDSA65_PRIV_LEN; // 4064 B
pub const HYBRID_SIG_SEED_PRIV_LEN: usize = ED25519_PRIV_LEN + MLDSA65_SEED_LEN; // 64 B
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN; // 3373 B

pub const AES256GCM_KEY_LEN: usize = 32;
pub const AES256GCM_NONCE_LEN: usize = 12;
pub const AES256GCM_TAG_LEN: usize = 16;

pub const ARGON2_MEMORY_KIB: u32 = 65536;
pub const ARGON2_TIME_COST: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 4;
pub const ARGON2_HASH_LEN: usize = 32;

const KEM_HKDF_SALT: &[u8] = b"campfire-hybrid-kem-v1";
const OBJ_KEY_INFO_PREFIX: &[u8] = b"campfire-obj-key-v1:";
const MSG_AAD_PREFIX: &[u8] = b"campfire-msg-aad-v1|";
const MSG_SIG_DOMAIN: &[u8] = b"campfire-msg-sig-v1|";
const DEVICE_SELF_SIG_DOMAIN: &[u8] = b"campfire-device-sig-v1|";
const CEK_ENVELOPE_AAD_PREFIX: &[u8] = b"campfire-cek-env-aad-v1|";
const CEK_ENVELOPE_SIG_DOMAIN: &[u8] = b"campfire-cek-env-sig-v1|";
const MEK_INFO_PREFIX: &[u8] = b"campfire-livekit-e2ee-v1|";
const AUTH_SECRET_INFO: &[u8] = b"campfire-auth-v1";
const VAULT_KEY_INFO: &[u8] = b"campfire-vault-v1";
const RECOVERY_AUTH_INFO: &[u8] = b"campfire-recovery-auth-v1";
const RECOVERY_VAULT_INFO: &[u8] = b"campfire-recovery-vault-v1";
const DEVICE_LABEL_AAD_PREFIX: &[u8] = b"campfire-device-label-v1|";
const FILE_AAD_PREFIX: &[u8] = b"campfire-file-v1|";
const PREVIEW_AAD_PREFIX: &[u8] = b"campfire-file-preview-v1|";
const P2P_SIG_DOMAIN: &[u8] = b"campfire-p2p-sig-v1|";
const P2P_SIGNAL_INFO_PREFIX: &[u8] = b"campfire-p2p-signal-v1|";
const P2P_SIGNAL_AAD_PREFIX: &[u8] = b"campfire-p2p-signal-v1|";
const P2P_CHUNK_MAGIC: &[u8; 4] = b"CFP2";
const P2P_CHUNK_AAD_PREFIX: &[u8] = b"campfire-p2p-chunk-v1|";
const P2P_FLAG_DATA: u8 = 0;
const P2P_FLAG_FINAL: u8 = 1;
const P2P_CHUNK_HEADER_LEN: usize = 13;

// Phase 16.5 — cf_pad_v1 bucketed ciphertext padding
pub const CF_PAD_MAGIC: &[u8; 4] = b"CFP1";
pub const CF_PAD_HEADER_LEN: usize = 8;
pub const CF_PAD_VERSION: u8 = 1;
pub const MESSAGE_PAD_BUCKETS: [usize; 9] = [
    256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65520,
];
pub const MAX_MESSAGE_PAD_PLAINTEXT: usize = 65520 - CF_PAD_HEADER_LEN;
pub const ATTACHMENT_SMALL_BUCKETS: [usize; 3] = [4096, 16384, 65536];
pub const ATTACHMENT_BLOCK_SIZE: usize = 65536;

pub fn has_cf_pad_magic(data: &[u8]) -> bool {
    data.len() >= CF_PAD_MAGIC.len() && &data[..4] == CF_PAD_MAGIC
}

pub fn select_message_pad_bucket(payload_len: usize) -> Result<usize, String> {
    let needed = CF_PAD_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| "Message payload length overflow".to_string())?;
    for bucket in MESSAGE_PAD_BUCKETS {
        if needed <= bucket {
            return Ok(bucket);
        }
    }
    Err(format!(
        "Message payload ({payload_len} B) exceeds cf_pad_v1 max plaintext ({MAX_MESSAGE_PAD_PLAINTEXT} B)"
    ))
}

pub fn pad_message_payload(raw: &[u8]) -> Result<Vec<u8>, String> {
    let bucket = select_message_pad_bucket(raw.len())?;
    let mut out = vec![0u8; bucket];
    out[..4].copy_from_slice(CF_PAD_MAGIC);
    out[4..8].copy_from_slice(&(raw.len() as u32).to_be_bytes());
    out[8..8 + raw.len()].copy_from_slice(raw);
    Ok(out)
}

pub fn unpad_message_payload(data: &[u8]) -> Result<Vec<u8>, String> {
    if !has_cf_pad_magic(data) {
        return Ok(data.to_vec());
    }
    if data.len() < CF_PAD_HEADER_LEN {
        return Err("Truncated cf_pad_v1 message header".into());
    }
    if !MESSAGE_PAD_BUCKETS.contains(&data.len()) {
        return Err(format!("Invalid cf_pad_v1 message bucket size: {}", data.len()));
    }
    let payload_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if CF_PAD_HEADER_LEN.saturating_add(payload_len) > data.len() {
        return Err(format!(
            "cf_pad_v1 message payload_len ({payload_len}) exceeds bucket ({})",
            data.len()
        ));
    }
    let expected = select_message_pad_bucket(payload_len)?;
    if data.len() != expected {
        return Err(format!(
            "Non-minimal cf_pad_v1 message bucket: got {}, expected {expected}",
            data.len()
        ));
    }
    let mut pad_or: u8 = 0;
    for b in &data[CF_PAD_HEADER_LEN + payload_len..] {
        pad_or |= *b;
    }
    if pad_or != 0 {
        return Err("Non-zero padding byte detected in cf_pad_v1 message".into());
    }
    Ok(data[CF_PAD_HEADER_LEN..CF_PAD_HEADER_LEN + payload_len].to_vec())
}

pub fn select_attachment_pad_bucket(
    payload_len: usize,
    max_plaintext_bytes: Option<usize>,
) -> Result<usize, String> {
    let needed = CF_PAD_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| "Attachment payload length overflow".to_string())?;
    if let Some(max_pt) = max_plaintext_bytes {
        if max_pt < CF_PAD_HEADER_LEN {
            return Err(format!("Invalid max_plaintext_bytes: {max_pt}"));
        }
        if needed > max_pt {
            return Err(format!(
                "Attachment payload ({payload_len} B + 8 B header) exceeds max_plaintext_bytes ({max_pt})"
            ));
        }
    }
    let mut bucket = None;
    for small in ATTACHMENT_SMALL_BUCKETS {
        if needed <= small {
            bucket = Some(small);
            break;
        }
    }
    let mut resolved = match bucket {
        Some(b) => b,
        None => {
            let blocks = needed.div_ceil(ATTACHMENT_BLOCK_SIZE);
            blocks
                .checked_mul(ATTACHMENT_BLOCK_SIZE)
                .ok_or_else(|| "Attachment bucket overflow".to_string())?
        }
    };
    if let Some(max_pt) = max_plaintext_bytes {
        if resolved > max_pt {
            resolved = max_pt;
        }
    }
    Ok(resolved)
}

pub fn pad_attachment_payload(
    raw: &[u8],
    max_plaintext_bytes: Option<usize>,
) -> Result<Vec<u8>, String> {
    let bucket = select_attachment_pad_bucket(raw.len(), max_plaintext_bytes)?;
    let mut out = vec![0u8; bucket];
    out[..4].copy_from_slice(CF_PAD_MAGIC);
    out[4..8].copy_from_slice(&(raw.len() as u32).to_be_bytes());
    out[8..8 + raw.len()].copy_from_slice(raw);
    Ok(out)
}

pub fn unpad_attachment_payload(
    data: &[u8],
    max_plaintext_bytes: Option<usize>,
) -> Result<Vec<u8>, String> {
    if data.len() < CF_PAD_HEADER_LEN {
        return Err("Truncated cf_pad_v1 attachment header".into());
    }
    if !bool::from(data[..4].ct_eq(CF_PAD_MAGIC)) {
        return Err("Invalid cf_pad_v1 attachment magic".into());
    }
    let payload_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if CF_PAD_HEADER_LEN.saturating_add(payload_len) > data.len() {
        return Err(format!(
            "cf_pad_v1 attachment payload_len ({payload_len}) exceeds frame ({})",
            data.len()
        ));
    }
    let expected = select_attachment_pad_bucket(payload_len, max_plaintext_bytes)?;
    if data.len() != expected {
        return Err(format!(
            "Non-minimal cf_pad_v1 attachment bucket: got {}, expected {expected}",
            data.len()
        ));
    }
    let mut pad_or: u8 = 0;
    for b in &data[CF_PAD_HEADER_LEN + payload_len..] {
        pad_or |= *b;
    }
    if pad_or != 0 {
        return Err("Non-zero padding byte detected in cf_pad_v1 attachment".into());
    }
    Ok(data[CF_PAD_HEADER_LEN..CF_PAD_HEADER_LEN + payload_len].to_vec())
}

type HmacSha384 = Hmac<Sha384>;

fn b64_enc(data: &[u8]) -> String {
    B64.encode(data)
}

fn b64_dec_capped(s: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    // Pre-flight encoded length check avoids allocating unbounded buffers for malicious inputs.
    let max_b64_len = (max_bytes / 3).saturating_add(2).saturating_mul(4);
    if trimmed.len() > max_b64_len {
        return Err(format!("Base64 input exceeds {max_bytes} byte cap"));
    }
    let decoded = B64.decode(trimmed).map_err(|e| format!("Invalid base64: {e}"))?;
    if decoded.len() > max_bytes {
        return Err(format!("Decoded payload exceeds {max_bytes} byte cap"));
    }
    Ok(decoded)
}

fn b64_dec_secret(s: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    Ok(Zeroizing::new(b64_dec_capped(s, max_bytes)?))
}

#[cfg(test)]
fn b64_dec(s: &str) -> Result<Vec<u8>, String> {
    b64_dec_capped(s, MAX_PQC_BLOB_BYTES)
}

pub fn random_bytes_vec(len: usize) -> Result<Vec<u8>, String> {
    if len > 16 * 1024 * 1024 {
        return Err("Requested random length exceeds safety cap".into());
    }
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).map_err(|e| format!("OS RNG error: {e}"))?;
    Ok(buf)
}

pub fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

pub fn sha384_bytes(data: &[u8]) -> Vec<u8> {
    Sha384::digest(data).to_vec()
}

pub fn hkdf_sha384(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, String> {
    if ikm.is_empty() {
        return Err("HKDF IKM must be non-empty".into());
    }
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha384>::new(salt_opt, ikm);
    let mut okm = vec![0u8; len];
    hk.expand(info, &mut okm)
        .map_err(|e| format!("HKDF-SHA384 expand failed: {e}"))?;
    Ok(okm)
}

pub fn aead_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != AES256GCM_KEY_LEN {
        return Err(format!("Invalid AES-256-GCM key length: {}", key.len()));
    }
    if nonce.len() != AES256GCM_NONCE_LEN {
        return Err(format!("Invalid AES-256-GCM nonce length: {}", nonce.len()));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("AES-256-GCM init: {e}"))?;
    let n = Nonce::from_slice(nonce);
    cipher
        .encrypt(n, Payload { msg: plaintext, aad })
        .map_err(|_| "AES-256-GCM encrypt failed".into())
}

pub fn aead_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != AES256GCM_KEY_LEN {
        return Err(format!("Invalid AES-256-GCM key length: {}", key.len()));
    }
    if nonce.len() != AES256GCM_NONCE_LEN {
        return Err(format!("Invalid AES-256-GCM nonce length: {}", nonce.len()));
    }
    if ciphertext.len() < AES256GCM_TAG_LEN {
        return Err("AES-256-GCM ciphertext shorter than tag".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("AES-256-GCM init: {e}"))?;
    let n = Nonce::from_slice(nonce);
    cipher
        .decrypt(n, Payload { msg: ciphertext, aad })
        .map_err(|_| "AES-256-GCM authentication failed".into())
}

// ---------------------------------------------------------------------------
// Hybrid KEM: X25519 + ML-KEM-768 -> HKDF-SHA384
// ---------------------------------------------------------------------------

fn parse_mlkem_priv(raw: &[u8]) -> Result<ml_kem_768::DecapsKey, String> {
    if raw.len() == MLKEM768_PRIV_LEN {
        let mut arr = Zeroizing::new([0u8; MLKEM768_PRIV_LEN]);
        arr.copy_from_slice(raw);
        ml_kem_768::DecapsKey::try_from_bytes(*arr)
            .map_err(|e| format!("Invalid ML-KEM-768 private key: {e}"))
    } else if raw.len() == MLKEM768_SEED_LEN {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&raw[..32]);
        z.copy_from_slice(&raw[32..64]);
        let (_, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        Ok(dk)
    } else {
        Err(format!("Invalid ML-KEM-768 private key length: {}", raw.len()))
    }
}

pub fn kem_keygen() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut x_bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(x_bytes.as_mut()).map_err(|e| e.to_string())?;
    let x_priv = X25519Secret::from(*x_bytes);
    let x_pub = X25519Public::from(&x_priv);
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|e| format!("ML-KEM keygen: {e}"))?;

    let mut pub_out = Vec::with_capacity(HYBRID_KEM_PUB_LEN);
    pub_out.extend_from_slice(x_pub.as_bytes());
    pub_out.extend_from_slice(&ek.into_bytes());

    let dk_bytes = Zeroizing::new(dk.into_bytes());
    let mut priv_out = Vec::with_capacity(HYBRID_KEM_PRIV_LEN);
    priv_out.extend_from_slice(x_priv.as_bytes());
    priv_out.extend_from_slice(&*dk_bytes);
    Ok((pub_out, priv_out))
}

pub fn kem_public_from_private(priv_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if priv_bytes.len() != HYBRID_KEM_PRIV_LEN && priv_bytes.len() != HYBRID_KEM_SEED_PRIV_LEN {
        return Err(format!("Invalid hybrid KEM private key length: {}", priv_bytes.len()));
    }
    let mut x_arr = Zeroizing::new([0u8; 32]);
    x_arr.copy_from_slice(&priv_bytes[..32]);
    let x_priv = X25519Secret::from(*x_arr);
    let x_pub = X25519Public::from(&x_priv);

    let ml_pub: [u8; MLKEM768_PUB_LEN] = if priv_bytes.len() == HYBRID_KEM_PRIV_LEN {
        // FIPS 203 decapsulation key layout: dk_pke (1152 B) || ek_pke (1184 B) || H(ek) (32 B) || z (32 B)
        priv_bytes[32 + 1152..32 + 1152 + MLKEM768_PUB_LEN]
            .try_into()
            .map_err(|_| "bad mlkem embedded ek")?
    } else {
        let d = Zeroizing::new(<[u8; 32]>::try_from(&priv_bytes[32..64]).map_err(|_| "bad d seed")?);
        let z = Zeroizing::new(<[u8; 32]>::try_from(&priv_bytes[64..96]).map_err(|_| "bad z seed")?);
        let (ek, _) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        ek.into_bytes()
    };

    let mut out = Vec::with_capacity(HYBRID_KEM_PUB_LEN);
    out.extend_from_slice(x_pub.as_bytes());
    out.extend_from_slice(&ml_pub);
    Ok(out)
}

fn combine_kem_secrets(
    x_ss: &[u8; 32],
    ml_ss: &[u8; 32],
    kem_ct: &[u8],
    recipient_pub: &[u8],
) -> Result<Vec<u8>, String> {
    if bool::from(x_ss.ct_eq(&[0u8; 32])) {
        return Err("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)".into());
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(ml_ss);

    let mut info = Vec::with_capacity(kem_ct.len() + recipient_pub.len());
    info.extend_from_slice(kem_ct);
    info.extend_from_slice(recipient_pub);

    hkdf_sha384(&ikm, KEM_HKDF_SALT, &info, 32)
}

pub fn kem_encapsulate(recipient_pub: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    if recipient_pub.len() != HYBRID_KEM_PUB_LEN {
        return Err(format!("Invalid hybrid KEM public key length: {}", recipient_pub.len()));
    }
    let x_recip_arr: [u8; 32] = recipient_pub[..32].try_into().map_err(|_| "bad x25519 pub")?;
    let x_recip = X25519Public::from(x_recip_arr);
    let ml_pub_arr: [u8; MLKEM768_PUB_LEN] = recipient_pub[32..].try_into().map_err(|_| "bad mlkem pub")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ml_pub_arr)
        .map_err(|e| format!("Invalid ML-KEM-768 public key: {e}"))?;

    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(eph_bytes.as_mut()).map_err(|e| e.to_string())?;
    let eph_priv = X25519Secret::from(*eph_bytes);
    let eph_pub = X25519Public::from(&eph_priv);
    let x_ss = eph_priv.diffie_hellman(&x_recip);

    let (ml_ss, ml_ct) = ek.try_encaps().map_err(|e| format!("ML-KEM encaps failed: {e}"))?;
    let ml_ct_bytes = ml_ct.into_bytes();
    let ml_ss_bytes = Zeroizing::new(ml_ss.into_bytes());

    let mut ct_out = Vec::with_capacity(HYBRID_KEM_CT_LEN);
    ct_out.extend_from_slice(eph_pub.as_bytes());
    ct_out.extend_from_slice(&ml_ct_bytes);

    let shared = combine_kem_secrets(
        x_ss.as_bytes(),
        &ml_ss_bytes,
        &ct_out,
        recipient_pub,
    )?;

    Ok((ct_out, shared))
}

pub fn kem_decapsulate(recipient_priv: &[u8], kem_ct: &[u8]) -> Result<Vec<u8>, String> {
    if recipient_priv.len() != HYBRID_KEM_PRIV_LEN && recipient_priv.len() != HYBRID_KEM_SEED_PRIV_LEN {
        return Err(format!("Invalid hybrid KEM private key length: {}", recipient_priv.len()));
    }
    if kem_ct.len() != HYBRID_KEM_CT_LEN {
        return Err(format!("Invalid hybrid KEM ciphertext length: {}", kem_ct.len()));
    }
    let recipient_pub = kem_public_from_private(recipient_priv)?;
    let mut x_arr = Zeroizing::new([0u8; 32]);
    x_arr.copy_from_slice(&recipient_priv[..32]);
    let x_priv = X25519Secret::from(*x_arr);
    let x_eph_arr: [u8; 32] = kem_ct[..32].try_into().map_err(|_| "bad x25519 eph")?;
    let x_eph = X25519Public::from(x_eph_arr);
    let x_ss = x_priv.diffie_hellman(&x_eph);

    let dk = parse_mlkem_priv(&recipient_priv[32..])?;
    let ml_ct_arr: [u8; MLKEM768_CT_LEN] = kem_ct[32..].try_into().map_err(|_| "bad mlkem ct")?;
    let ml_ct = ml_kem_768::CipherText::try_from_bytes(ml_ct_arr)
        .map_err(|e| format!("Invalid ML-KEM-768 ciphertext: {e}"))?;
    let ml_ss = dk.try_decaps(&ml_ct).map_err(|e| format!("ML-KEM decaps failed: {e}"))?;
    let ml_ss_bytes = Zeroizing::new(ml_ss.into_bytes());

    combine_kem_secrets(
        x_ss.as_bytes(),
        &ml_ss_bytes,
        kem_ct,
        &recipient_pub,
    )
}

// ---------------------------------------------------------------------------
// Standalone ML-KEM-768 & X25519 Primitives (SPQR Double Ratchet / TreeKEM)
// ---------------------------------------------------------------------------

pub fn mlkem768_keygen() -> Result<(Vec<u8>, Vec<u8>), String> {
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|e| format!("ML-KEM keygen: {e}"))?;
    let dk_bytes = Zeroizing::new(dk.into_bytes());
    Ok((ek.into_bytes().to_vec(), dk_bytes.to_vec()))
}

pub fn mlkem768_encapsulate(pub_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    if pub_bytes.len() != MLKEM768_PUB_LEN {
        return Err(format!("Invalid ML-KEM-768 public key length: {}", pub_bytes.len()));
    }
    let arr: [u8; MLKEM768_PUB_LEN] = pub_bytes.try_into().map_err(|_| "bad mlkem pub")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(arr)
        .map_err(|e| format!("Invalid ML-KEM-768 public key: {e}"))?;
    let (ss, ct) = ek.try_encaps().map_err(|e| format!("ML-KEM encaps failed: {e}"))?;
    let ss_bytes = Zeroizing::new(ss.into_bytes());
    Ok((ct.into_bytes().to_vec(), ss_bytes.to_vec()))
}

pub fn mlkem768_decapsulate(priv_bytes: &[u8], ct_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if ct_bytes.len() != MLKEM768_CT_LEN {
        return Err(format!("Invalid ML-KEM-768 ciphertext length: {}", ct_bytes.len()));
    }
    let dk = parse_mlkem_priv(priv_bytes)?;
    let arr: [u8; MLKEM768_CT_LEN] = ct_bytes.try_into().map_err(|_| "bad mlkem ct")?;
    let ct = ml_kem_768::CipherText::try_from_bytes(arr)
        .map_err(|e| format!("Invalid ML-KEM-768 ciphertext: {e}"))?;
    let ss = dk.try_decaps(&ct).map_err(|e| format!("ML-KEM decaps failed: {e}"))?;
    let ss_bytes = Zeroizing::new(ss.into_bytes());
    Ok(ss_bytes.to_vec())
}

pub fn x25519_keygen() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut priv_bytes = Zeroizing::new([0u8; X25519_PRIV_LEN]);
    getrandom::getrandom(priv_bytes.as_mut()).map_err(|e| e.to_string())?;
    let secret = X25519Secret::from(*priv_bytes);
    let public = X25519Public::from(&secret);
    Ok((public.as_bytes().to_vec(), secret.as_bytes().to_vec()))
}

pub fn x25519_dh(priv_bytes: &[u8], peer_pub_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if priv_bytes.len() != X25519_PRIV_LEN {
        return Err(format!("Invalid X25519 private key length: {}", priv_bytes.len()));
    }
    if peer_pub_bytes.len() != X25519_PUB_LEN {
        return Err(format!("Invalid X25519 public key length: {}", peer_pub_bytes.len()));
    }
    let mut priv_arr = Zeroizing::new([0u8; X25519_PRIV_LEN]);
    priv_arr.copy_from_slice(priv_bytes);
    let secret = X25519Secret::from(*priv_arr);
    let peer_arr: [u8; X25519_PUB_LEN] = peer_pub_bytes.try_into().map_err(|_| "bad x25519 pub")?;
    let peer_pub = X25519Public::from(peer_arr);
    let shared = secret.diffie_hellman(&peer_pub);
    let ss_bytes = Zeroizing::new(*shared.as_bytes());
    if bool::from(ss_bytes.ct_eq(&[0u8; 32])) {
        return Err("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)".into());
    }
    Ok(ss_bytes.to_vec())
}

// ---------------------------------------------------------------------------
// Hybrid Signatures: Ed25519 + ML-DSA-65 (pure mode, empty context)
// ---------------------------------------------------------------------------

fn parse_mldsa_priv(raw: &[u8]) -> Result<ml_dsa_65::PrivateKey, String> {
    if raw.len() == MLDSA65_PRIV_LEN {
        let mut arr = Zeroizing::new([0u8; MLDSA65_PRIV_LEN]);
        arr.copy_from_slice(raw);
        ml_dsa_65::PrivateKey::try_from_bytes(*arr)
            .map_err(|e| format!("Invalid ML-DSA-65 private key: {e}"))
    } else if raw.len() == MLDSA65_SEED_LEN {
        let mut xi = Zeroizing::new([0u8; 32]);
        xi.copy_from_slice(raw);
        let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
        Ok(sk)
    } else {
        Err(format!("Invalid ML-DSA-65 private key length: {}", raw.len()))
    }
}

pub fn sig_keygen() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut ed_bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(ed_bytes.as_mut()).map_err(|e| e.to_string())?;
    let ed_priv = SigningKey::from_bytes(&ed_bytes);
    let ed_pub = ed_priv.verifying_key();
    let (ml_pub, ml_priv) = ml_dsa_65::KG::try_keygen().map_err(|e| format!("ML-DSA keygen: {e}"))?;

    let mut pub_out = Vec::with_capacity(HYBRID_SIG_PUB_LEN);
    pub_out.extend_from_slice(ed_pub.as_bytes());
    pub_out.extend_from_slice(&ml_pub.into_bytes());

    let ml_priv_bytes = Zeroizing::new(ml_priv.into_bytes());
    let mut priv_out = Vec::with_capacity(HYBRID_SIG_PRIV_LEN);
    priv_out.extend_from_slice(ed_priv.as_bytes());
    priv_out.extend_from_slice(&*ml_priv_bytes);
    Ok((pub_out, priv_out))
}

pub fn sig_public_from_private(priv_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if priv_bytes.len() != HYBRID_SIG_PRIV_LEN && priv_bytes.len() != HYBRID_SIG_SEED_PRIV_LEN {
        return Err(format!("Invalid hybrid sig private key length: {}", priv_bytes.len()));
    }
    let mut ed_arr = Zeroizing::new([0u8; 32]);
    ed_arr.copy_from_slice(&priv_bytes[..32]);
    let ed_priv = SigningKey::from_bytes(&ed_arr);
    let ed_pub = ed_priv.verifying_key();
    let ml_priv = parse_mldsa_priv(&priv_bytes[32..])?;
    let ml_pub = ml_priv.get_public_key();

    let mut out = Vec::with_capacity(HYBRID_SIG_PUB_LEN);
    out.extend_from_slice(ed_pub.as_bytes());
    out.extend_from_slice(&ml_pub.into_bytes());
    Ok(out)
}

pub fn hybrid_sign(priv_bytes: &[u8], domain: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    if priv_bytes.len() != HYBRID_SIG_PRIV_LEN && priv_bytes.len() != HYBRID_SIG_SEED_PRIV_LEN {
        return Err(format!("Invalid hybrid sig private key length: {}", priv_bytes.len()));
    }
    let mut framed = Vec::with_capacity(domain.len() + message.len());
    framed.extend_from_slice(domain);
    framed.extend_from_slice(message);

    let mut ed_arr = Zeroizing::new([0u8; 32]);
    ed_arr.copy_from_slice(&priv_bytes[..32]);
    let ed_priv = SigningKey::from_bytes(&ed_arr);
    let ed_sig = ed_priv.sign(&framed);

    let ml_priv = parse_mldsa_priv(&priv_bytes[32..])?;
    let ml_sig = ml_priv
        .try_sign(&framed, &[])
        .map_err(|e| format!("ML-DSA-65 sign failed: {e}"))?;

    let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
    out.extend_from_slice(&ed_sig.to_bytes());
    out.extend_from_slice(&ml_sig);
    Ok(out)
}

pub fn hybrid_verify(pub_bytes: &[u8], domain: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if pub_bytes.len() != HYBRID_SIG_PUB_LEN || signature.len() != HYBRID_SIG_LEN {
        return false;
    }
    let mut framed = Vec::with_capacity(domain.len() + message.len());
    framed.extend_from_slice(domain);
    framed.extend_from_slice(message);

    let Ok(ed_pub_arr): Result<[u8; 32], _> = pub_bytes[..32].try_into() else { return false };
    let Ok(ed_vk) = VerifyingKey::from_bytes(&ed_pub_arr) else { return false };
    let Ok(ed_sig_arr): Result<[u8; 64], _> = signature[..64].try_into() else { return false };
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
    if ed_vk.verify(&framed, &ed_sig).is_err() {
        return false;
    }

    let Ok(ml_pub_arr): Result<[u8; MLDSA65_PUB_LEN], _> = pub_bytes[32..].try_into() else { return false };
    let Ok(ml_vk) = ml_dsa_65::PublicKey::try_from_bytes(ml_pub_arr) else { return false };
    let Ok(ml_sig_arr): Result<[u8; MLDSA65_SIG_LEN], _> = signature[64..].try_into() else { return false };
    ml_vk.verify(&framed, &ml_sig_arr, &[])
}

// ---------------------------------------------------------------------------
// KDFs, AAD Builders, Envelopes, Vaults, Attachments & P2P Chunks
// ---------------------------------------------------------------------------

fn argon2_derive(
    secret: &[u8],
    salt: &[u8],
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if !(65536..=1_048_576).contains(&memory_kib)
        || !(3..=20).contains(&time_cost)
        || !(1..=16).contains(&parallelism)
    {
        return Err("Argon2id parameters out of safe bounds".into());
    }
    let params = Params::new(memory_kib, time_cost, parallelism, Some(ARGON2_HASH_LEN))
        .map_err(|e| format!("Argon2id params error: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(secret, salt, out.as_mut())
        .map_err(|e| format!("Argon2id failed: {e}"))?;
    Ok(out)
}

fn check_no_pipe(s: &str, name: &str) -> Result<String, String> {
    if s.contains('|') {
        return Err(format!("Field '{name}' must not contain '|'"));
    }
    Ok(s.to_string())
}

pub fn build_device_self_sig_msg(device_id: &str, ik_sig_pub: &[u8], dk_kem_pub: &[u8]) -> Result<Vec<u8>, String> {
    let did = check_no_pipe(&device_id.trim().to_lowercase(), "device_id")?;
    let mut out = Vec::with_capacity(did.len() + 2 + ik_sig_pub.len() + dk_kem_pub.len());
    out.extend_from_slice(did.as_bytes());
    out.push(b'|');
    out.extend_from_slice(ik_sig_pub);
    out.push(b'|');
    out.extend_from_slice(dk_kem_pub);
    Ok(out)
}

pub fn build_message_aad(channel_id: &str, obj_uuid: &str, author_id: &str, epoch: u64, reply_to_id: Option<&str>) -> Result<Vec<u8>, String> {
    let cid = check_no_pipe(&channel_id.to_lowercase(), "channel_id")?;
    let oid = check_no_pipe(&obj_uuid.to_lowercase(), "obj_uuid")?;
    let aid = check_no_pipe(&author_id.to_lowercase(), "author_id")?;
    let rep = check_no_pipe(&reply_to_id.unwrap_or("").to_lowercase(), "reply_to_id")?;
    let mut out = Vec::from(MSG_AAD_PREFIX);
    out.extend_from_slice(format!("{cid}|{oid}|{aid}|{epoch}|{rep}").as_bytes());
    Ok(out)
}

pub fn derive_obj_key(cek: &[u8], nonce: &[u8], obj_uuid: &str) -> Result<Vec<u8>, String> {
    if obj_uuid.is_empty() {
        return Err("obj_uuid must be non-empty".into());
    }
    let mut info = Vec::from(OBJ_KEY_INFO_PREFIX);
    info.extend_from_slice(obj_uuid.as_bytes());
    hkdf_sha384(cek, nonce, &info, 32)
}

pub fn build_cek_env_aad(channel_id: &str, epoch: u64, sender_device_id: &str, recipient_device_id: &str) -> Result<Vec<u8>, String> {
    let cid = check_no_pipe(&channel_id.to_lowercase(), "channel_id")?;
    let sdev = check_no_pipe(&sender_device_id.to_lowercase(), "sender_device_id")?;
    let rdev = check_no_pipe(&recipient_device_id.to_lowercase(), "recipient_device_id")?;
    let mut out = Vec::from(CEK_ENVELOPE_AAD_PREFIX);
    out.extend_from_slice(format!("{cid}|{epoch}|{sdev}|{rdev}").as_bytes());
    Ok(out)
}

pub fn derive_mek(cek: &[u8], channel_id: &str, epoch: u64) -> Result<Vec<u8>, String> {
    let cid = check_no_pipe(&channel_id.to_lowercase(), "channel_id")?;
    let mut info = Vec::from(MEK_INFO_PREFIX);
    info.extend_from_slice(format!("{cid}|{epoch}").as_bytes());
    hkdf_sha384(cek, &[], &info, 32)
}

pub fn build_device_label_aad(device_id: &str) -> Result<Vec<u8>, String> {
    let did = check_no_pipe(&device_id.trim().to_lowercase(), "device_id")?;
    let mut out = Vec::from(DEVICE_LABEL_AAD_PREFIX);
    out.extend_from_slice(did.as_bytes());
    Ok(out)
}

pub fn build_attachment_aad(channel_id: &str, attachment_id: &str, is_preview: bool) -> Result<Vec<u8>, String> {
    let cid = check_no_pipe(&channel_id.to_lowercase(), "channel_id")?;
    let aid = check_no_pipe(&attachment_id.to_lowercase(), "attachment_id")?;
    let prefix = if is_preview { PREVIEW_AAD_PREFIX } else { FILE_AAD_PREFIX };
    let mut out = Vec::from(prefix);
    out.extend_from_slice(format!("{cid}|{aid}").as_bytes());
    Ok(out)
}

pub fn build_p2p_signal_aad(dm_id: &str, transfer_id: &str, sender_user_id: &str, epoch: u64) -> Result<Vec<u8>, String> {
    let did = check_no_pipe(&dm_id.to_lowercase(), "dm_id")?;
    let tid = check_no_pipe(&transfer_id.to_lowercase(), "transfer_id")?;
    let suid = check_no_pipe(&sender_user_id.to_lowercase(), "sender_user_id")?;
    let mut out = Vec::from(P2P_SIGNAL_AAD_PREFIX);
    out.extend_from_slice(format!("{did}|{tid}|{suid}|{epoch}").as_bytes());
    Ok(out)
}

pub fn derive_p2p_signal_key(cek: &[u8], dm_id: &str, epoch: u64) -> Result<Vec<u8>, String> {
    let did = check_no_pipe(&dm_id.to_lowercase(), "dm_id")?;
    let mut info = Vec::from(P2P_SIGNAL_INFO_PREFIX);
    info.extend_from_slice(format!("{did}|{epoch}").as_bytes());
    hkdf_sha384(cek, &[], &info, 32)
}

pub fn build_p2p_chunk_aad(transfer_id: &str, flags: u8, chunk_index: u64) -> Result<Vec<u8>, String> {
    if flags != P2P_FLAG_DATA && flags != P2P_FLAG_FINAL {
        return Err(format!("Invalid P2P chunk flags: {flags}"));
    }
    let tid = check_no_pipe(&transfer_id.to_lowercase(), "transfer_id")?;
    let mut out = Vec::from(P2P_CHUNK_AAD_PREFIX);
    out.extend_from_slice(format!("{tid}|{flags}|{chunk_index}").as_bytes());
    Ok(out)
}

pub fn encode_p2p_chunk(transfer_id: &str, file_key: &[u8], chunk_index: u64, plaintext: &[u8], is_final: bool, nonce_opt: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let flags = if is_final { P2P_FLAG_FINAL } else { P2P_FLAG_DATA };
    let nonce_vec = match nonce_opt {
        Some(n) => n.to_vec(),
        None => random_bytes_vec(AES256GCM_NONCE_LEN)?,
    };
    let aad = build_p2p_chunk_aad(transfer_id, flags, chunk_index)?;
    let ct = aead_encrypt(file_key, &nonce_vec, plaintext, &aad)?;
    let mut frame = Vec::with_capacity(P2P_CHUNK_HEADER_LEN + nonce_vec.len() + ct.len());
    frame.extend_from_slice(P2P_CHUNK_MAGIC);
    frame.push(flags);
    frame.extend_from_slice(&chunk_index.to_be_bytes());
    frame.extend_from_slice(&nonce_vec);
    frame.extend_from_slice(&ct);
    Ok(frame)
}

pub fn decode_p2p_chunk(transfer_id: &str, file_key: &[u8], expected_index: u64, frame: &[u8]) -> Result<(Vec<u8>, bool), String> {
    if frame.len() < P2P_CHUNK_HEADER_LEN + AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN {
        return Err("CFP2 chunk frame truncated".into());
    }
    if &frame[0..4] != P2P_CHUNK_MAGIC {
        return Err("Invalid CFP2 magic".into());
    }
    let flags = frame[4];
    if flags != P2P_FLAG_DATA && flags != P2P_FLAG_FINAL {
        return Err(format!("Invalid CFP2 flags: {flags}"));
    }
    let idx = u64::from_be_bytes(frame[5..13].try_into().map_err(|_| "bad chunk idx")?);
    if idx != expected_index {
        return Err(format!("Out-of-order CFP2 chunk index: expected {expected_index}, got {idx}"));
    }
    let nonce = &frame[13..25];
    let ct = &frame[25..];
    let aad = build_p2p_chunk_aad(transfer_id, flags, idx)?;
    let pt = aead_decrypt(file_key, nonce, ct, &aad)?;
    Ok((pt, flags == P2P_FLAG_FINAL))
}

#[allow(dead_code)]
pub fn hmac_sha384_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha384 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// Tauri IPC Commands (Base64 Wire DTOs)
// ---------------------------------------------------------------------------

#[derive(Serialize, ZeroizeOnDrop)]
pub struct KeypairDto {
    #[zeroize(skip)]
    pub public_key_b64: String,
    pub private_key_b64: String,
}

#[derive(Serialize, ZeroizeOnDrop)]
pub struct KemEncapDto {
    #[zeroize(skip)]
    pub ciphertext_b64: String,
    pub shared_secret_b64: String,
}

#[derive(Serialize, ZeroizeOnDrop)]
pub struct DerivedKeysDto {
    pub master_b64: String,
    pub primary_secret_b64: String,
    pub vault_key_b64: String,
}

#[derive(Serialize)]
pub struct EncryptedMsgDto {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub aad_b64: String,
}

#[derive(Serialize)]
pub struct WrappedCekDto {
    pub kem_ciphertext_b64: String,
    pub wrapped_cek_b64: String,
    pub sender_sig_b64: String,
    pub aad_b64: String,
}

#[derive(Serialize, ZeroizeOnDrop)]
pub struct EncryptedAttachmentDto {
    pub file_key_b64: String,
    #[zeroize(skip)]
    pub nonce_b64: String,
    #[zeroize(skip)]
    pub ciphertext_b64: String,
    #[zeroize(skip)]
    pub sha384_hex: String,
    #[zeroize(skip)]
    pub pad_v: u8,
}

#[derive(Serialize)]
pub struct EncryptedP2pSignalDto {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub sender_sig_b64: String,
    pub aad_b64: String,
}

#[derive(Serialize, ZeroizeOnDrop)]
pub struct DecodedChunkDto {
    pub plaintext_b64: String,
    #[zeroize(skip)]
    pub is_final: bool,
}

#[derive(Deserialize)]
pub struct KdfParamsDto {
    pub memory_kib: Option<u32>,
    pub time_cost: Option<u32>,
    pub parallelism: Option<u32>,
}

#[tauri::command]
pub fn pqc_random_bytes(window: tauri::WebviewWindow, length: usize) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let bytes = Zeroizing::new(random_bytes_vec(length)?);
    Ok(b64_enc(&bytes))
}

#[tauri::command]
pub async fn pqc_sha256(window: tauri::WebviewWindow, data_b64: String) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        Ok(b64_enc(&sha256_bytes(&b64_dec_capped(&data_b64, MAX_PQC_BLOB_BYTES)?)))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_sha384(window: tauri::WebviewWindow, data_b64: String) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        Ok(b64_enc(&sha384_bytes(&b64_dec_capped(&data_b64, MAX_PQC_BLOB_BYTES)?)))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub fn pqc_aead_encrypt(
    window: tauri::WebviewWindow,
    key_b64: String,
    nonce_b64: String,
    plaintext_b64: String,
    aad_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let key = b64_dec_secret(&key_b64, 64)?;
    let nonce = b64_dec_capped(&nonce_b64, 64)?;
    let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_BLOB_BYTES)?;
    let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
    let ct = aead_encrypt(&key, &nonce, &pt, &aad)?;
    Ok(b64_enc(&ct))
}

#[tauri::command]
pub fn pqc_aead_decrypt(
    window: tauri::WebviewWindow,
    key_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    aad_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let key = b64_dec_secret(&key_b64, 64)?;
    let nonce = b64_dec_capped(&nonce_b64, 64)?;
    let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_BLOB_BYTES)?;
    let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
    let pt = Zeroizing::new(aead_decrypt(&key, &nonce, &ct, &aad)?);
    Ok(b64_enc(&pt))
}

#[tauri::command]
pub async fn pqc_sig_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(|| {
        let (p, s) = sig_keygen()?;
        let s = Zeroizing::new(s);
        Ok(KeypairDto { public_key_b64: b64_enc(&p), private_key_b64: b64_enc(&s) })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub fn pqc_sig_public_from_private(
    window: tauri::WebviewWindow,
    priv_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&priv_b64, MAX_PQC_SMALL_BYTES)?;
    let p = sig_public_from_private(&s)?;
    Ok(b64_enc(&p))
}

#[tauri::command]
pub async fn pqc_kem_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(|| {
        let (p, s) = kem_keygen()?;
        let s = Zeroizing::new(s);
        Ok(KeypairDto { public_key_b64: b64_enc(&p), private_key_b64: b64_enc(&s) })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub fn pqc_kem_public_from_private(
    window: tauri::WebviewWindow,
    priv_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&priv_b64, MAX_PQC_SMALL_BYTES)?;
    let p = kem_public_from_private(&s)?;
    Ok(b64_enc(&p))
}

#[tauri::command]
pub fn pqc_kem_encapsulate(
    window: tauri::WebviewWindow,
    pub_b64: String,
) -> Result<KemEncapDto, String> {
    crate::require_main_window(&window)?;
    let pub_b = b64_dec_capped(&pub_b64, MAX_PQC_SMALL_BYTES)?;
    let (ct, ss) = kem_encapsulate(&pub_b)?;
    let ss = Zeroizing::new(ss);
    Ok(KemEncapDto { ciphertext_b64: b64_enc(&ct), shared_secret_b64: b64_enc(&ss) })
}

#[tauri::command]
pub fn pqc_kem_decapsulate(
    window: tauri::WebviewWindow,
    priv_b64: String,
    ct_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&priv_b64, MAX_PQC_SMALL_BYTES)?;
    let ct = b64_dec_capped(&ct_b64, MAX_PQC_SMALL_BYTES)?;
    let ss = Zeroizing::new(kem_decapsulate(&s, &ct)?);
    Ok(b64_enc(&ss))
}

#[tauri::command]
pub async fn pqc_mlkem_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(|| {
        let (p, s) = mlkem768_keygen()?;
        let s = Zeroizing::new(s);
        Ok(KeypairDto { public_key_b64: b64_enc(&p), private_key_b64: b64_enc(&s) })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub fn pqc_mlkem_encapsulate(
    window: tauri::WebviewWindow,
    pub_b64: String,
) -> Result<KemEncapDto, String> {
    crate::require_main_window(&window)?;
    let pub_b = b64_dec_capped(&pub_b64, MAX_PQC_SMALL_BYTES)?;
    let (ct, ss) = mlkem768_encapsulate(&pub_b)?;
    let ss = Zeroizing::new(ss);
    Ok(KemEncapDto { ciphertext_b64: b64_enc(&ct), shared_secret_b64: b64_enc(&ss) })
}

#[tauri::command]
pub fn pqc_mlkem_decapsulate(
    window: tauri::WebviewWindow,
    priv_b64: String,
    ct_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&priv_b64, MAX_PQC_SMALL_BYTES)?;
    let ct = b64_dec_capped(&ct_b64, MAX_PQC_SMALL_BYTES)?;
    let ss = Zeroizing::new(mlkem768_decapsulate(&s, &ct)?);
    Ok(b64_enc(&ss))
}

#[tauri::command]
pub fn pqc_x25519_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    let (p, s) = x25519_keygen()?;
    let s = Zeroizing::new(s);
    Ok(KeypairDto { public_key_b64: b64_enc(&p), private_key_b64: b64_enc(&s) })
}

#[tauri::command]
pub fn pqc_x25519_dh(
    window: tauri::WebviewWindow,
    priv_b64: String,
    peer_pub_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&priv_b64, 64)?;
    let peer_pub = b64_dec_capped(&peer_pub_b64, 64)?;
    let ss = Zeroizing::new(x25519_dh(&s, &peer_pub)?);
    Ok(b64_enc(&ss))
}

#[tauri::command]
pub fn pqc_hkdf_sha384(
    window: tauri::WebviewWindow,
    ikm_b64: String,
    salt_b64: String,
    info_b64: String,
    length: usize,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    if length == 0 || length > 255 * 48 {
        return Err(format!("Invalid HKDF-SHA384 output length: {length}"));
    }
    let ikm = b64_dec_secret(&ikm_b64, MAX_PQC_SMALL_BYTES)?;
    let salt = b64_dec_capped(&salt_b64, MAX_PQC_SMALL_BYTES)?;
    let info = b64_dec_capped(&info_b64, MAX_PQC_SMALL_BYTES)?;
    let okm = Zeroizing::new(hkdf_sha384(&ikm, &salt, &info, length)?);
    Ok(b64_enc(&okm))
}

#[tauri::command]
pub fn pqc_hybrid_sign(
    window: tauri::WebviewWindow,
    priv_b64: String,
    domain_b64: String,
    message_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&priv_b64, MAX_PQC_SMALL_BYTES)?;
    let domain = b64_dec_capped(&domain_b64, 4096)?;
    let msg = b64_dec_capped(&message_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = hybrid_sign(&s, &domain, &msg)?;
    Ok(b64_enc(&sig))
}

#[tauri::command]
pub fn pqc_hybrid_verify(
    window: tauri::WebviewWindow,
    pub_b64: String,
    domain_b64: String,
    message_b64: String,
    sig_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    let pub_b = b64_dec_capped(&pub_b64, MAX_PQC_SMALL_BYTES)?;
    let domain = b64_dec_capped(&domain_b64, 4096)?;
    let msg = b64_dec_capped(&message_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = b64_dec_capped(&sig_b64, MAX_PQC_SMALL_BYTES)?;
    Ok(hybrid_verify(&pub_b, &domain, &msg, &sig))
}

#[tauri::command]
pub async fn pqc_derive_password_keys(
    window: tauri::WebviewWindow,
    password_b64: String,
    salt_b64: String,
    params: Option<KdfParamsDto>,
) -> Result<DerivedKeysDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let pw = b64_dec_secret(&password_b64, 4096)?;
        let salt = b64_dec_capped(&salt_b64, 256)?;
        let m = params.as_ref().and_then(|p| p.memory_kib).unwrap_or(ARGON2_MEMORY_KIB);
        let t = params.as_ref().and_then(|p| p.time_cost).unwrap_or(ARGON2_TIME_COST);
        let p = params.as_ref().and_then(|p| p.parallelism).unwrap_or(ARGON2_PARALLELISM);
        let master = argon2_derive(&pw, &salt, m, t, p)?;
        let auth = Zeroizing::new(hkdf_sha384(&*master, &[], AUTH_SECRET_INFO, 32)?);
        let vault = Zeroizing::new(hkdf_sha384(&*master, &[], VAULT_KEY_INFO, 32)?);
        Ok(DerivedKeysDto {
            master_b64: b64_enc(&*master),
            primary_secret_b64: b64_enc(&auth),
            vault_key_b64: b64_enc(&vault),
        })
    })
    .await
    .map_err(|e| format!("KDF task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_derive_recovery_keys(
    window: tauri::WebviewWindow,
    recovery_b64: String,
    salt_b64: String,
    params: Option<KdfParamsDto>,
) -> Result<DerivedKeysDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let rk = b64_dec_secret(&recovery_b64, 4096)?;
        let salt = b64_dec_capped(&salt_b64, 256)?;
        let m = params.as_ref().and_then(|p| p.memory_kib).unwrap_or(ARGON2_MEMORY_KIB);
        let t = params.as_ref().and_then(|p| p.time_cost).unwrap_or(ARGON2_TIME_COST);
        let p = params.as_ref().and_then(|p| p.parallelism).unwrap_or(ARGON2_PARALLELISM);
        let master = argon2_derive(&rk, &salt, m, t, p)?;
        let auth = Zeroizing::new(hkdf_sha384(&*master, &[], RECOVERY_AUTH_INFO, 32)?);
        let vault = Zeroizing::new(hkdf_sha384(&*master, &[], RECOVERY_VAULT_INFO, 32)?);
        Ok(DerivedKeysDto {
            master_b64: b64_enc(&*master),
            primary_secret_b64: b64_enc(&auth),
            vault_key_b64: b64_enc(&vault),
        })
    })
    .await
    .map_err(|e| format!("Recovery KDF task failed: {e}"))?
}

#[tauri::command]
pub fn pqc_sign_device_self_sig(
    window: tauri::WebviewWindow,
    ik_sig_priv_b64: String,
    device_id: String,
    ik_sig_pub_b64: String,
    dk_kem_pub_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
    let ik_pub = b64_dec_capped(&ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let dk_pub = b64_dec_capped(&dk_kem_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let msg = build_device_self_sig_msg(&device_id, &ik_pub, &dk_pub)?;
    let sig = hybrid_sign(&s, DEVICE_SELF_SIG_DOMAIN, &msg)?;
    Ok(b64_enc(&sig))
}

#[tauri::command]
pub fn pqc_verify_device_self_sig(
    window: tauri::WebviewWindow,
    ik_sig_pub_b64: String,
    device_id: String,
    dk_kem_pub_b64: String,
    sig_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    let pub_b = b64_dec_capped(&ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let dk_pub = b64_dec_capped(&dk_kem_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = b64_dec_capped(&sig_b64, MAX_PQC_SMALL_BYTES)?;
    let msg = build_device_self_sig_msg(&device_id, &pub_b, &dk_pub)?;
    Ok(hybrid_verify(&pub_b, DEVICE_SELF_SIG_DOMAIN, &msg, &sig))
}

#[allow(clippy::too_many_arguments)]
fn wrap_cek_envelope_core(
    channel_id: String,
    epoch: u64,
    sender_device_id: String,
    sender_ik_sig_priv_b64: String,
    recipient_device_id: String,
    recipient_dk_kem_pub_b64: String,
    cek_b64: String,
) -> Result<WrappedCekDto, String> {
    let sender_priv = b64_dec_secret(&sender_ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
    let cek = b64_dec_secret(&cek_b64, 64)?;
    let recip_pub = b64_dec_capped(&recipient_dk_kem_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let (kem_ct, ss) = kem_encapsulate(&recip_pub)?;
    let ss = Zeroizing::new(ss);
    let aad = build_cek_env_aad(&channel_id, epoch, &sender_device_id, &recipient_device_id)?;
    let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
    let ct = aead_encrypt(&ss, &nonce, &cek, &aad)?;
    let mut wrapped = Vec::with_capacity(nonce.len() + ct.len());
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ct);

    let mut sig_msg = Vec::with_capacity(aad.len() + 1 + kem_ct.len() + wrapped.len());
    sig_msg.extend_from_slice(&aad);
    sig_msg.push(b'|');
    sig_msg.extend_from_slice(&kem_ct);
    sig_msg.extend_from_slice(&wrapped);
    let sig = hybrid_sign(&sender_priv, CEK_ENVELOPE_SIG_DOMAIN, &sig_msg)?;

    Ok(WrappedCekDto {
        kem_ciphertext_b64: b64_enc(&kem_ct),
        wrapped_cek_b64: b64_enc(&wrapped),
        sender_sig_b64: b64_enc(&sig),
        aad_b64: b64_enc(&aad),
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_wrap_cek_envelope(
    window: tauri::WebviewWindow,
    channel_id: String,
    epoch: u64,
    sender_device_id: String,
    sender_ik_sig_priv_b64: String,
    recipient_device_id: String,
    recipient_dk_kem_pub_b64: String,
    cek_b64: String,
) -> Result<WrappedCekDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        wrap_cek_envelope_core(
            channel_id,
            epoch,
            sender_device_id,
            sender_ik_sig_priv_b64,
            recipient_device_id,
            recipient_dk_kem_pub_b64,
            cek_b64,
        )
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[allow(clippy::too_many_arguments)]
fn unwrap_cek_envelope_core(
    channel_id: String,
    epoch: u64,
    sender_device_id: String,
    sender_ik_sig_pub_b64: String,
    recipient_device_id: String,
    recipient_dk_kem_priv_b64: String,
    kem_ciphertext_b64: String,
    wrapped_cek_b64: String,
    sender_sig_b64: String,
) -> Result<String, String> {
    let aad = build_cek_env_aad(&channel_id, epoch, &sender_device_id, &recipient_device_id)?;
    let kem_ct = b64_dec_capped(&kem_ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
    let wrapped = b64_dec_capped(&wrapped_cek_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = b64_dec_capped(&sender_sig_b64, MAX_PQC_SMALL_BYTES)?;
    let sender_pub = b64_dec_capped(&sender_ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
    if wrapped.len() < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN {
        return Err("wrapped_cek truncated".into());
    }
    let mut sig_msg = Vec::with_capacity(aad.len() + 1 + kem_ct.len() + wrapped.len());
    sig_msg.extend_from_slice(&aad);
    sig_msg.push(b'|');
    sig_msg.extend_from_slice(&kem_ct);
    sig_msg.extend_from_slice(&wrapped);
    if !hybrid_verify(&sender_pub, CEK_ENVELOPE_SIG_DOMAIN, &sig_msg, &sig) {
        return Err("Invalid Hybrid PQ signature on CEK envelope".into());
    }
    let recip_priv = b64_dec_secret(&recipient_dk_kem_priv_b64, MAX_PQC_SMALL_BYTES)?;
    let ss = Zeroizing::new(kem_decapsulate(&recip_priv, &kem_ct)?);
    let cek = Zeroizing::new(aead_decrypt(
        &ss,
        &wrapped[..AES256GCM_NONCE_LEN],
        &wrapped[AES256GCM_NONCE_LEN..],
        &aad,
    )?);
    Ok(b64_enc(&cek))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_unwrap_cek_envelope(
    window: tauri::WebviewWindow,
    channel_id: String,
    epoch: u64,
    sender_device_id: String,
    sender_ik_sig_pub_b64: String,
    recipient_device_id: String,
    recipient_dk_kem_priv_b64: String,
    kem_ciphertext_b64: String,
    wrapped_cek_b64: String,
    sender_sig_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        unwrap_cek_envelope_core(
            channel_id,
            epoch,
            sender_device_id,
            sender_ik_sig_pub_b64,
            recipient_device_id,
            recipient_dk_kem_priv_b64,
            kem_ciphertext_b64,
            wrapped_cek_b64,
            sender_sig_b64,
        )
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn pqc_encrypt_message(
    window: tauri::WebviewWindow,
    cek_b64: String,
    channel_id: String,
    obj_uuid: String,
    author_id: String,
    epoch: u64,
    plaintext_b64: String,
    reply_to_id: Option<String>,
    nonce_b64: Option<String>,
) -> Result<EncryptedMsgDto, String> {
    crate::require_main_window(&window)?;
    let cek = b64_dec_secret(&cek_b64, 64)?;
    let nonce = match nonce_b64 {
        Some(n) => b64_dec_capped(&n, 64)?,
        None => random_bytes_vec(AES256GCM_NONCE_LEN)?,
    };
    let k_obj = Zeroizing::new(derive_obj_key(&cek, &nonce, &obj_uuid)?);
    let aad = build_message_aad(&channel_id, &obj_uuid, &author_id, epoch, reply_to_id.as_deref())?;
    let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
    let ct = aead_encrypt(&k_obj, &nonce, &pt, &aad)?;
    Ok(EncryptedMsgDto { nonce_b64: b64_enc(&nonce), ciphertext_b64: b64_enc(&ct), aad_b64: b64_enc(&aad) })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn pqc_decrypt_message(
    window: tauri::WebviewWindow,
    cek_b64: String,
    channel_id: String,
    obj_uuid: String,
    author_id: String,
    epoch: u64,
    nonce_b64: String,
    ciphertext_b64: String,
    reply_to_id: Option<String>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let cek = b64_dec_secret(&cek_b64, 64)?;
    let nonce = b64_dec_capped(&nonce_b64, 64)?;
    let k_obj = Zeroizing::new(derive_obj_key(&cek, &nonce, &obj_uuid)?);
    let aad = build_message_aad(&channel_id, &obj_uuid, &author_id, epoch, reply_to_id.as_deref())?;
    let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
    let pt = Zeroizing::new(aead_decrypt(&k_obj, &nonce, &ct, &aad)?);
    Ok(b64_enc(&pt))
}

fn sign_message_core(
    ik_sig_priv: &[u8],
    aad: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, String> {
    let mut framed = Vec::with_capacity(aad.len() + 1 + nonce.len() + ct.len());
    framed.extend_from_slice(aad);
    framed.push(b'|');
    framed.extend_from_slice(nonce);
    framed.extend_from_slice(ct);
    hybrid_sign(ik_sig_priv, MSG_SIG_DOMAIN, &framed)
}

fn verify_message_signature_core(
    ik_sig_pub: &[u8],
    aad: &[u8],
    nonce: &[u8],
    ct: &[u8],
    sig: &[u8],
) -> bool {
    let mut framed = Vec::with_capacity(aad.len() + 1 + nonce.len() + ct.len());
    framed.extend_from_slice(aad);
    framed.push(b'|');
    framed.extend_from_slice(nonce);
    framed.extend_from_slice(ct);
    hybrid_verify(ik_sig_pub, MSG_SIG_DOMAIN, &framed, sig)
}

#[tauri::command]
pub fn pqc_sign_message(
    window: tauri::WebviewWindow,
    ik_sig_priv_b64: String,
    aad_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let s = b64_dec_secret(&ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
    let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
    let nonce = b64_dec_capped(&nonce_b64, 64)?;
    let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = sign_message_core(&s, &aad, &nonce, &ct)?;
    Ok(b64_enc(&sig))
}

#[tauri::command]
pub fn pqc_verify_message_signature(
    window: tauri::WebviewWindow,
    ik_sig_pub_b64: String,
    aad_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    sig_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
    let nonce = b64_dec_capped(&nonce_b64, 64)?;
    let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
    let pub_b = b64_dec_capped(&ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = b64_dec_capped(&sig_b64, MAX_PQC_SMALL_BYTES)?;
    Ok(verify_message_signature_core(&pub_b, &aad, &nonce, &ct, &sig))
}

#[tauri::command]
pub fn pqc_derive_mek(
    window: tauri::WebviewWindow,
    cek_b64: String,
    channel_id: String,
    epoch: u64,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let cek = b64_dec_secret(&cek_b64, 64)?;
    let mek = Zeroizing::new(derive_mek(&cek, &channel_id, epoch)?);
    Ok(b64_enc(&mek))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_encrypt_attachment_blob(
    window: tauri::WebviewWindow,
    plaintext_b64: String,
    channel_id: String,
    attachment_id: String,
    is_preview: bool,
    file_key_b64: Option<String>,
    nonce_b64: Option<String>,
    pad: Option<bool>,
    max_plaintext_bytes: Option<usize>,
) -> Result<EncryptedAttachmentDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let fkey = match file_key_b64 {
            Some(k) => b64_dec_secret(&k, 64)?,
            None => Zeroizing::new(random_bytes_vec(AES256GCM_KEY_LEN)?),
        };
        let nonce = match nonce_b64 {
            Some(n) => b64_dec_capped(&n, 64)?,
            None => random_bytes_vec(AES256GCM_NONCE_LEN)?,
        };
        let aad = build_attachment_aad(&channel_id, &attachment_id, is_preview)?;
        let plaintext = b64_dec_secret(&plaintext_b64, MAX_PQC_BLOB_BYTES)?;
        let sha_hex = hex::encode(sha384_bytes(&plaintext));
        let use_pad = pad.unwrap_or(false);
        let to_encrypt = if use_pad {
            Zeroizing::new(pad_attachment_payload(&plaintext, max_plaintext_bytes)?)
        } else {
            plaintext
        };
        let ct = aead_encrypt(&fkey, &nonce, &to_encrypt, &aad)?;
        Ok(EncryptedAttachmentDto {
            file_key_b64: b64_enc(&fkey),
            nonce_b64: b64_enc(&nonce),
            ciphertext_b64: b64_enc(&ct),
            sha384_hex: sha_hex,
            pad_v: if use_pad { CF_PAD_VERSION } else { 0 },
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_decrypt_attachment_blob(
    window: tauri::WebviewWindow,
    ciphertext_b64: String,
    channel_id: String,
    attachment_id: String,
    file_key_b64: String,
    nonce_b64: String,
    is_preview: bool,
    expected_sha384_hex: Option<String>,
    pad_v: Option<u8>,
    max_plaintext_bytes: Option<usize>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let pv = pad_v.unwrap_or(0);
        if pv != 0 && pv != CF_PAD_VERSION {
            return Err(format!("Unsupported attachment pad_v: {pv}"));
        }
        let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_BLOB_BYTES)?;
        let aad = build_attachment_aad(&channel_id, &attachment_id, is_preview)?;
        let fkey = b64_dec_secret(&file_key_b64, 64)?;
        let nonce = b64_dec_capped(&nonce_b64, 64)?;
        let dec = Zeroizing::new(aead_decrypt(&fkey, &nonce, &ct, &aad)?);
        let pt = if pv == CF_PAD_VERSION {
            Zeroizing::new(unpad_attachment_payload(&dec, max_plaintext_bytes)?)
        } else {
            dec
        };
        if let Some(exp) = expected_sha384_hex {
            let got = hex::encode(sha384_bytes(&pt));
            if !bool::from(got.as_bytes().ct_eq(exp.trim().to_lowercase().as_bytes())) {
                return Err("Attachment SHA-384 integrity mismatch".into());
            }
        }
        Ok(b64_enc(&pt))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[allow(clippy::too_many_arguments)]
fn encrypt_p2p_signal_core(
    cek_b64: String,
    dm_id: String,
    transfer_id: String,
    sender_user_id: String,
    epoch: u64,
    plaintext_b64: String,
    sender_ik_sig_priv_b64: String,
    nonce_b64: Option<String>,
) -> Result<EncryptedP2pSignalDto, String> {
    let cek = b64_dec_secret(&cek_b64, 64)?;
    let sig_key = Zeroizing::new(derive_p2p_signal_key(&cek, &dm_id, epoch)?);
    let aad = build_p2p_signal_aad(&dm_id, &transfer_id, &sender_user_id, epoch)?;
    let nonce = match nonce_b64 {
        Some(n) => b64_dec_capped(&n, 64)?,
        None => random_bytes_vec(AES256GCM_NONCE_LEN)?,
    };
    let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
    let ct = aead_encrypt(&sig_key, &nonce, &pt, &aad)?;
    let mut framed = Vec::with_capacity(aad.len() + 1 + nonce.len() + ct.len());
    framed.extend_from_slice(&aad);
    framed.push(b'|');
    framed.extend_from_slice(&nonce);
    framed.extend_from_slice(&ct);
    let sender_priv = b64_dec_secret(&sender_ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = hybrid_sign(&sender_priv, P2P_SIG_DOMAIN, &framed)?;
    Ok(EncryptedP2pSignalDto {
        nonce_b64: b64_enc(&nonce),
        ciphertext_b64: b64_enc(&ct),
        sender_sig_b64: b64_enc(&sig),
        aad_b64: b64_enc(&aad),
    })
}

#[allow(clippy::too_many_arguments)]
fn decrypt_p2p_signal_core(
    cek_b64: String,
    dm_id: String,
    transfer_id: String,
    sender_user_id: String,
    epoch: u64,
    nonce_b64: String,
    ciphertext_b64: String,
    sender_sig_b64: String,
    sender_ik_sig_pub_b64: String,
) -> Result<String, String> {
    let aad = build_p2p_signal_aad(&dm_id, &transfer_id, &sender_user_id, epoch)?;
    let nonce = b64_dec_capped(&nonce_b64, 64)?;
    let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
    let sig = b64_dec_capped(&sender_sig_b64, MAX_PQC_SMALL_BYTES)?;
    let sender_pub = b64_dec_capped(&sender_ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
    let mut framed = Vec::with_capacity(aad.len() + 1 + nonce.len() + ct.len());
    framed.extend_from_slice(&aad);
    framed.push(b'|');
    framed.extend_from_slice(&nonce);
    framed.extend_from_slice(&ct);
    if !hybrid_verify(&sender_pub, P2P_SIG_DOMAIN, &framed, &sig) {
        return Err("Invalid Hybrid PQ signature on P2P signal".into());
    }
    let cek = b64_dec_secret(&cek_b64, 64)?;
    let sig_key = Zeroizing::new(derive_p2p_signal_key(&cek, &dm_id, epoch)?);
    let pt = Zeroizing::new(aead_decrypt(&sig_key, &nonce, &ct, &aad)?);
    Ok(b64_enc(&pt))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn pqc_encrypt_p2p_signal(
    window: tauri::WebviewWindow,
    cek_b64: String,
    dm_id: String,
    transfer_id: String,
    sender_user_id: String,
    epoch: u64,
    plaintext_b64: String,
    sender_ik_sig_priv_b64: String,
    nonce_b64: Option<String>,
) -> Result<EncryptedP2pSignalDto, String> {
    crate::require_main_window(&window)?;
    encrypt_p2p_signal_core(
        cek_b64,
        dm_id,
        transfer_id,
        sender_user_id,
        epoch,
        plaintext_b64,
        sender_ik_sig_priv_b64,
        nonce_b64,
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn pqc_decrypt_p2p_signal(
    window: tauri::WebviewWindow,
    cek_b64: String,
    dm_id: String,
    transfer_id: String,
    sender_user_id: String,
    epoch: u64,
    nonce_b64: String,
    ciphertext_b64: String,
    sender_sig_b64: String,
    sender_ik_sig_pub_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    decrypt_p2p_signal_core(
        cek_b64,
        dm_id,
        transfer_id,
        sender_user_id,
        epoch,
        nonce_b64,
        ciphertext_b64,
        sender_sig_b64,
        sender_ik_sig_pub_b64,
    )
}

#[tauri::command]
pub fn pqc_wrap_vault(
    window: tauri::WebviewWindow,
    key_b64: String,
    plaintext_b64: String,
    aad_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let key = b64_dec_secret(&key_b64, 64)?;
    let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_BLOB_BYTES)?;
    let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
    let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
    let ct = aead_encrypt(&key, &nonce, &pt, &aad)?;
    let mut out = Vec::with_capacity(nonce.len() + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(b64_enc(&out))
}

fn unwrap_vault_bytes(
    key: &[u8],
    blob: &[u8],
    aad: &[u8],
    allow_legacy_empty_aad: bool,
) -> Result<Vec<u8>, String> {
    aead_decrypt(key, &blob[..AES256GCM_NONCE_LEN], &blob[AES256GCM_NONCE_LEN..], aad).or_else(
        |err| {
            if allow_legacy_empty_aad && !aad.is_empty() {
                aead_decrypt(key, &blob[..AES256GCM_NONCE_LEN], &blob[AES256GCM_NONCE_LEN..], &[])
            } else {
                Err(err)
            }
        },
    )
}

#[tauri::command]
pub fn pqc_unwrap_vault(
    window: tauri::WebviewWindow,
    key_b64: String,
    blob_b64: String,
    aad_b64: String,
    allow_legacy_empty_aad: Option<bool>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let blob = b64_dec_capped(&blob_b64, MAX_PQC_BLOB_BYTES)?;
    if blob.len() < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN {
        return Err("Vault blob truncated".into());
    }
    let key = b64_dec_secret(&key_b64, 64)?;
    let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
    let res = Zeroizing::new(unwrap_vault_bytes(
        &key,
        &blob,
        &aad,
        allow_legacy_empty_aad.unwrap_or(false),
    )?);
    Ok(b64_enc(&res))
}

#[tauri::command]
pub fn pqc_encrypt_device_label(
    window: tauri::WebviewWindow,
    key_b64: String,
    device_id: String,
    label: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let key = b64_dec_secret(&key_b64, 64)?;
    let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
    let aad = build_device_label_aad(&device_id)?;
    let ct = aead_encrypt(&key, &nonce, label.as_bytes(), &aad)?;
    let mut out = Vec::with_capacity(nonce.len() + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(b64_enc(&out))
}

fn decrypt_device_label_bytes(
    key: &[u8],
    device_id: &str,
    blob: &[u8],
    allow_legacy_empty_aad: bool,
) -> Result<String, String> {
    let aad = build_device_label_aad(device_id)?;
    let plain = Zeroizing::new(
        aead_decrypt(key, &blob[..AES256GCM_NONCE_LEN], &blob[AES256GCM_NONCE_LEN..], &aad)
            .or_else(|err| {
                if allow_legacy_empty_aad {
                    aead_decrypt(key, &blob[..AES256GCM_NONCE_LEN], &blob[AES256GCM_NONCE_LEN..], &[])
                } else {
                    Err(err)
                }
            })?,
    );
    String::from_utf8(plain.to_vec()).map_err(|e| format!("Invalid UTF-8 label: {e}"))
}

#[tauri::command]
pub fn pqc_decrypt_device_label(
    window: tauri::WebviewWindow,
    key_b64: String,
    device_id: String,
    blob_b64: String,
    allow_legacy_empty_aad: Option<bool>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let blob = b64_dec_capped(&blob_b64, MAX_PQC_SMALL_BYTES)?;
    if blob.len() < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN {
        return Err("Device label blob truncated".into());
    }
    let key = b64_dec_secret(&key_b64, 64)?;
    decrypt_device_label_bytes(&key, &device_id, &blob, allow_legacy_empty_aad.unwrap_or(false))
}

#[tauri::command]
pub async fn pqc_encode_p2p_chunk(
    window: tauri::WebviewWindow,
    transfer_id: String,
    file_key_b64: String,
    chunk_index: u64,
    plaintext_b64: String,
    is_final: bool,
    nonce_b64: Option<String>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let n_vec = match nonce_b64 {
            Some(n) => Some(b64_dec_capped(&n, 64)?),
            None => None,
        };
        let fkey = b64_dec_secret(&file_key_b64, 64)?;
        let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
        let frame = encode_p2p_chunk(&transfer_id, &fkey, chunk_index, &pt, is_final, n_vec.as_deref())?;
        Ok(b64_enc(&frame))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_decode_p2p_chunk(
    window: tauri::WebviewWindow,
    transfer_id: String,
    file_key_b64: String,
    expected_chunk_index: u64,
    frame_b64: String,
) -> Result<DecodedChunkDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let fkey = b64_dec_secret(&file_key_b64, 64)?;
        let frame = b64_dec_capped(&frame_b64, MAX_PQC_SMALL_BYTES)?;
        let (pt, is_final) = decode_p2p_chunk(&transfer_id, &fkey, expected_chunk_index, &frame)?;
        let pt = Zeroizing::new(pt);
        Ok(DecodedChunkDto { plaintext_b64: b64_enc(&pt), is_final })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

// ---------------------------------------------------------------------------
// Phase 15: Immortal Communities, Migration Certs, Quorum Updates & Rep Log
// ---------------------------------------------------------------------------

pub const COMMUNITY_ROOT_DOMAIN: &[u8] = b"campfire-community-root-v1|";
pub const COMMUNITY_MIGRATION_SIG_DOMAIN: &[u8] = b"campfire-community-migration-v1|";
pub const COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN: &[u8] = b"campfire-community-quorum-update-v1|";
pub const REPLICATION_LOG_SIG_DOMAIN: &[u8] = b"campfire-replication-log-v1|";
pub const REPLICATION_LOG_GENESIS_PREV_HASH: &str =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_COMMUNITY_STEWARDS: usize = 16;
pub const MAX_MIGRATION_REASON_LEN: usize = 256;
pub const MAX_STEWARD_LABEL_LEN: usize = 120;
pub const ALLOWED_REPLICATION_ENTRY_TYPES: &[&str] = &[
    "blob_manifest",
    "cek_envelope",
    "channel_state",
    "identity_key",
    "message_ciphertext",
    "message_tombstone",
    "poll_ciphertext",
    "trace_ciphertext",
];
pub const MAX_BATCH_VERIFY_ITEMS: usize = 256;

const MIGRATION_CERT_PAYLOAD_KEYS: &[&str] = &[
    "community_id",
    "issued_at",
    "monotonic_seq",
    "new_api_base_url",
    "new_domain",
    "new_server_sig_fp",
    "new_server_sig_pub",
    "old_domain",
    "reason",
    "threshold",
];
const QUORUM_UPDATE_PAYLOAD_KEYS: &[&str] = &[
    "community_id",
    "issued_at",
    "new_stewards",
    "new_threshold",
    "quorum_seq",
];

fn is_hex_sha384(s: &str, lowercase_only: bool) -> bool {
    s.len() == 96
        && s.bytes().all(|b| {
            b.is_ascii_digit()
                || (b'a'..=b'f').contains(&b)
                || (!lowercase_only && (b'A'..=b'F').contains(&b))
        })
}

fn sha384_hex(data: &[u8]) -> String {
    hex::encode(sha384_bytes(data))
}

/// Serialize a JSON value to compact UTF-8 JSON with keys sorted by Unicode code point.
/// Matches Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical_json_utf8(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_canonical_json(value, &mut out)?;
    Ok(out.into_bytes())
}

fn write_canonical_json(value: &serde_json::Value, out: &mut String) -> Result<(), String> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            let s = serde_json::to_string(n).map_err(|e| format!("Canonical JSON number error: {e}"))?;
            out.push_str(&s);
        }
        serde_json::Value::String(s) => {
            let esc = serde_json::to_string(s).map_err(|e| format!("Canonical JSON string error: {e}"))?;
            out.push_str(&esc);
        }
        serde_json::Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let esc_k =
                    serde_json::to_string(k.as_str()).map_err(|e| format!("Canonical JSON key error: {e}"))?;
                out.push_str(&esc_k);
                out.push(':');
                write_canonical_json(&map[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn has_exact_obj_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    expected: &[&str],
) -> bool {
    obj.len() == expected.len() && expected.iter().all(|k| obj.contains_key(*k))
}

fn validate_migration_domain(value: &serde_json::Value, field: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{field} must be a string"))?;
    if s.is_empty()
        || s.len() > 253
        || s != s.to_ascii_lowercase()
        || s.starts_with('.')
        || s.ends_with('.')
        || s.contains("..")
        || s.bytes().any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
    {
        return Err(format!("Invalid lowercase domain for {field}: {s}"));
    }
    Ok(s.to_string())
}

fn validate_migration_api_base_url(
    value: &serde_json::Value,
    allow_loopback_http: bool,
) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| "new_api_base_url must be a string".to_string())?;
    if s.is_empty() || s != s.trim() || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("new_api_base_url must not contain whitespace or control chars".into());
    }
    if s.contains('?') || s.contains('#') {
        return Err("new_api_base_url must not contain query or fragment".into());
    }
    let parsed = url::Url::parse(s).map_err(|e| format!("Invalid new_api_base_url: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || s.contains('@') {
        return Err("new_api_base_url must not contain userinfo".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "new_api_base_url missing host".to_string())?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match parsed.scheme() {
        "https" => Ok(s.to_string()),
        "http" if allow_loopback_http && matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]") => {
            Ok(s.to_string())
        }
        other => Err(format!("new_api_base_url scheme '{other}' is not allowed for host '{host}'")),
    }
}

fn validate_issued_at_p15(value: &serde_json::Value) -> Result<(), String> {
    if let Some(n) = value.as_i64() {
        if n <= 0 {
            return Err("issued_at must be a positive integer".into());
        }
        return Ok(());
    }
    if let Some(s) = value.as_str() {
        if s.is_empty() || s != s.trim() || s.chars().any(|c| c.is_control()) {
            return Err("issued_at ISO-8601 string is invalid".into());
        }
        return Ok(());
    }
    Err("issued_at must be a positive integer or UTC ISO-8601 string".into())
}

fn decode_steward_pubkey_map(
    stewards: &serde_json::Value,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    use std::collections::BTreeMap;
    let mut out = BTreeMap::new();
    match stewards {
        serde_json::Value::Array(arr) => {
            for item in arr {
                let (pub_bytes, claimed_fp) = match item {
                    serde_json::Value::String(b64) => (b64_dec_capped(b64, MAX_PQC_SMALL_BYTES)?, None),
                    serde_json::Value::Object(obj) => {
                        let pub_b64 = obj
                            .get("steward_sig_pub")
                            .or_else(|| obj.get("steward_sig_pub_b64"))
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| "Steward object missing steward_sig_pub".to_string())?;
                        let pb = b64_dec_capped(pub_b64, MAX_PQC_SMALL_BYTES)?;
                        let fp_opt = obj.get("steward_sig_fp").and_then(|v| v.as_str());
                        (pb, fp_opt)
                    }
                    _ => return Err("Active steward entry must be base64 string or object".into()),
                };
                if pub_bytes.len() != HYBRID_SIG_PUB_LEN {
                    return Err(format!(
                        "Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {}",
                        pub_bytes.len()
                    ));
                }
                let actual_fp = sha384_hex(&pub_bytes);
                if let Some(fp) = claimed_fp {
                    if !is_hex_sha384(fp, false) {
                        return Err(format!("Invalid steward_sig_fp: {fp}"));
                    }
                    if fp.to_ascii_lowercase() != actual_fp {
                        return Err("steward_sig_fp does not match steward_sig_pub".into());
                    }
                }
                if out.insert(actual_fp.clone(), pub_bytes).is_some() {
                    return Err(format!("Duplicate steward fingerprint: {actual_fp}"));
                }
            }
        }
        serde_json::Value::Object(map) => {
            for (raw_fp, raw_pub) in map {
                if !is_hex_sha384(raw_fp, false) {
                    return Err(format!("Invalid steward fingerprint key: {raw_fp}"));
                }
                let fp = raw_fp.to_ascii_lowercase();
                let pub_b64 = raw_pub
                    .as_str()
                    .ok_or_else(|| "Steward map value must be base64 string".to_string())?;
                let pub_bytes = b64_dec_capped(pub_b64, MAX_PQC_SMALL_BYTES)?;
                if pub_bytes.len() != HYBRID_SIG_PUB_LEN {
                    return Err(format!(
                        "Steward public key must be {HYBRID_SIG_PUB_LEN} bytes, got {}",
                        pub_bytes.len()
                    ));
                }
                let actual_fp = sha384_hex(&pub_bytes);
                if actual_fp != fp {
                    return Err(format!("Steward fingerprint mismatch for {fp}"));
                }
                if out.insert(fp.clone(), pub_bytes).is_some() {
                    return Err(format!("Duplicate steward fingerprint: {fp}"));
                }
            }
        }
        _ => return Err("active_stewards must be an array or object".into()),
    }
    Ok(out)
}

/// Compute the deterministic lowercase 96-hex SHA-384 `community_id` for a Steward quorum.
pub fn compute_community_id(threshold: usize, steward_fps: &[String]) -> Result<String, String> {
    let count = steward_fps.len();
    if threshold < 1 || threshold > count || count > MAX_COMMUNITY_STEWARDS {
        return Err(format!(
            "Must satisfy 1 <= threshold <= len(stewards) <= {MAX_COMMUNITY_STEWARDS}, got threshold={threshold}, count={count}"
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for fp in steward_fps {
        if !is_hex_sha384(fp, false) {
            return Err(format!("Invalid steward fingerprint: {fp}"));
        }
        let norm = fp.to_ascii_lowercase();
        if !seen.insert(norm.clone()) {
            return Err(format!("Duplicate steward fingerprint: {norm}"));
        }
    }
    let sorted: Vec<serde_json::Value> = seen.into_iter().map(serde_json::Value::String).collect();
    let payload = serde_json::json!({
        "steward_fingerprints": sorted,
        "threshold": threshold,
    });
    let canon = canonical_json_utf8(&payload)?;
    let mut msg = Vec::with_capacity(COMMUNITY_ROOT_DOMAIN.len() + canon.len());
    msg.extend_from_slice(COMMUNITY_ROOT_DOMAIN);
    msg.extend_from_slice(&canon);
    Ok(sha384_hex(&msg))
}

fn verify_quorum_sigs(
    domain_prefix: &[u8],
    message: &[u8],
    quorum_sigs: &serde_json::Value,
    steward_map: &std::collections::BTreeMap<String, Vec<u8>>,
    required_threshold: usize,
    label: &str,
) -> Result<Vec<String>, String> {
    let arr = quorum_sigs
        .as_array()
        .ok_or_else(|| format!("{label} quorum_sigs must be an array"))?;
    if arr.is_empty() {
        return Err(format!("{label} quorum_sigs must be non-empty"));
    }
    if arr.len() > MAX_COMMUNITY_STEWARDS {
        return Err(format!("{label} quorum_sigs exceeds max stewards ({MAX_COMMUNITY_STEWARDS})"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for item in arr {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("{label} quorum_sigs entries must be objects"))?;
        if !has_exact_obj_keys(obj, &["steward_fp", "signature"]) {
            return Err(format!(
                "{label} quorum_sigs entry must have exact keys steward_fp and signature"
            ));
        }
        let fp = obj["steward_fp"]
            .as_str()
            .ok_or_else(|| format!("{label} steward_fp must be a string"))?;
        if !is_hex_sha384(fp, true) {
            return Err(format!("{label} invalid steward_fp: {fp}"));
        }
        if !seen.insert(fp.to_string()) {
            return Err(format!("{label} duplicate steward_fp in quorum_sigs: {fp}"));
        }
        let pub_bytes = steward_map
            .get(fp)
            .ok_or_else(|| format!("{label} unknown steward_fp in quorum_sigs: {fp}"))?;
        let sig_b64 = obj["signature"]
            .as_str()
            .ok_or_else(|| format!("{label} signature must be a string"))?;
        if sig_b64.trim().is_empty() {
            return Err(format!("{label} missing signature for steward {fp}"));
        }
        let sig_bytes = b64_dec_capped(sig_b64, MAX_PQC_SMALL_BYTES)
            .map_err(|_| format!("{label} invalid base64 signature for steward {fp}"))?;
        if sig_bytes.len() != HYBRID_SIG_LEN {
            return Err(format!(
                "{label} signature for {fp} must be {HYBRID_SIG_LEN} bytes, got {}",
                sig_bytes.len()
            ));
        }
        if !hybrid_verify(pub_bytes, domain_prefix, message, &sig_bytes) {
            return Err(format!(
                "{label} invalid Hybrid Ed25519+ML-DSA-65 signature from steward {fp}"
            ));
        }
    }
    if seen.len() < required_threshold {
        return Err(format!(
            "{label} insufficient quorum signatures: got {}, need {required_threshold}",
            seen.len()
        ));
    }
    Ok(seen.into_iter().collect())
}

#[derive(Deserialize, Default)]
pub struct VerifyMigrationCertOptionsDto {
    pub expected_community_id: Option<String>,
    pub expected_old_domain: Option<String>,
    pub expected_threshold: Option<u64>,
    pub prev_seq: Option<u64>,
    #[serde(default)]
    pub allow_loopback_http: bool,
}

/// Verify a Phase 15 `DomainMigrationCertificate` against the active steward set.
pub fn verify_migration_cert(
    cert: &serde_json::Value,
    active_stewards: &serde_json::Value,
    opts: &VerifyMigrationCertOptionsDto,
) -> Result<serde_json::Value, String> {
    let rec = cert
        .as_object()
        .ok_or_else(|| "Migration certificate must be an object".to_string())?;
    let mut full_keys: Vec<&str> = MIGRATION_CERT_PAYLOAD_KEYS.to_vec();
    full_keys.push("quorum_sigs");
    if !has_exact_obj_keys(rec, &full_keys) {
        return Err("Invalid migration cert keys".into());
    }
    let steward_map = decode_steward_pubkey_map(active_stewards)?;
    let threshold_u64 = rec["threshold"]
        .as_u64()
        .ok_or_else(|| "threshold must be a positive integer".to_string())?;
    let threshold = usize::try_from(threshold_u64).map_err(|_| "threshold overflow".to_string())?;
    if let Some(exp_t) = opts.expected_threshold {
        if threshold_u64 != exp_t {
            return Err(format!(
                "Migration cert threshold mismatch: got {threshold_u64}, expected {exp_t}"
            ));
        }
    }
    let active_fps: Vec<String> = steward_map.keys().cloned().collect();
    let computed_cid = compute_community_id(threshold, &active_fps)?;
    let cid = rec["community_id"]
        .as_str()
        .ok_or_else(|| "community_id must be a string".to_string())?;
    if !is_hex_sha384(cid, true) || cid != computed_cid {
        return Err(format!(
            "Migration cert community_id mismatch: got {cid}, expected {computed_cid}"
        ));
    }
    if let Some(exp_cid) = &opts.expected_community_id {
        if cid != exp_cid.to_ascii_lowercase() {
            return Err("Migration cert community_id does not match expected root".into());
        }
    }
    let old_dom = validate_migration_domain(&rec["old_domain"], "old_domain")?;
    let new_dom = validate_migration_domain(&rec["new_domain"], "new_domain")?;
    if let Some(exp_old) = &opts.expected_old_domain {
        if old_dom != exp_old.to_ascii_lowercase() {
            return Err(format!(
                "Migration cert old_domain mismatch: got {old_dom}, expected {}",
                exp_old.to_ascii_lowercase()
            ));
        }
    }
    let _api_url = validate_migration_api_base_url(&rec["new_api_base_url"], opts.allow_loopback_http)?;
    let new_pub_b64 = rec["new_server_sig_pub"]
        .as_str()
        .ok_or_else(|| "new_server_sig_pub must be a string".to_string())?;
    let new_pub = b64_dec_capped(new_pub_b64, MAX_PQC_SMALL_BYTES)?;
    if new_pub.len() != HYBRID_SIG_PUB_LEN {
        return Err(format!(
            "new_server_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {}",
            new_pub.len()
        ));
    }
    let new_fp = rec["new_server_sig_fp"]
        .as_str()
        .ok_or_else(|| "new_server_sig_fp must be a string".to_string())?;
    let computed_new_fp = sha384_hex(&new_pub);
    if !is_hex_sha384(new_fp, true) || new_fp != computed_new_fp {
        return Err("new_server_sig_fp does not match new_server_sig_pub".into());
    }
    let monotonic_seq = rec["monotonic_seq"]
        .as_u64()
        .ok_or_else(|| "monotonic_seq must be an integer >= 1".to_string())?;
    if monotonic_seq < 1 {
        return Err("monotonic_seq must be an integer >= 1".into());
    }
    if let Some(prev) = opts.prev_seq {
        if monotonic_seq <= prev {
            return Err(format!(
                "Migration cert monotonic_seq must be > {prev}, got {monotonic_seq}"
            ));
        }
    }
    validate_issued_at_p15(&rec["issued_at"])?;
    let reason = rec["reason"]
        .as_str()
        .ok_or_else(|| "reason must be a string".to_string())?;
    if reason.chars().count() > MAX_MIGRATION_REASON_LEN {
        return Err(format!("reason exceeds {MAX_MIGRATION_REASON_LEN} chars"));
    }

    let mut payload_map = serde_json::Map::new();
    for k in MIGRATION_CERT_PAYLOAD_KEYS {
        payload_map.insert((*k).to_string(), rec[*k].clone());
    }
    let canon = canonical_json_utf8(&serde_json::Value::Object(payload_map.clone()))?;
    let valid_signers = verify_quorum_sigs(
        COMMUNITY_MIGRATION_SIG_DOMAIN,
        &canon,
        &rec["quorum_sigs"],
        &steward_map,
        threshold,
        "Migration cert",
    )?;
    payload_map.insert("valid".to_string(), serde_json::Value::Bool(true));
    payload_map.insert(
        "valid_signers".to_string(),
        serde_json::Value::Array(valid_signers.into_iter().map(serde_json::Value::String).collect()),
    );
    let _ = new_dom;
    Ok(serde_json::Value::Object(payload_map))
}

/// Verify a Phase 15 `QuorumUpdateEnvelope` against the current steward set and threshold.
pub fn verify_quorum_update(
    update: &serde_json::Value,
    current_stewards: &serde_json::Value,
    old_threshold: usize,
    prev_quorum_seq: Option<u64>,
    expected_community_id: Option<&str>,
) -> Result<serde_json::Value, String> {
    let rec = update
        .as_object()
        .ok_or_else(|| "Quorum update must be an object".to_string())?;
    let mut full_keys: Vec<&str> = QUORUM_UPDATE_PAYLOAD_KEYS.to_vec();
    full_keys.push("quorum_sigs");
    if !has_exact_obj_keys(rec, &full_keys) {
        return Err("Invalid quorum update keys".into());
    }
    let steward_map = decode_steward_pubkey_map(current_stewards)?;
    let active_fps: Vec<String> = steward_map.keys().cloned().collect();
    let computed_cid = compute_community_id(old_threshold, &active_fps)?;
    let cid = rec["community_id"]
        .as_str()
        .ok_or_else(|| "community_id must be a string".to_string())?;
    if !is_hex_sha384(cid, true) || cid != computed_cid {
        return Err("Quorum update community_id mismatch".into());
    }
    if let Some(exp_cid) = expected_community_id {
        if cid != exp_cid.to_ascii_lowercase() {
            return Err("Quorum update community_id does not match expected root".into());
        }
    }
    let q_seq = rec["quorum_seq"]
        .as_u64()
        .ok_or_else(|| "quorum_seq must be an integer >= 1".to_string())?;
    if q_seq < 1 {
        return Err("quorum_seq must be an integer >= 1".into());
    }
    if let Some(prev) = prev_quorum_seq {
        if q_seq <= prev {
            return Err(format!("quorum_seq must be > {prev}, got {q_seq}"));
        }
    }
    validate_issued_at_p15(&rec["issued_at"])?;
    let new_stewards = rec["new_stewards"]
        .as_array()
        .ok_or_else(|| "new_stewards must be an array".to_string())?;
    let new_threshold_u64 = rec["new_threshold"]
        .as_u64()
        .ok_or_else(|| "new_threshold must be a positive integer".to_string())?;
    let new_threshold = usize::try_from(new_threshold_u64)
        .map_err(|_| "new_threshold exceeds platform usize bounds".to_string())?;
    if new_threshold < 1 || new_threshold > new_stewards.len() || new_stewards.len() > MAX_COMMUNITY_STEWARDS {
        return Err("Invalid new_threshold / new_stewards count".into());
    }
    let mut prev_fp: Option<&str> = None;
    let mut seen = std::collections::BTreeSet::new();
    for item in new_stewards {
        let obj = item
            .as_object()
            .ok_or_else(|| "Each new_stewards entry must be an object".to_string())?;
        if !has_exact_obj_keys(obj, &["label", "steward_sig_fp", "steward_sig_pub"]) {
            return Err(
                "Each new_stewards entry must have exact keys label, steward_sig_fp, steward_sig_pub".into(),
            );
        }
        let label = obj["label"]
            .as_str()
            .ok_or_else(|| "steward label must be a string".to_string())?;
        if label.chars().count() > MAX_STEWARD_LABEL_LEN {
            return Err("steward label exceeds maximum length".into());
        }
        let fp = obj["steward_sig_fp"]
            .as_str()
            .ok_or_else(|| "steward_sig_fp must be a string".to_string())?;
        if !is_hex_sha384(fp, true) {
            return Err("new_stewards steward_sig_fp must be lowercase 96-hex".into());
        }
        if let Some(p) = prev_fp {
            if fp < p {
                return Err("new_stewards must be sorted ascending by steward_sig_fp".into());
            }
        }
        prev_fp = Some(fp);
        if !seen.insert(fp.to_string()) {
            return Err(format!("Duplicate steward_sig_fp in new_stewards: {fp}"));
        }
        let pub_b64 = obj["steward_sig_pub"]
            .as_str()
            .ok_or_else(|| "steward_sig_pub must be a string".to_string())?;
        let pb = b64_dec_capped(pub_b64, MAX_PQC_SMALL_BYTES)?;
        if pb.len() != HYBRID_SIG_PUB_LEN || sha384_hex(&pb) != fp {
            return Err("new_stewards steward_sig_fp does not match steward_sig_pub".into());
        }
    }

    let mut payload_map = serde_json::Map::new();
    for k in QUORUM_UPDATE_PAYLOAD_KEYS {
        payload_map.insert((*k).to_string(), rec[*k].clone());
    }
    let canon = canonical_json_utf8(&serde_json::Value::Object(payload_map.clone()))?;
    let valid_signers = verify_quorum_sigs(
        COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
        &canon,
        &rec["quorum_sigs"],
        &steward_map,
        old_threshold,
        "Quorum update",
    )?;
    payload_map.insert("valid".to_string(), serde_json::Value::Bool(true));
    payload_map.insert(
        "valid_signers".to_string(),
        serde_json::Value::Array(valid_signers.into_iter().map(serde_json::Value::String).collect()),
    );
    Ok(serde_json::Value::Object(payload_map))
}

/// Compute the SHA-384 hex entry hash for a Phase 15 replication log entry.
pub fn compute_replication_entry_hash(
    prev_entry_hash: &str,
    seq: u64,
    entry_type: &str,
    entity_id: &str,
    payload_json: &serde_json::Value,
) -> Result<String, String> {
    if !is_hex_sha384(prev_entry_hash, true) {
        return Err("prev_entry_hash must be lowercase 96-hex SHA-384".into());
    }
    if seq < 1 {
        return Err("seq must be >= 1".into());
    }
    if !ALLOWED_REPLICATION_ENTRY_TYPES.contains(&entry_type) {
        return Err(format!("Unsupported replication entry_type: {entry_type}"));
    }
    if entity_id.is_empty() || entity_id.contains('|') {
        return Err("Invalid entity_id".into());
    }
    let prefix = format!("{prev_entry_hash}|{seq}|{entry_type}|{entity_id}|");
    let canon = canonical_json_utf8(payload_json)?;
    let mut buf = Vec::with_capacity(prefix.len() + canon.len());
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(&canon);
    Ok(sha384_hex(&buf))
}

/// Verify a contiguous SHA-384 hash-chained, Hybrid-PQ-signed replication log.
pub fn verify_replication_log_chain(
    entries: &[serde_json::Value],
    server_sig_pub: &[u8],
    expected_prev_hash: Option<&str>,
    expected_start_seq: Option<u64>,
) -> Result<(usize, Option<u64>, String), String> {
    let mut prev_hash = expected_prev_hash
        .unwrap_or(REPLICATION_LOG_GENESIS_PREV_HASH)
        .to_string();
    if !is_hex_sha384(&prev_hash, true) {
        return Err("expected_prev_hash must be lowercase 96-hex SHA-384".into());
    }
    if server_sig_pub.len() != HYBRID_SIG_PUB_LEN {
        return Err(format!("server_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes"));
    }
    if entries.is_empty() {
        return Ok((0, None, prev_hash));
    }
    let mut expected_seq = expected_start_seq.or_else(|| {
        if prev_hash == REPLICATION_LOG_GENESIS_PREV_HASH {
            Some(1)
        } else {
            None
        }
    });
    let mut last_seq = 0u64;
    for (idx, entry) in entries.iter().enumerate() {
        let obj = entry
            .as_object()
            .ok_or_else(|| format!("Replication entry at index {idx} must be an object"))?;
        let seq = obj
            .get("seq")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("Replication entry {idx} has invalid seq"))?;
        if seq < 1 {
            return Err(format!("Replication entry {idx} seq must be >= 1"));
        }
        if let Some(exp) = expected_seq {
            if seq != exp {
                return Err(format!("Replication entry {idx} seq discontinuity: got {seq}, expected {exp}"));
            }
        }
        let entry_prev = obj
            .get("prev_entry_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("Replication entry seq={seq} missing prev_entry_hash"))?;
        if entry_prev != prev_hash {
            return Err(format!("Replication entry seq={seq} prev_entry_hash mismatch"));
        }
        let entry_type = obj
            .get("entry_type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("Replication entry seq={seq} missing entry_type"))?;
        let entity_id = obj
            .get("entity_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("Replication entry seq={seq} missing entity_id"))?;
        let payload_json = obj
            .get("payload_json")
            .ok_or_else(|| format!("Replication entry seq={seq} missing payload_json"))?;
        let recomputed = compute_replication_entry_hash(entry_prev, seq, entry_type, entity_id, payload_json)?;
        let entry_hash = obj
            .get("entry_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("Replication entry seq={seq} missing entry_hash"))?;
        if entry_hash != recomputed {
            return Err(format!("Replication entry seq={seq} entry_hash mismatch"));
        }
        let sig_b64 = obj
            .get("server_sig")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("Replication entry seq={seq} missing server_sig"))?;
        let sig_bytes = b64_dec_capped(sig_b64, MAX_PQC_SMALL_BYTES)?;
        if sig_bytes.len() != HYBRID_SIG_LEN {
            return Err(format!("Replication entry seq={seq} server_sig must be {HYBRID_SIG_LEN} bytes"));
        }
        if !hybrid_verify(server_sig_pub, REPLICATION_LOG_SIG_DOMAIN, entry_hash.as_bytes(), &sig_bytes) {
            return Err(format!("Replication entry seq={seq} failed Hybrid PQ signature check"));
        }
        prev_hash = entry_hash.to_string();
        expected_seq = Some(
            seq.checked_add(1)
                .ok_or_else(|| format!("Replication entry seq={seq} overflows u64"))?,
        );
        last_seq = seq;
    }
    Ok((entries.len(), Some(last_seq), prev_hash))
}

#[tauri::command]
pub fn pqc_verify_migration_cert(
    window: tauri::WebviewWindow,
    cert_json: String,
    active_stewards_json: String,
    options: Option<VerifyMigrationCertOptionsDto>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let cert: serde_json::Value =
        serde_json::from_str(&cert_json).map_err(|e| format!("Invalid cert JSON: {e}"))?;
    let stewards: serde_json::Value = serde_json::from_str(&active_stewards_json)
        .map_err(|e| format!("Invalid active_stewards JSON: {e}"))?;
    let opts = options.unwrap_or_default();
    let verified = verify_migration_cert(&cert, &stewards, &opts)?;
    serde_json::to_string(&verified).map_err(|e| format!("Serialization error: {e}"))
}

#[derive(Deserialize, Clone)]
pub struct BatchVerifyItemDto {
    pub pub_b64: String,
    pub aad_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub sig_b64: String,
}

/// Verify up to `MAX_BATCH_VERIFY_ITEMS` Hybrid Ed25519+ML-DSA-65 message signatures in parallel.
pub fn batch_verify_messages_core(items: &[BatchVerifyItemDto]) -> Result<Vec<bool>, String> {
    if items.len() > MAX_BATCH_VERIFY_ITEMS {
        return Err(format!(
            "Batch verify exceeds limit of {MAX_BATCH_VERIFY_ITEMS} items (got {})",
            items.len()
        ));
    }
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8)
        .min(items.len());
    let chunk_size = (items.len() + threads - 1) / threads;
    let mut results = vec![false; items.len()];
    std::thread::scope(|scope| {
        for (item_chunk, res_chunk) in items.chunks(chunk_size).zip(results.chunks_mut(chunk_size)) {
            scope.spawn(move || {
                for (item, out) in item_chunk.iter().zip(res_chunk.iter_mut()) {
                    let ok = (|| -> Result<bool, String> {
                        let aad = b64_dec_capped(&item.aad_b64, MAX_PQC_SMALL_BYTES)?;
                        let nonce = b64_dec_capped(&item.nonce_b64, 64)?;
                        let ct = b64_dec_capped(&item.ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
                        let pub_b = b64_dec_capped(&item.pub_b64, MAX_PQC_SMALL_BYTES)?;
                        let sig = b64_dec_capped(&item.sig_b64, MAX_PQC_SMALL_BYTES)?;
                        Ok(verify_message_signature_core(&pub_b, &aad, &nonce, &ct, &sig))
                    })();
                    *out = ok.unwrap_or(false);
                }
            });
        }
    });
    Ok(results)
}

#[tauri::command]
pub async fn pqc_batch_verify_messages(
    window: tauri::WebviewWindow,
    items: Vec<BatchVerifyItemDto>,
) -> Result<Vec<bool>, String> {
    crate::require_main_window(&window)?;
    if items.len() > MAX_BATCH_VERIFY_ITEMS {
        return Err(format!(
            "Batch verify exceeds limit of {MAX_BATCH_VERIFY_ITEMS} items (got {})",
            items.len()
        ));
    }
    tokio::task::spawn_blocking(move || batch_verify_messages_core(&items))
        .await
        .map_err(|e| format!("Batch verify task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn verifies_pqc_v1_vectors_byte_for_byte() {
        let raw = include_str!("../../../vectors/pqc_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse pqc_v1_vectors.json");

        // Hybrid KEM decapsulation matches exact shared secret
        let hkem = &v["hybrid_kem"];
        let dk_priv = hex::decode(hkem["dk_kem_priv_hex"].as_str().unwrap()).unwrap();
        let dk_pub = hex::decode(hkem["dk_kem_pub_hex"].as_str().unwrap()).unwrap();
        let kem_ct = hex::decode(hkem["kem_ciphertext_hex"].as_str().unwrap()).unwrap();
        let expected_ss = hex::decode(hkem["shared_secret_hex"].as_str().unwrap()).unwrap();
        assert_eq!(kem_public_from_private(&dk_priv).unwrap(), dk_pub);
        assert_eq!(kem_decapsulate(&dk_priv, &kem_ct).unwrap(), expected_ss);

        // Fresh KEM roundtrip
        let (fpub, fpriv) = kem_keygen().unwrap();
        let (fct, fss1) = kem_encapsulate(&fpub).unwrap();
        let fss2 = kem_decapsulate(&fpriv, &fct).unwrap();
        assert_eq!(fss1, fss2);

        // Hybrid signature verify & fresh roundtrip
        let hsig = &v["hybrid_sig"];
        let ik_pub = hex::decode(hsig["ik_sig_pub_hex"].as_str().unwrap()).unwrap();
        let ik_priv = hex::decode(hsig["ik_sig_priv_hex"].as_str().unwrap()).unwrap();
        let dom = hsig["domain_prefix_utf8"].as_str().unwrap().as_bytes();
        let msg = hex::decode(hsig["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(hsig["signature_hex"].as_str().unwrap()).unwrap();
        let fp = hsig["fingerprint_sha384_hex"].as_str().unwrap();
        assert_eq!(hex::encode(sha384_bytes(&ik_pub)), fp);
        assert_eq!(sig_public_from_private(&ik_priv).unwrap(), ik_pub);
        assert!(hybrid_verify(&ik_pub, dom, &msg, &sig));
        let fresh_sig = hybrid_sign(&ik_priv, dom, &msg).unwrap();
        assert!(hybrid_verify(&ik_pub, dom, &msg, &fresh_sig));

        // AEAD root + reply messages
        let aead = &v["aead_message"];
        let cek = hex::decode(aead["cek_hex"].as_str().unwrap()).unwrap();
        for case_name in ["root_message", "reply_message"] {
            let c = &aead[case_name];
            let ch = c["channel_id"].as_str().unwrap();
            let obj = c["obj_uuid"].as_str().unwrap();
            let auth = c["author_id"].as_str().unwrap();
            let epoch = c["epoch"].as_u64().unwrap();
            let rep = c["reply_to_id"].as_str();
            let nonce = hex::decode(c["nonce_hex"].as_str().unwrap()).unwrap();
            let expected_k = hex::decode(c["k_obj_hex"].as_str().unwrap()).unwrap();
            let expected_aad = hex::decode(c["aad_hex"].as_str().unwrap()).unwrap();
            let pt = hex::decode(c["plaintext_hex"].as_str().unwrap()).unwrap();
            let expected_ct = hex::decode(c["ciphertext_with_tag_hex"].as_str().unwrap()).unwrap();
            assert_eq!(derive_obj_key(&cek, &nonce, obj).unwrap(), expected_k);
            assert_eq!(build_message_aad(ch, obj, auth, epoch, rep).unwrap(), expected_aad);
            assert_eq!(aead_encrypt(&expected_k, &nonce, &pt, &expected_aad).unwrap(), expected_ct);
            assert_eq!(aead_decrypt(&expected_k, &nonce, &expected_ct, &expected_aad).unwrap(), pt);
        }

        // MEK derivation
        let mek = &v["mek"];
        let mek_cek = hex::decode(mek["cek_hex"].as_str().unwrap()).unwrap();
        let mek_ch = mek["channel_id"].as_str().unwrap();
        for case in mek["cases"].as_array().unwrap() {
            let ep = case["epoch"].as_u64().unwrap();
            let exp = hex::decode(case["mek_hex"].as_str().unwrap()).unwrap();
            assert_eq!(derive_mek(&mek_cek, mek_ch, ep).unwrap(), exp);
        }

        // Argon2id Password KDF
        let pk = &v["password_kdf"];
        let master = argon2_derive(
            pk["password_utf8"].as_str().unwrap().as_bytes(),
            &hex::decode(pk["salt_hex"].as_str().unwrap()).unwrap(),
            pk["argon2id_params"]["memory_kib"].as_u64().unwrap() as u32,
            pk["argon2id_params"]["time_cost"].as_u64().unwrap() as u32,
            pk["argon2id_params"]["parallelism"].as_u64().unwrap() as u32,
        ).unwrap();
        assert_eq!(hex::encode(&master), pk["master_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*master, &[], AUTH_SECRET_INFO, 32).unwrap()), pk["auth_secret_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*master, &[], VAULT_KEY_INFO, 32).unwrap()), pk["vault_key_hex"].as_str().unwrap());

        // Argon2id Recovery KDF
        let rk = &v["recovery_kdf"];
        let rmaster = argon2_derive(
            rk["recovery_key_utf8"].as_str().unwrap().as_bytes(),
            &hex::decode(rk["salt_hex"].as_str().unwrap()).unwrap(),
            rk["argon2id_params"]["memory_kib"].as_u64().unwrap() as u32,
            rk["argon2id_params"]["time_cost"].as_u64().unwrap() as u32,
            rk["argon2id_params"]["parallelism"].as_u64().unwrap() as u32,
        ).unwrap();
        assert_eq!(hex::encode(&rmaster), rk["master_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*rmaster, &[], RECOVERY_AUTH_INFO, 32).unwrap()), rk["recovery_auth_secret_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*rmaster, &[], RECOVERY_VAULT_INFO, 32).unwrap()), rk["recovery_vault_key_hex"].as_str().unwrap());

        // CEK Envelope official cross-language vector (verifies aad || "|" || kem_ct || wrapped_cek)
        let ce = &v["cek_envelope"];
        let ce_unwrapped = unwrap_cek_envelope_core(
            ce["channel_id"].as_str().unwrap().into(),
            ce["epoch"].as_u64().unwrap(),
            ce["sender_device_id"].as_str().unwrap().into(),
            b64_enc(&ik_pub),
            ce["recipient_device_id"].as_str().unwrap().into(),
            b64_enc(&dk_priv),
            b64_enc(&hex::decode(ce["kem_ciphertext_hex"].as_str().unwrap()).unwrap()),
            b64_enc(&hex::decode(ce["wrapped_cek_hex"].as_str().unwrap()).unwrap()),
            b64_enc(&hex::decode(ce["sender_sig_hex"].as_str().unwrap()).unwrap()),
        ).expect("unwrap official cek_envelope vector");
        assert_eq!(b64_dec(&ce_unwrapped).unwrap(), hex::decode(ce["cek_hex"].as_str().unwrap()).unwrap());

        // Message signature framing MUST include '|' separator between aad and nonce||ciphertext
        let rm = &aead["root_message"];
        let rm_aad = hex::decode(rm["aad_hex"].as_str().unwrap()).unwrap();
        let rm_nonce = hex::decode(rm["nonce_hex"].as_str().unwrap()).unwrap();
        let rm_ct = hex::decode(rm["ciphertext_with_tag_hex"].as_str().unwrap()).unwrap();
        let rm_sig = sign_message_core(&ik_priv, &rm_aad, &rm_nonce, &rm_ct).unwrap();
        assert!(verify_message_signature_core(&ik_pub, &rm_aad, &rm_nonce, &rm_ct, &rm_sig));
        let mut with_pipe = Vec::with_capacity(rm_aad.len() + 1 + rm_nonce.len() + rm_ct.len());
        with_pipe.extend_from_slice(&rm_aad);
        with_pipe.push(b'|');
        with_pipe.extend_from_slice(&rm_nonce);
        with_pipe.extend_from_slice(&rm_ct);
        assert!(hybrid_verify(&ik_pub, MSG_SIG_DOMAIN, &with_pipe, &rm_sig));
        let mut without_pipe = Vec::with_capacity(rm_aad.len() + rm_nonce.len() + rm_ct.len());
        without_pipe.extend_from_slice(&rm_aad);
        without_pipe.extend_from_slice(&rm_nonce);
        without_pipe.extend_from_slice(&rm_ct);
        assert!(!hybrid_verify(&ik_pub, MSG_SIG_DOMAIN, &without_pipe, &rm_sig));

        // CEK Envelope wrap/unwrap roundtrip
        let (r_pub, r_priv) = kem_keygen().unwrap();
        let (s_pub, s_priv) = sig_keygen().unwrap();
        let env = wrap_cek_envelope_core(
            "01950000-0000-7000-8000-000000000001".into(),
            1,
            "sender-dev".into(),
            b64_enc(&s_priv),
            "recip-dev".into(),
            b64_enc(&r_pub),
            b64_enc(&cek),
        ).unwrap();
        let unwrapped = unwrap_cek_envelope_core(
            "01950000-0000-7000-8000-000000000001".into(),
            1,
            "sender-dev".into(),
            b64_enc(&s_pub),
            "recip-dev".into(),
            b64_enc(&r_priv),
            env.kem_ciphertext_b64,
            env.wrapped_cek_b64,
            env.sender_sig_b64,
        ).unwrap();
        assert_eq!(b64_dec(&unwrapped).unwrap(), cek);
    }

    #[test]
    fn b64_dec_capped_rejects_oversized_inputs() {
        let ok = b64_enc(&vec![0x42u8; 32]);
        assert_eq!(b64_dec_capped(&ok, 32).unwrap().len(), 32);
        let too_big = b64_enc(&vec![0x42u8; 65]);
        assert!(b64_dec_capped(&too_big, 64).is_err());
        let huge = "A".repeat(1000);
        assert!(b64_dec_capped(&huge, 32).is_err());
    }

    #[test]
    fn verifies_p2p_file_v1_vectors_byte_for_byte() {
        let raw = include_str!("../../../vectors/p2p_file_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse p2p_file_v1_vectors.json");

        // Signal
        let s = &v["signal"];
        let cek = hex::decode(s["cek_hex"].as_str().unwrap()).unwrap();
        let dm_id = s["dm_id"].as_str().unwrap();
        let tx_id = s["transfer_id"].as_str().unwrap();
        let sender_uid = s["sender_user_id"].as_str().unwrap();
        let epoch = s["epoch"].as_u64().unwrap();
        let key = derive_p2p_signal_key(&cek, dm_id, epoch).unwrap();
        assert_eq!(hex::encode(&key), s["signal_key_hex"].as_str().unwrap());
        let aad = build_p2p_signal_aad(dm_id, tx_id, sender_uid, epoch).unwrap();
        assert_eq!(hex::encode(&aad), s["aad_hex"].as_str().unwrap());
        let nonce = hex::decode(s["nonce_hex"].as_str().unwrap()).unwrap();
        let pt = hex::decode(s["plaintext_hex"].as_str().unwrap()).unwrap();
        let ct = aead_encrypt(&key, &nonce, &pt, &aad).unwrap();
        assert_eq!(hex::encode(&ct), s["ciphertext_with_tag_hex"].as_str().unwrap());

        // Official P2P signal signature verification & decryption (verifies aad || "|" || nonce || ciphertext)
        let s_sig = hex::decode(s["sender_sig_hex"].as_str().unwrap()).unwrap();
        let s_pub = hex::decode(s["sender_ik_sig_pub_hex"].as_str().unwrap()).unwrap();
        let dec_sig_pt = decrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id.into(),
            tx_id.into(),
            sender_uid.into(),
            epoch,
            b64_enc(&nonce),
            b64_enc(&ct),
            b64_enc(&s_sig),
            b64_enc(&s_pub),
        ).expect("decrypt and verify official p2p signal vector");
        assert_eq!(b64_dec(&dec_sig_pt).unwrap(), pt);

        // Fresh encrypt/decrypt roundtrip
        let s_priv = hex::decode(s["sender_ik_sig_priv_hex"].as_str().unwrap()).unwrap();
        let fresh_sig = encrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id.into(),
            tx_id.into(),
            sender_uid.into(),
            epoch,
            b64_enc(&pt),
            b64_enc(&s_priv),
            Some(b64_enc(&nonce)),
        ).unwrap();
        let fresh_pt = decrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id.into(),
            tx_id.into(),
            sender_uid.into(),
            epoch,
            fresh_sig.nonce_b64,
            fresh_sig.ciphertext_b64,
            fresh_sig.sender_sig_b64,
            b64_enc(&s_pub),
        ).unwrap();
        assert_eq!(b64_dec(&fresh_pt).unwrap(), pt);

        // CFP2 Chunks
        let c = &v["chunk_transfer"];
        let c_tx = c["transfer_id"].as_str().unwrap();
        let fkey = hex::decode(c["file_key_hex"].as_str().unwrap()).unwrap();
        for ch in c["chunks"].as_array().unwrap() {
            let idx = ch["chunk_index"].as_u64().unwrap();
            let flags = ch["flags"].as_u64().unwrap() as u8;
            let c_nonce = hex::decode(ch["nonce_hex"].as_str().unwrap()).unwrap();
            let c_pt = hex::decode(ch["plaintext_hex"].as_str().unwrap()).unwrap();
            let frame = encode_p2p_chunk(c_tx, &fkey, idx, &c_pt, flags == 1, Some(&c_nonce)).unwrap();
            assert_eq!(hex::encode(&frame), ch["frame_hex"].as_str().unwrap());
            let (dec_pt, is_fin) = decode_p2p_chunk(c_tx, &fkey, idx, &frame).unwrap();
            assert_eq!(dec_pt, c_pt);
            assert_eq!(is_fin, flags == 1);
        }

        // Attachment
        let att = &v["attachment"];
        let a_ch = att["channel_id"].as_str().unwrap();
        let a_id = att["attachment_id"].as_str().unwrap();
        let a_key = hex::decode(att["file_key_hex"].as_str().unwrap()).unwrap();
        let a_nonce = hex::decode(att["nonce_hex"].as_str().unwrap()).unwrap();
        let a_aad = build_attachment_aad(a_ch, a_id, att["is_preview"].as_bool().unwrap()).unwrap();
        assert_eq!(hex::encode(&a_aad), att["aad_hex"].as_str().unwrap());
        let a_pt = hex::decode(att["plaintext_hex"].as_str().unwrap()).unwrap();
        let a_ct = aead_encrypt(&a_key, &a_nonce, &a_pt, &a_aad).unwrap();
        assert_eq!(hex::encode(&a_ct), att["ciphertext_with_tag_hex"].as_str().unwrap());
        assert_eq!(hex::encode(sha384_bytes(&a_pt)), att["expected_sha384_hex"].as_str().unwrap());
    }

    #[test]
    fn test_pqc_privacy_v1_vectors_byte_for_byte() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/pqc_privacy_v1_vectors.json"
        );
        let raw_json = std::fs::read_to_string(path).expect("read pqc_privacy_v1_vectors.json");
        let v: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        let c = &v["constants"];
        assert_eq!(hex::encode(CF_PAD_MAGIC), c["cf_pad_magic_hex"].as_str().unwrap());
        assert_eq!(CF_PAD_HEADER_LEN, c["cf_pad_header_len"].as_u64().unwrap() as usize);
        assert_eq!(CF_PAD_VERSION, c["cf_pad_version"].as_u64().unwrap() as u8);
        assert_eq!(MAX_MESSAGE_PAD_PLAINTEXT, c["max_message_pad_plaintext"].as_u64().unwrap() as usize);
        assert_eq!(ATTACHMENT_BLOCK_SIZE, c["attachment_block_size"].as_u64().unwrap() as usize);

        for case in v["message_pad_cases"].as_array().unwrap() {
            let raw = if let Some(h) = case["raw_hex"].as_str() {
                hex::decode(h).unwrap()
            } else {
                vec![b'm'; case["raw_len"].as_u64().unwrap() as usize]
            };
            let padded = pad_message_payload(&raw).unwrap();
            assert_eq!(padded.len(), case["bucket_len"].as_u64().unwrap() as usize);
            assert_eq!(hex::encode(sha384_bytes(&raw)), case["raw_sha384"].as_str().unwrap());
            assert_eq!(hex::encode(sha384_bytes(&padded)), case["padded_sha384"].as_str().unwrap());
            if let Some(exp_hex) = case["padded_hex"].as_str() {
                assert_eq!(hex::encode(&padded), exp_hex);
            }
            assert_eq!(unpad_message_payload(&padded).unwrap(), raw);
        }
        assert!(pad_message_payload(&vec![b'm'; MAX_MESSAGE_PAD_PLAINTEXT + 1]).is_err());

        let legacy = hex::decode(v["legacy_passthrough_hex"].as_str().unwrap()).unwrap();
        assert_eq!(unpad_message_payload(&legacy).unwrap(), legacy);

        for bad in v["malformed_message_pad_cases"].as_array().unwrap() {
            let bytes = hex::decode(bad["hex"].as_str().unwrap()).unwrap();
            assert!(
                unpad_message_payload(&bytes).is_err(),
                "expected rejection for malformed case {}",
                bad["label"]
            );
        }

        for case in v["attachment_pad_cases"].as_array().unwrap() {
            let label = case["label"].as_str().unwrap();
            let raw_len = case["raw_len"].as_u64().unwrap() as usize;
            let fill = match label {
                "empty" => 0u8,
                "exact_4096" => b'A',
                "spill_16384" => b'B',
                "exact_65536" => b'C',
                "spill_131072" => b'D',
                "clamped_max" => b'E',
                other => panic!("unexpected attachment case {other}"),
            };
            let raw = vec![fill; raw_len];
            let max_pt = case["max_plaintext_bytes"].as_u64().map(|n| n as usize);
            let padded = pad_attachment_payload(&raw, max_pt).unwrap();
            assert_eq!(padded.len(), case["bucket_len"].as_u64().unwrap() as usize);
            assert_eq!(hex::encode(sha384_bytes(&raw)), case["raw_sha384"].as_str().unwrap());
            assert_eq!(hex::encode(sha384_bytes(&padded)), case["padded_sha384"].as_str().unwrap());
            assert_eq!(unpad_attachment_payload(&padded, max_pt).unwrap(), raw);
        }

        let rt = &v["attachment_pad_roundtrip"];
        let rt_raw = hex::decode(rt["raw_hex"].as_str().unwrap()).unwrap();
        let rt_key = hex::decode(rt["file_key_hex"].as_str().unwrap()).unwrap();
        let rt_nonce = hex::decode(rt["nonce_hex"].as_str().unwrap()).unwrap();
        let rt_aad = build_attachment_aad(
            rt["channel_id"].as_str().unwrap(),
            rt["attachment_id"].as_str().unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(&rt_aad).unwrap(), rt["aad_utf8"].as_str().unwrap());
        let rt_padded = pad_attachment_payload(&rt_raw, None).unwrap();
        let rt_ct = aead_encrypt(&rt_key, &rt_nonce, &rt_padded, &rt_aad).unwrap();
        assert_eq!(hex::encode(&rt_ct), rt["ciphertext_hex"].as_str().unwrap());
        assert_eq!(hex::encode(sha384_bytes(&rt_raw)), rt["raw_sha384"].as_str().unwrap());
        let rt_dec = aead_decrypt(&rt_key, &rt_nonce, &rt_ct, &rt_aad).unwrap();
        assert_eq!(unpad_attachment_payload(&rt_dec, None).unwrap(), rt_raw);

        let dm = &v["deniable_dm_envelope"];
        let cek = hex::decode(dm["cek_hex"].as_str().unwrap()).unwrap();
        let dm_nonce = hex::decode(dm["nonce_hex"].as_str().unwrap()).unwrap();
        let dm_aad = build_message_aad(
            dm["channel_id"].as_str().unwrap(),
            dm["message_id"].as_str().unwrap(),
            dm["author_id"].as_str().unwrap(),
            dm["epoch"].as_u64().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(&dm_aad).unwrap(), dm["aad_utf8"].as_str().unwrap());
        let dm_kobj = derive_obj_key(&cek, &dm_nonce, dm["message_id"].as_str().unwrap()).unwrap();
        let dm_raw = dm["raw_plaintext_utf8"].as_str().unwrap().as_bytes();
        let dm_padded = pad_message_payload(dm_raw).unwrap();
        let dm_ct = aead_encrypt(&dm_kobj, &dm_nonce, &dm_padded, &dm_aad).unwrap();
        assert_eq!(hex::encode(&dm_ct), dm["ciphertext_hex"].as_str().unwrap());
        let dm_dec = aead_decrypt(&dm_kobj, &dm_nonce, &dm_ct, &dm_aad).unwrap();
        assert_eq!(unpad_message_payload(&dm_dec).unwrap(), dm_raw);
    }

    #[test]
    fn verifies_mlkem768_and_x25519_primitives() {
        let (ek, dk) = mlkem768_keygen().unwrap();
        assert_eq!(ek.len(), MLKEM768_PUB_LEN);
        assert_eq!(dk.len(), MLKEM768_PRIV_LEN);
        let (ct, ss1) = mlkem768_encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        let ss2 = mlkem768_decapsulate(&dk, &ct).unwrap();
        assert_eq!(ss1, ss2);

        let (a_pub, a_priv) = x25519_keygen().unwrap();
        let (b_pub, b_priv) = x25519_keygen().unwrap();
        assert_eq!(x25519_dh(&a_priv, &b_pub).unwrap(), x25519_dh(&b_priv, &a_pub).unwrap());
        assert!(x25519_dh(&a_priv, &[0u8; 32]).is_err());
    }

    #[test]
    fn verifies_pqc_ratchet_v1_vectors_byte_for_byte() {
        let raw = include_str!("../../../vectors/pqc_ratchet_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse pqc_ratchet_v1_vectors.json");

        // Constants
        let c = &v["constants"];
        assert_eq!(c["sender_chain_init_prefix_utf8"].as_str().unwrap(), "campfire-sender-chain-v1|");
        assert_eq!(c["msg_ratchet_step_info_utf8"].as_str().unwrap(), "campfire-msg-ratchet-v1");
        assert_eq!(c["msg_ratchet_aad_prefix_utf8"].as_str().unwrap(), "campfire-msg-ratchet-aad-v1|");
        assert_eq!(c["max_skipped_chain_keys"].as_u64().unwrap(), 256);
        assert_eq!(c["prekey_sig_domain_utf8"].as_str().unwrap(), "campfire-prekey-sig-v1|");
        assert_eq!(c["pqxdh_salt_utf8"].as_str().unwrap(), "campfire-pqxdh-v1");
        assert_eq!(c["spqr_dh_ratchet_info_utf8"].as_str().unwrap(), "campfire-dm-dh-ratchet-v1");
        assert_eq!(c["spqr_pq_ratchet_info_utf8"].as_str().unwrap(), "campfire-dm-pq-ratchet-v1");
        assert_eq!(c["spqr_chain_step_info_utf8"].as_str().unwrap(), "campfire-dm-chain-v1");
        assert_eq!(c["spqr_kem_interval"].as_u64().unwrap(), 16);

        // Sender chain init
        let sci = &v["sender_chain_init"];
        let sci_cek = hex::decode(sci["cek_hex"].as_str().unwrap()).unwrap();
        let sci_info = format!(
            "{}{}|{}|{}",
            c["sender_chain_init_prefix_utf8"].as_str().unwrap(),
            sci["channel_id"].as_str().unwrap().to_lowercase(),
            sci["epoch"].as_u64().unwrap(),
            sci["sender_device_id"].as_str().unwrap().to_lowercase(),
        );
        assert_eq!(hex::encode(sci_info.as_bytes()), sci["expected_info_hex"].as_str().unwrap());
        let mut ck = hkdf_sha384(&sci_cek, &[], sci_info.as_bytes(), 32).unwrap();
        assert_eq!(hex::encode(&ck), sci["expected_chain_key_0_hex"].as_str().unwrap());

        // Sender chain steps
        let step_info = c["msg_ratchet_step_info_utf8"].as_str().unwrap().as_bytes();
        for step in v["msg_ratchet_steps"].as_array().unwrap() {
            assert_eq!(hex::encode(&ck), step["input_chain_key_hex"].as_str().unwrap());
            let okm = hkdf_sha384(&ck, &[], step_info, 64).unwrap();
            assert_eq!(hex::encode(&okm[..32]), step["next_chain_key_hex"].as_str().unwrap());
            assert_eq!(hex::encode(&okm[32..64]), step["message_key_hex"].as_str().unwrap());
            ck = okm[..32].to_vec();
        }

        // Message ratchet AAD
        let aad_v = &v["msg_ratchet_aad"];
        let aad_with = format!(
            "{}{}|{}|{}|{}|{}|{}|{}",
            c["msg_ratchet_aad_prefix_utf8"].as_str().unwrap(),
            aad_v["channel_id"].as_str().unwrap().to_lowercase(),
            aad_v["obj_uuid"].as_str().unwrap().to_lowercase(),
            aad_v["author_id"].as_str().unwrap().to_lowercase(),
            aad_v["epoch"].as_u64().unwrap(),
            aad_v["sender_device_id"].as_str().unwrap().to_lowercase(),
            aad_v["chain_index"].as_u64().unwrap(),
            aad_v["reply_to_id"].as_str().unwrap().to_lowercase(),
        );
        assert_eq!(aad_with, aad_v["expected_utf8"].as_str().unwrap());
        assert_eq!(hex::encode(aad_with.as_bytes()), aad_v["expected_hex"].as_str().unwrap());
        let aad_no_rep = format!(
            "{}{}|{}|{}|{}|{}|{}|",
            c["msg_ratchet_aad_prefix_utf8"].as_str().unwrap(),
            aad_v["channel_id"].as_str().unwrap().to_lowercase(),
            aad_v["obj_uuid"].as_str().unwrap().to_lowercase(),
            aad_v["author_id"].as_str().unwrap().to_lowercase(),
            aad_v["epoch"].as_u64().unwrap(),
            aad_v["sender_device_id"].as_str().unwrap().to_lowercase(),
            aad_v["chain_index"].as_u64().unwrap(),
        );
        assert_eq!(aad_no_rep, aad_v["expected_no_reply_utf8"].as_str().unwrap());
        assert_eq!(hex::encode(aad_no_rep.as_bytes()), aad_v["expected_no_reply_hex"].as_str().unwrap());

        // Prekey signature payload
        let pk = &v["prekey_sig_payload"];
        let spk_priv: [u8; 32] = hex::decode(pk["spk_x25519_priv_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let spk_pub = X25519Public::from(&X25519Secret::from(spk_priv));
        assert_eq!(hex::encode(spk_pub.as_bytes()), pk["spk_x25519_pub_hex"].as_str().unwrap());
        let mut pk_payload = format!(
            "{}|{}|",
            pk["device_id"].as_str().unwrap().to_lowercase(),
            pk["signed_prekey_id"].as_u64().unwrap(),
        )
        .into_bytes();
        pk_payload.extend_from_slice(spk_pub.as_bytes());
        pk_payload.extend_from_slice(&hex::decode(pk["spk_mlkem_pub_hex"].as_str().unwrap()).unwrap());
        assert_eq!(hex::encode(&pk_payload), pk["expected_payload_hex"].as_str().unwrap());
        let mut pk_sign_in = c["prekey_sig_domain_utf8"].as_str().unwrap().as_bytes().to_vec();
        pk_sign_in.extend_from_slice(&pk_payload);
        assert_eq!(hex::encode(&pk_sign_in), pk["expected_signing_input_hex"].as_str().unwrap());

        // PQXDH shared secret derivation (without & with OPK)
        let pqv = &v["pqxdh_sk"];
        let init_ik_priv = hex::decode(pqv["init_ik_x25519_priv_hex"].as_str().unwrap()).unwrap();
        let init_ek_priv = hex::decode(pqv["init_ek_x25519_priv_hex"].as_str().unwrap()).unwrap();
        let resp_spk_pub = hex::decode(pqv["resp_spk_x25519_pub_hex"].as_str().unwrap()).unwrap();
        let resp_opk_pub = hex::decode(pqv["resp_opk_x25519_pub_hex"].as_str().unwrap()).unwrap();
        let dh_ek_spk = x25519_dh(&init_ek_priv, &resp_spk_pub).unwrap();
        let dh_ik_spk = x25519_dh(&init_ik_priv, &resp_spk_pub).unwrap();
        let dh_ek_opk = x25519_dh(&init_ek_priv, &resp_opk_pub).unwrap();
        assert_eq!(hex::encode(&dh_ek_spk), pqv["dh_ek_spk_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&dh_ik_spk), pqv["dh_ik_spk_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&dh_ek_opk), pqv["dh_ek_opk_hex"].as_str().unwrap());

        let kem_ss_spk = hex::decode(pqv["kem_ss_spk_hex"].as_str().unwrap()).unwrap();
        let kem_ss_opk = hex::decode(pqv["kem_ss_opk_hex"].as_str().unwrap()).unwrap();
        let pqxdh_info = format!(
            "{}|{}|{}",
            pqv["dm_id"].as_str().unwrap().to_lowercase(),
            pqv["init_device_id"].as_str().unwrap().to_lowercase(),
            pqv["resp_device_id"].as_str().unwrap().to_lowercase(),
        );
        assert_eq!(hex::encode(pqxdh_info.as_bytes()), pqv["expected_info_hex"].as_str().unwrap());
        let pqxdh_salt = c["pqxdh_salt_utf8"].as_str().unwrap().as_bytes();

        let mut ikm_no_opk = Vec::with_capacity(96);
        ikm_no_opk.extend_from_slice(&dh_ek_spk);
        ikm_no_opk.extend_from_slice(&dh_ik_spk);
        ikm_no_opk.extend_from_slice(&kem_ss_spk);
        let sk_no_opk = hkdf_sha384(&ikm_no_opk, pqxdh_salt, pqxdh_info.as_bytes(), 32).unwrap();
        assert_eq!(hex::encode(&sk_no_opk), pqv["expected_sk_without_opk_hex"].as_str().unwrap());

        let mut ikm_opk = ikm_no_opk.clone();
        ikm_opk.extend_from_slice(&dh_ek_opk);
        ikm_opk.extend_from_slice(&kem_ss_opk);
        let sk_opk = hkdf_sha384(&ikm_opk, pqxdh_salt, pqxdh_info.as_bytes(), 32).unwrap();
        assert_eq!(hex::encode(&sk_opk), pqv["expected_sk_with_opk_hex"].as_str().unwrap());

        // SPQR DH ratchet step
        let sdh = &v["spqr_dh_ratchet_step"];
        let dh_rk = hex::decode(sdh["root_key_hex"].as_str().unwrap()).unwrap();
        let l_priv = hex::decode(sdh["local_x25519_priv_hex"].as_str().unwrap()).unwrap();
        let r_pub = hex::decode(sdh["remote_x25519_pub_hex"].as_str().unwrap()).unwrap();
        let dh_ss = x25519_dh(&l_priv, &r_pub).unwrap();
        assert_eq!(hex::encode(&dh_ss), sdh["x25519_dh_hex"].as_str().unwrap());
        let mut dh_ikm = Vec::with_capacity(64);
        dh_ikm.extend_from_slice(&dh_rk);
        dh_ikm.extend_from_slice(&dh_ss);
        let dh_okm = hkdf_sha384(
            &dh_ikm,
            &[],
            c["spqr_dh_ratchet_info_utf8"].as_str().unwrap().as_bytes(),
            64,
        )
        .unwrap();
        assert_eq!(hex::encode(&dh_okm[..32]), sdh["expected_next_root_key_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&dh_okm[32..64]), sdh["expected_new_chain_key_hex"].as_str().unwrap());

        // SPQR PQ ratchet step
        let spq = &v["spqr_pq_ratchet_step"];
        let pq_rk = hex::decode(spq["root_key_hex"].as_str().unwrap()).unwrap();
        let kem_ss = hex::decode(spq["kem_ss_hex"].as_str().unwrap()).unwrap();
        let mut pq_ikm = Vec::with_capacity(64);
        pq_ikm.extend_from_slice(&pq_rk);
        pq_ikm.extend_from_slice(&kem_ss);
        let pq_okm = hkdf_sha384(
            &pq_ikm,
            &[],
            c["spqr_pq_ratchet_info_utf8"].as_str().unwrap().as_bytes(),
            64,
        )
        .unwrap();
        assert_eq!(hex::encode(&pq_okm[..32]), spq["expected_next_root_key_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&pq_okm[32..64]), spq["expected_new_chain_key_hex"].as_str().unwrap());

        // SPQR chain step
        let sch = &v["spqr_chain_step"];
        let ch_in = hex::decode(sch["chain_key_hex"].as_str().unwrap()).unwrap();
        let ch_okm = hkdf_sha384(
            &ch_in,
            &[],
            c["spqr_chain_step_info_utf8"].as_str().unwrap().as_bytes(),
            64,
        )
        .unwrap();
        assert_eq!(hex::encode(&ch_okm[..32]), sch["expected_next_chain_key_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&ch_okm[32..64]), sch["expected_message_key_hex"].as_str().unwrap());
    }

    #[test]
    fn verifies_pqc_scale_v2_vectors_byte_for_byte() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/pqc_scale_v2_vectors.json"
        );
        let raw_json = std::fs::read_to_string(path).expect("read pqc_scale_v2_vectors.json");
        let v: Value = serde_json::from_str(&raw_json).expect("parse pqc_scale_v2_vectors.json");
        let c = &v["constants"];

        // 1. Merkle-batch CEK signing & proof verification
        let mb = &v["merkle_batch"];
        let leaf_dom = c["cek_merkle_leaf_domain"].as_str().unwrap().as_bytes();
        let node_dom = c["cek_merkle_node_domain"].as_str().unwrap().as_bytes();
        let batch_sig_dom = c["cek_merkle_batch_sig_domain"].as_str().unwrap().as_bytes();
        let mb_ch = mb["channel_id"].as_str().unwrap();
        let mb_ep = mb["epoch"].as_u64().unwrap();
        let mb_sdev = mb["sender_device_id"].as_str().unwrap();
        let mb_leaf_count = mb["leaf_count"].as_u64().unwrap() as u32;
        let mb_root = hex::decode(mb["merkle_root_hex"].as_str().unwrap()).unwrap();
        let mb_pub = b64_dec(mb["sender_ik_sig_pub_b64"].as_str().unwrap()).unwrap();
        let mb_sig = b64_dec(mb["batch_sig_b64"].as_str().unwrap()).unwrap();

        let verify_proof = |leaf: &[u8], proof: &[Value]| -> Vec<u8> {
            let mut acc = leaf.to_vec();
            for step in proof {
                let sib = hex::decode(step["hash"].as_str().unwrap()).unwrap();
                let side = step["side"].as_str().unwrap();
                let mut h = Sha384::new();
                h.update(node_dom);
                if side == "L" {
                    h.update(&sib);
                    h.update(&acc);
                } else {
                    h.update(&acc);
                    h.update(&sib);
                }
                acc = h.finalize().to_vec();
            }
            acc
        };

        for env in mb["envelopes"].as_array().unwrap() {
            let rdev = env["recipient_device_id"].as_str().unwrap();
            let kem_ct = b64_dec(env["kem_ciphertext_b64"].as_str().unwrap()).unwrap();
            let wrapped = b64_dec(env["wrapped_cek_b64"].as_str().unwrap()).unwrap();
            let aad = build_cek_env_aad(mb_ch, mb_ep, mb_sdev, rdev).unwrap();
            let mut sig_payload = Vec::with_capacity(aad.len() + 1 + kem_ct.len() + wrapped.len());
            sig_payload.extend_from_slice(&aad);
            sig_payload.push(b'|');
            sig_payload.extend_from_slice(&kem_ct);
            sig_payload.extend_from_slice(&wrapped);

            let mut lh = Sha384::new();
            lh.update(leaf_dom);
            lh.update(&sig_payload);
            let leaf = lh.finalize().to_vec();
            assert_eq!(hex::encode(&leaf), env["leaf_hash_hex"].as_str().unwrap());
            assert_eq!(verify_proof(&leaf, env["merkle_proof"].as_array().unwrap()), mb_root);
        }

        let tampered_idx = mb["tampered_proof_envelope_index"].as_u64().unwrap() as usize;
        let tampered_leaf = hex::decode(
            mb["envelopes"][tampered_idx]["leaf_hash_hex"].as_str().unwrap(),
        )
        .unwrap();
        assert_ne!(
            verify_proof(&tampered_leaf, mb["tampered_proof"].as_array().unwrap()),
            mb_root
        );

        let uuid_bytes = |u: &str| -> [u8; 16] {
            let h = u.replace('-', "");
            hex::decode(h).unwrap().try_into().unwrap()
        };
        let mut root_payload = Vec::with_capacity(92);
        root_payload.extend_from_slice(&uuid_bytes(mb_ch));
        root_payload.extend_from_slice(&mb_ep.to_be_bytes());
        root_payload.extend_from_slice(&uuid_bytes(mb_sdev));
        root_payload.extend_from_slice(&mb_root);
        root_payload.extend_from_slice(&mb_leaf_count.to_be_bytes());
        assert_eq!(hex::encode(&root_payload), mb["root_sig_payload_hex"].as_str().unwrap());
        assert!(hybrid_verify(&mb_pub, batch_sig_dom, &root_payload, &mb_sig));
        assert!(!hybrid_verify(&mb_pub, MSG_SIG_DOMAIN, &root_payload, &mb_sig));

        // 2. Hybrid PQ-TreeKEM v2 commit signature & path/CEK derivation
        let tk = &v["treekem_v2"];
        let tk_pub = b64_dec(tk["sender_ik_sig_pub_b64"].as_str().unwrap()).unwrap();
        let tk_payload = b64_dec(tk["canonical_sig_payload_b64"].as_str().unwrap()).unwrap();
        let tk_ch = tk["channel_id"].as_str().unwrap();
        let tk_ep = tk["epoch"].as_u64().unwrap();
        let cp = &tk["commit_payload"];
        let tk_sig = b64_dec(cp["sender_sig_b64"].as_str().unwrap()).unwrap();
        let tk_sig_dom = c["treekem_commit_sig_domain"].as_str().unwrap().as_bytes();
        assert!(hybrid_verify(&tk_pub, tk_sig_dom, &tk_payload, &tk_sig));
        assert!(!hybrid_verify(&tk_pub, MSG_SIG_DOMAIN, &tk_payload, &tk_sig));

        let tk_wrap_info = c["treekem_wrap_info"].as_str().unwrap().as_bytes();
        let tk_wrap_aad_pfx = c["treekem_wrap_aad_prefix"].as_str().unwrap().as_bytes();
        let tk_path_info = c["treekem_path_info"].as_str().unwrap().as_bytes();
        let tk_cek_info = c["treekem_cek_info"].as_str().unwrap().as_bytes();
        let tk_node_priv_info = c["treekem_node_priv_info"].as_str().unwrap().as_bytes();
        let tk_node_priv_aad_pfx = c["treekem_node_priv_aad_prefix"].as_str().unwrap().as_bytes();

        // Derive CEK from copath ciphertext (u=0, target=2), (u=1, target=9), and (u=3, target=8)
        let expected_cek = hex::decode(tk["expected_cek_hex"].as_str().unwrap()).unwrap();
        let init_privs = tk["initial_node_privs_b64"].as_object().unwrap();
        let updated = cp["updated_nodes"].as_array().unwrap();
        for cpe in cp["copath_ciphertexts"].as_array().unwrap() {
            let u = cpe["node_idx"].as_u64().unwrap();
            let target = cpe["target_node_idx"].as_u64().unwrap();
            let target_priv = b64_dec(init_privs[&target.to_string()].as_str().unwrap()).unwrap();
            let kem_ct = b64_dec(cpe["kem_ciphertext_b64"].as_str().unwrap()).unwrap();
            let wrapped = b64_dec(cpe["wrapped_path_secret_b64"].as_str().unwrap()).unwrap();
            let ss = kem_decapsulate(&target_priv, &kem_ct).unwrap();
            let wrap_key = hkdf_sha384(&ss, &[], tk_wrap_info, 32).unwrap();
            let mut wrap_aad = tk_wrap_aad_pfx.to_vec();
            wrap_aad.extend_from_slice(format!("{tk_ch}|{tk_ep}|{u}|{target}").as_bytes());
            let mut cur_secret = aead_decrypt(&wrap_key, &wrapped[..12], &wrapped[12..], &wrap_aad).unwrap();

            let mut cur_node = u;
            loop {
                if let Some(upd) = updated.iter().find(|n| n["node_idx"].as_u64().unwrap() == cur_node) {
                    let enc_priv = b64_dec(upd["encrypted_node_priv_b64"].as_str().unwrap()).unwrap();
                    let node_pub = b64_dec(upd["node_pub_b64"].as_str().unwrap()).unwrap();
                    let priv_key = hkdf_sha384(&cur_secret, &[], tk_node_priv_info, 32).unwrap();
                    let mut p_aad = tk_node_priv_aad_pfx.to_vec();
                    p_aad.extend_from_slice(format!("{tk_ch}|{tk_ep}|{cur_node}").as_bytes());
                    let dec_priv = aead_decrypt(&priv_key, &enc_priv[..12], &enc_priv[12..], &p_aad).unwrap();
                    assert_eq!(kem_public_from_private(&dec_priv).unwrap(), node_pub);
                }
                if cur_node == 0 {
                    break;
                }
                cur_node = (cur_node - 1) / 2;
                let mut next_info = tk_path_info.to_vec();
                next_info.extend_from_slice(format!("{tk_ch}|{tk_ep}|{cur_node}").as_bytes());
                cur_secret = hkdf_sha384(&cur_secret, &[], &next_info, 32).unwrap();
            }
            let mut cek_info = tk_cek_info.to_vec();
            cek_info.extend_from_slice(format!("{tk_ch}|{tk_ep}").as_bytes());
            let cek = hkdf_sha384(&cur_secret, &[], &cek_info, 32).unwrap();
            assert_eq!(cek, expected_cek);
        }
    }

    #[test]
    fn verifies_pqc_immortal_v1_vectors_byte_for_byte() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/pqc_immortal_v1_vectors.json"
        );
        let raw_json = std::fs::read_to_string(path).expect("read pqc_immortal_v1_vectors.json");
        let v: Value = serde_json::from_str(&raw_json).expect("parse pqc_immortal_v1_vectors.json");
        let c = &v["constants"];
        assert_eq!(
            std::str::from_utf8(COMMUNITY_ROOT_DOMAIN).unwrap(),
            c["community_root_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            std::str::from_utf8(COMMUNITY_MIGRATION_SIG_DOMAIN).unwrap(),
            c["community_migration_sig_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            std::str::from_utf8(COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN).unwrap(),
            c["community_quorum_update_sig_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            std::str::from_utf8(REPLICATION_LOG_SIG_DOMAIN).unwrap(),
            c["replication_log_sig_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            REPLICATION_LOG_GENESIS_PREV_HASH,
            c["replication_log_genesis_prev_hash"].as_str().unwrap()
        );

        let stewards = &v["stewards"];
        let threshold = v["threshold"].as_u64().unwrap() as usize;
        let expected_cid = v["community_id"].as_str().unwrap();
        let fps: Vec<String> = stewards
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["steward_sig_fp"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(compute_community_id(threshold, &fps).unwrap(), expected_cid);

        // 1. Valid migration cert
        let opts = VerifyMigrationCertOptionsDto {
            expected_community_id: Some(expected_cid.to_string()),
            expected_old_domain: Some("old.campfire.example".to_string()),
            expected_threshold: Some(threshold as u64),
            prev_seq: Some(0),
            allow_loopback_http: false,
        };
        let ok_cert = verify_migration_cert(&v["migration_cert_valid"], stewards, &opts).unwrap();
        assert_eq!(ok_cert["valid"], Value::Bool(true));
        assert_eq!(ok_cert["valid_signers"].as_array().unwrap().len(), 2);

        // 2. Tampered payload rejected
        assert!(verify_migration_cert(&v["migration_cert_tampered_payload"], stewards, &opts).is_err());

        // 3. Insufficient quorum rejected
        assert!(verify_migration_cert(&v["migration_cert_insufficient_quorum"], stewards, &opts).is_err());

        // 4. Duplicate steward rejected
        assert!(verify_migration_cert(&v["migration_cert_duplicate_steward"], stewards, &opts).is_err());

        // 5. Quorum update valid
        let ok_upd = verify_quorum_update(
            &v["quorum_update_valid"],
            stewards,
            threshold,
            Some(0),
            Some(expected_cid),
        )
        .unwrap();
        assert_eq!(ok_upd["valid"], Value::Bool(true));
        assert_eq!(ok_upd["valid_signers"].as_array().unwrap().len(), 2);

        // 6. 3-entry replication log SHA-384 hash-chain + signature valid
        let server_pub = b64_dec(v["server_identity"]["server_sig_pub_b64"].as_str().unwrap()).unwrap();
        let rep_entries = v["replication_log"].as_array().unwrap();
        assert_eq!(rep_entries.len(), 3);
        let (count, last_seq, _last_hash) =
            verify_replication_log_chain(rep_entries, &server_pub, None, None).unwrap();
        assert_eq!(count, 3);
        assert_eq!(last_seq, Some(3));

        // Tampered replication log entry fails
        let mut tampered_rep = rep_entries.clone();
        tampered_rep[1]["entity_id"] = Value::String("tampered-id".into());
        assert!(verify_replication_log_chain(&tampered_rep, &server_pub, None, None).is_err());
    }

    #[test]
    fn batch_verify_messages_mixed_valid_and_tampered() {
        let (pub_k, priv_k) = sig_keygen().unwrap();
        let pub_b64 = b64_enc(&pub_k);
        let count = 120usize;
        let mut items = Vec::with_capacity(count);
        let mut expected = Vec::with_capacity(count);
        for i in 0..count {
            let aad = format!("ch|m-{i}|alice|1").into_bytes();
            let nonce = vec![i as u8; AES256GCM_NONCE_LEN];
            let ct = format!("ciphertext-payload-{i}").into_bytes();
            let mut sig = sign_message_core(&priv_k, &aad, &nonce, &ct).unwrap();
            let valid = i % 3 != 1;
            if !valid {
                let last = sig.len() - 1;
                sig[last] ^= 0x5a;
            }
            items.push(BatchVerifyItemDto {
                pub_b64: pub_b64.clone(),
                aad_b64: b64_enc(&aad),
                nonce_b64: b64_enc(&nonce),
                ciphertext_b64: b64_enc(&ct),
                sig_b64: b64_enc(&sig),
            });
            expected.push(valid);
        }
        let results = batch_verify_messages_core(&items).unwrap();
        assert_eq!(results, expected);

        assert!(batch_verify_messages_core(&[]).unwrap().is_empty());
        let too_many: Vec<BatchVerifyItemDto> = std::iter::repeat_with(|| items[0].clone())
            .take(MAX_BATCH_VERIFY_ITEMS + 1)
            .collect();
        assert!(batch_verify_messages_core(&too_many).is_err());
    }

    #[test]
    fn legacy_empty_aad_fallback_is_disabled_by_default() {
        let key = random_bytes_vec(AES256GCM_KEY_LEN).unwrap();
        let nonce = random_bytes_vec(AES256GCM_NONCE_LEN).unwrap();
        let aad = b"vault-aad-v1";
        let pt = b"secret-vault-payload";
        let ct = aead_encrypt(&key, &nonce, pt, &[]).unwrap();
        let mut blob = nonce.clone();
        blob.extend_from_slice(&ct);

        // Default (false) must reject stripped/empty AAD fallback.
        assert!(unwrap_vault_bytes(&key, &blob, aad, false).is_err());
        // Explicit opt-in allows legacy empty-AAD blobs.
        assert_eq!(unwrap_vault_bytes(&key, &blob, aad, true).unwrap(), pt);

        // Same for device label decryption.
        let label_pt = b"Linux Laptop";
        let label_ct = aead_encrypt(&key, &nonce, label_pt, &[]).unwrap();
        let mut label_blob = nonce;
        label_blob.extend_from_slice(&label_ct);
        assert!(decrypt_device_label_bytes(&key, "dev-1", &label_blob, false).is_err());
        assert_eq!(
            decrypt_device_label_bytes(&key, "dev-1", &label_blob, true).unwrap(),
            "Linux Laptop"
        );
    }
}
