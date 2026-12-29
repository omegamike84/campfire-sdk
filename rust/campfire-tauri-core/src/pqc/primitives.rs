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
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

pub(crate) const MAX_PQC_SMALL_BYTES: usize = 256 * 1024;
pub(crate) const MAX_PQC_BLOB_BYTES: usize = 64 * 1024 * 1024;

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
pub(crate) const OBJ_KEY_INFO_PREFIX: &[u8] = b"campfire-obj-key-v1:";
pub(crate) const MSG_AAD_PREFIX: &[u8] = b"campfire-msg-aad-v1|";
pub(crate) const MSG_SIG_DOMAIN: &[u8] = b"campfire-msg-sig-v1|";
pub(crate) const DEVICE_SELF_SIG_DOMAIN: &[u8] = b"campfire-device-sig-v1|";
pub(crate) const CEK_ENVELOPE_AAD_PREFIX: &[u8] = b"campfire-cek-env-aad-v1|";
pub(crate) const CEK_ENVELOPE_SIG_DOMAIN: &[u8] = b"campfire-cek-env-sig-v1|";
pub(crate) const MEK_INFO_PREFIX: &[u8] = b"campfire-livekit-e2ee-v1|";
pub(crate) const AUTH_SECRET_INFO: &[u8] = b"campfire-auth-v1";
pub(crate) const VAULT_KEY_INFO: &[u8] = b"campfire-vault-v1";
pub(crate) const RECOVERY_AUTH_INFO: &[u8] = b"campfire-recovery-auth-v1";
pub(crate) const RECOVERY_VAULT_INFO: &[u8] = b"campfire-recovery-vault-v1";
pub(crate) const DEVICE_LABEL_AAD_PREFIX: &[u8] = b"campfire-device-label-v1|";
pub(crate) const FILE_AAD_PREFIX: &[u8] = b"campfire-file-v1|";
pub(crate) const PREVIEW_AAD_PREFIX: &[u8] = b"campfire-file-preview-v1|";
pub(crate) const P2P_SIG_DOMAIN: &[u8] = b"campfire-p2p-sig-v1|";
pub(crate) const P2P_SIGNAL_INFO_PREFIX: &[u8] = b"campfire-p2p-signal-v1|";
pub(crate) const P2P_SIGNAL_AAD_PREFIX: &[u8] = b"campfire-p2p-signal-v1|";
pub(crate) const P2P_CHUNK_MAGIC: &[u8; 4] = b"CFP2";
pub(crate) const P2P_CHUNK_AAD_PREFIX: &[u8] = b"campfire-p2p-chunk-v1|";
pub(crate) const P2P_FLAG_DATA: u8 = 0;
pub(crate) const P2P_FLAG_FINAL: u8 = 1;
pub(crate) const P2P_CHUNK_HEADER_LEN: usize = 13;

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


pub(crate) fn b64_enc(data: &[u8]) -> String {
    B64.encode(data)
}

pub(crate) fn b64_dec_capped(s: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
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

pub(crate) fn b64_dec_secret(s: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    Ok(Zeroizing::new(b64_dec_capped(s, max_bytes)?))
}

#[cfg(test)]
pub(crate) fn b64_dec(s: &str) -> Result<Vec<u8>, String> {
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

pub(crate) fn argon2_derive(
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

pub fn derive_password_keys(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let master = argon2_derive(password, salt, memory_kib, time_cost, parallelism)?;
    let auth = hkdf_sha384(&*master, &[], AUTH_SECRET_INFO, 32)?;
    let vault = hkdf_sha384(&*master, &[], VAULT_KEY_INFO, 32)?;
    Ok((master.to_vec(), auth, vault))
}

pub fn derive_recovery_keys(
    recovery_key: &[u8],
    salt: &[u8],
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let master = argon2_derive(recovery_key, salt, memory_kib, time_cost, parallelism)?;
    let rec_auth = hkdf_sha384(&*master, &[], RECOVERY_AUTH_INFO, 32)?;
    let rec_vault = hkdf_sha384(&*master, &[], RECOVERY_VAULT_INFO, 32)?;
    Ok((master.to_vec(), rec_auth, rec_vault))
}

