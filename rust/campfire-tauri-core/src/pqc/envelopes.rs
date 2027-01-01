//! Envelope construction, AAD builders, message/P2P/vault helpers, and parallel batch verify.

use super::handles::KeyHandleRegistry;
use super::primitives::*;
use super::ratchet_scale::MAX_BATCH_VERIFY_ITEMS;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use std::collections::HashMap;
use zeroize::{ZeroizeOnDrop, Zeroizing};

type HmacSha384 = Hmac<Sha384>;

pub(crate) fn check_no_pipe(s: &str, name: &str) -> Result<String, String> {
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


pub(crate) fn wrap_cek_envelope_core(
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


pub(crate) fn unwrap_cek_envelope_core(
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


pub(crate) fn sign_message_core(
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

pub(crate) fn verify_message_signature_core(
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


pub(crate) fn encrypt_p2p_signal_core(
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
pub(crate) fn decrypt_p2p_signal_core(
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


pub(crate) fn unwrap_vault_bytes(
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


pub(crate) fn decrypt_device_label_bytes(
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


#[derive(Deserialize, Clone)]
pub struct BatchVerifyItemDto {
    pub pub_b64: String,
    pub aad_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub sig_b64: String,
}

/// Verify up to `super::ratchet_scale::MAX_BATCH_VERIFY_ITEMS` Hybrid Ed25519+ML-DSA-65 message signatures in parallel.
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

pub const MAX_BATCH_DECRYPT_ITEMS: usize = 256;
pub const MAX_BATCH_DECRYPT_KEYS: usize = 64;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BatchDecryptKeyEntryDto {
    pub channel_id: String,
    pub epoch: u64,
    pub cek_b64: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BatchDecryptItemDto {
    pub channel_id: String,
    pub obj_uuid: String,
    pub author_id: String,
    pub epoch: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    #[serde(default)]
    pub reply_to_id: Option<String>,
}

/// Resolve each `(channel_id, epoch)` CEK handle once and decrypt up to
/// `MAX_BATCH_DECRYPT_ITEMS` messages in parallel into a compact binary frame:
/// `[u32_be count]` followed per item by `[u8 status (1=ok, 0=err)][u32_be len][bytes]`.
pub fn batch_decrypt_messages_core(
    reg: &KeyHandleRegistry,
    keys: &[BatchDecryptKeyEntryDto],
    items: &[BatchDecryptItemDto],
) -> Result<Vec<u8>, String> {
    if items.len() > MAX_BATCH_DECRYPT_ITEMS {
        return Err(format!(
            "Batch decrypt exceeds limit of {MAX_BATCH_DECRYPT_ITEMS} items (got {})",
            items.len()
        ));
    }
    if keys.len() > MAX_BATCH_DECRYPT_KEYS {
        return Err(format!(
            "Batch decrypt exceeds limit of {MAX_BATCH_DECRYPT_KEYS} keys (got {})",
            keys.len()
        ));
    }

    let mut cek_map: HashMap<(String, u64), Zeroizing<Vec<u8>>> =
        HashMap::with_capacity(keys.len());
    for entry in keys {
        let ch = entry.channel_id.trim().to_ascii_lowercase();
        let cek = reg.resolve_sym32_b64(&entry.cek_b64, 64)?;
        if cek.len() != AES256GCM_KEY_LEN {
            return Err(format!(
                "Invalid CEK length for batch decrypt ({})",
                cek.len()
            ));
        }
        cek_map.insert((ch, entry.epoch), cek);
    }

    let mut results: Vec<Result<Zeroizing<Vec<u8>>, String>> = (0..items.len())
        .map(|_| Err("not processed".to_string()))
        .collect();

    if !items.is_empty() {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 8)
            .min(items.len());
        let chunk_size = (items.len() + threads - 1) / threads;
        let cek_ref = &cek_map;
        std::thread::scope(|scope| {
            for (item_chunk, res_chunk) in items.chunks(chunk_size).zip(results.chunks_mut(chunk_size)) {
                scope.spawn(move || {
                    for (item, out) in item_chunk.iter().zip(res_chunk.iter_mut()) {
                        let dec = (|| -> Result<Zeroizing<Vec<u8>>, String> {
                            let ch = item.channel_id.trim().to_ascii_lowercase();
                            let cek = cek_ref
                                .get(&(ch, item.epoch))
                                .ok_or_else(|| "Missing CEK for channel/epoch".to_string())?;
                            let nonce = b64_dec_capped(&item.nonce_b64, 64)?;
                            let ct = b64_dec_capped(&item.ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
                            let k_obj = Zeroizing::new(derive_obj_key(cek, &nonce, &item.obj_uuid)?);
                            let aad = build_message_aad(
                                &item.channel_id,
                                &item.obj_uuid,
                                &item.author_id,
                                item.epoch,
                                item.reply_to_id.as_deref(),
                            )?;
                            Ok(Zeroizing::new(aead_decrypt(&k_obj, &nonce, &ct, &aad)?))
                        })();
                        *out = dec;
                    }
                });
            }
        });
    }

    let count_u32 = u32::try_from(results.len())
        .map_err(|_| "Batch decrypt count overflow".to_string())?;
    let mut frame = Vec::with_capacity(4 + results.len() * 64);
    frame.extend_from_slice(&count_u32.to_be_bytes());
    for res in results {
        match res {
            Ok(pt) => {
                let len = u32::try_from(pt.len())
                    .map_err(|_| "Batch decrypt item length overflow".to_string())?;
                frame.push(1u8);
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&pt);
            }
            Err(err) => {
                let bytes = err.as_bytes();
                let len = u32::try_from(bytes.len())
                    .map_err(|_| "Batch decrypt error length overflow".to_string())?;
                frame.push(0u8);
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(bytes);
            }
        }
    }
    Ok(frame)
}

