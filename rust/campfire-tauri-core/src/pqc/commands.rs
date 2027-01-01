//! Async Tauri IPC command wrappers for CampfireCrypto v1.
//!
//! All computationally intensive operations offload to `tokio::task::spawn_blocking`.
//! Commands accepting private or symmetric keys transparently resolve 24-byte `CFKHv1`
//! opaque handles from `KeyHandleRegistry` (while remaining backward-compatible with raw keys).

use super::envelopes::*;
use super::handles::KeyHandleRegistry;
use super::primitives::*;
use super::ratchet_scale::{verify_migration_cert, VerifyMigrationCertOptionsDto, MAX_BATCH_VERIFY_ITEMS};
use subtle::ConstantTimeEq;
use tauri::State;
use zeroize::Zeroizing;

#[tauri::command]
pub async fn pqc_random_bytes(window: tauri::WebviewWindow, length: usize) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let bytes = Zeroizing::new(random_bytes_vec(length)?);
    Ok(b64_enc(&bytes))
}

#[tauri::command]
pub async fn pqc_sha256(window: tauri::WebviewWindow, data_b64: String) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let data = b64_dec_capped(&data_b64, MAX_PQC_BLOB_BYTES)?;
        Ok(b64_enc(&sha256_bytes(&data)))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_sha384(window: tauri::WebviewWindow, data_b64: String) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let data = b64_dec_capped(&data_b64, MAX_PQC_BLOB_BYTES)?;
        Ok(b64_enc(&sha384_bytes(&data)))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_aead_encrypt(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    nonce_b64: String,
    plaintext_b64: String,
    aad_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let key = reg.resolve_sym32_b64(&key_b64, 64)?;
        let nonce = b64_dec_capped(&nonce_b64, 64)?;
        let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
        let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
        Ok(b64_enc(&aead_encrypt(&key, &nonce, &pt, &aad)?))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_aead_decrypt(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    aad_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let key = reg.resolve_sym32_b64(&key_b64, 64)?;
        let nonce = b64_dec_capped(&nonce_b64, 64)?;
        let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
        let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
        let pt = Zeroizing::new(aead_decrypt(&key, &nonce, &ct, &aad)?);
        Ok(b64_enc(&pt))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_sig_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = sig_keygen()?;
        let priv_k = Zeroizing::new(priv_k);
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&priv_k),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

/// Generate a Hybrid `Ed25519 + ML-DSA-65` keypair and return only an opaque `CFKHv1` handle.
#[tauri::command]
pub async fn pqc_sig_keygen_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = sig_keygen()?;
        let handle = reg.insert_sig_priv(priv_k)?;
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&handle),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_sig_public_from_private(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    priv_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_sig_priv_b64(&priv_b64, MAX_PQC_SMALL_BYTES)?;
        Ok(b64_enc(&sig_public_from_private(&priv_k)?))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_kem_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = kem_keygen()?;
        let priv_k = Zeroizing::new(priv_k);
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&priv_k),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

/// Generate a Hybrid `X25519 + ML-KEM-768` keypair and return only an opaque `CFKHv1` handle.
#[tauri::command]
pub async fn pqc_kem_keygen_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = kem_keygen()?;
        let handle = reg.insert_kem_priv(priv_k)?;
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&handle),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

/// Generate a fresh random 32-byte CEK stored inside Rust and return only an opaque `CFKHv1` handle.
#[tauri::command]
pub async fn pqc_random_cek_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cek = Zeroizing::new(random_bytes_vec(AES256GCM_KEY_LEN)?);
        let handle = reg.insert_sym32(&cek)?;
        Ok(b64_enc(&handle))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_key_handle_release(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    handle_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || reg.release_b64(&handle_b64))
        .await
        .map_err(|e| format!("Key handle release task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_key_handle_clear_all(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || reg.clear_all())
        .await
        .map_err(|e| format!("Key handle clear task failed: {e}"))?;
    Ok(())
}

#[tauri::command]
pub async fn pqc_kem_public_from_private(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    priv_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_kem_priv_b64(&priv_b64, MAX_PQC_SMALL_BYTES)?;
        Ok(b64_enc(&kem_public_from_private(&priv_k)?))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_kem_encapsulate(
    window: tauri::WebviewWindow,
    pub_b64: String,
) -> Result<KemEncapDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let pub_k = b64_dec_capped(&pub_b64, MAX_PQC_SMALL_BYTES)?;
        let (ct, ss) = kem_encapsulate(&pub_k)?;
        let ss = Zeroizing::new(ss);
        Ok(KemEncapDto {
            ciphertext_b64: b64_enc(&ct),
            shared_secret_b64: b64_enc(&ss),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_kem_decapsulate(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    priv_b64: String,
    ct_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_kem_priv_b64(&priv_b64, MAX_PQC_SMALL_BYTES)?;
        let ct = b64_dec_capped(&ct_b64, MAX_PQC_SMALL_BYTES)?;
        let ss = Zeroizing::new(kem_decapsulate(&priv_k, &ct)?);
        Ok(b64_enc(&ss))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_mlkem_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = mlkem768_keygen()?;
        let priv_k = Zeroizing::new(priv_k);
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&priv_k),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_mlkem_keygen_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = mlkem768_keygen()?;
        let priv_h = reg.insert_mlkem_priv(priv_k)?;
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&priv_h),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_mlkem_encapsulate(
    window: tauri::WebviewWindow,
    pub_b64: String,
) -> Result<KemEncapDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let pub_k = b64_dec_capped(&pub_b64, MAX_PQC_SMALL_BYTES)?;
        let (ct, ss) = mlkem768_encapsulate(&pub_k)?;
        let ss = Zeroizing::new(ss);
        Ok(KemEncapDto {
            ciphertext_b64: b64_enc(&ct),
            shared_secret_b64: b64_enc(&ss),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_mlkem_decapsulate(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    priv_b64: String,
    ct_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_mlkem_priv_b64(&priv_b64, MAX_PQC_SMALL_BYTES)?;
        let ct = b64_dec_capped(&ct_b64, MAX_PQC_SMALL_BYTES)?;
        let ss = Zeroizing::new(mlkem768_decapsulate(&priv_k, &ct)?);
        Ok(b64_enc(&ss))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_x25519_keygen(window: tauri::WebviewWindow) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = x25519_keygen()?;
        let priv_k = Zeroizing::new(priv_k);
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&priv_k),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_x25519_keygen_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<KeypairDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let (pub_k, priv_k) = x25519_keygen()?;
        let priv_h = reg.insert_x25519_priv(&priv_k)?;
        Ok(KeypairDto {
            public_key_b64: b64_enc(&pub_k),
            private_key_b64: b64_enc(&priv_h),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_x25519_dh(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    priv_b64: String,
    peer_pub_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_x25519_priv_b64(&priv_b64, 64)?;
        let peer_pub = b64_dec_capped(&peer_pub_b64, 64)?;
        let ss = Zeroizing::new(x25519_dh(&priv_k, &peer_pub)?);
        Ok(b64_enc(&ss))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[derive(serde::Serialize)]
pub struct SpqrStepHandlesDto {
    pub next_root_key_b64: String,
    pub new_chain_key_b64: String,
}

#[derive(serde::Serialize)]
pub struct SpqrPqEncapStepDto {
    pub kem_ct_b64: String,
    pub next_root_key_b64: String,
    pub new_chain_key_b64: String,
}

#[derive(serde::Serialize)]
pub struct SpqrChainStepDto {
    pub next_chain_key_b64: String,
    pub message_key_b64: String,
}

fn is_all_zero_bytes(b: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for byte in b {
        acc |= *byte;
    }
    acc == 0
}

pub(crate) fn spqr_hkdf_step_handles(
    reg: &KeyHandleRegistry,
    root_key: &[u8],
    secret: &[u8],
    info: &[u8],
) -> Result<(String, String), String> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(root_key.len() + secret.len()));
    ikm.extend_from_slice(root_key);
    ikm.extend_from_slice(secret);
    let okm = Zeroizing::new(hkdf_sha384(&ikm, &[], info, 64)?);
    let next_rk_h = reg.insert_sym32(&okm[0..32])?;
    let new_ck_h = reg.insert_sym32(&okm[32..64])?;
    Ok((b64_enc(&next_rk_h), b64_enc(&new_ck_h)))
}

#[tauri::command]
pub async fn pqc_spqr_dh_ratchet(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    root_key_b64: String,
    local_dh_priv_b64: String,
    remote_dh_pub_b64: String,
) -> Result<SpqrStepHandlesDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let rk = reg.resolve_sym32_b64(&root_key_b64, 64)?;
        let priv_k = reg.resolve_x25519_priv_b64(&local_dh_priv_b64, 64)?;
        let peer_pub = b64_dec_capped(&remote_dh_pub_b64, 64)?;
        let dh_ss = Zeroizing::new(x25519_dh(&priv_k, &peer_pub)?);
        if is_all_zero_bytes(&dh_ss) {
            return Err("Rejected all-zero X25519 shared secret".into());
        }
        let (next_root_key_b64, new_chain_key_b64) =
            spqr_hkdf_step_handles(&reg, &rk, &dh_ss, b"campfire-dm-dh-ratchet-v1")?;
        Ok(SpqrStepHandlesDto {
            next_root_key_b64,
            new_chain_key_b64,
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_spqr_pq_encap_step(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    root_key_b64: String,
    remote_pq_pub_b64: String,
) -> Result<SpqrPqEncapStepDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let rk = reg.resolve_sym32_b64(&root_key_b64, 64)?;
        let remote_pub = b64_dec_capped(&remote_pq_pub_b64, MAX_PQC_SMALL_BYTES)?;
        let (ct, ss) = mlkem768_encapsulate(&remote_pub)?;
        let ss = Zeroizing::new(ss);
        let (next_root_key_b64, new_chain_key_b64) =
            spqr_hkdf_step_handles(&reg, &rk, &ss, b"campfire-dm-pq-ratchet-v1")?;
        Ok(SpqrPqEncapStepDto {
            kem_ct_b64: b64_enc(&ct),
            next_root_key_b64,
            new_chain_key_b64,
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_spqr_pq_decap_step(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    root_key_b64: String,
    local_pq_priv_b64: String,
    kem_ct_b64: String,
) -> Result<SpqrStepHandlesDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let rk = reg.resolve_sym32_b64(&root_key_b64, 64)?;
        let priv_k = reg.resolve_mlkem_priv_b64(&local_pq_priv_b64, MAX_PQC_SMALL_BYTES)?;
        let ct = b64_dec_capped(&kem_ct_b64, MAX_PQC_SMALL_BYTES)?;
        let ss = Zeroizing::new(mlkem768_decapsulate(&priv_k, &ct)?);
        let (next_root_key_b64, new_chain_key_b64) =
            spqr_hkdf_step_handles(&reg, &rk, &ss, b"campfire-dm-pq-ratchet-v1")?;
        Ok(SpqrStepHandlesDto {
            next_root_key_b64,
            new_chain_key_b64,
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_spqr_chain_step(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    chain_key_b64: String,
) -> Result<SpqrChainStepDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let ck = reg.resolve_sym32_b64(&chain_key_b64, 64)?;
        let okm = Zeroizing::new(hkdf_sha384(&ck, &[], b"campfire-dm-chain-v1", 64)?);
        let next_ck_h = reg.insert_sym32(&okm[0..32])?;
        let msg_k_h = reg.insert_sym32(&okm[32..64])?;
        Ok(SpqrChainStepDto {
            next_chain_key_b64: b64_enc(&next_ck_h),
            message_key_b64: b64_enc(&msg_k_h),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn pqc_pqxdh_derive_sk_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    dm_id: String,
    init_device_id: String,
    resp_device_id: String,
    spk_x25519_priv_b64: String,
    spk_mlkem_priv_b64: String,
    ek_x25519_pub_b64: String,
    ik_x25519_pub_b64: String,
    spk_kem_ct_b64: String,
    opk_x25519_priv_b64: Option<String>,
    opk_mlkem_priv_b64: Option<String>,
    opk_kem_ct_b64: Option<String>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let spk_x_priv = reg.resolve_x25519_priv_b64(&spk_x25519_priv_b64, 64)?;
        let spk_ml_priv = reg.resolve_mlkem_priv_b64(&spk_mlkem_priv_b64, MAX_PQC_SMALL_BYTES)?;
        let ek_pub = b64_dec_capped(&ek_x25519_pub_b64, 64)?;
        let ik_pub = b64_dec_capped(&ik_x25519_pub_b64, 64)?;
        let spk_ct = b64_dec_capped(&spk_kem_ct_b64, MAX_PQC_SMALL_BYTES)?;

        let dh_ek_spk = Zeroizing::new(x25519_dh(&spk_x_priv, &ek_pub)?);
        let dh_ik_spk = Zeroizing::new(x25519_dh(&spk_x_priv, &ik_pub)?);
        if is_all_zero_bytes(&dh_ek_spk) || is_all_zero_bytes(&dh_ik_spk) {
            return Err("Rejected all-zero X25519 shared secret in PQXDH".into());
        }
        let kem_ss_spk = Zeroizing::new(mlkem768_decapsulate(&spk_ml_priv, &spk_ct)?);

        let mut ikm = Zeroizing::new(Vec::with_capacity(160));
        ikm.extend_from_slice(&dh_ek_spk);
        ikm.extend_from_slice(&dh_ik_spk);
        ikm.extend_from_slice(&kem_ss_spk);

        let has_opk = opk_x25519_priv_b64.is_some()
            || opk_mlkem_priv_b64.is_some()
            || opk_kem_ct_b64.is_some();
        if has_opk {
            let ox_b64 = opk_x25519_priv_b64
                .ok_or_else(|| "opk_x25519_priv_b64 missing with OPK fields".to_string())?;
            let oml_b64 = opk_mlkem_priv_b64
                .ok_or_else(|| "opk_mlkem_priv_b64 missing with OPK fields".to_string())?;
            let oct_b64 = opk_kem_ct_b64
                .ok_or_else(|| "opk_kem_ct_b64 missing with OPK fields".to_string())?;
            let ox_priv = reg.resolve_x25519_priv_b64(&ox_b64, 64)?;
            let oml_priv = reg.resolve_mlkem_priv_b64(&oml_b64, MAX_PQC_SMALL_BYTES)?;
            let oct = b64_dec_capped(&oct_b64, MAX_PQC_SMALL_BYTES)?;
            let dh_ek_opk = Zeroizing::new(x25519_dh(&ox_priv, &ek_pub)?);
            if is_all_zero_bytes(&dh_ek_opk) {
                return Err("Rejected all-zero X25519 OPK shared secret in PQXDH".into());
            }
            let kem_ss_opk = Zeroizing::new(mlkem768_decapsulate(&oml_priv, &oct)?);
            ikm.extend_from_slice(&dh_ek_opk);
            ikm.extend_from_slice(&kem_ss_opk);
        }

        let info = format!(
            "{}|{}|{}",
            dm_id.trim().to_ascii_lowercase(),
            init_device_id.trim().to_ascii_lowercase(),
            resp_device_id.trim().to_ascii_lowercase(),
        );
        let sk = Zeroizing::new(hkdf_sha384(&ikm, b"campfire-pqxdh-v1", info.as_bytes(), 32)?);
        let sk_h = reg.insert_sym32(&sk)?;
        Ok(b64_enc(&sk_h))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_hkdf_sha384(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    ikm_b64: String,
    salt_b64: String,
    info_b64: String,
    length: usize,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let ikm = reg.resolve_hkdf_ikm_b64(&ikm_b64, MAX_PQC_SMALL_BYTES)?;
        let salt = b64_dec_capped(&salt_b64, MAX_PQC_SMALL_BYTES)?;
        let info = b64_dec_capped(&info_b64, MAX_PQC_SMALL_BYTES)?;
        let out = Zeroizing::new(hkdf_sha384(&ikm, &salt, &info, length)?);
        Ok(b64_enc(&out))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_hybrid_sign(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    priv_b64: String,
    domain_b64: String,
    message_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_sig_priv_b64(&priv_b64, MAX_PQC_SMALL_BYTES)?;
        let domain = b64_dec_capped(&domain_b64, 1024)?;
        let message = b64_dec_capped(&message_b64, MAX_PQC_BLOB_BYTES)?;
        Ok(b64_enc(&hybrid_sign(&priv_k, &domain, &message)?))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_hybrid_verify(
    window: tauri::WebviewWindow,
    pub_b64: String,
    domain_b64: String,
    message_b64: String,
    sig_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let pub_k = b64_dec_capped(&pub_b64, MAX_PQC_SMALL_BYTES)?;
        let domain = b64_dec_capped(&domain_b64, 1024)?;
        let message = b64_dec_capped(&message_b64, MAX_PQC_BLOB_BYTES)?;
        let sig = b64_dec_capped(&sig_b64, MAX_PQC_SMALL_BYTES)?;
        Ok(hybrid_verify(&pub_k, &domain, &message, &sig))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_derive_password_keys(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    password_b64: String,
    salt_b64: String,
    params: Option<KdfParamsDto>,
) -> Result<DerivedKeysDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let pw = b64_dec_secret(&password_b64, 16 * 1024)?;
        let salt = b64_dec_capped(&salt_b64, 128)?;
        let p = params.unwrap_or(KdfParamsDto {
            memory_kib: None,
            time_cost: None,
            parallelism: None,
        });
        let (_m, a, v) = derive_password_keys(
            &pw,
            &salt,
            p.memory_kib.unwrap_or(ARGON2_MEMORY_KIB),
            p.time_cost.unwrap_or(ARGON2_TIME_COST),
            p.parallelism.unwrap_or(ARGON2_PARALLELISM),
        )?;
        let (_m, a, v) = (Zeroizing::new(_m), Zeroizing::new(a), Zeroizing::new(v));
        let vault_h = reg.insert_vault_wrap_key(&v)?;
        Ok(DerivedKeysDto {
            master_b64: String::new(),
            primary_secret_b64: b64_enc(&a),
            vault_key_b64: b64_enc(&vault_h),
        })
    })
    .await
    .map_err(|e| format!("KDF task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_derive_recovery_keys(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    recovery_b64: String,
    salt_b64: String,
    params: Option<KdfParamsDto>,
) -> Result<DerivedKeysDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let rec = b64_dec_secret(&recovery_b64, 16 * 1024)?;
        let salt = b64_dec_capped(&salt_b64, 128)?;
        let p = params.unwrap_or(KdfParamsDto {
            memory_kib: None,
            time_cost: None,
            parallelism: None,
        });
        let (_m, a, v) = derive_recovery_keys(
            &rec,
            &salt,
            p.memory_kib.unwrap_or(ARGON2_MEMORY_KIB),
            p.time_cost.unwrap_or(ARGON2_TIME_COST),
            p.parallelism.unwrap_or(ARGON2_PARALLELISM),
        )?;
        let (_m, a, v) = (Zeroizing::new(_m), Zeroizing::new(a), Zeroizing::new(v));
        let vault_h = reg.insert_vault_wrap_key(&v)?;
        Ok(DerivedKeysDto {
            master_b64: String::new(),
            primary_secret_b64: b64_enc(&a),
            vault_key_b64: b64_enc(&vault_h),
        })
    })
    .await
    .map_err(|e| format!("KDF task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_sign_device_self_sig(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    ik_sig_priv_b64: String,
    device_id: String,
    ik_sig_pub_b64: String,
    dk_kem_pub_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let priv_k = reg.resolve_sig_priv_b64(&ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
        let ik_pub = b64_dec_capped(&ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
        let dk_pub = b64_dec_capped(&dk_kem_pub_b64, MAX_PQC_SMALL_BYTES)?;
        let msg = build_device_self_sig_msg(&device_id, &ik_pub, &dk_pub)?;
        Ok(b64_enc(&hybrid_sign(&priv_k, DEVICE_SELF_SIG_DOMAIN, &msg)?))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_verify_device_self_sig(
    window: tauri::WebviewWindow,
    ik_sig_pub_b64: String,
    device_id: String,
    dk_kem_pub_b64: String,
    sig_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let ik_pub = b64_dec_capped(&ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
        let dk_pub = b64_dec_capped(&dk_kem_pub_b64, MAX_PQC_SMALL_BYTES)?;
        let sig = b64_dec_capped(&sig_b64, MAX_PQC_SMALL_BYTES)?;
        let msg = build_device_self_sig_msg(&device_id, &ik_pub, &dk_pub)?;
        Ok(hybrid_verify(&ik_pub, DEVICE_SELF_SIG_DOMAIN, &msg, &sig))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_wrap_cek_envelope(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    channel_id: String,
    epoch: u64,
    sender_device_id: String,
    sender_ik_sig_priv_b64: String,
    recipient_device_id: String,
    recipient_dk_kem_pub_b64: String,
    cek_b64: String,
) -> Result<WrappedCekDto, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let sig_priv = reg.resolve_sig_priv_b64(&sender_ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
        let cek = reg.resolve_sym32_b64(&cek_b64, 64)?;
        wrap_cek_envelope_core(
            channel_id,
            epoch,
            sender_device_id,
            b64_enc(&sig_priv),
            recipient_device_id,
            recipient_dk_kem_pub_b64,
            b64_enc(&cek),
        )
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_unwrap_cek_envelope(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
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
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let kem_priv = reg.resolve_kem_priv_b64(&recipient_dk_kem_priv_b64, MAX_PQC_SMALL_BYTES)?;
        unwrap_cek_envelope_core(
            channel_id,
            epoch,
            sender_device_id,
            sender_ik_sig_pub_b64,
            recipient_device_id,
            b64_enc(&kem_priv),
            kem_ciphertext_b64,
            wrapped_cek_b64,
            sender_sig_b64,
        )
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

/// Unwrap a `CEK` envelope directly into `KeyHandleRegistry` and return only a 24-byte `CFKHv1` handle.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_unwrap_cek_envelope_handle(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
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
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let kem_priv = reg.resolve_kem_priv_b64(&recipient_dk_kem_priv_b64, MAX_PQC_SMALL_BYTES)?;
        let cek_b64 = unwrap_cek_envelope_core(
            channel_id,
            epoch,
            sender_device_id,
            sender_ik_sig_pub_b64,
            recipient_device_id,
            b64_enc(&kem_priv),
            kem_ciphertext_b64,
            wrapped_cek_b64,
            sender_sig_b64,
        )?;
        reg.insert_sym32_b64(&cek_b64)
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_encrypt_message(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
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
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cek = reg.resolve_sym32_b64(&cek_b64, 64)?;
        let nonce = match nonce_b64 {
            Some(n) => b64_dec_capped(&n, 64)?,
            None => random_bytes_vec(AES256GCM_NONCE_LEN)?,
        };
        let k_obj = Zeroizing::new(derive_obj_key(&cek, &nonce, &obj_uuid)?);
        let aad = build_message_aad(&channel_id, &obj_uuid, &author_id, epoch, reply_to_id.as_deref())?;
        let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
        let ct = aead_encrypt(&k_obj, &nonce, &pt, &aad)?;
        Ok(EncryptedMsgDto {
            nonce_b64: b64_enc(&nonce),
            ciphertext_b64: b64_enc(&ct),
            aad_b64: b64_enc(&aad),
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_decrypt_message(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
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
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cek = reg.resolve_sym32_b64(&cek_b64, 64)?;
        let nonce = b64_dec_capped(&nonce_b64, 64)?;
        let k_obj = Zeroizing::new(derive_obj_key(&cek, &nonce, &obj_uuid)?);
        let aad = build_message_aad(&channel_id, &obj_uuid, &author_id, epoch, reply_to_id.as_deref())?;
        let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
        let pt = Zeroizing::new(aead_decrypt(&k_obj, &nonce, &ct, &aad)?);
        Ok(b64_enc(&pt))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_sign_message(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    ik_sig_priv_b64: String,
    aad_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let sig_priv = reg.resolve_sig_priv_b64(&ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
        let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
        let nonce = b64_dec_capped(&nonce_b64, 64)?;
        let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
        Ok(b64_enc(&sign_message_core(&sig_priv, &aad, &nonce, &ct)?))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_verify_message_signature(
    window: tauri::WebviewWindow,
    ik_sig_pub_b64: String,
    aad_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    sig_b64: String,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let pub_k = b64_dec_capped(&ik_sig_pub_b64, MAX_PQC_SMALL_BYTES)?;
        let aad = b64_dec_capped(&aad_b64, MAX_PQC_SMALL_BYTES)?;
        let nonce = b64_dec_capped(&nonce_b64, 64)?;
        let ct = b64_dec_capped(&ciphertext_b64, MAX_PQC_SMALL_BYTES)?;
        let sig = b64_dec_capped(&sig_b64, MAX_PQC_SMALL_BYTES)?;
        Ok(verify_message_signature_core(&pub_k, &aad, &nonce, &ct, &sig))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_derive_mek(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    cek_b64: String,
    channel_id: String,
    epoch: u64,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cek = reg.resolve_sym32_b64(&cek_b64, 64)?;
        let mek = Zeroizing::new(derive_mek(&cek, &channel_id, epoch)?);
        Ok(b64_enc(&mek))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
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
        let raw_pt = b64_dec_secret(&plaintext_b64, MAX_PQC_BLOB_BYTES)?;
        let sha_hex = hex::encode(sha384_bytes(&raw_pt));
        let aad = build_attachment_aad(&channel_id, &attachment_id, is_preview)?;
        let fkey = match file_key_b64 {
            Some(k) => b64_dec_secret(&k, 64)?,
            None => Zeroizing::new(random_bytes_vec(AES256GCM_KEY_LEN)?),
        };
        let nonce = match nonce_b64 {
            Some(n) => b64_dec_capped(&n, 64)?,
            None => random_bytes_vec(AES256GCM_NONCE_LEN)?,
        };
        let should_pad = pad.unwrap_or(false);
        let (body_pt, pad_v) = if should_pad {
            (
                Zeroizing::new(pad_attachment_payload(&raw_pt, max_plaintext_bytes)?),
                CF_PAD_VERSION,
            )
        } else {
            (raw_pt, 0u8)
        };
        let ct = aead_encrypt(&fkey, &nonce, &body_pt, &aad)?;
        Ok(EncryptedAttachmentDto {
            file_key_b64: b64_enc(&fkey),
            nonce_b64: b64_enc(&nonce),
            ciphertext_b64: b64_enc(&ct),
            sha384_hex: sha_hex,
            pad_v,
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

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_encrypt_p2p_signal(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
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
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cek = reg.resolve_sym32_b64(&cek_b64, 64)?;
        let sig_priv = reg.resolve_sig_priv_b64(&sender_ik_sig_priv_b64, MAX_PQC_SMALL_BYTES)?;
        encrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id,
            transfer_id,
            sender_user_id,
            epoch,
            plaintext_b64,
            b64_enc(&sig_priv),
            nonce_b64,
        )
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn pqc_decrypt_p2p_signal(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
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
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cek = reg.resolve_sym32_b64(&cek_b64, 64)?;
        decrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id,
            transfer_id,
            sender_user_id,
            epoch,
            nonce_b64,
            ciphertext_b64,
            sender_sig_b64,
            sender_ik_sig_pub_b64,
        )
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_wrap_vault(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    plaintext_b64: String,
    aad_b64: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    let raw_pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
    let aad = b64_dec_capped(&aad_b64, 1024)?;

    // Prevent raw-key exfiltration oracle: when vault JSON contains CFKHv1 handles,
    // require a strict vault AAD, a KDF-derived VaultWrapKey handle, and either an active
    // onboarding/recovery ceremony lease OR explicit user confirmation via a native dialog.
    let contains_handles = KeyHandleRegistry::vault_json_contains_handles(&raw_pt);
    let mut user_confirmed = false;
    if contains_handles {
        if aad.as_slice() != b"campfire-vault-wrap-v1|password"
            && aad.as_slice() != b"campfire-vault-wrap-v1|recovery"
        {
            return Err("Vault wrapping with key handles requires a standard vault AAD".into());
        }
        // Pre-validate wrap key handle before surfacing any confirmation dialog.
        let _ = reg.resolve_vault_wrap_key_b64(&key_b64)?;
        let within_ceremony = reg.vault_json_has_active_ceremony_lease(&raw_pt)?;
        if !within_ceremony {
            let choice = rfd::AsyncMessageDialog::new()
                .set_title("Confirm Identity Key Export")
                .set_description(
                    "Campfire is requesting to re-encrypt your private identity keys for a vault backup or password/recovery update. Only allow this if you just initiated a password change or recovery key export.",
                )
                .set_level(rfd::MessageLevel::Warning)
                .set_buttons(rfd::MessageButtons::YesNo)
                .set_parent(&window)
                .show()
                .await;
            if choice != rfd::MessageDialogResult::Yes {
                return Err("Vault key export cancelled by user".into());
            }
            user_confirmed = true;
        }
    }

    tokio::task::spawn_blocking(move || {
        let (key, pt) = if contains_handles {
            let wrap_key = reg.resolve_vault_wrap_key_b64(&key_b64)?;
            let unsealed = reg.unseal_vault_json_with_confirmation(&raw_pt, user_confirmed)?;
            (wrap_key, unsealed)
        } else {
            let sym_key = reg.resolve_sym32_b64(&key_b64, 64)?;
            (sym_key, raw_pt)
        };
        let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
        let ct = aead_encrypt(&key, &nonce, &pt, &aad)?;
        let mut out = Vec::with_capacity(nonce.len() + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(b64_enc(&out))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_unwrap_vault(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    blob_b64: String,
    aad_b64: String,
    allow_legacy_empty_aad: Option<bool>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let key = reg.resolve_sym32_b64(&key_b64, 64)?;
        let blob = b64_dec_capped(&blob_b64, MAX_PQC_SMALL_BYTES)?;
        let aad = b64_dec_capped(&aad_b64, 1024)?;
        let pt = Zeroizing::new(unwrap_vault_bytes(
            &key,
            &blob,
            &aad,
            allow_legacy_empty_aad.unwrap_or(false),
        )?);
        Ok(b64_enc(&pt))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

/// Unwrap a vault backup directly into `KeyHandleRegistry`, returning vault JSON whose
/// private key fields (`ik_sig_priv_b64`, `dk_kem_priv_b64`) contain only `CFKHv1` handles.
#[tauri::command]
pub async fn pqc_unwrap_vault_sealed(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    blob_b64: String,
    aad_b64: String,
    allow_legacy_empty_aad: Option<bool>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let key = reg.resolve_sym32_b64(&key_b64, 64)?;
        let blob = b64_dec_capped(&blob_b64, MAX_PQC_SMALL_BYTES)?;
        let aad = b64_dec_capped(&aad_b64, 1024)?;
        let pt = Zeroizing::new(unwrap_vault_bytes(
            &key,
            &blob,
            &aad,
            allow_legacy_empty_aad.unwrap_or(false),
        )?);
        let sealed = reg.seal_vault_json(&pt)?;
        Ok(b64_enc(&sealed))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_encrypt_device_label(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    device_id: String,
    label: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let key = reg.resolve_sym32_b64(&key_b64, 64)?;
        let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
        let aad = build_device_label_aad(&device_id)?;
        let ct = aead_encrypt(&key, &nonce, label.as_bytes(), &aad)?;
        let mut out = Vec::with_capacity(nonce.len() + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(b64_enc(&out))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_decrypt_device_label(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    key_b64: String,
    device_id: String,
    blob_b64: String,
    allow_legacy_empty_aad: Option<bool>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let key = reg.resolve_sym32_b64(&key_b64, 64)?;
        let blob = b64_dec_capped(&blob_b64, 16 * 1024)?;
        decrypt_device_label_bytes(&key, &device_id, &blob, allow_legacy_empty_aad.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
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
        let fkey = b64_dec_secret(&file_key_b64, 64)?;
        let pt = b64_dec_secret(&plaintext_b64, MAX_PQC_SMALL_BYTES)?;
        let nonce_opt = match nonce_b64 {
            Some(n) => Some(b64_dec_capped(&n, 64)?),
            None => None,
        };
        let frame = encode_p2p_chunk(
            &transfer_id,
            &fkey,
            chunk_index,
            &pt,
            is_final,
            nonce_opt.as_deref(),
        )?;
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
        Ok(DecodedChunkDto {
            plaintext_b64: b64_enc(&pt),
            is_final,
        })
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
}

#[tauri::command]
pub async fn pqc_verify_migration_cert(
    window: tauri::WebviewWindow,
    cert_json: String,
    active_stewards_json: String,
    options: Option<VerifyMigrationCertOptionsDto>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(move || {
        let cert: serde_json::Value =
            serde_json::from_str(&cert_json).map_err(|e| format!("Invalid cert JSON: {e}"))?;
        let stewards: serde_json::Value = serde_json::from_str(&active_stewards_json)
            .map_err(|e| format!("Invalid active_stewards JSON: {e}"))?;
        let opts = options.unwrap_or_default();
        let verified = verify_migration_cert(&cert, &stewards, &opts)?;
        serde_json::to_string(&verified).map_err(|e| format!("Serialization error: {e}"))
    })
    .await
    .map_err(|e| format!("Crypto task failed: {e}"))?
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

#[tauri::command]
pub async fn pqc_batch_decrypt_messages(
    window: tauri::WebviewWindow,
    handles: State<'_, KeyHandleRegistry>,
    keys: Vec<BatchDecryptKeyEntryDto>,
    items: Vec<BatchDecryptItemDto>,
) -> Result<tauri::ipc::Response, String> {
    crate::require_main_window(&window)?;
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
    let reg = handles.inner().clone();
    let frame = tokio::task::spawn_blocking(move || batch_decrypt_messages_core(&reg, &keys, &items))
        .await
        .map_err(|e| format!("Batch decrypt task failed: {e}"))??;
    Ok(tauri::ipc::Response::new(frame))
}
