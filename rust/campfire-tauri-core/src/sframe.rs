//! Bit-exact LiveKit SFrame v1 audio frame encryption/decryption (AES-128-GCM).
//!
//! Matches `livekit-client/src/e2ee/worker/FrameCryptor.ts` and `dist/core/e2ee/{constants,utils}.mjs`:
//! - Salt: `b"LKFrameEncryptionKey"`
//! - HKDF-SHA256 info: `[0u8; 128]` (128 zero bytes)
//! - Key size: 16 bytes (AES-128-GCM)
//! - Ratchet step: HKDF-SHA256 expand to 32 bytes with same salt & info
//! - IV (12 bytes BE): `ssrc || timestamp || (timestamp - (send_count % 0xffff))`
//! - Opus unencrypted header (AAD): first 1 byte (Opus TOC byte)
//! - Wire layout: `aad(1B) || ciphertext_with_16B_tag || iv(12B) || [12u8, key_index]`
//! - Empty frames (`len == 0`) pass through unencrypted (DTX).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const LIVEKIT_SFRAME_SALT: &[u8] = b"LKFrameEncryptionKey";
pub const LIVEKIT_SFRAME_HKDF_INFO: [u8; 128] = [0u8; 128];
pub const LIVEKIT_SFRAME_IV_LEN: usize = 12;
pub const LIVEKIT_SFRAME_TAG_LEN: usize = 16;
pub const LIVEKIT_SFRAME_OPUS_HEADER_LEN: usize = 1;
pub const LIVEKIT_SFRAME_KEYRING_SIZE: usize = 16;
pub const LIVEKIT_SFRAME_DEFAULT_RATCHET_WINDOW: usize = 8;

const TRAILER_LEN: usize = 2; // [iv_len(12), key_index]
const MIN_ENCRYPTED_AUDIO_LEN: usize =
    LIVEKIT_SFRAME_OPUS_HEADER_LEN + LIVEKIT_SFRAME_TAG_LEN + LIVEKIT_SFRAME_IV_LEN + TRAILER_LEN;

/// Derive the 16-byte AES-128-GCM encryption key from raw SFrame key material.
pub fn derive_sframe_aes128_key(material: &[u8]) -> Result<Zeroizing<[u8; 16]>, String> {
    if material.is_empty() {
        return Err("SFrame key material must not be empty".into());
    }
    let hk = Hkdf::<Sha256>::new(Some(LIVEKIT_SFRAME_SALT), material);
    let mut key = Zeroizing::new([0u8; 16]);
    hk.expand(&LIVEKIT_SFRAME_HKDF_INFO, key.as_mut())
        .map_err(|e| format!("HKDF-SHA256 expand failed for SFrame key: {e}"))?;
    Ok(key)
}

/// Perform one forward key ratchet step (HKDF-SHA256 to 32 bytes).
pub fn ratchet_sframe_key_material(material: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    if material.is_empty() {
        return Err("SFrame key material must not be empty".into());
    }
    let hk = Hkdf::<Sha256>::new(Some(LIVEKIT_SFRAME_SALT), material);
    let mut next = Zeroizing::new([0u8; 32]);
    hk.expand(&LIVEKIT_SFRAME_HKDF_INFO, next.as_mut())
        .map_err(|e| format!("HKDF-SHA256 ratchet failed for SFrame key: {e}"))?;
    Ok(next)
}

/// Build the 12-byte big-endian LiveKit SFrame IV.
pub fn make_sframe_iv(ssrc: u32, timestamp: u32, send_count: u32) -> [u8; LIVEKIT_SFRAME_IV_LEN] {
    let mut iv = [0u8; LIVEKIT_SFRAME_IV_LEN];
    iv[0..4].copy_from_slice(&ssrc.to_be_bytes());
    iv[4..8].copy_from_slice(&timestamp.to_be_bytes());
    iv[8..12].copy_from_slice(&timestamp.wrapping_sub(send_count % 0xffff).to_be_bytes());
    iv
}

/// Zeroizing keyring storing up to 16 key-index slots of 32-byte key material.
pub struct SFrameKeyRing {
    slots: [Option<Zeroizing<Vec<u8>>>; LIVEKIT_SFRAME_KEYRING_SIZE],
    ratchet_window: usize,
}

impl Default for SFrameKeyRing {
    fn default() -> Self {
        Self::new(LIVEKIT_SFRAME_DEFAULT_RATCHET_WINDOW)
    }
}

impl SFrameKeyRing {
    pub fn new(ratchet_window: usize) -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            ratchet_window,
        }
    }

    pub fn set_key(&mut self, key_index: u8, material: &[u8]) -> Result<(), String> {
        if material.is_empty() {
            return Err("SFrame key material must not be empty".into());
        }
        let slot = (key_index as usize) % LIVEKIT_SFRAME_KEYRING_SIZE;
        self.slots[slot] = Some(Zeroizing::new(material.to_vec()));
        Ok(())
    }

    pub fn get_key(&self, key_index: u8) -> Option<&[u8]> {
        let slot = (key_index as usize) % LIVEKIT_SFRAME_KEYRING_SIZE;
        self.slots[slot].as_deref().map(|v| v.as_slice())
    }

    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
    }

    pub fn ratchet_window(&self) -> usize {
        self.ratchet_window
    }

    /// Encrypt an Opus audio frame with the material stored at `key_index`.
    pub fn encrypt_audio_frame(
        &self,
        key_index: u8,
        ssrc: u32,
        timestamp: u32,
        send_count: u32,
        frame: &[u8],
    ) -> Result<Vec<u8>, String> {
        let material = self
            .get_key(key_index)
            .ok_or_else(|| format!("SFrame key missing for index {key_index}"))?;
        encrypt_audio_frame(material, key_index, ssrc, timestamp, send_count, frame)
    }

    /// Decrypt an Opus audio frame using the stored key at the trailer's `key_index`.
    /// On AEAD failure, probes up to `ratchet_window` forward ratchet steps and only
    /// commits the ratcheted key into the ring after authentication succeeds.
    pub fn decrypt_audio_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, String> {
        if frame.is_empty() {
            return Ok(Vec::new());
        }
        if frame.len() < MIN_ENCRYPTED_AUDIO_LEN {
            return Err("SFrame audio frame too short".into());
        }
        let iv_len = frame[frame.len() - 2] as usize;
        if iv_len != LIVEKIT_SFRAME_IV_LEN {
            return Err(format!("SFrame unsupported IV length: {iv_len}"));
        }
        let key_index = frame[frame.len() - 1];
        let slot = (key_index as usize) % LIVEKIT_SFRAME_KEYRING_SIZE;
        let base_material = self.slots[slot]
            .as_ref()
            .ok_or_else(|| format!("SFrame key missing for index {key_index}"))?
            .clone();

        if let Ok(plain) = decrypt_audio_frame(&base_material, frame) {
            return Ok(plain);
        }

        let mut candidate = base_material;
        for _ in 0..self.ratchet_window {
            let next = ratchet_sframe_key_material(&candidate)?;
            if let Ok(plain) = decrypt_audio_frame(&next[..], frame) {
                self.slots[slot] = Some(Zeroizing::new(next.to_vec()));
                return Ok(plain);
            }
            candidate = Zeroizing::new(next.to_vec());
        }

        Err("SFrame audio frame decryption failed (invalid tag or key)".into())
    }
}

/// Encrypt a single Opus audio frame using LiveKit SFrame v1 (AES-128-GCM).
pub fn encrypt_audio_frame(
    material: &[u8],
    key_index: u8,
    ssrc: u32,
    timestamp: u32,
    send_count: u32,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    if frame.is_empty() {
        return Ok(Vec::new());
    }
    let key = derive_sframe_aes128_key(material)?;
    let cipher = Aes128Gcm::new_from_slice(&key[..])
        .map_err(|e| format!("Failed to initialize AES-128-GCM cipher: {e}"))?;
    let iv = make_sframe_iv(ssrc, timestamp, send_count);
    let nonce = Nonce::from_slice(&iv);
    let aad = &frame[..LIVEKIT_SFRAME_OPUS_HEADER_LEN];
    let plaintext = &frame[LIVEKIT_SFRAME_OPUS_HEADER_LEN..];

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "SFrame AES-128-GCM encryption failed".to_string())?;

    let mut out = Vec::with_capacity(
        aad.len() + ciphertext.len() + LIVEKIT_SFRAME_IV_LEN + TRAILER_LEN,
    );
    out.extend_from_slice(aad);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&iv);
    out.push(LIVEKIT_SFRAME_IV_LEN as u8);
    out.push(key_index);
    Ok(out)
}

/// Decrypt a single Opus audio frame using LiveKit SFrame v1 (AES-128-GCM).
pub fn decrypt_audio_frame(material: &[u8], frame: &[u8]) -> Result<Vec<u8>, String> {
    if frame.is_empty() {
        return Ok(Vec::new());
    }
    if frame.len() < MIN_ENCRYPTED_AUDIO_LEN {
        return Err("SFrame audio frame too short".into());
    }
    let iv_len = frame[frame.len() - 2] as usize;
    if iv_len != LIVEKIT_SFRAME_IV_LEN {
        return Err(format!("SFrame unsupported IV length: {iv_len}"));
    }
    let iv_start = frame.len() - TRAILER_LEN - LIVEKIT_SFRAME_IV_LEN;
    let aad = &frame[..LIVEKIT_SFRAME_OPUS_HEADER_LEN];
    let ciphertext = &frame[LIVEKIT_SFRAME_OPUS_HEADER_LEN..iv_start];
    let iv = &frame[iv_start..iv_start + LIVEKIT_SFRAME_IV_LEN];

    let key = derive_sframe_aes128_key(material)?;
    let cipher = Aes128Gcm::new_from_slice(&key[..])
        .map_err(|e| format!("Failed to initialize AES-128-GCM cipher: {e}"))?;
    let nonce = Nonce::from_slice(iv);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "SFrame AES-128-GCM authentication failed".to_string())?;

    let mut out = Vec::with_capacity(aad.len() + plaintext.len());
    out.extend_from_slice(aad);
    out.extend_from_slice(&plaintext);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_sframe_v1_audio_vector_roundtrips() {
        let material = [0x11u8; 32];
        let ssrc = 0x0102_0304u32;
        let timestamp = 48_000u32;
        let send_count = 7u32;
        let key_index = 0u8;
        let opus_frame = [0xFCu8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

        let key = derive_sframe_aes128_key(&material).expect("key");
        let iv = make_sframe_iv(ssrc, timestamp, send_count);
        let encrypted = encrypt_audio_frame(&material, key_index, ssrc, timestamp, send_count, &opus_frame)
            .expect("encrypt");

        println!("SFRAME_KEY_HEX={}", hex::encode(*key));
        println!("SFRAME_IV_HEX={}", hex::encode(iv));
        println!("SFRAME_ENC_HEX={}", hex::encode(&encrypted));

        assert_eq!(encrypted[0], 0xFC); // Opus TOC header stays unencrypted
        assert_eq!(encrypted[encrypted.len() - 2], 12);
        assert_eq!(encrypted[encrypted.len() - 1], key_index);
        assert_eq!(encrypted.len(), opus_frame.len() + 16 + 12 + 2);

        let decrypted = decrypt_audio_frame(&material, &encrypted).expect("decrypt");
        assert_eq!(decrypted, opus_frame);

        // Tampering with unencrypted TOC byte (AAD) must fail authentication.
        let mut tampered_aad = encrypted.clone();
        tampered_aad[0] ^= 0x01;
        assert!(decrypt_audio_frame(&material, &tampered_aad).is_err());

        // Tampering with ciphertext must fail authentication.
        let mut tampered_ct = encrypted.clone();
        tampered_ct[2] ^= 0x80;
        assert!(decrypt_audio_frame(&material, &tampered_ct).is_err());
    }

    #[test]
    fn empty_dtx_frame_passes_through_unencrypted() {
        let material = [0x22u8; 32];
        let enc = encrypt_audio_frame(&material, 0, 1, 2, 3, &[]).expect("empty enc");
        assert!(enc.is_empty());
        let dec = decrypt_audio_frame(&material, &[]).expect("empty dec");
        assert!(dec.is_empty());
    }

    #[test]
    fn keyring_ratchet_window_commits_only_on_success() {
        let initial = [0x33u8; 32];
        let r1 = ratchet_sframe_key_material(&initial).expect("r1");
        let r2 = ratchet_sframe_key_material(&r1[..]).expect("r2");

        let mut ring = SFrameKeyRing::new(4);
        ring.set_key(3, &initial).expect("set key");

        let frame_r2 = encrypt_audio_frame(&r2[..], 3, 99, 960, 1, &[0xFC, 0xAA, 0xBB, 0xCC])
            .expect("enc r2");
        let bad_frame = vec![0xFCu8; 40];

        // Bad frame must NOT mutate slot 3.
        assert!(ring.decrypt_audio_frame(&[&bad_frame[..38], &[12, 3]].concat()).is_err());
        assert_eq!(ring.get_key(3), Some(&initial[..]));

        // Valid r2 frame succeeds and advances slot 3 to r2.
        let dec = ring.decrypt_audio_frame(&frame_r2).expect("dec r2");
        assert_eq!(dec, vec![0xFC, 0xAA, 0xBB, 0xCC]);
        assert_eq!(ring.get_key(3), Some(&r2[..]));
    }

    #[test]
    fn rejects_invalid_iv_len_and_short_frames() {
        let material = [0x44u8; 32];
        assert!(decrypt_audio_frame(&material, &[0xFC; 30]).is_err());
        let mut wrong_iv = vec![0xFCu8; 35];
        wrong_iv[33] = 8; // not 12
        wrong_iv[34] = 0;
        assert!(decrypt_audio_frame(&material, &wrong_iv).is_err());
    }
}
