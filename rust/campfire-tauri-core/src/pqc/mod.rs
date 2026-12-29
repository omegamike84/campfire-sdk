//! Pure-Rust CampfireCrypto v1 (`mlkem768-mldsa65-aes256gcm-v1`) implementation.
//!
//! Modularized into `primitives`, `handles`, `envelopes`, `ratchet_scale`, `commands`, and `tests`.
//! Preserves 100% of `campfire_tauri_core::pqc::*` public exports and Tauri commands.

pub mod commands;
pub mod constellation;
pub mod envelopes;
pub mod handles;
pub mod primitives;
pub mod ratchet_scale;

#[cfg(test)]
mod tests;

pub use commands::*;
pub use constellation::*;
pub use envelopes::*;
pub use handles::{
    is_handle_b64, is_handle_bytes, KeyHandleRegistry, StoredSecretKey, CFKH_HANDLE_LEN, CFKH_MAGIC,
};
pub use primitives::*;
pub use ratchet_scale::*;
