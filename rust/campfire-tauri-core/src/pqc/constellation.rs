//! Phase 19 — Constellation Supernode Mesh verification helpers (pure Rust).
//!
//! Byte-for-byte compatible with `campfire-sdk/vectors/pqc_constellation_v1_vectors.json`.

use super::primitives::{hybrid_verify, sha384_bytes, HYBRID_SIG_LEN, HYBRID_SIG_PUB_LEN};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::Value;
use std::collections::HashSet;

pub const CONSTELLATION_VOUCHER_SIG_DOMAIN: &[u8] = b"campfire-constellation-voucher-v1|";
pub const CONSTELLATION_ROSTER_SIG_DOMAIN: &[u8] = b"campfire-constellation-roster-v1|";
pub const CONSTELLATION_MESH_SYNC_SIG_DOMAIN: &[u8] = b"campfire-constellation-mesh-sync-v1|";
pub const CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN: &[u8] =
    b"campfire-constellation-locator-v1|";

pub const MAX_CONSTELLATION_VOUCHER_TTL_SECONDS: i64 = 43200;
pub const MAX_MESH_ROSTER_TTL_SECONDS: i64 = 7 * 86400;
pub const MAX_MESH_ROSTER_PEERS: usize = 16;
pub const MAX_SYNC_TOMBSTONES: usize = 500;
pub const MAX_SYNC_LOCATORS: usize = 1000;

fn is_hex96(s: &str) -> bool {
    s.len() == 96 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_http_url(raw: &str) -> bool {
    let cleaned = raw.trim();
    if cleaned.is_empty()
        || cleaned != raw
        || cleaned.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(cleaned) else {
        return false;
    };
    matches!(parsed.scheme(), "https" | "http")
        && parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false)
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

fn decode_b64_exact(raw: &Value, expected_len: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = raw
        .as_str()
        .ok_or_else(|| format!("{field} must be a base64 string"))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} must be non-empty"));
    }
    let expected_b64_len = expected_len.div_ceil(3) * 4;
    if trimmed.len() != expected_b64_len {
        return Err(format!("{field} has invalid base64 length"));
    }
    let decoded = B64
        .decode(trimmed)
        .map_err(|_| format!("{field} is not valid base64"))?;
    if decoded.len() != expected_len {
        return Err(format!(
            "{field} must be {expected_len} bytes, got {}",
            decoded.len()
        ));
    }
    Ok(decoded)
}

fn push_ascii_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
}

fn write_canonical_ascii(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => push_ascii_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_ascii(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_ascii_json_string(k, out);
                out.push(':');
                write_canonical_ascii(&map[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Produce canonical compact sorted-key ASCII JSON matching PROTOCOL.md.
pub fn canonical_json_compact_ascii(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_canonical_ascii(value, &mut out)?;
    Ok(out.into_bytes())
}

pub fn verify_constellation_voucher(
    envelope: &Value,
    issuer_sig_pub: &[u8],
    now: i64,
    max_clock_skew_seconds: i64,
) -> Result<Value, String> {
    if max_clock_skew_seconds < 0 {
        return Err("max_clock_skew_seconds must be non-negative".into());
    }
    let obj = envelope
        .as_object()
        .ok_or("Voucher envelope must be an object")?;
    let voucher = obj
        .get("voucher")
        .ok_or("Missing voucher payload")?;
    let vmap = voucher
        .as_object()
        .ok_or("Voucher payload must be an object")?;
    if vmap.get("v").and_then(Value::as_i64) != Some(1) {
        return Err("Unsupported voucher version".into());
    }
    let issuer_id = vmap
        .get("issuer_nexus_id")
        .and_then(Value::as_str)
        .ok_or("Invalid issuer_nexus_id")?;
    if !is_hex96(issuer_id) || issuer_id != hex::encode(sha384_bytes(issuer_sig_pub)) {
        return Err("issuer_nexus_id does not match issuer public key".into());
    }
    let issuer_url = vmap
        .get("issuer_nexus_url")
        .and_then(Value::as_str)
        .ok_or("Invalid issuer_nexus_url")?;
    let api_url = vmap
        .get("api_base_url")
        .and_then(Value::as_str)
        .ok_or("Invalid api_base_url")?;
    if !is_http_url(issuer_url) || !is_http_url(api_url) {
        return Err("Voucher URL must be http(s)".into());
    }
    let domain = vmap
        .get("domain")
        .and_then(Value::as_str)
        .ok_or("Voucher domain must be a string")?;
    if domain.trim().is_empty() {
        return Err("Voucher domain must be non-empty".into());
    }
    let fp = vmap
        .get("server_sig_fingerprint_sha384")
        .and_then(Value::as_str)
        .ok_or("Invalid server_sig_fingerprint_sha384")?;
    if !is_hex96(fp) {
        return Err("Invalid server_sig_fingerprint_sha384".into());
    }
    if let Some(cid) = vmap.get("community_id") {
        if !cid.is_null() {
            let cid_s = cid.as_str().ok_or("Invalid community_id")?;
            if !is_hex96(cid_s) {
                return Err("Invalid community_id".into());
            }
        }
    }
    let issued_at = vmap
        .get("issued_at")
        .and_then(Value::as_i64)
        .ok_or("issued_at must be an integer")?;
    let expires_at = vmap
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or("expires_at must be an integer")?;
    if !matches!(expires_at.checked_sub(issued_at), Some(ttl) if ttl > 0 && ttl <= MAX_CONSTELLATION_VOUCHER_TTL_SECONDS) {
        return Err("Invalid voucher TTL bounds".into());
    }
    if issued_at > now.saturating_add(max_clock_skew_seconds) {
        return Err("Voucher issued_at is too far in the future".into());
    }
    if expires_at < now.saturating_sub(max_clock_skew_seconds) {
        return Err("Voucher has expired".into());
    }
    let sig_val = obj.get("signature").ok_or("Missing voucher.signature")?;
    let sig_bytes = decode_b64_exact(sig_val, HYBRID_SIG_LEN, "voucher.signature")?;
    let msg = canonical_json_compact_ascii(voucher)?;
    if !hybrid_verify(issuer_sig_pub, CONSTELLATION_VOUCHER_SIG_DOMAIN, &msg, &sig_bytes) {
        return Err("Invalid ConstellationVoucher hybrid signature".into());
    }
    Ok(voucher.clone())
}

pub fn verify_constellation_mesh_roster(
    envelope: &Value,
    issuer_sig_pub: &[u8],
    now: i64,
    max_clock_skew_seconds: i64,
) -> Result<Value, String> {
    if max_clock_skew_seconds < 0 {
        return Err("max_clock_skew_seconds must be non-negative".into());
    }
    let obj = envelope
        .as_object()
        .ok_or("Roster envelope must be an object")?;
    let roster = obj.get("roster").ok_or("Missing roster payload")?;
    let rmap = roster
        .as_object()
        .ok_or("Roster payload must be an object")?;
    if rmap.get("v").and_then(Value::as_i64) != Some(1) {
        return Err("Unsupported roster version".into());
    }
    let nexus_id = rmap
        .get("nexus_id")
        .and_then(Value::as_str)
        .ok_or("Invalid roster nexus_id")?;
    if !is_hex96(nexus_id) || nexus_id != hex::encode(sha384_bytes(issuer_sig_pub)) {
        return Err("Roster nexus_id does not match issuer key".into());
    }
    let nexus_url = rmap
        .get("nexus_url")
        .and_then(Value::as_str)
        .ok_or("Invalid roster.nexus_url")?;
    if !is_http_url(nexus_url) {
        return Err("roster.nexus_url must be http(s)".into());
    }
    let issued_at = rmap
        .get("issued_at")
        .and_then(Value::as_i64)
        .ok_or("roster.issued_at must be an integer")?;
    let expires_at = rmap
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or("roster.expires_at must be an integer")?;
    if !matches!(expires_at.checked_sub(issued_at), Some(ttl) if ttl > 0 && ttl <= MAX_MESH_ROSTER_TTL_SECONDS) {
        return Err("Invalid roster TTL bounds".into());
    }
    if issued_at > now.saturating_add(max_clock_skew_seconds) {
        return Err("Roster issued_at is too far in the future".into());
    }
    if expires_at < now.saturating_sub(max_clock_skew_seconds) {
        return Err("Roster has expired".into());
    }
    let peers = rmap
        .get("peers")
        .and_then(Value::as_array)
        .ok_or("Invalid roster peers list")?;
    if peers.len() > MAX_MESH_ROSTER_PEERS {
        return Err("Too many roster peers".into());
    }
    let mut seen = HashSet::new();
    for p in peers {
        let pmap = p.as_object().ok_or("Each roster peer must be an object")?;
        let pid = pmap
            .get("nexus_id")
            .and_then(Value::as_str)
            .ok_or("Invalid peer nexus_id")?;
        if !is_hex96(pid) || pid == nexus_id || !seen.insert(pid.to_string()) {
            return Err("Invalid, duplicate, or self-referencing peer in roster".into());
        }
        let purl = pmap
            .get("url")
            .and_then(Value::as_str)
            .ok_or("Invalid peer.url")?;
        if !is_http_url(purl) {
            return Err("peer.url must be http(s)".into());
        }
        let pub_val = pmap
            .get("nexus_sig_pub")
            .ok_or("Missing peer.nexus_sig_pub")?;
        let pub_raw = decode_b64_exact(pub_val, HYBRID_SIG_PUB_LEN, "peer.nexus_sig_pub")?;
        if hex::encode(sha384_bytes(&pub_raw)) != pid {
            return Err("Roster peer nexus_id does not match peer pubkey".into());
        }
        if !pmap.get("accept_failover").map(Value::is_boolean).unwrap_or(false) {
            return Err("peer.accept_failover must be boolean".into());
        }
    }
    let sig_val = obj.get("signature").ok_or("Missing roster.signature")?;
    let sig_bytes = decode_b64_exact(sig_val, HYBRID_SIG_LEN, "roster.signature")?;
    let msg = canonical_json_compact_ascii(roster)?;
    if !hybrid_verify(issuer_sig_pub, CONSTELLATION_ROSTER_SIG_DOMAIN, &msg, &sig_bytes) {
        return Err("Invalid ConstellationMeshRoster hybrid signature".into());
    }
    Ok(roster.clone())
}

pub fn verify_mesh_sync_payload(
    payload: &Value,
    sig_val: &Value,
    sender_sig_pub: &[u8],
    now: i64,
    max_clock_skew_seconds: i64,
) -> Result<Value, String> {
    if max_clock_skew_seconds < 0 {
        return Err("max_clock_skew_seconds must be non-negative".into());
    }
    let pmap = payload
        .as_object()
        .ok_or("Sync payload must be an object")?;
    if pmap.get("v").and_then(Value::as_i64) != Some(1) {
        return Err("Unsupported sync payload version".into());
    }
    let sender_id = pmap
        .get("sender_nexus_id")
        .and_then(Value::as_str)
        .ok_or("Invalid sender_nexus_id")?;
    if !is_hex96(sender_id) || sender_id != hex::encode(sha384_bytes(sender_sig_pub)) {
        return Err("sender_nexus_id does not match sender key".into());
    }
    let sender_url = pmap
        .get("sender_nexus_url")
        .and_then(Value::as_str)
        .ok_or("Invalid sender_nexus_url")?;
    if !is_http_url(sender_url) {
        return Err("sender_nexus_url must be http(s)".into());
    }
    let ts = pmap
        .get("timestamp")
        .and_then(Value::as_i64)
        .ok_or("Sync timestamp must be an integer")?;
    if now.abs_diff(ts) > (max_clock_skew_seconds as u64) {
        return Err("Sync payload timestamp outside clock skew window".into());
    }
    let nonce = pmap
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or("Invalid sync nonce")?;
    if nonce.len() < 8 || nonce.len() > 128 {
        return Err("Invalid sync nonce length".into());
    }
    let tombs = pmap
        .get("delisted_tombstones")
        .and_then(Value::as_array)
        .ok_or("Invalid delisted_tombstones list")?;
    let locs = pmap
        .get("locators")
        .and_then(Value::as_array)
        .ok_or("Invalid locators list")?;
    if tombs.len() > MAX_SYNC_TOMBSTONES || locs.len() > MAX_SYNC_LOCATORS {
        return Err("Mesh sync batch exceeds maximum item limits".into());
    }
    let sig_bytes = decode_b64_exact(sig_val, HYBRID_SIG_LEN, "sync.signature")?;
    let msg = canonical_json_compact_ascii(payload)?;
    if !hybrid_verify(sender_sig_pub, CONSTELLATION_MESH_SYNC_SIG_DOMAIN, &msg, &sig_bytes) {
        return Err("Invalid ConstellationMeshSyncPayload hybrid signature".into());
    }
    Ok(payload.clone())
}

pub fn verify_locator_attestation(
    envelope: &Value,
    now: i64,
    max_clock_skew_seconds: i64,
) -> Result<Value, String> {
    if max_clock_skew_seconds < 0 {
        return Err("max_clock_skew_seconds must be non-negative".into());
    }
    let env = envelope
        .as_object()
        .ok_or("Locator attestation envelope must be an object")?;
    let att = env
        .get("attestation")
        .ok_or("Locator attestation payload missing")?;
    let amap = att
        .as_object()
        .ok_or("Locator attestation payload must be an object")?;
    if amap.get("v").and_then(Value::as_i64) != Some(1) {
        return Err("Unsupported locator attestation version".into());
    }
    let domain = amap
        .get("domain")
        .and_then(Value::as_str)
        .filter(|s| !s.chars().any(|c| c.is_control() || c.is_whitespace()))
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or("Locator attestation domain must be non-empty")?;
    if let Some(cid) = amap.get("community_id") {
        if !cid.is_null() {
            let cid_s = cid.as_str().ok_or("Invalid community_id")?;
            if !is_hex96(cid_s) {
                return Err("Invalid community_id".into());
            }
        }
    }
    let api_url = amap
        .get("api_base_url")
        .and_then(Value::as_str)
        .ok_or("Invalid attestation.api_base_url")?;
    if !is_http_url(api_url) {
        return Err("attestation.api_base_url must be http(s)".into());
    }
    let parsed_host = url::Url::parse(api_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()))
        .unwrap_or_default();
    if parsed_host.is_empty()
        || (parsed_host != domain && !parsed_host.ends_with(&format!(".{domain}")))
    {
        return Err("Locator attestation api_base_url host mismatch".into());
    }
    let pub_val = amap
        .get("server_sig_pub")
        .ok_or("Missing attestation.server_sig_pub")?;
    let pub_bytes = decode_b64_exact(pub_val, HYBRID_SIG_PUB_LEN, "attestation.server_sig_pub")?;
    let fp = amap
        .get("server_sig_fingerprint_sha384")
        .and_then(Value::as_str)
        .ok_or("Invalid attestation.server_sig_fingerprint_sha384")?;
    if !is_hex96(fp) || fp != hex::encode(sha384_bytes(&pub_bytes)) {
        return Err("Locator attestation pubkey does not match fingerprint".into());
    }
    let issued_at = amap
        .get("issued_at")
        .and_then(Value::as_i64)
        .ok_or("attestation.issued_at must be an integer")?;
    let expires_at = amap
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or("attestation.expires_at must be an integer")?;
    if !matches!(expires_at.checked_sub(issued_at), Some(ttl) if ttl > 0 && ttl <= MAX_CONSTELLATION_VOUCHER_TTL_SECONDS) {
        return Err("Invalid locator attestation TTL bounds".into());
    }
    if issued_at > now.saturating_add(max_clock_skew_seconds)
        || expires_at < now.saturating_sub(max_clock_skew_seconds)
    {
        return Err("Locator attestation expired or not yet valid".into());
    }
    let sig_val = env
        .get("signature")
        .ok_or("Missing attestation.signature")?;
    let sig_bytes = decode_b64_exact(sig_val, HYBRID_SIG_LEN, "attestation.signature")?;
    let msg = canonical_json_compact_ascii(att)?;
    if !hybrid_verify(
        &pub_bytes,
        CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
        &msg,
        &sig_bytes,
    ) {
        return Err("Invalid locator attestation hybrid signature".into());
    }
    Ok(att.clone())
}
