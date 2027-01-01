//! Phase 15 Immortal Communities: canonical JSON, migration certs, quorum updates & replication log.

use super::primitives::*;
use serde::Deserialize;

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

fn b64_dec_strict_exact(s: &str, expected_len: usize, field: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() || s != s.trim() {
        return Err(format!("{field} must be non-empty base64 without surrounding whitespace"));
    }
    let expected_b64_len = expected_len.div_ceil(3) * 4;
    if s.len() != expected_b64_len {
        return Err(format!("{field} has invalid base64 length"));
    }
    let decoded = b64_dec_capped(s, MAX_PQC_SMALL_BYTES)
        .map_err(|_| format!("{field} is not valid base64"))?;
    if decoded.len() != expected_len {
        return Err(format!("{field} must be {expected_len} bytes, got {}", decoded.len()));
    }
    Ok(decoded)
}

fn validate_migration_api_base_url(
    value: &serde_json::Value,
    new_domain: &str,
    allow_loopback_http: bool,
) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| "new_api_base_url must be a string".to_string())?;
    if s.is_empty()
        || s != s.trim()
        || s.contains('\\')
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("new_api_base_url must not contain whitespace, backslashes, or control chars".into());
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
    let norm_dom = new_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if host != norm_dom && !host.ends_with(&format!(".{norm_dom}")) {
        return Err(format!(
            "new_api_base_url host '{host}' does not match new_domain '{norm_dom}'"
        ));
    }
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
        if s.len() < 20 || s.len() > 32 || s != s.trim() {
            return Err("issued_at ISO-8601 string is invalid".into());
        }
        let b = s.as_bytes();
        let all_digits = |sl: &[u8]| !sl.is_empty() && sl.iter().all(|c| c.is_ascii_digit());
        if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
            return Err("issued_at must be UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)".into());
        }
        if !all_digits(&b[0..4])
            || !all_digits(&b[5..7])
            || !all_digits(&b[8..10])
            || !all_digits(&b[11..13])
            || !all_digits(&b[14..16])
            || !all_digits(&b[17..19])
        {
            return Err("issued_at contains non-digit date/time component".into());
        }
        let year: i64 = s[0..4].parse().map_err(|_| "invalid year")?;
        let month: u32 = s[5..7].parse().map_err(|_| "invalid month")?;
        let day: u32 = s[8..10].parse().map_err(|_| "invalid day")?;
        let hour: u32 = s[11..13].parse().map_err(|_| "invalid hour")?;
        let min: u32 = s[14..16].parse().map_err(|_| "invalid minute")?;
        let sec: u32 = s[17..19].parse().map_err(|_| "invalid second")?;
        let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        let max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => if is_leap { 29 } else { 28 },
            _ => return Err("issued_at month out of range".into()),
        };
        if year < 1970 || !(1..=max_day).contains(&day) || hour > 23 || min > 59 || sec > 59 {
            return Err("issued_at calendar/time value out of range".into());
        }
        let mut idx = 19;
        if idx < b.len() && b[idx] == b'.' {
            idx += 1;
            let start = idx;
            while idx < b.len() && b[idx].is_ascii_digit() {
                idx += 1;
            }
            let frac_len = idx - start;
            if frac_len == 0 || frac_len > 6 {
                return Err("issued_at fractional seconds must be 1..=6 digits".into());
            }
        }
        let tz = &s[idx..];
        if tz != "Z" && tz != "+00:00" {
            return Err("issued_at must use UTC timezone ('Z' or '+00:00')".into());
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
            if arr.is_empty() || arr.len() > MAX_COMMUNITY_STEWARDS {
                return Err(format!(
                    "active_stewards array length must be in 1..={MAX_COMMUNITY_STEWARDS}"
                ));
            }
            for item in arr {
                let (pub_bytes, claimed_fp) = match item {
                    serde_json::Value::String(b64) => {
                        (b64_dec_strict_exact(b64, HYBRID_SIG_PUB_LEN, "steward_sig_pub")?, None)
                    }
                    serde_json::Value::Object(obj) => {
                        let pub_b64 = obj
                            .get("steward_sig_pub")
                            .or_else(|| obj.get("steward_sig_pub_b64"))
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| "Steward object missing steward_sig_pub".to_string())?;
                        let pb = b64_dec_strict_exact(pub_b64, HYBRID_SIG_PUB_LEN, "steward_sig_pub")?;
                        let fp_opt = match obj.get("steward_sig_fp") {
                            None | Some(serde_json::Value::Null) => None,
                            Some(serde_json::Value::String(s)) => Some(s.as_str()),
                            Some(_) => return Err("steward_sig_fp must be a string".into()),
                        };
                        (pb, fp_opt)
                    }
                    _ => return Err("Active steward entry must be base64 string or object".into()),
                };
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
            if map.is_empty() || map.len() > MAX_COMMUNITY_STEWARDS {
                return Err(format!(
                    "active_stewards object length must be in 1..={MAX_COMMUNITY_STEWARDS}"
                ));
            }
            for (raw_fp, raw_pub) in map {
                if !is_hex_sha384(raw_fp, false) {
                    return Err(format!("Invalid steward fingerprint key: {raw_fp}"));
                }
                let fp = raw_fp.to_ascii_lowercase();
                let pub_b64 = raw_pub
                    .as_str()
                    .ok_or_else(|| "Steward map value must be base64 string".to_string())?;
                let pub_bytes = b64_dec_strict_exact(pub_b64, HYBRID_SIG_PUB_LEN, "steward_sig_pub")?;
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
    if required_threshold < 1 {
        return Err(format!("{label} required_threshold must be >= 1"));
    }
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
        let sig_bytes = b64_dec_strict_exact(sig_b64, HYBRID_SIG_LEN, "quorum signature")
            .map_err(|_| format!("{label} invalid base64 signature for steward {fp}"))?;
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
    if threshold < 1 || threshold > steward_map.len() || steward_map.len() > MAX_COMMUNITY_STEWARDS {
        return Err(format!(
            "Must satisfy 1 <= threshold <= len(stewards) <= {MAX_COMMUNITY_STEWARDS}, got threshold={threshold}, count={}",
            steward_map.len()
        ));
    }
    let cid = rec["community_id"]
        .as_str()
        .ok_or_else(|| "community_id must be a string".to_string())?;
    if !is_hex_sha384(cid, true) {
        return Err(format!("Migration cert invalid community_id: {cid}"));
    }
    if let (Some(exp_cid), Some(_exp_t)) = (&opts.expected_community_id, opts.expected_threshold) {
        if !is_hex_sha384(exp_cid, false) || cid != exp_cid.to_ascii_lowercase() {
            return Err("Migration cert community_id does not match expected root".into());
        }
    } else {
        let active_fps: Vec<String> = steward_map.keys().cloned().collect();
        let computed_cid = compute_community_id(threshold, &active_fps)?;
        if cid != computed_cid {
            return Err(format!(
                "Migration cert community_id mismatch: got {cid}, expected {computed_cid}"
            ));
        }
        if let Some(exp_cid) = &opts.expected_community_id {
            if !is_hex_sha384(exp_cid, false) || cid != exp_cid.to_ascii_lowercase() {
                return Err("Migration cert community_id does not match expected root".into());
            }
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
    let _api_url =
        validate_migration_api_base_url(&rec["new_api_base_url"], &new_dom, opts.allow_loopback_http)?;
    let new_pub_b64 = rec["new_server_sig_pub"]
        .as_str()
        .ok_or_else(|| "new_server_sig_pub must be a string".to_string())?;
    let new_pub = b64_dec_strict_exact(new_pub_b64, HYBRID_SIG_PUB_LEN, "new_server_sig_pub")?;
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
    if old_threshold < 1 || old_threshold > steward_map.len() || steward_map.len() > MAX_COMMUNITY_STEWARDS {
        return Err("Invalid old_threshold / current_stewards count".into());
    }
    let cid = rec["community_id"]
        .as_str()
        .ok_or_else(|| "community_id must be a string".to_string())?;
    if !is_hex_sha384(cid, true) {
        return Err("Quorum update invalid community_id".into());
    }
    if let Some(exp_cid) = expected_community_id {
        if !is_hex_sha384(exp_cid, false) || cid != exp_cid.to_ascii_lowercase() {
            return Err("Quorum update community_id does not match expected root".into());
        }
    } else {
        let active_fps: Vec<String> = steward_map.keys().cloned().collect();
        let computed_cid = compute_community_id(old_threshold, &active_fps)?;
        if cid != computed_cid {
            return Err("Quorum update community_id mismatch".into());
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
        let pb = b64_dec_strict_exact(pub_b64, HYBRID_SIG_PUB_LEN, "new_stewards.steward_sig_pub")?;
        if sha384_hex(&pb) != fp {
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
        let sig_bytes = b64_dec_strict_exact(sig_b64, HYBRID_SIG_LEN, "server_sig")?;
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

