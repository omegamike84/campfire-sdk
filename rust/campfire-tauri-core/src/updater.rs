//! Post-quantum signed desktop auto-updater verifier (`Ed25519 + ML-DSA-65`).
//!
//! Zero new crates — reuses existing `reqwest`, `sha2`, `url`, `base64`, `hex`,
//! `serde`, `serde_json`, and `crate::pqc::primitives::hybrid_verify`.
//!
//! Signed canonical payload format (UTF-8, pipe-delimited):
//!   `version|platform|download_url|sha384|size_bytes|published_at|notes_sha384`
//!   or, when `expires_at` is present (v1.1 freeze protection):
//!   `version|platform|download_url|sha384|size_bytes|published_at|notes_sha384|expires_at`
//! signed under domain prefix `b"campfire-desktop-release-v1|"`.

use crate::fs_stream::ApprovedFilePathsState;
use crate::pqc::primitives::hybrid_verify;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{Manager, State};
use url::Url;

pub const RELEASE_MANIFEST_SIG_DOMAIN: &[u8] = b"campfire-desktop-release-v1|";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_RELEASE_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
/// Warn when a validly signed manifest without `expires_at` is older than 14 days (freeze detection).
pub const MAX_MANIFEST_SOFT_STALE_SECS: i64 = 14 * 86_400;
/// Reject manifests claiming to be published more than 5 minutes in the future.
pub const MAX_MANIFEST_FUTURE_SKEW_SECS: i64 = 300;
const HIGHEST_VERSION_PREF_KEY: &str = "updater_highest_version_seen_v1";

/// Compile-time release signing public key (1984-byte `Ed25519 || ML-DSA-65`).
/// Empty by default in dev builds; CI injects the real release key via
/// `CAMPFIRE_RELEASE_SIGNING_PUB_B64`.
pub const DEFAULT_RELEASE_SIGNING_PUB_B64: Option<&str> = option_env!("CAMPFIRE_RELEASE_SIGNING_PUB_B64");
pub const DEFAULT_RELEASE_MANIFEST_URL: Option<&str> = option_env!("CAMPFIRE_RELEASE_MANIFEST_URL");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SignedReleaseManifest {
    pub version: String,
    pub platform: String,
    pub download_url: String,
    pub sha384: String,
    pub size_bytes: u64,
    pub published_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub release_notes: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VerifiedReleaseInfo {
    pub version: String,
    pub platform: String,
    pub download_url: String,
    pub sha384: String,
    pub size_bytes: u64,
    pub published_at: String,
    pub expires_at: Option<String>,
    pub stale_warning: Option<String>,
    pub release_notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResultDto {
    /// `"up_to_date" | "update_available" | "unconfigured"`
    pub status: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub download_url: Option<String>,
    pub sha384: Option<String>,
    pub size_bytes: Option<u64>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub expires_at: Option<String>,
    pub stale_warning: Option<String>,
    pub verified_signature: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadReleaseResultDto {
    pub saved_path: String,
    pub version: String,
    pub sha384: String,
    pub size_bytes: u64,
    pub verified_signature: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

fn parse_semver(raw: &str) -> Result<ParsedSemver, String> {
    let raw_t = raw.trim();
    let trimmed = raw_t.strip_prefix('v').unwrap_or(raw_t);
    if trimmed.is_empty() || trimmed.contains('|') {
        return Err(format!("Invalid version string: {raw}"));
    }
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => {
            if p.is_empty() || !p.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-') {
                return Err(format!("Invalid prerelease tag in version: {raw}"));
            }
            (c, Some(p.to_string()))
        }
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major = parts
        .next()
        .ok_or_else(|| format!("Missing major version: {raw}"))?
        .parse::<u64>()
        .map_err(|_| format!("Invalid major version: {raw}"))?;
    let minor = parts
        .next()
        .ok_or_else(|| format!("Missing minor version: {raw}"))?
        .parse::<u64>()
        .map_err(|_| format!("Invalid minor version: {raw}"))?;
    let patch = parts
        .next()
        .ok_or_else(|| format!("Missing patch version: {raw}"))?
        .parse::<u64>()
        .map_err(|_| format!("Invalid patch version: {raw}"))?;
    if parts.next().is_some() {
        return Err(format!("Too many version components: {raw}"));
    }
    Ok(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ap), Some(bp)) => {
                if ap == bp {
                    continue;
                }
                let a_num = !ap.is_empty() && ap.bytes().all(|c| c.is_ascii_digit());
                let b_num = !bp.is_empty() && bp.bytes().all(|c| c.is_ascii_digit());
                match (a_num, b_num) {
                    (true, true) => {
                        let an = ap.parse::<u128>().unwrap_or(u128::MAX);
                        let bn = bp.parse::<u128>().unwrap_or(u128::MAX);
                        return an.cmp(&bn).then_with(|| ap.cmp(bp));
                    }
                    (true, false) => return Ordering::Less,
                    (false, true) => return Ordering::Greater,
                    (false, false) => return ap.cmp(bp),
                }
            }
        }
    }
}

fn compare_semver(c: &ParsedSemver, cur: &ParsedSemver) -> std::cmp::Ordering {
    (c.major, c.minor, c.patch)
        .cmp(&(cur.major, cur.minor, cur.patch))
        .then_with(|| match (&c.pre, &cur.pre) {
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, None) => std::cmp::Ordering::Equal,
            (Some(cp), Some(curp)) => compare_prerelease(cp, curp),
        })
}

/// Strictly compare two semver strings (anti-downgrade check).
/// Stable releases rank higher than prereleases of the same `major.minor.patch`.
pub fn is_newer_semver(candidate: &str, current: &str) -> Result<bool, String> {
    let c = parse_semver(candidate)?;
    let cur = parse_semver(current)?;
    Ok(compare_semver(&c, &cur) == std::cmp::Ordering::Greater)
}

pub fn validate_https_url(raw: &str, field_name: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('|') {
        return Err(format!("{field_name} must be a non-empty HTTPS URL without '|'"));
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid {field_name}: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!("{field_name} must use HTTPS (got {})", parsed.scheme()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{field_name} must not contain userinfo credentials"));
    }
    if parsed.host_str().unwrap_or("").is_empty() {
        return Err(format!("{field_name} missing host"));
    }
    Ok(trimmed.to_string())
}

fn sha384_hex(bytes: &[u8]) -> String {
    hex::encode(Sha384::digest(bytes))
}

fn normalize_sha384_hex(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.len() != 96 || !norm.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("sha384 must be a 96-character lowercase hex digest".into());
    }
    Ok(norm)
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into Unix seconds (UTC).
/// Zero external crates — strictly validates calendar ranges and leap years.
pub fn parse_rfc3339_utc_secs(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 20 {
        return Err(format!("Invalid RFC3339 timestamp: {raw}"));
    }
    let parse_digits = |slice: &[u8], label: &str| -> Result<i64, String> {
        if slice.is_empty() || !slice.iter().all(|c| c.is_ascii_digit()) {
            return Err(format!("Invalid {label} in RFC3339 timestamp: {raw}"));
        }
        let mut val: i64 = 0;
        for &ch in slice {
            val = val * 10 + (ch - b'0') as i64;
        }
        Ok(val)
    };
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return Err(format!("Invalid RFC3339 timestamp format: {raw}"));
    }
    let year = parse_digits(&b[0..4], "year")?;
    let month = parse_digits(&b[5..7], "month")?;
    let day = parse_digits(&b[8..10], "day")?;
    let hour = parse_digits(&b[11..13], "hour")?;
    let minute = parse_digits(&b[14..16], "minute")?;
    let second = parse_digits(&b[17..19], "second")?;

    if !(1..=12).contains(&month) {
        return Err(format!("Month out of range in RFC3339 timestamp: {raw}"));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap { 29 } else { 28 },
        _ => unreachable!(),
    };
    if !(1..=max_day).contains(&day) {
        return Err(format!("Day out of range in RFC3339 timestamp: {raw}"));
    }
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Err(format!("Time component out of range in RFC3339 timestamp: {raw}"));
    }

    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return Err(format!("Empty fractional seconds in RFC3339 timestamp: {raw}"));
        }
    }
    if idx >= b.len() {
        return Err(format!("Missing timezone designator in RFC3339 timestamp: {raw}"));
    }
    let tz_offset_secs: i64 = if b[idx] == b'Z' || b[idx] == b'z' {
        if idx + 1 != b.len() {
            return Err(format!("Trailing characters after 'Z' in RFC3339 timestamp: {raw}"));
        }
        0
    } else if b[idx] == b'+' || b[idx] == b'-' {
        let sign = if b[idx] == b'+' { 1i64 } else { -1i64 };
        if idx + 6 != b.len() || b[idx + 3] != b':' {
            return Err(format!("Invalid timezone offset in RFC3339 timestamp: {raw}"));
        }
        let tz_h = parse_digits(&b[idx + 1..idx + 3], "tz_hour")?;
        let tz_m = parse_digits(&b[idx + 4..idx + 6], "tz_minute")?;
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return Err(format!("Timezone offset out of range in RFC3339 timestamp: {raw}"));
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return Err(format!("Invalid timezone designator in RFC3339 timestamp: {raw}"));
    };

    // Howard Hinnant's days-from-civil algorithm (days since 1970-01-01).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = month + if month > 2 { -3 } else { 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146_097 + doe - 719_468;
    let local_secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or_else(|| format!("RFC3339 timestamp overflow: {raw}"))?;
    local_secs
        .checked_sub(tz_offset_secs)
        .ok_or_else(|| format!("RFC3339 timestamp overflow: {raw}"))
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_highest_version_seen(store: &crate::store::StoreState) -> Option<String> {
    let raw = crate::store::try_get_preference_if_unlocked(store, HIGHEST_VERSION_PREF_KEY)?;
    let val = serde_json::from_str::<String>(&raw).unwrap_or(raw);
    let trimmed = val.trim().to_string();
    if trimmed.is_empty() || parse_semver(&trimmed).is_err() {
        None
    } else {
        Some(trimmed)
    }
}

fn record_highest_version_seen(
    store: &crate::store::StoreState,
    prev: Option<&str>,
    candidate: &str,
) {
    let should_update = match prev {
        None => true,
        Some(p) => is_newer_semver(candidate, p).unwrap_or(false),
    };
    if should_update {
        if let Ok(json) = serde_json::to_string(candidate) {
            crate::store::try_set_preference_if_unlocked(store, HIGHEST_VERSION_PREF_KEY, &json);
        }
    }
}

pub fn build_release_manifest_payload(manifest: &SignedReleaseManifest) -> Result<Vec<u8>, String> {
    for (name, val) in [
        ("version", manifest.version.as_str()),
        ("platform", manifest.platform.as_str()),
        ("download_url", manifest.download_url.as_str()),
        ("sha384", manifest.sha384.as_str()),
        ("published_at", manifest.published_at.as_str()),
    ] {
        if val.is_empty() || val.contains('|') {
            return Err(format!("Manifest field '{name}' must be non-empty and must not contain '|'"));
        }
    }
    let sha = normalize_sha384_hex(&manifest.sha384)?;
    let notes_sha = sha384_hex(manifest.release_notes.as_bytes());
    let mut payload = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        manifest.version.trim(),
        manifest.platform.trim(),
        manifest.download_url.trim(),
        sha,
        manifest.size_bytes,
        manifest.published_at.trim(),
        notes_sha
    );
    if let Some(ref exp_raw) = manifest.expires_at {
        let exp = exp_raw.trim();
        if exp.is_empty() || exp.contains('|') {
            return Err("Manifest field 'expires_at' must be non-empty and must not contain '|'".into());
        }
        let _ = parse_rfc3339_utc_secs(exp)?;
        payload.push('|');
        payload.push_str(exp);
    }
    Ok(payload.into_bytes())
}

pub fn verify_signed_release_manifest(
    manifest_json: &[u8],
    signing_pub_key: &[u8],
    current_version: &str,
    expected_platform: &str,
) -> Result<VerifiedReleaseInfo, String> {
    verify_signed_release_manifest_at(
        manifest_json,
        signing_pub_key,
        current_version,
        expected_platform,
        current_unix_secs(),
        None,
    )
}

pub fn verify_signed_release_manifest_at(
    manifest_json: &[u8],
    signing_pub_key: &[u8],
    current_version: &str,
    expected_platform: &str,
    now_unix: i64,
    highest_version_seen: Option<&str>,
) -> Result<VerifiedReleaseInfo, String> {
    if manifest_json.len() > MAX_MANIFEST_BYTES {
        return Err("Release manifest exceeds 64 KiB cap".into());
    }
    let manifest: SignedReleaseManifest =
        serde_json::from_slice(manifest_json).map_err(|e| format!("Invalid manifest JSON: {e}"))?;
    let cand_ver = parse_semver(&manifest.version)?;
    let cur_ver = parse_semver(current_version)?;
    if compare_semver(&cand_ver, &cur_ver) == std::cmp::Ordering::Less {
        return Err("Release manifest version is older than current version (downgrade rejected)".into());
    }
    if let Some(hv_raw) = highest_version_seen {
        if let Ok(hv) = parse_semver(hv_raw) {
            if compare_semver(&cand_ver, &hv) == std::cmp::Ordering::Less {
                return Err(format!(
                    "Release manifest version {} is older than highest previously seen version {} (rollback rejected)",
                    manifest.version.trim(),
                    hv_raw.trim()
                ));
            }
        }
    }

    if manifest.platform.trim() != expected_platform.trim() {
        return Err(format!(
            "Release manifest platform mismatch: expected '{expected_platform}', got '{}'",
            manifest.platform
        ));
    }
    let download_url = validate_https_url(&manifest.download_url, "download_url")?;
    let sha384 = normalize_sha384_hex(&manifest.sha384)?;
    if manifest.size_bytes == 0 || manifest.size_bytes > MAX_RELEASE_ARTIFACT_BYTES {
        return Err(format!(
            "Release artifact size {} out of allowed bounds (1..={MAX_RELEASE_ARTIFACT_BYTES})",
            manifest.size_bytes
        ));
    }
    let published_unix = parse_rfc3339_utc_secs(&manifest.published_at)?;
    if published_unix > now_unix.saturating_add(MAX_MANIFEST_FUTURE_SKEW_SECS) {
        return Err("Release manifest published_at timestamp is too far in the future".into());
    }
    let (expires_at_clean, stale_warning) = match manifest.expires_at.as_deref() {
        Some(exp_raw) => {
            let exp_t = exp_raw.trim();
            if exp_t.is_empty() || exp_t.contains('|') {
                return Err("Release manifest expires_at must be a non-empty RFC3339 timestamp".into());
            }
            let exp_unix = parse_rfc3339_utc_secs(exp_t)?;
            if exp_unix < published_unix {
                return Err("Release manifest expires_at precedes published_at".into());
            }
            if now_unix > exp_unix {
                return Err("Release manifest has expired (possible freeze attack)".into());
            }
            (Some(exp_t.to_string()), None)
        }
        None => {
            let warn = if now_unix.saturating_sub(published_unix) > MAX_MANIFEST_SOFT_STALE_SECS {
                Some(
                    "Update manifest is older than 14 days without a signed expiry timestamp; updates may be frozen."
                        .to_string(),
                )
            } else {
                None
            };
            (None, warn)
        }
    };
    let sig_bytes = B64
        .decode(manifest.signature_b64.trim())
        .map_err(|_| "Invalid signature_b64 in release manifest".to_string())?;
    let payload = build_release_manifest_payload(&manifest)?;
    if !hybrid_verify(signing_pub_key, RELEASE_MANIFEST_SIG_DOMAIN, &payload, &sig_bytes) {
        return Err("Release manifest hybrid Ed25519+ML-DSA-65 signature verification failed".into());
    }
    Ok(VerifiedReleaseInfo {
        version: manifest.version.trim().to_string(),
        platform: manifest.platform.trim().to_string(),
        download_url,
        sha384,
        size_bytes: manifest.size_bytes,
        published_at: manifest.published_at.trim().to_string(),
        expires_at: expires_at_clean,
        stale_warning,
        release_notes: manifest.release_notes,
    })
}

/// Stream a downloaded release artifact in 64 KiB chunks to verify both exact byte size and SHA-384 digest.
pub fn verify_downloaded_artifact_sha384(
    path: &Path,
    expected_sha384: &str,
    expected_size: u64,
) -> Result<(), String> {
    if expected_size == 0 || expected_size > MAX_RELEASE_ARTIFACT_BYTES {
        return Err("Expected release artifact size out of allowed bounds".into());
    }
    let expected = normalize_sha384_hex(expected_sha384)?;
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Failed to open artifact file: {e}"))?;
    let mut hasher = Sha384::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read artifact file: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_size || total > MAX_RELEASE_ARTIFACT_BYTES {
            return Err("Downloaded artifact exceeds expected size".into());
        }
        hasher.update(&buf[..n]);
    }
    if total != expected_size {
        return Err(format!(
            "Artifact size mismatch: expected {expected_size} bytes, got {total}"
        ));
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err("Artifact SHA-384 digest mismatch".into());
    }
    Ok(())
}

/// Verify a streamed sibling `.part` file against expected SHA-384 and size;
/// unlinks `.part` on any error and atomically renames into `dest_path` on success.
pub fn finalize_verified_part_file(
    part_path: &Path,
    dest_path: &Path,
    expected_sha384: &str,
    expected_size: u64,
) -> Result<(), String> {
    if let Err(err) = verify_downloaded_artifact_sha384(part_path, expected_sha384, expected_size) {
        let _ = std::fs::remove_file(part_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(part_path, dest_path) {
        let _ = std::fs::remove_file(part_path);
        return Err(format!("Failed moving verified update into place: {err}"));
    }
    Ok(())
}

pub fn current_platform_slug() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return "linux-x86_64";
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    return "linux-aarch64";
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return "windows-x86_64";
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return "macos-aarch64";
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    return "macos-x86_64";
    #[allow(unreachable_code)]
    "unknown"
}

#[tauri::command]
pub async fn updater_check_update(
    window: tauri::WebviewWindow,
    store: State<'_, crate::store::StoreState>,
    manifest_url: Option<String>,
    _current_version: Option<String>,
) -> Result<UpdateCheckResultDto, String> {
    crate::require_main_window(&window)?;
    let current_version = window.app_handle().package_info().version.to_string();
    let _ = parse_semver(&current_version)?;

    let Some(pub_b64) = DEFAULT_RELEASE_SIGNING_PUB_B64
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(UpdateCheckResultDto {
            status: "unconfigured".into(),
            current_version,
            latest_version: None,
            download_url: None,
            sha384: None,
            size_bytes: None,
            release_notes: None,
            published_at: None,
            expires_at: None,
            stale_warning: None,
            verified_signature: false,
        });
    };
    let Some(default_url) = DEFAULT_RELEASE_MANIFEST_URL
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(UpdateCheckResultDto {
            status: "unconfigured".into(),
            current_version,
            latest_version: None,
            download_url: None,
            sha384: None,
            size_bytes: None,
            release_notes: None,
            published_at: None,
            expires_at: None,
            stale_warning: None,
            verified_signature: false,
        });
    };
    let raw_url = match manifest_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(requested) if requested != default_url => {
            return Err("Requested manifest_url does not match the embedded release manifest URL".into());
        }
        _ => default_url.to_string(),
    };
    let safe_url = validate_https_url(&raw_url, "manifest_url")?;
    crate::net::validate_safe_origin_pub(&safe_url)?;
    let pub_key = B64
        .decode(pub_b64)
        .map_err(|_| "Embedded release signing key is invalid base64".to_string())?;

    let tls_cfg = crate::net::build_rustls_client_config_pub(None)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(crate::net::SafeDnsResolver))
        .use_preconfigured_tls(tls_cfg)
        .build()
        .map_err(|e| format!("Failed to build HTTPS updater client: {e}"))?;
    let mut resp = client
        .get(&safe_url)
        .send()
        .await
        .map_err(|e| format!("Update check request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Update server returned HTTP {}", resp.status()));
    }
    if let Some(cl) = resp.content_length() {
        if cl > MAX_MANIFEST_BYTES as u64 {
            return Err("Release manifest exceeds 64 KiB cap".into());
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed to read release manifest: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
            return Err("Release manifest exceeds 64 KiB cap".into());
        }
        body.extend_from_slice(&chunk);
    }

    let highest_seen = read_highest_version_seen(&store);
    let verified = verify_signed_release_manifest_at(
        &body,
        &pub_key,
        &current_version,
        current_platform_slug(),
        current_unix_secs(),
        highest_seen.as_deref(),
    )?;
    record_highest_version_seen(&store, highest_seen.as_deref(), &verified.version);
    let newer = is_newer_semver(&verified.version, &current_version)?;
    Ok(UpdateCheckResultDto {
        status: if newer { "update_available" } else { "up_to_date" }.into(),
        current_version,
        latest_version: Some(verified.version),
        download_url: Some(verified.download_url),
        sha384: Some(verified.sha384),
        size_bytes: Some(verified.size_bytes),
        release_notes: Some(verified.release_notes),
        published_at: Some(verified.published_at),
        expires_at: verified.expires_at,
        stale_warning: verified.stale_warning,
        verified_signature: true,
    })
}

#[tauri::command]
pub async fn updater_download_and_verify_release(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    store: State<'_, crate::store::StoreState>,
    manifest_url: Option<String>,
    _current_version: Option<String>,
    save_token: String,
) -> Result<DownloadReleaseResultDto, String> {
    crate::require_main_window(&window)?;
    let current_version = window.app_handle().package_info().version.to_string();
    let _ = parse_semver(&current_version)?;

    let pub_b64 = DEFAULT_RELEASE_SIGNING_PUB_B64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Signed update channel is not configured in this build".to_string())?;
    let default_url = DEFAULT_RELEASE_MANIFEST_URL
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Signed update channel is not configured in this build".to_string())?;
    let raw_url = match manifest_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(requested) if requested != default_url => {
            return Err(
                "Requested manifest_url does not match the embedded release manifest URL".into(),
            );
        }
        _ => default_url.to_string(),
    };
    let safe_manifest_url = validate_https_url(&raw_url, "manifest_url")?;
    crate::net::validate_safe_origin_pub(&safe_manifest_url)?;
    let pub_key = B64
        .decode(pub_b64)
        .map_err(|_| "Embedded release signing key is invalid base64".to_string())?;

    let tls_cfg = crate::net::build_rustls_client_config_pub(None)?;
    let manifest_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(crate::net::SafeDnsResolver))
        .use_preconfigured_tls(tls_cfg)
        .build()
        .map_err(|e| format!("Failed to build HTTPS updater client: {e}"))?;
    let mut m_resp = manifest_client
        .get(&safe_manifest_url)
        .send()
        .await
        .map_err(|e| format!("Update manifest request failed: {e}"))?;
    if !m_resp.status().is_success() {
        return Err(format!("Update server returned HTTP {}", m_resp.status()));
    }
    if let Some(cl) = m_resp.content_length() {
        if cl > MAX_MANIFEST_BYTES as u64 {
            return Err("Release manifest exceeds 64 KiB cap".into());
        }
    }
    let mut m_body = Vec::new();
    while let Some(chunk) = m_resp
        .chunk()
        .await
        .map_err(|e| format!("Failed to read release manifest: {e}"))?
    {
        if m_body.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
            return Err("Release manifest exceeds 64 KiB cap".into());
        }
        m_body.extend_from_slice(&chunk);
    }

    let highest_seen = read_highest_version_seen(&store);
    let verified = verify_signed_release_manifest_at(
        &m_body,
        &pub_key,
        &current_version,
        current_platform_slug(),
        current_unix_secs(),
        highest_seen.as_deref(),
    )?;
    record_highest_version_seen(&store, highest_seen.as_deref(), &verified.version);
    if !is_newer_semver(&verified.version, &current_version)? {
        return Err("No newer verified release is available".into());
    }
    crate::net::validate_safe_origin_pub(&verified.download_url)?;

    let dest_entry = paths.resolve_write(&save_token, true)?;
    let parent = dest_entry
        .path
        .parent()
        .ok_or_else(|| "Save destination has no parent directory".to_string())?;
    let dest_name = dest_entry
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("update.bin");
    let part_path = parent.join(format!("{dest_name}.{}.part", uuid::Uuid::new_v4()));

    let dl_tls_cfg = crate::net::build_rustls_client_config_pub(None)?;
    let dl_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(crate::net::SafeDnsResolver))
        .use_preconfigured_tls(dl_tls_cfg)
        .build()
        .map_err(|e| format!("Failed to build HTTPS release download client: {e}"))?;

    let mut d_resp = dl_client
        .get(&verified.download_url)
        .send()
        .await
        .map_err(|e| format!("Release download failed: {e}"))?;
    if !d_resp.status().is_success() {
        return Err(format!("Release server returned HTTP {}", d_resp.status()));
    }
    if let Some(cl) = d_resp.content_length() {
        if cl > verified.size_bytes || cl > MAX_RELEASE_ARTIFACT_BYTES {
            return Err("Release download exceeds declared manifest size".into());
        }
    }

    let mut part_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|e| format!("Failed creating staging file: {e}"))?;
    let mut written: u64 = 0;
    let stream_res: Result<(), String> = async {
        while let Some(chunk) = d_resp
            .chunk()
            .await
            .map_err(|e| format!("Release download stream interrupted: {e}"))?
        {
            written = written.saturating_add(chunk.len() as u64);
            if written > verified.size_bytes || written > MAX_RELEASE_ARTIFACT_BYTES {
                return Err("Downloaded artifact exceeded declared manifest size".into());
            }
            part_file
                .write_all(&chunk)
                .map_err(|e| format!("Failed writing staging file: {e}"))?;
        }
        part_file
            .flush()
            .map_err(|e| format!("Failed flushing staging file: {e}"))?;
        Ok(())
    }
    .await;
    drop(part_file);
    if let Err(err) = stream_res {
        let _ = std::fs::remove_file(&part_path);
        return Err(err);
    }

    finalize_verified_part_file(&part_path, &dest_entry.path, &verified.sha384, verified.size_bytes)?;
    Ok(DownloadReleaseResultDto {
        saved_path: dest_entry.path.to_string_lossy().to_string(),
        version: verified.version,
        sha384: verified.sha384,
        size_bytes: verified.size_bytes,
        verified_signature: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::primitives::{hybrid_sign, sig_keygen};

    fn make_signed_manifest_with_times(
        version: &str,
        url: &str,
        size_bytes: u64,
        published_at: &str,
        expires_at: Option<&str>,
    ) -> (Vec<u8>, Vec<u8>) {
        let (pub_k, priv_k) = sig_keygen().expect("sig_keygen");
        let mut manifest = SignedReleaseManifest {
            version: version.into(),
            platform: "linux-x86_64".into(),
            download_url: url.into(),
            sha384: sha384_hex(b"dummy-release-artifact"),
            size_bytes,
            published_at: published_at.into(),
            expires_at: expires_at.map(|s| s.to_string()),
            release_notes: "Phase 18 signed update".into(),
            signature_b64: String::new(),
        };
        let payload = build_release_manifest_payload(&manifest).expect("payload");
        let sig = hybrid_sign(&priv_k, RELEASE_MANIFEST_SIG_DOMAIN, &payload).expect("sign");
        manifest.signature_b64 = B64.encode(&sig);
        let json = serde_json::to_vec(&manifest).expect("serialize");
        (json, pub_k)
    }

    fn make_signed_manifest(version: &str, url: &str, size_bytes: u64) -> (Vec<u8>, Vec<u8>) {
        make_signed_manifest_with_times(version, url, size_bytes, "2026-12-28T00:00:00Z", None)
    }

    #[test]
    fn valid_hybrid_signed_manifest_verifies_and_compares_semver() {
        let (json, pub_k) = make_signed_manifest(
            "0.2.0",
            "https://releases.campfire.example/desktop-0.2.0.AppImage",
            1024,
        );
        let verified = verify_signed_release_manifest(&json, &pub_k, "0.1.0", "linux-x86_64")
            .expect("should verify");
        assert_eq!(verified.version, "0.2.0");
        assert!(is_newer_semver(&verified.version, "0.1.0").unwrap());
        assert!(!is_newer_semver("0.1.0", "0.1.0").unwrap());
        assert!(!is_newer_semver("0.0.9", "0.1.0").unwrap());
        assert!(is_newer_semver("0.2.0", "0.2.0-rc.1").unwrap());
        assert!(is_newer_semver("1.0.0-rc.10", "1.0.0-rc.2").unwrap());
        assert!(!is_newer_semver("1.0.0-rc.2", "1.0.0-rc.10").unwrap());
        assert!(parse_semver("vv1.2.3").is_err());

        // Downgrades must be rejected inside verify_signed_release_manifest.
        let (old_json, old_pub) = make_signed_manifest(
            "0.0.9",
            "https://releases.campfire.example/desktop-0.0.9.AppImage",
            1024,
        );
        assert!(verify_signed_release_manifest(&old_json, &old_pub, "0.1.0", "linux-x86_64").is_err());

        // Even a validly signed older release (e.g. 0.1.5) is rejected against authoritative 0.2.0.
        let (older_json, older_pub) = make_signed_manifest(
            "0.1.5",
            "https://releases.campfire.example/desktop-0.1.5.AppImage",
            1024,
        );
        assert!(verify_signed_release_manifest(&older_json, &older_pub, "0.2.0", "linux-x86_64").is_err());
        assert!(!is_newer_semver("0.1.5", "0.2.0").unwrap());
    }

    #[test]
    fn tampered_manifest_fields_fail_signature_verification() {
        let (json, pub_k) = make_signed_manifest(
            "0.2.0",
            "https://releases.campfire.example/desktop.AppImage",
            1024,
        );
        let mut m: SignedReleaseManifest = serde_json::from_slice(&json).unwrap();
        m.download_url = "https://evil.example/desktop.AppImage".into();
        let bad = serde_json::to_vec(&m).unwrap();
        assert!(verify_signed_release_manifest(&bad, &pub_k, "0.1.0", "linux-x86_64").is_err());

        let mut m2: SignedReleaseManifest = serde_json::from_slice(&json).unwrap();
        m2.release_notes = "tampered notes".into();
        let bad2 = serde_json::to_vec(&m2).unwrap();
        assert!(verify_signed_release_manifest(&bad2, &pub_k, "0.1.0", "linux-x86_64").is_err());
    }

    #[test]
    fn rejects_non_https_and_oversized_artifacts() {
        let (http_json, pub_k) = make_signed_manifest(
            "0.2.0",
            "http://releases.campfire.example/desktop.AppImage",
            1024,
        );
        assert!(verify_signed_release_manifest(&http_json, &pub_k, "0.1.0", "linux-x86_64").is_err());

        let (big_json, pub_k2) = make_signed_manifest(
            "0.2.0",
            "https://releases.campfire.example/desktop.AppImage",
            MAX_RELEASE_ARTIFACT_BYTES + 1,
        );
        assert!(verify_signed_release_manifest(&big_json, &pub_k2, "0.1.0", "linux-x86_64").is_err());
    }

    #[test]
    fn streaming_sha384_artifact_check_passes_and_rejects_mismatch() {
        let path = std::env::temp_dir().join(format!("cf-updater-test-{}.bin", uuid::Uuid::new_v4()));
        let data = vec![0x5au8; 150_000];
        std::fs::write(&path, &data).unwrap();
        let good_sha = sha384_hex(&data);
        verify_downloaded_artifact_sha384(&path, &good_sha, data.len() as u64).expect("match");
        assert!(verify_downloaded_artifact_sha384(&path, &sha384_hex(b"other"), data.len() as u64).is_err());
        assert!(verify_downloaded_artifact_sha384(&path, &good_sha, (data.len() - 1) as u64).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn finalize_verified_part_file_renames_valid_and_unlinks_bad() {
        let dir = std::env::temp_dir().join(format!("cf-upd-fin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let data = b"verified-release-binary-payload";
        let good_sha = sha384_hex(data);

        // Valid artifact -> renamed to dest, .part removed.
        let part_ok = dir.join("rel.part");
        let dest_ok = dir.join("rel.AppImage");
        std::fs::write(&part_ok, data).unwrap();
        finalize_verified_part_file(&part_ok, &dest_ok, &good_sha, data.len() as u64).unwrap();
        assert!(!part_ok.exists());
        assert_eq!(std::fs::read(&dest_ok).unwrap(), data);

        // Bad SHA -> .part unlinked, dest NOT created.
        let part_bad = dir.join("bad.part");
        let dest_bad = dir.join("bad.AppImage");
        std::fs::write(&part_bad, data).unwrap();
        assert!(finalize_verified_part_file(&part_bad, &dest_bad, &sha384_hex(b"nope"), data.len() as u64).is_err());
        assert!(!part_bad.exists());
        assert!(!dest_bad.exists());

        // Size mismatch -> .part unlinked, dest NOT created.
        let part_sz = dir.join("sz.part");
        let dest_sz = dir.join("sz.AppImage");
        std::fs::write(&part_sz, data).unwrap();
        assert!(finalize_verified_part_file(&part_sz, &dest_sz, &good_sha, (data.len() + 1) as u64).is_err());
        assert!(!part_sz.exists());
        assert!(!dest_sz.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rfc3339_parser_handles_utc_offsets_frac_and_rejects_invalid() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_rfc3339_utc_secs("2026-12-31T12:30:00.500Z").unwrap(), parse_rfc3339_utc_secs("2026-12-31T12:30:00Z").unwrap());
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-31T14:30:00+02:00").unwrap(),
            parse_rfc3339_utc_secs("2026-12-31T12:30:00Z").unwrap()
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-31T07:30:00-05:00").unwrap(),
            parse_rfc3339_utc_secs("2026-12-31T12:30:00Z").unwrap()
        );
        assert!(parse_rfc3339_utc_secs("2024-02-29T00:00:00Z").is_ok()); // leap year
        assert!(parse_rfc3339_utc_secs("2026-02-29T00:00:00Z").is_err()); // non-leap year
        assert!(parse_rfc3339_utc_secs("2026-13-01T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_secs("2026-12-31T25:00:00Z").is_err());
        assert!(parse_rfc3339_utc_secs("2026-12-31T00:00:00").is_err());
        assert!(parse_rfc3339_utc_secs("not-a-timestamp").is_err());
    }

    #[test]
    fn freeze_and_rollback_protection_enforces_expiry_stale_warning_and_high_water_mark() {
        let now = parse_rfc3339_utc_secs("2026-12-31T12:00:00Z").unwrap();

        // 1. Valid signed expires_at in the future passes with no warning.
        let (ok_json, ok_pub) = make_signed_manifest_with_times(
            "0.2.0",
            "https://releases.campfire.example/desktop-0.2.0.AppImage",
            1024,
            "2026-12-28T00:00:00Z",
            Some("2027-01-15T00:00:00Z"),
        );
        let ok = verify_signed_release_manifest_at(&ok_json, &ok_pub, "0.1.0", "linux-x86_64", now, None)
            .expect("valid unexpired manifest");
        assert_eq!(ok.expires_at.as_deref(), Some("2027-01-15T00:00:00Z"));
        assert!(ok.stale_warning.is_none());

        // 2. Tampering with expires_at fails signature verification.
        let mut tampered: SignedReleaseManifest = serde_json::from_slice(&ok_json).unwrap();
        tampered.expires_at = Some("2030-01-01T00:00:00Z".into());
        assert!(verify_signed_release_manifest_at(
            &serde_json::to_vec(&tampered).unwrap(),
            &ok_pub,
            "0.1.0",
            "linux-x86_64",
            now,
            None,
        )
        .is_err());

        // 3. Expired signed expires_at is hard-rejected (freeze attack).
        let (exp_json, exp_pub) = make_signed_manifest_with_times(
            "0.2.0",
            "https://releases.campfire.example/desktop-0.2.0.AppImage",
            1024,
            "2026-12-01T00:00:00Z",
            Some("2026-12-30T00:00:00Z"),
        );
        assert!(verify_signed_release_manifest_at(&exp_json, &exp_pub, "0.1.0", "linux-x86_64", now, None).is_err());

        // 4. Future published_at beyond skew tolerance is rejected.
        let (fut_json, fut_pub) = make_signed_manifest_with_times(
            "0.2.0",
            "https://releases.campfire.example/desktop-0.2.0.AppImage",
            1024,
            "2027-01-02T00:00:00Z",
            None,
        );
        assert!(verify_signed_release_manifest_at(&fut_json, &fut_pub, "0.1.0", "linux-x86_64", now, None).is_err());

        // 5. >14d manifest without expires_at emits stale_warning instead of hard failing.
        let (stale_json, stale_pub) = make_signed_manifest_with_times(
            "0.2.0",
            "https://releases.campfire.example/desktop-0.2.0.AppImage",
            1024,
            "2026-12-10T00:00:00Z",
            None,
        );
        let stale = verify_signed_release_manifest_at(&stale_json, &stale_pub, "0.1.0", "linux-x86_64", now, None)
            .expect("stale without expires_at should warn");
        assert!(stale.stale_warning.as_deref().unwrap_or("").contains("14 days"));

        // 6. Rollback against highest_version_seen is rejected even when candidate > current_version.
        assert!(verify_signed_release_manifest_at(
            &ok_json,
            &ok_pub,
            "0.1.0",
            "linux-x86_64",
            now,
            Some("0.2.5"),
        )
        .is_err());
    }
}
