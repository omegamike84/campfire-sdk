//! Rust PQ-TLS 1.3 HTTP & WebSocket bridge for `@campfire/sdk`.
//!
//! Eliminates WebView CORS restrictions and enables per-server custom CA PEM
//! trust for LAN / Tailscale `tls internal` Campfire deployments.

use crate::fs_stream::{pick_save_file_async, write_bytes_atomic, ApprovedFilePathsState};
use crate::pqc::{
    aead_decrypt, aead_encrypt, build_attachment_aad, pad_attachment_payload, random_bytes_vec,
    sha384_bytes, unpad_attachment_payload, AES256GCM_KEY_LEN, AES256GCM_NONCE_LEN,
    CF_PAD_VERSION,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tauri::State;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use url::{Host, Url};
use zeroize::Zeroizing;

const MAX_DEFAULT_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_KEYS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ATTACHMENT_PLAINTEXT_BYTES: usize = 60 * 1024 * 1024;
const WS_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const WS_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(65);

fn annotate_tls_error(prefix: &str, err: impl std::fmt::Display) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let is_tls_version_issue = lower.contains("protocol version")
        || lower.contains("peerincompatible")
        || lower.contains("tls12")
        || lower.contains("inappropriatefallback")
        || lower.contains("handshake failure")
        || lower.contains("invalid message");
    if is_tls_version_issue {
        format!(
            "{prefix}: {raw} (Hint: Campfire requires TLS 1.3; ensure your server or reverse proxy enables TLS 1.3)"
        )
    } else {
        format!("{prefix}: {raw}")
    }
}
// Headroom for one full 64 KiB cf_pad_v1 block plus 16-byte AES-256-GCM tag.
const MAX_ATTACHMENT_RESPONSE_BYTES: usize = MAX_ATTACHMENT_PLAINTEXT_BYTES + 65_536 + 16;
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
const FORBIDDEN_WS_QUERY_PARAMS: &[&str] = &["token", "access_token", "jwt", "auth"];

pub fn default_response_cap_and_timeout(url: &str) -> (usize, Option<Duration>) {
    let path = Url::parse(url)
        .map(|u| u.path().to_string())
        .unwrap_or_default();
    if path.contains("/keys") {
        (MAX_KEYS_RESPONSE_BYTES, Some(Duration::from_secs(60)))
    } else if path.contains("/attachments/") {
        (MAX_ATTACHMENT_RESPONSE_BYTES, Some(Duration::from_secs(120)))
    } else if path.contains("/custom-rooms/") {
        (33 * 1024 * 1024, Some(Duration::from_secs(120)))
    } else if path.contains("/jukebox/tracks/") {
        (16 * 1024 * 1024, Some(Duration::from_secs(120)))
    } else if path.contains("/traces/") {
        (9 * 1024 * 1024, Some(Duration::from_secs(120)))
    } else if path.contains("/keeper/") {
        (33 * 1024 * 1024, Some(Duration::from_secs(120)))
    } else {
        (MAX_DEFAULT_RESPONSE_BYTES, None)
    }
}

pub struct NetState {
    http_clients: Mutex<HashMap<String, reqwest::Client>>,
    ws_senders: Arc<Mutex<HashMap<String, mpsc::Sender<WsCommand>>>>,
    ca_pems: Mutex<HashMap<String, String>>,
    pub(crate) allowed_origins: Mutex<HashSet<String>>,
}

enum WsCommand {
    SendText(String),
    Close(Option<u16>, Option<String>),
}

impl Default for NetState {
    fn default() -> Self {
        Self {
            http_clients: Mutex::new(HashMap::new()),
            ws_senders: Arc::new(Mutex::new(HashMap::new())),
            ca_pems: Mutex::new(HashMap::new()),
            allowed_origins: Mutex::new(HashSet::new()),
        }
    }
}

const MAX_HTTP_META_BYTES: usize = 128 * 1024;

#[derive(Deserialize, Serialize)]
pub struct HttpRequestMetaDto {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub max_response_bytes: Option<usize>,
    pub timeout_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
pub struct HttpResponseMetaDto {
    pub status: u16,
    pub headers: HashMap<String, String>,
}

/// Decode a binary `net_http_request` frame: `[u32_be meta_len][UTF-8 JSON meta][raw body]`.
pub fn decode_http_request_frame(raw: &[u8]) -> Result<(HttpRequestMetaDto, Vec<u8>), String> {
    if raw.len() < 4 {
        return Err("Binary HTTP request frame truncated (missing meta length)".into());
    }
    let meta_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if meta_len == 0 || meta_len > MAX_HTTP_META_BYTES {
        return Err(format!("HTTP request metadata length ({meta_len}) out of bounds"));
    }
    let body_start = 4usize
        .checked_add(meta_len)
        .ok_or_else(|| "HTTP request metadata length overflow".to_string())?;
    if body_start > raw.len() {
        return Err("Binary HTTP request frame truncated (incomplete metadata)".into());
    }
    let body_len = raw.len() - body_start;
    if body_len > MAX_ATTACHMENT_RESPONSE_BYTES {
        return Err(format!(
            "HTTP request body exceeded {MAX_ATTACHMENT_RESPONSE_BYTES} byte cap"
        ));
    }
    let meta: HttpRequestMetaDto = serde_json::from_slice(&raw[4..body_start])
        .map_err(|e| format!("Invalid HTTP request metadata JSON: {e}"))?;
    Ok((meta, raw[body_start..].to_vec()))
}

/// Encode a binary `net_http_request` response frame: `[u32_be meta_len][UTF-8 JSON meta][raw body]`.
pub fn encode_http_response_frame(
    status: u16,
    headers: HashMap<String, String>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let meta_bytes = serde_json::to_vec(&HttpResponseMetaDto { status, headers })
        .map_err(|e| format!("Failed serializing HTTP response metadata: {e}"))?;
    if meta_bytes.len() > MAX_HTTP_META_BYTES * 2 {
        return Err("HTTP response metadata exceeded cap".into());
    }
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| "HTTP response metadata length overflow".to_string())?;
    let mut out = Vec::with_capacity(4 + meta_bytes.len() + body.len());
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(body);
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamedUploadResultDto {
    pub attachment_id: String,
    pub file_key_b64: String,
    pub nonce_b64: String,
    pub sha384_hex: String,
    pub pad_v: u8,
    pub status: u16,
    pub server_body: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StreamedDownloadParamsDto {
    pub url: String,
    #[serde(default)]
    pub auth_header: Option<String>,
    pub channel_id: String,
    pub attachment_id: String,
    pub file_key_b64: String,
    pub nonce_b64: String,
    #[serde(default)]
    pub is_preview: bool,
    #[serde(default)]
    pub expected_sha384_hex: Option<String>,
    #[serde(default)]
    pub pad_v: Option<u8>,
    #[serde(default)]
    pub max_plaintext_bytes: Option<usize>,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WsChannelEvent {
    Open,
    Message { data: String },
    Error { message: String },
    Close {
        code: Option<u16>,
        reason: Option<String>,
    },
}

fn origin_key(url_str: &str) -> Result<String, String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("Invalid URL: {e}"))?;
    let scheme = parsed.scheme().to_lowercase();
    if scheme != "https" && scheme != "http" && scheme != "wss" && scheme != "ws" {
        return Err(format!("Unsupported URL scheme: {scheme}"));
    }
    let host = parsed.host_str().ok_or("URL missing host")?;
    let norm_scheme = match scheme.as_str() {
        "wss" => "https",
        "ws" => "http",
        other => other,
    };
    match parsed.port() {
        Some(p) => Ok(format!("{norm_scheme}://{host}:{p}")),
        None => Ok(format!("{norm_scheme}://{host}")),
    }
}

fn validate_ws_url(url_str: &str) -> Result<Url, String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("Invalid WS URL: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "wss" && scheme != "ws" {
        return Err(format!("Unsupported WS scheme: {scheme}"));
    }
    for (k, _) in parsed.query_pairs() {
        let lower = k.to_lowercase();
        if FORBIDDEN_WS_QUERY_PARAMS.contains(&lower.as_str()) {
            return Err(format!(
                "Query-string auth parameter '{k}' is forbidden; use first-frame auth"
            ));
        }
    }
    Ok(parsed)
}

fn validate_header_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("HTTP header name cannot be empty".into());
    }
    if name.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        return Err(format!("Header name '{name}' contains invalid characters"));
    }
    Ok(())
}

fn validate_header_no_crlf(value: &str, name: &str) -> Result<(), String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(format!("Header '{name}' contains invalid CR/LF characters"));
    }
    Ok(())
}

fn build_rustls_client_config(ca_pem: Option<&str>) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        let mut cursor = std::io::Cursor::new(pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Invalid custom CA PEM: {e}"))?;
        if certs.is_empty() {
            return Err("Custom CA PEM contained no certificates".into());
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("Failed adding custom CA cert: {e}"))?;
        }
    }
    // Prefer post-quantum hybrid TLS 1.3 (X25519MLKEM768) via aws-lc-rs and forbid TLS 1.2.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn is_blocked_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_multicast() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_link_local() || mapped.is_multicast() || mapped.is_unspecified();
            }
            let segs = v6.segments();
            // fe80::/10 link-local or fd00:ec2::254 AWS IPv6 metadata
            (segs[0] & 0xffc0) == 0xfe80
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

pub(crate) struct SafeDnsResolver;

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut safe = Vec::new();
            for addr in addrs {
                if is_blocked_metadata_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Resolved IP is in a blocked link-local/metadata range",
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                safe.push(addr);
            }
            if safe.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "No safe IP addresses resolved",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(safe.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn validate_safe_origin(url_str: &str) -> Result<String, String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.host() {
        Some(Host::Ipv4(v4)) if is_blocked_metadata_ip(IpAddr::V4(v4)) => {
            return Err("Link-local / cloud metadata address is blocked".into());
        }
        Some(Host::Ipv6(v6)) if is_blocked_metadata_ip(IpAddr::V6(v6)) => {
            return Err("Link-local / cloud metadata address is blocked".into());
        }
        Some(Host::Domain(dom)) => {
            if let Ok(ip) = dom.parse::<IpAddr>() {
                if is_blocked_metadata_ip(ip) {
                    return Err("Link-local / cloud metadata address is blocked".into());
                }
            }
        }
        None => return Err("URL missing host".into()),
        _ => {}
    }
    origin_key(url_str)
}

pub(crate) fn origin_key_pub(url_str: &str) -> Result<String, String> {
    origin_key(url_str)
}

pub(crate) fn validate_safe_origin_pub(url_str: &str) -> Result<String, String> {
    validate_safe_origin(url_str)
}

pub(crate) fn build_rustls_client_config_pub(
    ca_pem: Option<&str>,
) -> Result<rustls::ClientConfig, String> {
    build_rustls_client_config(ca_pem)
}

pub(crate) async fn resolve_and_validate_addrs(url: &Url) -> Result<Vec<std::net::SocketAddr>, String> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "WebSocket URL missing port".to_string())?;
    let host_str = match url.host() {
        Some(Host::Domain(dom)) => dom.to_string(),
        Some(Host::Ipv4(v4)) => {
            if is_blocked_metadata_ip(IpAddr::V4(v4)) {
                return Err("Resolved IP is in a blocked link-local/metadata range".into());
            }
            return Ok(vec![std::net::SocketAddr::new(IpAddr::V4(v4), port)]);
        }
        Some(Host::Ipv6(v6)) => {
            if is_blocked_metadata_ip(IpAddr::V6(v6)) {
                return Err("Resolved IP is in a blocked link-local/metadata range".into());
            }
            return Ok(vec![std::net::SocketAddr::new(IpAddr::V6(v6), port)]);
        }
        None => return Err("WebSocket URL missing host".into()),
    };
    let resolved: Vec<std::net::SocketAddr> =
        tokio::time::timeout(WS_DNS_TIMEOUT, tokio::net::lookup_host((host_str.as_str(), port)))
            .await
            .map_err(|_| "DNS lookup timed out".to_string())?
            .map_err(|e| format!("DNS lookup failed: {e}"))?
            .collect();
    if resolved.is_empty() {
        return Err("No safe IP addresses resolved".into());
    }
    for addr in &resolved {
        if is_blocked_metadata_ip(addr.ip()) {
            return Err("Resolved IP is in a blocked link-local/metadata range".into());
        }
    }
    Ok(resolved)
}

/// Connect a WebSocket after pinning DNS resolution to validated non-metadata SocketAddrs,
/// preventing DNS rebinding while preserving the original URL/domain for TLS SNI & hostname checks.
pub(crate) async fn connect_ws_safe(
    url: &Url,
    config: Option<tokio_tungstenite::tungstenite::protocol::WebSocketConfig>,
    connector: Option<tokio_tungstenite::Connector>,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    String,
> {
    let addrs = resolve_and_validate_addrs(url).await?;
    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        match tokio::time::timeout(WS_TCP_CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(Ok(stream)) => {
                connected = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => last_err = Some("connection timed out".to_string()),
        }
    }
    let stream = connected.ok_or_else(|| {
        format!(
            "TCP connect failed: {}",
            last_err.unwrap_or_else(|| "no reachable address".into())
        )
    })?;
    tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_tls_with_config(url.as_str(), stream, config, connector),
    )
    .await
    .map_err(|_| "WebSocket TLS/handshake timed out".to_string())?
    .map_err(|e| annotate_tls_error("WebSocket connect failed", e))
}

impl NetState {
    pub(crate) async fn get_ca_pem(&self, origin: &str) -> Option<String> {
        self.ca_pems.lock().await.get(origin).cloned()
    }

    pub(crate) async fn validate_registered_origin(&self, url_str: &str) -> Result<String, String> {
        let origin = validate_safe_origin(url_str)?;
        if !self.allowed_origins.lock().await.contains(&origin) {
            return Err(format!(
                "Origin '{origin}' is not registered; add server first"
            ));
        }
        Ok(origin)
    }

    async fn get_http_client(&self, origin: &str) -> Result<reqwest::Client, String> {
        if let Some(c) = self.http_clients.lock().await.get(origin).cloned() {
            return Ok(c);
        }
        let ca_pem = self.ca_pems.lock().await.get(origin).cloned();
        let tls_cfg = build_rustls_client_config(ca_pem.as_deref())?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(SafeDnsResolver))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("Failed creating HTTP client: {e}"))?;
        let mut clients = self.http_clients.lock().await;
        Ok(clients
            .entry(origin.to_string())
            .or_insert_with(|| client.clone())
            .clone())
    }
}

struct PreparedAttachmentUpload {
    file_key_b64: String,
    nonce_b64: String,
    sha384_hex: String,
    pad_v: u8,
    ciphertext: Vec<u8>,
}

fn prepare_attachment_upload(
    plaintext: &[u8],
    channel_id: &str,
    attachment_id: &str,
    is_preview: bool,
    file_key_b64: Option<&str>,
    pad: bool,
    max_plaintext_bytes: Option<usize>,
) -> Result<PreparedAttachmentUpload, String> {
    if plaintext.is_empty() {
        return Err("Attachment plaintext cannot be empty".into());
    }
    let cap = max_plaintext_bytes
        .unwrap_or(MAX_ATTACHMENT_PLAINTEXT_BYTES)
        .min(MAX_ATTACHMENT_PLAINTEXT_BYTES);
    if plaintext.len() > cap {
        return Err(format!(
            "Attachment plaintext ({} B) exceeds limit ({cap} B)",
            plaintext.len()
        ));
    }
    let fkey = match file_key_b64.filter(|s| !s.trim().is_empty()) {
        Some(k) => {
            let decoded = Zeroizing::new(
                B64.decode(k.trim())
                    .map_err(|e| format!("Invalid file key base64: {e}"))?,
            );
            if decoded.len() != AES256GCM_KEY_LEN {
                return Err(format!(
                    "File key must be {AES256GCM_KEY_LEN} bytes, got {}",
                    decoded.len()
                ));
            }
            decoded
        }
        None => Zeroizing::new(random_bytes_vec(AES256GCM_KEY_LEN)?),
    };
    let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
    let aad = build_attachment_aad(channel_id, attachment_id, is_preview)?;
    let sha_hex = hex::encode(sha384_bytes(plaintext));
    let to_encrypt = if pad {
        Zeroizing::new(pad_attachment_payload(plaintext, max_plaintext_bytes)?)
    } else {
        Zeroizing::new(plaintext.to_vec())
    };
    let ct = aead_encrypt(&fkey, &nonce, &to_encrypt, &aad)?;
    Ok(PreparedAttachmentUpload {
        file_key_b64: B64.encode(fkey.as_slice()),
        nonce_b64: B64.encode(&nonce),
        sha384_hex: sha_hex,
        pad_v: if pad { CF_PAD_VERSION } else { 0 },
        ciphertext: ct,
    })
}

fn finish_attachment_download(
    ciphertext: &[u8],
    channel_id: &str,
    attachment_id: &str,
    file_key_b64: &str,
    nonce_b64: &str,
    is_preview: bool,
    expected_sha384_hex: Option<&str>,
    pad_v: u8,
    max_plaintext_bytes: Option<usize>,
) -> Result<Vec<u8>, String> {
    if pad_v != 0 && pad_v != CF_PAD_VERSION {
        return Err(format!("Unsupported attachment pad_v: {pad_v}"));
    }
    let aad = build_attachment_aad(channel_id, attachment_id, is_preview)?;
    let fkey = Zeroizing::new(
        B64.decode(file_key_b64.trim())
            .map_err(|e| format!("Invalid file key base64: {e}"))?,
    );
    if fkey.len() != AES256GCM_KEY_LEN {
        return Err(format!(
            "File key must be {AES256GCM_KEY_LEN} bytes, got {}",
            fkey.len()
        ));
    }
    let nonce = B64
        .decode(nonce_b64.trim())
        .map_err(|e| format!("Invalid nonce base64: {e}"))?;
    if nonce.len() != AES256GCM_NONCE_LEN {
        return Err(format!(
            "Nonce must be {AES256GCM_NONCE_LEN} bytes, got {}",
            nonce.len()
        ));
    }
    let dec = Zeroizing::new(aead_decrypt(&fkey, &nonce, ciphertext, &aad)?);
    let pt = if pad_v == CF_PAD_VERSION {
        Zeroizing::new(unpad_attachment_payload(&dec, max_plaintext_bytes)?)
    } else {
        dec
    };
    if let Some(exp) = expected_sha384_hex.filter(|s| !s.trim().is_empty()) {
        let got = hex::encode(sha384_bytes(&pt));
        if !bool::from(got.as_bytes().ct_eq(exp.trim().to_ascii_lowercase().as_bytes())) {
            return Err("Attachment SHA-384 integrity mismatch".into());
        }
    }
    Ok(pt.to_vec())
}

fn header_str(headers: &tauri::http::HeaderMap, name: &str) -> Result<Option<String>, String> {
    let Some(val) = headers.get(name) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| format!("Header '{name}' is not valid UTF-8"))?;
    validate_header_no_crlf(s, name)?;
    Ok(Some(s.to_string()))
}

#[tauri::command]
pub async fn net_register_origin(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    server_url: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let key = validate_safe_origin(&server_url)?;
    state.allowed_origins.lock().await.insert(key);
    Ok(())
}

#[tauri::command]
pub async fn net_set_server_ca_pem(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    server_url: String,
    ca_pem: Option<String>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let key = validate_safe_origin(&server_url)?;
    let validated_pem = match ca_pem {
        Some(p) if !p.trim().is_empty() => {
            let _ = build_rustls_client_config(Some(&p))?;
            Some(p)
        }
        _ => None,
    };
    state.allowed_origins.lock().await.insert(key.clone());
    {
        let mut pems = state.ca_pems.lock().await;
        match validated_pem {
            Some(p) => {
                pems.insert(key.clone(), p);
            }
            None => {
                pems.remove(&key);
            }
        }
    }
    state.http_clients.lock().await.remove(&key);
    Ok(())
}

/// Zero-Base64 binary IPC HTTP request bridge.
/// Wire format (request & response): `[u32_be meta_len][UTF-8 JSON meta][raw body bytes]`.
#[tauri::command]
pub async fn net_http_request(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    req_ipc: tauri::ipc::Request<'_>,
) -> Result<tauri::ipc::Response, String> {
    crate::require_main_window(&window)?;
    let (req, body_bytes_in) = match req_ipc.body() {
        tauri::ipc::InvokeBody::Raw(bytes) => decode_http_request_frame(bytes)?,
        tauri::ipc::InvokeBody::Json(_) => {
            return Err("net_http_request requires raw binary IPC frame".into());
        }
    };
    let origin = state.validate_registered_origin(&req.url).await?;
    let client = state.get_http_client(&origin).await?;
    let method = reqwest::Method::from_bytes(req.method.to_uppercase().as_bytes())
        .map_err(|e| format!("Invalid HTTP method: {e}"))?;

    let (default_cap, default_timeout) = default_response_cap_and_timeout(&req.url);
    let mut builder = client.request(method, &req.url);
    if let Some(ms) = req.timeout_ms {
        builder = builder.timeout(Duration::from_millis(ms.clamp(500, 120_000)));
    } else if let Some(dur) = default_timeout {
        builder = builder.timeout(dur);
    }
    for (k, v) in &req.headers {
        validate_header_name(k)?;
        validate_header_no_crlf(v, k)?;
        builder = builder.header(k.as_str(), v.as_str());
    }
    if !body_bytes_in.is_empty() {
        builder = builder.body(body_bytes_in);
    }

    let max_cap = req
        .max_response_bytes
        .map(|n| n.clamp(1024, MAX_ATTACHMENT_RESPONSE_BYTES))
        .unwrap_or(default_cap);

    let mut resp = builder
        .send()
        .await
        .map_err(|e| annotate_tls_error("HTTP request failed", e))?;
    let status = resp.status().as_u16();
    let mut headers_out = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(vs) = v.to_str() {
            headers_out.insert(k.as_str().to_lowercase(), vs.to_string());
        }
    }

    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("HTTP read error: {e}"))?
    {
        if body_bytes.len() + chunk.len() > max_cap {
            return Err(format!("HTTP response exceeded {max_cap} byte cap"));
        }
        body_bytes.extend_from_slice(&chunk);
    }

    let frame = encode_http_response_frame(status, headers_out, &body_bytes)?;
    Ok(tauri::ipc::Response::new(frame))
}

/// Zero-Base64 binary IPC command: encrypts raw plaintext bytes in Rust (`cf_pad_v1` + AES-256-GCM)
/// and streams the ciphertext directly over PQ-TLS 1.3.
#[tauri::command]
pub async fn net_encrypt_and_upload_attachment(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    req: tauri::ipc::Request<'_>,
) -> Result<StreamedUploadResultDto, String> {
    crate::require_main_window(&window)?;
    let headers = req.headers();
    let url = header_str(headers, "x-cf-url")?
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "Missing required header x-cf-url".to_string())?;
    let auth_header = header_str(headers, "x-cf-auth")?
        .filter(|s| !s.trim().is_empty())
        .map(Zeroizing::new);
    let channel_id = header_str(headers, "x-cf-channel-id")?
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "Missing required header x-cf-channel-id".to_string())?;
    let attachment_id = header_str(headers, "x-cf-attachment-id")?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let is_preview = matches!(
        header_str(headers, "x-cf-is-preview")?
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    );
    let file_key_b64 = header_str(headers, "x-cf-file-key-b64")?.filter(|s| !s.trim().is_empty());
    let pad = !matches!(
        header_str(headers, "x-cf-pad")?.as_deref().map(str::trim),
        Some("0" | "false" | "FALSE" | "no")
    );
    let max_plaintext_bytes = match header_str(headers, "x-cf-max-plaintext-bytes")? {
        Some(raw) if !raw.trim().is_empty() => Some(
            raw.trim()
                .parse::<usize>()
                .map_err(|_| "Invalid x-cf-max-plaintext-bytes header".to_string())?,
        ),
        _ => None,
    };

    let origin = state.validate_registered_origin(&url).await?;

    let plaintext = match req.body() {
        tauri::ipc::InvokeBody::Raw(bytes) => {
            if bytes.is_empty() {
                return Err("Attachment plaintext cannot be empty".into());
            }
            let cap = max_plaintext_bytes
                .unwrap_or(MAX_ATTACHMENT_PLAINTEXT_BYTES)
                .min(MAX_ATTACHMENT_PLAINTEXT_BYTES);
            if bytes.len() > cap {
                return Err(format!(
                    "Attachment plaintext ({} B) exceeds limit ({cap} B)",
                    bytes.len()
                ));
            }
            Zeroizing::new(bytes.clone())
        }
        tauri::ipc::InvokeBody::Json(_) => {
            return Err("net_encrypt_and_upload_attachment requires raw binary IPC body".into());
        }
    };

    let ch_clone = channel_id.clone();
    let aid_clone = attachment_id.clone();
    let fk_clone = file_key_b64.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_attachment_upload(
            &plaintext,
            &ch_clone,
            &aid_clone,
            is_preview,
            fk_clone.as_deref(),
            pad,
            max_plaintext_bytes,
        )
    })
    .await
    .map_err(|e| format!("Attachment encrypt task failed: {e}"))??;

    let client = state.get_http_client(&origin).await?;
    let mut builder = client
        .post(&url)
        .timeout(Duration::from_secs(120))
        .header("content-type", "application/octet-stream");
    if let Some(auth) = auth_header {
        validate_header_no_crlf(&auth, "authorization")?;
        builder = builder.header("authorization", auth.as_str());
    }
    if !is_preview {
        validate_header_no_crlf(&attachment_id, "x-attachment-id")?;
        builder = builder.header("x-attachment-id", &attachment_id);
    }

    let mut resp = builder
        .body(prepared.ciphertext)
        .send()
        .await
        .map_err(|e| format!("Attachment upload failed: {e}"))?;
    let status = resp.status().as_u16();
    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Attachment upload response read error: {e}"))?
    {
        if body_bytes.len() + chunk.len() > MAX_DEFAULT_RESPONSE_BYTES {
            return Err("Attachment upload response exceeded 2 MiB cap".into());
        }
        body_bytes.extend_from_slice(&chunk);
    }
    let server_body = String::from_utf8_lossy(&body_bytes).to_string();

    Ok(StreamedUploadResultDto {
        attachment_id,
        file_key_b64: prepared.file_key_b64,
        nonce_b64: prepared.nonce_b64,
        sha384_hex: prepared.sha384_hex,
        pad_v: prepared.pad_v,
        status,
        server_body,
    })
}

/// Zero-Base64 binary IPC command: downloads ciphertext over PQ-TLS 1.3, decrypts/unpads/verifies
/// SHA-384 in Rust, and returns raw plaintext bytes as an IPC binary buffer.
#[tauri::command]
pub async fn net_download_and_decrypt_attachment(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    params: StreamedDownloadParamsDto,
) -> Result<tauri::ipc::Response, String> {
    crate::require_main_window(&window)?;
    let origin = state.validate_registered_origin(&params.url).await?;
    let client = state.get_http_client(&origin).await?;
    let timeout_ms = params.timeout_ms.unwrap_or(120_000).clamp(500, 120_000);
    let mut builder = client
        .get(&params.url)
        .timeout(Duration::from_millis(timeout_ms));
    if let Some(auth) = params.auth_header.as_deref().filter(|s| !s.trim().is_empty()) {
        validate_header_no_crlf(auth, "authorization")?;
        builder = builder.header("authorization", auth);
    }

    let max_cap = params
        .max_response_bytes
        .map(|n| n.clamp(1024, MAX_ATTACHMENT_RESPONSE_BYTES))
        .unwrap_or(MAX_ATTACHMENT_RESPONSE_BYTES);

    let mut resp = builder
        .send()
        .await
        .map_err(|e| format!("Attachment download failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Attachment download HTTP {}", status.as_u16()));
    }

    let mut ciphertext = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Attachment download read error: {e}"))?
    {
        if ciphertext.len() + chunk.len() > max_cap {
            return Err(format!("Attachment response exceeded {max_cap} byte cap"));
        }
        ciphertext.extend_from_slice(&chunk);
    }

    let pad_v = params.pad_v.unwrap_or(0);
    let plaintext = tokio::task::spawn_blocking(move || {
        finish_attachment_download(
            &ciphertext,
            &params.channel_id,
            &params.attachment_id,
            &params.file_key_b64,
            &params.nonce_b64,
            params.is_preview,
            params.expected_sha384_hex.as_deref(),
            pad_v,
            params.max_plaintext_bytes,
        )
    })
    .await
    .map_err(|e| format!("Attachment decrypt task failed: {e}"))??;

    Ok(tauri::ipc::Response::new(plaintext))
}

#[derive(Deserialize)]
pub struct PathUploadParamsDto {
    pub file_token: String,
    pub url: String,
    pub auth_header: Option<String>,
    pub channel_id: String,
    pub attachment_id: Option<String>,
    pub is_preview: Option<bool>,
    pub file_key_b64: Option<String>,
    pub pad: Option<bool>,
    pub max_plaintext_bytes: Option<usize>,
}

/// Zero-RAM file-path upload: reads the capability-approved file directly from disk in Rust,
/// encrypts (`cf_pad_v1` + AES-256-GCM), and uploads over PQ-TLS 1.3 without touching WebView RAM.
#[tauri::command]
pub async fn net_encrypt_and_upload_attachment_from_path(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    paths: State<'_, ApprovedFilePathsState>,
    params: PathUploadParamsDto,
) -> Result<StreamedUploadResultDto, String> {
    crate::require_main_window(&window)?;
    let origin = state.validate_registered_origin(&params.url).await?;
    let entry = paths.resolve_read(&params.file_token, true)?;
    let cap = params
        .max_plaintext_bytes
        .unwrap_or(MAX_ATTACHMENT_PLAINTEXT_BYTES)
        .min(MAX_ATTACHMENT_PLAINTEXT_BYTES);
    let attachment_id = params
        .attachment_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let is_preview = params.is_preview.unwrap_or(false);
    let pad = params.pad.unwrap_or(true);
    let ch_clone = params.channel_id.clone();
    let aid_clone = attachment_id.clone();
    let fk_clone = params.file_key_b64.clone();
    let file_path = entry.path;

    let prepared = tokio::task::spawn_blocking(move || -> Result<PreparedAttachmentUpload, String> {
        let meta = std::fs::metadata(&file_path)
            .map_err(|e| format!("Failed inspecting file: {e}"))?;
        if meta.len() == 0 {
            return Err("Attachment file cannot be empty".into());
        }
        if meta.len() > cap as u64 {
            return Err(format!(
                "Attachment file ({} B) exceeds limit ({cap} B)",
                meta.len()
            ));
        }
        let raw = Zeroizing::new(
            std::fs::read(&file_path).map_err(|e| format!("Failed reading attachment file: {e}"))?,
        );
        prepare_attachment_upload(
            &raw,
            &ch_clone,
            &aid_clone,
            is_preview,
            fk_clone.as_deref(),
            pad,
            params.max_plaintext_bytes,
        )
    })
    .await
    .map_err(|e| format!("File encrypt task failed: {e}"))??;

    let client = state.get_http_client(&origin).await?;
    let mut builder = client
        .post(&params.url)
        .timeout(Duration::from_secs(120))
        .header("content-type", "application/octet-stream");
    if let Some(auth) = params.auth_header.as_deref().filter(|s| !s.trim().is_empty()) {
        validate_header_no_crlf(auth, "authorization")?;
        builder = builder.header("authorization", auth);
    }
    if !is_preview {
        validate_header_no_crlf(&attachment_id, "x-attachment-id")?;
        builder = builder.header("x-attachment-id", &attachment_id);
    }
    let mut resp = builder
        .body(prepared.ciphertext)
        .send()
        .await
        .map_err(|e| format!("Attachment upload failed: {e}"))?;
    let status = resp.status().as_u16();
    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Attachment upload response read error: {e}"))?
    {
        if body_bytes.len() + chunk.len() > MAX_DEFAULT_RESPONSE_BYTES {
            return Err("Attachment upload response exceeded 2 MiB cap".into());
        }
        body_bytes.extend_from_slice(&chunk);
    }
    Ok(StreamedUploadResultDto {
        attachment_id,
        file_key_b64: prepared.file_key_b64,
        nonce_b64: prepared.nonce_b64,
        sha384_hex: prepared.sha384_hex,
        pad_v: prepared.pad_v,
        status,
        server_body: String::from_utf8_lossy(&body_bytes).to_string(),
    })
}

#[derive(Deserialize)]
pub struct PathDownloadParamsDto {
    pub url: String,
    pub auth_header: Option<String>,
    pub channel_id: String,
    pub attachment_id: String,
    pub file_key_b64: String,
    pub nonce_b64: String,
    pub is_preview: bool,
    pub expected_sha384_hex: Option<String>,
    pub pad_v: Option<u8>,
    pub max_plaintext_bytes: Option<usize>,
    pub max_response_bytes: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub suggested_filename: Option<String>,
    pub save_token: Option<String>,
}

/// Zero-RAM file-path download: fetches ciphertext over PQ-TLS 1.3, decrypts/unpads/verifies
/// SHA-384 in Rust, and writes atomically to disk without buffering plaintext in WebView RAM.
#[tauri::command]
pub async fn net_download_and_decrypt_attachment_to_path(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    paths: State<'_, ApprovedFilePathsState>,
    params: PathDownloadParamsDto,
) -> Result<Option<String>, String> {
    crate::require_main_window(&window)?;
    let origin = state.validate_registered_origin(&params.url).await?;
    let paths_clone = paths.inner().clone();
    let suggested = params
        .suggested_filename
        .clone()
        .unwrap_or_else(|| "attachment.bin".into());
    let save_token = params.save_token.clone();

    let dest_path = if let Some(tok) = save_token.filter(|s| !s.trim().is_empty()) {
        paths_clone.resolve_write(&tok, true)?.path
    } else {
        match pick_save_file_async(&window, &suggested).await {
            Some(p) => p,
            None => return Ok(None),
        }
    };

    let client = state.get_http_client(&origin).await?;
    let timeout_ms = params.timeout_ms.unwrap_or(120_000).clamp(500, 120_000);
    let mut builder = client
        .get(&params.url)
        .timeout(Duration::from_millis(timeout_ms));
    if let Some(auth) = params.auth_header.as_deref().filter(|s| !s.trim().is_empty()) {
        validate_header_no_crlf(auth, "authorization")?;
        builder = builder.header("authorization", auth);
    }
    let max_cap = params
        .max_response_bytes
        .map(|n| n.clamp(1024, MAX_ATTACHMENT_RESPONSE_BYTES))
        .unwrap_or(MAX_ATTACHMENT_RESPONSE_BYTES);
    let mut resp = builder
        .send()
        .await
        .map_err(|e| format!("Attachment download failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Attachment download HTTP {}", status.as_u16()));
    }
    let mut ciphertext = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Attachment download read error: {e}"))?
    {
        if ciphertext.len() + chunk.len() > max_cap {
            return Err(format!("Attachment response exceeded {max_cap} byte cap"));
        }
        ciphertext.extend_from_slice(&chunk);
    }

    let pad_v = params.pad_v.unwrap_or(0);
    let dest_name = dest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment.bin")
        .to_string();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let plaintext = Zeroizing::new(finish_attachment_download(
            &ciphertext,
            &params.channel_id,
            &params.attachment_id,
            &params.file_key_b64,
            &params.nonce_b64,
            params.is_preview,
            params.expected_sha384_hex.as_deref(),
            pad_v,
            params.max_plaintext_bytes,
        )?);
        write_bytes_atomic(&dest_path, &plaintext)
    })
    .await
    .map_err(|e| format!("Attachment save task failed: {e}"))??;

    Ok(Some(dest_name))
}

#[tauri::command]
pub async fn net_ws_connect(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    conn_id: String,
    url: String,
    on_event: tauri::ipc::Channel<WsChannelEvent>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let parsed = validate_ws_url(&url)?;
    let origin = state.validate_registered_origin(&url).await?;
    let ca_pem = state.ca_pems.lock().await.get(&origin).cloned();
    let tls_cfg = build_rustls_client_config(ca_pem.as_deref())?;
    let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_cfg));

    let (tx, mut rx) = mpsc::channel::<WsCommand>(64);
    let tx_check = tx.clone();
    if let Some(prev) = state.ws_senders.lock().await.insert(conn_id.clone(), tx) {
        let _ = prev.try_send(WsCommand::Close(Some(1000), Some("replaced".into())));
    }

    let ws_senders_ref = Arc::clone(&state.ws_senders);
    let cid = conn_id.clone();

    tokio::spawn(async move {
        let mut ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
        ws_cfg.max_message_size = Some(MAX_WS_FRAME_BYTES);
        ws_cfg.max_frame_size = Some(MAX_WS_FRAME_BYTES);
        let connect_res = connect_ws_safe(&parsed, Some(ws_cfg), Some(connector)).await;

        let ws_stream = match connect_res {
            Ok((stream, _)) => stream,
            Err(e) => {
                let mut map = ws_senders_ref.lock().await;
                if map.get(&cid).is_some_and(|s| s.same_channel(&tx_check)) {
                    map.remove(&cid);
                }
                drop(map);
                let _ = on_event.send(WsChannelEvent::Error { message: e });
                let _ = on_event.send(WsChannelEvent::Close {
                    code: Some(1006),
                    reason: Some("connect_failed".into()),
                });
                return;
            }
        };

        let _ = on_event.send(WsChannelEvent::Open);

        let (mut write, mut read) = ws_stream.split();
        let mut close_code = None;
        let mut close_reason = None;
        let mut last_rx = tokio::time::Instant::now();
        let mut ping_tick = tokio::time::interval(WS_PING_INTERVAL);
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_tick.tick().await;

        loop {
            tokio::select! {
                _ = ping_tick.tick() => {
                    if last_rx.elapsed() >= WS_IDLE_TIMEOUT {
                        close_code = Some(1006);
                        close_reason = Some("idle_timeout".into());
                        break;
                    }
                    if !matches!(
                        tokio::time::timeout(WS_WRITE_TIMEOUT, write.send(WsMessage::Ping(Vec::new().into()))).await,
                        Ok(Ok(()))
                    ) {
                        close_code = Some(1006);
                        close_reason = Some("ping_send_failed".into());
                        break;
                    }
                }
                cmd = rx.recv() => {
                    match cmd {
                        Some(WsCommand::SendText(txt)) => {
                            if !matches!(
                                tokio::time::timeout(WS_WRITE_TIMEOUT, write.send(WsMessage::Text(txt.into()))).await,
                                Ok(Ok(()))
                            ) {
                                close_code = Some(1006);
                                close_reason = Some("write_failed".into());
                                break;
                            }
                        }
                        Some(WsCommand::Close(code, reason)) => {
                            let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame {
                                code: code
                                    .map(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from)
                                    .unwrap_or(tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal),
                                reason: reason.unwrap_or_default().into(),
                            };
                            let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, write.send(WsMessage::Close(Some(frame)))).await;
                            break;
                        }
                        None => break,
                    }
                }
                msg = read.next() => {
                    match msg {
                        Some(Ok(WsMessage::Text(txt))) => {
                            last_rx = tokio::time::Instant::now();
                            if txt.len() > MAX_WS_FRAME_BYTES {
                                close_code = Some(1009);
                                close_reason = Some("Message too big".into());
                                break;
                            }
                            if on_event
                                .send(WsChannelEvent::Message {
                                    data: txt.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Some(Ok(WsMessage::Binary(_))) => {
                            close_code = Some(1003);
                            close_reason = Some("Binary frames not supported".into());
                            let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame {
                                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Unsupported,
                                reason: "Binary frames not supported".into(),
                            };
                            let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, write.send(WsMessage::Close(Some(frame)))).await;
                            break;
                        }
                        Some(Ok(WsMessage::Close(frame))) => {
                            if let Some(f) = frame {
                                close_code = Some(f.code.into());
                                close_reason = Some(f.reason.to_string());
                            }
                            break;
                        }
                        Some(Ok(WsMessage::Ping(payload))) => {
                            last_rx = tokio::time::Instant::now();
                            let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, write.send(WsMessage::Pong(payload))).await;
                        }
                        Some(Ok(_)) => {
                            last_rx = tokio::time::Instant::now();
                        }
                        Some(Err(e)) => {
                            let _ = on_event.send(WsChannelEvent::Error {
                                message: annotate_tls_error("WebSocket error", e),
                            });
                            break;
                        }
                        None => break,
                    }
                }
            }
        }

        let mut map = ws_senders_ref.lock().await;
        if map.get(&cid).is_some_and(|s| s.same_channel(&tx_check)) {
            map.remove(&cid);
        }
        drop(map);

        let _ = on_event.send(WsChannelEvent::Close {
            code: close_code,
            reason: close_reason,
        });
    });

    Ok(())
}

#[tauri::command]
pub async fn net_ws_send(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    conn_id: String,
    data: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    if data.len() > MAX_WS_FRAME_BYTES {
        return Err("Outbound WS frame exceeds 256 KiB cap".into());
    }
    let sender = state
        .ws_senders
        .lock()
        .await
        .get(&conn_id)
        .cloned()
        .ok_or("WebSocket connection not found")?;
    sender
        .send(WsCommand::SendText(data))
        .await
        .map_err(|_| "WebSocket send channel closed".into())
}

#[tauri::command]
pub async fn net_ws_close(
    window: tauri::WebviewWindow,
    state: State<'_, NetState>,
    conn_id: String,
    code: Option<u16>,
    reason: Option<String>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    if let Some(sender) = state.ws_senders.lock().await.remove(&conn_id) {
        let _ = sender.send(WsCommand::Close(code, reason)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_key_normalizes_schemes() {
        assert_eq!(
            origin_key("https://cf.example.com/api/v1/info").unwrap(),
            "https://cf.example.com"
        );
        assert_eq!(
            origin_key("wss://cf.example.com:8443/api/v1/ws").unwrap(),
            "https://cf.example.com:8443"
        );
        assert_eq!(
            origin_key("ws://127.0.0.1:8000/api/v1/ws").unwrap(),
            "http://127.0.0.1:8000"
        );
        assert_eq!(
            origin_key("HTTP://LocalHost:8080/foo").unwrap(),
            "http://localhost:8080"
        );
        assert!(origin_key("ftp://cf.example.com/file").is_err());
    }

    #[test]
    fn validate_safe_origin_blocks_link_local_metadata() {
        assert!(validate_safe_origin("https://cf.example.com").is_ok());
        assert!(validate_safe_origin("http://127.0.0.1:8000").is_ok());
        assert!(validate_safe_origin("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_safe_origin("http://169.254.1.2/foo").is_err());
        assert!(validate_safe_origin("http://[fe80::1]/foo").is_err());
        assert!(validate_safe_origin("http://[::ffff:169.254.169.254]/foo").is_err());
    }

    #[test]
    fn validate_ws_url_rejects_query_auth_tokens() {
        assert!(validate_ws_url("wss://cf.example.com/api/v1/ws").is_ok());
        assert!(validate_ws_url("ws://127.0.0.1:8000/api/v1/ws").is_ok());
        for bad in ["token", "access_token", "jwt", "auth", "TOKEN"] {
            let url = format!("wss://cf.example.com/api/v1/ws?{bad}=secret");
            assert!(validate_ws_url(&url).is_err(), "should reject {bad}");
        }
        assert!(validate_ws_url("https://cf.example.com/api/v1/ws").is_err());
    }

    #[test]
    fn streamed_attachment_round_trip_with_padding_and_preview() {
        let pt = b"hello zero-base64 streaming campfire attachment!";
        let prep =
            prepare_attachment_upload(pt, "chan-1", "att-1", false, None, true, None).unwrap();
        assert_eq!(prep.pad_v, CF_PAD_VERSION);
        assert!(prep.ciphertext.len() >= 4096);

        let dec = finish_attachment_download(
            &prep.ciphertext,
            "chan-1",
            "att-1",
            &prep.file_key_b64,
            &prep.nonce_b64,
            false,
            Some(&prep.sha384_hex),
            prep.pad_v,
            None,
        )
        .unwrap();
        assert_eq!(dec, pt);

        // Preview mode uses distinct AAD prefix and reuses the main file key.
        let prev_pt = b"webp-preview-bytes";
        let prev_prep = prepare_attachment_upload(
            prev_pt,
            "chan-1",
            "att-1-prev",
            true,
            Some(&prep.file_key_b64),
            true,
            None,
        )
        .unwrap();
        assert_eq!(prev_prep.file_key_b64, prep.file_key_b64);
        let prev_dec = finish_attachment_download(
            &prev_prep.ciphertext,
            "chan-1",
            "att-1-prev",
            &prev_prep.file_key_b64,
            &prev_prep.nonce_b64,
            true,
            Some(&prev_prep.sha384_hex),
            prev_prep.pad_v,
            None,
        )
        .unwrap();
        assert_eq!(prev_dec, prev_pt);

        // Wrong is_preview flag must fail AEAD authentication.
        assert!(finish_attachment_download(
            &prev_prep.ciphertext,
            "chan-1",
            "att-1-prev",
            &prev_prep.file_key_b64,
            &prev_prep.nonce_b64,
            false,
            Some(&prev_prep.sha384_hex),
            prev_prep.pad_v,
            None,
        )
        .is_err());

        // Tampered ciphertext rejected.
        let mut tampered = prep.ciphertext.clone();
        tampered[0] ^= 0xff;
        assert!(finish_attachment_download(
            &tampered,
            "chan-1",
            "att-1",
            &prep.file_key_b64,
            &prep.nonce_b64,
            false,
            Some(&prep.sha384_hex),
            prep.pad_v,
            None,
        )
        .is_err());

        // SHA-384 mismatch rejected.
        let bad_sha = "0".repeat(96);
        assert!(finish_attachment_download(
            &prep.ciphertext,
            "chan-1",
            "att-1",
            &prep.file_key_b64,
            &prep.nonce_b64,
            false,
            Some(&bad_sha),
            prep.pad_v,
            None,
        )
        .is_err());

        // Empty / CRLF header guards.
        assert!(prepare_attachment_upload(b"", "chan-1", "att-1", false, None, true, None).is_err());
        assert!(validate_header_no_crlf("Bearer abc\r\nX-Inject: 1", "authorization").is_err());
        assert!(validate_header_no_crlf("Bearer abc", "authorization").is_ok());
    }

    #[tokio::test]
    async fn streamed_attachment_rejects_unregistered_origin() {
        let state = NetState::default();
        assert!(state
            .validate_registered_origin("https://unregistered.example/api/v1/attachments/1")
            .await
            .is_err());
        state
            .allowed_origins
            .lock()
            .await
            .insert("https://registered.example".to_string());
        assert!(state
            .validate_registered_origin("https://registered.example/api/v1/attachments/1")
            .await
            .is_ok());
        assert!(state
            .validate_registered_origin("http://169.254.169.254/latest/meta-data")
            .await
            .is_err());
    }

    #[test]
    fn validates_header_names_and_attachment_response_headroom() {
        assert!(validate_header_name("authorization").is_ok());
        assert!(validate_header_name("X-Custom-Header").is_ok());
        assert!(validate_header_name("").is_err());
        assert!(validate_header_name("X-Bad\r\nName").is_err());
        assert!(validate_header_name("X-Bad:Name").is_err());
        assert!(validate_header_name("X Bad").is_err());
        assert!(validate_header_name("X-Bad\x00Name").is_err());
        assert_eq!(
            MAX_ATTACHMENT_RESPONSE_BYTES,
            MAX_ATTACHMENT_PLAINTEXT_BYTES + 65_536 + 16
        );
    }

    #[test]
    fn default_response_caps_and_timeouts_match_routes() {
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/keys/bundle"),
            (16 * 1024 * 1024, Some(Duration::from_secs(60)))
        );
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/attachments/att-1"),
            (MAX_ATTACHMENT_RESPONSE_BYTES, Some(Duration::from_secs(120)))
        );
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/custom-rooms/r-1/asset"),
            (33 * 1024 * 1024, Some(Duration::from_secs(120)))
        );
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/jukebox/tracks/t-1"),
            (16 * 1024 * 1024, Some(Duration::from_secs(120)))
        );
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/traces/tr-1"),
            (9 * 1024 * 1024, Some(Duration::from_secs(120)))
        );
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/keeper/blob-1"),
            (33 * 1024 * 1024, Some(Duration::from_secs(120)))
        );
        assert_eq!(
            default_response_cap_and_timeout("https://cf.example/api/v1/info"),
            (MAX_DEFAULT_RESPONSE_BYTES, None)
        );
    }

    #[tokio::test]
    async fn resolve_and_validate_addrs_blocks_metadata_ips() {
        let meta_v4 = Url::parse("ws://169.254.169.254/latest/meta-data").unwrap();
        assert!(resolve_and_validate_addrs(&meta_v4).await.is_err());
        let meta_v6 = Url::parse("ws://[fe80::1]/ws").unwrap();
        assert!(resolve_and_validate_addrs(&meta_v6).await.is_err());
        let ok_loopback = Url::parse("ws://127.0.0.1:8080/ws").unwrap();
        let addrs = resolve_and_validate_addrs(&ok_loopback).await.unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), 8080);
    }

    #[test]
    fn annotate_tls_error_adds_tls13_hint_when_appropriate() {
        let hinted = annotate_tls_error("HTTP request failed", "peer sent TLS alert: Protocol Version");
        assert!(hinted.contains("requires TLS 1.3"));
        let hinted2 = annotate_tls_error("WS", "PeerIncompatible(Tls12NotOffered)");
        assert!(hinted2.contains("requires TLS 1.3"));
        let plain = annotate_tls_error("HTTP request failed", "connection refused");
        assert!(!plain.contains("requires TLS 1.3"));
    }

    #[test]
    fn binary_http_framing_round_trips_and_validates_bounds() {
        // Empty body request.
        let meta = serde_json::json!({
            "method": "GET",
            "url": "https://cf.example/api/v1/info",
            "headers": {"accept": "application/json"},
            "max_response_bytes": null,
            "timeout_ms": 5000
        });
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let mut req_frame = Vec::new();
        req_frame.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        req_frame.extend_from_slice(&meta_bytes);
        let (decoded_meta, decoded_body) = decode_http_request_frame(&req_frame).unwrap();
        assert_eq!(decoded_meta.method, "GET");
        assert_eq!(decoded_meta.timeout_ms, Some(5000));
        assert!(decoded_body.is_empty());

        // Binary body request.
        let payload = vec![0x00, 0xff, 0x13, 0x37, 0xab, 0xcd];
        req_frame.extend_from_slice(&payload);
        let (_, decoded_body2) = decode_http_request_frame(&req_frame).unwrap();
        assert_eq!(decoded_body2, payload);

        // Error bounds checks.
        assert!(decode_http_request_frame(&[0, 1]).is_err());
        assert!(decode_http_request_frame(&[0, 0, 0, 0]).is_err());
        assert!(decode_http_request_frame(&((MAX_HTTP_META_BYTES + 1) as u32).to_be_bytes()).is_err());
        assert!(decode_http_request_frame(&[0, 0, 0, 10, b'{']).is_err());

        // Response frame round-trip.
        let mut hdrs = HashMap::new();
        hdrs.insert("content-type".to_string(), "application/octet-stream".to_string());
        let resp_frame = encode_http_response_frame(201, hdrs, &payload).unwrap();
        let r_len = u32::from_be_bytes([resp_frame[0], resp_frame[1], resp_frame[2], resp_frame[3]]) as usize;
        let r_meta: HttpResponseMetaDto = serde_json::from_slice(&resp_frame[4..4 + r_len]).unwrap();
        assert_eq!(r_meta.status, 201);
        assert_eq!(r_meta.headers.get("content-type").map(String::as_str), Some("application/octet-stream"));
        assert_eq!(&resp_frame[4 + r_len..], payload.as_slice());
    }
}
