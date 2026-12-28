//! Ephemeral `127.0.0.1:0` loopback WebSocket proxy for self-signed LAN LiveKit hosts.
//!
//! Only activated when joining a DM call whose parent Campfire server has a custom CA PEM
//! configured. Requires a per-call 256-bit capability token in the upgrade path, preserves
//! the remaining path and query string (`/rtc?access_token=...`), bounds concurrent sockets,
//! and is immediately aborted and dropped when the call exits.

use crate::net::{
    build_rustls_client_config_pub, connect_ws_safe, origin_key_pub, validate_safe_origin_pub,
    NetState,
};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tauri::State;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use url::Url;

const MAX_CONCURRENT_PROXY_CONNS: usize = 4;

pub struct ProxyState {
    handles: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self {
            handles: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Serialize)]
pub struct ProxyStartResult {
    pub proxy_id: String,
    pub local_ws_url: String,
}

fn validate_target_wss(target: &str) -> Result<Url, String> {
    let parsed = Url::parse(target).map_err(|e| format!("Invalid target LiveKit URL: {e}"))?;
    if parsed.scheme() != "wss" && parsed.scheme() != "ws" {
        return Err(format!("Unsupported LiveKit WS scheme: {}", parsed.scheme()));
    }
    if parsed.host_str().is_none() {
        return Err("Target LiveKit URL missing host".into());
    }
    let _ = validate_safe_origin_pub(target)?;
    Ok(parsed)
}

fn parse_and_rewrite_proxy_uri(
    req_path_and_query: &str,
    cap_token: &str,
    target_base: &Url,
) -> Result<Url, String> {
    let (raw_path, raw_query) = match req_path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req_path_and_query, None),
    };
    let stripped = raw_path
        .strip_prefix('/')
        .ok_or_else(|| "Proxy request path must start with '/'".to_string())?;
    let (token_seg, rest_path) = match stripped.split_once('/') {
        Some((seg, rest)) => (seg, Some(rest)),
        None => (stripped, None),
    };
    let token_ok = token_seg.len() == cap_token.len()
        && bool::from(token_seg.as_bytes().ct_eq(cap_token.as_bytes()));
    if !token_ok {
        return Err("Unauthorized proxy capability token".into());
    }

    let mut upstream = target_base.clone();
    if let Some(rest) = rest_path {
        if !rest.is_empty() {
            let base_path = upstream.path().trim_end_matches('/');
            upstream.set_path(&format!("{base_path}/{rest}"));
        }
    }
    if let Some(q) = raw_query {
        upstream.set_query(Some(q));
    }
    Ok(upstream)
}

fn normalized_origin_tuple(url: &Url) -> Option<(String, String, u16)> {
    let scheme = match url.scheme().to_ascii_lowercase().as_str() {
        "wss" | "https" => "https".to_string(),
        "ws" | "http" => "http".to_string(),
        _ => return None,
    };
    let host = url.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default()?;
    Some((scheme, host, port))
}

fn is_target_origin_allowed<'a, I>(target: &Url, origin: &Url, allowed_origins: I) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    let Some(target_tuple) = normalized_origin_tuple(target) else {
        return false;
    };
    if normalized_origin_tuple(origin).as_ref() == Some(&target_tuple) {
        return true;
    }
    allowed_origins.into_iter().any(|o| {
        Url::parse(o)
            .ok()
            .and_then(|u| normalized_origin_tuple(&u))
            .as_ref()
            == Some(&target_tuple)
    })
}

#[tauri::command]
pub async fn proxy_start_wss(
    window: tauri::WebviewWindow,
    net: State<'_, NetState>,
    proxy_state: State<'_, ProxyState>,
    target_wss_url: String,
    server_url: String,
) -> Result<ProxyStartResult, String> {
    crate::require_main_window(&window)?;
    let target = validate_target_wss(&target_wss_url)?;
    let origin = origin_key_pub(&server_url)?;
    let origin_parsed = Url::parse(&origin).map_err(|e| format!("Invalid origin URL: {e}"))?;
    let origin_allowed = {
        let allowed = net.allowed_origins.lock().await;
        is_target_origin_allowed(&target, &origin_parsed, allowed.iter().map(String::as_str))
    };
    if !origin_allowed {
        return Err("Loopback WSS proxy target origin is not pinned for this server".into());
    }
    let ca_pem = net.get_ca_pem(&origin).await;
    if ca_pem.is_none() {
        return Err("Loopback WSS proxy is only enabled for servers with a custom CA PEM".into());
    }
    let tls_cfg = build_rustls_client_config_pub(ca_pem.as_deref())?;
    let cap_bytes = zeroize::Zeroizing::new(crate::pqc::random_bytes_vec(32)?);
    let cap_token = hex::encode(cap_bytes.as_slice());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed binding loopback proxy: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading proxy port: {e}"))?
        .port();
    let proxy_id = uuid::Uuid::new_v4().to_string();
    let local_ws_url = format!("ws://127.0.0.1:{port}/{cap_token}");
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));

    let task = tokio::spawn(async move {
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_cfg));
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let conn = connector.clone();
            let tgt_base = target.clone();
            let expected_tok = cap_token.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut upstream_url: Option<Url> = None;
                let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                    let path_and_query = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str())
                        .unwrap_or(req.uri().path());
                    match parse_and_rewrite_proxy_uri(path_and_query, &expected_tok, &tgt_base) {
                        Ok(rewritten) => {
                            upstream_url = Some(rewritten);
                            Ok(resp)
                        }
                        Err(_) => {
                            let err = tokio_tungstenite::tungstenite::http::Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .body(Some("Forbidden".to_string()))
                                .unwrap_or_else(|_| ErrorResponse::new(Some("Forbidden".into())));
                            Err(err)
                        }
                    }
                };
                let mut ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
                ws_cfg.max_message_size = Some(1024 * 1024);
                ws_cfg.max_frame_size = Some(1024 * 1024);
                let Ok(client_ws) =
                    tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_cfg))
                        .await
                else {
                    return;
                };
                let Some(upstream_target) = upstream_url else {
                    return;
                };
                let Ok((upstream_ws, _)) =
                    connect_ws_safe(&upstream_target, Some(ws_cfg), Some(conn)).await
                else {
                    return;
                };
                let (mut c_tx, mut c_rx) = client_ws.split();
                let (mut u_tx, mut u_rx) = upstream_ws.split();
                let fwd_up = async {
                    while let Some(Ok(msg)) = c_rx.next().await {
                        if u_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                };
                let fwd_down = async {
                    while let Some(Ok(msg)) = u_rx.next().await {
                        if c_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = fwd_up => {}
                    _ = fwd_down => {}
                }
            });
        }
    });

    proxy_state.handles.lock().await.insert(proxy_id.clone(), task);
    Ok(ProxyStartResult {
        proxy_id,
        local_ws_url,
    })
}

#[tauri::command]
pub async fn proxy_stop_wss(
    window: tauri::WebviewWindow,
    proxy_state: State<'_, ProxyState>,
    proxy_id: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    if let Some(handle) = proxy_state.handles.lock().await.remove(&proxy_id) {
        handle.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_target_livekit_ws_url() {
        assert!(validate_target_wss("wss://lk.local:7880/rtc").is_ok());
        assert!(validate_target_wss("ws://127.0.0.1:7880").is_ok());
        assert!(validate_target_wss("https://lk.local").is_err());
        assert!(validate_target_wss("file:///etc/passwd").is_err());
        assert!(validate_target_wss("ws://169.254.169.254/latest").is_err());
    }

    #[test]
    fn proxy_uri_enforces_token_and_preserves_path_and_query() {
        let tok = "a1b2c3d4";
        let base = Url::parse("wss://lk.local:7880").unwrap();
        let rewritten =
            parse_and_rewrite_proxy_uri(&format!("/{tok}/rtc?access_token=abc&protocol=15"), tok, &base)
                .unwrap();
        assert_eq!(
            rewritten.as_str(),
            "wss://lk.local:7880/rtc?access_token=abc&protocol=15"
        );

        let base_with_path = Url::parse("wss://lk.local/livekit").unwrap();
        let rewritten2 =
            parse_and_rewrite_proxy_uri(&format!("/{tok}/rtc?x=1"), tok, &base_with_path).unwrap();
        assert_eq!(rewritten2.as_str(), "wss://lk.local/livekit/rtc?x=1");

        let bare = parse_and_rewrite_proxy_uri(&format!("/{tok}?ping=1"), tok, &base).unwrap();
        assert_eq!(bare.as_str(), "wss://lk.local:7880/?ping=1");

        assert!(parse_and_rewrite_proxy_uri("/wrong/rtc?x=1", tok, &base).is_err());
        assert!(parse_and_rewrite_proxy_uri("/rtc?x=1", tok, &base).is_err());
        assert!(parse_and_rewrite_proxy_uri(&format!("/{tok}extra/rtc"), tok, &base).is_err());
    }

    #[test]
    fn target_origin_requires_exact_scheme_host_and_port() {
        let origin = Url::parse("https://campfire.local").unwrap();
        let allowed = ["https://lk.local:7880"];

        // Matches parent origin (default port 443, wss<->https)
        assert!(is_target_origin_allowed(
            &Url::parse("wss://campfire.local/rtc").unwrap(),
            &origin,
            allowed,
        ));
        assert!(is_target_origin_allowed(
            &Url::parse("wss://CAMPFIRE.LOCAL:443/rtc").unwrap(),
            &origin,
            allowed,
        ));

        // Matches registered allowed origin on exact scheme/host/port
        assert!(is_target_origin_allowed(
            &Url::parse("wss://lk.local:7880/rtc").unwrap(),
            &origin,
            allowed,
        ));

        // Rejects cross-port on same host (both parent origin and registered origin)
        assert!(!is_target_origin_allowed(
            &Url::parse("wss://campfire.local:7880/rtc").unwrap(),
            &origin,
            allowed,
        ));
        assert!(!is_target_origin_allowed(
            &Url::parse("wss://lk.local:8443/rtc").unwrap(),
            &origin,
            allowed,
        ));
        assert!(!is_target_origin_allowed(
            &Url::parse("wss://lk.local/rtc").unwrap(),
            &origin,
            allowed,
        ));

        // Rejects scheme downgrade (ws vs https)
        assert!(!is_target_origin_allowed(
            &Url::parse("ws://lk.local:7880/rtc").unwrap(),
            &origin,
            allowed,
        ));
        assert!(!is_target_origin_allowed(
            &Url::parse("ws://campfire.local:443/rtc").unwrap(),
            &origin,
            allowed,
        ));

        // Rejects unregistered host
        assert!(!is_target_origin_allowed(
            &Url::parse("wss://evil.local:7880/rtc").unwrap(),
            &origin,
            allowed,
        ));
    }
}
