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
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tauri::State;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use url::Url;

const MAX_CONCURRENT_PROXY_CONNS: usize = 4;
const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ProxyState {
    handles: StdMutex<HashMap<String, JoinHandle<()>>>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self {
            handles: StdMutex::new(HashMap::new()),
        }
    }
}

impl ProxyState {
    /// Abort all active loopback WSS proxy listeners (and their `JoinSet` child tasks).
    pub fn stop_all(&self) {
        if let Ok(mut map) = self.handles.lock() {
            for (_, handle) in map.drain() {
                handle.abort();
            }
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

fn normalized_scheme_and_host(url: &Url) -> Option<(String, String)> {
    let scheme = match url.scheme().to_ascii_lowercase().as_str() {
        "wss" | "https" => "https".to_string(),
        "ws" | "http" => "http".to_string(),
        _ => return None,
    };
    let host = url.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((scheme, host))
}

fn is_target_host_allowed(target: &Url, origin: &Url) -> bool {
    let Some(target_sh) = normalized_scheme_and_host(target) else {
        return false;
    };
    normalized_scheme_and_host(origin).as_ref() == Some(&target_sh)
}

async fn run_proxy_accept_loop(
    listener: TcpListener,
    sem: Arc<Semaphore>,
    connector: tokio_tungstenite::Connector,
    target: Url,
    cap_token: String,
    handshake_timeout: Duration,
) {
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn = connector.clone();
                let tgt_base = target.clone();
                let expected_tok = cap_token.clone();
                conns.spawn(async move {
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
                    let Ok(Ok(client_ws)) = tokio::time::timeout(
                        handshake_timeout,
                        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_cfg)),
                    )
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
        }
    }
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
    if !is_target_host_allowed(&target, &origin_parsed) {
        return Err("Loopback WSS proxy target host must match server_url host".into());
    }
    let origin_registered = net.allowed_origins.lock().await.contains(&origin);
    if !origin_registered {
        return Err("Loopback WSS proxy server_url origin is not registered".into());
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
    let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_cfg));

    let task = tokio::spawn(run_proxy_accept_loop(
        listener,
        sem,
        connector,
        target,
        cap_token,
        PROXY_HANDSHAKE_TIMEOUT,
    ));

    proxy_state
        .handles
        .lock()
        .map_err(|_| "ProxyState lock poisoned".to_string())?
        .insert(proxy_id.clone(), task);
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
    let handle = proxy_state
        .handles
        .lock()
        .map_err(|_| "ProxyState lock poisoned".to_string())?
        .remove(&proxy_id);
    if let Some(h) = handle {
        h.abort();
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
    fn target_host_allows_same_host_livekit_port_and_rejects_cross_host_or_downgrade() {
        let origin = Url::parse("https://campfire.local:8443").unwrap();

        // Same host, same port (wss<->https) and case-insensitive hostname.
        assert!(is_target_host_allowed(
            &Url::parse("wss://campfire.local:8443/rtc").unwrap(),
            &origin,
        ));
        assert!(is_target_host_allowed(
            &Url::parse("wss://CAMPFIRE.LOCAL:8443/rtc").unwrap(),
            &origin,
        ));

        // Same host, different port (:8443 server vs :7880 LiveKit) succeeds under server_url's CA PEM.
        assert!(is_target_host_allowed(
            &Url::parse("wss://campfire.local:7880/rtc").unwrap(),
            &origin,
        ));
        assert!(is_target_host_allowed(
            &Url::parse("wss://CAMPFIRE.LOCAL:7880/rtc").unwrap(),
            &origin,
        ));

        // Rejects scheme downgrade (ws vs https).
        assert!(!is_target_host_allowed(
            &Url::parse("ws://campfire.local:7880/rtc").unwrap(),
            &origin,
        ));
        assert!(!is_target_host_allowed(
            &Url::parse("ws://campfire.local:8443/rtc").unwrap(),
            &origin,
        ));

        // Rejects cross-host targets (never reuse another account's origin/CA).
        assert!(!is_target_host_allowed(
            &Url::parse("wss://lk.local:7880/rtc").unwrap(),
            &origin,
        ));
        assert!(!is_target_host_allowed(
            &Url::parse("wss://evil.local:7880/rtc").unwrap(),
            &origin,
        ));
        assert!(!is_target_host_allowed(
            &Url::parse("wss://campfire.local.evil.test:7880/rtc").unwrap(),
            &origin,
        ));

        // Plain ws allowed only when server_url itself is http on the same host.
        let http_origin = Url::parse("http://127.0.0.1:8000").unwrap();
        assert!(is_target_host_allowed(
            &Url::parse("ws://127.0.0.1:7880/rtc").unwrap(),
            &http_origin,
        ));
        assert!(!is_target_host_allowed(
            &Url::parse("ws://127.0.0.2:7880/rtc").unwrap(),
            &http_origin,
        ));
    }

    #[tokio::test]
    async fn stalled_handshake_times_out_and_releases_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sem = Arc::new(Semaphore::new(1));
        let tls_cfg = build_rustls_client_config_pub(None).unwrap();
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_cfg));
        let target = Url::parse("wss://127.0.0.1:1/rtc").unwrap();
        let task = tokio::spawn(run_proxy_accept_loop(
            listener,
            Arc::clone(&sem),
            connector,
            target,
            "tok".into(),
            Duration::from_millis(100),
        ));

        // Connect and intentionally send nothing to stall the WS upgrade handshake.
        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(sem.available_permits(), 0);

        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(sem.available_permits(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn stop_all_aborts_listener_and_child_joinset_tasks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sem = Arc::new(Semaphore::new(1));
        let tls_cfg = build_rustls_client_config_pub(None).unwrap();
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls_cfg));
        let target = Url::parse("wss://127.0.0.1:1/rtc").unwrap();
        let task = tokio::spawn(run_proxy_accept_loop(
            listener,
            Arc::clone(&sem),
            connector,
            target,
            "tok".into(),
            Duration::from_secs(30),
        ));
        let state = ProxyState::default();
        state.handles.lock().unwrap().insert("p1".into(), task);

        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(sem.available_permits(), 0);

        state.stop_all();
        assert!(state.handles.lock().unwrap().is_empty());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(sem.available_permits(), 1);
    }
}
