//! Shared pop-out window validation and sanitization helpers used by Desktop and Pager.

pub const MAX_POPOUT_TITLE_LEN: usize = 80;
pub const MAX_POPOUT_KEY_LEN: usize = 256;
pub const MAX_POPOUT_MSG_LEN: usize = 32_768;
pub const MAX_POPOUT_SYNC_BYTES: usize = 1024 * 1024;
pub const MAX_STREAM_FRAME_BYTES: usize = 512 * 1024;

pub fn sanitize_popout_id(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect()
}

pub fn sanitize_popout_title(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter_map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                Some(' ')
            } else if c.is_control()
                || matches!(
                    c,
                    '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
            {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let bounded: String = collapsed.chars().take(MAX_POPOUT_TITLE_LEN).collect();
    if bounded.is_empty() {
        "Chat".to_string()
    } else {
        bounded
    }
}

pub fn normalize_popout_kind(kind: &str) -> &'static str {
    match kind.trim() {
        "stream" => "stream",
        "dm" => "dm",
        "group_dm" => "group_dm",
        _ => "channel",
    }
}

pub fn popout_dimensions_for_kind(kind: &str) -> (f64, f64, f64, f64) {
    if kind == "stream" {
        (960.0, 580.0, 480.0, 320.0)
    } else {
        (520.0, 560.0, 340.0, 360.0)
    }
}

pub fn validate_popout_scope(account_key: &str, channel_id: &str) -> Result<(), String> {
    if account_key.trim().is_empty()
        || channel_id.trim().is_empty()
        || account_key.len() > MAX_POPOUT_KEY_LEN
        || channel_id.len() > MAX_POPOUT_KEY_LEN
    {
        return Err("Invalid pop-out conversation scope".into());
    }
    Ok(())
}

pub fn validate_stream_frame_data_url(url: &str) -> Result<(), String> {
    if url.len() > MAX_STREAM_FRAME_BYTES {
        return Err("Stream frame exceeds maximum allowed size".into());
    }
    if !url.starts_with("data:image/jpeg;base64,")
        && !url.starts_with("data:image/png;base64,")
        && !url.starts_with("data:image/webp;base64,")
    {
        return Err("Unsupported stream frame format".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_popout_helpers_strip_bidi_and_bound_fields() {
        assert_eq!(sanitize_popout_id("../evil?x=1"), "evilx1");
        assert!(sanitize_popout_id("///").is_empty());
        assert_eq!(
            sanitize_popout_title("  #general\u{0007}\u{202E}\n\tchat  "),
            "#general chat"
        );
        assert_eq!(sanitize_popout_title("\u{0000}\u{0007}   "), "Chat");
        assert_eq!(sanitize_popout_title(&"a".repeat(200)).chars().count(), 80);
        assert_eq!(normalize_popout_kind("stream"), "stream");
        assert_eq!(normalize_popout_kind("dm"), "dm");
        assert_eq!(normalize_popout_kind("group_dm"), "group_dm");
        assert_eq!(normalize_popout_kind("bogus"), "channel");
        assert!(validate_popout_scope("acc", "ch").is_ok());
        assert!(validate_popout_scope("", "ch").is_err());
        assert!(validate_popout_scope(&"a".repeat(MAX_POPOUT_KEY_LEN + 1), "ch").is_err());
    }
}
