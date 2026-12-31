//! Safe Markdown projection and structured log/trace sanitizers
//! (`docs/Architecture.md` v3.1 §3.3.6, X-15).
//!
//! Pure, deterministic string transforms with zero disk/network/clock access.

/// Result returned by Markdown or structured log sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedOutput {
    /// Sanitized output string.
    pub text: String,
    /// Whether active HTML, images, unapproved links, or control sequences were removed/escaped.
    pub modified: bool,
    /// Whether output was truncated to `max_bytes` on a valid UTF-8 boundary.
    pub truncated: bool,
}

/// Sanitizes untrusted text for Markdown report projection (§3.3.6, X-15):
///
/// - Drops `<script>`, `<iframe>`, `<style>`, `<svg>`, `<object>`, `<embed>` blocks.
/// - Removes all Markdown images `![alt](target)`.
/// - Permits Markdown links `[label](url)` only when `url` is `http://` or `https://`
///   without userinfo and its host matches `allowed_hosts`; otherwise emits escaped `label`.
/// - Escapes active HTML characters (`&`, `<`, `>`, `"`) in emitted prose.
/// - Bounds output to `max_bytes` on a UTF-8 char boundary.
pub fn sanitize_markdown(input: &str, allowed_hosts: &[&str], max_bytes: usize) -> SanitizedOutput {
    let mut modified = false;
    let without_blocks = strip_dangerous_html_blocks(input, &mut modified);
    let mut out = String::with_capacity(without_blocks.len());
    let chars: Vec<char> = without_blocks.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        // Remove Markdown image syntax `![alt](target)`.
        if chars[i] == '!'
            && chars.get(i + 1) == Some(&'[')
            && let Some(end) = skip_markdown_link_or_image(&chars, i + 1)
        {
            modified = true;
            i = end;
            continue;
        }

        // Validate Markdown link `[label](url)` against destination allowlist.
        if chars[i] == '['
            && let Some((label, url, end)) = parse_markdown_link(&chars, i)
        {
            let safe_label = escape_html_text(&label, &mut modified);
            if is_allowed_http_url(&url, allowed_hosts) {
                out.push('[');
                out.push_str(&safe_label);
                out.push_str("](");
                out.push_str(&url);
                out.push(')');
            } else {
                modified = true;
                out.push_str(&safe_label);
            }
            i = end;
            continue;
        }

        let ch = chars[i];
        match ch {
            '&' => {
                out.push_str("&amp;");
                modified = true;
            }
            '<' => {
                out.push_str("&lt;");
                modified = true;
            }
            '>' => {
                out.push_str("&gt;");
                modified = true;
            }
            '"' => {
                out.push_str("&quot;");
                modified = true;
            }
            c if is_bidi_or_zero_width(c) => {
                modified = true;
            }
            c => out.push(c),
        }
        i += 1;
    }

    let (text, truncated) = truncate_utf8_str(out, max_bytes);
    SanitizedOutput {
        text,
        modified,
        truncated,
    }
}

/// Sanitizes untrusted text for structured logs and JSONL traces (§3.3.6, X-15):
///
/// - Strips ANSI CSI / OSC / bare escape sequences.
/// - Escapes `\n`, `\r`, `\t` and strips all other ASCII control characters (`0x00..=0x1F`, `0x7F`).
/// - Strips Unicode bidirectional overrides/isolates and zero-width invisibles.
/// - Bounds output to `max_bytes` on a UTF-8 char boundary.
pub fn sanitize_log(input: &str, max_bytes: usize) -> SanitizedOutput {
    let mut out = String::with_capacity(input.len());
    let mut modified = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            modified = true;
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\u{07}' {
                            break;
                        }
                        if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        match ch {
            '\n' => {
                out.push_str("\\n");
                modified = true;
            }
            '\r' => {
                out.push_str("\\r");
                modified = true;
            }
            '\t' => {
                out.push_str("\\t");
                modified = true;
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                modified = true;
            }
            c if is_bidi_or_zero_width(c) => {
                modified = true;
            }
            c => out.push(c),
        }
    }

    let (text, truncated) = truncate_utf8_str(out, max_bytes);
    SanitizedOutput {
        text,
        modified,
        truncated,
    }
}

/// Returns `true` if `ch` is a Unicode bidi override/isolate or invisible zero-width control.
pub const fn is_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

fn strip_dangerous_html_blocks(input: &str, modified: &mut bool) -> String {
    const TAGS: &[&str] = &["script", "iframe", "style", "svg", "object", "embed"];
    let mut current = input.to_owned();
    for &tag in TAGS {
        let open_needle = format!("<{tag}");
        let close_needle = format!("</{tag}>");
        let mut search_from = 0usize;
        loop {
            let lower = current.to_ascii_lowercase();
            let Some(rel_start) = lower.get(search_from..).and_then(|s| s.find(&open_needle))
            else {
                break;
            };
            let start = search_from + rel_start;
            let after_name = start + open_needle.len();
            let valid_tag_boundary = lower
                .as_bytes()
                .get(after_name)
                .is_some_and(|b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r'));
            if !valid_tag_boundary {
                search_from = after_name;
                continue;
            }
            *modified = true;
            let end = if let Some(rel_close) =
                lower.get(after_name..).and_then(|s| s.find(&close_needle))
            {
                after_name + rel_close + close_needle.len()
            } else if let Some(rel_gt) = lower.get(after_name..).and_then(|s| s.find('>')) {
                after_name + rel_gt + 1
            } else {
                current.len()
            };
            current.replace_range(start..end, "");
            search_from = start;
        }
    }
    // Strip standalone <img ...> tags outright.
    let mut search_from = 0usize;
    loop {
        let lower = current.to_ascii_lowercase();
        let Some(rel_start) = lower.get(search_from..).and_then(|s| s.find("<img")) else {
            break;
        };
        let start = search_from + rel_start;
        let after_name = start + 4;
        if !lower
            .as_bytes()
            .get(after_name)
            .is_some_and(|b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r'))
        {
            search_from = after_name;
            continue;
        }
        *modified = true;
        let end = lower
            .get(after_name..)
            .and_then(|s| s.find('>'))
            .map_or(current.len(), |r| after_name + r + 1);
        current.replace_range(start..end, "");
        search_from = start;
    }
    current
}

fn escape_html_text(s: &str, modified: &mut bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => {
                out.push_str("&amp;");
                *modified = true;
            }
            '<' => {
                out.push_str("&lt;");
                *modified = true;
            }
            '>' => {
                out.push_str("&gt;");
                *modified = true;
            }
            '"' => {
                out.push_str("&quot;");
                *modified = true;
            }
            c if is_bidi_or_zero_width(c) => {
                *modified = true;
            }
            c => out.push(c),
        }
    }
    out
}

fn skip_markdown_link_or_image(chars: &[char], bracket_pos: usize) -> Option<usize> {
    parse_markdown_link(chars, bracket_pos).map(|(_, _, end)| end)
}

fn parse_markdown_link(chars: &[char], start: usize) -> Option<(String, String, usize)> {
    if chars.get(start) != Some(&'[') {
        return None;
    }
    let mut i = start + 1;
    while i < chars.len() && chars[i] != ']' {
        if chars[i] == '\n' {
            return None;
        }
        i += 1;
    }
    if chars.get(i) != Some(&']') || chars.get(i + 1) != Some(&'(') {
        return None;
    }
    let label: String = chars[start + 1..i].iter().collect();
    let url_start = i + 2;
    let mut j = url_start;
    let mut paren_depth = 0usize;
    while j < chars.len() {
        match chars[j] {
            '(' => paren_depth += 1,
            ')' if paren_depth == 0 => {
                let url: String = chars[url_start..j].iter().collect();
                return Some((label, url.trim().to_owned(), j + 1));
            }
            ')' => paren_depth -= 1,
            '\n' => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

fn is_allowed_http_url(raw_url: &str, allowed_hosts: &[&str]) -> bool {
    if raw_url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'<' | b'>'))
    {
        return false;
    }
    let lower = raw_url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    allowed_hosts.iter().any(|allowed| {
        let al = allowed.to_ascii_lowercase();
        if let Some(suffix) = al.strip_prefix("*.") {
            host == suffix || host.ends_with(&format!(".{suffix}"))
        } else {
            host == al
        }
    })
}

fn truncate_utf8_str(mut s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    (s, true)
}
