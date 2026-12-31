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
/// - Escapes active HTML characters (`&`, `<`, `>`, `"`, `'`) in emitted prose.
/// - Bounds output to `max_bytes` on a UTF-8 char boundary.
pub fn sanitize_markdown(input: &str, allowed_hosts: &[&str], max_bytes: usize) -> SanitizedOutput {
    let mut modified = false;
    let without_blocks = strip_dangerous_html_blocks(input, &mut modified);
    let without_defs = strip_markdown_reference_definitions(&without_blocks, &mut modified);
    let mut out = String::with_capacity(without_defs.len());
    let chars: Vec<char> = without_defs.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        // Remove Markdown image syntax (inline `![alt](target)`, full/collapsed `![alt][ref]`, shortcut `![alt]`).
        if chars[i] == '!'
            && chars.get(i + 1) == Some(&'[')
            && let Some(end) = skip_markdown_image(&chars, i + 1)
        {
            modified = true;
            i = end;
            continue;
        }

        // Validate Markdown link `[label](url)` against destination allowlist.
        if chars[i] == '['
            && let Some((label, url, end)) = parse_markdown_link(&chars, i)
        {
            let safe_label = sanitize_link_label(&label, &mut modified, 0);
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
            '\'' => {
                out.push_str("&#x27;");
                modified = true;
            }
            c if is_bidi_or_zero_width(c) || is_c1_control(c) => {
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
            c if (c as u32) < 0x20 || c == '\u{7f}' || is_c1_control(c) => {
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

/// Returns `true` if `ch` is a Unicode C1 control character (`U+0080..=U+009F`).
pub const fn is_c1_control(ch: char) -> bool {
    matches!(ch, '\u{80}'..='\u{9f}')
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

const BLOCK_TAGS: &[&str] = &["script", "iframe", "style", "svg", "object", "embed"];

fn strip_dangerous_html_blocks(input: &str, modified: &mut bool) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut copy_from = 0usize;
    // Monotonic search cursors prevent O(N^2) rescanning on repeated unclosed tags.
    let mut close_exhausted = [false; BLOCK_TAGS.len()];
    let mut cached_close: [Option<(usize, usize)>; BLOCK_TAGS.len()] = [None; BLOCK_TAGS.len()];

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let after_lt = i + 1;
        if starts_with_tag_ci(bytes, after_lt, b"img") {
            let after_name = after_lt + 3;
            out.push_str(&input[copy_from..i]);
            *modified = true;
            let end = find_byte_from(bytes, after_name, b'>').map_or(bytes.len(), |p| p + 1);
            i = end;
            copy_from = end;
            continue;
        }
        if let Some((tag_idx, tag)) = BLOCK_TAGS
            .iter()
            .enumerate()
            .find(|(_, t)| starts_with_tag_ci(bytes, after_lt, t.as_bytes()))
        {
            let after_name = after_lt + tag.len();
            out.push_str(&input[copy_from..i]);
            *modified = true;

            let close_end = if close_exhausted[tag_idx] {
                None
            } else if let Some((cstart, cend)) = cached_close[tag_idx]
                && cstart >= after_name
            {
                Some(cend)
            } else if let Some((cstart, cend)) =
                find_closing_tag_ci(bytes, after_name, tag.as_bytes())
            {
                cached_close[tag_idx] = Some((cstart, cend));
                Some(cend)
            } else {
                close_exhausted[tag_idx] = true;
                cached_close[tag_idx] = None;
                None
            };

            let end = if let Some(cend) = close_end {
                cend
            } else if let Some(gt) = find_byte_from(bytes, after_name, b'>') {
                gt + 1
            } else {
                bytes.len()
            };
            i = end;
            copy_from = end;
            continue;
        }
        i += 1;
    }

    if copy_from < input.len() {
        out.push_str(&input[copy_from..]);
    }
    out
}

fn is_tag_boundary(b: u8) -> bool {
    matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')
}

fn starts_with_tag_ci(bytes: &[u8], start: usize, tag: &[u8]) -> bool {
    let end = start + tag.len();
    if let Some(slice) = bytes.get(start..end)
        && slice.eq_ignore_ascii_case(tag)
        && let Some(&next) = bytes.get(end)
    {
        return is_tag_boundary(next);
    }
    false
}

fn find_byte_from(bytes: &[u8], start: usize, needle: u8) -> Option<usize> {
    bytes
        .get(start..)?
        .iter()
        .position(|&b| b == needle)
        .map(|rel| start + rel)
}

fn find_closing_tag_ci(bytes: &[u8], start: usize, tag: &[u8]) -> Option<(usize, usize)> {
    let mut pos = start;
    while pos + 2 + tag.len() < bytes.len() {
        if bytes[pos] == b'<'
            && bytes[pos + 1] == b'/'
            && bytes[pos + 2..pos + 2 + tag.len()].eq_ignore_ascii_case(tag)
        {
            let after_name = pos + 2 + tag.len();
            if let Some(&b) = bytes.get(after_name)
                && (b == b'>' || matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c))
                && let Some(gt) = find_byte_from(bytes, after_name, b'>')
            {
                return Some((pos, gt + 1));
            }
        }
        pos += 1;
    }
    None
}

fn strip_markdown_reference_definitions(input: &str, modified: &mut bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut lines = input.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let stripped_eol = line.trim_end_matches(['\r', '\n']);
        if let Some(after_colon) = match_reference_definition_prefix(stripped_eol) {
            *modified = true;
            // CommonMark permits the URL destination on the immediately following line.
            if after_colon.trim().is_empty()
                && let Some(&next_line) = lines.peek()
                && !next_line.trim_end_matches(['\r', '\n']).trim().is_empty()
            {
                lines.next();
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

fn match_reference_definition_prefix(line: &str) -> Option<&str> {
    let mut s = line;
    // Strip optional blockquote markers and up to 3 leading spaces.
    loop {
        let mut spaces = 0usize;
        let bytes = s.as_bytes();
        while spaces < 3 && bytes.get(spaces) == Some(&b' ') {
            spaces += 1;
        }
        let rest = &s[spaces..];
        if let Some(after_bq) = rest.strip_prefix('>') {
            s = after_bq;
        } else {
            s = rest;
            break;
        }
    }
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    if chars.first().map(|(_, c)| *c) != Some('[') {
        return None;
    }
    let mut depth = 1usize;
    let mut idx = 1usize;
    while idx < chars.len() {
        let (_, ch) = chars[idx];
        if ch == '\\' {
            idx += 2;
            continue;
        }
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    if depth != 0 || idx == 1 {
        return None;
    }
    let (_, next_ch) = *chars.get(idx + 1)?;
    if next_ch != ':' {
        return None;
    }
    let after_colon_byte = chars[idx + 1].0 + ':'.len_utf8();
    Some(&s[after_colon_byte..])
}

fn sanitize_link_label(label: &str, modified: &mut bool, depth: usize) -> String {
    if depth > 8 {
        return escape_html_text(label, modified);
    }
    let chars: Vec<char> = label.chars().collect();
    let mut stripped = String::with_capacity(label.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '!'
            && chars.get(i + 1) == Some(&'[')
            && let Some(end) = skip_markdown_image(&chars, i + 1)
        {
            *modified = true;
            i = end;
            continue;
        }
        if chars[i] == '['
            && let Some((inner, _, end)) = parse_markdown_link(&chars, i)
        {
            *modified = true;
            stripped.push_str(&sanitize_link_label(&inner, modified, depth + 1));
            i = end;
            continue;
        }
        stripped.push(chars[i]);
        i += 1;
    }
    escape_html_text(&stripped, modified)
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
            '\'' => {
                out.push_str("&#x27;");
                *modified = true;
            }
            c if is_bidi_or_zero_width(c) || is_c1_control(c) => {
                *modified = true;
            }
            c => out.push(c),
        }
    }
    out
}

const MAX_MARKDOWN_LINK_SPAN: usize = 4096;

fn is_blank_line_break(chars: &[char], idx: usize) -> bool {
    if chars.get(idx) != Some(&'\n') {
        return false;
    }
    let mut k = idx + 1;
    while matches!(chars.get(k), Some(' ' | '\t' | '\r')) {
        k += 1;
    }
    chars.get(k) == Some(&'\n')
}

fn find_matching_bracket(chars: &[char], start: usize) -> Option<usize> {
    if chars.get(start) != Some(&'[') {
        return None;
    }
    let limit = chars
        .len()
        .min(start.saturating_add(MAX_MARKDOWN_LINK_SPAN));
    let mut depth = 1usize;
    let mut i = start + 1;
    while i < limit {
        let ch = chars[i];
        if is_blank_line_break(chars, i) {
            return None;
        }
        if ch == '\\' {
            i += 2;
            continue;
        }
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_markdown_image(chars: &[char], bracket_pos: usize) -> Option<usize> {
    if let Some((_, _, end)) = parse_markdown_link(chars, bracket_pos) {
        return Some(end);
    }
    let close = find_matching_bracket(chars, bracket_pos)?;
    // Full or collapsed reference-style image: `![alt][ref]` / `![alt][]`.
    if chars.get(close + 1) == Some(&'[')
        && let Some(ref_close) = find_matching_bracket(chars, close + 1)
    {
        return Some(ref_close + 1);
    }
    // Shortcut reference-style image: `![alt]`.
    Some(close + 1)
}

fn parse_markdown_link(chars: &[char], start: usize) -> Option<(String, String, usize)> {
    let close = find_matching_bracket(chars, start)?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let label: String = chars[start + 1..close].iter().collect();
    let url_start = close + 2;
    let limit = chars
        .len()
        .min(url_start.saturating_add(MAX_MARKDOWN_LINK_SPAN));
    let mut j = url_start;
    let mut paren_depth = 0usize;
    while j < limit {
        if is_blank_line_break(chars, j) {
            return None;
        }
        match chars[j] {
            '(' => paren_depth += 1,
            ')' if paren_depth == 0 => {
                let url: String = chars[url_start..j].iter().collect();
                return Some((label, url.trim().to_owned(), j + 1));
            }
            ')' => paren_depth -= 1,
            _ => {}
        }
        j += 1;
    }
    None
}

fn is_allowed_http_url(raw_url: &str, allowed_hosts: &[&str]) -> bool {
    if raw_url
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'\'' | b'<' | b'>'))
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
    let host = match authority.split_once(':') {
        None => authority,
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.starts_with('0')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(port) = port_str.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
            h
        }
    };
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
