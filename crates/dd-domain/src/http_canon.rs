/// Linear-time (`O(n)`) HTTP URI path and query canonicalizer.
///
/// Closes interpretation differentials between L7 filters/detectors and downstream web
/// frameworks (e.g. `i%64=1%20UNION` vs `id=1 UNION`, `/%2eenv` or `/public/../.env` vs `/.env`).
pub fn canonicalize_http_target(raw: &str) -> String {
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let (raw_path, raw_query) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_fragment, None),
    };

    let norm_path = canonicalize_http_path(raw_path);
    match raw_query {
        Some(q) if !q.is_empty() => {
            let norm_query = decode_percent_rounds(q, true, 2);
            format!("{norm_path}?{norm_query}")
        }
        _ => norm_path,
    }
}

/// Decodes up to two rounds of percent-encoding on a URI path and resolves `.`, `..` and `//`.
pub fn canonicalize_http_path(raw_path: &str) -> String {
    let decoded = decode_percent_rounds(raw_path, false, 2);
    let normalized_slashes = decoded.replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();

    for seg in normalized_slashes.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }

    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn decode_percent_rounds(input: &str, plus_as_space: bool, max_rounds: usize) -> String {
    let mut current = input.to_string();
    for _ in 0..max_rounds {
        let next = decode_percent_once(&current, plus_as_space);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn decode_percent_once(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                // Strip embedded NUL bytes used for C-string truncation attacks.
                if decoded != 0 {
                    out.push(decoded);
                }
                i += 3;
                continue;
            }
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else if bytes[i] != 0 {
            out.push(bytes[i]);
        }
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_percent_encoded_parameter_names_values_and_double_encoding() {
        assert_eq!(
            canonicalize_http_target("/api/orders?i%64=1+UNI%4fN%20SELECT"),
            "/api/orders?id=1 UNION SELECT"
        );
        assert_eq!(
            canonicalize_http_target("/api/orders?i%2564=1%2520OR%25201=1"),
            "/api/orders?id=1 OR 1=1"
        );
    }

    #[test]
    fn normalizes_dot_segments_encoded_canary_paths_and_nul_bytes() {
        assert_eq!(canonicalize_http_path("/%2eenv"), "/.env");
        assert_eq!(canonicalize_http_path("/public/../.git/%2e/config"), "/.git/config");
        assert_eq!(canonicalize_http_path("/../../wp-login.php%00.png"), "/wp-login.php.png");
    }
}
