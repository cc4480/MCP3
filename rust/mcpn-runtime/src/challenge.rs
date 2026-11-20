//! `WWW-Authenticate` challenges for authorization denials.
//!
//! MCP clients decide what to do after a 401/403 from this header (RFC 6750
//! for the error codes, RFC 9728 for `resource_metadata` discovery). A bare
//! status code gives them nothing to act on.

/// Quote a value for use inside a `quoted-string` (RFC 9110 §5.6.4).
fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Build the `WWW-Authenticate` value for a denied request, or `None` for
/// statuses that carry no challenge (429, 4xx other than auth, ...).
///
/// * 401 without a token: a bare `Bearer` challenge (RFC 6750 §3.1: do not
///   include an error code when the request lacked credentials).
/// * 401 with a token: `error="invalid_token"` (bad signature, expired,
///   unknown issuer, revoked, ...). The reason is deliberately not disclosed.
/// * 403: `error="insufficient_scope"` plus the scope that would have worked.
///
/// `resource_metadata` is the RFC 9728 protected-resource metadata URL, when
/// the operator has one to advertise.
pub fn www_authenticate(
    status: u16,
    token_presented: bool,
    needed_scope: &str,
    resource_metadata: Option<&str>,
) -> Option<String> {
    let mut attrs = vec![r#"realm="mcpn""#.to_string()];
    match status {
        401 => {
            if token_presented {
                attrs.push(r#"error="invalid_token""#.to_string());
            }
        }
        403 => {
            attrs.push(r#"error="insufficient_scope""#.to_string());
            attrs.push(format!(r#"scope="{}""#, quote(needed_scope)));
        }
        _ => return None,
    }
    if let Some(url) = resource_metadata {
        attrs.push(format!(r#"resource_metadata="{}""#, quote(url)));
    }
    Some(format!("Bearer {}", attrs.join(", ")))
}

/// A `resource_metadata_url` must be an absolute http(s) URL with no
/// whitespace or control characters (it is written into a header).
pub fn check_metadata_url(url: &str) -> Result<(), String> {
    let ok_scheme = url.starts_with("https://") || url.starts_with("http://");
    let ok_chars = !url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"');
    if ok_scheme && ok_chars && url.len() > "https://".len() {
        Ok(())
    } else {
        Err(format!(
            "resource_metadata_url must be an absolute http(s) URL, got {:?}",
            url
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthenticated_401_is_a_bare_challenge() {
        assert_eq!(
            www_authenticate(401, false, "mcp:tools:invoke", None).as_deref(),
            Some(r#"Bearer realm="mcpn""#)
        );
    }

    #[test]
    fn rejected_token_is_invalid_token() {
        assert_eq!(
            www_authenticate(401, true, "mcp:tools:invoke", None).as_deref(),
            Some(r#"Bearer realm="mcpn", error="invalid_token""#)
        );
    }

    #[test]
    fn missing_scope_names_the_scope() {
        assert_eq!(
            www_authenticate(403, true, "mcp:admin", None).as_deref(),
            Some(r#"Bearer realm="mcpn", error="insufficient_scope", scope="mcp:admin""#)
        );
    }

    #[test]
    fn resource_metadata_is_advertised_when_configured() {
        let url = "https://mcp.example.com/.well-known/oauth-protected-resource";
        let h = www_authenticate(401, false, "s", Some(url)).unwrap();
        assert!(h.ends_with(&format!(r#"resource_metadata="{}""#, url)), "{}", h);
        let h = www_authenticate(403, true, "mcp:admin", Some(url)).unwrap();
        assert!(h.contains("insufficient_scope") && h.contains("resource_metadata="), "{}", h);
    }

    #[test]
    fn other_statuses_have_no_challenge() {
        for s in [200u16, 400, 404, 429, 431, 502] {
            assert!(www_authenticate(s, true, "s", None).is_none(), "{}", s);
        }
    }

    #[test]
    fn values_cannot_break_out_of_the_quoted_string() {
        let h = www_authenticate(403, true, "a\"b\\c", None).unwrap();
        assert!(h.contains(r#"scope="a\"b\\c""#), "{}", h);
    }

    #[test]
    fn metadata_url_validation() {
        assert!(check_metadata_url("https://x.example/.well-known/oauth-protected-resource").is_ok());
        assert!(check_metadata_url("http://127.0.0.1:8090/meta").is_ok());
        for bad in ["", "ftp://x/y", "https://", "mcp.example.com/meta", "https://x/\"y", "https://x/a b", "https://x/\r\nSet-Cookie: a=b"] {
            assert!(check_metadata_url(bad).is_err(), "{:?}", bad);
        }
    }
}
