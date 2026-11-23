//! Upstream credential injection (gap-audit Step 4, "lite").
//!
//! The proxy strips the client's `Authorization` header by design — the
//! client's MCP-N JWT must never leak upstream. But some upstreams run
//! their own bearer auth (AlterEgo's opaque session token is the case
//! that motivated this): with nothing presented, they 401 every call.
//!
//! `upstream_auth_token_file` in proxy.toml points at a local file whose
//! trimmed contents are the upstream's bearer token. The token is loaded
//! once at startup (fail-closed: a configured-but-unreadable or empty
//! file aborts startup) and injected into every forwarded request after
//! the strip step. It is never logged and never forwarded anywhere else.

use std::path::Path;

/// Read and trim the upstream bearer token from `path`.
/// Errors are plain strings so `main` can print them like other
/// startup-configuration failures.
pub fn load_upstream_token(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    if token.chars().any(|c| c.is_whitespace()) {
        return Err(format!("{} contains whitespace (not a bare token)", path.display()));
    }
    Ok(token)
}

/// Attach `Authorization: Bearer <token>` to an outbound request,
/// replacing anything that survived the strip step.
pub fn apply(request: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    request.header(reqwest::header::AUTHORIZATION, format!("Bearer {}", token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_token_file(contents: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("mcpn-upstream-auth-test-{}.txt", std::process::id()));
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        p
    }

    #[test]
    fn loads_and_trims_token() {
        let p = temp_token_file("  abc123\n");
        assert_eq!(load_upstream_token(&p).unwrap(), "abc123");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn rejects_empty_and_spaced() {
        let p = temp_token_file("   \n");
        assert!(load_upstream_token(&p).is_err());
        let _ = std::fs::remove_file(&p);
        let p = temp_token_file("a b");
        assert!(load_upstream_token(&p).is_err());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn rejects_missing_file() {
        assert!(load_upstream_token(Path::new("/nonexistent/mcpn-token")).is_err());
    }
}
