//! Shared bearer-token verifier: Ed25519 or JWKS/OIDC.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use mcpn_auth::{parse_verifying_key, verify_token, Claims, VerifyingKey};

use crate::ops::now_secs;

/// Caller id reserved for requests with no verified identity (the receipt
/// chain for unauthenticated denials). No token may claim it.
pub const UNKNOWN_CID: &str = "unknown";

/// Largest JWKS document accepted from an identity provider.
const MAX_JWKS_BYTES: usize = 1 << 20;

/// Tuning for the JWKS fetcher. The defaults are safe for production; tests
/// shrink them.
#[derive(Debug, Clone)]
pub struct JwksOptions {
    /// How long a fetched JWKS is trusted before it is fetched again.
    pub ttl_secs: f64,
    /// Minimum time between two requests to the identity provider, whether
    /// triggered by TTL expiry, a failed fetch, or an unknown `kid`. This is
    /// what stops a stream of bad tokens from turning into a stream of
    /// requests to the IdP.
    pub refresh_cooldown_secs: f64,
    /// Per-request timeout for the JWKS fetch (connect + response).
    pub timeout_secs: f64,
}

impl Default for JwksOptions {
    fn default() -> Self {
        JwksOptions {
            ttl_secs: 300.0,
            refresh_cooldown_secs: 10.0,
            timeout_secs: 5.0,
        }
    }
}

struct CachedJwks {
    json: String,
    fetched_at: f64,
}

#[derive(Default)]
struct JwksState {
    cache: Option<CachedJwks>,
    /// When we last *started* a fetch (success or not). Claimed before the
    /// request is sent so concurrent callers see the cooldown immediately.
    last_attempt: f64,
}

pub struct JwksBackend {
    url: String,
    issuer: Option<String>,
    audience: Option<String>,
    client: reqwest::Client,
    opts: JwksOptions,
    state: Mutex<JwksState>,
}

impl JwksBackend {
    fn new(url: String, issuer: Option<String>, audience: Option<String>, opts: JwksOptions) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs_f64(opts.timeout_secs.max(0.001)))
            .connect_timeout(Duration::from_secs_f64(opts.timeout_secs.max(0.001)))
            .build()
            .expect("build jwks client");
        JwksBackend {
            url,
            issuer,
            audience,
            client,
            opts,
            state: Mutex::new(JwksState::default()),
        }
    }

    async fn verify(&self, token: &str) -> Option<Claims> {
        let json = self.jwks_json(false).await?;
        match mcpn_auth::jwt::verify_jwt(token, &json, self.issuer.as_deref(), self.audience.as_deref()) {
            Ok(c) => Some(c),
            Err(_) => {
                // A refetch can only help when the token names a key we do not
                // hold (rotation). Expired, tampered, wrong-audience and
                // garbage tokens must not make us call the IdP.
                if !mcpn_auth::jwt::kid_needs_refresh(token, &json) {
                    return None;
                }
                let fresh = self.jwks_json(true).await?;
                mcpn_auth::jwt::verify_jwt(token, &fresh, self.issuer.as_deref(), self.audience.as_deref()).ok()
            }
        }
    }

    /// The JWKS to verify against. `rotation` means "the cached set lacks the
    /// token's kid": the cache is bypassed, but the cooldown still applies.
    /// Fails closed: an expired cache is never served, and nothing is fetched
    /// again until the cooldown has passed.
    async fn jwks_json(&self, rotation: bool) -> Option<String> {
        let now = now_secs();
        {
            let mut st = self.state.lock().unwrap();
            if !rotation {
                if let Some(c) = st.cache.as_ref().filter(|c| now - c.fetched_at < self.opts.ttl_secs) {
                    return Some(c.json.clone());
                }
            }
            if now - st.last_attempt < self.opts.refresh_cooldown_secs {
                return None;
            }
            st.last_attempt = now;
        }
        let fetched = self.fetch().await?;
        let mut st = self.state.lock().unwrap();
        st.cache = Some(CachedJwks {
            json: fetched.clone(),
            fetched_at: now_secs(),
        });
        Some(fetched)
    }

    /// One bounded request. Only a 2xx response that is a JWKS document
    /// (`{"keys": [...]}`) of sane size is returned, so an IdP error page can
    /// never be cached as if it were the key set.
    async fn fetch(&self) -> Option<String> {
        let resp = self.client.get(&self.url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        if resp.content_length().map_or(false, |n| n > MAX_JWKS_BYTES as u64) {
            return None;
        }
        let text = resp.text().await.ok()?;
        if text.len() > MAX_JWKS_BYTES {
            return None;
        }
        let doc: serde_json::Value = serde_json::from_str(&text).ok()?;
        doc.get("keys")?.as_array()?;
        Some(text)
    }
}

pub enum Verifier {
    Ed25519(VerifyingKey),
    Jwks(JwksBackend),
}

/// How often a revocation file is checked for changes.
const REVOCATION_POLL_SECS: f64 = 2.0;

#[derive(Default)]
struct RevocationState {
    jtis: HashSet<String>,
    /// (mtime, length) of the file when it was last read.
    stamp: Option<(Option<std::time::SystemTime>, u64)>,
    last_check: f64,
    checked_once: bool,
}

/// A file of revoked token ids, one per line (`#` starts a comment). It is
/// re-read when its modification time or size changes, checked at most every
/// `poll_secs`, so `mcpn revoke` takes effect on a running server within
/// seconds and without a restart. If the file later becomes unreadable the last
/// good list stays in force: a revocation can never be undone by breaking the
/// file.
struct RevocationFile {
    path: PathBuf,
    poll_secs: f64,
    state: Mutex<RevocationState>,
}

impl RevocationFile {
    fn is_revoked(&self, jti: &str) -> bool {
        let now = now_secs();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.checked_once || now - st.last_check >= self.poll_secs {
            st.checked_once = true;
            st.last_check = now;
            if let Ok(meta) = std::fs::metadata(&self.path) {
                let stamp = (meta.modified().ok(), meta.len());
                if st.stamp != Some(stamp) {
                    match std::fs::read_to_string(&self.path) {
                        Ok(text) => {
                            st.jtis = parse_revocations(&text);
                            st.stamp = Some(stamp);
                        }
                        Err(e) => eprintln!(
                            "mcpn: warning: cannot read revocation file {}: {} (keeping the last good list)",
                            self.path.display(),
                            e
                        ),
                    }
                }
            }
            // A missing file simply means nothing is revoked yet.
        }
        st.jtis.contains(jti)
    }
}

fn parse_revocations(text: &str) -> HashSet<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect()
}

pub struct AuthState {
    verifier: Verifier,
    /// Revoked JWT IDs. Tokens without a `jti` (including all pre-jti
    /// Ed25519 tokens) skip this check, so old tokens keep working.
    denied_jtis: Mutex<HashSet<String>>,
    /// Revocations loaded from a file that operators append to.
    revocations: Option<RevocationFile>,
    /// For local Ed25519 tokens: the audience they must have been minted for.
    /// (JWTs are checked against the audience inside the JWT verifier.)
    audience: Option<String>,
    /// Delegation limits applied to every token (`delegation_max_depth`).
    limits: mcpn_auth::delegation::Limits,
}

impl AuthState {
    pub fn ed25519(vk: VerifyingKey) -> Self {
        AuthState {
            verifier: Verifier::Ed25519(vk),
            denied_jtis: Mutex::new(HashSet::new()),
            revocations: None,
            audience: None,
            limits: Default::default(),
        }
    }

    /// Require local Ed25519 tokens to have been minted for `audience`
    /// (`mcpn mint --aud`). Without it, a token minted for one server is
    /// accepted by every server that trusts the same issuer key.
    pub fn with_audience(mut self, audience: Option<String>) -> Self {
        self.audience = audience;
        self
    }

    /// Honour a revocation file (see `mcpn revoke`).
    pub fn with_revocation_file(self, path: PathBuf) -> Self {
        self.with_revocation_file_polling(path, REVOCATION_POLL_SECS)
    }

    /// [`with_revocation_file`](Self::with_revocation_file) with an explicit
    /// poll interval (tests use a short one).
    pub fn with_revocation_file_polling(mut self, path: PathBuf, poll_secs: f64) -> Self {
        self.revocations = Some(RevocationFile {
            path,
            poll_secs,
            state: Mutex::new(RevocationState::default()),
        });
        self
    }

    pub fn jwks(url: String, issuer: Option<String>, audience: Option<String>) -> Self {
        Self::jwks_with_options(url, issuer, audience, JwksOptions::default())
    }

    pub fn jwks_with_options(
        url: String,
        issuer: Option<String>,
        audience: Option<String>,
        opts: JwksOptions,
    ) -> Self {
        AuthState {
            verifier: Verifier::Jwks(JwksBackend::new(url, issuer, audience, opts)),
            denied_jtis: Mutex::new(HashSet::new()),
            revocations: None,
            audience: None,
            limits: Default::default(),
        }
    }

    pub fn from_pem(pem: &str) -> Result<Self, mcpn_auth::AuthError> {
        Ok(Self::ed25519(parse_verifying_key(pem)?))
    }

    /// Revoke a JWT ID: subsequent `verify` calls for tokens carrying this
    /// `jti` fail. Tokens without a `jti` are unaffected.
    pub fn deny_jti(&self, jti: &str) {
        self.denied_jtis.lock().unwrap().insert(jti.to_string());
    }

    /// Lift a `jti` revocation previously installed with [`deny_jti`](Self::deny_jti).
    pub fn undeny_jti(&self, jti: &str) -> bool {
        self.denied_jtis.lock().unwrap().remove(jti)
    }

    pub fn is_jti_denied(&self, jti: &str) -> bool {
        self.denied_jtis.lock().unwrap().contains(jti)
    }

    pub async fn verify(&self, token: &str) -> Option<Claims> {
        let claims = match &self.verifier {
            Verifier::Ed25519(vk) => verify_token(token, vk, now_secs(), 60.0).ok(),
            Verifier::Jwks(jwks) => jwks.verify(token).await,
        }?;
        // A token must name its caller, and may not name the reserved caller
        // that stands for "no verified identity".
        if claims.cid.is_empty() || claims.cid == UNKNOWN_CID {
            return None;
        }
        if let (Verifier::Ed25519(_), Some(want)) = (&self.verifier, &self.audience) {
            if claims.aud.as_deref() != Some(want.as_str()) {
                return None;
            }
        }
        // Delegation: a token that uses it must be internally consistent (this
        // also refuses a `cnf` proof-of-possession claim, which this server
        // cannot check), and it is refused when ANY id in its lineage is
        // revoked: its own `jti` or an ancestor's. Revoking a parent therefore
        // invalidates every descendant, live, with no restart.
        if mcpn_auth::delegation::validate(&claims, &self.limits).is_err() {
            return None;
        }
        for id in claims.lineage_ids() {
            if self.denied_jtis.lock().unwrap_or_else(|e| e.into_inner()).contains(id) {
                return None;
            }
            if self.revocations.as_ref().map_or(false, |r| r.is_revoked(id)) {
                return None;
            }
        }
        Some(claims)
    }

    /// Longest delegation chain this server accepts (`delegation_max_depth`,
    /// 1 to 32). Callers validate the range before calling.
    pub fn with_delegation_max_depth(mut self, max_depth: u32) -> Self {
        self.limits = mcpn_auth::delegation::Limits { max_depth };
        self
    }
}
