//! Shared bearer-token verifier: Ed25519 or JWKS/OIDC.

use std::collections::HashSet;
use std::sync::Mutex;

use mcpn_auth::{parse_verifying_key, verify_token, Claims, VerifyingKey};

use crate::ops::now_secs;

struct CachedJwks {
    json: String,
    fetched_at: f64,
}

pub struct JwksBackend {
    url: String,
    issuer: Option<String>,
    audience: Option<String>,
    client: reqwest::Client,
    cache: Mutex<Option<CachedJwks>>,
}

impl JwksBackend {
    fn new(url: String, issuer: Option<String>, audience: Option<String>) -> Self {
        JwksBackend {
            url,
            issuer,
            audience,
            client: reqwest::Client::new(),
            cache: Mutex::new(None),
        }
    }

    async fn verify(&self, token: &str) -> Option<Claims> {
        let json = self.jwks_json(false).await?;
        match mcpn_auth::jwt::verify_jwt(
            token,
            &json,
            self.issuer.as_deref(),
            self.audience.as_deref(),
        ) {
            Ok(c) => Some(c),
            Err(_) => {
                let fresh = self.jwks_json(true).await?;
                mcpn_auth::jwt::verify_jwt(
                    token,
                    &fresh,
                    self.issuer.as_deref(),
                    self.audience.as_deref(),
                )
                .ok()
            }
        }
    }

    async fn jwks_json(&self, force: bool) -> Option<String> {
        if !force {
            let cached = {
                let guard = self.cache.lock().unwrap();
                guard
                    .as_ref()
                    .filter(|c| now_secs() - c.fetched_at < 300.0)
                    .map(|c| c.json.clone())
            };
            if let Some(json) = cached {
                return Some(json);
            }
        }
        let resp = self.client.get(&self.url).send().await.ok()?;
        let text = resp.text().await.ok()?;
        let mut guard = self.cache.lock().unwrap();
        *guard = Some(CachedJwks {
            json: text.clone(),
            fetched_at: now_secs(),
        });
        Some(text)
    }
}

pub enum Verifier {
    Ed25519(VerifyingKey),
    Jwks(JwksBackend),
}

pub struct AuthState {
    verifier: Verifier,
    /// Revoked JWT IDs. Tokens without a `jti` (including all pre-jti
    /// Ed25519 tokens) skip this check, so old tokens keep working.
    denied_jtis: Mutex<HashSet<String>>,
}

impl AuthState {
    pub fn ed25519(vk: VerifyingKey) -> Self {
        AuthState {
            verifier: Verifier::Ed25519(vk),
            denied_jtis: Mutex::new(HashSet::new()),
        }
    }

    pub fn jwks(url: String, issuer: Option<String>, audience: Option<String>) -> Self {
        AuthState {
            verifier: Verifier::Jwks(JwksBackend::new(url, issuer, audience)),
            denied_jtis: Mutex::new(HashSet::new()),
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
        if let Some(jti) = claims.jti.as_deref() {
            if self.denied_jtis.lock().unwrap().contains(jti) {
                return None;
            }
        }
        Some(claims)
    }
}
