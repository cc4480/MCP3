//! MCP-N Ed25519 scoped bearer tokens.
//!
//! Wire format:
//! base64url_nopad(JSON(payload)) . base64url_nopad(Ed25519(payload_segment))
//!
//! payload: { cid, client?, scopes: [str], nbf: f64, exp: f64 }
//!
//! The signature covers the exact payload segment bytes, so Rust-signed tokens
//! verify in Python and Python-signed tokens verify in Rust regardless of JSON
//! key order.

#![forbid(unsafe_code)]

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};

#[cfg(feature = "jwt")]
pub mod jwt;
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub cid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub nbf: f64,
    pub exp: f64,
    /// JWT ID for revocation. `None` (including all pre-jti Ed25519 tokens)
    /// means "no revocation identity": denylist checks skip such tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Who the token was minted for (RFC 7519 `aud`). A server that sets an
    /// audience accepts only tokens minted for it, so a token issued for one
    /// server is useless against another that trusts the same issuer key.
    /// `None` on tokens minted without `--aud` and on JWTs (the JWT verifier
    /// checks `aud` itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
}

/// A fresh random token id: 128 bits from the OS RNG, lowercase hex. Minted
/// into every token so it can be revoked later.
pub fn random_jti() -> String {
    use rand_core::RngCore;
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("bad token format")]
    BadFormat,
    #[error("bad signature")]
    BadSignature,
    #[error("token expired or not yet valid")]
    Expired,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64 error: {0}")]
    Base64(#[from] base64::DecodeError),
}

pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let mut csprng = rand_core::OsRng;
    let sk = SigningKey::generate(&mut csprng);
    let vk = sk.verifying_key();
    (sk, vk)
}

pub fn sign_token(claims: &Claims, sk: &SigningKey) -> String {
    let payload = serde_json::to_vec(claims).expect("claims serialize");
    let seg = URL_SAFE_NO_PAD.encode(payload);
    let sig = sk.sign(seg.as_bytes());
    format!("{}.{}", seg, URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

pub fn verify_token(
    token: &str,
    vk: &VerifyingKey,
    now: f64,
    skew: f64,
) -> Result<Claims, AuthError> {
    let (seg, sig_b64) = token.split_once('.').ok_or(AuthError::BadFormat)?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| AuthError::BadFormat)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(seg.as_bytes(), &sig)
        .map_err(|_| AuthError::BadSignature)?;
    let payload = URL_SAFE_NO_PAD.decode(seg)?;
    let claims: Claims = serde_json::from_slice(&payload)?;
    if claims.exp < now - skew || claims.nbf > now + skew {
        return Err(AuthError::Expired);
    }
    Ok(claims)
}

pub fn has_scope(claims: &Claims, scope: &str) -> bool {
    claims.scopes.iter().any(|s| s == scope)
}

pub fn parse_verifying_key(input: &str) -> Result<VerifyingKey, AuthError> {
    let trimmed = input.trim();
    let raw: Vec<u8> = if trimmed.contains("BEGIN PUBLIC KEY") {
        let b64: String = trimmed
            .lines()
            .filter(|l| !l.contains("-----"))
            .collect::<Vec<_>>()
            .join("");
        STANDARD.decode(b64.trim())?
    } else {
        URL_SAFE_NO_PAD.decode(trimmed)?
    };
    if raw.len() < 32 {
        return Err(AuthError::BadFormat);
    }
    let key32: [u8; 32] = raw[raw.len() - 32..]
        .try_into()
        .map_err(|_| AuthError::BadFormat)?;
    VerifyingKey::from_bytes(&key32).map_err(|_| AuthError::BadFormat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (sk, vk) = generate_keypair();
        let claims = Claims {
            cid: "cli-demo".into(),
            client: Some("test".into()),
            scopes: vec!["mcp:tools:invoke".into()],
            nbf: 1000.0,
            exp: 2000.0,
            jti: None,
            aud: None,
        };
        let tok = sign_token(&claims, &sk);
        let got = verify_token(&tok, &vk, 1500.0, 0.0).unwrap();
        assert_eq!(got.cid, "cli-demo");
        assert!(has_scope(&got, "mcp:tools:invoke"));
        assert!(!has_scope(&got, "mcp:tools:list"));
    }

    #[test]
    fn rejects_tamper_and_expiry() {
        let (sk, vk) = generate_keypair();
        let claims = Claims {
            cid: "x".into(),
            client: None,
            scopes: vec![],
            nbf: 1000.0,
            exp: 2000.0,
            jti: None,
            aud: None,
        };
        let tok = sign_token(&claims, &sk);
        assert!(verify_token(&format!("{}x", tok), &vk, 1500.0, 0.0).is_err());
        assert!(verify_token(&tok, &vk, 2500.0, 0.0).is_err());
    }
}
