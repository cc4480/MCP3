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

pub mod delegation;
#[cfg(feature = "jwt")]
pub mod jwt;
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    /// Delegation (HARDENED_PROFILE section 5; see [`delegation`]). All of
    /// these are absent from tokens that do not use delegation, and are not
    /// written for them, so such tokens are byte-for-byte what they were.
    ///
    /// Actor chain, outermost first (`["user:alice","agent:planner"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub act: Vec<String>,
    /// `jti` of every ancestor token, root first. Revoking any of them
    /// invalidates this token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anc: Vec<String>,
    /// Delegation hops from the root token (the root is 0).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dep: u32,
    /// The lineage's delegation envelope: allowed actors, scope ceiling and
    /// maximum depth. A token without it cannot be delegated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_act: Option<delegation::MayAct>,
    /// Confirmation claim (RFC 7800, e.g. `{"jkt": ...}` for DPoP). Recorded
    /// only so that a token carrying one can be *refused*: this server cannot
    /// check proof of possession, and must not treat such a token as a plain
    /// bearer token. Present means present, even if `null`.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub cnf: Option<serde_json::Value>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Deserialize a claim as `Some(..)` whenever the key is there, `null` included.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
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
    /// A claim this verifier does not understand on a token that uses
    /// delegation, or a delegation claim on a token type that cannot carry one.
    #[error("unsupported claim {0:?}")]
    UnsupportedClaim(String),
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
    // Expiry is strict: a token is refused from `exp` on. `skew` is clock tolerance
    // for `nbf` only. (It used to apply to `exp` too, which accepted tokens for up
    // to a minute after they had expired.)
    if claims.exp <= now || claims.nbf > now + skew {
        return Err(AuthError::Expired);
    }
    // A token that uses delegation may carry only claims this verifier
    // understands: a constraint it cannot read is one it cannot enforce.
    delegation::reject_unknown_claims(&payload, &claims)?;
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
            ..Default::default()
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
            ..Default::default()
        };
        let tok = sign_token(&claims, &sk);
        assert!(verify_token(&format!("{}x", tok), &vk, 1500.0, 0.0).is_err());
        assert!(verify_token(&tok, &vk, 2500.0, 0.0).is_err());
        // The boundary is exact: refused at the instant it expires, not before.
        assert!(verify_token(&tok, &vk, 2000.0, 0.0).is_err(), "refused at exp itself");
        assert!(verify_token(&tok, &vk, 1999.5, 0.0).is_ok(), "still good just before exp");
    }

    fn signed(sk: &SigningKey, payload: serde_json::Value) -> String {
        let seg = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        format!("{}.{}", seg, URL_SAFE_NO_PAD.encode(sk.sign(seg.as_bytes()).to_bytes()))
    }

    /// Tokens that do not use delegation must be byte-for-byte what they were
    /// before the delegation claims existed, and old payloads must still parse.
    #[test]
    fn plain_tokens_are_unchanged_by_the_delegation_claims() {
        let (sk, vk) = generate_keypair();
        let claims = Claims {
            cid: "c".into(),
            scopes: vec!["s".into()],
            nbf: 1000.0,
            exp: 2000.0,
            jti: Some("j".into()),
            ..Default::default()
        };
        let tok = sign_token(&claims, &sk);
        let payload = URL_SAFE_NO_PAD.decode(tok.split_once('.').unwrap().0).unwrap();
        assert_eq!(
            String::from_utf8(payload).unwrap(),
            r#"{"cid":"c","scopes":["s"],"nbf":1000.0,"exp":2000.0,"jti":"j"}"#,
            "no delegation key is written for a plain token"
        );
        // A payload written by the previous version (no delegation keys at all).
        let old = signed(&sk, serde_json::json!({"cid":"old","scopes":["s"],"nbf":1000,"exp":2000}));
        let got = verify_token(&old, &vk, 1500.0, 0.0).unwrap();
        assert!(got.act.is_empty() && got.anc.is_empty() && got.dep == 0 && got.may_act.is_none() && got.cnf.is_none());
        // Unknown claims on a plain token are still ignored, as before.
        let extra = signed(&sk, serde_json::json!({"cid":"x","scopes":[],"nbf":1000,"exp":2000,"something":"else"}));
        assert!(verify_token(&extra, &vk, 1500.0, 0.0).is_ok());
    }

    /// Malformed delegation claims make the token unparseable, so it is refused
    /// rather than read as "no delegation".
    #[test]
    fn malformed_delegation_claims_are_refused() {
        let (sk, vk) = generate_keypair();
        let base = |extra: serde_json::Value| {
            let mut v = serde_json::json!({"cid":"x","scopes":["s"],"nbf":1000,"exp":2000,"jti":"j"});
            for (k, val) in extra.as_object().unwrap() {
                v[k] = val.clone();
            }
            signed(&sk, v)
        };
        let bad = [
            serde_json::json!({"act": "user:alice"}),
            serde_json::json!({"act": {"sub": "user:alice"}}), // RFC 8693's nested shape
            serde_json::json!({"act": [1, 2]}),
            serde_json::json!({"anc": "j0"}),
            serde_json::json!({"dep": -1}),
            serde_json::json!({"dep": 1.5}),
            serde_json::json!({"dep": "1"}),
            serde_json::json!({"may_act": {"sub": "agent:planner"}}), // RFC 8693's shape
            serde_json::json!({"may_act": {"actors": [], "scopes": []}}), // max_depth missing
            serde_json::json!({"may_act": {"actors": [], "scopes": [], "max_depth": 1, "extra": 1}}),
            serde_json::json!({"may_act": "agent:planner"}),
        ];
        for extra in bad {
            assert!(verify_token(&base(extra.clone()), &vk, 1500.0, 0.0).is_err(), "{}", extra);
        }
        // A well-formed one parses.
        let ok = base(serde_json::json!({"act": ["user:alice"], "may_act": {"actors": ["agent:*"], "scopes": ["s"], "max_depth": 2}}));
        assert_eq!(verify_token(&ok, &vk, 1500.0, 0.0).unwrap().act, vec!["user:alice"]);
        // Unknown top-level claims are refused once the token uses delegation...
        let unknown = base(serde_json::json!({"act": ["user:alice"], "policy": {"max_calls": 3}}));
        assert!(matches!(verify_token(&unknown, &vk, 1500.0, 0.0), Err(AuthError::UnsupportedClaim(k)) if k == "policy"));
    }

    /// `cnf` is captured whenever the key is present (even `null`), so that a
    /// server can refuse it.
    #[test]
    fn a_cnf_claim_is_always_captured() {
        let (sk, vk) = generate_keypair();
        for cnf in [serde_json::json!({"jkt": "abc"}), serde_json::Value::Null, serde_json::json!("x")] {
            let t = signed(&sk, serde_json::json!({"cid":"x","scopes":[],"nbf":1000,"exp":2000,"cnf": cnf}));
            let c = verify_token(&t, &vk, 1500.0, 0.0).unwrap();
            assert_eq!(c.cnf, Some(cnf));
        }
        let t = signed(&sk, serde_json::json!({"cid":"x","scopes":[],"nbf":1000,"exp":2000}));
        assert!(verify_token(&t, &vk, 1500.0, 0.0).unwrap().cnf.is_none());
    }
}
