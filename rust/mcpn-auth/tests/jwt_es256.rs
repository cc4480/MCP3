//! ES256 (EC P-256) JWKS verification.
//!
//! Tokens are minted at test time from a throwaway P-256 key, so their
//! `nbf`/`exp` are always relative to "now". (An earlier version pinned a
//! one-hour token generated on 2026-11-14; it expired and `es256_valid_accepts`
//! failed forever after, while the reject tests kept passing for the wrong
//! reason: an expired token is rejected no matter what else is wrong with it.)
//! Every negative test below therefore first proves a *control* token verifies,
//! so a rejection can only come from the property under test.

#![cfg(feature = "jwt")]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use mcpn_auth::jwt::verify_jwt;
use serde_json::json;

// TEST-ONLY P-256 key (PKCS8). It protects nothing; never reuse it anywhere.
const TEST_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTFEkvGH6cTsrtnCj\n\
mC5EjOCjgoQf0EK2QCQvlWhkGCuhRANCAASLZPjx1e6hZzedUDp/UsQrxyOFiseF\n\
IBNUZV7xgcDiM4Yb1XzrKsWhlWCS5vWgCr9ne960DS2Sa5hkxE3BH1ST\n\
-----END PRIVATE KEY-----\n";
const X: &str = "i2T48dXuoWc3nVA6f1LEK8cjhYrHhSATVGVe8YHA4jM";
const Y: &str = "hhvVfOsqxaGVYJLm9aAKv2d73rQNLZJrmGTETcEfVJM";
const KID: &str = "es256-test";

fn jwks_with_crv(crv: &str) -> String {
    json!({"keys": [{"kty": "EC", "crv": crv, "kid": KID, "x": X, "y": Y}]}).to_string()
}

fn jwks() -> String {
    jwks_with_crv("P-256")
}

fn oct_jwks() -> String {
    json!({"keys": [{"kty": "oct", "kid": KID, "k": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA"}]})
        .to_string()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

/// Mint an ES256 token whose `nbf`/`exp` are offsets (seconds) from now.
fn mint(nbf_offset: i64, exp_offset: i64) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(KID.to_string());
    let claims = json!({
        "sub": "live-tester",
        "scope": "mcp:tools:invoke",
        "nbf": now() + nbf_offset,
        "exp": now() + exp_offset,
    });
    encode(
        &header,
        &claims,
        &EncodingKey::from_ec_pem(TEST_PRIV_PEM.as_bytes()).expect("test key"),
    )
    .expect("sign")
}

fn valid() -> String {
    mint(-60, 300)
}

#[test]
fn es256_valid_accepts() {
    let c = verify_jwt(&valid(), &jwks(), None, None).expect("valid ES256 must verify");
    assert_eq!(c.cid, "live-tester");
    assert!(c.scopes.iter().any(|s| s == "mcp:tools:invoke"));
}

#[test]
fn es256_expired_rejects() {
    verify_jwt(&valid(), &jwks(), None, None).expect("control token must verify");
    assert!(verify_jwt(&mint(-3600, -120), &jwks(), None, None).is_err());
}

#[test]
fn es256_not_yet_valid_rejects() {
    verify_jwt(&valid(), &jwks(), None, None).expect("control token must verify");
    assert!(verify_jwt(&mint(3600, 7200), &jwks(), None, None).is_err());
}

#[test]
fn es256_tampered_rejects() {
    let good = valid();
    verify_jwt(&good, &jwks(), None, None).expect("control token must verify");
    // Keep header and signature, swap in a payload that grants more.
    let parts: Vec<&str> = good.split('.').collect();
    let mut payload: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    payload["scope"] = json!("mcp:tools:invoke mcp:admin");
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()),
        parts[2]
    );
    assert!(verify_jwt(&forged, &jwks(), None, None).is_err());
}

#[test]
fn oct_jwk_rejects_fail_closed() {
    let good = valid();
    verify_jwt(&good, &jwks(), None, None).expect("control token must verify");
    assert!(verify_jwt(&good, &oct_jwks(), None, None).is_err());
}

#[test]
fn token_without_a_subject_rejects() {
    verify_jwt(&valid(), &jwks(), None, None).expect("control token must verify");
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(KID.to_string());
    let claims = json!({"scope": "mcp:tools:invoke", "nbf": now() - 60, "exp": now() + 300});
    let no_sub = encode(&header, &claims, &EncodingKey::from_ec_pem(TEST_PRIV_PEM.as_bytes()).unwrap()).unwrap();
    assert!(verify_jwt(&no_sub, &jwks(), None, None).is_err());
}

#[test]
fn only_an_unknown_kid_calls_for_a_jwks_refresh() {
    use mcpn_auth::jwt::kid_needs_refresh;
    let good = valid();
    assert!(!kid_needs_refresh(&good, &jwks()), "known kid: a refetch cannot help");
    assert!(kid_needs_refresh(&good, &jwks().replace(KID, "rotated")), "unknown kid: may be rotation");
    assert!(kid_needs_refresh(&good, "not json"), "unusable JWKS");
    assert!(!kid_needs_refresh("not.a.jwt", &jwks()), "garbage is never fixed by a refetch");
    assert!(!kid_needs_refresh("", &jwks()));
}

#[test]
fn ec_curve_must_match_the_token_alg() {
    let good = valid();
    verify_jwt(&good, &jwks(), None, None).expect("control token must verify");
    // An ES256 token against a key declared P-384 must not verify.
    assert!(verify_jwt(&good, &jwks_with_crv("P-384"), None, None).is_err());
}
