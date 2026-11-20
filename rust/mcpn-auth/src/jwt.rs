//! JWT/JWKS verification for external OIDC identity providers.

#![cfg(feature = "jwt")]

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::Value;

use crate::{AuthError, Claims};

/// Verify a JWT against a JWKS document, selecting the key by the token's kid.
/// Supports RSA (RS256/384/512) and EC P-256/P-384 (ES256/ES384) keys.
/// Rejects `none`, `HS256`, and any JWK whose `kty`/`crv` we do not recognise.
pub fn verify_jwt(
    token: &str,
    jwks_json: &str,
    issuer: Option<&str>,
    audience: Option<&str>,
) -> Result<Claims, AuthError> {
    // Explicitly reject `alg: none` (and any HMAC alg) from the raw header
    // before jsonwebtoken parses it, so unsigned/symmetric tokens fail closed
    // even if library behavior changes.
    reject_forbidden_alg(token)?;

    let header = decode_header(token).map_err(|_| AuthError::BadFormat)?;
    let kid = header.kid.ok_or(AuthError::BadFormat)?;

    let jwks: Value = serde_json::from_str(jwks_json).map_err(|_| AuthError::BadFormat)?;
    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or(AuthError::BadFormat)?;
    let jwk = keys
        .iter()
        .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid.as_str()))
        .ok_or(AuthError::BadFormat)?;

    // Cross-check the token's `alg` against the JWK's `kty`/`crv` so a key
    // can never be used with an algorithm from another family.
    check_alg_for_jwk(header.alg, jwk)?;

    let decoding = decoding_key_from_jwk(jwk)?;

    // Strict time enforcement: exp required and validated, nbf validated when
    // present, zero leeway so expired/not-yet-valid tokens fail deterministically.
    let mut validation = Validation::new(header.alg);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.leeway = 0;
    validation.required_spec_claims = ["exp".to_string()].into_iter().collect();
    if let Some(iss) = issuer {
        validation.set_issuer(&[iss]);
    }
    if let Some(aud) = audience {
        validation.set_audience(&[aud]);
    }

    let data = decode::<Value>(token, &decoding, &validation).map_err(|_| AuthError::BadSignature)?;
    let claims = data.claims;
    // A token must say who it is for. Defaulting a missing `sub` to "unknown"
    // put every anonymous token on one shared rate-limit bucket and receipt
    // chain, the same one used for unauthenticated denials.
    let cid = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or(AuthError::BadFormat)?
        .to_string();
    // Delegation claims in an IdP's JWT (RFC 8693 `act` / `may_act`, or our own
    // `anc` / `dep`) are not interpreted by this verifier: it cannot check the
    // chain behind them, and ignoring a constraint is not an option. Refuse.
    for name in ["act", "may_act", "anc", "dep"] {
        if claims.get(name).is_some() {
            return Err(AuthError::UnsupportedClaim(name.to_string()));
        }
    }
    Ok(Claims {
        cid,
        client: None,
        scopes: parse_scopes(&claims),
        nbf: claims.get("nbf").and_then(|v| v.as_f64()).unwrap_or(0.0),
        exp: claims.get("exp").and_then(|v| v.as_f64()).unwrap_or(0.0),
        jti: claims
            .get("jti")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        // `jsonwebtoken` has already enforced `aud` against the configured audience.
        aud: None,
        // Carried so the server can refuse a proof-of-possession token it
        // cannot verify (`delegation::validate`), never accept it as a bearer.
        cnf: claims.get("cnf").cloned(),
        ..Default::default()
    })
}

/// True when `token` names a `kid` that `jwks_json` does not contain (or the
/// JWKS is unusable): the only situation where fetching a fresh JWKS could
/// change a verification outcome (key rotation). A token that is not a JWT, has
/// no `kid`, or names a key we already hold can never be fixed by a refetch, so
/// it must not trigger one.
pub fn kid_needs_refresh(token: &str, jwks_json: &str) -> bool {
    let Some(kid) = decode_header(token).ok().and_then(|h| h.kid) else {
        return false;
    };
    let Ok(jwks) = serde_json::from_str::<Value>(jwks_json) else {
        return true;
    };
    match jwks.get("keys").and_then(|k| k.as_array()) {
        Some(keys) => !keys
            .iter()
            .any(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid.as_str())),
        None => true,
    }
}

/// Reject `alg: none` and HMAC algorithms by inspecting the raw header JSON.
fn reject_forbidden_alg(token: &str) -> Result<(), AuthError> {
    let header_b64 = token.split('.').next().ok_or(AuthError::BadFormat)?;
    let raw = base64_url_decode(header_b64)?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| AuthError::BadFormat)?;
    let alg = v
        .get("alg")
        .and_then(|a| a.as_str())
        .ok_or(AuthError::BadFormat)?;
    if alg.eq_ignore_ascii_case("none")
        || alg.eq_ignore_ascii_case("hs256")
        || alg.eq_ignore_ascii_case("hs384")
        || alg.eq_ignore_ascii_case("hs512")
    {
        return Err(AuthError::BadFormat);
    }
    Ok(())
}

fn base64_url_decode(seg: &str) -> Result<Vec<u8>, AuthError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    URL_SAFE_NO_PAD.decode(seg).map_err(AuthError::Base64)
}

/// Enforce RSA <-> RS256/384/512, EC P-256 <-> ES256, EC P-384 <-> ES384.
/// Any `crv` mismatch (or missing/unknown `crv` on EC keys) is rejected.
fn check_alg_for_jwk(alg: Algorithm, jwk: &Value) -> Result<(), AuthError> {
    let kty = jwk.get("kty").and_then(|v| v.as_str());
    let crv = jwk.get("crv").and_then(|v| v.as_str());
    let ok = match (kty, crv) {
        (Some("RSA"), None) => matches!(alg, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512),
        // RSA JWKs carry no `crv`; a `crv` on an RSA key is a mismatch.
        (Some("RSA"), Some(_)) => false,
        (Some("EC"), Some("P-256")) => alg == Algorithm::ES256,
        (Some("EC"), Some("P-384")) => alg == Algorithm::ES384,
        // EC keys must declare a known curve; RSA/EC families never mix.
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(AuthError::BadFormat)
    }
}

fn decoding_key_from_jwk(jwk: &Value) -> Result<DecodingKey, AuthError> {
    match jwk.get("kty").and_then(|v| v.as_str()) {
        Some("RSA") => {
            let n = jwk.get("n").and_then(|v| v.as_str()).ok_or(AuthError::BadFormat)?;
            let e = jwk.get("e").and_then(|v| v.as_str()).ok_or(AuthError::BadFormat)?;
            DecodingKey::from_rsa_components(n, e).map_err(|_| AuthError::BadFormat)
        }
        // ES256 (P-256) and ES384 (P-384). `x`/`y` are base64url-encoded
        // coordinates; jsonwebtoken builds the SEC1 point from them.
        Some("EC") => {
            let x = jwk.get("x").and_then(|v| v.as_str()).ok_or(AuthError::BadFormat)?;
            let y = jwk.get("y").and_then(|v| v.as_str()).ok_or(AuthError::BadFormat)?;
            DecodingKey::from_ec_components(x, y).map_err(|_| AuthError::BadFormat)
        }
        // Never accept oct/symmetric JWKs or unknown key types: fail closed.
        _ => Err(AuthError::BadFormat),
    }
}

fn parse_scopes(v: &Value) -> Vec<String> {
    if let Some(s) = v.get("scope").and_then(|x| x.as_str()) {
        return s.split_whitespace().map(|x| x.to_string()).collect();
    }
    if let Some(arr) = v.get("scp").and_then(|x| x.as_array()) {
        return arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect();
    }
    Vec::new()
}
