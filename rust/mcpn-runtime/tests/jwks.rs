//! JWKS verification against a mock identity provider that counts requests.
//!
//! Regression coverage for the JWKS fetcher: every failed verification used to
//! force a fresh fetch (so bad tokens became requests to the IdP), the client
//! had no timeout, any response body was cached as the key set, and tokens
//! without a `sub` all became the reserved caller "unknown".

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use mcpn_runtime::{now_secs, AuthState, JwksOptions};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// TEST-ONLY P-256 key (same throwaway key as mcpn-auth's ES256 tests).
const TEST_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTFEkvGH6cTsrtnCj\n\
mC5EjOCjgoQf0EK2QCQvlWhkGCuhRANCAASLZPjx1e6hZzedUDp/UsQrxyOFiseF\n\
IBNUZV7xgcDiM4Yb1XzrKsWhlWCS5vWgCr9ne960DS2Sa5hkxE3BH1ST\n\
-----END PRIVATE KEY-----\n";
const X: &str = "i2T48dXuoWc3nVA6f1LEK8cjhYrHhSATVGVe8YHA4jM";
const Y: &str = "hhvVfOsqxaGVYJLm9aAKv2d73rQNLZJrmGTETcEfVJM";

struct Idp {
    status: u16,
    body: String,
    delay_ms: u64,
    hits: usize,
}

fn jwks(kid: &str) -> String {
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": kid, "x": X, "y": Y}]}).to_string()
}

async fn start_idp(status: u16, body: String, delay_ms: u64) -> (String, Arc<Mutex<Idp>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(Idp { status, body, delay_ms, hits: 0 }));
    let shared = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let st = shared.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let (status, body, delay) = {
                    let mut g = st.lock().unwrap();
                    g.hits += 1;
                    (g.status, g.body.clone(), g.delay_ms)
                };
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                let resp = format!(
                    "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{}/jwks", addr), state)
}

fn hits(idp: &Arc<Mutex<Idp>>) -> usize {
    idp.lock().unwrap().hits
}

fn opts(ttl: f64, cooldown: f64, timeout: f64) -> JwksOptions {
    JwksOptions { ttl_secs: ttl, refresh_cooldown_secs: cooldown, timeout_secs: timeout }
}

fn auth(url: String, o: JwksOptions) -> AuthState {
    AuthState::jwks_with_options(url, None, None, o)
}

fn token(kid: &str, sub: Option<&str>, nbf_off: i64, exp_off: i64) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_string());
    let now = now_secs() as i64;
    let mut claims = json!({"scope": "mcp:tools:invoke", "nbf": now + nbf_off, "exp": now + exp_off});
    if let Some(s) = sub {
        claims["sub"] = json!(s);
    }
    encode(&header, &claims, &EncodingKey::from_ec_pem(TEST_PRIV_PEM.as_bytes()).unwrap()).unwrap()
}

fn good(kid: &str) -> String {
    token(kid, Some("alice"), -60, 300)
}

#[tokio::test]
async fn failures_for_a_known_key_never_call_the_idp() {
    let (url, idp) = start_idp(200, jwks("k1"), 0).await;
    // Cooldown 0: only the kid check (not the cooldown) can be holding these back.
    let a = auth(url, opts(300.0, 0.0, 2.0));
    assert_eq!(a.verify(&good("k1")).await.map(|c| c.cid), Some("alice".to_string()));
    assert_eq!(hits(&idp), 1);

    let parts: Vec<String> = good("k1").split('.').map(|s| s.to_string()).collect();
    let mut payload: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
    payload["scope"] = json!("mcp:admin");
    let tampered = format!("{}.{}.{}", parts[0], URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()), parts[2]);

    for _ in 0..10 {
        assert!(a.verify(&token("k1", Some("alice"), -3600, -120)).await.is_none(), "expired");
        assert!(a.verify(&tampered).await.is_none(), "tampered");
        assert!(a.verify("not.a.jwt").await.is_none(), "garbage");
        assert!(a.verify("").await.is_none(), "empty");
    }
    assert_eq!(hits(&idp), 1, "bad tokens must not become requests to the IdP");
}

#[tokio::test]
async fn unknown_kid_refetch_is_rate_limited() {
    let (url, idp) = start_idp(200, jwks("k1"), 0).await;
    let a = auth(url, opts(300.0, 0.4, 2.0));
    assert!(a.verify(&good("k1")).await.is_some());
    assert_eq!(hits(&idp), 1);

    for _ in 0..20 {
        assert!(a.verify(&good("attacker-kid")).await.is_none());
    }
    assert_eq!(hits(&idp), 1, "inside the cooldown an unknown kid must not hit the IdP");

    tokio::time::sleep(Duration::from_millis(450)).await;
    for _ in 0..20 {
        assert!(a.verify(&good("attacker-kid")).await.is_none());
    }
    assert_eq!(hits(&idp), 2, "after the cooldown exactly one refetch, then rate-limited again");
}

#[tokio::test]
async fn key_rotation_is_picked_up() {
    let (url, idp) = start_idp(200, jwks("k1"), 0).await;
    let a = auth(url, opts(300.0, 0.3, 2.0));
    assert!(a.verify(&good("k1")).await.is_some());

    idp.lock().unwrap().body = jwks("k2");
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(a.verify(&good("k2")).await.is_some(), "new kid must verify after one refetch");
    assert_eq!(hits(&idp), 2);
    assert!(a.verify(&good("k2")).await.is_some(), "and then come from the cache");
    assert_eq!(hits(&idp), 2);
}

#[tokio::test]
async fn error_pages_are_not_cached_as_key_sets() {
    for (status, body) in [
        (500u16, "<html>upstream down</html>".to_string()),
        (200, "<html>please sign in</html>".to_string()),
        (200, r#"{"keys":"not-an-array"}"#.to_string()),
        (404, jwks("k1")), // a 4xx is a failure even if the body looks right
    ] {
        let (url, idp) = start_idp(status, body.clone(), 0).await;
        let a = auth(url, opts(300.0, 0.3, 2.0));
        assert!(a.verify(&good("k1")).await.is_none(), "{} {:?}", status, body);
        for _ in 0..10 {
            assert!(a.verify(&good("k1")).await.is_none());
        }
        assert_eq!(hits(&idp), 1, "a failing IdP is retried at most once per cooldown ({})", status);

        {
            let mut g = idp.lock().unwrap();
            g.status = 200;
            g.body = jwks("k1");
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(a.verify(&good("k1")).await.is_some(), "recovers once the IdP does ({})", status);
        assert_eq!(hits(&idp), 2);
    }
}

#[tokio::test]
async fn a_hung_idp_times_out() {
    let (url, _idp) = start_idp(200, jwks("k1"), 3000).await;
    let a = auth(url, opts(300.0, 0.0, 0.5));
    let t = Instant::now();
    assert!(a.verify(&good("k1")).await.is_none());
    assert!(t.elapsed() < Duration::from_millis(2500), "took {:?}", t.elapsed());
}

#[tokio::test]
async fn an_expired_cache_is_not_served_while_the_idp_is_down() {
    let (url, idp) = start_idp(200, jwks("k1"), 0).await;
    let a = auth(url, opts(0.3, 0.1, 2.0));
    assert!(a.verify(&good("k1")).await.is_some());
    idp.lock().unwrap().status = 503;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(a.verify(&good("k1")).await.is_none(), "fail closed once the TTL has passed");
    idp.lock().unwrap().status = 200;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(a.verify(&good("k1")).await.is_some());
}

#[tokio::test]
async fn tokens_must_name_a_caller_other_than_the_reserved_one() {
    let (url, _idp) = start_idp(200, jwks("k1"), 0).await;
    let a = auth(url, opts(300.0, 0.0, 2.0));
    assert!(a.verify(&token("k1", Some("alice"), -60, 300)).await.is_some(), "control");
    assert!(a.verify(&token("k1", None, -60, 300)).await.is_none(), "no sub");
    assert!(a.verify(&token("k1", Some(""), -60, 300)).await.is_none(), "empty sub");
    assert!(a.verify(&token("k1", Some("unknown"), -60, 300)).await.is_none(), "reserved sub");
}

#[tokio::test]
async fn ed25519_tokens_cannot_claim_the_reserved_caller() {
    let (sk, vk) = mcpn_auth::generate_keypair();
    let a = AuthState::ed25519(vk);
    let mint = |cid: &str| {
        let now = now_secs();
        mcpn_auth::sign_token(
            &mcpn_auth::Claims {
                cid: cid.to_string(),
                client: None,
                scopes: vec!["mcp:tools:invoke".to_string()],
                nbf: now - 10.0,
                exp: now + 300.0,
                jti: None,
                aud: None, ..Default::default()
            },
            &sk,
        )
    };
    assert!(a.verify(&mint("alice")).await.is_some(), "control");
    assert!(a.verify(&mint("unknown")).await.is_none());
    assert!(a.verify(&mint("")).await.is_none());
}
