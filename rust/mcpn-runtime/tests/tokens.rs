//! Audience and revocation for local (Ed25519) tokens.
//!
//! Regression coverage: a token minted for one server was accepted by every
//! server that trusted the same issuer key (no audience), and nothing could
//! revoke a token while a server was running (`deny_jti` had no callers and
//! `mcpn mint` never set a `jti`).

use std::path::PathBuf;
use std::time::Duration;

use mcpn_runtime::{now_secs, AuthState};

fn mint(sk: &mcpn_auth::SigningKey, aud: Option<&str>, jti: Option<&str>) -> String {
    let now = now_secs();
    mcpn_auth::sign_token(
        &mcpn_auth::Claims {
            cid: "alice".to_string(),
            client: None,
            scopes: vec!["mcp:tools:invoke".to_string()],
            nbf: now - 10.0,
            exp: now + 300.0,
            jti: jti.map(|s| s.to_string()),
            aud: aud.map(|s| s.to_string()), ..Default::default()
        },
        sk,
    )
}

fn temp_file(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mcpn-revoked-{}-{}-{}.txt", tag, std::process::id(), nanos))
}

#[tokio::test]
async fn audience_is_enforced_for_local_tokens() {
    let (sk, vk) = mcpn_auth::generate_keypair();
    let strict = AuthState::ed25519(vk).with_audience(Some("mcpn-prod".to_string()));
    assert!(strict.verify(&mint(&sk, Some("mcpn-prod"), None)).await.is_some(), "right audience");
    assert!(strict.verify(&mint(&sk, Some("mcpn-staging"), None)).await.is_none(), "another server's token");
    assert!(strict.verify(&mint(&sk, None, None)).await.is_none(), "no audience at all");

    // With no audience configured nothing changes: existing deployments and
    // tokens keep working.
    let open = AuthState::ed25519(vk);
    assert!(open.verify(&mint(&sk, None, None)).await.is_some());
    assert!(open.verify(&mint(&sk, Some("anything"), None)).await.is_some());
}

#[tokio::test]
async fn a_revoked_token_is_rejected_without_a_restart() {
    let (sk, vk) = mcpn_auth::generate_keypair();
    let file = temp_file("live");
    // The file does not exist yet: nothing is revoked, and that is not an error.
    let auth = AuthState::ed25519(vk).with_revocation_file_polling(file.clone(), 0.05);
    let victim = mint(&sk, None, Some("jti-victim"));
    let bystander = mint(&sk, None, Some("jti-bystander"));
    let untracked = mint(&sk, None, None);
    assert!(auth.verify(&victim).await.is_some());

    std::fs::write(&file, "# revoked after the laptop was lost\njti-victim   # alice's token\n\n").unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(auth.verify(&victim).await.is_none(), "revoked while the server runs");
    assert!(auth.verify(&bystander).await.is_some(), "other tokens are unaffected");
    assert!(auth.verify(&untracked).await.is_some(), "a token with no jti cannot be singled out");

    // Appending another id takes effect too.
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
        writeln!(f, "jti-bystander").unwrap();
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(auth.verify(&bystander).await.is_none());
    let _ = std::fs::remove_file(&file);
}

/// A revocation can never be undone by breaking the file.
#[tokio::test]
async fn deleting_the_revocation_file_does_not_unrevoke() {
    let (sk, vk) = mcpn_auth::generate_keypair();
    let file = temp_file("deleted");
    std::fs::write(&file, "jti-victim\n").unwrap();
    let auth = AuthState::ed25519(vk).with_revocation_file_polling(file.clone(), 0.05);
    let victim = mint(&sk, None, Some("jti-victim"));
    assert!(auth.verify(&victim).await.is_none());
    std::fs::remove_file(&file).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(auth.verify(&victim).await.is_none(), "last good list stays in force");
}

#[tokio::test]
async fn the_in_process_denylist_still_works() {
    let (sk, vk) = mcpn_auth::generate_keypair();
    let auth = AuthState::ed25519(vk);
    let t = mint(&sk, None, Some("jti-1"));
    assert!(auth.verify(&t).await.is_some());
    auth.deny_jti("jti-1");
    assert!(auth.verify(&t).await.is_none());
    assert!(auth.undeny_jti("jti-1"));
    assert!(auth.verify(&t).await.is_some());
}

/// Regression: expiry used to carry the 60 s clock-skew allowance, so a token was
/// accepted for up to a minute after it had expired.
#[tokio::test]
async fn a_token_is_refused_at_its_expiry_not_a_minute_later() {
    let (sk, vk) = mcpn_auth::generate_keypair();
    let auth = AuthState::ed25519(vk);
    let now = now_secs();
    let expired = mcpn_auth::sign_token(
        &mcpn_auth::Claims {
            cid: "alice".into(),
            scopes: vec!["mcp:tools:invoke".into()],
            nbf: now - 100.0,
            exp: now - 2.0,
            ..Default::default()
        },
        &sk,
    );
    assert!(auth.verify(&expired).await.is_none(), "expired two seconds ago");
}
