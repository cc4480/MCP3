//! Delegation enforced where a server enforces it: the auth pipeline.
//!
//! Regression coverage for HARDENED_PROFILE section 5: a delegated token must
//! verify only if its whole lineage is consistent and not revoked; revoking an
//! ancestor must kill its descendants live (no restart); a token carrying a
//! `cnf` proof-of-possession claim must never be accepted as a bearer token.

use std::path::PathBuf;
use std::time::Duration;

use mcpn_auth::delegation::{derive_child, ChildRequest, Limits, MayAct};
use mcpn_auth::{sign_token, Claims, SigningKey};
use mcpn_runtime::{now_secs, AuthState};

fn key() -> (SigningKey, mcpn_auth::VerifyingKey) {
    let (sk, vk) = mcpn_auth::generate_keypair();
    (sk, vk)
}

/// A delegable root for `alice`, with a `jti` so it can be revoked.
fn root(jti: &str) -> Claims {
    let now = now_secs();
    Claims {
        cid: "alice".into(),
        scopes: vec!["read".into(), "write".into()],
        nbf: now - 10.0,
        exp: now + 600.0,
        jti: Some(jti.into()),
        may_act: Some(MayAct {
            actors: vec!["agent:*".into()],
            scopes: vec!["read".into(), "write".into()],
            max_depth: 3,
        }),
        ..Default::default()
    }
}

fn child(parent: &Claims, actor: &str, scopes: &[&str]) -> Claims {
    let req = ChildRequest {
        actor: actor.into(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        ttl: None,
        max_depth: None,
    };
    derive_child(parent, &req, now_secs(), &Limits::default()).expect("a legal child derives")
}

fn temp_file(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mcpn-deleg-{}-{}-{}.txt", tag, std::process::id(), nanos))
}

#[tokio::test]
async fn a_delegated_token_verifies_and_carries_its_chain() {
    let (sk, vk) = key();
    let auth = AuthState::ed25519(vk);
    let r = root("root-1");
    let c = child(&r, "agent:planner", &["read"]);
    let g = child(&c, "agent:worker", &["read"]);
    let got = auth.verify(&sign_token(&g, &sk)).await.expect("a legal grandchild verifies");
    assert_eq!(got.cid, "alice", "the principal is the root's caller");
    assert_eq!(got.act, vec!["agent:planner", "agent:worker"]);
    assert_eq!(got.anc, vec!["root-1", c.jti.clone().unwrap().as_str()]);
    assert_eq!(got.dep, 2);
}

/// Revoking any ancestor kills every descendant, live, through the revocation
/// file the server re-reads (no restart, no parent->children index).
#[tokio::test]
async fn revoking_an_ancestor_kills_every_descendant_without_a_restart() {
    let (sk, vk) = key();
    let file = temp_file("cascade");
    let auth = AuthState::ed25519(vk).with_revocation_file_polling(file.clone(), 0.05);

    let r1 = root("root-1");
    let r2 = root("root-2"); // an unrelated tree
    let c = child(&r1, "agent:planner", &["read"]);
    let g = child(&c, "agent:worker", &["read"]);
    let other = child(&r2, "agent:planner", &["read"]);
    let tok = |x: &Claims| sign_token(x, &sk);

    assert!(auth.verify(&tok(&g)).await.is_some(), "before revocation");

    std::fs::write(&file, "# lost laptop, root-1 only\nroot-1\n").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(auth.verify(&tok(&r1)).await.is_none(), "the root itself");
    assert!(auth.verify(&tok(&c)).await.is_none(), "its child");
    assert!(auth.verify(&tok(&g)).await.is_none(), "its grandchild, via the ancestor id");
    assert!(auth.verify(&tok(&other)).await.is_some(), "a different lineage is unaffected");
    let _ = std::fs::remove_file(&file);
}

/// The check covers the whole lineage, not only the root: revoking a middle link
/// kills its own subtree and leaves its ancestors alone.
#[tokio::test]
async fn revoking_a_middle_link_kills_its_subtree_only() {
    let (sk, vk) = key();
    let file = temp_file("middle");
    let auth = AuthState::ed25519(vk).with_revocation_file_polling(file.clone(), 0.05);

    let r = root("root-1");
    let c = child(&r, "agent:planner", &["read"]);
    let g = child(&c, "agent:worker", &["read"]);
    let tok = |x: &Claims| sign_token(x, &sk);

    assert!(auth.verify(&tok(&g)).await.is_some(), "before revocation");
    std::fs::write(&file, format!("{}\n", c.jti.clone().unwrap())).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(auth.verify(&tok(&r)).await.is_some(), "the ancestor is untouched");
    assert!(auth.verify(&tok(&c)).await.is_none(), "the revoked link itself");
    assert!(auth.verify(&tok(&g)).await.is_none(), "its descendant, via its own lineage");
    let _ = std::fs::remove_file(&file);
}

#[tokio::test]
async fn a_token_with_a_proof_of_possession_claim_is_never_a_bearer_token() {
    let (sk, vk) = key();
    let auth = AuthState::ed25519(vk);
    let mut plain = root("p1");
    plain.may_act = None;
    assert!(auth.verify(&sign_token(&plain, &sk)).await.is_some(), "control: a plain token verifies");
    for cnf in [serde_json::json!({"jkt": "thumbprint"}), serde_json::Value::Null] {
        let mut t = plain.clone();
        t.cnf = Some(cnf.clone());
        assert!(
            auth.verify(&sign_token(&t, &sk)).await.is_none(),
            "a cnf claim ({}) this server cannot check must be refused",
            cnf
        );
    }
}

/// A child the issuer signed by hand, breaking a rule the mint side enforces:
/// the verify side refuses it as well.
#[tokio::test]
async fn a_hand_forged_child_that_widens_is_refused_at_verify() {
    let (sk, vk) = key();
    let auth = AuthState::ed25519(vk);
    let r = root("root-1");
    let mut forged = child(&r, "agent:planner", &["read"]);
    forged.scopes = vec!["read".into(), "admin".into()]; // wider than the envelope
    assert!(auth.verify(&sign_token(&forged, &sk)).await.is_none(), "scope above the ceiling");

    let mut no_jti = child(&r, "agent:planner", &["read"]);
    no_jti.jti = None;
    assert!(auth.verify(&sign_token(&no_jti, &sk)).await.is_none(), "a delegated token needs a jti");

    let mut stranger = child(&r, "agent:planner", &["read"]);
    stranger.act = vec!["human:mallory".into()];
    assert!(auth.verify(&sign_token(&stranger, &sk)).await.is_none(), "actor chain shorter than depth");
}

/// The server's own depth limit applies on top of the lineage's envelope.
#[tokio::test]
async fn the_server_depth_limit_refuses_deep_chains() {
    let (sk, vk) = key();
    let auth = AuthState::ed25519(vk).with_delegation_max_depth(1);
    let r = root("root-1");
    let c = child(&r, "agent:planner", &["read"]);
    let g = child(&c, "agent:worker", &["read"]);
    assert!(auth.verify(&sign_token(&c, &sk)).await.is_some(), "depth 1 is within the limit");
    assert!(auth.verify(&sign_token(&g, &sk)).await.is_none(), "depth 2 is beyond it");
}

/// Old tokens, minted before delegation existed, keep working unchanged.
#[tokio::test]
async fn tokens_without_delegation_are_unaffected() {
    let (sk, vk) = key();
    let auth = AuthState::ed25519(vk).with_delegation_max_depth(1);
    let now = now_secs();
    let legacy = Claims {
        cid: "bob".into(),
        scopes: vec!["read".into()],
        nbf: now - 10.0,
        exp: now + 300.0,
        jti: Some("legacy-1".into()),
        ..Default::default()
    };
    let got = auth.verify(&sign_token(&legacy, &sk)).await.expect("legacy token verifies");
    assert!(got.act.is_empty() && got.anc.is_empty() && got.dep == 0);
}
