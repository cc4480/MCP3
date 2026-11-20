//! Delegation chains (HARDENED_PROFILE section 5): human -> orchestrator ->
//! sub-agent -> tool, with scopes that only narrow and revocation that cascades.
//!
//! A delegated token is an ordinary signed token that additionally carries:
//!
//! * `act`: the actor chain, outermost first (`["user:alice","agent:planner"]`).
//!   Receipts copy it, so an audit sees who stood behind a call.
//! * `anc`: the `jti` of every ancestor token, root first. A verifier that finds
//!   *any* of them revoked refuses the token, so revoking a parent kills every
//!   descendant with no server-side parent->children index and no state beyond
//!   the revocation list the server already keeps.
//! * `dep`: how many delegation hops separate this token from its root (the
//!   root is 0). Always equal to `anc.len()`.
//! * `may_act`: the delegation envelope, set by whoever minted the root and
//!   copied unchanged into every descendant: which actors a token in this
//!   lineage may be delegated to, the scope ceiling for descendants, and the
//!   deepest `dep` the lineage allows. A child may only lower `max_depth`.
//!
//! Narrowing is enforced twice. At mint ([`derive_child`]) the child's scopes
//! must be a subset of the parent's and of the ceiling, its `exp` may not
//! exceed the parent's, its actor must be allowed and new to the chain, and
//! the depth limit must hold. At verify ([`validate`]) the token is re-checked
//! against everything its own signed claims say, so a child produced by some
//! other tool (or by hand) that does not respect the rules is refused.
//!
//! What verify cannot do is compare a child with its real parent: the verifier
//! sees one token, not its ancestors. The envelope and the ancestor ids travel
//! inside the signed child, so verify-time narrowing is a consistency check on
//! what the issuer signed, not an independent proof. A holder of the issuer key
//! can sign anything; this design does not try to bound that (see
//! HARDENED_PROFILE section 5).

use serde::{Deserialize, Serialize};

use crate::Claims;

/// Deepest delegation chain a server accepts unless it is configured otherwise
/// (`delegation_max_depth`).
pub const DEFAULT_MAX_DEPTH: u32 = 8;
/// `may_act.max_depth` given to a root token minted delegable without an
/// explicit depth.
pub const DEFAULT_ROOT_DEPTH: u32 = 3;
/// Upper bound on `delegation_max_depth`: a chain this deep is a bug, and the
/// limit keeps token size (and the cost of checking every ancestor) bounded.
pub const HARD_MAX_DEPTH: u32 = 32;
/// Longest actor / actor pattern / ancestor id, in bytes.
pub const MAX_ID_LEN: usize = 128;
/// Most entries `act` may hold.
pub const MAX_ACT_ENTRIES: usize = 64;
/// Most entries `may_act.actors` / `may_act.scopes` may hold.
pub const MAX_ENVELOPE_ENTRIES: usize = 256;

/// Top-level claim names a delegated token may carry. Anything else on a token
/// that uses delegation is refused: a constraint this verifier does not
/// understand must not be silently ignored.
pub const KNOWN_CLAIMS: &[&str] = &[
    "cid", "client", "scopes", "nbf", "exp", "jti", "aud", "act", "anc", "dep", "may_act", "cnf",
];

/// The delegation envelope (`may_act`). All three members are required and no
/// others are accepted, so a token written for a newer verifier that adds a
/// constraint is refused here rather than half-enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MayAct {
    /// Actors a token in this lineage may be delegated to. Each entry is an
    /// exact actor (`agent:planner`) or a prefix pattern ending in `*`
    /// (`agent:*`, or `*` for any).
    pub actors: Vec<String>,
    /// Scope ceiling: no descendant may hold a scope outside this set.
    pub scopes: Vec<String>,
    /// The deepest `dep` any token in this lineage may have (the root is 0).
    pub max_depth: u32,
}

/// Limits a verifier applies on top of what the token says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Tokens deeper than this are refused (`delegation_max_depth`).
    pub max_depth: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_depth: DEFAULT_MAX_DEPTH }
    }
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DelegationError {
    #[error("token carries a cnf (proof-of-possession) claim, which this server cannot verify (DPoP is not implemented); refusing to treat it as a plain bearer token")]
    UnsupportedConfirmation,
    #[error("malformed actor {0:?}: 1 to 128 characters from [A-Za-z0-9._:@/+=-]")]
    BadActor(String),
    #[error("malformed actor pattern {0:?}: an actor, optionally ending in a single *")]
    BadPattern(String),
    #[error("actor {0:?} appears twice in the chain")]
    DuplicateActor(String),
    #[error("actor chain has {0} entries, at most 64 are allowed")]
    ChainTooLong(usize),
    #[error("delegation depth {depth} exceeds the limit of {max}")]
    DepthExceeded { depth: u32, max: u32 },
    #[error("depth {depth} does not match the {ancestors} ancestor id(s) the token carries")]
    AncestryMismatch { depth: u32, ancestors: usize },
    #[error("malformed ancestor id {0:?}")]
    BadAncestor(String),
    #[error("ancestor id {0:?} appears twice")]
    DuplicateAncestor(String),
    #[error("a token cannot be its own ancestor")]
    SelfAncestor,
    #[error("a delegated token must carry a jti (it could not be revoked)")]
    MissingJti,
    #[error("depth {depth} but the actor chain has only {actors} entries")]
    ChainShorterThanDepth { depth: u32, actors: usize },
    #[error("a delegated token must carry the may_act envelope of its lineage")]
    MissingMayAct,
    #[error("malformed may_act: {0}")]
    BadMayAct(String),
    #[error("depth {depth} exceeds the lineage limit may_act.max_depth = {max}")]
    EnvelopeDepth { depth: u32, max: u32 },
    #[error("may_act.scopes names {0:?}, which the token does not hold")]
    CeilingAboveScopes(Vec<String>),
    #[error("scopes {0:?} are outside the ceiling set by may_act.scopes")]
    ScopeAboveCeiling(Vec<String>),
    #[error("actor {0:?} is not permitted by may_act.actors")]
    ActorNotAllowed(String),
    // --- mint side ---
    #[error("the parent token has expired, so it cannot delegate")]
    ParentExpired,
    #[error("the parent token is not delegable: it carries no may_act (mint it with --may-act-actor)")]
    NotDelegable,
    #[error("the parent token has no jti, so it cannot be an ancestor")]
    ParentHasNoJti,
    #[error("actor {0:?} is already in the chain")]
    ActorAlreadyInChain(String),
    #[error("no scopes requested: a delegated token must name the scopes it receives")]
    NoScopes,
    #[error("scopes {0:?} are not held by the parent token (a child may only narrow)")]
    ScopeWidening(Vec<String>),
    #[error("ttl must be a positive number of seconds")]
    BadTtl,
    #[error("the child would expire at {requested} but its parent expires at {parent}: a child may not outlive its parent")]
    TtlExceedsParent { requested: f64, parent: f64 },
    #[error("--max-depth {requested} asks for {requested} level(s) below the child, but the lineage allows only {allowed}")]
    DepthWidening { requested: u32, allowed: u32 },
}

impl Claims {
    /// True when the token uses any delegation claim (other than `cnf`, which
    /// is refused outright).
    pub fn has_delegation_claims(&self) -> bool {
        !self.act.is_empty() || !self.anc.is_empty() || self.dep > 0 || self.may_act.is_some()
    }

    /// The ids whose revocation invalidates this token: every ancestor (root
    /// first) and then the token's own `jti`.
    pub fn lineage_ids(&self) -> impl Iterator<Item = &str> {
        self.anc.iter().map(|s| s.as_str()).chain(self.jti.as_deref())
    }
}

fn id_char_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '/' | '+' | '=' | '-')
}

/// An actor name: what `act` entries and `--actor` look like.
pub fn valid_actor(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_LEN && s.chars().all(id_char_ok)
}

/// An actor pattern: a valid actor, optionally with one trailing `*`.
pub fn valid_pattern(s: &str) -> bool {
    match s.strip_suffix('*') {
        Some(prefix) => prefix.is_empty() || valid_actor(prefix),
        None => valid_actor(s),
    }
}

/// Does `actor` satisfy `pattern`? A pattern ending in `*` is a prefix match.
pub fn actor_matches(pattern: &str, actor: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => actor.starts_with(prefix),
        None => pattern == actor,
    }
}

/// An ancestor id as written by `mcpn revoke`: no whitespace, no `#`.
fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_LEN && !s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '#')
}

fn valid_scope(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn check_may_act_shape(m: &MayAct) -> Result<(), DelegationError> {
    if m.actors.len() > MAX_ENVELOPE_ENTRIES || m.scopes.len() > MAX_ENVELOPE_ENTRIES {
        return Err(DelegationError::BadMayAct("too many entries".to_string()));
    }
    if let Some(bad) = m.actors.iter().find(|p| !valid_pattern(p)) {
        return Err(DelegationError::BadPattern(bad.clone()));
    }
    if let Some(bad) = m.scopes.iter().find(|s| !valid_scope(s)) {
        return Err(DelegationError::BadMayAct(format!("bad scope {:?}", bad)));
    }
    Ok(())
}

/// Entries of `want` that are not in `have`.
fn missing(want: &[String], have: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in want {
        if !have.contains(s) && !out.contains(s) {
            out.push(s.clone());
        }
    }
    out
}

/// The verify-time checks. Applies to every token a server accepts, Ed25519 or
/// JWT. A token that uses no delegation claim passes untouched (so every token
/// minted before delegation existed keeps working); a token that uses any must
/// be fully consistent. Revocation of `anc` is the server's job and is not
/// checked here (this crate keeps no state).
pub fn validate(c: &Claims, limits: &Limits) -> Result<(), DelegationError> {
    use DelegationError::*;
    // A confirmation claim says "only the holder of this key may use me". A
    // server that cannot check the key must not treat the token as a bearer
    // token anyone can present.
    if c.cnf.is_some() {
        return Err(UnsupportedConfirmation);
    }
    if !c.has_delegation_claims() {
        return Ok(());
    }

    if c.act.len() > MAX_ACT_ENTRIES {
        return Err(ChainTooLong(c.act.len()));
    }
    for (i, a) in c.act.iter().enumerate() {
        if !valid_actor(a) {
            return Err(BadActor(a.clone()));
        }
        if c.act[..i].contains(a) {
            return Err(DuplicateActor(a.clone()));
        }
    }

    if c.dep > limits.max_depth {
        return Err(DepthExceeded { depth: c.dep, max: limits.max_depth });
    }
    if c.anc.len() != c.dep as usize {
        return Err(AncestryMismatch { depth: c.dep, ancestors: c.anc.len() });
    }
    for (i, a) in c.anc.iter().enumerate() {
        if !valid_id(a) {
            return Err(BadAncestor(a.clone()));
        }
        if c.anc[..i].contains(a) {
            return Err(DuplicateAncestor(a.clone()));
        }
    }
    match c.jti.as_deref() {
        Some(j) if c.anc.iter().any(|a| a == j) => return Err(SelfAncestor),
        None if c.dep > 0 => return Err(MissingJti),
        _ => {}
    }
    if c.dep > 0 && c.act.len() < c.dep as usize {
        return Err(ChainShorterThanDepth { depth: c.dep, actors: c.act.len() });
    }

    match &c.may_act {
        None if c.dep > 0 => return Err(MissingMayAct),
        None => {}
        Some(m) => {
            check_may_act_shape(m)?;
            if c.dep > m.max_depth {
                return Err(EnvelopeDepth { depth: c.dep, max: m.max_depth });
            }
            if c.dep == 0 {
                // The root cannot allow its descendants what it does not hold.
                let extra = missing(&m.scopes, &c.scopes);
                if !extra.is_empty() {
                    return Err(CeilingAboveScopes(extra));
                }
            } else {
                let over = missing(&c.scopes, &m.scopes);
                if !over.is_empty() {
                    return Err(ScopeAboveCeiling(over));
                }
                // dep > 0 implies a non-empty chain (checked above).
                let actor = c.act.last().map(|s| s.as_str()).unwrap_or("");
                if !m.actors.iter().any(|p| actor_matches(p, actor)) {
                    return Err(ActorNotAllowed(actor.to_string()));
                }
            }
        }
    }
    Ok(())
}

/// Reject a delegated token that carries a top-level claim this verifier does
/// not know. `payload` is the signed JSON of the token. Plain tokens are not
/// affected (the format has always ignored unknown claims on them).
pub fn reject_unknown_claims(payload: &[u8], claims: &Claims) -> Result<(), crate::AuthError> {
    if !claims.has_delegation_claims() && claims.cnf.is_none() {
        return Ok(());
    }
    let v: serde_json::Value = serde_json::from_slice(payload)?;
    if let Some(obj) = v.as_object() {
        if let Some(k) = obj.keys().find(|k| !KNOWN_CLAIMS.contains(&k.as_str())) {
            return Err(crate::AuthError::UnsupportedClaim(k.clone()));
        }
    }
    Ok(())
}

/// What the delegator asks for.
#[derive(Debug, Clone, Default)]
pub struct ChildRequest {
    /// The actor the child is for (`agent:planner`).
    pub actor: String,
    /// Scopes the child receives. Required: nothing is inherited implicitly.
    pub scopes: Vec<String>,
    /// Lifetime in seconds from now; `None` means "as long as the parent".
    pub ttl: Option<f64>,
    /// Further levels allowed *below the child* (0 = the child cannot delegate).
    /// `None` keeps whatever the lineage still allows.
    pub max_depth: Option<u32>,
}

/// Derive a child of `parent`, refusing anything that widens. `parent` must
/// already have been verified (signature, validity window, revocation); this
/// re-checks its delegation claims and then applies the mint rules:
///
/// * the parent carries `may_act` and a `jti`;
/// * depth stays within the lineage limit and the server limit;
/// * the actor matches `may_act.actors` and is not already in the chain;
/// * every scope is held by the parent and inside the ceiling;
/// * `exp` does not exceed the parent's;
/// * `cid`, `client` and `aud` are inherited, never replaced (the caller stays
///   the accountable principal, and a child cannot move to another server).
pub fn derive_child(
    parent: &Claims,
    req: &ChildRequest,
    now: f64,
    limits: &Limits,
) -> Result<Claims, DelegationError> {
    use DelegationError::*;
    validate(parent, limits)?;
    let env = parent.may_act.as_ref().ok_or(NotDelegable)?;
    let parent_jti = parent.jti.clone().ok_or(ParentHasNoJti)?;

    let dep = parent.dep + 1;
    if dep > limits.max_depth {
        return Err(DepthExceeded { depth: dep, max: limits.max_depth });
    }
    if dep > env.max_depth {
        return Err(EnvelopeDepth { depth: dep, max: env.max_depth });
    }

    if !valid_actor(&req.actor) {
        return Err(BadActor(req.actor.clone()));
    }
    if parent.act.contains(&req.actor) {
        return Err(ActorAlreadyInChain(req.actor.clone()));
    }
    if !env.actors.iter().any(|p| actor_matches(p, &req.actor)) {
        return Err(ActorNotAllowed(req.actor.clone()));
    }

    let mut scopes: Vec<String> = Vec::new();
    for s in &req.scopes {
        if !s.is_empty() && !scopes.contains(s) {
            scopes.push(s.clone());
        }
    }
    if scopes.is_empty() {
        return Err(NoScopes);
    }
    let not_held = missing(&scopes, &parent.scopes);
    if !not_held.is_empty() {
        return Err(ScopeWidening(not_held));
    }
    let over = missing(&scopes, &env.scopes);
    if !over.is_empty() {
        return Err(ScopeAboveCeiling(over));
    }

    let exp = match req.ttl {
        Some(t) => {
            if !(t.is_finite() && t > 0.0) {
                return Err(BadTtl);
            }
            now + t
        }
        None => parent.exp,
    };
    if exp > parent.exp {
        return Err(TtlExceedsParent { requested: exp, parent: parent.exp });
    }
    if !(exp > now) {
        // With no --ttl the child would expire with its parent: say so when that is the reason.
        return Err(if parent.exp <= now { ParentExpired } else { BadTtl });
    }

    let max_depth = match req.max_depth {
        None => env.max_depth,
        Some(below) => {
            let wanted = dep.saturating_add(below);
            if wanted > env.max_depth {
                return Err(DepthWidening { requested: below, allowed: env.max_depth - dep });
            }
            wanted
        }
    };

    let mut act = parent.act.clone();
    act.push(req.actor.clone());
    let mut anc = parent.anc.clone();
    anc.push(parent_jti);

    let child = Claims {
        cid: parent.cid.clone(),
        client: parent.client.clone(),
        scopes,
        nbf: now.max(parent.nbf),
        exp,
        jti: Some(crate::random_jti()),
        aud: parent.aud.clone(),
        act,
        anc,
        dep,
        may_act: Some(MayAct { actors: env.actors.clone(), scopes: env.scopes.clone(), max_depth }),
        cnf: None, ..Default::default()
    };
    // Whatever was derived must pass the same checks a server will apply.
    validate(&child, limits)?;
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_000_000.0;

    fn root() -> Claims {
        Claims {
            cid: "alice".into(),
            scopes: vec!["a".into(), "b".into(), "admin".into()],
            nbf: NOW - 1.0,
            exp: NOW + 1000.0,
            jti: Some("root".into()),
            act: vec!["user:alice".into()],
            may_act: Some(MayAct {
                actors: vec!["agent:*".into()],
                scopes: vec!["a".into(), "b".into()],
                max_depth: 3,
            }),
            ..Default::default()
        }
    }

    fn req(actor: &str, scopes: &[&str]) -> ChildRequest {
        ChildRequest {
            actor: actor.into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn lim() -> Limits {
        Limits::default()
    }

    #[test]
    fn a_plain_token_passes_untouched() {
        let plain = Claims { cid: "x".into(), ..Default::default() };
        assert!(!plain.has_delegation_claims());
        assert_eq!(validate(&plain, &Limits { max_depth: 0 }), Ok(()));
    }

    #[test]
    fn a_root_with_act_and_envelope_is_valid() {
        assert_eq!(validate(&root(), &lim()), Ok(()));
        // act alone (a root naming its human) is fine too.
        let named = Claims { cid: "x".into(), act: vec!["user:bob".into()], ..Default::default() };
        assert_eq!(validate(&named, &lim()), Ok(()));
    }

    #[test]
    fn narrowing_is_accepted_and_inherits_the_lineage() {
        let c = derive_child(&root(), &req("agent:planner", &["a"]), NOW, &lim()).unwrap();
        assert_eq!(c.cid, "alice");
        assert_eq!(c.scopes, vec!["a"]);
        assert_eq!(c.act, vec!["user:alice", "agent:planner"]);
        assert_eq!(c.anc, vec!["root"]);
        assert_eq!(c.dep, 1);
        assert_eq!(c.exp, root().exp, "no ttl: as long as the parent");
        assert_eq!(c.may_act, root().may_act, "the envelope is inherited unchanged");
        assert_ne!(c.jti, root().jti);
        assert_eq!(validate(&c, &lim()), Ok(()));

        let g = derive_child(&c, &req("agent:worker", &["a"]), NOW, &lim()).unwrap();
        assert_eq!(g.act, vec!["user:alice", "agent:planner", "agent:worker"]);
        assert_eq!(g.anc, vec!["root", c.jti.clone().unwrap().as_str()]);
        assert_eq!(g.dep, 2);
        assert_eq!(validate(&g, &lim()), Ok(()));
    }

    #[test]
    fn widening_is_refused_at_mint() {
        // `admin` is held by the root but is above the ceiling.
        assert!(matches!(
            derive_child(&root(), &req("agent:p", &["a", "admin"]), NOW, &lim()),
            Err(DelegationError::ScopeAboveCeiling(v)) if v == vec!["admin"]
        ));
        // `c` is not held at all.
        assert!(matches!(
            derive_child(&root(), &req("agent:p", &["c"]), NOW, &lim()),
            Err(DelegationError::ScopeWidening(v)) if v == vec!["c"]
        ));
        // A grandchild cannot get back what the child dropped.
        let c = derive_child(&root(), &req("agent:p", &["a"]), NOW, &lim()).unwrap();
        assert!(matches!(
            derive_child(&c, &req("agent:q", &["a", "b"]), NOW, &lim()),
            Err(DelegationError::ScopeWidening(v)) if v == vec!["b"]
        ));
        assert_eq!(derive_child(&root(), &req("agent:p", &[]), NOW, &lim()).err(), Some(DelegationError::NoScopes));
    }

    #[test]
    fn the_child_may_not_outlive_its_parent() {
        let mut r = req("agent:p", &["a"]);
        r.ttl = Some(999.0);
        assert!(derive_child(&root(), &r, NOW, &lim()).is_ok());
        r.ttl = Some(1001.0);
        assert!(matches!(derive_child(&root(), &r, NOW, &lim()), Err(DelegationError::TtlExceedsParent { .. })));
        for bad in [0.0, -5.0, f64::NAN, f64::INFINITY] {
            r.ttl = Some(bad);
            assert_eq!(derive_child(&root(), &r, NOW, &lim()).err(), Some(DelegationError::BadTtl), "{}", bad);
        }
        // An expired parent yields no child.
        let mut r2 = req("agent:p", &["a"]);
        r2.ttl = None;
        assert_eq!(derive_child(&root(), &r2, NOW + 5000.0, &lim()).err(), Some(DelegationError::ParentExpired));
    }

    #[test]
    fn depth_is_bounded_by_the_lineage_and_by_the_server() {
        // Envelope allows 3 levels: 1, 2, 3 work, 4 does not.
        let mut cur = root();
        for i in 1..=3 {
            cur = derive_child(&cur, &req(&format!("agent:l{}", i), &["a"]), NOW, &lim()).unwrap();
            assert_eq!(cur.dep, i);
        }
        assert!(matches!(
            derive_child(&cur, &req("agent:l4", &["a"]), NOW, &lim()),
            Err(DelegationError::EnvelopeDepth { depth: 4, max: 3 })
        ));
        // A stricter server limit wins over a generous lineage.
        assert!(matches!(
            derive_child(&root(), &req("agent:p", &["a"]), NOW, &Limits { max_depth: 0 }),
            Err(DelegationError::DepthExceeded { depth: 1, max: 0 })
        ));
        // A child may lower the remaining depth for its own subtree, never raise it.
        let mut r = req("agent:p", &["a"]);
        r.max_depth = Some(0);
        let leaf = derive_child(&root(), &r, NOW, &lim()).unwrap();
        assert_eq!(leaf.may_act.as_ref().unwrap().max_depth, 1);
        assert!(matches!(
            derive_child(&leaf, &req("agent:q", &["a"]), NOW, &lim()),
            Err(DelegationError::EnvelopeDepth { .. })
        ));
        r.max_depth = Some(9);
        assert!(matches!(derive_child(&root(), &r, NOW, &lim()), Err(DelegationError::DepthWidening { .. })));
    }

    #[test]
    fn only_allowed_new_actors_are_accepted() {
        assert!(matches!(
            derive_child(&root(), &req("service:db", &["a"]), NOW, &lim()),
            Err(DelegationError::ActorNotAllowed(_))
        ));
        assert!(matches!(
            derive_child(&root(), &req("user:alice", &["a"]), NOW, &lim()),
            Err(DelegationError::ActorAlreadyInChain(_))
        ));
        let c = derive_child(&root(), &req("agent:p", &["a"]), NOW, &lim()).unwrap();
        assert!(matches!(
            derive_child(&c, &req("agent:p", &["a"]), NOW, &lim()),
            Err(DelegationError::ActorAlreadyInChain(_)),
            ),
            "no re-delegation loops"
        );
        for bad in ["", "has space", "new\nline", "a,b", "x*", &"y".repeat(200)] {
            assert!(matches!(
                derive_child(&root(), &req(bad, &["a"]), NOW, &lim()),
                Err(DelegationError::BadActor(_))
            ), "{:?}", bad);
        }
    }

    #[test]
    fn a_parent_without_an_envelope_or_jti_cannot_delegate() {
        let mut p = root();
        p.may_act = None;
        assert_eq!(derive_child(&p, &req("agent:p", &["a"]), NOW, &lim()).err(), Some(DelegationError::NotDelegable));
        let mut p = root();
        p.jti = None;
        assert_eq!(derive_child(&p, &req("agent:p", &["a"]), NOW, &lim()).err(), Some(DelegationError::ParentHasNoJti));
        // And a plain pre-delegation token is not delegable.
        let plain = Claims { cid: "x".into(), scopes: vec!["a".into()], jti: Some("j".into()), exp: NOW + 10.0, ..Default::default() };
        assert_eq!(derive_child(&plain, &req("agent:p", &["a"]), NOW, &lim()).err(), Some(DelegationError::NotDelegable));
    }

    /// Each of these is a token some other tool (or a hand edit) might produce.
    /// A verifier must refuse every one, whoever signed it.
    #[test]
    fn verify_refuses_hand_forged_children() {
        let good = derive_child(&root(), &req("agent:p", &["a"]), NOW, &lim()).unwrap();
        assert_eq!(validate(&good, &lim()), Ok(()));
        let mut cases: Vec<(&str, Claims)> = Vec::new();

        let mut c = good.clone();
        c.scopes.push("admin".into());
        cases.push(("scope above the ceiling", c));

        let mut c = good.clone();
        c.anc.clear();
        cases.push(("depth 1 with no ancestors (revocation dodge)", c));

        let mut c = good.clone();
        c.dep = 0;
        cases.push(("ancestors but depth 0", c));

        let mut c = good.clone();
        c.may_act = None;
        cases.push(("envelope stripped", c));

        let mut c = good.clone();
        c.jti = None;
        cases.push(("no jti", c));

        let mut c = good.clone();
        c.jti = c.anc.first().cloned();
        cases.push(("own jti equals an ancestor", c));

        let mut c = good.clone();
        c.act = vec![];
        cases.push(("no actor chain", c));

        let mut c = good.clone();
        c.act = vec!["user:alice".into(), "service:db".into()];
        cases.push(("actor outside may_act.actors", c));

        let mut c = good.clone();
        c.act = vec!["x".into(), "x".into()];
        cases.push(("duplicate actor", c));

        let mut c = good.clone();
        c.anc = vec!["a b".into()];
        cases.push(("ancestor id with whitespace", c));

        let mut c = good.clone();
        c.dep = 9;
        c.anc = (0..9).map(|i| format!("anc{}", i)).collect();
        c.act = (0..9).map(|i| format!("agent:{}", i)).collect();
        c.may_act.as_mut().unwrap().max_depth = 20;
        cases.push(("deeper than the server limit", c));

        let mut c = good.clone();
        c.dep = 4;
        c.anc = (0..4).map(|i| format!("anc{}", i)).collect();
        c.act = (0..4).map(|i| format!("agent:{}", i)).collect();
        cases.push(("deeper than may_act.max_depth", c));

        let mut c = good.clone();
        c.may_act.as_mut().unwrap().actors = vec!["bad pattern".into()];
        cases.push(("malformed envelope", c));

        let mut root_forged = root();
        root_forged.may_act.as_mut().unwrap().scopes.push("never-held".into());
        cases.push(("root ceiling above its own scopes", root_forged));

        let mut c = good.clone();
        c.cnf = Some(serde_json::json!({"jkt": "abc"}));
        cases.push(("cnf", c));

        for (what, c) in cases {
            assert!(validate(&c, &lim()).is_err(), "must be refused: {}", what);
        }
    }

    /// The documented limit: a child whose envelope and scopes were widened
    /// *together* is internally consistent, and a verifier (which never sees
    /// the real parent) cannot tell. Only the issuer's signature stands
    /// between that token and acceptance.
    #[test]
    fn a_self_consistent_forgery_is_only_stopped_by_the_signature() {
        let mut c = derive_child(&root(), &req("agent:p", &["a"]), NOW, &lim()).unwrap();
        c.may_act.as_mut().unwrap().scopes.push("admin".into());
        c.scopes.push("admin".into());
        assert_eq!(validate(&c, &lim()), Ok(()));
    }

    #[test]
    fn a_cnf_claim_is_refused_even_when_null_or_alone() {
        let c = Claims { cid: "x".into(), cnf: Some(serde_json::Value::Null), ..Default::default() };
        assert_eq!(validate(&c, &lim()), Err(DelegationError::UnsupportedConfirmation));
        let c = Claims { cid: "x".into(), cnf: Some(serde_json::json!({"jkt": "k"})), ..Default::default() };
        assert_eq!(validate(&c, &lim()), Err(DelegationError::UnsupportedConfirmation));
    }

    #[test]
    fn actor_patterns() {
        assert!(actor_matches("*", "anything"));
        assert!(actor_matches("agent:*", "agent:planner"));
        assert!(!actor_matches("agent:*", "user:alice"));
        assert!(actor_matches("agent:planner", "agent:planner"));
        assert!(!actor_matches("agent:planner", "agent:planner2"));
        assert!(valid_pattern("*") && valid_pattern("agent:*") && valid_pattern("agent:x"));
        assert!(!valid_pattern("a*b") && !valid_pattern("") && !valid_pattern("a b*"));
        assert!(valid_actor("user:alice@example.com") && !valid_actor("a b") && !valid_actor("a*"));
    }

    #[test]
    fn unknown_claims_on_a_delegated_token_are_refused() {
        let c = derive_child(&root(), &req("agent:p", &["a"]), NOW, &lim()).unwrap();
        let mut v = serde_json::to_value(&c).unwrap();
        assert!(reject_unknown_claims(&serde_json::to_vec(&v).unwrap(), &c).is_ok());
        v.as_object_mut().unwrap().insert("pol".into(), serde_json::json!({"max_calls": 3}));
        let bytes = serde_json::to_vec(&v).unwrap();
        assert!(matches!(reject_unknown_claims(&bytes, &c), Err(crate::AuthError::UnsupportedClaim(k)) if k == "pol"));
        // A plain token keeps ignoring unknown claims, as it always did.
        let plain = Claims { cid: "x".into(), ..Default::default() };
        assert!(reject_unknown_claims(&bytes, &plain).is_ok());
    }
}
