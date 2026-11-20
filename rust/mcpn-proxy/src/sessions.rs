//! Which caller owns which `Mcp-Session-Id`.
//!
//! The MCP spec says session ids must not be used for authentication and
//! should be bound to the caller. The upstream may not do that, so the proxy
//! does: it learns the owner from the upstream's `initialize` response and
//! refuses a request that presents a session belonging to someone else.
//!
//! The table is in memory and bounded. A session the proxy has not seen (it
//! restarted, or the session predates it) is not refused here; the upstream
//! still decides whether it exists.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Sessions remembered before the oldest is forgotten.
pub const MAX_SESSIONS: usize = 10_000;

#[derive(Default)]
struct Inner {
    owners: HashMap<String, String>,
    order: VecDeque<String>,
}

pub struct SessionTable {
    inner: Mutex<Inner>,
    cap: usize,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::with_cap(MAX_SESSIONS)
    }
}

impl SessionTable {
    pub fn with_cap(cap: usize) -> Self {
        SessionTable { inner: Mutex::new(Inner::default()), cap: cap.max(1) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The caller a session belongs to, if the proxy knows it.
    pub fn owner(&self, session: &str) -> Option<String> {
        self.lock().owners.get(session).cloned()
    }

    /// Record `session` as belonging to `cid`. Returns false, changing
    /// nothing, when it already belongs to a different caller.
    pub fn bind(&self, session: &str, cid: &str) -> bool {
        let mut t = self.lock();
        match t.owners.get(session) {
            Some(owner) => return owner == cid,
            None => {}
        }
        t.owners.insert(session.to_string(), cid.to_string());
        t.order.push_back(session.to_string());
        while t.order.len() > self.cap {
            if let Some(oldest) = t.order.pop_front() {
                t.owners.remove(&oldest);
            }
        }
        true
    }

    pub fn remove(&self, session: &str) {
        self.lock().owners.remove(session);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().owners.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_belongs_to_the_caller_that_opened_it() {
        let t = SessionTable::default();
        assert_eq!(t.owner("s1"), None);
        assert!(t.bind("s1", "alice"));
        assert_eq!(t.owner("s1").as_deref(), Some("alice"));
        assert!(t.bind("s1", "alice"), "re-binding the same owner is fine");
        assert!(!t.bind("s1", "bob"), "another caller cannot take it over");
        assert_eq!(t.owner("s1").as_deref(), Some("alice"));
    }

    #[test]
    fn removed_sessions_are_forgotten() {
        let t = SessionTable::default();
        t.bind("s1", "alice");
        t.remove("s1");
        assert_eq!(t.owner("s1"), None);
        assert!(t.bind("s1", "bob"));
    }

    #[test]
    fn the_table_is_bounded_and_forgets_the_oldest_first() {
        let t = SessionTable::with_cap(3);
        for i in 0..5 {
            assert!(t.bind(&format!("s{}", i), "alice"));
        }
        assert_eq!(t.len(), 3);
        assert_eq!(t.owner("s0"), None);
        assert_eq!(t.owner("s1"), None);
        assert_eq!(t.owner("s4").as_deref(), Some("alice"));
    }
}
