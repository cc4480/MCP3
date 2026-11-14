//! Shared per-tool scope policy (ROADMAP SEC-6).
//!
//! Maps a tool name (from a `tools/call` body) to the scope it requires.
//! `default_scope` applies when a tool has no explicit entry. Fail-closed:
//! unknown tools require the default scope, never nothing.

use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct ToolPolicy {
    default_scope: String,
    tools: HashMap<String, String>,
}

impl ToolPolicy {
    pub fn new(default_scope: impl Into<String>) -> Self {
        Self {
            default_scope: default_scope.into(),
            tools: HashMap::new(),
        }
    }

    pub fn with_tools(mut self, tools: HashMap<String, String>) -> Self {
        self.tools = tools;
        self
    }

    /// Scope required to invoke `tool`. Unknown tools fall back to default.
    pub fn required_scope(&self, tool: &str) -> &str {
        self.tools.get(tool).map(|s| s.as_str()).unwrap_or(&self.default_scope)
    }

    /// True when `scopes` authorises a call to `tool`.
    pub fn allows(&self, tool: Option<&str>, scopes: &[String]) -> bool {
        let need = match tool {
            Some(t) => self.required_scope(t),
            None => self.default_scope.as_str(),
        };
        scopes.iter().any(|s| s == need)
    }

    /// Best-effort extraction of the tool name from a JSON-RPC body.
    /// Returns None for non-`tools/call` methods or unparsable bodies.
    pub fn tool_from_body(body: &[u8]) -> Option<String> {
        tool_name_from_body(body)
    }
}

/// Free-function twin so callers can `use mcpn_runtime::tool_scope_for_body`.
/// Returns the tool name for `tools/call` bodies, else None.
pub fn tool_name_from_body(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    if v.get("method").and_then(|m| m.as_str()) != Some("tools/call") {
        return None;
    }
    v.get("params")?.get("name")?.as_str().map(|s| s.to_string())
}

/// Scope required for a raw request body given a policy.
pub fn tool_scope_for_body(policy: &ToolPolicy, body: &[u8]) -> String {
    tool_name_from_body(body)
        .as_deref()
        .map(|t| policy.required_scope(t).to_string())
        .unwrap_or_else(|| policy.required_scope("").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tool_uses_default() {
        let p = ToolPolicy::new("mcp:tools:invoke");
        assert_eq!(p.required_scope("nope"), "mcp:tools:invoke");
    }
}
