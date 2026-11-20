//! Shared per-tool scope policy (ROADMAP SEC-6) and strict request-body
//! classification.
//!
//! [`ToolPolicy`] maps a tool name to the scope it requires; `default_scope`
//! applies when a tool has no explicit entry (unknown tools require the default
//! scope, never nothing).
//!
//! [`classify_body`] is what makes that mapping trustworthy at the HTTP edge.
//! Authorization is decided from the tool name the *proxy* parsed, while the
//! upstream executes whatever *it* parses from the same bytes. If the two
//! parsers disagree, a caller can name one tool to the proxy and another to the
//! upstream (`NaN`, a BOM, UTF-16, very deep nesting, or duplicate keys are all
//! accepted by lenient parsers and rejected or resolved differently by
//! `serde_json`). So the rule is: a body is either strictly valid, single
//! document JSON that the proxy fully understood, or it is rejected. A body the
//! proxy cannot parse is never mapped to the default scope.

use std::collections::HashMap;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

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

    /// Scope a request needs: the tool's scope for a `tools/call`, the default
    /// scope for everything else (`tools/list`, notifications, ...).
    pub fn scope_for(&self, tool: Option<&str>) -> &str {
        match tool {
            Some(t) => self.required_scope(t),
            None => self.default_scope.as_str(),
        }
    }

    /// True when `scopes` authorises a call to `tool`.
    pub fn allows(&self, tool: Option<&str>, scopes: &[String]) -> bool {
        let need = self.scope_for(tool);
        scopes.iter().any(|s| s == need)
    }

    /// Best-effort extraction of the tool name from a JSON-RPC body.
    /// Returns None for non-`tools/call` methods or unparsable bodies.
    /// **Not for authorization**: use [`classify_body`] for that.
    pub fn tool_from_body(body: &[u8]) -> Option<String> {
        tool_name_from_body(body)
    }
}

/// Best-effort tool name for *audit labelling only* (the core uses this).
/// It is lenient about duplicate keys and returns None on any parse failure,
/// so it must never decide an authorization outcome.
pub fn tool_name_from_body(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    tool_of(&v).map(|s| s.to_string())
}

/// Tool name of a parsed message: `Some` only for a `tools/call` whose
/// `params.name` is a string.
pub fn tool_of(msg: &Value) -> Option<&str> {
    if msg.get("method")?.as_str()? != "tools/call" {
        return None;
    }
    msg.get("params")?.get("name")?.as_str()
}

/// What a request body is, as far as the proxy can prove.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyKind {
    /// No body at all (GET, DELETE, ...).
    Empty,
    /// Exactly one strict JSON object. A `tools/call` is guaranteed to carry a
    /// string `params.name`. The caller must forward the *original* bytes: they
    /// are known to parse identically everywhere that matters.
    Message(Value),
    /// A JSON-RPC batch array (unsupported; rejected).
    Batch,
    /// Anything else: not strict JSON, duplicate keys, nested too deeply, not
    /// an object, or a `tools/call` without a string tool name. Rejected.
    Malformed(&'static str),
}

/// Classify a request body. See the module docs for why this is strict.
pub fn classify_body(body: &[u8]) -> BodyKind {
    if body.is_empty() {
        return BodyKind::Empty;
    }
    // `serde_json` rejects a BOM, UTF-16/32, invalid UTF-8, NaN/Infinity,
    // comments, trailing commas and trailing garbage, and caps nesting at 128.
    // `StrictValue` additionally rejects duplicate object keys at any depth.
    let StrictValue(value) = match serde_json::from_slice::<StrictValue>(body) {
        Ok(v) => v,
        Err(_) => return BodyKind::Malformed("body is not strict single-document JSON"),
    };
    match value {
        Value::Array(_) => BodyKind::Batch,
        Value::Object(_) => {
            let is_call = value.get("method").and_then(Value::as_str) == Some("tools/call");
            if is_call && tool_of(&value).is_none() {
                return BodyKind::Malformed("tools/call requires a string params.name");
            }
            BodyKind::Message(value)
        }
        _ => BodyKind::Malformed("JSON-RPC body must be an object"),
    }
}

/// A `serde_json::Value` that refuses duplicate object keys at any depth.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;

        impl<'de> Visitor<'de> for V {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value without duplicate object keys")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
                Ok(Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut out = Vec::new();
                while let Some(StrictValue(v)) = seq.next_element::<StrictValue>()? {
                    out.push(v);
                }
                Ok(Value::Array(out))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate key {:?}", key)));
                    }
                    let StrictValue(v) = map.next_value::<StrictValue>()?;
                    out.insert(key, v);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer.deserialize_any(V).map(StrictValue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL_ADMIN: &str =
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin","arguments":{"cmd":"rm"}}}"#;

    fn tool(body: &[u8]) -> Option<String> {
        match classify_body(body) {
            BodyKind::Message(v) => tool_of(&v).map(|s| s.to_string()),
            _ => None,
        }
    }

    fn is_malformed(body: &[u8]) -> bool {
        matches!(classify_body(body), BodyKind::Malformed(_))
    }

    #[test]
    fn unknown_tool_uses_default() {
        let p = ToolPolicy::new("mcp:tools:invoke");
        assert_eq!(p.required_scope("nope"), "mcp:tools:invoke");
        assert_eq!(p.scope_for(None), "mcp:tools:invoke");
    }

    #[test]
    fn mapped_tool_uses_its_scope() {
        let mut m = HashMap::new();
        m.insert("admin".to_string(), "mcp:admin".to_string());
        let p = ToolPolicy::new("mcp:tools:invoke").with_tools(m);
        assert_eq!(p.scope_for(Some("admin")), "mcp:admin");
        assert_eq!(p.scope_for(Some("echo")), "mcp:tools:invoke");
        assert!(!p.allows(Some("admin"), &["mcp:tools:invoke".to_string()]));
        assert!(p.allows(Some("admin"), &["mcp:admin".to_string()]));
    }

    #[test]
    fn well_formed_messages_classify() {
        assert_eq!(tool(CALL_ADMIN.as_bytes()).as_deref(), Some("admin"));
        assert_eq!(classify_body(b""), BodyKind::Empty);
        // tools/list is a message with no tool.
        assert_eq!(tool(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#), None);
        assert!(matches!(
            classify_body(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            BodyKind::Message(_)
        ));
        // Surrounding JSON whitespace is fine.
        assert_eq!(tool(format!("\n  {}\r\n", CALL_ADMIN).as_bytes()).as_deref(), Some("admin"));
        // A client-to-server response has no method and uses the default scope.
        assert!(matches!(
            classify_body(br#"{"jsonrpc":"2.0","id":7,"result":{}}"#),
            BodyKind::Message(_)
        ));
    }

    #[test]
    fn batches_are_batches() {
        assert_eq!(classify_body(br#"[{"jsonrpc":"2.0"}]"#), BodyKind::Batch);
        assert_eq!(classify_body(b"  \n [ ] "), BodyKind::Batch);
    }

    /// Each of these is accepted by a lenient parser (Python's `json.loads`,
    /// among others) but must never reach the upstream with the default scope.
    #[test]
    fn parser_differential_bodies_are_rejected() {
        // NaN / Infinity literals.
        assert!(is_malformed(CALL_ADMIN.replace("\"rm\"", "NaN").as_bytes()));
        assert!(is_malformed(CALL_ADMIN.replace("\"rm\"", "-Infinity").as_bytes()));
        // UTF-8 BOM.
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(CALL_ADMIN.as_bytes());
        assert!(is_malformed(&bom));
        // UTF-16 (with BOM) and UTF-16LE without one.
        let mut utf16: Vec<u8> = vec![0xFF, 0xFE];
        utf16.extend(CALL_ADMIN.encode_utf16().flat_map(|u| u.to_le_bytes()));
        assert!(is_malformed(&utf16));
        let utf16_nobom: Vec<u8> = CALL_ADMIN.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(is_malformed(&utf16_nobom));
        // Nesting past serde_json's recursion limit (Python accepts ~1000).
        let deep = format!(
            r#"{{"method":"tools/call","params":{{"name":"admin","arguments":{}1{}}}}}"#,
            r#"{"a":"#.repeat(200),
            "}".repeat(200)
        );
        assert!(is_malformed(deep.as_bytes()));
        // Comments, trailing commas, trailing garbage, invalid UTF-8.
        assert!(is_malformed(br#"{"method":"tools/list"} // hi"#));
        assert!(is_malformed(br#"{"method":"tools/list",}"#));
        assert!(is_malformed(br#"{"method":"tools/list"} {"method":"tools/call"}"#));
        assert!(is_malformed(b"{\"method\":\"tools/list\",\"x\":\"\xff\"}"));
    }

    /// First-wins and last-wins parsers disagree on duplicate keys, so the
    /// proxy refuses them anywhere in the document.
    #[test]
    fn duplicate_keys_are_rejected() {
        assert!(is_malformed(
            br#"{"method":"tools/call","params":{"name":"echo","name":"admin"}}"#
        ));
        assert!(is_malformed(
            br#"{"method":"tools/call","method":"tools/list","params":{"name":"admin"}}"#
        ));
        assert!(is_malformed(
            br#"{"method":"tools/call","params":{"name":"echo"},"params":{"name":"admin"}}"#
        ));
        // Nested in arguments and inside arrays too.
        assert!(is_malformed(
            br#"{"method":"tools/call","params":{"name":"echo","arguments":{"a":1,"a":2}}}"#
        ));
        assert!(is_malformed(br#"{"method":"x","params":{"l":[{"k":1,"k":2}]}}"#));
    }

    #[test]
    fn non_object_and_nameless_calls_are_rejected() {
        assert!(is_malformed(b"not json"));
        assert!(is_malformed(b"   "));
        assert!(is_malformed(b"42"));
        assert!(is_malformed(b"\"tools/call\""));
        assert!(is_malformed(b"null"));
        // tools/call must name its tool with a string.
        assert!(is_malformed(br#"{"method":"tools/call"}"#));
        assert!(is_malformed(br#"{"method":"tools/call","params":{}}"#));
        assert!(is_malformed(br#"{"method":"tools/call","params":{"name":7}}"#));
        assert!(is_malformed(br#"{"method":"tools/call","params":{"name":["admin"]}}"#));
        assert!(is_malformed(br#"{"method":"tools/call","params":"admin"}"#));
    }
}
