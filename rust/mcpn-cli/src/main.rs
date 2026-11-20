//! mcpn CLI: keygen, mint, config-check, doctor, serve, proxy.
//!
//! Hand-rolled argv parsing (no extra deps): every subcommand accepts
//! `--help`. Exit codes: 0 ok, 1 usage/runtime error, 2 invalid config.

mod lock;

use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};

const HELP: &str = "mcpn - MCP-N operator CLI
usage: mcpn <command> [options]

commands:
  keygen        generate an Ed25519 issuer keypair
  mint          mint a scoped Ed25519 bearer token
  config-check  validate a proxy/core TOML config (JSON result)
  doctor        check key files, ports, and config validity
  audit-verify  verify the hash chain of audit log file(s)
  receipts-verify  verify a stored receipt chain against the issuer key
  revoke        revoke a token by id (server picks it up without a restart)
  delegate      mint a narrower child token from a delegable parent
  lock          pin an MCP server's tool manifest (create, --check, --approve)
  serve         validate config then run the sibling mcpn-core server
  proxy         validate config then run the sibling mcpn-proxy

run `mcpn <command> --help` for command options.";

const KEYGEN_HELP: &str = "mcpn keygen - generate an Ed25519 issuer keypair
usage: mcpn keygen [--priv PATH] [--pub PATH] [--format pem|raw] [--force]

  --priv PATH     private key output (default: issuer.key)
  --pub PATH      public key output (default: issuer_pub.pem)
  --format pem    PKCS8/SPKI PEM files (default; works with --pubkey)
  --format raw    base64url seed / pubkey files
  --force         overwrite existing output files";

const MINT_HELP: &str = "mcpn mint - mint a scoped Ed25519 bearer token
usage: mcpn mint --key PRIV [--cid ID] [--scope S]... [--ttl SECS] [--client NAME] [--aud AUD]
                 [--may-act-actor A]... [--may-act-depth N] [--may-act-scopes S]...

  --key PRIV      issuer private key (PEM PKCS8 from keygen, or raw seed file)
  --cid ID        caller id claim (default: mcpn-cli)
  --scope S       scope claim; repeatable, comma-separated
                  (default: mcp:tools:invoke)
  --ttl SECS      lifetime in seconds (default: 3600)
  --client NAME   optional client claim
  --aud AUD       audience: the server this token is for. A server configured
                  with a matching `jwt_audience` rejects tokens minted for
                  any other audience.

  --may-act-actor A   makes this token a delegable ROOT: actors it may be
                  delegated to (exact, or a prefix ending in *; repeatable)
  --may-act-depth N   deepest chain below this token (default 3)
  --may-act-scopes S  scope ceiling for descendants (default: this token's scopes)

Every token gets a random `jti`, printed on stderr, for `mcpn revoke`.
Use `mcpn delegate` to mint a narrower child from a delegable token.";

const CONFIG_CHECK_HELP: &str = "mcpn config-check - validate a proxy/core TOML config
usage: mcpn config-check --config PATH [--kind proxy|core|auto]

prints a machine-readable JSON object to stdout:
  {\"ok\":bool,\"kind\":\"proxy\"|\"core\",
   \"errors\":[{\"field\":..,\"expected\":..,\"actual\":..}],
   \"warnings\":[..]}
exit: 0 valid, 1 usage/IO error, 2 invalid config";

const DOCTOR_HELP: &str = "mcpn doctor - check key files, ports, and config validity
usage: mcpn doctor [--config PATH] [--kind proxy|core|auto]

  --config PATH   config to diagnose (default: proxy.toml, then core.toml)
checks: TOML parses, required fields + [tool_scopes] types,
  pubkey/jwks auth combo, key/TLS files exist and parse,
  listen/upstream ports reachable.
exit: 0 all ok, 1 any problem";

const AUDIT_VERIFY_HELP: &str = "mcpn audit-verify - verify the hash chain of audit log file(s)
usage: mcpn audit-verify [--genesis] FILE [FILE...]

Files must be given oldest first (rotated files are named
audit.<unix-ms>-<NNN>.log, which sorts chronologically; the live file goes
last). Every record's hash
must match its content and chain from the one before it, across files.

  --genesis   also require the first record to start a new chain (prev=GENESIS)

prints: ok: <N> records, head <hash>   (exit 0)
        FAIL: <file>: <reason>         (exit 2)";

const RECEIPTS_VERIFY_HELP: &str = "mcpn receipts-verify - verify a stored receipt chain
usage: mcpn receipts-verify --pub KEY [--genesis] FILE [FILE...]

FILE is a per-caller chain written by the proxy's `receipts_dir` (one signed
receipt per line). KEY is the issuer public key (PEM or base64url, as for
`pubkey`). Every receipt's hash and signature must verify under KEY and chain
from the one before it, across files given in order.

  --pub KEY   issuer public key (required)
  --genesis   also require the first receipt to start the chain (GENESIS)

prints: ok: <N> receipts, head <hash>, merkle root <root>   (exit 0)
        FAIL: <file>: <reason>                               (exit 2)";

const SERVE_HELP: &str = "mcpn serve - run the sibling mcpn-core server
usage: mcpn serve --config PATH [extra mcpn-core args...]

validates --config (core rules) then execs the mcpn-core binary next
to this CLI (override with MCPN_CORE_BIN), forwarding all args.
exit: 2 invalid config, else the server's exit code.";

const PROXY_HELP: &str = "mcpn proxy - run the sibling mcpn-proxy
usage: mcpn proxy --config PATH [extra mcpn-proxy args...]

validates --config (proxy rules) then execs the mcpn-proxy binary next
to this CLI (override with MCPN_PROXY_BIN), forwarding all args.
exit: 2 invalid config, else the proxy's exit code.";

#[derive(Debug, Clone)]
struct ConfigError {
    field: String,
    expected: String,
    actual: String,
}

impl ConfigError {
    fn new(field: &str, expected: &str, actual: impl ToString) -> Self {
        ConfigError {
            field: field.to_string(),
            expected: expected.to_string(),
            actual: actual.to_string(),
        }
    }
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn multi_opt(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn json_escape(s: &str) -> String {
    serde_json::Value::String(s.to_string()).to_string()
}

// --- DER/PEM helpers (Ed25519 PKCS8 private + SPKI public, no extra deps) ---

const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn to_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {}-----\n", label);
    let mut rest = b64.as_str();
    while !rest.is_empty() {
        let n = rest.len().min(64);
        out.push_str(&rest[..n]);
        out.push('\n');
        rest = &rest[n..];
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

fn pem_body(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {}-----", label);
    let end = format!("-----END {}-----", label);
    if !(text.contains(&begin) && text.contains(&end)) {
        return None;
    }
    let b64: String = text
        .lines()
        .filter(|l| !l.contains("-----") && !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("");
    STANDARD.decode(b64.trim()).ok()
}

/// Load a 32-byte Ed25519 seed from a keygen output file:
/// PKCS8 PEM ("PRIVATE KEY", seed is the last 32 bytes) or a raw
/// base64url seed file.
fn load_seed(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read key {}: {}", path, e))?;
    if text.contains("PRIVATE KEY") {
        let der = pem_body(&text, "PRIVATE KEY")
            .ok_or_else(|| format!("bad PEM in {}", path))?;
        if der.len() < 32 {
            return Err(format!("PKCS8 too short in {}", path));
        }
        let seed: [u8; 32] = der[der.len() - 32..]
            .try_into()
            .map_err(|_| format!("bad seed in {}", path))?;
        return Ok(seed);
    }
    let raw = URL_SAFE_NO_PAD
        .decode(text.trim())
        .map_err(|e| format!("bad raw seed in {}: {}", path, e))?;
    if raw.len() != 32 {
        return Err(format!(
            "raw seed in {} is {} bytes, expected 32",
            path,
            raw.len()
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    Ok(seed)
}

fn cmd_keygen(args: &[String]) -> i32 {
    if flag(args, "--help") || flag(args, "-h") {
        println!("{}", KEYGEN_HELP);
        return 0;
    }
    let priv_path = opt(args, "--priv").unwrap_or_else(|| "issuer.key".to_string());
    let pub_path = opt(args, "--pub").unwrap_or_else(|| "issuer_pub.pem".to_string());
    let format = opt(args, "--format").unwrap_or_else(|| "pem".to_string());
    if format != "pem" && format != "raw" {
        eprintln!("error: --format must be pem or raw, got {:?}", format);
        return 1;
    }
    let force = flag(args, "--force");
    for p in [&priv_path, &pub_path] {
        if Path::new(p).exists() && !force {
            eprintln!("error: {} exists (pass --force to overwrite)", p);
            return 1;
        }
    }
    let (sk, vk) = mcpn_auth::generate_keypair();
    let seed = sk.to_bytes();
    let pubb = vk.to_bytes();
    let (priv_text, pub_text) = if format == "pem" {
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&PKCS8_PREFIX);
        der.extend_from_slice(&seed);
        let mut spki = Vec::with_capacity(44);
        spki.extend_from_slice(&SPKI_PREFIX);
        spki.extend_from_slice(&pubb);
        (to_pem("PRIVATE KEY", &der), to_pem("PUBLIC KEY", &spki))
    } else {
        (
            URL_SAFE_NO_PAD.encode(seed),
            URL_SAFE_NO_PAD.encode(pubb),
        )
    };
    if let Err(e) = std::fs::write(&priv_path, &priv_text) {
        eprintln!("error: cannot write {}: {}", priv_path, e);
        return 1;
    }
    if let Err(e) = std::fs::write(&pub_path, &pub_text) {
        eprintln!("error: cannot write {}: {}", pub_path, e);
        return 1;
    }
    println!("wrote private key to {}", priv_path);
    println!("wrote public key to {}", pub_path);
    println!("pub: {}", URL_SAFE_NO_PAD.encode(pubb));
    0
}

fn cmd_mint(args: &[String]) -> i32 {
    if flag(args, "--help") || flag(args, "-h") {
        println!("{}", MINT_HELP);
        return 0;
    }
    let key = match opt(args, "--key") {
        Some(k) => k,
        None => {
            eprintln!("error: missing --key PRIV\n{}", MINT_HELP);
            return 1;
        }
    };
    let cid = opt(args, "--cid").unwrap_or_else(|| "mcpn-cli".to_string());
    let mut scopes: Vec<String> = multi_opt(args, "--scope")
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if scopes.is_empty() {
        scopes.push("mcp:tools:invoke".to_string());
    }
    let ttl: f64 = opt(args, "--ttl")
        .map(|v| v.parse().unwrap_or(-1.0))
        .unwrap_or(3600.0);
    if !(ttl > 0.0) {
        eprintln!("error: --ttl must be a positive number of seconds");
        return 1;
    }
    let client = opt(args, "--client");
    let seed = match load_seed(&key) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let sk = mcpn_auth::SigningKey::from_bytes(&seed);
    let aud = opt(args, "--aud");
    if aud.as_deref() == Some("") {
        eprintln!("error: --aud must not be empty");
        return 1;
    }
    // Delegation: `--may-act-actor` makes the token a delegable ROOT (HARDENED_PROFILE
    // section 5). Its envelope says who may be delegated to, the scope ceiling for
    // descendants and how deep a chain may go.
    let actors: Vec<String> = multi_opt(args, "--may-act-actor")
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let ceiling_arg: Vec<String> = multi_opt(args, "--may-act-scopes")
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let depth_arg = opt(args, "--may-act-depth");
    let may_act = if actors.is_empty() {
        if depth_arg.is_some() || !ceiling_arg.is_empty() {
            eprintln!("error: --may-act-depth and --may-act-scopes need --may-act-actor");
            return 1;
        }
        None
    } else {
        let max_depth = match depth_arg {
            None => mcpn_auth::delegation::DEFAULT_ROOT_DEPTH,
            Some(v) => match v.parse::<u32>() {
                Ok(n) => n,
                Err(_) => {
                    eprintln!("error: --may-act-depth expects a whole number, got {:?}", v);
                    return 1;
                }
            },
        };
        let ceiling = if ceiling_arg.is_empty() { scopes.clone() } else { ceiling_arg };
        Some(mcpn_auth::delegation::MayAct { actors, scopes: ceiling, max_depth })
    };
    let (token, jti) = match mint_token(&sk, cid, client, scopes, ttl, aud, may_act) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    println!("{}", token);
    // The token id, so the token can be revoked later with `mcpn revoke`. On
    // stderr so `TOKEN=$(mcpn mint ...)` still captures only the token.
    eprintln!("jti: {}", jti);
    0
}

/// Mint a token with a fresh `jti` (so it can be revoked). Returns
/// `(token, jti)`. A delegable root (`may_act` set) is checked with the same
/// rules a server applies, so an envelope that would be refused is refused here.
fn mint_token(
    sk: &mcpn_auth::SigningKey,
    cid: String,
    client: Option<String>,
    scopes: Vec<String>,
    ttl: f64,
    aud: Option<String>,
    may_act: Option<mcpn_auth::delegation::MayAct>,
) -> Result<(String, String), String> {
    let now = now_secs();
    let jti = mcpn_auth::random_jti();
    let claims = mcpn_auth::Claims {
        cid,
        client,
        scopes,
        nbf: now,
        exp: now + ttl,
        jti: Some(jti.clone()),
        aud,
        may_act,
        ..Default::default()
    };
    mcpn_auth::delegation::validate(&claims, &mcpn_auth::delegation::Limits::default())
        .map_err(|e| format!("the delegation envelope is not valid: {}", e))?;
    Ok((mcpn_auth::sign_token(&claims, sk), jti))
}

const REVOKE_HELP: &str = "mcpn revoke - revoke a token by id
usage: mcpn revoke --file REVOKED_FILE JTI_OR_TOKEN

Appends the token's id to the revocation file named by `revoked_jtis_file` in
the server's config. A running server picks it up within a couple of seconds;
no restart. JTI_OR_TOKEN is either the `jti` printed by `mcpn mint` or the
token itself. Tokens minted before `jti` existed carry none and cannot be
revoked individually: rotate the issuer key instead.";

/// The `jti` of a token (Ed25519 `payload.sig` or JWT `h.payload.sig`),
/// read without verifying it: this is the operator's own token.
fn jti_of_token(token: &str) -> Result<String, String> {
    let parts: Vec<&str> = token.split('.').collect();
    let payload = match parts.len() {
        2 => parts[0],
        3 => parts[1],
        _ => return Err("not a token".to_string()),
    };
    let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|_| "not a token".to_string())?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "not a token".to_string())?;
    v.get("jti")
        .and_then(|j| j.as_str())
        .filter(|j| !j.is_empty())
        .map(|j| j.to_string())
        .ok_or_else(|| "this token carries no jti, so it cannot be revoked individually".to_string())
}

/// Append `arg` (a jti, or a token to take the jti from) to `file`.
fn revoke(file: &str, arg: &str) -> Result<String, String> {
    let jti = if arg.contains('.') { jti_of_token(arg)? } else { arg.trim().to_string() };
    if jti.is_empty() || jti.chars().any(|c| c.is_whitespace() || c == '#') {
        return Err(format!("{:?} is not a usable token id", jti));
    }
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .map_err(|e| format!("cannot open {}: {}", file, e))?;
    writeln!(f, "{}", jti).map_err(|e| format!("cannot write {}: {}", file, e))?;
    Ok(jti)
}

fn cmd_revoke(args: &[String]) -> i32 {
    if args.is_empty() || flag(args, "--help") || flag(args, "-h") {
        println!("{}", REVOKE_HELP);
        return if args.is_empty() { 1 } else { 0 };
    }
    let Some(file) = opt(args, "--file") else {
        eprintln!("error: missing --file REVOKED_FILE\n{}", REVOKE_HELP);
        return 1;
    };
    let mut positional = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if a == "--file" {
            skip = true;
        } else if !a.starts_with("--") {
            positional.push(a);
        }
    }
    let [target] = positional.as_slice() else {
        eprintln!("error: give exactly one jti or token\n{}", REVOKE_HELP);
        return 1;
    };
    match revoke(&file, target) {
        Ok(jti) => {
            println!("revoked {}", jti);
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

// --- config validation (mirrors mcpn-proxy / mcpn-core file formats) ---

fn toml_str<'a>(v: &'a toml::Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}

fn check_addr(errors: &mut Vec<ConfigError>, field: &str, val: &str, what: &str) {
    if val.parse::<SocketAddr>().is_err() {
        errors.push(ConfigError::new(
            field,
            &format!("{} as host:port (e.g. 127.0.0.1:8090)", what),
            val,
        ));
    }
}

fn check_pos_num(errors: &mut Vec<ConfigError>, v: &toml::Value, field: &str) {
    if let Some(x) = v.get(field) {
        let ok = match x {
            toml::Value::Integer(n) => *n > 0,
            toml::Value::Float(f) => *f > 0.0,
            _ => false,
        };
        if !ok {
            errors.push(ConfigError::new(field, "positive number", x.to_string()));
        }
    }
}

/// Validate parsed TOML for `kind` ("proxy" or "core").
/// Returns (errors, warnings).
fn validate(kind: &str, v: &toml::Value) -> (Vec<ConfigError>, Vec<String>) {
    let mut errors: Vec<ConfigError> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let t = match v.as_table() {
        Some(t) => t,
        None => {
            errors.push(ConfigError::new("config", "TOML table at top level", v.type_str()));
            return (errors, warnings);
        }
    };

    let known_proxy = [
        "listen", "upstream", "pubkey", "scope", "tool_scopes", "tls_cert", "tls_key",
        "max_body", "max_headers", "rate", "burst", "audit_log", "jwks_url", "jwt_issuer",
        "jwt_audience", "allowed_upstream_hosts", "allow_private_upstream",
        "allowed_upstream_ports", "allowed_response_content_types", "max_upstream_bytes",
        "pool_max_idle_per_host", "pool_idle_timeout_secs", "tcp_keepalive_secs",
        "request_timeout_secs", "connect_timeout_secs", "issuer_key", "policy_version",
        "resource_metadata_url", "stream_idle_timeout_secs", "stream_max_secs",
        "max_stream_bytes", "allowed_origins", "allowed_paths", "receipts_dir",
        "revoked_jtis_file", "allowed_hosts",
        "delegation_max_depth", "budget_file", "manifest_max_age_secs",
    ];
    let known_core = [
        "listen", "scope", "rate", "burst", "audit_log", "pubkey", "jwks_url", "jwt_issuer",
        "jwt_audience", "tls_cert", "tls_key", "tool_scopes", "resource_metadata_url",
        "revoked_jtis_file",
        "delegation_max_depth",
    ];
    let known = if kind == "proxy" { &known_proxy[..] } else { &known_core[..] };
    for k in t.keys() {
        if !known.contains(&k.as_str()) {
            warnings.push(format!("unknown field {:?} is ignored", k));
        }
    }

    if let Some(l) = toml_str(v, "listen") {
        check_addr(&mut errors, "listen", l, "listen address");
    } else if v.get("listen").is_some() {
        errors.push(ConfigError::new("listen", "string host:port", "non-string"));
    }

    if kind == "proxy" {
        match toml_str(v, "upstream") {
            Some(u) => {
                if !(u.starts_with("http://") || u.starts_with("https://")) {
                    errors.push(ConfigError::new(
                        "upstream",
                        "http:// or https:// upstream URL",
                        u,
                    ));
                }
            }
            None => errors.push(ConfigError::new(
                "upstream",
                "http(s) upstream URL (or pass --upstream)",
                "missing",
            )),
        }
    } else if let Some(u) = v.get("upstream") {
        warnings.push(format!("upstream {:?} is ignored by mcpn-core", u.to_string()));
    }

    // Auth combo: exactly one of pubkey / jwks_url.
    let has_pub = toml_str(v, "pubkey").map(|s| !s.is_empty()).unwrap_or(false);
    let has_jwks = toml_str(v, "jwks_url").map(|s| !s.is_empty()).unwrap_or(false);
    match (has_pub, has_jwks) {
        (false, false) => errors.push(ConfigError::new(
            "pubkey|jwks_url",
            "one of pubkey file or jwks_url",
            "missing",
        )),
        (true, true) => errors.push(ConfigError::new(
            "pubkey+jwks_url",
            "only one of pubkey or jwks_url",
            "both set",
        )),
        _ => {}
    }
    if let Some(url) = toml_str(v, "jwks_url") {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            errors.push(ConfigError::new("jwks_url", "http(s) URL", url));
        }
        if toml_str(v, "jwt_issuer").is_none() {
            warnings.push("jwks_url without jwt_issuer: any issuer is accepted".to_string());
        }
    }

    // [tool_scopes]: tool -> a scope string, or a table with cost metadata (HARDENED_PROFILE section 3).
    if let Some(ts) = v.get("tool_scopes") {
        match ts.as_table() {
            Some(map) => {
                for (tool, scope) in map {
                    match scope {
                        toml::Value::String(s) if !s.is_empty() => {}
                        toml::Value::Table(_) => {
                            // The same deserializer the proxy uses, so the rules cannot drift apart.
                            if let Err(e) = <mcpn_runtime::budget::ToolSpec as serde::Deserialize>::deserialize(scope.clone()) {
                                errors.push(ConfigError::new(
                                    &format!("tool_scopes.{}", tool),
                                    "a table with required_scope and cost fields (cost_per_call, daily_budget, on_budget_exhaust)",
                                    e.to_string(),
                                ));
                            }
                        }
                        _ => errors.push(ConfigError::new(
                            &format!("tool_scopes.{}", tool),
                            "non-empty scope string or a cost table",
                            scope.to_string(),
                        )),
                    }
                }
                if kind == "core" && !map.is_empty() {
                    warnings.push("[tool_scopes] is a proxy feature; mcpn-core ignores it".to_string());
                }
            }
            None => errors.push(ConfigError::new(
                "tool_scopes",
                "table of tool = \"scope\"",
                ts.type_str(),
            )),
        }
    }

    if let Some(u) = toml_str(v, "resource_metadata_url") {
        if mcpn_runtime::check_metadata_url(u).is_err() {
            errors.push(ConfigError::new(
                "resource_metadata_url",
                "absolute http(s) URL",
                u,
            ));
        }
    }

    if let Some(d) = v.get("delegation_max_depth") {
        if !matches!(d, toml::Value::Integer(n) if *n >= 1 && *n <= 32) {
            errors.push(ConfigError::new("delegation_max_depth", "integer 1 to 32", d.to_string()));
        }
    }

    // TLS pair must be complete.
    let tls_cert = toml_str(v, "tls_cert").is_some();
    let tls_key = toml_str(v, "tls_key").is_some();
    if tls_cert != tls_key {
        errors.push(ConfigError::new(
            "tls_cert+tls_key",
            "both tls_cert and tls_key, or neither",
            if tls_cert { "tls_key missing" } else { "tls_cert missing" },
        ));
    }

    for f in ["rate", "burst", "max_body", "max_headers", "max_upstream_bytes"] {
        check_pos_num(&mut errors, v, f);
    }
    if let Some(s) = toml_str(v, "scope") {
        if s.is_empty() {
            errors.push(ConfigError::new("scope", "non-empty scope string", ""));
        }
    }
    (errors, warnings)
}

fn detect_kind(v: &toml::Value, hint: Option<String>) -> Result<String, String> {
    match hint.as_deref() {
        Some("proxy") | Some("core") => Ok(hint.unwrap()),
        Some(other) => Err(format!("--kind must be proxy, core, or auto (got {:?})", other)),
        None => {
            if v.get("upstream").is_some() {
                Ok("proxy".to_string())
            } else {
                Ok("core".to_string())
            }
        }
    }
}

fn print_check_result(kind: &str, errors: &[ConfigError], warnings: &[String]) {
    let mut out = String::from("{");
    out.push_str(&format!("\"ok\":{},\"kind\":{}", errors.is_empty(), json_escape(kind)));
    out.push_str(",\"errors\":[");
    for (i, e) in errors.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"field\":{},\"expected\":{},\"actual\":{}}}",
            json_escape(&e.field),
            json_escape(&e.expected),
            json_escape(&e.actual)
        ));
    }
    out.push_str("],\"warnings\":[");
    for (i, w) in warnings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_escape(w));
    }
    out.push_str("]}");
    println!("{}", out);
}

fn cmd_config_check(args: &[String]) -> i32 {
    if flag(args, "--help") || flag(args, "-h") {
        println!("{}", CONFIG_CHECK_HELP);
        return 0;
    }
    let path = match opt(args, "--config") {
        Some(p) => p,
        None => {
            eprintln!("error: missing --config PATH\n{}", CONFIG_CHECK_HELP);
            return 1;
        }
    };
    let kind_hint = opt(args, "--kind").unwrap_or_else(|| "auto".to_string());
    let kind_hint = if kind_hint == "auto" { None } else { Some(kind_hint) };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read {}: {}", path, e);
            return 1;
        }
    };
    let parsed: Result<toml::Value, _> = toml::from_str(&text);
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => {
            print_check_result(
                "unknown",
                &[ConfigError::new("config", "valid TOML", e.to_string())],
                &[],
            );
            return 2;
        }
    };
    let kind = match detect_kind(&parsed, kind_hint) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let (errors, warnings) = validate(&kind, &parsed);
    print_check_result(&kind, &errors, &warnings);
    if errors.is_empty() { 0 } else { 2 }
}

// --- doctor ---

fn probe_tcp(addr: &str) -> Result<(), String> {
    let sock: SocketAddr = addr
        .parse()
        .map_err(|_| format!("{:?} is not a host:port address", addr))?;
    match TcpStream::connect_timeout(&sock, Duration::from_millis(500)) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("{} ({})", addr, e)),
    }
}

fn host_port_of_url(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let auth = rest.split('/').next()?;
    let auth = auth.rsplit('@').next()?;
    if auth.contains(':') && !auth.ends_with(':') {
        Some(auth.to_string())
    } else {
        let port = if url.starts_with("https://") { 443 } else { 80 };
        Some(format!("{}:{}", auth, port))
    }
}

fn cmd_doctor(args: &[String]) -> i32 {
    if flag(args, "--help") || flag(args, "-h") {
        println!("{}", DOCTOR_HELP);
        return 0;
    }
    let mut failed = 0;
    let mut report = |ok: bool, msg: &str| {
        if ok {
            println!("ok - {}", msg);
        } else {
            println!("FAIL - {}", msg);
            failed += 1;
        }
    };

    let path = opt(args, "--config").unwrap_or_else(|| {
        for cand in ["proxy.toml", "core.toml"] {
            if Path::new(cand).exists() {
                return cand.to_string();
            }
        }
        "proxy.toml".to_string()
    });
    let kind_hint = opt(args, "--kind").unwrap_or_else(|| "auto".to_string());
    let kind_hint = if kind_hint == "auto" { None } else { Some(kind_hint) };

    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            report(false, &format!("read config {}: {}", path, e));
            println!("doctor: {} problem(s)", failed);
            return 1;
        }
    };
    report(true, &format!("read config {}", path));
    let parsed: toml::Value = match toml::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            report(false, &format!("config parses as TOML: {}", e));
            println!("doctor: {} problem(s)", failed);
            return 1;
        }
    };
    report(true, "config parses as TOML");
    let kind = match detect_kind(&parsed, kind_hint) {
        Ok(k) => k,
        Err(e) => {
            report(false, &e);
            println!("doctor: {} problem(s)", failed);
            return 1;
        }
    };
    let (errors, warnings) = validate(&kind, &parsed);
    for w in &warnings {
        println!("warn - {}", w);
    }
    if errors.is_empty() {
        report(true, &format!("config valid ({})", kind));
    } else {
        for e in &errors {
            report(false, &format!("{}: expected {}, got {}", e.field, e.expected, e.actual));
        }
    }

    // Key material: pubkey file must exist and parse, or jwks_url must be set.
    if let Some(pubkey) = parsed.get("pubkey").and_then(|v| v.as_str()) {
        match std::fs::read_to_string(pubkey) {
            Ok(pem) => match mcpn_auth::parse_verifying_key(&pem) {
                Ok(_) => report(true, &format!("pubkey {} exists and parses", pubkey)),
                Err(e) => report(false, &format!("pubkey {} bad key: {}", pubkey, e)),
            },
            Err(e) => report(false, &format!("pubkey {} unreadable: {}", pubkey, e)),
        }
    } else if parsed.get("jwks_url").and_then(|v| v.as_str()).is_some() {
        report(true, "JWKS auth configured (no local key file needed)");
    }
    for f in ["tls_cert", "tls_key"] {
        if let Some(p) = parsed.get(f).and_then(|v| v.as_str()) {
            report(
                Path::new(p).exists(),
                &format!("{} {} {}", f, p, if Path::new(p).exists() { "exists" } else { "missing" }),
            );
        }
    }

    // Ports: listen should accept TCP; upstream host should resolve/connect.
    if let Some(listen) = parsed.get("listen").and_then(|v| v.as_str()) {
        match probe_tcp(listen) {
            Ok(()) => report(true, &format!("listen {} reachable", listen)),
            Err(e) => report(false, &format!("listen unreachable: {}", e)),
        }
    }
    if let Some(up) = parsed.get("upstream").and_then(|v| v.as_str()) {
        match host_port_of_url(up) {
            Some(hp) => match probe_tcp(&hp) {
                Ok(()) => report(true, &format!("upstream {} reachable", hp)),
                Err(e) => report(false, &format!("upstream unreachable: {}", e)),
            },
            None => report(false, &format!("upstream {:?} has no usable host:port", up)),
        }
    }

    if failed == 0 {
        println!("doctor: all checks passed");
        0
    } else {
        println!("doctor: {} problem(s)", failed);
        1
    }
}

// --- delegate ---

const DELEGATE_HELP: &str = "mcpn delegate - mint a narrower child token from a delegable parent
usage: mcpn delegate --key PRIV --parent TOKEN --actor ACTOR --scope S [--scope S]...
                     [--ttl SECS] [--max-depth N] [--delegation-max-depth N]
                     [--revoked-jtis-file FILE]

  --key PRIV                issuer private key; the parent must verify under it
  --parent TOKEN            the parent token, or @FILE to read it from a file
  --actor ACTOR             the actor this child is for, e.g. agent:planner; it
                            must match the parent's may_act.actors
  --scope S                 scope the child receives; repeatable, comma-separated.
                            The parent must hold it, and it must be in may_act.scopes
  --ttl SECS                lifetime (default: as long as the parent). A child
                            may not outlive its parent
  --max-depth N             levels allowed below the child (default: as far as the
                            lineage allows); may only narrow
  --delegation-max-depth N  the chain-depth limit the server will accept (default 8,
                            at most 32); the child is refused beyond it
  --revoked-jtis-file FILE  refuse a parent, or any ancestor, listed as revoked

prints the child token on stdout and its jti on stderr.";

/// Revoked ids from a file, one per line with `#` comments: the same format the
/// server reads. A missing file revokes nothing.
fn load_revoked(path: &str) -> Result<std::collections::HashSet<String>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(format!("cannot read {}: {}", path, e)),
    };
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Derive and sign the child token. Returns `(token, jti)`.
fn delegate_token(args: &[String]) -> Result<(String, String), String> {
    let key = opt(args, "--key").ok_or("missing --key PRIV")?;
    let parent_arg = opt(args, "--parent").ok_or("missing --parent TOKEN (or @FILE)")?;
    let parent_text = match parent_arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path, e))?
            .trim()
            .to_string(),
        None => parent_arg.trim().to_string(),
    };
    let actor = opt(args, "--actor").ok_or("missing --actor (for example agent:planner)")?;
    let scopes: Vec<String> = multi_opt(args, "--scope")
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if scopes.is_empty() {
        return Err("missing --scope: a delegated token must name the scopes it receives".into());
    }
    let ttl = match opt(args, "--ttl") {
        Some(v) => Some(v.parse::<f64>().map_err(|_| format!("--ttl expects seconds, got {:?}", v))?),
        None => None,
    };
    let max_depth = match opt(args, "--max-depth") {
        Some(v) => Some(v.parse::<u32>().map_err(|_| format!("--max-depth expects a whole number, got {:?}", v))?),
        None => None,
    };
    let limit = match opt(args, "--delegation-max-depth") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("--delegation-max-depth expects a whole number, got {:?}", v))?,
        None => mcpn_auth::delegation::DEFAULT_MAX_DEPTH,
    };
    if limit == 0 || limit > mcpn_auth::delegation::HARD_MAX_DEPTH {
        return Err(format!(
            "--delegation-max-depth must be between 1 and {}",
            mcpn_auth::delegation::HARD_MAX_DEPTH
        ));
    }

    let seed = load_seed(&key)?;
    let sk = mcpn_auth::SigningKey::from_bytes(&seed);
    let now = now_secs();
    // The parent must be a token this issuer minted and that is still valid,
    // checked the way a server checks it.
    let parent = mcpn_auth::verify_token(&parent_text, &sk.verifying_key(), now, 60.0)
        .map_err(|e| format!("the parent token did not verify under this issuer key: {}", e))?;
    if let Some(file) = opt(args, "--revoked-jtis-file") {
        let revoked = load_revoked(&file)?;
        if let Some(id) = parent.lineage_ids().find(|id| revoked.contains(*id)) {
            return Err(format!("the parent token, or one of its ancestors ({}), is revoked", id));
        }
    }

    let req = mcpn_auth::delegation::ChildRequest { actor, scopes, ttl, max_depth };
    let child = mcpn_auth::delegation::derive_child(
        &parent,
        &req,
        now,
        &mcpn_auth::delegation::Limits { max_depth: limit },
    )
    .map_err(|e| e.to_string())?;
    let jti = child.jti.clone().unwrap_or_default();
    Ok((mcpn_auth::sign_token(&child, &sk), jti))
}

fn cmd_delegate(args: &[String]) -> i32 {
    if args.is_empty() || flag(args, "--help") || flag(args, "-h") {
        println!("{}", DELEGATE_HELP);
        return if args.is_empty() { 1 } else { 0 };
    }
    match delegate_token(args) {
        Ok((token, jti)) => {
            println!("{}", token);
            eprintln!("jti: {}", jti);
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

// --- audit-verify ---

fn cmd_audit_verify(args: &[String]) -> i32 {
    if args.is_empty() || flag(args, "--help") || flag(args, "-h") {
        println!("{}", AUDIT_VERIFY_HELP);
        return if args.is_empty() { 1 } else { 0 };
    }
    let require_genesis = flag(args, "--genesis");
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if files.is_empty() {
        eprintln!("error: no audit log files given\n{}", AUDIT_VERIFY_HELP);
        return 1;
    }
    let mut prev: Option<String> = if require_genesis {
        Some(mcpn_runtime::audit::GENESIS.to_string())
    } else {
        None
    };
    let mut total = 0usize;
    for f in files {
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error: cannot read {}: {}", f, e);
                return 1;
            }
        };
        match mcpn_runtime::verify_chain(&text, prev.as_deref()) {
            Ok(s) => {
                total += s.records;
                if s.head.is_some() {
                    prev = s.head;
                }
            }
            Err(e) => {
                println!("FAIL: {}: {}", f, e);
                return 2;
            }
        }
    }
    println!("ok: {} records, head {}", total, prev.as_deref().unwrap_or("-"));
    0
}

// --- receipts-verify ---

fn cmd_receipts_verify(args: &[String]) -> i32 {
    if args.is_empty() || flag(args, "--help") || flag(args, "-h") {
        println!("{}", RECEIPTS_VERIFY_HELP);
        return if args.is_empty() { 1 } else { 0 };
    }
    let Some(pub_path) = opt(args, "--pub") else {
        eprintln!("error: missing --pub KEY\n{}", RECEIPTS_VERIFY_HELP);
        return 1;
    };
    let vk = match std::fs::read_to_string(&pub_path)
        .map_err(|e| format!("cannot read {}: {}", pub_path, e))
        .and_then(|t| mcpn_auth::parse_verifying_key(&t).map_err(|e| format!("bad key {}: {}", pub_path, e)))
    {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    // Positional files: everything that is neither a flag nor the value of --pub.
    let mut files: Vec<&String> = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
        } else if a == "--pub" {
            skip_next = true;
        } else if !a.starts_with("--") {
            files.push(a);
        }
    }
    if files.is_empty() {
        eprintln!("error: no receipt files given\n{}", RECEIPTS_VERIFY_HELP);
        return 1;
    }
    let mut prev: Option<String> = if flag(args, "--genesis") { Some("GENESIS".to_string()) } else { None };
    let mut total = 0usize;
    let mut last_root = None;
    for f in files {
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error: cannot read {}: {}", f, e);
                return 1;
            }
        };
        match mcpn_runtime::receipt::verify_receipt_chain(&text, &vk, prev.as_deref()) {
            Ok(s) => {
                total += s.receipts;
                if s.head.is_some() {
                    prev = s.head;
                }
                if s.merkle_root.is_some() {
                    last_root = s.merkle_root;
                }
            }
            Err(e) => {
                println!("FAIL: {}: {}", f, e);
                return 2;
            }
        }
    }
    println!(
        "ok: {} receipts, head {}, merkle root {}",
        total,
        prev.as_deref().unwrap_or("-"),
        last_root.as_deref().unwrap_or("-")
    );
    0
}

// --- serve / proxy: validate then spawn the sibling binary ---

fn sibling_bin(env_key: &str, name: &str) -> std::path::PathBuf {
    if let Ok(p) = std::env::var(env_key) {
        if !p.is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    let me = std::env::current_exe().unwrap_or_else(|_| Path::new(name).to_path_buf());
    let dir = me.parent().unwrap_or_else(|| Path::new("."));
    let exe = if cfg!(windows) {
        format!("{}.exe", name)
    } else {
        name.to_string()
    };
    dir.join(exe)
}

fn cmd_spawn(args: &[String], kind: &str, env_key: &str, bin_name: &str) -> i32 {
    let help = if kind == "core" { SERVE_HELP } else { PROXY_HELP };
    if args.is_empty() || flag(args, "--help") || flag(args, "-h") {
        println!("{}", help);
        return 0;
    }
    let cfg_path = match opt(args, "--config") {
        Some(p) => p,
        None => {
            eprintln!("error: missing --config PATH\n{}", help);
            return 1;
        }
    };
    let text = match std::fs::read_to_string(&cfg_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read {}: {}", cfg_path, e);
            return 1;
        }
    };
    let parsed: toml::Value = match toml::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: invalid config {}: {}", cfg_path, e);
            return 2;
        }
    };
    let (errors, warnings) = validate(kind, &parsed);
    for w in &warnings {
        eprintln!("warn: {}", w);
    }
    if !errors.is_empty() {
        for e in &errors {
            eprintln!("error: {}: expected {}, got {}", e.field, e.expected, e.actual);
        }
        return 2;
    }
    let bin = sibling_bin(env_key, bin_name);
    if !bin.exists() {
        eprintln!(
            "error: sibling binary {} not found next to mcpn (set {} to override)",
            bin.display(),
            env_key
        );
        return 1;
    }
    let mut cmd = Command::new(&bin);
    cmd.args(args);
    let status = match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot run {}: {}", bin.display(), e);
            return 1;
        }
    };
    status.code().unwrap_or(1)
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (sub, rest) = match argv.split_first() {
        Some((s, r)) => (s.as_str(), r.to_vec()),
        None => {
            println!("{}", HELP);
            std::process::exit(1);
        }
    };
    let code = match sub {
        "keygen" => cmd_keygen(&rest),
        "mint" => cmd_mint(&rest),
        "config-check" => cmd_config_check(&rest),
        "doctor" => cmd_doctor(&rest),
        "audit-verify" => cmd_audit_verify(&rest),
        "receipts-verify" => cmd_receipts_verify(&rest),
        "revoke" => cmd_revoke(&rest),
        "delegate" => cmd_delegate(&rest),
        "lock" => lock::cmd_lock(&rest),
        "serve" => cmd_spawn(&rest, "core", "MCPN_CORE_BIN", "mcpn-core"),
        "proxy" => cmd_spawn(&rest, "proxy", "MCPN_PROXY_BIN", "mcpn-proxy"),
        "--help" | "-h" | "help" => {
            println!("{}", HELP);
            0
        }
        other => {
            eprintln!("error: unknown command {:?}\n{}", other, HELP);
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("mcpn-cli-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    /// Regression: the proxy's `issuer_key` loader rejected the PEM that
    /// `mcpn keygen` writes by default (it expected 46 DER bytes, keygen
    /// writes 48), so the documented keygen -> issuer_key path exited with
    /// "not an Ed25519 PKCS8 PEM". Writer and reader are tested together here.
    #[test]
    fn keygen_output_loads_as_proxy_issuer_key_and_pubkey() {
        for format in ["pem", "raw"] {
            let dir = scratch_dir(format);
            let priv_path = dir.join("issuer.key");
            let pub_path = dir.join("issuer_pub.pem");
            let args: Vec<String> = [
                "--format",
                format,
                "--priv",
                priv_path.to_str().unwrap(),
                "--pub",
                pub_path.to_str().unwrap(),
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            assert_eq!(cmd_keygen(&args), 0, "keygen --format {}", format);

            // What `mcpn mint` reads.
            let seed = load_seed(priv_path.to_str().unwrap()).expect("mint-side loader");
            // What the proxy's `issuer_key` reads.
            let sk = mcpn_runtime::receipt::load_signing_key_file(priv_path.to_str().unwrap())
                .unwrap_or_else(|e| panic!("proxy issuer_key loader rejects keygen --format {}: {}", format, e));
            assert_eq!(sk.to_bytes(), seed, "both loaders must agree on the seed ({})", format);
            // What the proxy/core `pubkey` reads.
            let vk = mcpn_auth::parse_verifying_key(&std::fs::read_to_string(&pub_path).unwrap())
                .expect("pubkey loader");
            assert_eq!(vk, sk.verifying_key(), "pub file must match the private key ({})", format);

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A delegated chain as an operator runs it: narrowing at mint, every kind
    /// of widening refused, the lineage and server depth limits, a revoked
    /// ancestor, and a plain token that cannot delegate at all.
    #[test]
    fn delegate_narrows_and_refuses_widening_revoked_and_too_deep() {
        let dir = scratch_dir("delegate");
        let seed = [11u8; 32];
        let keyfile = dir.join("issuer.key");
        std::fs::write(&keyfile, URL_SAFE_NO_PAD.encode(seed)).unwrap();
        let sk = mcpn_auth::SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        let envelope = mcpn_auth::delegation::MayAct {
            actors: vec!["agent:*".into()],
            scopes: vec!["read".into(), "write".into()],
            max_depth: 2,
        };
        let (root, root_jti) = mint_token(
            &sk,
            "alice".into(),
            None,
            vec!["read".into(), "write".into()],
            600.0,
            None,
            Some(envelope),
        )
        .unwrap();
        let rootfile = dir.join("root.txt");
        std::fs::write(&rootfile, &root).unwrap();
        let kf = keyfile.to_str().unwrap().to_string();
        let argv = |extra: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = vec!["--key".into(), kf.clone()];
            v.extend(extra.iter().map(|s| s.to_string()));
            v
        };
        let root_ref = format!("@{}", rootfile.to_str().unwrap());
        let r = root_ref.as_str();

        // Narrowing: a subset of the scopes, for a permitted actor.
        let (child, child_jti) = delegate_token(&argv(&["--parent", r, "--actor", "agent:planner", "--scope", "read"]))
            .expect("a subset for a permitted actor delegates");
        let c = mcpn_auth::verify_token(&child, &vk, now_secs(), 60.0).expect("the child verifies");
        assert_eq!(c.scopes, vec!["read"]);
        assert_eq!(c.act, vec!["agent:planner"]);
        assert_eq!(c.anc, vec![root_jti.clone()]);
        assert_eq!(c.dep, 1);
        assert_eq!(c.jti.as_deref(), Some(child_jti.as_str()));
        assert_eq!(c.cid, "alice", "the accountable principal is inherited");

        // Widening, in each way it can be attempted, is refused.
        let e = delegate_token(&argv(&["--parent", r, "--actor", "agent:planner", "--scope", "admin"])).unwrap_err();
        assert!(e.contains("not held"), "{}", e);
        let e = delegate_token(&argv(&["--parent", r, "--actor", "human:bob", "--scope", "read"])).unwrap_err();
        assert!(e.contains("not permitted"), "{}", e);
        let e = delegate_token(&argv(&["--parent", r, "--actor", "agent:planner", "--scope", "read", "--ttl", "99999"])).unwrap_err();
        assert!(e.contains("outlive"), "{}", e);

        // A second level, then a third that the envelope's max_depth (2) forbids.
        let (grand, _) = delegate_token(&argv(&["--parent", child.as_str(), "--actor", "agent:worker", "--scope", "read"]))
            .expect("the second level is within max_depth");
        let g = mcpn_auth::verify_token(&grand, &vk, now_secs(), 60.0).unwrap();
        assert_eq!(g.act, vec!["agent:planner", "agent:worker"]);
        assert_eq!(g.anc.len(), 2);
        let e = delegate_token(&argv(&["--parent", grand.as_str(), "--actor", "agent:x", "--scope", "read"])).unwrap_err();
        assert!(e.contains("lineage limit"), "{}", e);

        // The server's own limit applies too, separately from the envelope.
        let e = delegate_token(&argv(&[
            "--parent", child.as_str(), "--actor", "agent:worker", "--scope", "read", "--delegation-max-depth", "1",
        ]))
        .unwrap_err();
        assert!(e.contains("exceeds the limit"), "{}", e);
        assert!(delegate_token(&argv(&["--parent", r, "--actor", "agent:a", "--scope", "read", "--delegation-max-depth", "0"])).is_err());

        // A revoked ancestor refuses every descendant, however deep.
        let revoked = dir.join("revoked.txt");
        std::fs::write(&revoked, format!("# lost laptop\n{}\n", root_jti)).unwrap();
        let rv = revoked.to_str().unwrap();
        let e = delegate_token(&argv(&[
            "--parent", grand.as_str(), "--actor", "agent:worker", "--scope", "read", "--revoked-jtis-file", rv,
        ]))
        .unwrap_err();
        assert!(e.contains("revoked"), "{}", e);

        // A parent that this issuer did not sign is refused.
        let other = dir.join("other.key");
        std::fs::write(&other, URL_SAFE_NO_PAD.encode([12u8; 32])).unwrap();
        let e = delegate_token(&[
            "--key".into(), other.to_str().unwrap().into(),
            "--parent".into(), r.into(), "--actor".into(), "agent:a".into(), "--scope".into(), "read".into(),
        ])
        .unwrap_err();
        assert!(e.contains("did not verify"), "{}", e);

        // A plain token, minted without may_act, cannot be delegated from.
        let (plain, _) = mint_token(&sk, "alice".into(), None, vec!["read".into()], 600.0, None, None).unwrap();
        let e = delegate_token(&argv(&["--parent", plain.as_str(), "--actor", "agent:a", "--scope", "read"])).unwrap_err();
        assert!(e.contains("not delegable"), "{}", e);

        // And a root whose envelope would be refused by a server is refused at mint.
        let bad = mcpn_auth::delegation::MayAct { actors: vec!["agent:*".into()], scopes: vec!["admin".into()], max_depth: 1 };
        let e = mint_token(&sk, "alice".into(), None, vec!["read".into()], 600.0, None, Some(bad)).unwrap_err();
        assert!(e.contains("envelope"), "{}", e);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn minted_tokens_carry_a_unique_jti_and_the_audience() {
        let sk = mcpn_auth::SigningKey::from_bytes(&[5u8; 32]);
        let vk = sk.verifying_key();
        let (t1, j1) = mint_token(&sk, "alice".into(), None, vec!["s".into()], 60.0, Some("mcpn-prod".into()), None).unwrap();
        let (_, j2) = mint_token(&sk, "alice".into(), None, vec!["s".into()], 60.0, None, None).unwrap();
        assert_ne!(j1, j2);
        assert_eq!(j1.len(), 32);
        let claims = mcpn_auth::verify_token(&t1, &vk, now_secs(), 0.0).expect("verifies");
        assert_eq!(claims.jti.as_deref(), Some(j1.as_str()));
        assert_eq!(claims.aud.as_deref(), Some("mcpn-prod"));
        assert_eq!(jti_of_token(&t1).unwrap(), j1);
    }

    #[test]
    fn revoke_appends_a_jti_taken_from_an_id_or_a_token() {
        let dir = scratch_dir("revoke");
        let file = dir.join("revoked.txt");
        let f = file.to_str().unwrap();
        let sk = mcpn_auth::SigningKey::from_bytes(&[5u8; 32]);
        let (token, jti) = mint_token(&sk, "alice".into(), None, vec![], 60.0, None, None).unwrap();

        assert_eq!(revoke(f, &token).unwrap(), jti, "from the token itself");
        assert_eq!(revoke(f, "abc123").unwrap(), "abc123", "from a bare id");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{}\nabc123\n", jti));
        // Nothing usable.
        assert!(revoke(f, "").is_err());
        assert!(revoke(f, "has space").is_err());
        assert!(revoke(f, "a#b").is_err());
        assert!(revoke(f, "not.a.token").is_err());
        // A token with no jti cannot be revoked individually.
        let no_jti = mcpn_auth::sign_token(
            &mcpn_auth::Claims { cid: "x".into(), client: None, scopes: vec![], nbf: 0.0, exp: 1.0, jti: None, aud: None, ..Default::default() },
            &sk,
        );
        assert!(revoke(f, &no_jti).unwrap_err().contains("no jti"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `receipts-verify` accepts a chain a ledger would write and rejects a
    /// tampered or truncated one.
    #[test]
    fn receipts_verify_checks_a_stored_chain() {
        use mcpn_runtime::receipt::{receipt_json, sign_receipt, ReceiptFields};
        let sk = mcpn_auth::SigningKey::from_bytes(&[3u8; 32]);
        let dir = scratch_dir("receipts");
        let mut prev = "GENESIS".to_string();
        let mut lines = Vec::new();
        for decision in ["allow", "deny_scope", "allow"] {
            let r = sign_receipt(
                &sk,
                ReceiptFields {
                    ts_ms: 1_700_000_000_000,
                    cid: "alice".into(),
                    tool: "echo".into(),
                    args_hash: "sha256:aa".into(),
                    result_hash: "sha256:bb".into(),
                    decision: decision.into(),
                    policy_version: "1".into(),
                    prev_hash: prev.clone(),
                    ..Default::default()
                },
            );
            prev = r.hash.clone();
            lines.push(receipt_json(&r).to_string());
        }
        let pubfile = dir.join("issuer_pub.txt");
        std::fs::write(&pubfile, URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes())).unwrap();
        let chain = dir.join("alice.jsonl");
        std::fs::write(&chain, lines.join("\n") + "\n").unwrap();
        let a = |extra: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = vec!["--pub".into(), pubfile.to_str().unwrap().into()];
            v.extend(extra.iter().map(|s| s.to_string()));
            v
        };

        assert_eq!(cmd_receipts_verify(&a(&["--genesis", chain.to_str().unwrap()])), 0);

        let forged = dir.join("forged.jsonl");
        std::fs::write(&forged, (lines.join("\n") + "\n").replacen("deny_scope", "allow", 1)).unwrap();
        assert_eq!(cmd_receipts_verify(&a(&[forged.to_str().unwrap()])), 2);

        let truncated = dir.join("truncated.jsonl");
        std::fs::write(&truncated, lines[1..].join("\n") + "\n").unwrap();
        assert_eq!(cmd_receipts_verify(&a(&["--genesis", truncated.to_str().unwrap()])), 2, "head cut off");
        assert_eq!(cmd_receipts_verify(&a(&[truncated.to_str().unwrap()])), 0, "a suffix verifies on its own");

        // Wrong key, missing --pub, no files.
        let other = dir.join("other_pub.txt");
        std::fs::write(&other, URL_SAFE_NO_PAD.encode(mcpn_auth::SigningKey::from_bytes(&[4u8; 32]).verifying_key().to_bytes())).unwrap();
        assert_eq!(cmd_receipts_verify(&["--pub".into(), other.to_str().unwrap().into(), chain.to_str().unwrap().into()]), 2);
        assert_eq!(cmd_receipts_verify(&[chain.to_str().unwrap().into()]), 1);
        assert_eq!(cmd_receipts_verify(&a(&[])), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The cost-table form of `[tool_scopes]` is checked with the proxy's own rules.
    #[test]
    fn config_check_validates_the_cost_table_form() {
        let good: toml::Value = toml::from_str(
            "upstream = \"http://x\"
pubkey = \"k\"
[tool_scopes]
             search = { required_scope = \"mcp:tools:search\", cost_per_call = 0.01, daily_budget = 5.00, on_budget_exhaust = \"block\" }
             echo = \"mcp:tools:invoke\"
",
        )
        .unwrap();
        let (errors, _) = validate("proxy", &good);
        assert!(errors.is_empty(), "{:?}", errors.iter().map(|e| &e.field).collect::<Vec<_>>());

        let bad: toml::Value = toml::from_str(
            "upstream = \"http://x\"
pubkey = \"k\"
[tool_scopes]
             search = { cost_per_call = -1 }
             other = 7
",
        )
        .unwrap();
        let (errors, _) = validate("proxy", &bad);
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        assert!(fields.contains(&"tool_scopes.search"), "{:?}", fields);
        assert!(fields.contains(&"tool_scopes.other"), "{:?}", fields);
    }

    #[test]
    fn config_check_knows_issuer_key_fields() {
        let parsed: toml::Value = toml::from_str(
            "upstream = \"http://127.0.0.1:8000\"\npubkey = \"k.pem\"\nissuer_key = \"i.key\"\npolicy_version = \"1\"\n",
        )
        .unwrap();
        let (errors, warnings) = validate("proxy", &parsed);
        assert!(errors.is_empty(), "{:?}", errors);
        assert!(warnings.is_empty(), "issuer_key/policy_version are honoured: {:?}", warnings);
    }
}
