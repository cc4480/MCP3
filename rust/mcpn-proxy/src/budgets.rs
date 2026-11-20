//! Cost governance in the proxy's hot path (HARDENED_PROFILE §3).
//!
//! The rules and the durable counters live in `mcpn_runtime::budget` and
//! `mcpn_runtime::budget_store`; this module is the proxy's side of them.
//!
//! * [`gate`] runs after authentication, scope, rate limit and session checks
//!   and before the upstream is touched. For a `tools/call` of a governed tool it
//!   reserves the call's charge (one atomic decision: pass / warn / block) and
//!   either returns what the call carries forward ([`Passed`]) or the response to
//!   send instead. A refused call is audited (`deny_budget`), counted, and gets a
//!   receipt on the verified caller's chain, exactly like a scope denial.
//! * The charge is made *before* the call, so a streamed (SSE) response, which
//!   can run for minutes, is metered from its first byte, and a crash cannot
//!   leave a call unbilled. A crash after the charge and before the receipt
//!   leaves a charge with no receipt; never the reverse.
//! * [`settle_failure`] decides what a failure does to the charge. The rule:
//!   **a charge is given back only when the proxy can prove the request never
//!   reached the upstream** (the connection could not be made). Every other
//!   failure keeps it, because the upstream may have done, and billed, the work:
//!   a timeout, a body cut off half-way, a response the proxy refused, an SSE
//!   stream that died or whose caller hung up. A budget a caller can dodge by
//!   making calls fail slowly is not a budget. Whatever the rule keeps, the
//!   receipt says: `cost` on a receipt is the amount actually charged for that
//!   call, absent when nothing was.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use mcpn_runtime::budget::{CostRule, ToolSpec};
use mcpn_runtime::budget_store::{BudgetStore, Charge, ReserveError};
use mcpn_runtime::{now_secs, EVENT_BUDGET_UNAVAILABLE, EVENT_BUDGET_WARN, EVENT_DENY_BUDGET};

use crate::{receipts, AppState};

/// What a call that cleared the gate carries forward.
#[derive(Debug, Default)]
pub struct Passed {
    /// To give back if the call never reaches the upstream.
    pub charge: Option<Charge>,
    /// Decimal text for the receipt's `cost`, when the call was charged.
    pub cost: Option<String>,
}

/// Split the `[tool_scopes]` table into what `ToolPolicy` needs (tool -> scope;
/// a table entry with no `required_scope` is left out, so the default scope
/// applies) and the cost rules.
pub fn split(specs: HashMap<String, ToolSpec>) -> (HashMap<String, String>, HashMap<String, CostRule>) {
    let mut scopes = HashMap::new();
    let mut rules = HashMap::new();
    for (tool, spec) in specs {
        if let Some(rule) = spec.cost_rule() {
            rules.insert(tool.clone(), rule);
        }
        if let Some(scope) = spec.required_scope {
            scopes.insert(tool, scope);
        }
    }
    (scopes, rules)
}

/// One line for the startup banner.
pub fn describe(store: &BudgetStore, now: u64) -> String {
    let tools = store.snapshot(now);
    let list: Vec<String> = tools
        .iter()
        .map(|t| match t.daily_budget {
            Some(b) => format!(
                "{} {}/call, {}/day ({}), spent today {}",
                t.tool,
                t.cost_per_call,
                b,
                t.on_exhaust.as_str(),
                t.spent
            ),
            None => format!("{} {}/call (metered, no limit), spent today {}", t.tool, t.cost_per_call, t.spent),
        })
        .collect();
    let state = match store.path() {
        Some(p) => format!("state in {}", p.display()),
        None => "state in memory only (lost on restart)".to_string(),
    };
    format!("cost budgets for {} tool(s), {}: {}", tools.len(), state, list.join("; "))
}

fn unix_now() -> u64 {
    now_secs() as u64
}

/// The budget decision for one call, before the upstream is touched.
///
/// `tool` is `Some` only for a `tools/call`. `Err` is the response to send.
pub async fn gate(
    st: &Arc<AppState>,
    cid: &str,
    act: &[String],
    tool: Option<&str>,
    method: &str,
    path: &str,
    args_hash: &str,
    started: Instant,
) -> Result<Passed, Response> {
    let Some(tool) = tool else {
        return Ok(Passed::default());
    };
    if st.budgets.rule(tool).is_none() {
        return Ok(Passed::default());
    }
    let latency = || started.elapsed().as_millis() as u64;
    let now = unix_now();
    // The reservation fsyncs its journal record; keep that off the async workers.
    let (store, name) = (Arc::clone(st), tool.to_string());
    let outcome = tokio::task::spawn_blocking(move || store.budgets.reserve(&name, now))
        .await
        .unwrap_or_else(|e| Err(ReserveError::Store(format!("budget task failed: {}", e))));

    let (status, retry_after, body, event) = match outcome {
        Ok(None) => return Ok(Passed::default()),
        Ok(Some(reserved)) => {
            if reserved.overrun.is_some() {
                // on_budget_exhaust = "warn": the call goes ahead, loudly.
                st.ops.audit_with_tool(EVENT_BUDGET_WARN, Some(cid), method, path, 200, latency(), Some(tool));
            }
            return Ok(Passed { cost: Some(reserved.charge.amount.to_string()), charge: Some(reserved.charge) });
        }
        Err(ReserveError::Exhausted { retry_after, .. }) => (
            StatusCode::TOO_MANY_REQUESTS,
            Some(retry_after),
            "daily budget for this tool is exhausted; it resets at 00:00 UTC (see Retry-After)",
            EVENT_DENY_BUDGET,
        ),
        Err(ReserveError::Store(why)) => {
            // Fail closed: a charge that cannot be recorded cannot be metered.
            eprintln!("mcpn-proxy: budget: refusing {}: {}", tool, why);
            (
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "budget state is unavailable; the call was not made",
            EVENT_BUDGET_UNAVAILABLE,
        )
        }
    };
    st.ops
        .audit_with_tool(event, Some(cid), method, path, status.as_u16(), latency(), Some(tool));
    st.metrics.record(event);
    st.ledger.emit_act(cid, act, tool, args_hash.to_string(), receipts::empty_hash(), event, None);
    let mut resp = (status, body).into_response();
    if let Some(secs) = retry_after {
        resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    Err(resp)
}

/// A call that cleared the gate failed on the proxy's side of the upstream.
/// `never_sent` is true only when the request provably never reached it.
/// Returns the `cost` for the `upstream_error` receipt: `None` when the charge
/// was given back, the charge when it stands (including when giving it back
/// failed to persist, which errs on the side of spending less).
pub fn settle_failure(st: &AppState, passed: &Passed, never_sent: bool) -> Option<String> {
    let Some(charge) = passed.charge.as_ref() else {
        return passed.cost.clone();
    };
    if !never_sent {
        return passed.cost.clone();
    }
    match st.budgets.refund(charge, unix_now()) {
        Ok(()) => None,
        Err(e) => {
            eprintln!("mcpn-proxy: budget: {} (the charge for {} stands)", e, charge.tool);
            passed.cost.clone()
        }
    }
}
