//! Durable per-tool, per-UTC-day spend counters (HARDENED_PROFILE §3).
//!
//! [`BudgetStore::reserve`] is the whole enforcement decision for one call: under
//! one lock it reads the tool's spend for the current UTC day, decides pass /
//! warn / block, writes the new total to the journal and only then updates the
//! counter. Two calls can therefore never both spend the last unit, and a call
//! whose charge could not be made durable is refused rather than let through
//! unmetered.
//!
//! The journal is an append-only JSONL file. Each record states the new running
//! total for one (tool, day) (`spent`, `calls`) next to the amount that moved it,
//! and is hash-chained to the one before it like the audit log:
//!
//! ```json
//! {"amount":10000,"calls":3,"day":"2026-11-20","h":"sha256:..","op":"reserve",
//!  "prev":"sha256:..","seq":3,"spent":30000,"t":1795180000,"tool":"search","v":"mcpn.budget.v1"}
//! ```
//!
//! Recovery on start replays the chain; the last record per (tool, day) is the
//! counter. A crash that tore the final line is repaired by dropping that
//! fragment (it was never acknowledged to a caller). A record that does not
//! verify, a gap, a reorder or a chain that does not start at `GENESIS` refuses
//! to load: starting from a guess would silently hand back spent budget.
//! Records are fsynced before a call is allowed to proceed.
//!
//! The journal is not tamper-proof against someone who can write the file (they
//! can delete it, which resets the budget); it detects damage and edits, and
//! the receipts and audit log stay the evidence of what was actually spent.
//! One process may own a journal: a `<file>.lock` is held for the store's
//! lifetime, so a second proxy pointed at the same file refuses to start.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use serde_json::{Map, Value};

use crate::budget::{day_label, secs_until_next_day, Amount, CostRule, OnExhaust, DAY_SECS};
use crate::receipt::{canonical_bytes, sha256_hex};

/// `v` of every journal record.
pub const BUDGET_V1: &str = "mcpn.budget.v1";
/// `prev` of the first record.
pub const BUDGET_GENESIS: &str = "GENESIS";

/// What a successful reservation took, kept so a call that never reached the
/// upstream can give it back (against the day it was charged to).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charge {
    pub tool: String,
    pub day: String,
    pub amount: Amount,
}

/// A call that `on_budget_exhaust = "warn"` let through past the budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overrun {
    /// Spend for the day including this call.
    pub spent: Amount,
    pub budget: Amount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reserved {
    pub charge: Charge,
    pub overrun: Option<Overrun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveError {
    /// The call would take the tool past its daily budget (block mode).
    Exhausted { retry_after: u64, spent: Amount, budget: Amount },
    /// The charge could not be made durable (or the state is unusable). The
    /// call must be refused: it cannot be metered.
    Store(String),
}

#[derive(Debug, Clone, Copy, Default)]
struct DayState {
    spent: Amount,
    calls: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Stats {
    denied: u64,
    warned: u64,
    refunds: u64,
}

/// A governed tool's position for the current UTC day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolStatus {
    pub tool: String,
    pub cost_per_call: Amount,
    pub daily_budget: Option<Amount>,
    pub on_exhaust: OnExhaust,
    pub spent: Amount,
    pub calls: u64,
    pub denied: u64,
    pub warned: u64,
    pub refunds: u64,
}

impl ToolStatus {
    pub fn remaining(&self) -> Option<Amount> {
        self.daily_budget.map(|b| b.saturating_sub(self.spent))
    }
}

struct Journal {
    path: PathBuf,
    /// Bytes of complete, verified records. A write that fails may leave a
    /// fragment past this point; it is cut off before the next write.
    good_len: u64,
    head: String,
    seq: u64,
    dirty: bool,
    #[cfg(test)]
    inject: (u32, bool),
}

impl Journal {
    fn append(
        &mut self,
        op: &str,
        tool: &str,
        day: &str,
        amount: Amount,
        state: DayState,
        now: u64,
    ) -> std::io::Result<()> {
        let mut rec = Map::new();
        rec.insert("v".into(), Value::String(BUDGET_V1.into()));
        rec.insert("seq".into(), Value::from(self.seq + 1));
        rec.insert("prev".into(), Value::String(self.head.clone()));
        rec.insert("t".into(), Value::from(now));
        rec.insert("op".into(), Value::String(op.into()));
        rec.insert("tool".into(), Value::String(tool.into()));
        rec.insert("day".into(), Value::String(day.into()));
        rec.insert("amount".into(), Value::from(amount.micros()));
        rec.insert("spent".into(), Value::from(state.spent.micros()));
        rec.insert("calls".into(), Value::from(state.calls));
        let (line, hash) = seal(rec);

        // Not `create`: a journal that vanished must not be silently replaced
        // by an empty one (that would forget the day's spend).
        let mut f = OpenOptions::new().write(true).open(&self.path)?;
        let len = f.metadata()?.len();
        if len != self.good_len {
            if self.dirty && len > self.good_len {
                f.set_len(self.good_len)?; // our own failed write left a fragment
            } else {
                return Err(std::io::Error::other(format!(
                    "journal is {} bytes, expected {}: it was changed by something else",
                    len, self.good_len
                )));
            }
        }
        f.seek(SeekFrom::Start(self.good_len))?;
        #[cfg(test)]
        if self.inject.0 > 0 {
            self.inject.0 -= 1;
            if self.inject.1 {
                let _ = f.write_all(&line.as_bytes()[..line.len() / 2]);
            }
            self.dirty = true;
            return Err(std::io::Error::other("injected write failure"));
        }
        if let Err(e) = f.write_all(line.as_bytes()).and_then(|_| f.sync_data()) {
            self.dirty = true;
            return Err(e);
        }
        self.dirty = false;
        self.good_len += line.len() as u64;
        self.head = hash;
        self.seq += 1;
        Ok(())
    }
}

/// Finish a record: hash it (canonical JSON of every field but `h`) and render
/// the line.
fn seal(mut rec: Map<String, Value>) -> (String, String) {
    let h = format!("sha256:{}", sha256_hex(&canonical_bytes(&Value::Object(rec.clone()))));
    rec.insert("h".into(), Value::String(h.clone()));
    let mut line = Value::Object(rec).to_string();
    line.push('\n');
    (line, h)
}

/// The counters a journal describes.
#[derive(Debug, Clone, Default)]
pub struct JournalState {
    /// (tool, day) -> (spent, calls), the last record for each.
    pub totals: BTreeMap<(String, String), (Amount, u64)>,
    pub records: u64,
    /// Hash of the newest record (`GENESIS` for an empty journal).
    pub head: String,
    /// Bytes covered by complete records.
    pub good_len: u64,
    /// The file ended in a half-written record (dropped, never counted).
    pub torn_tail: bool,
}

/// Replay journal bytes, verifying every record and the chain.
fn replay(bytes: &[u8]) -> Result<JournalState, String> {
    let keep = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let mut st = JournalState {
        head: BUDGET_GENESIS.to_string(),
        good_len: keep as u64,
        torn_tail: keep < bytes.len(),
        ..JournalState::default()
    };
    let mut seq = 0u64;
    for (i, line) in bytes[..keep].split_inclusive(|b| *b == b'\n').enumerate() {
        let raw = &line[..line.len() - 1]; // every piece ends in the newline
        let n = i + 1;
        let err = |why: &str| format!("record {}: {}", n, why);
        let v: Value = serde_json::from_slice(raw).map_err(|e| err(&format!("not valid JSON ({})", e)))?;
        let mut obj = match v {
            Value::Object(o) => o,
            _ => return Err(err("not an object")),
        };
        let h = match obj.remove("h") {
            Some(Value::String(h)) => h,
            _ => return Err(err("missing hash")),
        };
        if h != format!("sha256:{}", sha256_hex(&canonical_bytes(&Value::Object(obj.clone())))) {
            return Err(err("hash does not match its content (edited or corrupted)"));
        }
        if obj.get("v").and_then(Value::as_str) != Some(BUDGET_V1) {
            return Err(err("unknown record version"));
        }
        if obj.get("prev").and_then(Value::as_str) != Some(st.head.as_str()) {
            return Err(err(if seq == 0 {
                "the journal does not start at GENESIS (its head was cut off?)"
            } else {
                "chain broken (a record was removed, reordered or replaced)"
            }));
        }
        if obj.get("seq").and_then(Value::as_u64) != Some(seq + 1) {
            return Err(err("sequence number out of order"));
        }
        let op = obj.get("op").and_then(Value::as_str);
        if !matches!(op, Some("reserve") | Some("refund")) {
            return Err(err("unknown op"));
        }
        let tool = obj.get("tool").and_then(Value::as_str).ok_or_else(|| err("missing tool"))?;
        let day = obj.get("day").and_then(Value::as_str).filter(|d| valid_day(d)).ok_or_else(|| err("bad day"))?;
        let spent = obj.get("spent").and_then(Value::as_u64).ok_or_else(|| err("bad spent"))?;
        let calls = obj.get("calls").and_then(Value::as_u64).ok_or_else(|| err("bad calls"))?;
        if obj.get("amount").and_then(Value::as_u64).is_none() {
            return Err(err("bad amount"));
        }
        st.totals.insert((tool.to_string(), day.to_string()), (Amount::from_micros(spent), calls));
        st.head = h;
        seq += 1;
    }
    st.records = seq;
    Ok(st)
}

fn valid_day(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

/// Read a journal without touching it (for an operator tool; there is no
/// `budget-status` command yet). A torn final
/// line is reported, not repaired; a damaged journal is an error.
pub fn read_journal(path: &Path) -> Result<JournalState, String> {
    match std::fs::read(path) {
        Ok(bytes) => replay(&bytes).map_err(|e| format!("{}: {}", path.display(), e)),
        Err(e) => Err(format!("cannot read {}: {}", path.display(), e)),
    }
}

struct Inner {
    days: HashMap<(String, String), DayState>,
    stats: HashMap<String, Stats>,
    journal: Option<Journal>,
    last_day: String,
}

pub struct BudgetStore {
    rules: HashMap<String, CostRule>,
    inner: Mutex<Inner>,
    write_errors: AtomicU64,
    unhealthy: AtomicBool,
    path: Option<PathBuf>,
    /// Held for the store's lifetime: one process per journal.
    _lock: Option<File>,
}

impl BudgetStore {
    /// No governed tools: every call passes untouched.
    pub fn disabled() -> BudgetStore {
        BudgetStore::build(HashMap::new(), None, JournalState::default(), None, None)
    }

    fn build(
        rules: HashMap<String, CostRule>,
        journal: Option<Journal>,
        state: JournalState,
        path: Option<PathBuf>,
        lock: Option<File>,
    ) -> BudgetStore {
        let days = state
            .totals
            .into_iter()
            .map(|(k, (spent, calls))| (k, DayState { spent, calls }))
            .collect();
        BudgetStore {
            rules,
            inner: Mutex::new(Inner { days, stats: HashMap::new(), journal, last_day: String::new() }),
            write_errors: AtomicU64::new(0),
            unhealthy: AtomicBool::new(false),
            path,
            _lock: lock,
        }
    }

    /// Open the store for `rules`, recovering today's spend from `path`.
    ///
    /// Fails closed. A tool with a `daily_budget` needs a `path` (a budget that
    /// resets on every restart is not a budget); the file must be creatable and
    /// writable; an existing journal that does not verify is refused; and a
    /// journal another process holds is refused. Rules with no `daily_budget`
    /// (spend is only recorded) may run without a path, in memory.
    pub fn open(rules: HashMap<String, CostRule>, path: Option<PathBuf>) -> Result<BudgetStore, String> {
        if rules.is_empty() {
            return Ok(BudgetStore::disabled());
        }
        let Some(path) = path else {
            let mut capped: Vec<&String> = rules.iter().filter(|(_, r)| r.daily_budget.is_some()).map(|(t, _)| t).collect();
            capped.sort();
            return match capped.first() {
                Some(tool) => Err(format!(
                    "tool {:?} has a daily_budget but budget_file is not set: a budget must persist across restarts",
                    tool
                )),
                None => Ok(BudgetStore::build(rules, None, JournalState::default(), None, None)),
            };
        };
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("cannot create the directory of budget_file {}: {}", path.display(), e))?;
        }
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_name)
            .map_err(|e| format!("budget_file {} is not writable: {}", path.display(), e))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "budget_file {} is in use by another process (it holds {}); one proxy per budget file",
                    path.display(),
                    Path::new(&lock_name).display()
                ))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("cannot lock {}: {}", Path::new(&lock_name).display(), e))
            }
        }

        let state = match std::fs::read(&path) {
            Ok(bytes) => replay(&bytes).map_err(|e| {
                format!("budget_file {} cannot be loaded, refusing to start with guessed budgets: {}", path.display(), e)
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => replay(b"").unwrap_or_default(),
            Err(e) => return Err(format!("cannot read budget_file {}: {}", path.display(), e)),
        };
        if state.torn_tail {
            eprintln!(
                "mcpn: warning: budget_file {} ended mid-record (crash?); dropping the partial record",
                path.display()
            );
        }
        // Create it if new, prove it is writable, and cut off a torn tail.
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("budget_file {} is not writable: {}", path.display(), e))?;
        f.set_len(state.good_len).map_err(|e| format!("cannot repair budget_file {}: {}", path.display(), e))?;
        f.sync_all().map_err(|e| format!("cannot sync budget_file {}: {}", path.display(), e))?;
        drop(f);

        let journal = Journal {
            path: path.clone(),
            good_len: state.good_len,
            head: state.head.clone(),
            seq: state.records,
            dirty: false,
            #[cfg(test)]
            inject: (0, false),
        };
        Ok(BudgetStore::build(rules, Some(journal), state, Some(path), Some(lock)))
    }

    /// True when at least one tool is governed.
    pub fn is_enabled(&self) -> bool {
        !self.rules.is_empty()
    }

    pub fn rule(&self, tool: &str) -> Option<&CostRule> {
        self.rules.get(tool)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// False while the most recent journal write failed.
    pub fn healthy(&self) -> bool {
        !self.unhealthy.load(Ordering::Relaxed)
    }

    /// Check, now, whether the journal can be written, and set the health flag to
    /// match. Readiness uses this: the flag otherwise records only the last write
    /// attempt, so a proxy that no longer receives budgeted calls (a load balancer
    /// dropped it) would stay degraded forever. A refused call wrote nothing, so a
    /// successful probe clears only a stale failure and hides no lost spend.
    pub fn probe(&self) -> bool {
        let Some(path) = &self.path else { return true };
        let ok = crate::storage_writable(path);
        self.unhealthy.store(!ok, Ordering::Relaxed);
        ok
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    fn fail(&self) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
        self.unhealthy.store(true, Ordering::Relaxed);
    }

    /// Decide and record one call to `tool` at unix time `now`. `Ok(None)`:
    /// the tool is not governed. `Ok(Some(_))`: charged; send the call.
    pub fn reserve(&self, tool: &str, now: u64) -> Result<Option<Reserved>, ReserveError> {
        let Some(rule) = self.rules.get(tool) else {
            return Ok(None);
        };
        let day = day_label(now);
        let mut guard = self.inner.lock().map_err(|_| {
            self.fail();
            ReserveError::Store("budget state is unusable (a thread panicked while holding it)".into())
        })?;
        let inner = &mut *guard;
        let key = (tool.to_string(), day.clone());
        let cur = inner.days.get(&key).copied().unwrap_or_default();
        let new_spent = cur.spent.checked_add(rule.cost_per_call).ok_or_else(|| {
            ReserveError::Store("spend counter overflow".into())
        })?;
        let mut overrun = None;
        if let Some(budget) = rule.daily_budget {
            if new_spent > budget {
                match rule.on_exhaust {
                    OnExhaust::Block => {
                        inner.stats.entry(tool.to_string()).or_default().denied += 1;
                        return Err(ReserveError::Exhausted {
                            retry_after: secs_until_next_day(now),
                            spent: cur.spent,
                            budget,
                        });
                    }
                    OnExhaust::Warn => overrun = Some(Overrun { spent: new_spent, budget }),
                }
            }
        }
        let next = DayState { spent: new_spent, calls: cur.calls.saturating_add(1) };
        if let Some(j) = inner.journal.as_mut() {
            match j.append("reserve", tool, &day, rule.cost_per_call, next, now) {
                Ok(()) => self.unhealthy.store(false, Ordering::Relaxed),
                Err(e) => {
                    self.fail();
                    return Err(ReserveError::Store(format!("cannot record the charge: {}", e)));
                }
            }
        }
        inner.days.insert(key, next);
        if overrun.is_some() {
            inner.stats.entry(tool.to_string()).or_default().warned += 1;
        }
        if inner.last_day != day {
            // Rollover: forget everything older than yesterday (a refund may
            // still need yesterday's counter).
            let keep_from = day_label(now.saturating_sub(DAY_SECS));
            inner.days.retain(|(_, d), _| *d >= keep_from);
            inner.last_day = day.clone();
        }
        Ok(Some(Reserved { charge: Charge { tool: tool.to_string(), day, amount: rule.cost_per_call }, overrun }))
    }

    /// Give back a charge for a call that never reached the upstream. Applies
    /// to the day it was charged to. On a write failure nothing changes (the
    /// charge stays, which errs on the side of spending less).
    pub fn refund(&self, charge: &Charge, now: u64) -> Result<(), String> {
        let mut guard = self.inner.lock().map_err(|_| {
            self.fail();
            "budget state is unusable (a thread panicked while holding it)".to_string()
        })?;
        let inner = &mut *guard;
        let key = (charge.tool.clone(), charge.day.clone());
        let Some(cur) = inner.days.get(&key).copied() else {
            return Ok(()); // that day's counter is long gone: nothing to give back
        };
        let next = DayState { spent: cur.spent.saturating_sub(charge.amount), calls: cur.calls.saturating_sub(1) };
        if let Some(j) = inner.journal.as_mut() {
            match j.append("refund", &charge.tool, &charge.day, charge.amount, next, now) {
                Ok(()) => self.unhealthy.store(false, Ordering::Relaxed),
                Err(e) => {
                    self.fail();
                    return Err(format!("cannot record the refund: {}", e));
                }
            }
        }
        inner.days.insert(key, next);
        inner.stats.entry(charge.tool.clone()).or_default().refunds += 1;
        Ok(())
    }

    /// Every governed tool's position for the UTC day containing `now`, sorted
    /// by tool name.
    pub fn snapshot(&self, now: u64) -> Vec<ToolStatus> {
        let day = day_label(now);
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut out: Vec<ToolStatus> = self
            .rules
            .iter()
            .map(|(tool, rule)| {
                let d = inner.days.get(&(tool.clone(), day.clone())).copied().unwrap_or_default();
                let s = inner.stats.get(tool).copied().unwrap_or_default();
                ToolStatus {
                    tool: tool.clone(),
                    cost_per_call: rule.cost_per_call,
                    daily_budget: rule.daily_budget,
                    on_exhaust: rule.on_exhaust,
                    spent: d.spent,
                    calls: d.calls,
                    denied: s.denied,
                    warned: s.warned,
                    refunds: s.refunds,
                }
            })
            .collect();
        out.sort_by(|a, b| a.tool.cmp(&b.tool));
        out
    }

    /// Prometheus text for `/metrics` (empty when nothing is governed). Amounts
    /// are exact decimals, in the operator's currency unit.
    pub fn render_metrics(&self, now: u64) -> String {
        if !self.is_enabled() {
            return String::new();
        }
        let tools = self.snapshot(now);
        let mut out = String::new();
        out.push_str("# HELP mcpn_budget_spent Spend so far today (UTC) per governed tool, in currency units\n");
        out.push_str("# TYPE mcpn_budget_spent gauge\n");
        for t in &tools {
            out.push_str(&format!("mcpn_budget_spent{{tool=\"{}\"}} {}\n", label(&t.tool), t.spent));
        }
        out.push_str("# HELP mcpn_budget_limit Daily budget per tool, in currency units (tools with a budget only)\n");
        out.push_str("# TYPE mcpn_budget_limit gauge\n");
        for t in tools.iter().filter(|t| t.daily_budget.is_some()) {
            out.push_str(&format!("mcpn_budget_limit{{tool=\"{}\"}} {}\n", label(&t.tool), t.daily_budget.unwrap_or_default()));
        }
        out.push_str("# TYPE mcpn_budget_remaining gauge\n");
        for t in tools.iter().filter(|t| t.daily_budget.is_some()) {
            out.push_str(&format!("mcpn_budget_remaining{{tool=\"{}\"}} {}\n", label(&t.tool), t.remaining().unwrap_or_default()));
        }
        out.push_str("# TYPE mcpn_budget_calls gauge\n");
        for t in &tools {
            out.push_str(&format!("mcpn_budget_calls{{tool=\"{}\"}} {}\n", label(&t.tool), t.calls));
        }
        out.push_str("# TYPE mcpn_budget_denied_total counter\n");
        for t in &tools {
            out.push_str(&format!("mcpn_budget_denied_total{{tool=\"{}\"}} {}\n", label(&t.tool), t.denied));
        }
        out.push_str("# TYPE mcpn_budget_warned_total counter\n");
        for t in &tools {
            out.push_str(&format!("mcpn_budget_warned_total{{tool=\"{}\"}} {}\n", label(&t.tool), t.warned));
        }
        out.push_str("# TYPE mcpn_budget_refunds_total counter\n");
        for t in &tools {
            out.push_str(&format!("mcpn_budget_refunds_total{{tool=\"{}\"}} {}\n", label(&t.tool), t.refunds));
        }
        if self.path.is_some() {
            out.push_str(&format!(
                "mcpn_budget_write_errors_total {}\nmcpn_budget_healthy {}\n",
                self.write_errors(),
                if self.healthy() { 1 } else { 0 }
            ));
        }
        out
    }

    /// Make the next `n` journal writes fail (leaving half a record behind when
    /// `partial`), to exercise recovery.
    #[cfg(test)]
    fn inject_write_failures(&self, n: u32, partial: bool) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(j) = g.journal.as_mut() {
                j.inject = (n, partial);
            }
        }
    }
}

/// Escape a Prometheus label value.
fn label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// 2026-11-20 00:00:00 UTC.
    const D0: u64 = 1_795_132_800;

    fn amt(s: &str) -> Amount {
        Amount::parse(s).unwrap()
    }

    fn rule(cost: &str, budget: Option<&str>, on: OnExhaust) -> CostRule {
        CostRule { cost_per_call: amt(cost), daily_budget: budget.map(amt), on_exhaust: on }
    }

    fn rules(tool: &str, r: CostRule) -> HashMap<String, CostRule> {
        HashMap::from([(tool.to_string(), r)])
    }

    fn dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!("mcpn-budget-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn open(d: &Path, r: CostRule) -> BudgetStore {
        BudgetStore::open(rules("search", r), Some(d.join("budgets.jsonl"))).unwrap()
    }

    fn spent(s: &BudgetStore, now: u64) -> String {
        s.snapshot(now)[0].spent.to_string()
    }

    #[test]
    fn calls_are_charged_until_the_budget_is_spent_then_blocked() {
        let s = BudgetStore::open(rules("search", rule("0.01", Some("0.03"), OnExhaust::Block)), Some(dir("b1").join("budgets.jsonl"))).unwrap();
        for i in 1..=3 {
            let r = s.reserve("search", D0 + i).unwrap().unwrap();
            assert_eq!(r.charge.amount, amt("0.01"));
            assert_eq!(r.charge.day, "2026-11-20");
            assert_eq!(r.overrun, None);
        }
        assert_eq!(spent(&s, D0), "0.03");
        // Exactly at the budget is allowed; one more is not. The cap is never exceeded.
        let e = s.reserve("search", D0 + 10).unwrap_err();
        assert_eq!(e, ReserveError::Exhausted { retry_after: 86_400 - 10, spent: amt("0.03"), budget: amt("0.03") });
        assert_eq!(spent(&s, D0), "0.03");
        assert_eq!(s.snapshot(D0)[0].denied, 1);
        // Tools without a rule are untouched.
        assert_eq!(s.reserve("echo", D0), Ok(None));
    }

    #[test]
    fn a_call_costing_more_than_the_whole_budget_never_runs() {
        let s = BudgetStore::open(rules("search", rule("1", Some("0.5"), OnExhaust::Block)), Some(dir("b2").join("budgets.jsonl"))).unwrap();
        assert!(matches!(s.reserve("search", D0), Err(ReserveError::Exhausted { .. })));
        let z = BudgetStore::open(rules("search", rule("1", Some("0"), OnExhaust::Block)), Some(dir("b3").join("budgets.jsonl"))).unwrap();
        assert!(matches!(z.reserve("search", D0), Err(ReserveError::Exhausted { .. })));
    }

    #[test]
    fn warn_mode_lets_calls_through_and_keeps_counting() {
        let s = BudgetStore::open(rules("search", rule("0.01", Some("0.02"), OnExhaust::Warn)), Some(dir("b4").join("budgets.jsonl"))).unwrap();
        assert_eq!(s.reserve("search", D0).unwrap().unwrap().overrun, None);
        assert_eq!(s.reserve("search", D0).unwrap().unwrap().overrun, None);
        let third = s.reserve("search", D0).unwrap().unwrap();
        assert_eq!(third.overrun, Some(Overrun { spent: amt("0.03"), budget: amt("0.02") }));
        assert!(s.reserve("search", D0).is_ok());
        let st = &s.snapshot(D0)[0];
        assert_eq!((st.spent, st.calls, st.warned, st.denied), (amt("0.04"), 4, 2, 0));
        assert_eq!(st.remaining(), Some(Amount::ZERO), "remaining never goes negative");
    }

    #[test]
    fn a_tool_with_a_cost_but_no_budget_is_only_metered() {
        let s = BudgetStore::open(rules("search", rule("2", None, OnExhaust::Block)), Some(dir("b5").join("budgets.jsonl"))).unwrap();
        for _ in 0..50 {
            assert!(s.reserve("search", D0).is_ok());
        }
        assert_eq!(spent(&s, D0), "100");
        assert_eq!(s.snapshot(D0)[0].remaining(), None);
    }

    #[test]
    fn counters_reset_at_utc_midnight() {
        let s = BudgetStore::open(rules("search", rule("0.01", Some("0.02"), OnExhaust::Block)), Some(dir("b6").join("budgets.jsonl"))).unwrap();
        let last_sec = D0 + 86_399;
        assert!(s.reserve("search", last_sec - 1).is_ok());
        assert!(s.reserve("search", last_sec).is_ok());
        let e = s.reserve("search", last_sec).unwrap_err();
        assert!(matches!(e, ReserveError::Exhausted { retry_after: 1, .. }), "{:?}", e);
        // One second later it is a new UTC day.
        let r = s.reserve("search", D0 + 86_400).unwrap().unwrap();
        assert_eq!(r.charge.day, "2026-11-21");
        assert_eq!(spent(&s, D0 + 86_400), "0.01");
        assert_eq!(spent(&s, D0), "0.02", "the closed day keeps its own total");
        // Going back in time does not resurrect or double count anything.
        assert!(s.reserve("search", D0 + 86_400 + 5).is_ok());
        assert!(matches!(s.reserve("search", D0 + 86_400 + 6), Err(ReserveError::Exhausted { .. })));
    }

    #[test]
    fn a_refund_gives_back_exactly_the_charge_on_its_own_day() {
        let s = BudgetStore::open(rules("search", rule("0.01", Some("0.02"), OnExhaust::Block)), Some(dir("b7").join("budgets.jsonl"))).unwrap();
        let a = s.reserve("search", D0 + 1).unwrap().unwrap();
        let b = s.reserve("search", D0 + 2).unwrap().unwrap();
        assert!(s.reserve("search", D0 + 3).is_err());
        s.refund(&a.charge, D0 + 4).unwrap();
        assert_eq!(spent(&s, D0), "0.01");
        assert_eq!(s.snapshot(D0)[0].calls, 1);
        assert!(s.reserve("search", D0 + 5).is_ok(), "the refunded unit is spendable again");
        // A charge made on one day and refunded after midnight returns to that
        // day, not to today.
        let c = s.reserve("search", D0 + 86_400 - 1);
        assert!(c.is_err(), "still the same day: exhausted");
        let tomorrow = s.reserve("search", D0 + 86_400).unwrap().unwrap();
        s.refund(&b.charge, D0 + 86_401).unwrap();
        assert_eq!(spent(&s, D0), "0.01", "yesterday got its unit back");
        assert_eq!(spent(&s, D0 + 86_400), "0.01", "today untouched");
        s.refund(&tomorrow.charge, D0 + 86_402).unwrap();
        assert_eq!(spent(&s, D0 + 86_400), "0");
        assert_eq!(s.snapshot(D0)[0].refunds, 3);
        // A refund can never take a counter below zero.
        s.refund(&tomorrow.charge, D0 + 86_403).unwrap();
        assert_eq!(spent(&s, D0 + 86_400), "0");
    }

    /// The point of reserving under one lock: racing callers cannot overspend.
    #[test]
    fn concurrent_calls_cannot_overspend_a_budget() {
        let d = dir("race");
        let s = Arc::new(open(&d, rule("0.01", Some("0.40"), OnExhaust::Block)));
        let ok = Arc::new(AtomicU64::new(0));
        let denied = Arc::new(AtomicU64::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (s, ok, denied) = (Arc::clone(&s), Arc::clone(&ok), Arc::clone(&denied));
                std::thread::spawn(move || {
                    for _ in 0..10 {
                        match s.reserve("search", D0) {
                            Ok(Some(_)) => ok.fetch_add(1, Ordering::SeqCst),
                            Err(ReserveError::Exhausted { .. }) => denied.fetch_add(1, Ordering::SeqCst),
                            other => panic!("{:?}", other),
                        };
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(ok.load(Ordering::SeqCst), 40, "160 attempts at a budget for 40 calls");
        assert_eq!(denied.load(Ordering::SeqCst), 120);
        assert_eq!(spent(&s, D0), "0.4");
        // What is on disk agrees with what was allowed.
        drop(s);
        let j = read_journal(&d.join("budgets.jsonl")).unwrap();
        assert_eq!(j.totals[&("search".to_string(), "2026-11-20".to_string())], (amt("0.4"), 40));
        assert_eq!(j.records, 40);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn many_threads_in_memory_stay_exact() {
        let s = Arc::new(BudgetStore::open(rules("search", rule("0.01", Some("50"), OnExhaust::Block)), Some(dir("b8").join("budgets.jsonl"))).unwrap());
        let ok = Arc::new(AtomicU64::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (s, ok) = (Arc::clone(&s), Arc::clone(&ok));
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        if matches!(s.reserve("search", D0), Ok(Some(_))) {
                            ok.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(ok.load(Ordering::SeqCst), 5000, "8000 attempts, budget for exactly 5000");
        assert_eq!(spent(&s, D0), "50");
    }

    /// Regression for the whole feature: a restart must not hand back the budget.
    #[test]
    fn spend_survives_a_restart() {
        let d = dir("restart");
        let r = rule("0.01", Some("0.03"), OnExhaust::Block);
        {
            let s = open(&d, r);
            for _ in 0..3 {
                s.reserve("search", D0 + 100).unwrap();
            }
            assert!(s.reserve("search", D0 + 101).is_err());
        }
        // "A new process".
        let s = open(&d, r);
        assert_eq!(spent(&s, D0 + 200), "0.03", "recovered from the journal");
        assert_eq!(s.snapshot(D0 + 200)[0].calls, 3);
        assert!(matches!(s.reserve("search", D0 + 200), Err(ReserveError::Exhausted { .. })), "still exhausted");
        // Tomorrow it is spendable again, and the new records chain on.
        assert!(s.reserve("search", D0 + 86_400).is_ok());
        drop(s);
        let s = open(&d, r);
        assert_eq!(spent(&s, D0 + 86_400), "0.01");
        assert_eq!(spent(&s, D0), "0.03");
        // Refunds persist too.
        let c = s.reserve("search", D0 + 86_401).unwrap().unwrap();
        s.refund(&c.charge, D0 + 86_402).unwrap();
        drop(s);
        assert_eq!(spent(&open(&d, r), D0 + 86_400), "0.01");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_changed_budget_applies_to_the_spend_already_recorded() {
        let d = dir("raise");
        let s = open(&d, rule("0.01", Some("0.02"), OnExhaust::Block));
        s.reserve("search", D0).unwrap();
        s.reserve("search", D0).unwrap();
        assert!(s.reserve("search", D0).is_err());
        drop(s);
        let s = open(&d, rule("0.01", Some("0.04"), OnExhaust::Block));
        assert!(s.reserve("search", D0).is_ok(), "raised budget, same recorded spend");
        drop(s);
        let s = open(&d, rule("0.01", Some("0.01"), OnExhaust::Block));
        assert!(s.reserve("search", D0).is_err(), "lowered below what is already spent");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_half_written_last_record_is_dropped_not_counted() {
        let d = dir("torn");
        let r = rule("0.01", Some("1"), OnExhaust::Block);
        {
            let s = open(&d, r);
            s.reserve("search", D0).unwrap();
            s.reserve("search", D0).unwrap();
        }
        let file = d.join("budgets.jsonl");
        let before = std::fs::metadata(&file).unwrap().len();
        let mut f = OpenOptions::new().append(true).open(&file).unwrap();
        f.write_all(br#"{"amount":10000,"calls":3,"day":"2026-11-2"#).unwrap();
        drop(f);
        // A read-only look reports it and leaves the file alone.
        let j = read_journal(&file).unwrap();
        assert!(j.torn_tail);
        assert_eq!(j.records, 2);
        assert!(std::fs::metadata(&file).unwrap().len() > before);
        // Opening for writing repairs it.
        let s = open(&d, r);
        assert_eq!(std::fs::metadata(&file).unwrap().len(), before);
        assert_eq!(spent(&s, D0), "0.02");
        s.reserve("search", D0).unwrap();
        drop(s);
        let j = read_journal(&file).unwrap();
        assert!(!j.torn_tail);
        assert_eq!(j.records, 3, "the chain continues cleanly past the repair");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Damage must stop the proxy rather than start it on guessed numbers.
    #[test]
    fn a_damaged_journal_refuses_to_load() {
        let d = dir("damaged");
        let r = rule("0.01", Some("1"), OnExhaust::Block);
        {
            let s = open(&d, r);
            for i in 0..4 {
                s.reserve("search", D0 + i).unwrap();
            }
        }
        let file = d.join("budgets.jsonl");
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        let join = |ls: &[&str]| ls.iter().map(|l| format!("{}\n", l)).collect::<String>();
        let attempt = |content: String| {
            std::fs::write(&file, content).unwrap();
            BudgetStore::open(rules("search", r), Some(file.clone())).err()
        };

        // Spend rewritten downwards (the attack): the hash no longer matches.
        let edited = text.replacen("\"spent\":40000", "\"spent\":10000", 1);
        assert_ne!(edited, text);
        let e = attempt(edited).expect("edited record must be refused");
        assert!(e.contains("record 4") && e.contains("hash"), "{}", e);
        // A record deleted from the middle, reordered, or the head cut off.
        let e = attempt(join(&[lines[0], lines[2], lines[3]])).expect("gap");
        assert!(e.contains("chain broken"), "{}", e);
        let e = attempt(join(&[lines[0], lines[2], lines[1], lines[3]])).expect("reorder");
        assert!(e.contains("chain broken"), "{}", e);
        let e = attempt(join(&lines[1..])).expect("head removed");
        assert!(e.contains("GENESIS"), "{}", e);
        // Truncating from the tail is invisible to the chain (it is a valid
        // prefix): documented limit, so it loads, as the earlier state.
        assert!(attempt(join(&lines[..2])).is_none());
        // Garbage, a blank line, a wrong version, a JSON non-object.
        assert!(attempt("this is not json\n".into()).expect("garbage").contains("not valid JSON"));
        assert!(attempt(format!("{}\n{}", lines[0], join(&lines[1..]))).is_none(), "an intact file loads");
        assert!(attempt(format!("{}\n\n{}", lines[0], join(&lines[1..]))).is_some(), "blank line inside");
        assert!(attempt(text.replacen("mcpn.budget.v1", "mcpn.budget.v9", 1)).is_some());
        assert!(attempt("[1,2]\n".into()).expect("array").contains("not an object"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn startup_refuses_unusable_setups() {
        let d = dir("startup");
        // A budget with nowhere to persist it.
        let e = BudgetStore::open(rules("search", rule("0.01", Some("5"), OnExhaust::Block)), None).err().unwrap();
        assert!(e.contains("daily_budget") && e.contains("budget_file"), "{}", e);
        // Metering without a cap may run in memory.
        assert!(BudgetStore::open(rules("search", rule("0.01", None, OnExhaust::Block)), None).is_ok());
        // Nothing governed: nothing to open (even for a bogus path).
        assert!(!BudgetStore::open(HashMap::new(), Some(d.join("a-file").join("x"))).unwrap().is_enabled());
        // A path that cannot be created or written.
        let blocker = d.join("a-file");
        std::fs::write(&blocker, "x").unwrap();
        let e = BudgetStore::open(rules("search", rule("0.01", Some("5"), OnExhaust::Block)), Some(blocker.join("b.jsonl")))
            .err()
            .unwrap();
        assert!(e.contains("budget_file"), "{}", e);
        // A path that is a directory.
        let sub = d.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(BudgetStore::open(rules("search", rule("0.01", Some("5"), OnExhaust::Block)), Some(sub)).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_journal_belongs_to_one_process() {
        let d = dir("lock");
        let r = rule("0.01", Some("5"), OnExhaust::Block);
        let first = open(&d, r);
        let e = BudgetStore::open(rules("search", r), Some(d.join("budgets.jsonl"))).err().expect("second owner");
        assert!(e.contains("in use by another process"), "{}", e);
        drop(first);
        assert!(BudgetStore::open(rules("search", r), Some(d.join("budgets.jsonl"))).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A charge that cannot be made durable must not let the call through, and
    /// must not leave the counter ahead of the journal.
    #[test]
    fn a_failed_write_refuses_the_call_and_changes_nothing() {
        let d = dir("failwrite");
        let r = rule("0.01", Some("1"), OnExhaust::Block);
        let s = open(&d, r);
        s.reserve("search", D0).unwrap();
        assert!(s.healthy());

        s.inject_write_failures(1, false);
        assert!(matches!(s.reserve("search", D0), Err(ReserveError::Store(_))));
        assert!(!s.healthy());
        assert_eq!(s.write_errors(), 1);
        assert_eq!(spent(&s, D0), "0.01", "memory did not run ahead of the disk");
        assert!(s.render_metrics(D0).contains("mcpn_budget_healthy 0"));

        // The disk comes back: the next call is charged and health returns.
        assert!(s.reserve("search", D0).is_ok());
        assert!(s.healthy());
        assert_eq!(spent(&s, D0), "0.02");
        drop(s);
        assert_eq!(spent(&open(&d, r), D0), "0.02");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A failure half-way through a record leaves a fragment; it must be cut
    /// off before the next record, or the two would fuse into a corrupt line.
    #[test]
    fn a_partial_write_is_repaired_before_the_next_record() {
        let d = dir("partial");
        let r = rule("0.01", Some("1"), OnExhaust::Block);
        let s = open(&d, r);
        s.reserve("search", D0).unwrap();
        s.inject_write_failures(2, true);
        assert!(s.reserve("search", D0).is_err());
        assert!(s.reserve("search", D0).is_err(), "the fragment is still there between attempts");
        let c = s.reserve("search", D0).unwrap().unwrap();
        s.refund(&c.charge, D0).unwrap();
        drop(s);
        let j = read_journal(&d.join("budgets.jsonl")).expect("no fused or torn record");
        assert_eq!(j.records, 3);
        assert_eq!(spent(&open(&d, r), D0), "0.01");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Regression: a stale failure flag kept readiness degraded after the disk had
    /// recovered, because only a budgeted call could clear it.
    #[test]
    fn a_readiness_probe_clears_a_stale_failure() {
        let d = dir("probe");
        let s = open(&d, rule("0.01", Some("5"), OnExhaust::Block));
        s.fail();
        assert!(!s.healthy());
        assert!(s.probe(), "the journal is writable");
        assert!(s.healthy(), "no budgeted call was needed to recover");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_refund_keeps_the_charge() {
        let d = dir("failrefund");
        let s = open(&d, rule("0.01", Some("1"), OnExhaust::Block));
        let c = s.reserve("search", D0).unwrap().unwrap();
        s.inject_write_failures(1, false);
        assert!(s.refund(&c.charge, D0).is_err());
        assert_eq!(spent(&s, D0), "0.01");
        assert_eq!(s.snapshot(D0)[0].refunds, 0);
        s.refund(&c.charge, D0).unwrap();
        assert_eq!(spent(&s, D0), "0");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_journal_that_vanishes_or_changes_underneath_is_not_papered_over() {
        let d = dir("vanish");
        let r = rule("0.01", Some("1"), OnExhaust::Block);
        let s = open(&d, r);
        s.reserve("search", D0).unwrap();
        let file = d.join("budgets.jsonl");
        // Someone else appends: the file is no longer what this process wrote.
        OpenOptions::new().append(true).open(&file).unwrap().write_all(b"x\n").unwrap();
        assert!(matches!(s.reserve("search", D0), Err(ReserveError::Store(m)) if m.contains("changed by something else")));
        assert!(!s.healthy());
        // Deleted: refuse (a recreated empty file would forget the day's spend).
        std::fs::remove_file(&file).unwrap();
        assert!(matches!(s.reserve("search", D0), Err(ReserveError::Store(_))));
        assert_eq!(spent(&s, D0), "0.01");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn metrics_report_spend_remaining_and_health() {
        let d = dir("metrics");
        let mut m = rules("search", rule("0.01", Some("5"), OnExhaust::Block));
        m.insert("fetch".into(), rule("0.25", None, OnExhaust::Block));
        let s = BudgetStore::open(m, Some(d.join("b.jsonl"))).unwrap();
        for _ in 0..7 {
            s.reserve("search", D0).unwrap();
        }
        s.reserve("fetch", D0).unwrap();
        let text = s.render_metrics(D0);
        for want in [
            "mcpn_budget_spent{tool=\"search\"} 0.07",
            "mcpn_budget_spent{tool=\"fetch\"} 0.25",
            "mcpn_budget_limit{tool=\"search\"} 5",
            "mcpn_budget_remaining{tool=\"search\"} 4.93",
            "mcpn_budget_calls{tool=\"search\"} 7",
            "mcpn_budget_denied_total{tool=\"search\"} 0",
            "mcpn_budget_write_errors_total 0",
            "mcpn_budget_healthy 1",
        ] {
            assert!(text.contains(want), "missing {:?} in\n{}", want, text);
        }
        assert!(!text.contains("limit{tool=\"fetch\"}"), "no limit line for an uncapped tool");
        // Tomorrow the gauges start again from zero.
        assert!(s.render_metrics(D0 + 86_400).contains("mcpn_budget_spent{tool=\"search\"} 0\n"));
        assert_eq!(BudgetStore::disabled().render_metrics(D0), "");
        assert_eq!(label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_journal_is_readable_by_a_stranger() {
        let d = dir("format");
        let s = open(&d, rule("0.01", Some("1"), OnExhaust::Block));
        s.reserve("search", D0 + 7).unwrap();
        drop(s);
        let text = std::fs::read_to_string(d.join("budgets.jsonl")).unwrap();
        let rec: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(rec["v"], BUDGET_V1);
        assert_eq!(rec["op"], "reserve");
        assert_eq!(rec["tool"], "search");
        assert_eq!(rec["day"], "2026-11-20");
        assert_eq!((rec["amount"].as_u64(), rec["spent"].as_u64(), rec["calls"].as_u64()), (Some(10_000), Some(10_000), Some(1)));
        assert_eq!(rec["prev"], BUDGET_GENESIS);
        assert_eq!(rec["seq"], 1);
        assert_eq!(rec["t"], D0 + 7);
        // `h` is sha256 over the canonical JSON of the record without `h`.
        let mut body = rec.as_object().unwrap().clone();
        let h = body.remove("h").unwrap();
        assert_eq!(h, format!("sha256:{}", sha256_hex(&canonical_bytes(&Value::Object(body)))));
        let _ = std::fs::remove_dir_all(&d);
    }
}
