//! Cost governance (HARDENED_PROFILE §3): exact money amounts, the per-tool
//! cost rule, and the `[tool_scopes]` table form that carries it.
//!
//! ```toml
//! [tool_scopes]
//! echo = "mcp:tools:invoke"            # string form: a scope, nothing else
//!
//! [tool_scopes.search]                 # table form: scope plus cost metadata
//! required_scope = "mcp:tools:search"
//! cost_per_call = 0.01
//! daily_budget = 5.00
//! on_budget_exhaust = "block"          # block (default) | warn
//! ```
//!
//! Money is never a float here. An [`Amount`] is a whole number of micro-units
//! (10^-6 of the operator's currency unit) and every sum, comparison and
//! refund is integer arithmetic, so a counter can neither drift nor round
//! differently on two machines. Decimals are parsed from their *text*:
//! TOML/JSON numbers reach us as an `f64`, whose shortest round-trip decimal
//! rendering is exactly what the operator typed for any literal of up to 15
//! significant digits (`0.01` -> `"0.01"`), so that text is what gets parsed.
//! Anything that cannot be represented exactly (more than six decimal places,
//! a value past `u64`, a sign, an exponent, `NaN`) is an error, never a rounded
//! value: a misread budget is a misconfiguration, and misconfigurations stop
//! the server.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

use crate::timefmt::rfc3339_utc;

/// Micro-units per whole currency unit.
const MICRO: u64 = 1_000_000;
/// Decimal places an amount may carry.
pub const AMOUNT_DECIMALS: usize = 6;
/// Seconds in a UTC day.
pub const DAY_SECS: u64 = 86_400;

/// A non-negative amount of money in whole micro-units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Amount(u64);

/// Why a value is not a valid [`Amount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountError {
    /// Not of the form `digits` or `digits.digits`.
    Syntax,
    /// Negative.
    Negative,
    /// `NaN` or infinite.
    NotFinite,
    /// A non-zero digit beyond the sixth decimal place.
    TooPrecise,
    /// Larger than the largest representable amount.
    TooLarge,
}

impl fmt::Display for AmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AmountError::Syntax => "not a decimal amount (digits with an optional fraction, no sign or exponent)",
            AmountError::Negative => "must not be negative",
            AmountError::NotFinite => "must be a finite number",
            AmountError::TooPrecise => "has more than 6 decimal places",
            AmountError::TooLarge => "is too large",
        })
    }
}

impl Amount {
    pub const ZERO: Amount = Amount(0);

    pub const fn from_micros(micros: u64) -> Amount {
        Amount(micros)
    }

    pub const fn micros(self) -> u64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Parse exact decimal text: `digits` or `digits.digits`. No sign,
    /// whitespace, exponent or thousands separators. Digits past the sixth
    /// decimal place are accepted only if they are all zero.
    pub fn parse(s: &str) -> Result<Amount, AmountError> {
        let (int, frac) = match s.split_once('.') {
            Some((i, f)) => (i, f),
            None => (s, ""),
        };
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if !digits(int) || (s.contains('.') && !digits(frac)) {
            return Err(if s.starts_with('-') { AmountError::Negative } else { AmountError::Syntax });
        }
        let (kept, rest) = if frac.len() > AMOUNT_DECIMALS { frac.split_at(AMOUNT_DECIMALS) } else { (frac, "") };
        if rest.bytes().any(|b| b != b'0') {
            return Err(AmountError::TooPrecise);
        }
        let mut micros_frac = 0u64;
        for b in kept.bytes() {
            micros_frac = micros_frac * 10 + u64::from(b - b'0');
        }
        for _ in kept.len()..AMOUNT_DECIMALS {
            micros_frac *= 10;
        }
        let mut whole = 0u64;
        for b in int.bytes() {
            whole = whole
                .checked_mul(10)
                .and_then(|w| w.checked_add(u64::from(b - b'0')))
                .ok_or(AmountError::TooLarge)?;
        }
        whole
            .checked_mul(MICRO)
            .and_then(|w| w.checked_add(micros_frac))
            .map(Amount)
            .ok_or(AmountError::TooLarge)
    }

    /// From a TOML/JSON float, through its shortest round-trip decimal text.
    pub fn from_f64(f: f64) -> Result<Amount, AmountError> {
        if !f.is_finite() {
            return Err(AmountError::NotFinite);
        }
        if f == 0.0 {
            return Ok(Amount::ZERO); // also -0.0
        }
        if f < 0.0 {
            return Err(AmountError::Negative);
        }
        // `{}` for f64 is the shortest text that parses back to the same
        // value and never uses an exponent.
        Amount::parse(&format!("{}", f))
    }

    pub fn checked_add(self, other: Amount) -> Option<Amount> {
        self.0.checked_add(other.0).map(Amount)
    }

    pub fn saturating_sub(self, other: Amount) -> Amount {
        Amount(self.0.saturating_sub(other.0))
    }
}

/// Canonical decimal text: no trailing zeros, no trailing dot (`0.01`, `5`,
/// `12.5`). This is the string written to a receipt's `cost` field.
impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (whole, frac) = (self.0 / MICRO, self.0 % MICRO);
        if frac == 0 {
            write!(f, "{}", whole)
        } else {
            let text = format!("{}.{:06}", whole, frac);
            f.write_str(text.trim_end_matches('0'))
        }
    }
}

struct AmountVisitor;

impl<'de> Visitor<'de> for AmountVisitor {
    type Value = Amount;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a non-negative amount with at most 6 decimal places (number or decimal string)")
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Amount, E> {
        Amount::parse(&v.to_string()).map_err(|e| E::custom(e))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Amount, E> {
        if v < 0 {
            return Err(E::custom(AmountError::Negative));
        }
        self.visit_u64(v as u64)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Amount, E> {
        Amount::from_f64(v).map_err(|e| E::custom(e))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Amount, E> {
        Amount::parse(v).map_err(|e| E::custom(e))
    }
}

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Amount, D::Error> {
        d.deserialize_any(AmountVisitor)
    }
}

/// What happens when a call would take a tool past its daily budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnExhaust {
    /// Refuse the call (`deny_budget`). The default: a budget that only
    /// warns is a monitor, so it must be asked for.
    #[default]
    Block,
    /// Let the call through, audit a `budget_warn`, keep counting.
    Warn,
}

impl OnExhaust {
    pub fn parse(s: &str) -> Option<OnExhaust> {
        match s {
            "block" => Some(OnExhaust::Block),
            "warn" => Some(OnExhaust::Warn),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            OnExhaust::Block => "block",
            OnExhaust::Warn => "warn",
        }
    }
}

/// What one governed tool costs and how much of it may be spent per UTC day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CostRule {
    pub cost_per_call: Amount,
    /// `None`: spend is recorded and receipted but never limited.
    pub daily_budget: Option<Amount>,
    pub on_exhaust: OnExhaust,
}

/// One `[tool_scopes]` entry: the string form (a scope) or the table form
/// (scope plus cost metadata).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ToolSpec {
    /// The scope a call needs. `None` (table form without `required_scope`)
    /// means the proxy's default `scope`.
    pub required_scope: Option<String>,
    pub cost_per_call: Option<Amount>,
    pub daily_budget: Option<Amount>,
    pub on_budget_exhaust: Option<OnExhaust>,
}

impl ToolSpec {
    /// The string form.
    pub fn scope(scope: impl Into<String>) -> ToolSpec {
        ToolSpec { required_scope: Some(scope.into()), ..ToolSpec::default() }
    }

    /// The cost rule, when this entry carries a cost.
    pub fn cost_rule(&self) -> Option<CostRule> {
        self.cost_per_call.map(|cost_per_call| CostRule {
            cost_per_call,
            daily_budget: self.daily_budget,
            on_exhaust: self.on_budget_exhaust.unwrap_or_default(),
        })
    }
}

const SPEC_FIELDS: &[&str] = &["required_scope", "cost_per_call", "daily_budget", "on_budget_exhaust"];

struct ToolSpecVisitor;

impl<'de> Visitor<'de> for ToolSpecVisitor {
    type Value = ToolSpec;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(
            "a scope string, or a table with required_scope, cost_per_call, daily_budget, on_budget_exhaust",
        )
    }

    /// String form. Unchanged from before the table form existed.
    fn visit_str<E: de::Error>(self, v: &str) -> Result<ToolSpec, E> {
        Ok(ToolSpec::scope(v))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ToolSpec, A::Error> {
        let mut spec = ToolSpec::default();
        let (mut saw_scope, mut saw_cost, mut saw_budget, mut saw_exhaust) = (false, false, false, false);
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "required_scope" => {
                    if std::mem::replace(&mut saw_scope, true) {
                        return Err(de::Error::duplicate_field("required_scope"));
                    }
                    let s: String = map.next_value()?;
                    if s.is_empty() {
                        return Err(de::Error::custom("required_scope must not be empty"));
                    }
                    spec.required_scope = Some(s);
                }
                "cost_per_call" => {
                    if std::mem::replace(&mut saw_cost, true) {
                        return Err(de::Error::duplicate_field("cost_per_call"));
                    }
                    spec.cost_per_call = Some(
                        map.next_value::<Amount>()
                            .map_err(|e| de::Error::custom(format!("cost_per_call: {}", e)))?,
                    );
                }
                "daily_budget" => {
                    if std::mem::replace(&mut saw_budget, true) {
                        return Err(de::Error::duplicate_field("daily_budget"));
                    }
                    spec.daily_budget = Some(
                        map.next_value::<Amount>()
                            .map_err(|e| de::Error::custom(format!("daily_budget: {}", e)))?,
                    );
                }
                "on_budget_exhaust" => {
                    if std::mem::replace(&mut saw_exhaust, true) {
                        return Err(de::Error::duplicate_field("on_budget_exhaust"));
                    }
                    let s: String = map.next_value()?;
                    spec.on_budget_exhaust = Some(OnExhaust::parse(&s).ok_or_else(|| {
                        de::Error::custom(format!("on_budget_exhaust must be \"block\" or \"warn\", got {:?}", s))
                    })?);
                }
                other => return Err(de::Error::unknown_field(other, SPEC_FIELDS)),
            }
        }
        if !(saw_scope || saw_cost || saw_budget || saw_exhaust) {
            return Err(de::Error::custom(
                "empty table: set required_scope and/or cost_per_call (or use the string form)",
            ));
        }
        if spec.daily_budget.is_some() && spec.cost_per_call.map_or(true, Amount::is_zero) {
            return Err(de::Error::custom(
                "daily_budget needs a cost_per_call greater than zero (there is nothing to count otherwise)",
            ));
        }
        if spec.on_budget_exhaust.is_some() && spec.daily_budget.is_none() {
            return Err(de::Error::custom(
                "on_budget_exhaust has no effect without a daily_budget; set one or remove it",
            ));
        }
        Ok(spec)
    }
}

impl<'de> Deserialize<'de> for ToolSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<ToolSpec, D::Error> {
        d.deserialize_any(ToolSpecVisitor)
    }
}

/// UTC day label (`2026-11-20`) of the day containing `now_secs`.
pub fn day_label(now_secs: u64) -> String {
    rfc3339_utc((now_secs / DAY_SECS * DAY_SECS) as f64)[..10].to_string()
}

/// Seconds from `now_secs` to the next UTC midnight, never less than 1.
pub fn secs_until_next_day(now_secs: u64) -> u64 {
    (DAY_SECS - now_secs % DAY_SECS).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn amt(s: &str) -> Amount {
        Amount::parse(s).unwrap_or_else(|e| panic!("{:?}: {}", s, e))
    }

    #[test]
    fn decimals_parse_exactly() {
        assert_eq!(amt("0").micros(), 0);
        assert_eq!(amt("0.01").micros(), 10_000);
        assert_eq!(amt("5").micros(), 5_000_000);
        assert_eq!(amt("5.00").micros(), 5_000_000);
        assert_eq!(amt("0.000001").micros(), 1);
        assert_eq!(amt("0.1").micros(), 100_000);
        assert_eq!(amt("123456789.123456").micros(), 123_456_789_123_456);
        assert_eq!(amt("007.50").micros(), 7_500_000);
        // Extra digits are fine only when they are zeros: nothing is rounded.
        assert_eq!(amt("0.0100000000").micros(), 10_000);
        // The largest amount: u64::MAX micro-units.
        assert_eq!(amt("18446744073709.551615").micros(), u64::MAX);
    }

    #[test]
    fn anything_inexact_or_odd_is_refused() {
        let cases: &[(&str, AmountError)] = &[
            ("", AmountError::Syntax),
            (".", AmountError::Syntax),
            (".5", AmountError::Syntax),
            ("5.", AmountError::Syntax),
            (" 5", AmountError::Syntax),
            ("5 ", AmountError::Syntax),
            ("+5", AmountError::Syntax),
            ("1e3", AmountError::Syntax),
            ("1E-2", AmountError::Syntax),
            ("0x10", AmountError::Syntax),
            ("1,5", AmountError::Syntax),
            ("1_000", AmountError::Syntax),
            ("1.2.3", AmountError::Syntax),
            ("NaN", AmountError::Syntax),
            ("inf", AmountError::Syntax),
            ("\u{0663}", AmountError::Syntax), // an Arabic-Indic digit is not an ASCII digit
            ("-1", AmountError::Negative),
            ("-0.5", AmountError::Negative),
            ("0.0000001", AmountError::TooPrecise),
            ("1.1234567", AmountError::TooPrecise),
            ("0.30000000000000004", AmountError::TooPrecise),
            ("18446744073709.551616", AmountError::TooLarge),
            ("99999999999999999999", AmountError::TooLarge),
        ];
        for (text, want) in cases {
            assert_eq!(Amount::parse(text), Err(*want), "{:?}", text);
        }
    }

    #[test]
    fn amounts_print_canonically_and_round_trip() {
        for (micros, text) in [
            (0, "0"),
            (1, "0.000001"),
            (10_000, "0.01"),
            (100_000, "0.1"),
            (1_000_000, "1"),
            (12_500_000, "12.5"),
            (5_000_000, "5"),
            (4_930_000, "4.93"),
            (u64::MAX, "18446744073709.551615"),
        ] {
            assert_eq!(Amount::from_micros(micros).to_string(), text);
            assert_eq!(amt(text).micros(), micros);
        }
        // Every value round-trips through its text.
        let mut x = 1u64;
        for _ in 0..2000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = Amount::from_micros(x >> (x % 40));
            assert_eq!(Amount::parse(&a.to_string()), Ok(a));
        }
    }

    #[test]
    fn floats_are_read_through_their_decimal_text() {
        assert_eq!(Amount::from_f64(0.01), Ok(amt("0.01")));
        assert_eq!(Amount::from_f64(5.0), Ok(amt("5")));
        assert_eq!(Amount::from_f64(0.07), Ok(amt("0.07")));
        assert_eq!(Amount::from_f64(5e-6), Ok(amt("0.000005")));
        assert_eq!(Amount::from_f64(1e13), Ok(amt("10000000000000")));
        // Micro-units are a u64: about 1.8e13 whole units is the ceiling. Above it, refuse.
        assert_eq!(Amount::parse("1000000000000000"), Err(AmountError::TooLarge));
        assert_eq!(Amount::from_f64(-0.0), Ok(Amount::ZERO));
        assert_eq!(Amount::from_f64(0.0), Ok(Amount::ZERO));
        assert_eq!(Amount::from_f64(-0.01), Err(AmountError::Negative));
        assert_eq!(Amount::from_f64(f64::NAN), Err(AmountError::NotFinite));
        assert_eq!(Amount::from_f64(f64::INFINITY), Err(AmountError::NotFinite));
        assert_eq!(Amount::from_f64(f64::NEG_INFINITY), Err(AmountError::NotFinite));
        // 0.1 + 0.2 is not 0.3 in floating point; it is not an amount either.
        assert_eq!(Amount::from_f64(0.1 + 0.2), Err(AmountError::TooPrecise));
        assert_eq!(Amount::from_f64(1e-7), Err(AmountError::TooPrecise));
        assert_eq!(Amount::from_f64(1e20), Err(AmountError::TooLarge));
        assert_eq!(Amount::from_f64(1e300), Err(AmountError::TooLarge));
    }

    /// The claim in the module docs: a literal of up to 15 significant digits
    /// survives the f64 detour unchanged. Checked for every cent up to 1000.00
    /// and a spread of 6-decimal values.
    #[test]
    fn float_literals_with_few_digits_are_read_back_exactly() {
        for cents in 0..100_000u64 {
            let text = format!("{}.{:02}", cents / 100, cents % 100);
            let f: f64 = text.parse().unwrap();
            assert_eq!(Amount::from_f64(f), Ok(amt(&text)), "{}", text);
        }
        for n in (0..5_000_000u64).step_by(7919) {
            let text = format!("{}.{:06}", n / 1_000_000 + 12345, n % 1_000_000);
            let f: f64 = text.parse().unwrap();
            assert_eq!(Amount::from_f64(f), Ok(amt(&text)), "{}", text);
        }
    }

    #[test]
    fn arithmetic_is_checked() {
        let max = Amount::from_micros(u64::MAX);
        assert_eq!(max.checked_add(Amount::from_micros(1)), None);
        assert_eq!(amt("0.01").checked_add(amt("0.02")), Some(amt("0.03")));
        assert_eq!(amt("0.01").saturating_sub(amt("0.02")), Amount::ZERO);
        // Ten cents, a hundred times over, with no float to drift.
        let mut total = Amount::ZERO;
        for _ in 0..100 {
            total = total.checked_add(amt("0.1")).unwrap();
        }
        assert_eq!(total, amt("10"));
    }

    fn toml_specs(text: &str) -> Result<HashMap<String, ToolSpec>, String> {
        #[derive(serde::Deserialize)]
        struct Cfg {
            #[serde(default)]
            tool_scopes: HashMap<String, ToolSpec>,
        }
        toml::from_str::<Cfg>(text).map(|c| c.tool_scopes).map_err(|e| e.to_string())
    }

    #[test]
    fn the_string_form_is_unchanged() {
        let specs = toml_specs("[tool_scopes]\necho = \"mcp:tools:invoke\"\nadmin = \"mcp:admin\"\n").unwrap();
        assert_eq!(specs["echo"], ToolSpec::scope("mcp:tools:invoke"));
        assert_eq!(specs["admin"].required_scope.as_deref(), Some("mcp:admin"));
        assert_eq!(specs["admin"].cost_rule(), None);
        // As before, the string form takes whatever string it is given.
        assert_eq!(toml_specs("[tool_scopes]\nx = \"\"\n").unwrap()["x"], ToolSpec::scope(""));
    }

    #[test]
    fn the_table_form_carries_cost_metadata() {
        let specs = toml_specs(
            "[tool_scopes]\necho = \"mcp:tools:invoke\"\n\
             [tool_scopes.search]\nrequired_scope = \"mcp:tools:search\"\ncost_per_call = 0.01\ndaily_budget = 5.00\non_budget_exhaust = \"block\"\n\
             [tool_scopes.fetch]\ncost_per_call = \"0.25\"\ndaily_budget = 3\non_budget_exhaust = \"warn\"\n\
             [tool_scopes.meter]\nrequired_scope = \"mcp:meter\"\ncost_per_call = 2\n",
        )
        .unwrap();
        let s = &specs["search"];
        assert_eq!(s.required_scope.as_deref(), Some("mcp:tools:search"));
        assert_eq!(
            s.cost_rule(),
            Some(CostRule {
                cost_per_call: amt("0.01"),
                daily_budget: Some(amt("5")),
                on_exhaust: OnExhaust::Block
            })
        );
        // No scope: the proxy's default applies. Strings and integers work as amounts too.
        let f = &specs["fetch"];
        assert_eq!(f.required_scope, None);
        assert_eq!(f.cost_rule().unwrap().cost_per_call, amt("0.25"));
        assert_eq!(f.cost_rule().unwrap().daily_budget, Some(amt("3")));
        assert_eq!(f.cost_rule().unwrap().on_exhaust, OnExhaust::Warn);
        // Cost without a budget: spend is recorded, never limited.
        let m = specs["meter"].cost_rule().unwrap();
        assert_eq!((m.cost_per_call, m.daily_budget), (amt("2"), None));
        // A scope-only table has no cost rule.
        assert_eq!(toml_specs("[tool_scopes.x]\nrequired_scope = \"s\"\n").unwrap()["x"].cost_rule(), None);
    }

    #[test]
    fn the_default_on_exhaustion_is_block() {
        let s = toml_specs("[tool_scopes.t]\ncost_per_call = 1\ndaily_budget = 2\n").unwrap();
        assert_eq!(s["t"].cost_rule().unwrap().on_exhaust, OnExhaust::Block);
    }

    #[test]
    fn invalid_entries_are_errors_with_a_reason() {
        let cases: &[(&str, &str)] = &[
            ("[tool_scopes.t]\nrequired_scope = \"s\"\ncost_per_call = -1\n", "must not be negative"),
            ("[tool_scopes.t]\ncost_per_call = \"abc\"\n", "not a decimal amount"),
            ("[tool_scopes.t]\ncost_per_call = 0.0000001\n", "more than 6 decimal places"),
            ("[tool_scopes.t]\ncost_per_call = nan\n", "finite"),
            ("[tool_scopes.t]\ncost_per_call = inf\n", "finite"),
            ("[tool_scopes.t]\ncost_per_call = true\n", "amount"),
            ("[tool_scopes.t]\ncost_per_call = 1\ndaily_budget = -5\n", "must not be negative"),
            ("[tool_scopes.t]\ncost_per_call = 1\ndaily_budget = 1e300\n", "too large"),
            // A budget with nothing to count it by.
            ("[tool_scopes.t]\ndaily_budget = 5\n", "needs a cost_per_call"),
            ("[tool_scopes.t]\ncost_per_call = 0\ndaily_budget = 5\n", "greater than zero"),
            ("[tool_scopes.t]\ncost_per_call = 1\ndaily_budget = 5\non_budget_exhaust = \"throttle\"\n", "\"block\" or \"warn\""),
            ("[tool_scopes.t]\ncost_per_call = 1\ndaily_budget = 5\non_budget_exhaust = \"Block\"\n", "\"block\" or \"warn\""),
            ("[tool_scopes.t]\ncost_per_call = 1\non_budget_exhaust = \"block\"\n", "without a daily_budget"),
            ("[tool_scopes.t]\nrequired_scope = \"\"\n", "must not be empty"),
            ("[tool_scopes.t]\nrequired_scope = 7\n", "string"),
            ("[tool_scopes.t]\nrequired_scop = \"s\"\n", "unknown field `required_scop`"),
            ("[tool_scopes.t]\nrequired_scope = \"s\"\nbudget = 5\n", "unknown field `budget`"),
            ("[tool_scopes.t]\n", "empty table"),
            ("[tool_scopes]\nt = 7\n", "scope string"),
            ("[tool_scopes]\nt = true\n", "scope string"),
        ];
        for (text, want) in cases {
            let err = toml_specs(text).expect_err(text);
            assert!(err.contains(want), "{:?} -> {}", text, err);
        }
    }

    /// The profile requires the JSON equivalent to be accepted.
    #[test]
    fn the_json_equivalent_is_accepted() {
        let specs: HashMap<String, ToolSpec> = serde_json::from_str(
            r#"{"echo":"mcp:tools:invoke",
                "search":{"required_scope":"mcp:tools:search","cost_per_call":0.01,"daily_budget":5.00,"on_budget_exhaust":"warn"},
                "fetch":{"cost_per_call":"0.25","daily_budget":3}}"#,
        )
        .unwrap();
        assert_eq!(specs["echo"], ToolSpec::scope("mcp:tools:invoke"));
        let r = specs["search"].cost_rule().unwrap();
        assert_eq!((r.cost_per_call, r.daily_budget, r.on_exhaust), (amt("0.01"), Some(amt("5")), OnExhaust::Warn));
        assert_eq!(specs["fetch"].cost_rule().unwrap().cost_per_call, amt("0.25"));
        for bad in [
            r#"{"t":{"cost_per_call":-1}}"#,
            r#"{"t":{"daily_budget":5}}"#,
            r#"{"t":{"cost_per_call":1,"daily_budget":1,"on_budget_exhaust":"x"}}"#,
            r#"{"t":{"required_scope":"s","extra":1}}"#,
            r#"{"t":{"cost_per_call":1,"cost_per_call":2}}"#,
            r#"{"t":[]}"#,
            r#"{"t":null}"#,
        ] {
            assert!(serde_json::from_str::<HashMap<String, ToolSpec>>(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn the_utc_day_helpers() {
        // 2026-11-20 00:00:00 UTC.
        let midnight = 1_795_132_800u64;
        assert_eq!(day_label(midnight), "2026-11-20");
        assert_eq!(day_label(midnight + 86_399), "2026-11-20");
        assert_eq!(day_label(midnight + 86_400), "2026-11-21");
        assert_eq!(day_label(midnight - 1), "2026-11-19");
        assert_eq!(secs_until_next_day(midnight), 86_400);
        assert_eq!(secs_until_next_day(midnight + 86_399), 1);
        assert_eq!(secs_until_next_day(midnight + 3_600), 82_800);
        assert_eq!(day_label(0), "1970-01-01");
    }
}
