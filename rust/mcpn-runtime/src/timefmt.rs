//! Time formatting for audit records.
//!
//! Kept separate from `audit.rs` so that module stays within the
//! 300-line rule (Carlos, 2026-11-14) after the Step 1 extraction.

/// Format a Unix epoch timestamp (seconds, fractional ok) as RFC 3339
/// UTC with millisecond precision, e.g. `2023-11-14T22:13:20.500Z`.
/// Non-finite or pre-epoch values clamp to the epoch.
pub fn rfc3339_utc(epoch_secs: f64) -> String {
    let clamped = if epoch_secs.is_finite() && epoch_secs > 0.0 {
        epoch_secs
    } else {
        0.0
    };
    let total_ms = (clamped * 1000.0) as u64;
    let days = (total_ms / 86_400_000) as i64;
    let rem_ms = total_ms % 86_400_000;
    let (hh, mm, ss, ms) = (
        rem_ms / 3_600_000,
        (rem_ms / 60_000) % 60,
        (rem_ms / 1_000) % 60,
        rem_ms % 1_000,
    );
    // Civil-from-days algorithm (Howard Hinnant, public domain).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, m, d, hh, mm, ss, ms
    )
}

#[cfg(test)]
mod tests {
    use super::rfc3339_utc;

    #[test]
    fn known_instants() {
        assert_eq!(rfc3339_utc(0.0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_utc(1_700_000_000.0), "2023-11-14T22:13:20.000Z");
        assert_eq!(rfc3339_utc(1_709_164_800.0), "2024-02-29T00:00:00.000Z");
        assert_eq!(rfc3339_utc(1_700_000_000.5), "2023-11-14T22:13:20.500Z");
        assert_eq!(rfc3339_utc(-5.0), "1970-01-01T00:00:00.000Z");
    }
}
