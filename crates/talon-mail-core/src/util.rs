//! Small shared helpers: timestamps, hex and list splitting.

use std::time::{SystemTime, UNIX_EPOCH};

/// The current UTC time as an ISO-8601 string (`2026-12-23T09:46:00Z`).
///
/// The date arithmetic is the days-to-civil algorithm (Howard Hinnant), so no
/// date crate is needed for the evidence timestamps.
pub fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_to_iso(secs)
}

/// Format a unix timestamp as an ISO-8601 UTC string.
pub fn unix_to_iso(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Lowercase hex.
pub fn to_hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Uppercase hex.
pub fn to_hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Split a comma-separated URI list, trimming each entry and dropping empties.
pub fn split_uris(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The first `n` characters of `s`, with an ellipsis when cut.
pub fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_epoch_and_known_date() {
        assert_eq!(unix_to_iso(0), "1970-01-01T00:00:00Z");
        // 2026-12-23T00:00:00Z
        assert_eq!(unix_to_iso(1_797_984_000), "2026-12-23T00:00:00Z");
    }

    #[test]
    fn hex_and_uris() {
        assert_eq!(to_hex_upper(&[0x0a, 0xff]), "0AFF");
        assert_eq!(to_hex_lower(&[0x0a, 0xff]), "0aff");
        assert_eq!(
            split_uris("mailto:a@example.com, https://x.example/r,, "),
            vec!["mailto:a@example.com", "https://x.example/r"]
        );
    }

    #[test]
    fn truncation() {
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("abc", 3), "abc");
    }
}
