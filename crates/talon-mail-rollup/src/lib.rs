//! Pass/fail rollups over the report rows, as foldable accumulators with an
//! exact inverse.
//!
//! One [`PassFail`] accumulates the messages that passed and failed for one
//! `(domain, source, disposition)` cell in one window. It is a monoid: [`push`]
//! folds one row, [`merge`] combines two cells, [`unmerge`] removes exactly what
//! was merged in. The statistics view is `statfold`'s: `Moments` over the
//! per-row pass indicator, and a Wilson interval on the message-weighted rate
//! (`statfold::infer::wilson`). Retracting a row or removing a duplicate is
//! `unmerge`, so no window is ever recomputed from the full row set.
//!
//! [`push`]: PassFail::push

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use statfold::infer::Interval;
use statfold::Moments;
use talon_mail_store::ReportRow;

/// A stated window, in days.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Window {
    /// One day.
    Day,
    /// Seven days.
    SevenDays,
    /// Thirty days.
    ThirtyDays,
}

impl Window {
    /// Every window the rollup keeps.
    pub const ALL: [Window; 3] = [Window::Day, Window::SevenDays, Window::ThirtyDays];

    /// The window's length in days.
    #[must_use]
    pub fn days(self) -> u32 {
        match self {
            Window::Day => 1,
            Window::SevenDays => 7,
            Window::ThirtyDays => 30,
        }
    }

    /// The window's length in seconds.
    #[must_use]
    pub fn seconds(self) -> i64 {
        i64::from(self.days()) * 86_400
    }

    /// The stable name used in JSON and the API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Window::Day => "1d",
            Window::SevenDays => "7d",
            Window::ThirtyDays => "30d",
        }
    }

    /// Parse `1d`, `7d` or `30d`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Window> {
        Window::ALL.into_iter().find(|w| w.as_str() == name)
    }
}

/// The messages that passed and failed in one cell, plus the row-level moments.
///
/// The counts are message-weighted (`ReportRow::count`), so the rate the gate
/// reads is the share of messages, not of rows. The `Moments` are statfold's
/// and see one observation per row, so the interval machinery gets a real
/// per-row sample; `unmerge` restores both.
#[derive(Clone, Debug)]
pub struct PassFail {
    passes: u64,
    fails: u64,
    rows: Moments,
}

impl Default for PassFail {
    fn default() -> Self {
        PassFail::new()
    }
}

impl PassFail {
    /// An empty cell.
    #[must_use]
    pub fn new() -> Self {
        PassFail {
            passes: 0,
            fails: 0,
            rows: Moments::new(),
        }
    }

    /// Fold one row: `count` messages, passing or failing.
    pub fn push(&mut self, passed: bool, count: u64) {
        if passed {
            self.passes += count;
        } else {
            self.fails += count;
        }
        self.rows.push(if passed { 1.0 } else { 0.0 });
    }

    /// Combine another cell in.
    pub fn merge(&mut self, other: &PassFail) {
        self.passes += other.passes;
        self.fails += other.fails;
        self.rows.merge(&other.rows);
    }

    /// Remove exactly what `other` contributed. False when it cannot be removed
    /// (more messages or rows than this cell holds).
    pub fn unmerge(&mut self, other: &PassFail) -> bool {
        if other.passes > self.passes || other.fails > self.fails {
            return false;
        }
        let Some(rows) = self.rows.unmerge(&other.rows) else {
            return false;
        };
        self.passes -= other.passes;
        self.fails -= other.fails;
        self.rows = rows;
        true
    }

    /// Messages that passed.
    #[must_use]
    pub fn passes(&self) -> u64 {
        self.passes
    }

    /// Messages that failed.
    #[must_use]
    pub fn fails(&self) -> u64 {
        self.fails
    }

    /// Messages seen.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.passes + self.fails
    }

    /// Rows folded in.
    #[must_use]
    pub fn rows(&self) -> u64 {
        self.rows.n()
    }

    /// The message-weighted pass rate, or `None` for an empty cell.
    #[must_use]
    pub fn pass_rate(&self) -> Option<f64> {
        let total = self.total();
        (total > 0).then(|| self.passes as f64 / total as f64)
    }

    /// The 95% Wilson interval on the weighted counts.
    #[must_use]
    pub fn interval(&self) -> Option<Interval> {
        statfold::infer::wilson(self.passes, self.total(), 0.95)
    }
}

/// The key of one cell.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CellKey {
    /// The domain.
    pub domain: String,
    /// The sender source (IP or host).
    pub source: String,
    /// The disposition.
    pub disposition: String,
    /// The window.
    pub window: Window,
}

/// What one row contributed, so it can be removed by id.
///
/// The windows are recorded at fold time: a row two days old is in the 7 and
/// 30 day windows only, and retracting it must not touch the 1 day one.
#[derive(Clone, Debug)]
struct Contribution {
    domain: String,
    source: String,
    disposition: String,
    windows: Vec<Window>,
    passed: bool,
    count: u64,
}

/// The rollup: cells by key, and each row's contribution by row id.
#[derive(Clone, Debug, Default)]
pub struct Rollup {
    cells: BTreeMap<CellKey, PassFail>,
    contributions: BTreeMap<String, Contribution>,
}

impl Rollup {
    /// An empty rollup.
    #[must_use]
    pub fn new() -> Self {
        Rollup::default()
    }

    /// A rollup over `rows`, read at `now`.
    #[must_use]
    pub fn from_rows(rows: &[ReportRow], now: i64) -> Self {
        let mut rollup = Rollup::new();
        for row in rows {
            rollup.add(row, now);
        }
        rollup
    }

    /// Fold one row into every window it falls in at `now`. A row already
    /// folded is a no-op, so replaying the same report twice counts once.
    pub fn add(&mut self, row: &ReportRow, now: i64) -> bool {
        if self.contributions.contains_key(&row.id) {
            return false;
        }
        let passed = row.spf_result == "pass" || row.dkim_result == "pass";
        let mut windows = Vec::new();
        for window in Window::ALL {
            if in_window(row.meta.observed_at, now, window) {
                windows.push(window);
                self.cells
                    .entry(CellKey {
                        domain: row.header_from.clone(),
                        source: row.source_ip.clone(),
                        disposition: row.disposition.clone(),
                        window,
                    })
                    .or_default()
                    .push(passed, row.count);
            }
        }
        self.contributions.insert(
            row.id.clone(),
            Contribution {
                domain: row.header_from.clone(),
                source: row.source_ip.clone(),
                disposition: row.disposition.clone(),
                windows,
                passed,
                count: row.count,
            },
        );
        true
    }

    /// Remove a row's contribution from every window, by its id. This is the
    /// inverse path: a retracted row or a removed duplicate is unmerged, never
    /// recomputed. False when the row was not folded in.
    pub fn retract(&mut self, row_id: &str) -> bool {
        let Some(contribution) = self.contributions.remove(row_id) else {
            return false;
        };
        for window in contribution.windows {
            let key = CellKey {
                domain: contribution.domain.clone(),
                source: contribution.source.clone(),
                disposition: contribution.disposition.clone(),
                window,
            };
            if let Some(cell) = self.cells.get_mut(&key) {
                let mut part = PassFail::new();
                part.push(contribution.passed, contribution.count);
                cell.unmerge(&part);
                if cell.total() == 0 && cell.rows() == 0 {
                    self.cells.remove(&key);
                }
            }
        }
        true
    }

    /// One cell, if it has rows.
    #[must_use]
    pub fn cell(
        &self,
        domain: &str,
        source: &str,
        disposition: &str,
        window: Window,
    ) -> Option<&PassFail> {
        self.cells.get(&CellKey {
            domain: domain.into(),
            source: source.into(),
            disposition: disposition.into(),
            window,
        })
    }

    /// Every cell in a window, ordered.
    #[must_use]
    pub fn cells(&self, window: Window) -> Vec<(&CellKey, &PassFail)> {
        self.cells
            .iter()
            .filter(|(key, _)| key.window == window)
            .collect()
    }

    /// The domain's whole pass rate in a window: every source and disposition
    /// merged. This is the number the enforcement gate reads.
    #[must_use]
    pub fn domain_pass_rate(&self, domain: &str, window: Window) -> Option<GateReading> {
        let mut merged = PassFail::new();
        for (key, cell) in &self.cells {
            if key.window == window && key.domain == domain {
                merged.merge(cell);
            }
        }
        merged.pass_rate().map(|pass_rate| GateReading {
            domain: domain.to_string(),
            window,
            passes: merged.passes(),
            fails: merged.fails(),
            pass_rate,
            interval: merged.interval(),
        })
    }
}

/// The gate's reading for one domain and window.
#[derive(Clone, Debug)]
pub struct GateReading {
    /// The domain.
    pub domain: String,
    /// The window.
    pub window: Window,
    /// Messages that passed.
    pub passes: u64,
    /// Messages that failed.
    pub fails: u64,
    /// The weighted pass rate.
    pub pass_rate: f64,
    /// The 95% Wilson interval, when statfold could compute it.
    pub interval: Option<Interval>,
}

impl GateReading {
    /// Messages seen.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.passes + self.fails
    }

    /// Does the reading clear `floor`?
    #[must_use]
    pub fn clears(&self, floor: f64) -> bool {
        self.pass_rate >= floor
    }
}

fn in_window(at: i64, now: i64, window: Window) -> bool {
    let age = now - at;
    (0..window.seconds()).contains(&age)
}

#[cfg(test)]
mod tests {
    use super::*;
    use talon_mail_store::{ReportRow, RowMeta};

    fn row(
        id: &str,
        source: &str,
        disposition: &str,
        spf: &str,
        dkim: &str,
        count: u64,
        at: i64,
    ) -> ReportRow {
        ReportRow {
            id: id.into(),
            meta: RowMeta::new("acme", at, "report-mailbox"),
            report_id: "r1".into(),
            source_ip: source.into(),
            source_host: None,
            count,
            spf_result: spf.into(),
            dkim_result: dkim.into(),
            disposition: disposition.into(),
            header_from: "example.com".into(),
            envelope_from: Some("example.com".into()),
            dkim_domain: Some("example.com".into()),
            selector: Some("s1".into()),
        }
    }

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn windows_round_trip() {
        for window in Window::ALL {
            assert_eq!(Window::parse(window.as_str()), Some(window));
        }
        assert_eq!(Window::parse("2d"), None);
    }

    #[test]
    fn pass_and_fail_are_weighted_by_message_count() {
        let mut cell = PassFail::new();
        cell.push(true, 3);
        cell.push(false, 1);
        assert_eq!(cell.passes(), 3);
        assert_eq!(cell.fails(), 1);
        assert_eq!(cell.total(), 4);
        assert_eq!(cell.pass_rate(), Some(0.75));
        assert_eq!(cell.rows(), 2);
    }

    #[test]
    fn a_retraction_restores_the_previous_value_exactly() {
        let mut rollup = Rollup::new();
        rollup.add(
            &row("a", "192.0.2.1", "none", "pass", "pass", 5, NOW - 10),
            NOW,
        );
        rollup.add(
            &row("b", "192.0.2.1", "none", "fail", "fail", 2, NOW - 10),
            NOW,
        );
        let before: Vec<(u64, u64, u64)> = Window::ALL
            .iter()
            .map(|w| {
                let c = rollup.cell("example.com", "192.0.2.1", "none", *w).unwrap();
                (c.passes(), c.fails(), c.rows())
            })
            .collect();
        assert!(rollup.add(
            &row("c", "192.0.2.1", "none", "pass", "fail", 7, NOW - 10),
            NOW
        ));
        assert!(rollup.retract("c"));
        let after: Vec<(u64, u64, u64)> = Window::ALL
            .iter()
            .map(|w| {
                let c = rollup.cell("example.com", "192.0.2.1", "none", *w).unwrap();
                (c.passes(), c.fails(), c.rows())
            })
            .collect();
        assert_eq!(before, after);
        assert!(!rollup.retract("c"), "a row is retracted once");
    }

    #[test]
    fn a_duplicate_is_folded_once_and_removed_by_its_id() {
        let mut rollup = Rollup::new();
        let first = row("r1", "192.0.2.1", "none", "pass", "pass", 4, NOW - 10);
        let duplicate = row("r1-copy", "192.0.2.1", "none", "pass", "pass", 4, NOW - 10);
        assert!(rollup.add(&first, NOW));
        assert!(
            !rollup.add(&first, NOW),
            "the same row id is one contribution"
        );
        assert!(rollup.add(&duplicate, NOW));
        let cell = rollup
            .cell("example.com", "192.0.2.1", "none", Window::ThirtyDays)
            .unwrap();
        assert_eq!(cell.passes(), 8);
        assert!(rollup.retract("r1-copy"));
        let cell = rollup
            .cell("example.com", "192.0.2.1", "none", Window::ThirtyDays)
            .unwrap();
        assert_eq!(cell.passes(), 4);
        assert_eq!(cell.rows(), 1);
    }

    #[test]
    fn a_row_outside_a_window_is_not_in_it() {
        let mut rollup = Rollup::new();
        rollup.add(
            &row("old", "192.0.2.1", "none", "pass", "pass", 1, NOW - 86_400),
            NOW,
        );
        assert!(rollup
            .cell("example.com", "192.0.2.1", "none", Window::Day)
            .is_none());
        assert!(rollup
            .cell("example.com", "192.0.2.1", "none", Window::SevenDays)
            .is_some());
    }

    #[test]
    fn the_gate_reads_the_domain_rate_with_its_interval() {
        let rows = vec![
            row("a", "192.0.2.1", "none", "pass", "pass", 95, NOW - 10),
            row("b", "192.0.2.2", "reject", "fail", "fail", 5, NOW - 10),
        ];
        let rollup = Rollup::from_rows(&rows, NOW);
        let reading = rollup
            .domain_pass_rate("example.com", Window::ThirtyDays)
            .unwrap();
        assert_eq!(reading.window, Window::ThirtyDays);
        assert_eq!(reading.total(), 100);
        assert_eq!(reading.pass_rate, 0.95);
        assert!(reading.clears(0.95));
        assert!(!reading.clears(0.96));
        assert!(reading.interval.is_some());
        assert!(rollup
            .domain_pass_rate("absent.example", Window::ThirtyDays)
            .is_none());
    }

    #[test]
    fn a_retraction_does_not_touch_a_window_the_row_was_never_in() {
        let mut rollup = Rollup::new();
        // Two days old: in the 7 and 30 day windows, never in the 1 day one.
        rollup.add(
            &row(
                "old",
                "192.0.2.1",
                "none",
                "fail",
                "fail",
                1,
                NOW - 2 * 86_400,
            ),
            NOW,
        );
        rollup.add(
            &row("recent", "192.0.2.1", "none", "pass", "pass", 5, NOW - 10),
            NOW,
        );
        let day = rollup
            .cell("example.com", "192.0.2.1", "none", Window::Day)
            .unwrap();
        assert_eq!(day.total(), 5, "the old row is not in the one-day window");
        assert!(rollup.retract("old"));
        let day = rollup
            .cell("example.com", "192.0.2.1", "none", Window::Day)
            .unwrap();
        assert_eq!(
            day.total(),
            5,
            "retracting it must not subtract from the one-day window"
        );
        let week = rollup
            .cell("example.com", "192.0.2.1", "none", Window::SevenDays)
            .unwrap();
        assert_eq!(
            week.total(),
            5,
            "it was in the seven-day window and is gone from it"
        );
    }

    #[test]
    fn a_retraction_removes_a_row_from_every_window_it_was_in() {
        let mut rollup = Rollup::new();
        rollup.add(
            &row("a", "192.0.2.1", "none", "pass", "pass", 5, NOW - 10),
            NOW,
        );
        for window in Window::ALL {
            assert_eq!(
                rollup
                    .cell("example.com", "192.0.2.1", "none", window)
                    .unwrap()
                    .total(),
                5
            );
        }
        assert!(rollup.retract("a"));
        for window in Window::ALL {
            assert!(
                rollup
                    .cell("example.com", "192.0.2.1", "none", window)
                    .is_none(),
                "{window:?}"
            );
        }
    }

    #[test]
    fn merge_and_unmerge_are_inverses() {
        let mut a = PassFail::new();
        a.push(true, 2);
        a.push(false, 1);
        let mut b = PassFail::new();
        b.push(false, 3);
        let before = (a.passes(), a.fails(), a.rows());
        let mut merged = a.clone();
        merged.merge(&b);
        assert!(merged.unmerge(&b));
        assert_eq!((merged.passes(), merged.fails(), merged.rows()), before);
        assert!(!merged.unmerge(&b), "the part is gone");
    }
}
