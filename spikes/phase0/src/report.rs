//! Printing: the agenda, the verdict for each check, and JSON output.

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use clashless_core::{Busy, Event, EventStatus, When};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Warn,
    Fail,
    /// The check ran but the data could not settle the question (for
    /// example, no Teams meeting in the window).
    Inconclusive,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Pass => "PASS",
            Outcome::Warn => "WARN",
            Outcome::Fail => "FAIL",
            Outcome::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub check: String,
    pub outcome: Outcome,
    pub summary: String,
    /// Plain-language next steps.
    pub hints: Vec<String>,
    /// Facts worth recording in the Phase 0 notes.
    pub facts: Vec<(String, String)>,
}

impl Verdict {
    pub fn new(check: &str, outcome: Outcome, summary: impl Into<String>) -> Self {
        Self {
            check: check.into(),
            outcome,
            summary: summary.into(),
            hints: vec![],
            facts: vec![],
        }
    }

    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.hints.push(h.into());
        self
    }

    pub fn fact(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.facts.push((k.into(), v.into()));
        self
    }

    pub fn print(&self) {
        println!("\n== {} check: {} ==", self.check, self.outcome.label());
        println!("{}", self.summary);
        for (k, v) in &self.facts {
            println!("  {k}: {v}");
        }
        for h in &self.hints {
            println!("  -> {h}");
        }
    }
}

/// What a check returns: its verdict and the events it saw.
#[derive(Debug, Serialize)]
pub struct CheckResult {
    pub verdict: Verdict,
    pub events: Vec<Event>,
    pub warnings: Vec<String>,
}

fn fmt_time(t: DateTime<Utc>, tz: Tz) -> String {
    t.with_timezone(&tz).format("%H:%M").to_string()
}

/// Print events grouped by local day.
pub fn print_agenda(events: &[Event], tz: Tz, show_cancelled: bool) {
    let mut last_day = None;
    let mut shown = 0;
    for e in events {
        if e.status == EventStatus::Cancelled && !show_cancelled {
            continue;
        }
        let day = match &e.when {
            When::Timed { start, .. } => start.with_timezone(&tz).date_naive(),
            When::AllDay { start, .. } => *start,
        };
        if last_day != Some(day) {
            println!("\n{}", day.format("%a %d %b %Y"));
            last_day = Some(day);
        }
        let time = match &e.when {
            When::Timed { start, end } => {
                format!("{}-{}", fmt_time(*start, tz), fmt_time(*end, tz))
            }
            When::AllDay { start, end } => {
                let days = (*end - *start).num_days();
                if days > 1 {
                    format!("all day ({days}d)")
                } else {
                    "all day".into()
                }
            }
        };
        let mut tags = Vec::new();
        match e.status {
            EventStatus::Cancelled => tags.push("cancelled".to_string()),
            EventStatus::Tentative => tags.push("tentative".to_string()),
            EventStatus::Confirmed => {}
        }
        if e.busy == Busy::Free {
            tags.push("free".into());
        }
        if e.recurring {
            tags.push("repeats".into());
        }
        if let Some(l) = &e.meeting_link {
            tags.push(format!("{} link", l.provider));
        }
        let tags = if tags.is_empty() {
            String::new()
        } else {
            format!("  [{}]", tags.join(", "))
        };
        println!("  {time:<16} {}{tags}  ({})", e.title, e.calendar);
        shown += 1;
    }
    if shown == 0 {
        println!("\n  (no events in this window)");
    }
}

/// Print a check's result in the chosen format.
pub fn emit(result: &CheckResult, tz: Tz, json: bool, show_cancelled: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(result).unwrap_or_default()
        );
        return;
    }
    if !(result.events.is_empty() && result.verdict.outcome == Outcome::Fail) {
        print_agenda(&result.events, tz, show_cancelled);
    }
    if !result.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &result.warnings {
            println!("  - {w}");
        }
    }
    result.verdict.print();
}
