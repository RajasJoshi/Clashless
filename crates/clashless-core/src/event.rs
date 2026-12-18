//! The normalized event: one shape for every source.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::Serialize;

/// Where an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Google,
    Microsoft,
    Proton,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Source::Google => "Google",
            Source::Microsoft => "Microsoft",
            Source::Proton => "Proton",
        })
    }
}

/// When an event happens. Timed events are stored in UTC; all-day events keep
/// their calendar dates, because "all day on the 3rd" is not a UTC instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum When {
    Timed {
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    },
    AllDay {
        start: NaiveDate,
        /// Exclusive, as in iCalendar: a one-day event on the 3rd ends on the 4th.
        end: NaiveDate,
    },
}

impl When {
    /// A sort key in UTC. All-day events sort at midnight UTC of their first day.
    pub fn sort_key(&self) -> DateTime<Utc> {
        match self {
            When::Timed { start, .. } => *start,
            When::AllDay { start, .. } => start.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc(),
        }
    }

    pub fn is_all_day(&self) -> bool {
        matches!(self, When::AllDay { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EventStatus {
    Confirmed,
    Tentative,
    Cancelled,
}

/// Whether the event blocks time (opaque) or not (transparent / "free").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Busy {
    Busy,
    Free,
}

/// One event instance (recurring events are expanded into instances).
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub source: Source,
    /// The calendar's display name inside its account.
    pub calendar: String,
    /// iCalendar UID, shared by every instance of a series. Used later for
    /// duplicate matching across accounts.
    pub uid: Option<String>,
    pub title: String,
    pub when: When,
    pub status: EventStatus,
    pub busy: Busy,
    /// Detected Teams, Meet or Zoom link, if any.
    pub meeting_link: Option<crate::MeetingLink>,
    /// True when this instance came from a recurring series.
    pub recurring: bool,
}

/// A time window, start inclusive and end exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

impl Window {
    /// The next `days` days starting at `now`.
    pub fn next_days(now: DateTime<Utc>, days: u32) -> Self {
        Self {
            start: now,
            end: now + Duration::days(i64::from(days)),
        }
    }

    /// True if an event overlaps the window at all (an event already running
    /// at `start` counts).
    pub fn overlaps(&self, when: &When) -> bool {
        match when {
            When::Timed { start, end } => {
                *start < self.end && (*end > self.start || (start == end && *start >= self.start))
            }
            When::AllDay { start, end } => {
                let s = start.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc();
                // Allow a day of slack either side for time zones; all-day
                // events are dates, not instants.
                let e = end.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc();
                s < self.end + Duration::days(1) && e > self.start - Duration::days(1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn window_includes_running_event() {
        let w = Window::next_days(Utc.with_ymd_and_hms(2027, 1, 10, 12, 0, 0).unwrap(), 1);
        let running = When::Timed {
            start: Utc.with_ymd_and_hms(2027, 1, 10, 11, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2027, 1, 10, 13, 0, 0).unwrap(),
        };
        let finished = When::Timed {
            start: Utc.with_ymd_and_hms(2027, 1, 10, 10, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2027, 1, 10, 12, 0, 0).unwrap(),
        };
        assert!(w.overlaps(&running));
        assert!(!w.overlaps(&finished));
    }
}
