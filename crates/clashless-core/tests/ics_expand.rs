//! Recurrence and time zone tests against a Proton-style sample feed.

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use clashless_core::ics::{self, ExpandOptions};
use clashless_core::{Busy, Event, EventStatus, Provider, Source, When, Window};

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, 0).unwrap()
}

fn expand(text: &str, start: DateTime<Utc>, days: u32) -> ics::Expanded {
    let cal = ics::parse(text).expect("sample parses");
    ics::expand(
        &cal,
        &ExpandOptions {
            window: Window::next_days(start, days),
            default_tz: chrono_tz::Asia::Kolkata,
            source: Source::Proton,
            calendar_name: "Proton".into(),
        },
    )
}

fn sample() -> ics::Expanded {
    expand(
        include_str!("fixtures/proton-sample.ics"),
        utc(2027, 1, 11, 0, 0),
        14,
    )
}

fn titled<'a>(events: &'a [Event], title: &str) -> Vec<&'a Event> {
    events.iter().filter(|e| e.title == title).collect()
}

fn start(e: &Event) -> DateTime<Utc> {
    match e.when {
        When::Timed { start, .. } => start,
        When::AllDay { .. } => panic!("expected a timed event"),
    }
}

#[test]
fn feed_metadata() {
    let cal = ics::parse(include_str!("fixtures/proton-sample.ics")).unwrap();
    assert_eq!(cal.name.as_deref(), Some("Personal"));
    assert_eq!(cal.vevents.len(), 11);
    assert_eq!(cal.refresh_hint.as_deref(), Some("PT1H"));
    let info = cal.vevent_info();
    assert_eq!(info[0].created, Some(utc(2026, 12, 20, 10, 0)));
}

#[test]
fn weekly_series_with_exdate_and_overrides() {
    let x = sample();
    let standup = titled(&x.events, "Standup");
    // Mon 11th, Wed 20th (cancelled). Mon 18th is an EXDATE. Wed 13th moved.
    assert_eq!(standup.len(), 2, "{standup:#?}");
    assert_eq!(start(standup[0]), utc(2027, 1, 11, 4, 0)); // 09:30 IST
    assert_eq!(standup[0].status, EventStatus::Confirmed);
    assert_eq!(start(standup[1]), utc(2027, 1, 20, 4, 0));
    assert_eq!(standup[1].status, EventStatus::Cancelled);
    assert!(standup.iter().all(|e| e.recurring));

    let moved = titled(&x.events, "Standup (moved)");
    assert_eq!(moved.len(), 1);
    assert_eq!(start(moved[0]), utc(2027, 1, 13, 5, 30)); // 11:00 IST
    // No instance left at the original time of the moved one.
    assert!(
        !x.events
            .iter()
            .any(|e| e.when.sort_key() == utc(2027, 1, 13, 4, 0))
    );
    assert_eq!(x.stats.cancelled_in_window, 1);
}

#[test]
fn all_day_events() {
    let x = sample();
    let trip = titled(&x.events, "Trip to Pune");
    assert_eq!(trip.len(), 1);
    assert_eq!(
        trip[0].when,
        When::AllDay {
            start: NaiveDate::from_ymd_opt(2027, 1, 15).unwrap(),
            end: NaiveDate::from_ymd_opt(2027, 1, 17).unwrap()
        }
    );
    assert_eq!(trip[0].busy, Busy::Free);

    let bday = titled(&x.events, "Mom's birthday");
    assert_eq!(
        bday.len(),
        1,
        "yearly all-day series gives this year's instance only"
    );
    assert!(
        matches!(bday[0].when, When::AllDay { start, .. } if start == NaiveDate::from_ymd_opt(2027, 1, 20).unwrap())
    );
}

#[test]
fn duration_escapes_and_teams_link() {
    let x = sample();
    let call = titled(&x.events, "Vendor call, quarterly review");
    assert_eq!(call.len(), 1);
    assert_eq!(
        call[0].when,
        When::Timed {
            start: utc(2027, 1, 12, 8, 30),
            end: utc(2027, 1, 12, 9, 15)
        }
    );
    let link = call[0]
        .meeting_link
        .as_ref()
        .expect("Teams link found in folded DESCRIPTION");
    assert_eq!(link.provider, Provider::Teams);
    assert!(link.url.contains("19%3ameeting_XYZ"));
}

#[test]
fn floating_and_windows_zones() {
    let x = sample();
    // Floating 07:00 is read in the default zone (Asia/Kolkata here).
    assert_eq!(start(titled(&x.events, "Gym")[0]), utc(2027, 1, 14, 1, 30));
    assert_eq!(x.stats.floating_times, 2);
    // "India Standard Time" maps to Asia/Kolkata.
    assert_eq!(
        start(titled(&x.events, "Invite from Outlook")[0]),
        utc(2027, 1, 19, 9, 30)
    );
}

#[test]
fn count_limited_series_and_unknown_zone() {
    let x = sample();
    let course = titled(&x.events, "Course");
    assert_eq!(course.len(), 3);
    assert_eq!(start(course[2]), utc(2027, 1, 23, 12, 0));

    assert!(x.stats.unknown_tzids.contains("Mars/Olympus_Mons"));
    assert!(x.warnings.iter().any(|w| w.contains("Mars/Olympus_Mons")));
    assert_eq!(
        titled(&x.events, "Odd zone").len(),
        1,
        "unknown zone still shows the event"
    );
    assert!(titled(&x.events, "Last year").is_empty());
}

#[test]
fn events_are_sorted() {
    let x = sample();
    assert!(
        x.events
            .windows(2)
            .all(|w| w[0].when.sort_key() <= w[1].when.sort_key())
    );
}

#[test]
fn daylight_saving_change_keeps_wall_clock_time() {
    // Europe/Berlin moves to summer time on Sunday 28 March 2027.
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:dst@x\r\nSUMMARY:Weekly sync\r\n\
DTSTART;TZID=Europe/Berlin:20270301T100000\r\nDTEND;TZID=Europe/Berlin:20270301T103000\r\n\
RRULE:FREQ=WEEKLY;UNTIL=20270412\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let x = expand(text, utc(2027, 3, 20, 0, 0), 30);
    let starts: Vec<_> = x.events.iter().map(start).collect();
    assert_eq!(
        starts,
        vec![
            utc(2027, 3, 22, 9, 0), // 10:00 CET
            utc(2027, 3, 29, 8, 0), // 10:00 CEST
            utc(2027, 4, 5, 8, 0),
            utc(2027, 4, 12, 8, 0), // date-only UNTIL includes that day
        ]
    );
}

#[test]
fn long_running_series_is_bounded_by_window() {
    let text = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:d@x\nSUMMARY:Daily\nDTSTART:20000101T060000Z\n\
DTEND:20000101T061500Z\nRRULE:FREQ=DAILY\nEND:VEVENT\nEND:VCALENDAR\n";
    let x = expand(text, utc(2027, 1, 11, 0, 0), 14);
    assert_eq!(x.events.len(), 14);
    assert!(x.warnings.is_empty(), "{:?}", x.warnings);
}
