//! A small iCalendar (RFC 5545) reader for published calendars, such as a
//! Proton Calendar share link.
//!
//! It covers what a read-only agenda needs: line unfolding, parameters,
//! text unescaping, VTIMEZONE names, all-day and timed events, DURATION,
//! RRULE/RDATE/EXDATE expansion (through the `rrule` crate) and
//! RECURRENCE-ID overrides. It does not interpret VTIMEZONE rule bodies:
//! TZIDs are mapped to IANA zones (see [`crate::tz`]), and the ones that
//! cannot be mapped are reported so Phase 0 can tell whether that matters.

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, LocalResult, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
use rrule::{RRule, RRuleSet, Unvalidated};
use serde::Serialize;

use crate::event::{Busy, Event, EventStatus, Source, When, Window};
use crate::links::find_meeting_link;

#[derive(Debug, thiserror::Error)]
pub enum IcsError {
    #[error(
        "this does not look like an iCalendar file (no BEGIN:VCALENDAR); the server may have returned an error page"
    )]
    NotICalendar,
    #[error("line {line}: {message}")]
    Syntax { line: usize, message: String },
    #[error("unbalanced BEGIN/END: {0}")]
    Unbalanced(String),
}

/// One content line, e.g. `DTSTART;TZID=Asia/Kolkata:20270110T090000`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl Property {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A BEGIN/END block and everything inside it.
#[derive(Debug, Clone, Default)]
pub struct Component {
    pub name: String,
    pub props: Vec<Property>,
    pub children: Vec<Component>,
}

impl Component {
    pub fn prop(&self, name: &str) -> Option<&Property> {
        self.props
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn props_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> + 'a {
        self.props
            .iter()
            .filter(move |p| p.name.eq_ignore_ascii_case(name))
    }

    /// The value of a TEXT property with escapes removed.
    pub fn text(&self, name: &str) -> Option<String> {
        self.prop(name).map(|p| unescape_text(&p.value))
    }
}

/// Join folded lines (a line starting with a space or tab continues the
/// previous one).
pub fn unfold(input: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for (i, raw) in input.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = line.strip_prefix([' ', '\t'])
            && let Some((_, last)) = out.last_mut()
        {
            last.push_str(rest);
            continue;
        }
        if !line.is_empty() {
            out.push((i + 1, line.to_string()));
        }
    }
    out
}

/// Parse one unfolded content line.
pub fn parse_line(line: &str) -> Option<Property> {
    // Find the name/params part: everything up to the first ':' that is not
    // inside double quotes.
    let mut in_quotes = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let (head, value) = (&line[..colon], &line[colon + 1..]);

    let mut parts = Vec::new();
    let mut cur = String::new();
    in_quotes = false;
    for c in head.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ';' if !in_quotes => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);

    let mut iter = parts.into_iter();
    let name = iter.next()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let params = iter
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((
                k.trim().to_ascii_uppercase(),
                v.trim().trim_matches('"').to_string(),
            ))
        })
        .collect();
    Some(Property {
        name,
        params,
        value: value.to_string(),
    })
}

/// Undo TEXT escaping: `\\`, `\;`, `\,`, `\n`/`\N`.
pub fn unescape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse text into its top-level components (normally one VCALENDAR).
pub fn parse_components(input: &str) -> Result<Vec<Component>, IcsError> {
    let input = input.trim_start_matches('\u{feff}');
    let mut stack: Vec<Component> = Vec::new();
    let mut top = Vec::new();
    for (line_no, line) in unfold(input) {
        let Some(prop) = parse_line(&line) else {
            // Be lenient: published feeds occasionally carry junk lines.
            continue;
        };
        match prop.name.as_str() {
            "BEGIN" => stack.push(Component {
                name: prop.value.trim().to_ascii_uppercase(),
                ..Default::default()
            }),
            "END" => {
                let name = prop.value.trim().to_ascii_uppercase();
                let done = stack.pop().ok_or_else(|| IcsError::Syntax {
                    line: line_no,
                    message: format!("END:{name} without BEGIN"),
                })?;
                if done.name != name {
                    return Err(IcsError::Unbalanced(format!(
                        "line {line_no}: END:{name} closes BEGIN:{}",
                        done.name
                    )));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => top.push(done),
                }
            }
            _ => {
                if let Some(cur) = stack.last_mut() {
                    cur.props.push(prop);
                }
            }
        }
    }
    if let Some(open) = stack.last() {
        return Err(IcsError::Unbalanced(format!(
            "BEGIN:{} never closed",
            open.name
        )));
    }
    Ok(top)
}

/// A parsed calendar feed.
#[derive(Debug, Clone)]
pub struct Calendar {
    /// X-WR-CALNAME, if the producer set one.
    pub name: Option<String>,
    pub prodid: Option<String>,
    /// REFRESH-INTERVAL or X-PUBLISHED-TTL, as the producer suggests.
    pub refresh_hint: Option<String>,
    pub vevents: Vec<Component>,
    /// TZID -> X-LIC-LOCATION from the feed's VTIMEZONE blocks.
    pub timezones: HashMap<String, Option<String>>,
}

pub fn parse(input: &str) -> Result<Calendar, IcsError> {
    let comps = parse_components(input)?;
    let mut cal = Calendar {
        name: None,
        prodid: None,
        refresh_hint: None,
        vevents: Vec::new(),
        timezones: HashMap::new(),
    };
    let mut found = false;
    for c in comps.into_iter().filter(|c| c.name == "VCALENDAR") {
        found = true;
        cal.name = cal.name.or_else(|| c.text("X-WR-CALNAME"));
        cal.prodid = cal.prodid.or_else(|| c.text("PRODID"));
        cal.refresh_hint = cal
            .refresh_hint
            .or_else(|| c.text("REFRESH-INTERVAL"))
            .or_else(|| c.text("X-PUBLISHED-TTL"));
        for child in c.children {
            match child.name.as_str() {
                "VEVENT" => cal.vevents.push(child),
                "VTIMEZONE" => {
                    if let Some(id) = child.prop("TZID").map(|p| p.value.clone()) {
                        let loc = child.text("X-LIC-LOCATION");
                        cal.timezones.insert(id, loc);
                    }
                }
                _ => {}
            }
        }
    }
    if !found {
        return Err(IcsError::NotICalendar);
    }
    Ok(cal)
}

/// Facts about one VEVENT that the Proton lag check needs.
#[derive(Debug, Clone, Serialize)]
pub struct VEventInfo {
    pub uid: Option<String>,
    pub summary: String,
    pub recurrence_id: Option<String>,
    pub created: Option<DateTime<Utc>>,
    pub last_modified: Option<DateTime<Utc>>,
    pub dtstamp: Option<DateTime<Utc>>,
    pub sequence: Option<u32>,
}

impl Calendar {
    pub fn vevent_info(&self) -> Vec<VEventInfo> {
        self.vevents
            .iter()
            .map(|v| VEventInfo {
                uid: v.prop("UID").map(|p| p.value.trim().to_string()),
                summary: v.text("SUMMARY").unwrap_or_default(),
                recurrence_id: v.prop("RECURRENCE-ID").map(|p| p.value.clone()),
                created: v.prop("CREATED").and_then(|p| parse_utc_stamp(&p.value)),
                last_modified: v
                    .prop("LAST-MODIFIED")
                    .and_then(|p| parse_utc_stamp(&p.value)),
                dtstamp: v.prop("DTSTAMP").and_then(|p| parse_utc_stamp(&p.value)),
                sequence: v.prop("SEQUENCE").and_then(|p| p.value.trim().parse().ok()),
            })
            .collect()
    }
}

fn parse_utc_stamp(v: &str) -> Option<DateTime<Utc>> {
    let v = v.trim().trim_end_matches('Z');
    NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S")
        .ok()
        .map(|n| n.and_utc())
}

/// A DTSTART/DTEND/EXDATE/... value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcsTime {
    Date(NaiveDate),
    DateTime(DateTime<Tz>),
}

impl IcsTime {
    fn to_utc(self) -> DateTime<Utc> {
        match self {
            IcsTime::Date(d) => d.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc(),
            IcsTime::DateTime(dt) => dt.with_timezone(&Utc),
        }
    }

    /// The value as the `rrule` crate wants it. Dates become midnight UTC.
    fn to_rrule(self) -> DateTime<rrule::Tz> {
        match self {
            IcsTime::Date(d) => d
                .and_hms_opt(0, 0, 0)
                .unwrap_or_default()
                .and_utc()
                .with_timezone(&rrule::Tz::UTC),
            IcsTime::DateTime(dt) => dt.with_timezone(&rrule::Tz::Tz(dt.timezone())),
        }
    }
}

/// Settings for expanding a calendar into instances.
#[derive(Debug, Clone)]
pub struct ExpandOptions {
    pub window: Window,
    /// Zone for "floating" times that carry no TZID and no Z.
    pub default_tz: Tz,
    pub source: Source,
    /// Used when the feed has no X-WR-CALNAME.
    pub calendar_name: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExpandStats {
    pub vevents: usize,
    pub recurring_series: usize,
    pub overrides: usize,
    pub instances_in_window: usize,
    pub cancelled_in_window: usize,
    pub unknown_tzids: BTreeSet<String>,
    pub floating_times: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Expanded {
    /// Instances that overlap the window, sorted by start. Cancelled
    /// instances are included with [`EventStatus::Cancelled`].
    pub events: Vec<Event>,
    pub warnings: Vec<String>,
    pub stats: ExpandStats,
}

struct Ctx<'a> {
    cal: &'a Calendar,
    default_tz: Tz,
    stats: &'a mut ExpandStats,
    warnings: &'a mut Vec<String>,
}

impl Ctx<'_> {
    fn zone(&mut self, tzid: &str) -> Tz {
        let hint = self.cal.timezones.get(tzid).and_then(|h| h.as_deref());
        match crate::tz::resolve(tzid, hint) {
            Some(tz) => tz,
            None => {
                if self.stats.unknown_tzids.insert(tzid.to_string()) {
                    self.warnings.push(format!(
                        "unknown TZID {tzid:?}: treated as {} (times may be off)",
                        self.default_tz
                    ));
                }
                self.default_tz
            }
        }
    }

    fn local(&self, tz: Tz, naive: NaiveDateTime) -> DateTime<Tz> {
        match tz.from_local_datetime(&naive) {
            LocalResult::Single(dt) => dt,
            // Repeated hour when clocks go back: RFC 5545 says use the first.
            LocalResult::Ambiguous(first, _) => first,
            // Skipped hour when clocks go forward: RFC 5545 says shift by the gap.
            LocalResult::None => tz
                .from_local_datetime(&(naive + Duration::hours(1)))
                .earliest()
                .unwrap_or_else(|| naive.and_utc().with_timezone(&tz)),
        }
    }

    /// Parse every value of a DTSTART/EXDATE/RDATE-like property.
    fn times(&mut self, p: &Property) -> Vec<IcsTime> {
        let is_date_param = p
            .param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("DATE"));
        let tz = p.param("TZID").map(|id| self.zone(id));
        let mut out = Vec::new();
        for raw in p.value.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            if is_date_param || raw.len() == 8 {
                if let Ok(d) = NaiveDate::parse_from_str(raw, "%Y%m%d") {
                    out.push(IcsTime::Date(d));
                }
                continue;
            }
            if let Some(utc) = raw.strip_suffix('Z') {
                if let Ok(n) = NaiveDateTime::parse_from_str(utc, "%Y%m%dT%H%M%S") {
                    out.push(IcsTime::DateTime(
                        n.and_utc().with_timezone(&chrono_tz::UTC),
                    ));
                }
                continue;
            }
            if let Ok(n) = NaiveDateTime::parse_from_str(raw, "%Y%m%dT%H%M%S") {
                let zone = tz.unwrap_or_else(|| {
                    self.stats.floating_times += 1;
                    self.default_tz
                });
                out.push(IcsTime::DateTime(self.local(zone, n)));
            }
        }
        out
    }

    fn time(&mut self, p: &Property) -> Option<IcsTime> {
        self.times(p).into_iter().next()
    }
}

/// Parse an RFC 5545 DURATION such as `PT1H30M`, `P1D` or `-P1W`.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let s = s.strip_prefix('P')?;
    let mut total = Duration::zero();
    let mut num = String::new();
    let mut in_time = false;
    for c in s.chars() {
        match c {
            '0'..='9' => num.push(c),
            'T' => in_time = true,
            'W' | 'D' | 'H' | 'M' | 'S' => {
                let n: i64 = num.parse().ok()?;
                num.clear();
                total += match (c, in_time) {
                    ('W', false) => Duration::weeks(n),
                    ('D', false) => Duration::days(n),
                    ('H', true) => Duration::hours(n),
                    ('M', true) => Duration::minutes(n),
                    ('S', true) => Duration::seconds(n),
                    _ => return None,
                };
            }
            _ => return None,
        }
    }
    if !num.is_empty() {
        return None;
    }
    Some(if neg { -total } else { total })
}

fn status_of(v: &Component) -> EventStatus {
    match v
        .prop("STATUS")
        .map(|p| p.value.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("CANCELLED") => EventStatus::Cancelled,
        Some("TENTATIVE") => EventStatus::Tentative,
        _ => EventStatus::Confirmed,
    }
}

fn busy_of(v: &Component) -> Busy {
    match v
        .prop("TRANSP")
        .map(|p| p.value.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("TRANSPARENT") => Busy::Free,
        _ => Busy::Busy,
    }
}

fn link_of(v: &Component) -> Option<crate::MeetingLink> {
    [
        "X-GOOGLE-CONFERENCE",
        "URL",
        "LOCATION",
        "DESCRIPTION",
        "X-ALT-DESC",
    ]
    .iter()
    .filter_map(|name| v.text(name))
    .find_map(|t| find_meeting_link(&t))
}

/// Build one instance from a start time and a duration.
fn when_of(start: IcsTime, dur: Duration) -> When {
    match start {
        IcsTime::Date(d) => {
            let days = dur.num_days().max(1);
            When::AllDay {
                start: d,
                end: d + Duration::days(days),
            }
        }
        IcsTime::DateTime(dt) => {
            let s = dt.with_timezone(&Utc);
            When::Timed {
                start: s,
                end: s + dur.max(Duration::zero()),
            }
        }
    }
}

/// Start, duration and the event's own DTSTART property for one VEVENT.
fn start_and_duration(ctx: &mut Ctx<'_>, v: &Component) -> Option<(IcsTime, Duration)> {
    let start = ctx.time(v.prop("DTSTART")?)?;
    let dur = if let Some(end) = v.prop("DTEND").and_then(|p| ctx.time(p)) {
        end.to_utc() - start.to_utc()
    } else if let Some(d) = v.prop("DURATION").and_then(|p| parse_duration(&p.value)) {
        d
    } else {
        match start {
            IcsTime::Date(_) => Duration::days(1),
            IcsTime::DateTime(_) => Duration::zero(),
        }
    };
    Some((start, dur))
}

/// Build the RRULE for the `rrule` crate, with UNTIL rewritten to UTC as the
/// crate (and RFC 5545) requires when DTSTART has a time zone.
fn build_rrule(
    ctx: &mut Ctx<'_>,
    value: &str,
    start: IcsTime,
) -> Result<RRule<Unvalidated>, String> {
    let mut until: Option<DateTime<Utc>> = None;
    let mut kept = Vec::new();
    for part in value.split(';').filter(|p| !p.trim().is_empty()) {
        match part.split_once('=') {
            Some((k, v)) if k.trim().eq_ignore_ascii_case("UNTIL") => {
                let v = v.trim();
                until = if let Some(u) = v.strip_suffix('Z') {
                    NaiveDateTime::parse_from_str(u, "%Y%m%dT%H%M%S")
                        .ok()
                        .map(|n| n.and_utc())
                } else if v.len() == 8 {
                    NaiveDate::parse_from_str(v, "%Y%m%d")
                        .ok()
                        .map(|d| match start {
                            // All-day: inclusive of that date.
                            IcsTime::Date(_) => {
                                d.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc()
                            }
                            // Date UNTIL on a timed series: up to the end of that day in DTSTART's zone.
                            IcsTime::DateTime(dt) => ctx
                                .local(dt.timezone(), d.and_hms_opt(23, 59, 59).unwrap_or_default())
                                .with_timezone(&Utc),
                        })
                } else {
                    // Floating UNTIL: interpret in DTSTART's zone.
                    NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S")
                        .ok()
                        .map(|n| match start {
                            IcsTime::DateTime(dt) => {
                                ctx.local(dt.timezone(), n).with_timezone(&Utc)
                            }
                            IcsTime::Date(_) => n.and_utc(),
                        })
                };
                if until.is_none() {
                    return Err(format!("cannot read UNTIL={v}"));
                }
            }
            _ => kept.push(part.trim()),
        }
    }
    let mut rule: RRule<Unvalidated> = kept.join(";").parse().map_err(|e| format!("{e}"))?;
    if let Some(u) = until {
        rule = rule.until(u.with_timezone(&rrule::Tz::UTC));
    }
    Ok(rule)
}

/// Expand a calendar into instances that overlap `opts.window`.
pub fn expand(cal: &Calendar, opts: &ExpandOptions) -> Expanded {
    let mut stats = ExpandStats {
        vevents: cal.vevents.len(),
        ..Default::default()
    };
    let mut warnings = Vec::new();
    let mut events = Vec::new();
    let calendar = cal
        .name
        .clone()
        .unwrap_or_else(|| opts.calendar_name.clone());

    let mut ctx = Ctx {
        cal,
        default_tz: opts.default_tz,
        stats: &mut stats,
        warnings: &mut warnings,
    };

    // Overrides (RECURRENCE-ID) grouped by UID, so the master can drop the
    // instances they replace.
    let mut overrides: HashMap<String, Vec<&Component>> = HashMap::new();
    let mut masters = Vec::new();
    for v in &cal.vevents {
        let uid = v
            .prop("UID")
            .map(|p| p.value.trim().to_string())
            .unwrap_or_default();
        if v.prop("RECURRENCE-ID").is_some() {
            overrides.entry(uid).or_default().push(v);
        } else {
            masters.push((uid, v));
        }
    }
    let master_uids: HashSet<&str> = masters.iter().map(|(u, _)| u.as_str()).collect();

    let make_event = |v: &Component, when: When, recurring: bool, status: EventStatus| Event {
        source: opts.source,
        calendar: calendar.clone(),
        uid: v.prop("UID").map(|p| p.value.trim().to_string()),
        title: v
            .text("SUMMARY")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(no title)".into()),
        when,
        status,
        busy: busy_of(v),
        meeting_link: link_of(v),
        recurring,
    };

    for (uid, v) in &masters {
        let Some((start, dur)) = start_and_duration(&mut ctx, v) else {
            ctx.stats.skipped += 1;
            ctx.warnings.push(format!(
                "skipped event {:?}: no usable DTSTART",
                v.text("SUMMARY").unwrap_or_default()
            ));
            continue;
        };
        let rrules: Vec<String> = v.props_named("RRULE").map(|p| p.value.clone()).collect();
        let rdate_props: Vec<Property> = v.props_named("RDATE").cloned().collect();
        let status = status_of(v);

        if rrules.is_empty() && rdate_props.is_empty() {
            let when = when_of(start, dur);
            if opts.window.overlaps(&when) {
                events.push(make_event(v, when, false, status));
            }
            continue;
        }

        ctx.stats.recurring_series += 1;
        let dt_start = start.to_rrule();
        let mut set = RRuleSet::new(dt_start);
        let mut ok = true;
        for r in &rrules {
            match build_rrule(&mut ctx, r, start)
                .and_then(|rule| rule.validate(dt_start).map_err(|e| e.to_string()))
            {
                Ok(rule) => set = set.rrule(rule),
                Err(e) => {
                    ctx.warnings.push(format!("series {uid:?}: RRULE {r:?} not understood ({e}); showing first instance only"));
                    ok = false;
                }
            }
        }
        for p in &rdate_props {
            for t in ctx.times(p) {
                set = set.rdate(t.to_rrule());
            }
        }
        let ex_props: Vec<Property> = v.props_named("EXDATE").cloned().collect();
        for p in &ex_props {
            for t in ctx.times(p) {
                set = set.exdate(t.to_rrule());
            }
        }
        // Instances replaced by an override are dropped here and added back
        // from the override itself below.
        if let Some(list) = overrides.get(uid) {
            for o in list {
                if let Some(rid) = o.prop("RECURRENCE-ID").cloned() {
                    for t in ctx.times(&rid) {
                        set = set.exdate(t.to_rrule());
                    }
                }
            }
        }

        if !ok && set.get_rrule().is_empty() && rdate_props.is_empty() {
            let when = when_of(start, dur);
            if opts.window.overlaps(&when) {
                events.push(make_event(v, when, true, status));
            }
            continue;
        }

        // Ask for instances that start early enough to still be running when
        // the window opens. Pad by a day for all-day events and zone offsets.
        let pad = dur.max(Duration::zero()) + Duration::days(1);
        let after = (opts.window.start - pad).with_timezone(&rrule::Tz::UTC);
        let before = (opts.window.end + Duration::days(1)).with_timezone(&rrule::Tz::UTC);
        let result = set.after(after).before(before).all(u16::MAX);
        if result.limited {
            ctx.warnings.push(format!(
                "series {uid:?}: stopped after {} instances",
                result.dates.len()
            ));
        }
        for occ in result.dates {
            let inst = match start {
                IcsTime::Date(_) => IcsTime::Date(occ.with_timezone(&Utc).date_naive()),
                IcsTime::DateTime(dt) => IcsTime::DateTime(occ.with_timezone(&dt.timezone())),
            };
            let when = when_of(inst, dur);
            if opts.window.overlaps(&when) {
                events.push(make_event(v, when, true, status));
            }
        }
    }

    for (uid, list) in &overrides {
        for o in list {
            ctx.stats.overrides += 1;
            let Some((start, dur)) = start_and_duration(&mut ctx, o) else {
                ctx.stats.skipped += 1;
                continue;
            };
            if !master_uids.contains(uid.as_str()) {
                ctx.warnings.push(format!(
                    "override for {uid:?} has no master event; shown on its own"
                ));
            }
            let when = when_of(start, dur);
            if opts.window.overlaps(&when) {
                events.push(make_event(o, when, true, status_of(o)));
            }
        }
    }

    events.sort_by(|a, b| {
        a.when
            .sort_key()
            .cmp(&b.when.sort_key())
            .then_with(|| a.title.cmp(&b.title))
    });
    stats.instances_in_window = events.len();
    stats.cancelled_in_window = events
        .iter()
        .filter(|e| e.status == EventStatus::Cancelled)
        .count();
    Expanded {
        events,
        warnings,
        stats,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfolds_and_parses_params() {
        let lines =
            unfold("SUMMARY:Long\r\n  title\r\nDTSTART;TZID=\"Europe/Berlin\":20270110T090000\r\n");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].1, "SUMMARY:Long title");
        let p = parse_line(&lines[1].1).unwrap();
        assert_eq!(p.name, "DTSTART");
        assert_eq!(p.param("tzid"), Some("Europe/Berlin"));
        assert_eq!(p.value, "20270110T090000");
    }

    #[test]
    fn quoted_param_with_colon() {
        let p = parse_line("ATTENDEE;CN=\"Doe: Jane\";ROLE=REQ:mailto:jane@example.com").unwrap();
        assert_eq!(p.param("CN"), Some("Doe: Jane"));
        assert_eq!(p.value, "mailto:jane@example.com");
    }

    #[test]
    fn unescapes_text() {
        assert_eq!(unescape_text(r"a\, b\; c\\d\nnext"), "a, b; c\\d\nnext");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("PT1H30M"), Some(Duration::minutes(90)));
        assert_eq!(parse_duration("P1D"), Some(Duration::days(1)));
        assert_eq!(parse_duration("P2W"), Some(Duration::weeks(2)));
        assert_eq!(parse_duration("-PT15M"), Some(Duration::minutes(-15)));
        assert_eq!(parse_duration("P1DT2H"), Some(Duration::hours(26)));
        assert_eq!(parse_duration("1H"), None);
    }

    #[test]
    fn html_error_page_is_reported() {
        assert!(matches!(
            parse("<html>Not found</html>"),
            Err(IcsError::NotICalendar)
        ));
    }
}
