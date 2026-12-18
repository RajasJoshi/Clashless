//! Check 3: the Proton Calendar share link (ICS): fetch, parse, expand
//! recurrences, and measure how long a new event takes to show up.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clashless_core::Source;
use clashless_core::ics::{self, ExpandOptions};
use sha2::{Digest, Sha256};

use crate::Ctx;
use crate::config::{self, PROTON_ICS_URL};
use crate::report::{CheckResult, Outcome, Verdict};

/// One download of the feed.
pub struct Fetched {
    pub status: u16,
    pub body: String,
    pub bytes: usize,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub cache_control: Option<String>,
    pub content_type: Option<String>,
    pub elapsed_ms: u128,
}

pub fn fetch(ctx: &Ctx, url: &str) -> Result<Fetched> {
    let t0 = Instant::now();
    let resp = ctx
        .http
        .get(url)
        .header("Accept", "text/calendar, */*;q=0.5")
        .header("Cache-Control", "no-cache")
        .send()
        // reqwest's errors include the full URL, and this one holds the calendar key.
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("could not reach {}", config::redact_url(url)))?;
    let h = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let (etag, last_modified, cache_control, content_type) = (
        h("etag"),
        h("last-modified"),
        h("cache-control"),
        h("content-type"),
    );
    let status = resp.status().as_u16();
    let body = resp
        .text()
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("download from {} broke off", config::redact_url(url)))?;
    Ok(Fetched {
        status,
        bytes: body.len(),
        body,
        etag,
        last_modified,
        cache_control,
        content_type,
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

/// Hash of the feed without DTSTAMP lines, which some producers rewrite on
/// every download. A change in this hash means the calendar content changed.
pub fn content_hash(body: &str) -> String {
    let mut h = Sha256::new();
    for (_, line) in ics::unfold(body) {
        if !line.to_ascii_uppercase().starts_with("DTSTAMP") {
            h.update(line.as_bytes());
            h.update(b"\n");
        }
    }
    h.finalize()
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where the feed comes from.
pub enum Input {
    Url(String),
    File(PathBuf),
}

impl Input {
    pub fn resolve(file: Option<PathBuf>) -> Result<Self> {
        match file {
            Some(f) => Ok(Input::File(f)),
            None => Ok(Input::Url(config::require(
                PROTON_ICS_URL,
                "Proton Calendar share link",
            )?)),
        }
    }
}

fn http_failure(f: &Fetched) -> Verdict {
    let v = Verdict::new(
        "Proton",
        Outcome::Fail,
        format!("The share link answered HTTP {}.", f.status),
    );
    match f.status {
        404 | 410 => v.hint("The link was not found. It may have been deleted or regenerated in Proton Calendar settings; copy it again."),
        401 | 403 => v.hint("Access was refused. Make sure you copied the full link, including everything after the '?'."),
        429 => v.hint("Proton is rate limiting. Wait a few minutes, and use a longer --interval for proton-watch."),
        _ => v.hint("Try the link in a browser; if it downloads a .ics file there, record this status in the Phase 0 notes."),
    }
}

/// Check 3, part one: fetch and parse.
pub fn run(ctx: &Ctx, input: Input) -> Result<CheckResult> {
    let fail = |verdict| {
        Ok(CheckResult {
            verdict,
            events: vec![],
            warnings: vec![],
        })
    };
    let (body, fetched, origin) = match &input {
        Input::File(p) => (
            std::fs::read_to_string(p)
                .with_context(|| format!("could not read {}", p.display()))?,
            None,
            p.display().to_string(),
        ),
        Input::Url(u) => {
            let f = fetch(ctx, u)?;
            if !(200..300).contains(&f.status) {
                return fail(http_failure(&f));
            }
            (f.body.clone(), Some(f), config::redact_url(u))
        }
    };

    let cal = match ics::parse(&body) {
        Ok(c) => c,
        Err(e) => {
            return fail(
                Verdict::new(
                    "Proton",
                    Outcome::Fail,
                    format!("The feed did not parse: {e}"),
                )
                .fact(
                    "first bytes",
                    body.chars()
                        .take(80)
                        .collect::<String>()
                        .replace(['\r', '\n'], " "),
                ),
            );
        }
    };
    let x = ics::expand(
        &cal,
        &ExpandOptions {
            window: ctx.window,
            default_tz: ctx.tz,
            source: Source::Proton,
            calendar_name: "Proton".into(),
        },
    );

    let s = &x.stats;
    let mut v = Verdict::new(
        "Proton",
        Outcome::Pass,
        format!(
            "The feed parsed: {} events ({} repeating series, {} changed or cancelled instances); {} instances fall in the next {} days.",
            s.vevents, s.recurring_series, s.overrides, s.instances_in_window, ctx.days
        ),
    )
    .fact("source", origin)
    .fact("calendar name", cal.name.clone().unwrap_or_else(|| "(none)".into()))
    .fact("producer", cal.prodid.clone().unwrap_or_else(|| "(none)".into()));
    if let Some(r) = &cal.refresh_hint {
        v = v.fact("refresh hint in feed", r.clone());
    }
    if let Some(f) = &fetched {
        v = v
            .fact(
                "download",
                format!(
                    "{} bytes in {} ms, {}",
                    f.bytes,
                    f.elapsed_ms,
                    f.content_type.as_deref().unwrap_or("no content type")
                ),
            )
            .fact(
                "Last-Modified",
                f.last_modified
                    .clone()
                    .unwrap_or_else(|| "(not sent)".into()),
            )
            .fact(
                "ETag",
                if f.etag.is_some() {
                    "sent (conditional requests possible)"
                } else {
                    "(not sent)"
                },
            )
            .fact(
                "Cache-Control",
                f.cache_control
                    .clone()
                    .unwrap_or_else(|| "(not sent)".into()),
            );
    }
    v = v.fact("content hash", content_hash(&body));
    if s.floating_times > 0 {
        v = v.fact(
            "times without a zone",
            format!("{} (read as {})", s.floating_times, ctx.tz),
        );
    }
    if !s.unknown_tzids.is_empty() {
        v.outcome = Outcome::Warn;
        v = v
            .fact("unknown time zones", s.unknown_tzids.iter().cloned().collect::<Vec<_>>().join(", "))
            .hint("Some TZIDs could not be mapped to IANA zones; those events may show at the wrong time. Note them for Phase 1.");
    }
    if s.cancelled_in_window > 0 {
        v = v.fact(
            "cancelled instances in window",
            s.cancelled_in_window.to_string(),
        );
    }
    if s.vevents == 0 {
        v.outcome = Outcome::Warn;
        v = v.hint("The feed is empty. Check that the link shares the right calendar and that it has events.");
    }
    v = v.hint("Next: measure the delay with 'clashless-phase0 proton-watch --match \"Clashless lag test\"' and then create an event with that title in Proton.");
    Ok(CheckResult {
        verdict: v,
        events: x.events,
        warnings: x.warnings,
    })
}

/// Settings for the lag measurement.
/// When the watch first saw the test event.
struct Sighting {
    seen: DateTime<Utc>,
    created: Option<DateTime<Utc>>,
    /// The poll before, which did not have it yet.
    before: Option<DateTime<Utc>>,
    at_first: bool,
}

pub struct WatchOptions {
    pub matching: String,
    pub interval: Duration,
    pub max_duration: Duration,
    pub keep_going: bool,
    pub log_dir: PathBuf,
}

fn open_log(dir: &Path, started: DateTime<Utc>) -> Result<(PathBuf, std::fs::File)> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!(
        "proton-watch-{}.csv",
        started.format("%Y%m%dT%H%M%SZ")
    ));
    let mut f = std::fs::File::create(&path)?;
    writeln!(
        f,
        "poll_utc,http_status,bytes,ms,etag,last_modified,content_hash,vevents,match_found"
    )?;
    Ok((path, f))
}

fn fmt_dur(d: chrono::Duration) -> String {
    let s = d.num_seconds().max(0);
    if s < 120 {
        format!("{s} s")
    } else if s < 7200 {
        format!("{} min", s / 60)
    } else {
        format!("{:.1} h", s as f64 / 3600.0)
    }
}

/// Check 3, part two: poll and log when an event whose title contains
/// `matching` first appears.
pub fn watch(ctx: &Ctx, url: &str, o: &WatchOptions) -> Result<CheckResult> {
    if o.matching.trim().is_empty() {
        bail!("--match must not be empty");
    }
    let started = Utc::now();
    let deadline = Instant::now() + o.max_duration;
    let (log_path, mut log) = open_log(&o.log_dir, started)?;
    let needle = o.matching.to_lowercase();

    eprintln!(
        "Watching {} every {} s for up to {:.1} h. Log: {}\n\
         Now create an event in Proton Calendar whose title contains {:?} (any date). Ctrl-C stops; the log keeps every poll.\n",
        config::redact_url(url),
        o.interval.as_secs(),
        o.max_duration.as_secs_f64() / 3600.0,
        log_path.display(),
        o.matching
    );

    let mut polls = 0u32;
    let mut prev_hash: Option<String> = None;
    let mut prev_poll: Option<DateTime<Utc>> = None;
    let mut changes: Vec<DateTime<Utc>> = Vec::new();
    let mut found: Option<Sighting> = None;
    let mut errors = 0u32;

    loop {
        let now = Utc::now();
        polls += 1;
        let line = match fetch(ctx, url) {
            Err(e) => {
                errors += 1;
                eprintln!("{} poll {polls}: failed: {e:#}", now.format("%H:%M:%S"));
                format!("{},error,,,,,,,", now.to_rfc3339())
            }
            Ok(f) => {
                let hash = content_hash(&f.body);
                let (vevents, hit) = match ics::parse(&f.body) {
                    Ok(cal) => {
                        let info = cal.vevent_info();
                        let hit = info
                            .iter()
                            .find(|i| i.summary.to_lowercase().contains(&needle))
                            .cloned();
                        (info.len().to_string(), hit)
                    }
                    Err(_) => ("parse-error".into(), None),
                };
                let changed = prev_hash.as_ref().is_some_and(|p| p != &hash);
                if changed {
                    changes.push(now);
                }
                eprintln!(
                    "{} poll {polls}: HTTP {} {} bytes, content {hash}{}{}",
                    now.format("%H:%M:%S"),
                    f.status,
                    f.bytes,
                    if changed { " (CHANGED)" } else { "" },
                    if hit.is_some() {
                        " - test event present"
                    } else {
                        ""
                    }
                );
                if let (Some(h), None) = (&hit, &found) {
                    let at_first_poll = polls == 1;
                    found = Some(Sighting {
                        seen: now,
                        created: h.created,
                        before: prev_poll,
                        at_first: at_first_poll,
                    });
                    if at_first_poll {
                        eprintln!(
                            "  The test event was already in the feed at the first poll; lag is taken from its CREATED stamp."
                        );
                    } else {
                        eprintln!(
                            "  First seen now ({} after the watch started).",
                            fmt_dur(now - started)
                        );
                    }
                    if let Some(c) = h.created {
                        eprintln!(
                            "  CREATED stamp in feed: {} ({} before it was seen).",
                            c.format("%Y-%m-%d %H:%M:%S UTC"),
                            fmt_dur(now - c)
                        );
                    }
                }
                prev_hash = Some(hash.clone());
                format!(
                    "{},{},{},{},{},{},{},{},{}",
                    now.to_rfc3339(),
                    f.status,
                    f.bytes,
                    f.elapsed_ms,
                    f.etag.unwrap_or_default().replace(',', ";"),
                    f.last_modified.unwrap_or_default().replace(',', " "),
                    hash,
                    vevents,
                    hit.is_some()
                )
            }
        };
        writeln!(log, "{line}")?;
        log.flush()?;
        prev_poll = Some(now);

        if found.is_some() && !o.keep_going {
            break;
        }
        if Instant::now() + o.interval > deadline {
            break;
        }
        std::thread::sleep(o.interval);
    }

    let mut v = match found {
        Some(Sighting { seen, created, before, at_first }) => {
            let mut v = Verdict::new("Proton lag", Outcome::Pass, "The test event showed up in the share link.");
            if let Some(c) = created {
                // It appeared between the previous poll and this one.
                let upper = seen - c;
                v = v.fact("lag after creation (upper bound)", fmt_dur(upper));
                if let Some(b) = before.filter(|_| !at_first) {
                    v = v.fact("lag after creation (lower bound)", fmt_dur(b - c));
                }
                v = v.fact("measured from", "the event's CREATED stamp to the poll that first saw it");
            } else {
                v = v
                    .fact("lag after watch start", fmt_dur(seen - started))
                    .hint("The feed has no CREATED stamp, so this assumes you created the event right after starting the watch.");
            }
            if at_first {
                v = v.hint("For a precise number, start the watch first and create a new event afterwards with another title.");
            }
            v.hint("Write the number into the roadmap's Phase 0 notes. Repeat once or twice at different times of day: the delay can vary.")
        }
        None => Verdict::new(
            "Proton lag",
            Outcome::Inconclusive,
            format!("The test event did not appear within {}.", fmt_dur(Utc::now() - started)),
        )
        .hint("That is itself a result: the delay is longer than this watch. Run again with a longer --hours, or check the title matches --match.")
        .hint("Also check the event is in the calendar this link shares."),
    };
    v = v
        .fact("polls", polls.to_string())
        .fact("log file", log_path.display().to_string());
    if errors > 0 {
        v = v.fact("failed polls", errors.to_string());
    }
    if !changes.is_empty() {
        let list: Vec<String> = changes
            .iter()
            .map(|c| c.format("%H:%M:%S").to_string())
            .collect();
        v = v.fact("feed content changed at (UTC)", list.join(", "));
    }
    Ok(CheckResult {
        verdict: v,
        events: vec![],
        warnings: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_ignores_dtstamp() {
        let a = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20270101T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let b = a.replace("20270101T000000Z", "20270102T101010Z");
        let c = a.replace("UID:1", "UID:2");
        assert_eq!(content_hash(a), content_hash(&b));
        assert_ne!(content_hash(a), content_hash(&c));
    }

    #[test]
    fn durations_read_well() {
        assert_eq!(fmt_dur(chrono::Duration::seconds(45)), "45 s");
        assert_eq!(fmt_dur(chrono::Duration::minutes(30)), "30 min");
        assert_eq!(fmt_dur(chrono::Duration::minutes(150)), "2.5 h");
    }
}
