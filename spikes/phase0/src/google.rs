//! Check 2: Google Calendar with your own OAuth client (Desktop app type),
//! loopback redirect and PKCE, read-only scope.

use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use clashless_core::links::classify_url;
use clashless_core::{Busy, Event, EventStatus, Source, When, find_meeting_link};
use serde::Deserialize;

use crate::Ctx;
use crate::config::{self, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET};
use crate::oauth::{self, OAuthErrorBody, Pkce, Redirect, TokenError, TokenResponse};
use crate::report::{CheckResult, Outcome, Verdict};
use crate::tokens::Saved;

const PROVIDER: &str = "google";
pub const SCOPES: &str = "openid email https://www.googleapis.com/auth/calendar.readonly";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const API: &str = "https://www.googleapis.com/calendar/v3";

/// Which calendars to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Calendars {
    /// The calendars ticked in Google Calendar's sidebar.
    Selected,
    /// Only your primary calendar.
    Primary,
    /// Every calendar you can read, including hidden ones.
    All,
}

pub fn explain(body: &OAuthErrorBody, signed_in_days_ago: Option<i64>) -> Verdict {
    let v = Verdict::new("Google", Outcome::Fail, "Google sign-in failed.").fact(
        "server said",
        format!("{} {}", body.error, body.short_description())
            .trim()
            .to_string(),
    );
    match body.error.as_str() {
        "invalid_grant" => {
            let mut v = v.fact("saved sign-in", "expired or revoked");
            if let Some(d) = signed_in_days_ago {
                v = v.fact("signed in", format!("{d} days ago"));
                if (6..=8).contains(&d) {
                    v = v.fact("likely cause", "OAuth app still in Testing (7-day refresh token limit)");
                }
            }
            v.hint("If this happened about 7 days after signing in, your OAuth consent screen is still in Testing. Set Publishing status to 'In production' (docs/phase0.md, Google step 4), then sign in again.")
                .hint("Otherwise you may have removed access at myaccount.google.com/permissions or changed your password. Sign in again.")
        }
        "access_denied" => v
            .hint("If Google said the app 'has not completed the Google verification process', add your Google address under Test users, or set the app to In production and accept the unverified-app warning.")
            .hint("If you pressed Cancel, run the check again."),
        "invalid_client" | "unauthorized_client" => v
            .hint(format!("Check {GOOGLE_CLIENT_ID} and {GOOGLE_CLIENT_SECRET} are from the same OAuth client, and that its type is 'Desktop app'.")),
        "redirect_uri_mismatch" => v.hint("The OAuth client must be of type 'Desktop app'. A 'Web application' client rejects the loopback address."),
        "admin_policy_enforced" | "org_internal" => v.hint("This Google account belongs to an organization that blocks the app. Use the personal Google account."),
        _ => v,
    }
}

fn token_form<'a>(
    client_id: &'a str,
    secret: Option<&'a str>,
    mut form: Vec<(&'a str, &'a str)>,
) -> Vec<(&'a str, &'a str)> {
    form.push(("client_id", client_id));
    if let Some(s) = secret {
        form.push(("client_secret", s));
    }
    form
}

fn sign_in(ctx: &Ctx, client_id: &str, secret: Option<&str>) -> Result<TokenResponse, TokenError> {
    let other = |e: anyhow::Error| TokenError::Other(e);
    let pkce = Pkce::new().map_err(other)?;
    let state = oauth::random_token(16).map_err(other)?;
    let lb = oauth::Loopback::bind().map_err(other)?;
    let redirect = lb.redirect_uri("127.0.0.1");
    let mut url = url::Url::parse(AUTH_URL).map_err(|e| other(e.into()))?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &redirect)
        .append_pair("response_type", "code")
        .append_pair("scope", SCOPES)
        .append_pair("state", &state)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256")
        // offline + consent: always get a refresh token, also on a re-run.
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent select_account");
    oauth::open_browser(url.as_str());
    eprintln!(
        "Google may warn that the app is unverified. That is expected for your own client: choose Advanced, then Go to (app name)."
    );
    match lb.wait(&state, Duration::from_secs(300)).map_err(other)? {
        Redirect::Error { error, description } => Err(TokenError::OAuth(OAuthErrorBody {
            error,
            error_description: description,
            error_codes: vec![],
        })),
        Redirect::Code(code) => oauth::post_form(
            &ctx.http,
            TOKEN_URL,
            &token_form(
                client_id,
                secret,
                vec![
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", &redirect),
                    ("code_verifier", &pkce.verifier),
                ],
            ),
        ),
    }
}

pub struct Auth {
    access_token: String,
    account: Option<String>,
    how: String,
    signed_in_at: DateTime<Utc>,
    granted_scopes: Option<String>,
}

pub fn authenticate(ctx: &Ctx) -> Result<Auth, Verdict> {
    let client_id = config::require(GOOGLE_CLIENT_ID, "Google OAuth client ID")
        .map_err(|e| Verdict::new("Google", Outcome::Fail, format!("{e:#}")))?;
    let secret = config::get(GOOGLE_CLIENT_SECRET);
    if secret.is_none() {
        eprintln!(
            "note: {GOOGLE_CLIENT_SECRET} is not set. Google's token endpoint normally still asks for it with Desktop clients."
        );
    }
    let saved = match ctx.store.load(PROVIDER) {
        Ok(s) => s.filter(|s| s.client_id == client_id),
        Err(e) => {
            eprintln!("note: {e:#}");
            None
        }
    };

    let mut refresh_failure = None;
    if let Some(s) = &saved {
        let r = oauth::post_form::<TokenResponse>(
            &ctx.http,
            TOKEN_URL,
            &token_form(
                &client_id,
                secret.as_deref(),
                vec![
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &s.refresh_token),
                ],
            ),
        );
        match r {
            Ok(t) => {
                return Ok(Auth {
                    access_token: t.access_token,
                    account: s.account.clone(),
                    how: "silent refresh with the saved token".into(),
                    signed_in_at: s.signed_in_at,
                    granted_scopes: t.scope,
                });
            }
            Err(TokenError::OAuth(b)) => {
                let days = (Utc::now() - s.signed_in_at).num_days();
                eprintln!(
                    "The saved Google sign-in was refused ({}). Signed in {days} days ago.",
                    b.error
                );
                refresh_failure = Some((b, days));
            }
            Err(e) => {
                return Err(Verdict::new(
                    "Google",
                    Outcome::Fail,
                    format!("Could not refresh the Google sign-in: {e}"),
                ));
            }
        }
    }

    if !ctx.interactive {
        return Err(match refresh_failure {
            Some((b, d)) => explain(&b, Some(d)),
            None => Verdict::new(
                "Google",
                Outcome::Fail,
                "No saved sign-in, and --no-sign-in was given.",
            ),
        });
    }

    let t = match sign_in(ctx, &client_id, secret.as_deref()) {
        Ok(t) => t,
        Err(TokenError::OAuth(b)) => return Err(explain(&b, None)),
        Err(TokenError::Other(e)) => {
            return Err(Verdict::new(
                "Google",
                Outcome::Fail,
                format!("Sign-in failed: {e:#}"),
            ));
        }
    };
    let account = t
        .id_token
        .as_deref()
        .and_then(oauth::jwt_claims)
        .and_then(|c| c.get("email").and_then(|v| v.as_str()).map(str::to_string));
    let now = Utc::now();
    let mut how = "new sign-in (browser)".to_string();
    match &t.refresh_token {
        Some(rt) => {
            let s = Saved {
                refresh_token: rt.clone(),
                signed_in_at: now,
                client_id: client_id.clone(),
                account: account.clone(),
            };
            if let Err(e) = ctx.store.save(PROVIDER, &s) {
                eprintln!("warning: the sign-in worked but could not be saved: {e:#}");
            }
        }
        None => how.push_str(", but Google sent no refresh token"),
    }
    if let Some((b, days)) = refresh_failure {
        how.push_str(&format!(
            " after the saved one was refused ({}, {days} days old)",
            b.error
        ));
    }
    Ok(Auth {
        access_token: t.access_token,
        account,
        how,
        signed_in_at: now,
        granted_scopes: t.scope,
    })
}

// ---- Calendar API ----------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CalendarList {
    #[serde(default)]
    items: Vec<CalendarEntry>,
    next_page_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalendarEntry {
    pub id: String,
    pub summary: Option<String>,
    pub summary_override: Option<String>,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub selected: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GTime {
    pub date_time: Option<DateTime<chrono::FixedOffset>>,
    pub date: Option<NaiveDate>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EntryPoint {
    pub entry_point_type: Option<String>,
    pub uri: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConferenceData {
    #[serde(default)]
    pub entry_points: Vec<EntryPoint>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Attendee {
    #[serde(rename = "self", default)]
    pub is_self: bool,
    pub response_status: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GEvent {
    pub status: Option<String>,
    pub summary: Option<String>,
    pub start: Option<GTime>,
    pub end: Option<GTime>,
    #[serde(rename = "iCalUID")]
    pub ical_uid: Option<String>,
    pub transparency: Option<String>,
    pub hangout_link: Option<String>,
    pub conference_data: Option<ConferenceData>,
    pub location: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub attendees: Vec<Attendee>,
    pub recurring_event_id: Option<String>,
    pub event_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsPage {
    #[serde(default)]
    items: Vec<GEvent>,
    next_page_token: Option<String>,
}

pub fn to_event(g: &GEvent, calendar: &str) -> Option<Event> {
    let (s, e) = (g.start.as_ref()?, g.end.as_ref()?);
    let when = match (s.date_time, e.date_time, s.date, e.date) {
        (Some(a), Some(b), _, _) => When::Timed {
            start: a.with_timezone(&Utc),
            end: b.with_timezone(&Utc),
        },
        (_, _, Some(a), Some(b)) => When::AllDay { start: a, end: b },
        _ => return None,
    };
    let my_response = g
        .attendees
        .iter()
        .find(|a| a.is_self)
        .and_then(|a| a.response_status.as_deref());
    let link = g
        .conference_data
        .as_ref()
        .and_then(|c| {
            c.entry_points
                .iter()
                .find(|p| p.entry_point_type.as_deref() == Some("video"))
        })
        .and_then(|p| p.uri.as_deref())
        .or(g.hangout_link.as_deref())
        .and_then(classify_url)
        .or_else(|| g.location.as_deref().and_then(find_meeting_link))
        .or_else(|| g.description.as_deref().and_then(find_meeting_link));
    Some(Event {
        source: Source::Google,
        calendar: calendar.to_string(),
        uid: g.ical_uid.clone(),
        title: g
            .summary
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(no title)".into()),
        when,
        status: match g.status.as_deref() {
            Some("cancelled") => EventStatus::Cancelled,
            Some("tentative") => EventStatus::Tentative,
            _ if matches!(my_response, Some("tentative" | "declined" | "needsAction")) => {
                EventStatus::Tentative
            }
            _ => EventStatus::Confirmed,
        },
        // Working-location entries ("Home", "Office") never block time.
        busy: if g.transparency.as_deref() == Some("transparent")
            || g.event_type.as_deref() == Some("workingLocation")
        {
            Busy::Free
        } else {
            Busy::Busy
        },
        meeting_link: link,
        recurring: g.recurring_event_id.is_some(),
    })
}

fn api_get<T: serde::de::DeserializeOwned>(
    ctx: &Ctx,
    token: &str,
    url: &str,
    query: &[(&str, String)],
) -> Result<Result<T, Verdict>> {
    let resp = ctx
        .http
        .get(url)
        .bearer_auth(token)
        .query(query)
        .send()
        .context("could not reach www.googleapis.com")?;
    let status = resp.status();
    let text = resp.text()?;
    if !status.is_success() {
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
            .unwrap_or_else(|| text.chars().take(300).collect());
        let mut v = Verdict::new(
            "Google",
            Outcome::Fail,
            format!("Signed in, but the Calendar API refused the request (HTTP {status})."),
        )
        .fact("API said", msg.clone());
        if msg.contains("has not been used") || msg.contains("is disabled") {
            v = v.hint("Enable the Google Calendar API in your Google Cloud project (APIs & Services > Library), wait a minute, and run again.");
        }
        if status == reqwest::StatusCode::FORBIDDEN && msg.contains("insufficient") {
            v = v.hint("The calendar.readonly permission was not granted. Run 'forget google' and sign in again, ticking the calendar box.");
        }
        return Ok(Err(v));
    }
    Ok(Ok(
        serde_json::from_str(&text).context("unexpected reply from the Calendar API")?
    ))
}

pub fn run(ctx: &Ctx, which: Calendars) -> Result<CheckResult> {
    let fail = |verdict| {
        Ok(CheckResult {
            verdict,
            events: vec![],
            warnings: vec![],
        })
    };
    let auth = match authenticate(ctx) {
        Ok(a) => a,
        Err(v) => return fail(v),
    };

    let mut calendars = Vec::new();
    let mut page_token: Option<String> = None;
    loop {
        let mut q = vec![("minAccessRole", "reader".to_string())];
        if let Some(t) = &page_token {
            q.push(("pageToken", t.clone()));
        }
        let page: CalendarList = match api_get(
            ctx,
            &auth.access_token,
            &format!("{API}/users/me/calendarList"),
            &q,
        )? {
            Ok(p) => p,
            Err(v) => return fail(v),
        };
        calendars.extend(page.items);
        page_token = page.next_page_token;
        if page_token.is_none() {
            break;
        }
    }
    let total_calendars = calendars.len();
    calendars.retain(|c| match which {
        Calendars::All => true,
        Calendars::Primary => c.primary,
        Calendars::Selected => c.selected || c.primary,
    });

    let mut events = Vec::new();
    let mut warnings = Vec::new();
    for cal in &calendars {
        let name = cal
            .summary_override
            .clone()
            .or_else(|| cal.summary.clone())
            .unwrap_or_else(|| cal.id.clone());
        let mut page_token: Option<String> = None;
        loop {
            let mut q = vec![
                ("timeMin", ctx.window.start.to_rfc3339()),
                ("timeMax", ctx.window.end.to_rfc3339()),
                ("singleEvents", "true".to_string()),
                ("orderBy", "startTime".to_string()),
                ("maxResults", "250".to_string()),
            ];
            if let Some(t) = &page_token {
                q.push(("pageToken", t.clone()));
            }
            let url = format!(
                "{API}/calendars/{}/events",
                url::form_urlencoded::byte_serialize(cal.id.as_bytes()).collect::<String>()
            );
            match api_get::<EventsPage>(ctx, &auth.access_token, &url, &q)? {
                Ok(p) => {
                    events.extend(
                        p.items
                            .iter()
                            .filter_map(|g| to_event(g, &format!("Google/{name}"))),
                    );
                    page_token = p.next_page_token;
                }
                Err(v) => {
                    warnings.push(format!(
                        "calendar {name:?}: {}",
                        v.facts.first().map(|f| f.1.as_str()).unwrap_or("refused")
                    ));
                    page_token = None;
                }
            }
            if page_token.is_none() {
                break;
            }
        }
    }
    events.sort_by_key(|e| e.when.sort_key());

    let days_since = (Utc::now() - auth.signed_in_at).num_days();
    let mut verdict = Verdict::new(
        "Google",
        Outcome::Pass,
        format!("The Calendar API returned {} events from {} of your {total_calendars} calendars for the next {} days.", events.len(), calendars.len(), ctx.days),
    )
    .fact("account", auth.account.clone().unwrap_or_else(|| "(unknown)".into()))
    .fact("sign-in", auth.how.clone())
    .fact("signed in interactively", format!("{} ({days_since} days ago)", auth.signed_in_at.format("%Y-%m-%d %H:%M UTC")));
    if let Some(s) = &auth.granted_scopes
        && !s.contains("calendar.readonly")
    {
        verdict.outcome = Outcome::Fail;
        verdict = verdict.hint("Google did not grant calendar.readonly. Run 'forget google', sign in again and tick the calendar permission.");
    }
    if auth.how.contains("no refresh token") {
        verdict.outcome = Outcome::Warn;
        verdict = verdict.hint("Without a refresh token you would sign in every hour. Remove the app at myaccount.google.com/permissions and sign in again.");
    }
    if days_since >= 8 && auth.how.starts_with("silent") {
        verdict = verdict
            .fact("refresh token lifetime", format!("still valid after {days_since} days"))
            .hint("This shows the OAuth app is In production: the 7-day Testing limit does not apply.");
    } else {
        verdict = verdict.hint("To prove the 7-day limit is gone, run 'clashless-phase0 --no-sign-in google' again 8 or more days after this sign-in.");
    }
    Ok(CheckResult {
        verdict,
        events,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_google_events() {
        let page: EventsPage =
            serde_json::from_str(include_str!("../tests/fixtures/google-events.json")).unwrap();
        let evs: Vec<Event> = page
            .items
            .iter()
            .filter_map(|g| to_event(g, "Google/me"))
            .collect();
        assert_eq!(evs.len(), 3);
        assert_eq!(
            evs[0].when,
            When::Timed {
                start: chrono::TimeZone::with_ymd_and_hms(&Utc, 2027, 1, 11, 12, 30, 0).unwrap(),
                end: chrono::TimeZone::with_ymd_and_hms(&Utc, 2027, 1, 11, 13, 30, 0).unwrap()
            }
        );
        assert_eq!(
            evs[0].meeting_link.as_ref().unwrap().provider,
            clashless_core::Provider::Meet
        );
        assert!(evs[0].recurring);
        assert_eq!(
            evs[1].status,
            EventStatus::Tentative,
            "needsAction counts as tentative"
        );
        assert!(evs[2].when.is_all_day());
        assert_eq!(evs[2].busy, Busy::Free);
    }

    #[test]
    fn testing_mode_hint_on_week_old_token() {
        let b = OAuthErrorBody {
            error: "invalid_grant".into(),
            error_description: Some("Token has been expired or revoked.".into()),
            error_codes: vec![],
        };
        let v = explain(&b, Some(7));
        assert!(v.facts.iter().any(|(_, val)| val.contains("Testing")));
    }
}
