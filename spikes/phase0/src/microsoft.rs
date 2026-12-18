//! Checks 1 and 4: the Microsoft work account through Microsoft Graph, and
//! Teams join links in what Graph returns.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::{NaiveDate, NaiveDateTime, Utc};
use clashless_core::links::classify_url;
use clashless_core::{Busy, Event, EventStatus, Provider, Source, When, find_meeting_link};
use serde::Deserialize;

use crate::Ctx;
use crate::config::{self, MS_CLIENT_ID, MS_TENANT};
use crate::oauth::{self, DeviceCode, OAuthErrorBody, Pkce, Redirect, TokenError, TokenResponse};
use crate::report::{CheckResult, Outcome, Verdict};
use crate::tokens::Saved;

const PROVIDER: &str = "microsoft";
pub const SCOPES: &str = "openid profile offline_access https://graph.microsoft.com/Calendars.Read";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// The tenant ID Microsoft uses for personal (consumer) accounts.
const CONSUMER_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Flow {
    /// Show a code to enter at microsoft.com/devicelogin (works over SSH too).
    Device,
    /// Open the browser and catch the redirect on http://localhost (PKCE).
    Browser,
}

/// Who signed in, and how.
#[derive(Debug, Clone, Default)]
pub struct Auth {
    pub access_token: String,
    pub account: Option<String>,
    pub tenant: Option<String>,
    pub how: String,
}

fn authority(tenant: &str) -> String {
    format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0")
}

/// Turn a Microsoft identity platform error into a verdict a person can act on.
pub fn explain(body: &OAuthErrorBody, client_id: &str) -> Verdict {
    let code = body.aadsts();
    let desc = body.short_description();
    let ask_it = format!(
        "Ask IT to grant admin consent for this app: client ID {client_id}, delegated Microsoft Graph permission Calendars.Read (plus openid, profile, offline_access). \
         The steps to send them are in docs/phase0.md, section 'If your company blocks consent'."
    );
    let v = |summary: &str| {
        let mut v = Verdict::new("Microsoft", Outcome::Fail, summary.to_string())
            .fact("server said", desc.clone());
        if let Some(c) = code {
            v = v.fact("error code", format!("AADSTS{c}"));
        }
        v
    };
    match (code, body.error.as_str()) {
        (Some(90094 | 90095), _) => v("Your company requires an administrator to approve this app before you can use it (user consent is turned off).")
            .fact("user consent", "blocked by tenant policy")
            .hint(ask_it)
            .hint("Fallback from the roadmap: an Outlook 'publish calendar' ICS link, if your company allows publishing."),
        (Some(65001), _) => v("Nobody has consented to this app's permissions in your company's directory yet.")
            .hint("Run the check again with --flow browser; a consent screen should appear. If you see 'Need admin approval' instead, user consent is blocked.")
            .hint(ask_it),
        (Some(65004), _) | (None, "authorization_declined") => v("The sign-in was declined on the consent or sign-in page.")
            .hint("If you declined by mistake, run the check again and accept.")
            .hint(format!("If the page said 'Need admin approval' or 'Approval required', your company blocks user consent. {ask_it}")),
        (_, "expired_token") => v("The sign-in code expired before the sign-in finished.")
            .hint("Run the check again and finish within 15 minutes.")
            .hint("If the browser page stopped at 'Need admin approval', that is the answer for Phase 0: user consent is blocked.")
            .hint(ask_it),
        (Some(700016), _) => v("Your company's directory does not know this app.")
            .hint("In the app registration, set 'Supported account types' to 'Accounts in any organizational directory (multitenant)', or register it inside your work tenant.")
            .hint(format!("Check that {MS_CLIENT_ID} holds the Application (client) ID, not the object ID.")),
        (Some(7000218), _) => v("The app is not set up as a public client.")
            .hint("In Entra > App registrations > your app > Authentication, set 'Allow public client flows' to Yes (needed for the device code flow)."),
        (Some(50011 | 500113 | 50059), _) => v("The redirect address or tenant is not set up as the check expects.")
            .hint("Add the platform 'Mobile and desktop applications' with redirect URI http://localhost (no port) under Authentication.")
            .hint(format!("If the message mentions the tenant, set {MS_TENANT} to your company's domain or tenant ID.")),
        (Some(53003), _) => v("A Conditional Access policy blocked the sign-in.")
            .hint("This is a company rule about devices, apps or locations. Only IT can allow it; give them the client ID and the error code."),
        (Some(53000 | 53001 | 530003), _) => v("Your company only allows sign-ins from managed or compliant devices.")
            .hint("Try from a company-managed computer. Otherwise only IT can change this; give them the error code."),
        (Some(50105), _) => v("The app requires users to be assigned, and you are not.")
            .hint("Ask IT or the app owner to assign your account to the app in Enterprise applications."),
        (Some(50020 | 50034 | 90072 | 50126), _) => v("This account cannot sign in to this tenant.")
            .hint("Use your work account (name@company.com), not a personal Microsoft account.")
            .hint(format!("If you set {MS_TENANT}, check it is your company's domain or tenant ID.")),
        (_, "invalid_grant") => v("The saved sign-in is no longer valid (expired, revoked or a password change).")
            .hint(format!("Run 'clashless-phase0 forget {PROVIDER}' and sign in again.")),
        _ => v("Sign-in failed.").hint("Look up the error code at https://login.microsoftonline.com/error and record it in the Phase 0 notes."),
    }
}

fn refresh(
    ctx: &Ctx,
    client_id: &str,
    tenant: &str,
    saved: &Saved,
) -> Result<TokenResponse, TokenError> {
    oauth::post_form(
        &ctx.http,
        &format!("{}/token", authority(tenant)),
        &[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", &saved.refresh_token),
            ("scope", SCOPES),
        ],
    )
}

fn sign_in_device(ctx: &Ctx, client_id: &str, tenant: &str) -> Result<TokenResponse, TokenError> {
    let dc: DeviceCode = oauth::post_form(
        &ctx.http,
        &format!("{}/devicecode", authority(tenant)),
        &[("client_id", client_id), ("scope", SCOPES)],
    )?;
    eprintln!(
        "\n{}\n",
        dc.message.clone().unwrap_or_else(|| format!(
            "Open {} and enter the code {}",
            dc.verification_uri, dc.user_code
        ))
    );
    eprintln!("Waiting for you to finish signing in (Ctrl-C to stop)...");
    oauth::poll_device_code(
        &ctx.http,
        &format!("{}/token", authority(tenant)),
        client_id,
        &dc,
    )
}

fn sign_in_browser(ctx: &Ctx, client_id: &str, tenant: &str) -> Result<TokenResponse, TokenError> {
    let other = |e: anyhow::Error| TokenError::Other(e);
    let pkce = Pkce::new().map_err(other)?;
    let state = oauth::random_token(16).map_err(other)?;
    let lb = oauth::Loopback::bind().map_err(other)?;
    let redirect = lb.redirect_uri("localhost");
    let mut url = url::Url::parse(&format!("{}/authorize", authority(tenant)))
        .map_err(|e| other(e.into()))?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect)
        .append_pair("response_mode", "query")
        .append_pair("scope", SCOPES)
        .append_pair("state", &state)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "select_account");
    oauth::open_browser(url.as_str());
    match lb.wait(&state, Duration::from_secs(300)).map_err(other)? {
        Redirect::Error { error, description } => Err(TokenError::OAuth(OAuthErrorBody {
            error,
            error_description: description,
            error_codes: vec![],
        })),
        Redirect::Code(code) => oauth::post_form(
            &ctx.http,
            &format!("{}/token", authority(tenant)),
            &[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", &code),
                ("redirect_uri", &redirect),
                ("code_verifier", &pkce.verifier),
                ("scope", SCOPES),
            ],
        ),
    }
}

/// Get an access token: silently from a saved refresh token when possible,
/// otherwise by signing in.
pub fn authenticate(ctx: &Ctx, flow: Flow) -> Result<Auth, Verdict> {
    let client_id = config::require(MS_CLIENT_ID, "Entra app client ID")
        .map_err(|e| Verdict::new("Microsoft", Outcome::Fail, format!("{e:#}")))?;
    let tenant = config::get(MS_TENANT).unwrap_or_else(|| "organizations".into());

    let saved = match ctx.store.load(PROVIDER) {
        Ok(s) => s.filter(|s| s.client_id == client_id),
        Err(e) => {
            eprintln!("note: {e:#}");
            None
        }
    };

    let (tokens, how, signed_in_at) = match saved
        .as_ref()
        .map(|s| (s, refresh(ctx, &client_id, &tenant, s)))
    {
        Some((s, Ok(t))) => (
            t,
            "silent refresh with the saved token".to_string(),
            s.signed_in_at,
        ),
        other => {
            if let Some((_, Err(e))) = &other {
                eprintln!("The saved Microsoft sign-in did not work ({e}); signing in again.");
            }
            if !ctx.interactive {
                return Err(Verdict::new(
                    "Microsoft",
                    Outcome::Fail,
                    "No usable saved sign-in, and --no-sign-in was given.",
                ));
            }
            let r = match flow {
                Flow::Device => sign_in_device(ctx, &client_id, &tenant),
                Flow::Browser => sign_in_browser(ctx, &client_id, &tenant),
            };
            match r {
                Ok(t) => (
                    t,
                    format!("new sign-in ({flow:?} flow)").to_lowercase(),
                    Utc::now(),
                ),
                Err(TokenError::OAuth(b)) => return Err(explain(&b, &client_id)),
                Err(TokenError::Other(e)) => {
                    return Err(Verdict::new(
                        "Microsoft",
                        Outcome::Fail,
                        format!("Sign-in failed: {e:#}"),
                    ));
                }
            }
        }
    };

    let claims = tokens.id_token.as_deref().and_then(oauth::jwt_claims);
    let account = claims
        .as_ref()
        .and_then(|c| c.get("preferred_username").or_else(|| c.get("email")))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| saved.as_ref().and_then(|s| s.account.clone()));
    let tid = claims
        .as_ref()
        .and_then(|c| c.get("tid"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    if let Some(rt) = &tokens.refresh_token {
        let s = Saved {
            refresh_token: rt.clone(),
            signed_in_at,
            client_id: client_id.clone(),
            account: account.clone(),
        };
        if let Err(e) = ctx.store.save(PROVIDER, &s) {
            eprintln!("warning: the sign-in worked but could not be saved: {e:#}");
        }
    }

    Ok(Auth {
        access_token: tokens.access_token,
        account,
        tenant: tid,
        how,
    })
}

// ---- Graph -----------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct GraphTime {
    #[serde(rename = "dateTime")]
    pub date_time: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OnlineMeeting {
    pub join_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Body {
    #[allow(dead_code)] // kept in --json dumps later; the Prefer header asks for text
    pub content_type: Option<String>,
    pub content: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ResponseStatus {
    pub response: Option<String>,
}

/// The fields of a Graph event that the checks read.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GraphEvent {
    pub subject: Option<String>,
    pub start: Option<GraphTime>,
    pub end: Option<GraphTime>,
    #[serde(default)]
    pub is_all_day: bool,
    #[serde(default)]
    pub is_cancelled: bool,
    pub show_as: Option<String>,
    #[serde(rename = "iCalUId")]
    pub ical_uid: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub is_online_meeting: bool,
    pub online_meeting_provider: Option<String>,
    pub online_meeting: Option<OnlineMeeting>,
    pub online_meeting_url: Option<String>,
    pub location: Option<Location>,
    pub body: Option<Body>,
    pub response_status: Option<ResponseStatus>,
}

#[derive(Debug, Deserialize)]
struct Page {
    value: Vec<GraphEvent>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphErrorEnvelope {
    error: GraphError,
}

#[derive(Debug, Deserialize)]
struct GraphError {
    code: String,
    message: String,
}

const SELECT: &str = "subject,start,end,isAllDay,isCancelled,showAs,iCalUId,type,isOnlineMeeting,\
onlineMeetingProvider,onlineMeeting,onlineMeetingUrl,location,body,responseStatus";

fn parse_graph_time(t: &GraphTime) -> Option<NaiveDateTime> {
    // With Prefer: outlook.timezone="UTC" Graph sends "2027-01-11T04:00:00.0000000".
    NaiveDateTime::parse_from_str(t.date_time.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S%.f").ok()
}

/// The meeting link Graph labels as such, else one found in the location or body.
pub fn link_of(g: &GraphEvent) -> Option<clashless_core::MeetingLink> {
    g.online_meeting
        .as_ref()
        .and_then(|m| m.join_url.as_deref())
        .or(g.online_meeting_url.as_deref())
        .filter(|u| !u.is_empty())
        .and_then(classify_url)
        .or_else(|| {
            g.location
                .as_ref()
                .and_then(|l| l.display_name.as_deref())
                .and_then(find_meeting_link)
        })
        .or_else(|| {
            g.body
                .as_ref()
                .and_then(|b| b.content.as_deref())
                .and_then(find_meeting_link)
        })
}

/// Map one Graph event onto the normalized model.
pub fn to_event(g: &GraphEvent, calendar: &str) -> Option<Event> {
    let (s, e) = (
        parse_graph_time(g.start.as_ref()?)?,
        parse_graph_time(g.end.as_ref()?)?,
    );
    let when = if g.is_all_day {
        let (sd, ed): (NaiveDate, NaiveDate) = (s.date(), e.date());
        When::AllDay {
            start: sd,
            end: if ed > sd { ed } else { sd.succ_opt()? },
        }
    } else {
        When::Timed {
            start: s.and_utc(),
            end: e.and_utc(),
        }
    };
    let show_as = g.show_as.as_deref().unwrap_or("busy");
    let declined = g
        .response_status
        .as_ref()
        .and_then(|r| r.response.as_deref())
        == Some("declined");
    Some(Event {
        source: Source::Microsoft,
        calendar: calendar.to_string(),
        uid: g.ical_uid.clone(),
        title: g
            .subject
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(no title)".into()),
        when,
        status: if g.is_cancelled {
            EventStatus::Cancelled
        } else if show_as == "tentative" || declined {
            EventStatus::Tentative
        } else {
            EventStatus::Confirmed
        },
        busy: if show_as == "free" || show_as == "workingElsewhere" {
            Busy::Free
        } else {
            Busy::Busy
        },
        meeting_link: link_of(g),
        recurring: matches!(g.kind.as_deref(), Some("occurrence" | "exception")),
    })
}

fn graph_error_verdict(status: reqwest::StatusCode, text: &str) -> Verdict {
    let parsed = serde_json::from_str::<GraphErrorEnvelope>(text).ok();
    let (code, message) = parsed
        .map(|e| (e.error.code, e.error.message))
        .unwrap_or_else(|| (status.to_string(), text.chars().take(300).collect()));
    let mut v = Verdict::new(
        "Microsoft",
        Outcome::Fail,
        format!("Signed in, but Graph refused the calendar request (HTTP {status})."),
    )
    .fact("Graph error", format!("{code}: {message}"));
    if code.contains("MailboxNotEnabledForRESTAPI")
        || message.contains("on-premise")
        || code == "ResourceNotFound"
    {
        v = v.hint("Your mailbox may be on an on-premises Exchange server, or not licensed for Exchange Online. Graph cannot read those. Ask IT where your mailbox lives.");
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        v = v.hint("The token lacks Calendars.Read, or a company policy limits Graph access for this app. Check the app's API permissions.");
    }
    v
}

/// Fetch the window from the default calendar with calendarView (recurring
/// series come back already expanded into instances).
pub fn fetch_calendar_view(ctx: &Ctx, token: &str) -> Result<Result<Vec<GraphEvent>, Verdict>> {
    let fmt = |t: chrono::DateTime<Utc>| t.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let mut next = Some(
        url::Url::parse_with_params(
            &format!("{GRAPH}/me/calendarView"),
            &[
                ("startDateTime", fmt(ctx.window.start)),
                ("endDateTime", fmt(ctx.window.end)),
                ("$select", SELECT.to_string()),
                ("$orderby", "start/dateTime".to_string()),
                ("$top", "100".to_string()),
            ],
        )?
        .to_string(),
    );
    let mut all = Vec::new();
    let mut pages = 0;
    while let Some(url) = next.take() {
        pages += 1;
        if pages > 50 {
            return Err(anyhow!("stopped after 50 pages from Graph"));
        }
        let mut attempt = 0;
        let resp = loop {
            attempt += 1;
            let resp = ctx
                .http
                .get(&url)
                .bearer_auth(token)
                .header(
                    "Prefer",
                    "outlook.timezone=\"UTC\", outlook.body-content-type=\"text\"",
                )
                .send()
                .context("could not reach graph.microsoft.com")?;
            if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS && attempt < 3 {
                let wait = resp
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(5);
                eprintln!("Graph asked us to slow down; waiting {wait}s.");
                std::thread::sleep(Duration::from_secs(wait.min(60)));
                continue;
            }
            break resp;
        };
        let status = resp.status();
        let text = resp.text()?;
        if !status.is_success() {
            return Ok(Err(graph_error_verdict(status, &text)));
        }
        let page: Page = serde_json::from_str(&text).context("unexpected reply from Graph")?;
        all.extend(page.value);
        next = page.next;
    }
    Ok(Ok(all))
}

fn base_facts(v: Verdict, auth: &Auth) -> Verdict {
    let mut v = v
        .fact(
            "account",
            auth.account
                .clone()
                .unwrap_or_else(|| "(not in token)".into()),
        )
        .fact("sign-in", auth.how.clone());
    if let Some(t) = &auth.tenant {
        v = v.fact("tenant ID", t.clone());
    }
    v
}

/// Checks 1 and 4 from one sign-in and one Graph request: the calendar
/// check, the Teams check, and the Teams rows for the table.
pub fn run_both(ctx: &Ctx, flow: Flow) -> Result<(CheckResult, CheckResult, Vec<TeamsRow>)> {
    let failed = |v: Verdict| {
        let mut t = v.clone();
        t.check = "Teams".into();
        t.outcome = Outcome::Inconclusive;
        t.summary = format!("Not checked: the Microsoft check failed. {}", t.summary);
        Ok((
            CheckResult {
                verdict: v,
                events: vec![],
                warnings: vec![],
            },
            CheckResult {
                verdict: t,
                events: vec![],
                warnings: vec![],
            },
            vec![],
        ))
    };
    let auth = match authenticate(ctx, flow) {
        Ok(a) => a,
        Err(v) => return failed(v),
    };
    let raw = match fetch_calendar_view(ctx, &auth.access_token)? {
        Ok(r) => r,
        Err(v) => return failed(base_facts(v, &auth)),
    };
    let events: Vec<Event> = raw
        .iter()
        .filter_map(|g| to_event(g, "Microsoft (work)"))
        .collect();
    let skipped = raw.len() - events.len();
    let mut verdict = Verdict::new(
        "Microsoft",
        Outcome::Pass,
        format!(
            "Graph returned {} events for the next {} days from your default work calendar.",
            events.len(),
            ctx.days
        ),
    );
    verdict = base_facts(verdict, &auth);
    if auth.tenant.as_deref() == Some(CONSUMER_TENANT) {
        verdict.outcome = Outcome::Warn;
        verdict = verdict.hint("This is a personal Microsoft account, not the work account. Sign in again with the work account (run 'forget microsoft' first).");
    }
    if events.is_empty() {
        verdict.outcome = Outcome::Warn;
        verdict = verdict.hint("Sign-in and Graph work, but the window is empty. Add a test meeting to confirm events come through.");
    }
    if auth.how.starts_with("new") {
        verdict = verdict.hint("Run the check again tomorrow with --no-sign-in: it should work silently. That shows refresh tokens survive.");
    }
    let mut warnings = Vec::new();
    if skipped > 0 {
        warnings.push(format!(
            "{skipped} events had dates the check could not read"
        ));
    }

    let (tv, rows) = teams_verdict(&raw, ctx.days);
    let teams_events = raw
        .iter()
        .filter(|g| !g.is_cancelled && rows.iter().any(|r| Some(&r.title) == g.subject.as_ref()))
        .filter_map(|g| to_event(g, "Microsoft (work)"))
        .collect();
    Ok((
        CheckResult {
            verdict,
            events,
            warnings,
        },
        CheckResult {
            verdict: base_facts(tv, &auth),
            events: teams_events,
            warnings: vec![],
        },
        rows,
    ))
}

/// Print the Teams table (times in UTC, as Graph sent them).
pub fn print_teams_rows(rows: &[TeamsRow]) {
    if rows.is_empty() {
        return;
    }
    println!("\nTeams meetings (start in UTC):");
    println!("  {:<17} {:<8} {:<6} title", "start", "joinUrl", "body");
    for r in rows {
        println!(
            "  {:<17} {:<8} {:<6} {}",
            r.start.replace('T', " "),
            if r.join_url { "yes" } else { "no" },
            if r.link_in_body { "yes" } else { "no" },
            r.title
        );
    }
}

/// One Teams meeting as the Teams check sees it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TeamsRow {
    pub title: String,
    pub start: String,
    pub provider_field: Option<String>,
    pub is_online_meeting: bool,
    pub join_url: bool,
    pub link_in_body: bool,
}

fn is_teams_link(text: Option<&str>) -> bool {
    text.and_then(find_meeting_link)
        .is_some_and(|l| l.provider == Provider::Teams)
}

/// Check 4: do Teams meetings carry a usable join link?
pub fn teams_verdict(raw: &[GraphEvent], days: u32) -> (Verdict, Vec<TeamsRow>) {
    let rows: Vec<TeamsRow> = raw
        .iter()
        .filter(|g| !g.is_cancelled)
        .filter(|g| {
            g.online_meeting_provider.as_deref() == Some("teamsForBusiness")
                || g.is_online_meeting
                || is_teams_link(g.body.as_ref().and_then(|b| b.content.as_deref()))
                || is_teams_link(g.location.as_ref().and_then(|l| l.display_name.as_deref()))
        })
        .map(|g| TeamsRow {
            title: g.subject.clone().unwrap_or_default(),
            start: g
                .start
                .as_ref()
                .map(|t| t.date_time.chars().take(16).collect())
                .unwrap_or_default(),
            provider_field: g.online_meeting_provider.clone(),
            is_online_meeting: g.is_online_meeting,
            join_url: g
                .online_meeting
                .as_ref()
                .and_then(|m| m.join_url.as_deref())
                .or(g.online_meeting_url.as_deref())
                .is_some_and(|u| !u.is_empty()),
            link_in_body: is_teams_link(g.body.as_ref().and_then(|b| b.content.as_deref())),
        })
        .collect();

    let with_url = rows.iter().filter(|r| r.join_url).count();
    let body_only = rows
        .iter()
        .filter(|r| !r.join_url && r.link_in_body)
        .count();
    let none = rows
        .iter()
        .filter(|r| !r.join_url && !r.link_in_body)
        .count();

    let verdict = if rows.is_empty() {
        Verdict::new("Teams", Outcome::Inconclusive, format!("No Teams meetings in the next {days} days, so there was nothing to check."))
            .hint("Create a Teams meeting in Outlook or Teams inside the window and run this check again.")
            .hint("If you can, also accept a Teams invite organized by someone outside your company: those often carry the link only in the body.")
    } else if none == 0 {
        Verdict::new("Teams", Outcome::Pass, format!("All {} Teams meetings carry a join link.", rows.len()))
    } else {
        Verdict::new(
            "Teams",
            Outcome::Warn,
            format!("{none} of {} Teams meetings have no join link the app can find.", rows.len()),
        )
        .hint("Open those meetings in Outlook and check where the link is (for example a dial-in only or a link in an attachment), and note it for Phase 1.")
    }
    .fact("link in onlineMeeting.joinUrl", with_url.to_string())
    .fact("link only in the body", body_only.to_string())
    .fact("no link found", none.to_string());
    (verdict, rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<GraphEvent> {
        let page: Page =
            serde_json::from_str(include_str!("../tests/fixtures/graph-calendarview.json"))
                .unwrap();
        page.value
    }

    #[test]
    fn maps_graph_events() {
        let evs: Vec<Event> = sample()
            .iter()
            .filter_map(|g| to_event(g, "Work"))
            .collect();
        assert_eq!(evs.len(), 5);
        assert_eq!(evs[0].title, "Team sync");
        assert_eq!(
            evs[0].when,
            When::Timed {
                start: chrono::TimeZone::with_ymd_and_hms(&Utc, 2027, 1, 11, 4, 0, 0).unwrap(),
                end: chrono::TimeZone::with_ymd_and_hms(&Utc, 2027, 1, 11, 4, 30, 0).unwrap()
            }
        );
        assert!(evs[0].recurring);
        assert_eq!(
            evs[0].meeting_link.as_ref().unwrap().provider,
            Provider::Teams
        );
        assert!(evs[2].when.is_all_day());
        assert_eq!(evs[2].busy, Busy::Free);
        assert_eq!(evs[3].status, EventStatus::Cancelled);
    }

    #[test]
    fn teams_check_counts_link_locations() {
        let (v, rows) = teams_verdict(&sample(), 14);
        assert_eq!(rows.len(), 3, "{rows:#?}");
        assert_eq!(v.outcome, Outcome::Warn);
        let fact = |k: &str| v.facts.iter().find(|(f, _)| f == k).unwrap().1.clone();
        assert_eq!(fact("link in onlineMeeting.joinUrl"), "1");
        assert_eq!(fact("link only in the body"), "1");
        assert_eq!(fact("no link found"), "1");
    }

    #[test]
    fn teams_check_without_meetings_is_inconclusive() {
        let (v, _) = teams_verdict(&[], 14);
        assert_eq!(v.outcome, Outcome::Inconclusive);
    }

    #[test]
    fn explains_consent_block() {
        let b = OAuthErrorBody {
            error: "invalid_grant".into(),
            error_description: Some("AADSTS90094: The grant requires admin permission.".into()),
            error_codes: vec![90094],
        };
        let v = explain(&b, "11111111-2222-3333-4444-555555555555");
        assert_eq!(v.outcome, Outcome::Fail);
        assert!(
            v.facts
                .iter()
                .any(|(k, val)| k == "user consent" && val.contains("blocked"))
        );
        assert!(
            v.hints
                .iter()
                .any(|h| h.contains("11111111-2222-3333-4444-555555555555"))
        );
        let d = explain(
            &OAuthErrorBody {
                error: "authorization_declined".into(),
                ..Default::default()
            },
            "x",
        );
        assert!(d.summary.contains("declined"));
    }
}
