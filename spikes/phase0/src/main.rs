//! clashless-phase0: the Phase 0 feasibility checks for Clashless.
//!
//! Each check answers one question from the roadmap before any app code is
//! written. See README.md for what each verdict means.

mod config;
mod google;
mod microsoft;
mod oauth;
mod proton;
mod report;
mod tokens;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use chrono_tz::Tz;
use clap::{Parser, Subcommand, ValueEnum};
use clashless_core::Window;

use report::{CheckResult, Outcome};
use tokens::{Store, StoreKind};

#[derive(Parser)]
#[command(
    name = "clashless-phase0",
    version,
    about = "Phase 0 feasibility checks for Clashless (read-only)"
)]
struct Cli {
    /// How many days ahead to read.
    #[arg(long, global = true, default_value_t = 14, value_parser = clap::value_parser!(u32).range(1..=60))]
    days: u32,

    /// Time zone for display and for times without a zone (default: the system's).
    #[arg(long, global = true)]
    tz: Option<String>,

    /// Where to keep refresh tokens between runs.
    #[arg(long, global = true, value_enum, default_value_t = StoreKind::Keyring)]
    token_store: StoreKind,

    /// Print JSON instead of text.
    #[arg(long, global = true)]
    json: bool,

    /// Only use a saved sign-in; fail instead of asking you to sign in.
    #[arg(long = "no-sign-in", global = true)]
    no_sign_in: bool,

    /// Also list cancelled instances in the agenda.
    #[arg(long, global = true)]
    show_cancelled: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show which settings are present (never their values) and where tokens go.
    Doctor,
    /// Check 1: sign in to the Microsoft work account and list the window through Graph.
    Microsoft {
        #[arg(long, value_enum, default_value_t = microsoft::Flow::Device)]
        flow: microsoft::Flow,
    },
    /// Check 4: confirm Teams meetings from Graph carry a join link.
    Teams {
        #[arg(long, value_enum, default_value_t = microsoft::Flow::Device)]
        flow: microsoft::Flow,
    },
    /// Check 2: sign in to Google with your own OAuth client and list the window.
    Google {
        #[arg(long, value_enum, default_value_t = google::Calendars::Selected)]
        calendars: google::Calendars,
    },
    /// Check 3a: fetch the Proton share link, parse it and expand repeating events.
    Proton {
        /// Read a downloaded .ics file instead of the share link.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Check 3b: poll the Proton link and log when a new test event first appears.
    ProtonWatch {
        /// Text the test event's title contains (case does not matter).
        #[arg(long = "match", default_value = "Clashless lag test")]
        matching: String,
        /// Seconds between downloads (at least 30).
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(30..))]
        interval: u64,
        /// Give up after this many hours.
        #[arg(long, default_value_t = 24.0)]
        hours: f64,
        /// Keep polling after the event appears (to watch later edits).
        #[arg(long)]
        keep_going: bool,
        /// Folder for the CSV log (git ignores phase0-logs/).
        #[arg(long, default_value = "phase0-logs")]
        log_dir: PathBuf,
    },
    /// Run checks 1 to 4 in a row and print the Phase 1 gate.
    All {
        #[arg(long, value_enum, default_value_t = microsoft::Flow::Device)]
        flow: microsoft::Flow,
        #[arg(long, value_enum, default_value_t = google::Calendars::Selected)]
        calendars: google::Calendars,
    },
    /// Delete a saved sign-in.
    Forget {
        #[arg(value_enum)]
        which: Which,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Which {
    Google,
    Microsoft,
    All,
}

/// What every check needs.
pub struct Ctx {
    pub http: reqwest::blocking::Client,
    pub store: Store,
    pub tz: Tz,
    pub window: Window,
    pub days: u32,
    pub json: bool,
    pub interactive: bool,
}

fn system_tz() -> Tz {
    iana_time_zone::get_timezone()
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(chrono_tz::UTC)
}

fn main() -> ExitCode {
    // Settings may live in a .env file next to where you run the checks.
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let tz = match &cli.tz {
        Some(t) => t
            .parse::<Tz>()
            .map_err(|e| anyhow::anyhow!("--tz {t:?}: {e}"))?,
        None => system_tz(),
    };
    let ctx = Ctx {
        http: reqwest::blocking::Client::builder()
            .user_agent(concat!("clashless-phase0/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(60))
            .build()
            .context("could not set up HTTPS")?,
        store: Store::new(cli.token_store),
        tz,
        window: Window::next_days(Utc::now(), cli.days),
        days: cli.days,
        json: cli.json,
        interactive: !cli.no_sign_in,
    };
    let show = |r: &CheckResult| report::emit(r, ctx.tz, ctx.json, cli.show_cancelled);
    let code = |results: &[&CheckResult]| {
        if results.iter().any(|r| r.verdict.outcome == Outcome::Fail) {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    };

    match cli.cmd {
        Cmd::Doctor => {
            doctor(&ctx);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Microsoft { flow } => {
            let (m, _, _) = microsoft::run_both(&ctx, flow)?;
            show(&m);
            Ok(code(&[&m]))
        }
        Cmd::Teams { flow } => {
            let (_, t, rows) = microsoft::run_both(&ctx, flow)?;
            if !ctx.json {
                microsoft::print_teams_rows(&rows);
            }
            show(&t);
            Ok(code(&[&t]))
        }
        Cmd::Google { calendars } => {
            let g = google::run(&ctx, calendars)?;
            show(&g);
            Ok(code(&[&g]))
        }
        Cmd::Proton { file } => {
            let p = proton::run(&ctx, proton::Input::resolve(file)?)?;
            show(&p);
            Ok(code(&[&p]))
        }
        Cmd::ProtonWatch {
            matching,
            interval,
            hours,
            keep_going,
            log_dir,
        } => {
            let url = config::require(config::PROTON_ICS_URL, "Proton Calendar share link")?;
            let opts = proton::WatchOptions {
                matching,
                interval: Duration::from_secs(interval),
                max_duration: Duration::from_secs_f64((hours.max(0.01)) * 3600.0),
                keep_going,
                log_dir,
            };
            let w = proton::watch(&ctx, &url, &opts)?;
            show(&w);
            Ok(code(&[&w]))
        }
        Cmd::All { flow, calendars } => {
            let (m, t, rows) = microsoft::run_both(&ctx, flow)?;
            let g = google::run(&ctx, calendars)?;
            let p = match proton::Input::resolve(None) {
                Ok(input) => proton::run(&ctx, input)?,
                Err(e) => CheckResult {
                    verdict: report::Verdict::new("Proton", Outcome::Fail, format!("{e:#}")),
                    events: vec![],
                    warnings: vec![],
                },
            };
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "microsoft": m, "teams": t, "google": g, "proton": p })
                    )?
                );
            } else {
                let mut all: Vec<_> = m
                    .events
                    .iter()
                    .chain(&g.events)
                    .chain(&p.events)
                    .cloned()
                    .collect();
                all.sort_by_key(|e| e.when.sort_key());
                println!("Combined agenda, next {} days ({}):", ctx.days, ctx.tz);
                report::print_agenda(&all, ctx.tz, cli.show_cancelled);
                microsoft::print_teams_rows(&rows);
                for r in [&m, &t, &g, &p] {
                    r.verdict.print();
                }
                print_gate(&m, &g, &p);
            }
            Ok(code(&[&m, &t, &g, &p]))
        }
        Cmd::Forget { which } => {
            let names: &[&str] = match which {
                Which::Google => &["google"],
                Which::Microsoft => &["microsoft"],
                Which::All => &["google", "microsoft"],
            };
            for n in names {
                let had = ctx.store.forget(n)?;
                println!(
                    "{n}: {}",
                    if had {
                        "saved sign-in deleted"
                    } else {
                        "nothing was saved"
                    }
                );
            }
            if matches!(which, Which::Google | Which::All) {
                println!(
                    "To also revoke Google's side, remove the app at https://myaccount.google.com/permissions"
                );
            }
            if matches!(which, Which::Microsoft | Which::All) {
                println!(
                    "To also revoke Microsoft's side, remove the app at https://myapps.microsoft.com (Manage your applications)"
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_gate(m: &CheckResult, g: &CheckResult, p: &CheckResult) {
    let ok = |r: &CheckResult| matches!(r.verdict.outcome, Outcome::Pass | Outcome::Warn);
    let met = ok(m) && ok(g) && ok(p);
    println!("\n== Gate to Phase 1 ==");
    println!(
        "Google and Microsoft both return events, and the Proton link parses: {}",
        if met { "MET" } else { "NOT MET" }
    );
    println!(
        "The Proton delay still needs 'proton-watch', and you deciding the measured delay is acceptable."
    );
}

fn doctor(ctx: &Ctx) {
    println!("clashless-phase0 {}", env!("CARGO_PKG_VERSION"));
    println!("\nSettings (values are never printed):");
    for (name, what) in config::ALL {
        let state = if config::get(name).is_some() {
            "set"
        } else {
            "not set"
        };
        println!("  {name:<32} {state:<8} {what}");
    }
    if std::path::Path::new(".env").exists() {
        println!("  (a .env file in this folder was read)");
    }
    println!("\nToken store: {}", ctx.store.describe());
    for p in ["microsoft", "google"] {
        match ctx.store.load(p) {
            Ok(Some(s)) => println!(
                "  {p}: saved sign-in for {} from {}",
                s.account.as_deref().unwrap_or("(unknown account)"),
                s.signed_in_at.format("%Y-%m-%d %H:%M UTC")
            ),
            Ok(None) => println!("  {p}: no saved sign-in"),
            Err(e) => println!("  {p}: could not read ({e:#})"),
        }
    }
    println!(
        "\nTime zone: {} | Window: {} to {} UTC",
        ctx.tz,
        ctx.window.start.format("%Y-%m-%d %H:%M"),
        ctx.window.end.format("%Y-%m-%d %H:%M")
    );
    let _ = ctx.store.kind();
}
