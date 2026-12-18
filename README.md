# Clashless

Clashless is an open-source calendar aggregator: your personal Google calendar, your Microsoft work calendar (with Teams meetings) and your Proton calendar in one agenda, so meetings stop clashing. It is local-first and read-only to start with. The app will be Flutter with a Rust core, for Linux and Android.

This repository is at **Phase 0**: a set of feasibility checks that answer, with your real accounts, whether each source can be read the way the app needs. No app yet.

## Layout

```
crates/clashless-core/   Rust core that will grow into the app's engine:
                         event model, ICS parser with recurrence expansion,
                         time zone mapping, meeting link detection
spikes/phase0/           The clashless-phase0 command with the four checks
docs/phase0.md           One-time setup: Entra app, Google OAuth client, Proton link
```

## What each check proves

| Command | Proves | Pass means |
|---------|--------|------------|
| `microsoft` | Your own Entra app can sign in to your **work account** with delegated `Calendars.Read`, and Graph's `calendarView` returns the next 14 days. | Your company allows it. If consent is blocked, it says so with the AADSTS code and what to ask IT. |
| `google` | Your **own Google OAuth client** (Desktop app type) signs in with loopback PKCE and `calendar.readonly` reads the next 14 days. | The sign-in and API work. Run again with `--no-sign-in` after 8+ days to prove the client is *In production* and not hit by Google's 7-day token expiry. |
| `proton` | The **Proton share link** downloads and parses, with repeating events expanded (RRULE, EXDATE, moved and cancelled instances, time zones). | The agenda matches what Proton shows. |
| `proton-watch` | **How long** a new Proton event takes to appear in the share link. | It reports the delay as a range between two polls and logs every poll to CSV. |
| `teams` | Teams meetings from Graph carry a **join link** the app can show. | Every Teams meeting in the window has a link, ideally in `onlineMeeting.joinUrl`. |
| `all` | Runs the four in a row, prints one combined agenda and the **gate to Phase 1**. | |

## Quick start (Arch, fish)

You need Rust 1.88 or newer (`sudo pacman -S rustup` then `rustup default stable`, if you don't have it). Set up the three accounts first: [docs/phase0.md](docs/phase0.md).

```fish
cp .env.example .env          # then fill in the values; .env is git-ignored
cargo run -p clashless-phase0 -- doctor       # shows which settings are present, never their values
cargo run -p clashless-phase0 -- microsoft
cargo run -p clashless-phase0 -- teams
cargo run -p clashless-phase0 -- google
cargo run -p clashless-phase0 -- proton
cargo run -p clashless-phase0 -- proton-watch --match "Clashless lag test"
cargo run -p clashless-phase0 -- all
```

Instead of `.env` you can set values in the shell, for example `set -x CLASHLESS_GOOGLE_CLIENT_ID '...'`.

Options for every command: `--days 14`, `--tz Asia/Kolkata` (default: your system's zone), `--json`, `--show-cancelled`, `--no-sign-in` (use only a saved sign-in), `--token-store keyring|file|none`.

## Reading the output

Each check prints the events it found, grouped by day, then a verdict block:

```
== Google check: PASS ==
The Calendar API returned 23 events from 3 of your 5 calendars for the next 14 days.
  account: you@gmail.com
  sign-in: silent refresh with the saved token
  signed in interactively: 2026-12-18 14:30 UTC (9 days ago)
  -> what to do next, when there is something
```

| Verdict | Meaning |
|---------|---------|
| **PASS** | The question is answered yes. |
| **WARN** | It works, with something to note (an unknown time zone, an empty window, a link only in the meeting body). |
| **FAIL** | It does not work. The lines under it say why and what to do. The command exits with status 1. |
| **INCONCLUSIVE** | Not enough data to answer, for example no Teams meetings in the window, or the Proton test event never appeared. |

Tags in the agenda: `[repeats]` part of a series, `[tentative]` not accepted yet, `[free]` doesn't block time, `[Teams link]` / `[Meet link]` / `[Zoom link]` a join link was found.

## Secrets and privacy

- Refresh tokens go into the OS keyring (Secret Service: GNOME Keyring, KWallet or KeePassXC) under the service `clashless-phase0`. Without a keyring, use `--token-store file` (a mode 0600 file in `~/.local/share/clashless-phase0/`) or `--token-store none`.
- Client IDs and the Proton link come only from environment variables or `.env`. Nothing is hard-coded and `.gitignore` keeps `.env`, logs and downloaded `.ics` files out of git.
- Tokens are never printed. The Proton link is shown only as its host, because the rest of it is the key to your calendar.
- `cargo run -p clashless-phase0 -- forget all` deletes saved sign-ins; the command also says where to revoke the app on Google's and Microsoft's side.
- All traffic goes straight from your machine to Microsoft, Google and Proton. There is no server.

## Development

```fish
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all
```

The ICS parser is tested against a made-up Proton-style feed in `crates/clashless-core/tests/fixtures/`, covering weekly series with exceptions and moved instances, all-day events, floating times, Windows time zone names, DST changes and unknown zones. The Graph and Google mappings are tested against sample JSON responses.

## License

Apache License 2.0. See [LICENSE](LICENSE).
