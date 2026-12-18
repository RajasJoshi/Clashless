//! Settings come from environment variables, or from a `.env` file in the
//! current directory (which .gitignore keeps out of the repository).

use anyhow::{Result, bail};

pub const MS_CLIENT_ID: &str = "CLASHLESS_MS_CLIENT_ID";
pub const MS_TENANT: &str = "CLASHLESS_MS_TENANT";
pub const GOOGLE_CLIENT_ID: &str = "CLASHLESS_GOOGLE_CLIENT_ID";
pub const GOOGLE_CLIENT_SECRET: &str = "CLASHLESS_GOOGLE_CLIENT_SECRET";
pub const PROTON_ICS_URL: &str = "CLASHLESS_PROTON_ICS_URL";

pub const ALL: &[(&str, &str)] = &[
    (
        MS_CLIENT_ID,
        "Application (client) ID of your Entra app registration",
    ),
    (
        MS_TENANT,
        "optional: tenant ID or domain; default 'organizations' (any work or school account)",
    ),
    (
        GOOGLE_CLIENT_ID,
        "client ID of your Google Cloud OAuth client (Desktop app type)",
    ),
    (
        GOOGLE_CLIENT_SECRET,
        "the 'client secret' Google issues with Desktop clients (not really secret, but keep it out of git)",
    ),
    (
        PROTON_ICS_URL,
        "Proton Calendar share link (full view); it contains the key to your calendar",
    ),
];

pub fn get(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn require(name: &str, what: &str) -> Result<String> {
    match get(name) {
        Some(v) => Ok(v),
        None => bail!(
            "{name} is not set ({what}).\n\
             Set it in fish with:  set -x {name} '...'\n\
             or put {name}=... in a .env file in the folder you run from (see .env.example).\n\
             Setup steps: docs/phase0.md"
        ),
    }
}

/// Show a secret URL without its path and query: the Proton link's query
/// holds the key that decrypts the calendar.
pub fn redact_url(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(p) => format!(
            "{}://{}/… (rest hidden)",
            p.scheme(),
            p.host_str().unwrap_or("?")
        ),
        Err(_) => "(not a valid URL)".into(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn redacts_everything_after_host() {
        let r = super::redact_url(
            "https://calendar.proton.me/api/calendar/v1/url/AbC/calendar.ics?CacheKey=x&PassphraseKey=secret",
        );
        assert_eq!(r, "https://calendar.proton.me/… (rest hidden)");
        assert!(!r.contains("secret"));
    }
}
