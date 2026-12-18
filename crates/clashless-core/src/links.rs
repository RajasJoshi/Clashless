//! Meeting-link detection for Teams, Google Meet, Zoom and Webex.

use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Teams,
    Meet,
    Zoom,
    Webex,
}

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Provider::Teams => "Teams",
            Provider::Meet => "Meet",
            Provider::Zoom => "Zoom",
            Provider::Webex => "Webex",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeetingLink {
    pub provider: Provider,
    pub url: String,
}

static PATTERNS: LazyLock<Vec<(Provider, Regex)>> = LazyLock::new(|| {
    let p = |re: &str| Regex::new(re).expect("valid meeting-link regex");
    vec![
        // Work/school Teams and Teams (free). Also the newer short /meet/ links.
        (
            Provider::Teams,
            p(r#"https://teams\.(?:microsoft|live)\.com/(?:l/meetup-join/|meet/)[^\s"'<>]+"#),
        ),
        (
            Provider::Meet,
            p(r#"https://meet\.google\.com/[a-z]{3}-[a-z]{4}-[a-z]{3}(?:\?[^\s"'<>]*)?"#),
        ),
        (
            Provider::Zoom,
            p(r#"https://(?:[a-z0-9-]+\.)?zoom\.us/(?:j|my|w)/[^\s"'<>]+"#),
        ),
        (
            Provider::Webex,
            p(r#"https://[a-z0-9-]+\.webex\.com/[^\s"'<>]+"#),
        ),
    ]
});

/// Find the first meeting link in free text (a location, a description or an
/// HTML body). Teams is checked first because Teams invites often contain
/// other links too.
pub fn find_meeting_link(text: &str) -> Option<MeetingLink> {
    for (provider, re) in PATTERNS.iter() {
        if let Some(m) = re.find(text) {
            let url = m
                .as_str()
                .trim_end_matches(['.', ',', ')', ']', '>'])
                .to_string();
            return Some(MeetingLink {
                provider: *provider,
                url,
            });
        }
    }
    None
}

/// Classify a URL that a source already labelled as a meeting link
/// (for example Graph's `onlineMeeting.joinUrl` or Google's `hangoutLink`).
pub fn classify_url(url: &str) -> Option<MeetingLink> {
    find_meeting_link(url).or_else(|| {
        url.starts_with("https://").then(|| MeetingLink {
            provider: if url.contains("teams.") {
                Provider::Teams
            } else if url.contains("meet.google.") {
                Provider::Meet
            } else if url.contains("zoom.") {
                Provider::Zoom
            } else {
                Provider::Webex
            },
            url: url.to_string(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_teams_link_in_html_body() {
        let body = r#"<a href="https://teams.microsoft.com/l/meetup-join/19%3ameeting_abc%40thread.v2/0?context=%7b%22Tid%22%3a%22x%22%7d">Join</a>"#;
        let l = find_meeting_link(body).unwrap();
        assert_eq!(l.provider, Provider::Teams);
        assert!(
            l.url
                .starts_with("https://teams.microsoft.com/l/meetup-join/19%3ameeting_abc")
        );
        assert!(!l.url.contains('"'));
    }

    #[test]
    fn finds_new_style_teams_link() {
        let l =
            find_meeting_link("Join: https://teams.microsoft.com/meet/123456789?p=abc.").unwrap();
        assert_eq!(l.provider, Provider::Teams);
        assert_eq!(l.url, "https://teams.microsoft.com/meet/123456789?p=abc");
    }

    #[test]
    fn finds_meet_and_zoom() {
        assert_eq!(
            find_meeting_link("x https://meet.google.com/abc-defg-hij y")
                .unwrap()
                .provider,
            Provider::Meet
        );
        assert_eq!(
            find_meeting_link("https://us02web.zoom.us/j/123?pwd=x")
                .unwrap()
                .provider,
            Provider::Zoom
        );
    }

    #[test]
    fn no_link() {
        assert!(find_meeting_link("Room 4.12, second floor").is_none());
    }
}
