//! OAuth 2.0 pieces for a native app with no server: PKCE, a loopback
//! redirect listener, the device code flow and the token endpoint.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Random URL-safe string from `n` random bytes.
pub fn random_token(n: usize) -> Result<String> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| anyhow!("no system randomness: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// PKCE (RFC 7636) verifier and S256 challenge.
#[derive(Debug, Clone)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn new() -> Result<Self> {
        // 48 bytes -> 64 characters, inside the 43 to 128 that RFC 7636 allows.
        Ok(Self::from_verifier(random_token(48)?))
    }

    pub fn from_verifier(verifier: String) -> Self {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Self {
            verifier,
            challenge,
        }
    }
}

/// A successful token endpoint response. Never print it.
#[derive(Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: Option<i64>,
    pub scope: Option<String>,
    pub id_token: Option<String>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

/// An OAuth error body (RFC 6749 section 5.2), with Microsoft's extras.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct OAuthErrorBody {
    pub error: String,
    pub error_description: Option<String>,
    #[serde(default)]
    pub error_codes: Vec<i64>,
}

impl OAuthErrorBody {
    /// Microsoft's AADSTS number, from `error_codes` or the description.
    pub fn aadsts(&self) -> Option<i64> {
        if let Some(c) = self.error_codes.first() {
            return Some(*c);
        }
        let d = self.error_description.as_deref()?;
        let i = d.find("AADSTS")? + 6;
        let digits: String = d[i..].chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    }

    /// The first line of the description, without Microsoft's trace and
    /// correlation IDs.
    pub fn short_description(&self) -> String {
        self.error_description
            .as_deref()
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .split(" Trace ID:")
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    }
}

#[derive(Debug)]
pub enum TokenError {
    /// The server answered with an OAuth error.
    OAuth(OAuthErrorBody),
    /// Network or decoding trouble.
    Other(anyhow::Error),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::OAuth(b) => write!(f, "{}: {}", b.error, b.short_description()),
            TokenError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// POST a form to a token endpoint.
pub fn post_form<T: serde::de::DeserializeOwned>(
    http: &reqwest::blocking::Client,
    url: &str,
    form: &[(&str, &str)],
) -> Result<T, TokenError> {
    let resp = http
        .post(url)
        .header("Accept", "application/json")
        .form(form)
        .send()
        .map_err(|e| {
            TokenError::Other(anyhow!(e).context(format!("could not reach {}", host_of(url))))
        })?;
    let status = resp.status();
    let text = resp.text().map_err(|e| TokenError::Other(e.into()))?;
    if status.is_success() {
        serde_json::from_str(&text)
            .map_err(|e| TokenError::Other(anyhow!("unexpected reply from {} ({e})", host_of(url))))
    } else {
        match serde_json::from_str::<OAuthErrorBody>(&text) {
            Ok(body) if !body.error.is_empty() => Err(TokenError::OAuth(body)),
            _ => Err(TokenError::Other(anyhow!(
                "{} answered HTTP {status}: {}",
                host_of(url),
                text.chars().take(300).collect::<String>()
            ))),
        }
    }
}

pub fn host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "the server".into())
}

/// Read the payload of a JWT without checking its signature. Only for
/// showing which account signed in; never for any security decision.
pub fn jwt_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// What came back on the loopback redirect.
#[derive(Debug, PartialEq, Eq)]
pub enum Redirect {
    Code(String),
    Error {
        error: String,
        description: Option<String>,
    },
}

/// A one-shot HTTP listener on 127.0.0.1 for the OAuth redirect
/// (RFC 8252 section 7.3).
pub struct Loopback {
    listener: TcpListener,
    pub port: u16,
}

impl Loopback {
    pub fn bind() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .context("could not open a local port for the sign-in redirect")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        Ok(Self { listener, port })
    }

    /// `host` is "127.0.0.1" for Google and "localhost" for Microsoft, as each
    /// documents for native apps. Both reach this listener.
    pub fn redirect_uri(&self, host: &str) -> String {
        format!("http://{host}:{}", self.port)
    }

    /// Wait for the browser to come back with `state`.
    pub fn wait(&self, expected_state: &str, timeout: Duration) -> Result<Redirect> {
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() > deadline {
                bail!(
                    "no sign-in came back within {} minutes",
                    timeout.as_secs() / 60
                );
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(r) = handle_redirect(stream, expected_state)? {
                        return Ok(r);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

const PAGE_OK: &str = "<!doctype html><meta charset=utf-8><title>Clashless</title>\
<body style=\"font-family:sans-serif;margin:3em\"><h1>Signed in</h1>\
<p>You can close this tab and go back to the terminal.</p></body>";

fn respond(mut stream: TcpStream, status: &str, body: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// Handle one connection. Returns `None` for requests that are not the
/// redirect (a favicon, a stray probe) so the caller keeps waiting.
fn handle_redirect(mut stream: TcpStream, expected_state: &str) -> Result<Option<Redirect>> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let target = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/");
    let parsed = parse_redirect_target(target, expected_state);
    match &parsed {
        None => respond(stream, "404 Not Found", ""),
        Some(Ok(Redirect::Code(_))) => respond(stream, "200 OK", PAGE_OK),
        Some(Ok(Redirect::Error { error, .. })) => respond(
            stream,
            "200 OK",
            &format!(
                "<!doctype html><meta charset=utf-8><body style=\"font-family:sans-serif;margin:3em\">\
<h1>Sign-in did not finish</h1><p>The provider said: {}</p><p>The terminal explains what to do next.</p></body>",
                html_escape(error)
            ),
        ),
        Some(Err(_)) => respond(
            stream,
            "400 Bad Request",
            "<p>State mismatch. Start the check again.</p>",
        ),
    }
    parsed.transpose()
}

/// Parse `/?code=...&state=...` from the request line.
pub fn parse_redirect_target(target: &str, expected_state: &str) -> Option<Result<Redirect>> {
    let url = url::Url::parse(&format!("http://localhost{target}")).ok()?;
    if url.path() != "/" {
        return None;
    }
    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut description = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            "error_description" => description = Some(v.into_owned()),
            _ => {}
        }
    }
    if code.is_none() && error.is_none() {
        return None;
    }
    if state.as_deref() != Some(expected_state) {
        return Some(Err(anyhow!(
            "the redirect's state did not match; the sign-in was not ours, so it was ignored"
        )));
    }
    Some(Ok(match (code, error) {
        (_, Some(error)) => Redirect::Error { error, description },
        (Some(code), None) => Redirect::Code(code),
        (None, None) => unreachable!("checked above"),
    }))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Open the system browser, and always print the address too (SSH sessions,
/// headless machines, or a browser profile signed in to the wrong account).
pub fn open_browser(url: &str) {
    eprintln!("\nOpen this address to sign in (trying your browser now):\n\n  {url}\n");
    if let Err(e) = webbrowser::open(url) {
        eprintln!("Could not open a browser ({e}); copy the address above instead.");
    }
}

/// Device authorization response (RFC 8628).
#[derive(Debug, Deserialize)]
pub struct DeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    #[serde(default = "default_interval")]
    pub interval: u64,
    pub message: Option<String>,
}

fn default_interval() -> u64 {
    5
}

/// Poll the token endpoint until the user finishes the device code sign-in.
pub fn poll_device_code(
    http: &reqwest::blocking::Client,
    token_url: &str,
    client_id: &str,
    dc: &DeviceCode,
) -> Result<TokenResponse, TokenError> {
    let deadline = Instant::now() + Duration::from_secs(dc.expires_in);
    let mut interval = dc.interval.max(1);
    loop {
        std::thread::sleep(Duration::from_secs(interval));
        let r = post_form::<TokenResponse>(
            http,
            token_url,
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("client_id", client_id),
                ("device_code", &dc.device_code),
            ],
        );
        match r {
            Err(TokenError::OAuth(b)) if b.error == "authorization_pending" => {}
            Err(TokenError::OAuth(b)) if b.error == "slow_down" => interval += 5,
            other => return other,
        }
        if Instant::now() > deadline {
            return Err(TokenError::OAuth(OAuthErrorBody {
                error: "expired_token".into(),
                error_description: Some("The code expired before the sign-in finished.".into()),
                error_codes: vec![],
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        let p = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into());
        assert_eq!(p.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn random_pkce_is_long_enough() {
        let p = Pkce::new().unwrap();
        assert!((43..=128).contains(&p.verifier.len()));
        assert!(
            p.verifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn redirect_parsing() {
        assert_eq!(
            parse_redirect_target("/?code=abc&state=s1", "s1")
                .unwrap()
                .unwrap(),
            Redirect::Code("abc".into())
        );
        assert!(
            parse_redirect_target("/?code=abc&state=evil", "s1")
                .unwrap()
                .is_err()
        );
        assert!(parse_redirect_target("/favicon.ico", "s1").is_none());
        assert!(parse_redirect_target("/", "s1").is_none());
        match parse_redirect_target(
            "/?error=access_denied&error_description=nope&state=s1",
            "s1",
        )
        .unwrap()
        .unwrap()
        {
            Redirect::Error { error, description } => {
                assert_eq!(error, "access_denied");
                assert_eq!(description.as_deref(), Some("nope"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn aadsts_from_description_or_codes() {
        let b = OAuthErrorBody {
            error: "invalid_grant".into(),
            error_description: Some(
                "AADSTS65001: The user or administrator has not consented.\r\nTrace ID: x".into(),
            ),
            error_codes: vec![],
        };
        assert_eq!(b.aadsts(), Some(65001));
        assert_eq!(
            b.short_description(),
            "AADSTS65001: The user or administrator has not consented."
        );
        let c = OAuthErrorBody {
            error_codes: vec![90094],
            ..Default::default()
        };
        assert_eq!(c.aadsts(), Some(90094));
    }

    #[test]
    fn loopback_round_trip() {
        let lb = Loopback::bind().unwrap();
        let port = lb.port;
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET /favicon.ico HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            drop(s);
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET /?code=xyz&state=st HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        });
        assert_eq!(
            lb.wait("st", Duration::from_secs(10)).unwrap(),
            Redirect::Code("xyz".into())
        );
        assert!(t.join().unwrap().contains("Signed in"));
    }

    #[test]
    fn jwt_payload_is_readable() {
        // {"preferred_username":"a@b.c","tid":"t"}
        let tok = format!(
            "x.{}.y",
            URL_SAFE_NO_PAD.encode(br#"{"preferred_username":"a@b.c","tid":"t"}"#)
        );
        assert_eq!(jwt_claims(&tok).unwrap()["tid"], "t");
    }
}
