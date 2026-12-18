//! Where refresh tokens live between runs.
//!
//! Default: the OS keyring (Secret Service on Linux, through the pure-Rust
//! zbus backend, so no libdbus headers are needed to build). Alternative: a
//! file only you can read, outside the repository. Or nothing at all.

use std::path::PathBuf;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const SERVICE: &str = "clashless-phase0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StoreKind {
    /// OS keyring (Secret Service: GNOME Keyring, KWallet, KeePassXC...).
    Keyring,
    /// A JSON file in ~/.local/share/clashless-phase0/ with mode 0600.
    File,
    /// Keep nothing; sign in every run.
    None,
}

/// What we keep for one provider. Only the refresh token is secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct Saved {
    pub refresh_token: String,
    /// When you last signed in interactively (kept across silent refreshes).
    pub signed_in_at: DateTime<Utc>,
    pub client_id: String,
    pub account: Option<String>,
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved")
            .field("refresh_token", &"<redacted>")
            .field("signed_in_at", &self.signed_in_at)
            .field("account", &self.account)
            .finish()
    }
}

pub struct Store {
    kind: StoreKind,
}

impl Store {
    pub fn new(kind: StoreKind) -> Self {
        Self { kind }
    }

    pub fn kind(&self) -> StoreKind {
        self.kind
    }

    fn file_path() -> Result<PathBuf> {
        let dir = dirs::data_local_dir()
            .context("no local data directory")?
            .join("clashless-phase0");
        Ok(dir.join("tokens.json"))
    }

    fn read_file() -> Result<serde_json::Map<String, serde_json::Value>> {
        let p = Self::file_path()?;
        match std::fs::read_to_string(&p) {
            Ok(s) => Ok(serde_json::from_str(&s)
                .with_context(|| format!("{} is not valid JSON", p.display()))?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn write_file(map: &serde_json::Map<String, serde_json::Value>) -> Result<()> {
        let p = Self::file_path()?;
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = p.with_extension("json.tmp");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            std::io::Write::write_all(&mut f, serde_json::to_string_pretty(map)?.as_bytes())?;
        }
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }

    fn entry(provider: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, provider).map_err(|e| {
            anyhow::anyhow!(
                "the OS keyring is not available ({e}). Is a Secret Service running (gnome-keyring, KWallet or KeePassXC)? \
                 You can also use --token-store file"
            )
        })
    }

    pub fn load(&self, provider: &str) -> Result<Option<Saved>> {
        match self.kind {
            StoreKind::None => Ok(None),
            StoreKind::Keyring => match Self::entry(provider)?.get_password() {
                Ok(s) => Ok(Some(
                    serde_json::from_str(&s).context("saved keyring entry is not valid")?,
                )),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(anyhow::anyhow!("could not read the keyring: {e}")),
            },
            StoreKind::File => Ok(Self::read_file()?
                .get(provider)
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()?),
        }
    }

    pub fn save(&self, provider: &str, saved: &Saved) -> Result<()> {
        match self.kind {
            StoreKind::None => Ok(()),
            StoreKind::Keyring => Self::entry(provider)?
                .set_password(&serde_json::to_string(saved)?)
                .map_err(|e| anyhow::anyhow!("could not write to the keyring: {e}")),
            StoreKind::File => {
                let mut map = Self::read_file()?;
                map.insert(provider.into(), serde_json::to_value(saved)?);
                Self::write_file(&map)
            }
        }
    }

    pub fn forget(&self, provider: &str) -> Result<bool> {
        match self.kind {
            StoreKind::None => Ok(false),
            StoreKind::Keyring => match Self::entry(provider)?.delete_credential() {
                Ok(()) => Ok(true),
                Err(keyring::Error::NoEntry) => Ok(false),
                Err(e) => Err(anyhow::anyhow!("could not delete from the keyring: {e}")),
            },
            StoreKind::File => {
                let mut map = Self::read_file()?;
                let had = map.remove(provider).is_some();
                if had {
                    Self::write_file(&map)?;
                }
                Ok(had)
            }
        }
    }

    /// One line for `doctor`.
    pub fn describe(&self) -> String {
        match self.kind {
            StoreKind::None => "none (sign in every run)".into(),
            StoreKind::File => match Self::file_path() {
                Ok(p) => format!("file {}", p.display()),
                Err(e) => format!("file (unavailable: {e})"),
            },
            StoreKind::Keyring => match keyring::Entry::store_status() {
                Ok(()) => "OS keyring (Secret Service)".into(),
                Err(e) => format!("OS keyring NOT available: {e}"),
            },
        }
    }
}
