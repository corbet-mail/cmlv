// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The settings of the outbound canary. No secret is here and no number has a default:
//! every limit is a value of the deployment's settings (the same values as the inbound
//! canary's where the meaning is the same).

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the probe is sent from (a mailbox or identity of our server that may send).
    pub from: String,
    /// Address of the outside mailbox the probe goes to.
    pub to: String,
    /// Our submission endpoint, implicit TLS: `smtps://host:465`.
    pub submission_url: String,
    /// The outside mailbox, implicit TLS: `imaps://host:993`.
    pub outside_url: String,
    /// The outside mailbox's folders to look into (the inbox and the provider's junk folder).
    pub outside_folders: Vec<String>,
    /// authserv-id suffixes of the receiving provider whose `Authentication-Results` counts.
    pub expect_authserv: Vec<String>,
    /// How long to wait for the probe to arrive (seconds).
    pub deadline_sec: u64,
    /// Seconds between two looks into the outside mailbox within one run.
    pub poll_sec: u64,
    /// The longest a healthy verdict stands without a new probe (seconds); a broken or
    /// unknown verdict is probed again at every run.
    pub probe_max_gap_sec: u64,
    /// Where the credentials are, one file each: `submit-user`, `submit-password`,
    /// `outside-user`, `outside-password` (systemd credentials in the deployment).
    pub credentials_dir: PathBuf,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let c: Config = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
        if c.outside_folders.is_empty() || c.expect_authserv.is_empty() {
            return Err(
                "config: outside_folders and expect_authserv need at least one entry".into(),
            );
        }
        if c.deadline_sec == 0 || c.poll_sec == 0 {
            return Err("config: deadline_sec and poll_sec must be above zero".into());
        }
        for (what, u, scheme) in [
            ("submission_url", &c.submission_url, "smtps://"),
            ("outside_url", &c.outside_url, "imaps://"),
        ] {
            if !u.starts_with(scheme) {
                return Err(format!(
                    "config: {what} must start with {scheme} (implicit TLS only)"
                ));
            }
        }
        Ok(c)
    }

    pub fn load(path: &std::path::Path) -> Result<Config, String> {
        Config::parse(
            &std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read config {}: {e}", path.display()))?,
        )
    }
}

#[cfg(test)]
pub const EXAMPLE: &str = r#"
from = "canary@example.org"
to = "box@example.net"
submission_url = "smtps://smtp.example.org:465"
outside_url = "imaps://imap.example.net:993"
outside_folders = ["INBOX", "Junk"]
expect_authserv = ["example.net"]
deadline_sec = 240
poll_sec = 15
probe_max_gap_sec = 86400
credentials_dir = "/run/credentials/cmlv"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_refuses() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert_eq!((c.deadline_sec, c.outside_folders.len()), (240, 2));
        assert!(
            Config::parse(&EXAMPLE.replace("deadline_sec = 240\n", "")).is_err(),
            "no default for a number"
        );
        assert!(Config::parse(&EXAMPLE.replace("smtps://", "smtp://")).is_err());
        assert!(Config::parse(&EXAMPLE.replace("imaps://", "imap://")).is_err());
        assert!(Config::parse(&EXAMPLE.replace("poll_sec = 15", "poll_sec = 0")).is_err());
        assert!(Config::parse(&EXAMPLE.replace("[\"example.net\"]", "[]")).is_err());
        assert!(Config::parse(&format!("{EXAMPLE}bogus = 1")).is_err());
    }
}
