// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The real transport: `curl` speaks SMTP submission and IMAP over implicit TLS, so the
//! crate needs no mail protocol library. A credential never appears in a command line:
//! curl reads `user = "name:password"` from a 0600 file that is removed after the call.
//! Every call is bounded by the run's own deadline (`--max-time`).
//!
//! NOT exercised against a live server by the tests: they check the command lines, the
//! encoding of folder names and the reading of a search answer; the first live run is the
//! deployment's.

use crate::config::Config;
use crate::run::{Found, Transport};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub struct Curl<'a> {
    cfg: &'a Config,
    scratch: PathBuf,
    submit: String,
    outside: String,
}

/// The characters of a folder name that stay as they are in an `imaps://` URL path.
pub fn encode_folder(f: &str) -> String {
    f.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The ids of a `* SEARCH 4 7` answer.
pub fn parse_search(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.trim().strip_prefix("* SEARCH"))
        .flat_map(|r| r.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .filter(|id| id.chars().all(|c| c.is_ascii_digit()))
        .collect()
}

fn base_args(max_time: u64) -> Vec<String> {
    [
        "--silent",
        "--show-error",
        "--fail",
        "--ssl-reqd",
        "--max-time",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([max_time.to_string()])
    .collect()
}

impl<'a> Curl<'a> {
    pub fn new(cfg: &'a Config, scratch: PathBuf) -> Result<Curl<'a>, String> {
        let read = |n: &str| {
            std::fs::read_to_string(cfg.credentials_dir.join(n))
                .map(|s| s.trim_end_matches(['\n', '\r']).to_string())
                .map_err(|e| format!("credential {n}: {e}"))
        };
        let (su, sp, ou, op) = (
            read("submit-user")?,
            read("submit-password")?,
            read("outside-user")?,
            read("outside-password")?,
        );
        for (n, v) in [
            ("submit-user", &su),
            ("outside-user", &ou),
            ("submit-password", &sp),
            ("outside-password", &op),
        ] {
            if v.is_empty() || v.contains(['"', '\\', '\n']) {
                return Err(format!(
                    "credential {n} is empty or has a character curl's config cannot carry"
                ));
            }
        }
        std::fs::create_dir_all(&scratch)
            .map_err(|e| format!("cannot create {}: {e}", scratch.display()))?;
        Ok(Curl {
            cfg,
            scratch,
            submit: format!("{su}:{sp}"),
            outside: format!("{ou}:{op}"),
        })
    }

    fn run(
        &self,
        mut args: Vec<String>,
        cred: &str,
        stdin: Option<&[u8]>,
    ) -> Result<String, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = self
            .scratch
            .join(format!("curl-{}.conf", std::process::id()));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&file)
            .map_err(|e| format!("cannot write the curl config: {e}"))?;
        writeln!(f, "user = \"{cred}\"").map_err(|e| e.to_string())?;
        drop(f);
        args.extend(["--config".into(), file.display().to_string()]);
        let mut child = Command::new("curl")
            .args(&args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start curl: {e}"));
        let out = match child.as_mut() {
            Ok(c) => {
                if let (Some(data), Some(mut si)) = (stdin, c.stdin.take()) {
                    let _ = si.write_all(data);
                }
                child.and_then(|c| c.wait_with_output().map_err(|e| e.to_string()))
            }
            Err(e) => Err(e.clone()),
        };
        let _ = std::fs::remove_file(&file);
        let out = out?;
        if !out.status.success() {
            return Err(format!(
                "curl {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The `curl` arguments of one send (no credential in them).
    pub fn send_args(&self, from: &str, to: &str) -> Vec<String> {
        let mut a = base_args(self.cfg.deadline_sec);
        a.extend([
            "--url".into(),
            self.cfg.submission_url.clone(),
            "--mail-from".into(),
            from.into(),
            "--mail-rcpt".into(),
            to.into(),
            "--upload-file".into(),
            "-".into(),
        ]);
        a
    }

    pub fn search_args(&self, folder: &str, token: &str) -> Vec<String> {
        let mut a = base_args(self.cfg.deadline_sec);
        a.extend([
            "--url".into(),
            format!(
                "{}/{}",
                self.cfg.outside_url.trim_end_matches('/'),
                encode_folder(folder)
            ),
            "--request".into(),
            format!("UID SEARCH HEADER {} {token}", crate::message::TOKEN_HEADER),
        ]);
        a
    }
}

impl Transport for Curl<'_> {
    fn send(&mut self, message: &str, from: &str, to: &str) -> Result<(), String> {
        self.run(
            self.send_args(from, to),
            &self.submit.clone(),
            Some(message.as_bytes()),
        )
        .map(|_| ())
    }

    fn find(&mut self, token: &str, folders: &[String]) -> Result<Option<Found>, String> {
        let cred = self.outside.clone();
        for folder in folders {
            let ids = parse_search(&self.run(self.search_args(folder, token), &cred, None)?);
            if let Some(id) = ids.first() {
                let mut a = base_args(self.cfg.deadline_sec);
                a.extend([
                    "--url".into(),
                    format!(
                        "{}/{};UID={id}",
                        self.cfg.outside_url.trim_end_matches('/'),
                        encode_folder(folder)
                    ),
                ]);
                let raw = self.run(a, &cred, None)?;
                return Ok(Some(Found {
                    folder: folder.clone(),
                    id: id.clone(),
                    raw,
                }));
            }
        }
        Ok(None)
    }

    fn delete(&mut self, found: &Found) -> Result<(), String> {
        let cred = self.outside.clone();
        let url = format!(
            "{}/{}",
            self.cfg.outside_url.trim_end_matches('/'),
            encode_folder(&found.folder)
        );
        for req in [
            format!("UID STORE {} +FLAGS.SILENT (\\Deleted)", found.id),
            "EXPUNGE".to_string(),
        ] {
            let mut a = base_args(self.cfg.deadline_sec);
            a.extend(["--url".into(), url.clone(), "--request".into(), req]);
            self.run(a, &cred, None)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EXAMPLE;

    fn curl(name: &str) -> (Config, PathBuf) {
        let d = std::env::temp_dir().join(format!("cmlv-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        for (n, v) in [
            ("submit-user", "u1"),
            ("submit-password", "s3cret-one\n"),
            ("outside-user", "u2"),
            ("outside-password", "s3cret-two"),
        ] {
            std::fs::write(d.join(n), v).unwrap();
        }
        let mut c = Config::parse(EXAMPLE).unwrap();
        c.credentials_dir = d.clone();
        (c, d)
    }

    #[test]
    fn command_lines_carry_no_credential() {
        let (c, d) = curl("lines");
        let cu = Curl::new(&c, d.join("scratch")).unwrap();
        let all: Vec<String> = [
            cu.send_args("a@x", "b@y"),
            cu.search_args("Junk Mail", "tok"),
        ]
        .concat();
        let joined = all.join(" ");
        assert!(
            !joined.contains("s3cret") && !joined.contains("u1:") && !joined.contains("u2:"),
            "{joined}"
        );
        assert!(
            joined.contains("--ssl-reqd")
                && joined.contains("--max-time 240")
                && joined.contains("smtps://smtp.example.org:465")
        );
        assert!(
            joined.contains("imaps://imap.example.net:993/Junk%20Mail")
                && joined.contains("UID SEARCH HEADER X-Cmlv-Canary tok")
        );
        assert_eq!(
            cu.submit, "u1:s3cret-one",
            "a trailing newline of a credential file is dropped"
        );
    }

    #[test]
    fn a_bad_credential_is_refused_and_search_answers_are_read() {
        let (c, d) = curl("bad");
        std::fs::write(d.join("outside-password"), "pa\"ss").unwrap();
        assert!(Curl::new(&c, d.join("scratch")).is_err());
        std::fs::write(d.join("outside-password"), "ok").unwrap();
        assert!(Curl::new(&c, d.join("scratch")).is_ok());
        assert_eq!(parse_search("* SEARCH 4 7\r\n"), ["4", "7"]);
        assert!(parse_search("* SEARCH\r\n").is_empty() && parse_search("").is_empty());
        assert_eq!(encode_folder("[Gmail]/Spam"), "%5BGmail%5D/Spam");
    }
}
