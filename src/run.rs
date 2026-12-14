// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! One run of the outbound canary: gate, send, wait for the probe in the outside
//! mailbox, judge its headers, write the verdict. Every path ends in a verdict file,
//! so a run that fails is never read as the last good one: a status that is not
//! refreshed is the monitor's alarm, a refreshed `broken` is its page.

use crate::config::Config;
use crate::message;
use crate::verdict::{self, Verdict};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// A probe found in the outside mailbox.
#[derive(Debug, Clone)]
pub struct Found {
    pub folder: String,
    pub id: String,
    pub raw: String,
}

/// The two network legs. The real one drives curl (`curl.rs`); tests use a fake.
pub trait Transport {
    /// Submit the probe through our normal sending path.
    fn send(&mut self, message: &str, from: &str, to: &str) -> Result<(), String>;
    /// The message that carries `token`, looked for in each folder; `Ok(None)` = not there yet.
    fn find(&mut self, token: &str, folders: &[String]) -> Result<Option<Found>, String>;
    /// Remove the probe from the outside mailbox.
    fn delete(&mut self, found: &Found) -> Result<(), String>;
}

pub trait Clock {
    fn now(&self) -> u64;
    fn sleep(&mut self, secs: u64);
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> u64 {
        message::now()
    }
    fn sleep(&mut self, secs: u64) {
        std::thread::sleep(std::time::Duration::from_secs(secs));
    }
}

/// The verdict file (`status.json`), field names as the inbound canary's.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Status {
    pub state: String,
    pub reason: String,
    pub last_checked_at: u64,
    pub last_success_at: u64,
    pub latency_sec: Option<u64>,
    pub last_probe_at: u64,
    pub spf: String,
    pub dkim: String,
    pub dmarc: String,
    pub landed_in: String,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// A healthy verdict still stands: no probe was spent.
    Skipped,
    Healthy,
    Broken,
}

const FILE: &str = "status.json";

pub fn read_status(dir: &Path) -> Status {
    std::fs::read_to_string(dir.join(FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn write_status(dir: &Path, s: &Status) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!("{FILE}.tmp"));
    let mut text = serde_json::to_string(s).map_err(|e| e.to_string())?;
    text.push('\n');
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, dir.join(FILE)).map_err(|e| format!("cannot write the verdict: {e}"))
}

fn broken(prev: &Status, now: u64, probed: bool, reason: String) -> Status {
    Status {
        state: "broken".into(),
        reason,
        last_checked_at: now,
        last_success_at: prev.last_success_at,
        last_probe_at: if probed { now } else { prev.last_probe_at },
        ..Status::default()
    }
}

pub fn run(
    cfg: &Config,
    state_dir: &Path,
    t: &mut dyn Transport,
    clock: &mut dyn Clock,
) -> Result<Outcome, String> {
    let prev = read_status(state_dir);
    let start = clock.now();
    // the gate: a healthy verdict younger than the longest gap stands; anything else is probed again
    if prev.state == "healthy" && start.saturating_sub(prev.last_probe_at) < cfg.probe_max_gap_sec {
        let mut s = prev.clone();
        s.last_checked_at = start;
        write_status(state_dir, &s)?;
        return Ok(Outcome::Skipped);
    }
    let finish = |s: Status, o: Outcome| write_status(state_dir, &s).map(|()| o);
    let token = message::new_token()?;
    let probe = match message::probe(&cfg.from, &cfg.to, &token, start) {
        Ok(p) => p,
        Err(e) => return finish(broken(&prev, start, false, e), Outcome::Broken),
    };
    if let Err(e) = t.send(&probe, &cfg.from, &cfg.to) {
        return finish(
            broken(
                &prev,
                clock.now(),
                true,
                format!("the probe was not accepted by our sending path: {e}"),
            ),
            Outcome::Broken,
        );
    }
    let found = loop {
        match t.find(&token, &cfg.outside_folders) {
            Ok(Some(f)) => break f,
            Ok(None) => {}
            Err(e) => {
                return finish(
                    broken(
                        &prev,
                        clock.now(),
                        true,
                        format!("cannot read the outside mailbox: {e}"),
                    ),
                    Outcome::Broken,
                )
            }
        }
        if clock.now().saturating_sub(start) + cfg.poll_sec > cfg.deadline_sec {
            return finish(
                broken(
                    &prev,
                    clock.now(),
                    true,
                    format!(
                        "the probe did not arrive within {}s (accepted by our sending path, not found in {})",
                        cfg.deadline_sec,
                        cfg.outside_folders.join(", ")
                    ),
                ),
                Outcome::Broken,
            );
        }
        clock.sleep(cfg.poll_sec);
    };
    let end = clock.now();
    let v: Verdict = verdict::judge(&found.raw, message::domain(&cfg.from), &cfg.expect_authserv);
    if let Err(e) = t.delete(&found) {
        eprintln!("cmlv: the probe stays in {}: {e}", found.folder);
    }
    let mut s = Status {
        state: if v.pass { "healthy" } else { "broken" }.into(),
        reason: if v.pass {
            String::new()
        } else {
            v.reasons.join("; ")
        },
        last_checked_at: end,
        last_success_at: if v.pass { end } else { prev.last_success_at },
        latency_sec: Some(end.saturating_sub(start)),
        last_probe_at: start,
        spf: v.spf.clone(),
        dkim: v.dkim.clone(),
        dmarc: v.dmarc.clone(),
        landed_in: found.folder.clone(),
    };
    // landing in the junk folder is a verdict of its own even when the headers pass
    if v.pass
        && !cfg
            .outside_folders
            .first()
            .is_some_and(|f| *f == found.folder)
    {
        s.state = "broken".into();
        s.reason = format!(
            "authenticated, but filed in {} and not in {}",
            found.folder, cfg.outside_folders[0]
        );
        s.last_success_at = prev.last_success_at;
    }
    let out = if s.state == "healthy" {
        Outcome::Healthy
    } else {
        Outcome::Broken
    };
    finish(s, out)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::config::{Config, EXAMPLE};
    use std::collections::VecDeque;

    pub struct Fake {
        pub sent: Vec<String>,
        pub finds: usize,
        pub deleted: usize,
        pub send_err: Option<String>,
        pub find_err: Option<String>,
        /// finds that answer "not yet" before the probe shows up (None = never)
        pub arrives_after: Option<usize>,
        pub folder: String,
        pub auth: String,
    }
    impl Fake {
        pub fn new(arrives_after: Option<usize>, auth: &str) -> Fake {
            Fake {
                sent: vec![],
                finds: 0,
                deleted: 0,
                send_err: None,
                find_err: None,
                arrives_after,
                folder: "INBOX".into(),
                auth: auth.into(),
            }
        }
    }
    impl Transport for Fake {
        fn send(&mut self, m: &str, _: &str, _: &str) -> Result<(), String> {
            if let Some(e) = &self.send_err {
                return Err(e.clone());
            }
            self.sent.push(m.to_string());
            Ok(())
        }
        fn find(&mut self, token: &str, _: &[String]) -> Result<Option<Found>, String> {
            self.finds += 1;
            if let Some(e) = &self.find_err {
                return Err(e.clone());
            }
            match self.arrives_after {
                Some(n) if self.finds > n => {
                    assert!(
                        self.sent[0].contains(token),
                        "the token found is the token sent"
                    );
                    Ok(Some(Found {
                        folder: self.folder.clone(),
                        id: "7".into(),
                        raw: format!(
                            "Authentication-Results: {}\r\nSubject: x\r\n\r\nb\r\n",
                            self.auth
                        ),
                    }))
                }
                _ => Ok(None),
            }
        }
        fn delete(&mut self, _: &Found) -> Result<(), String> {
            self.deleted += 1;
            Ok(())
        }
    }

    pub struct FakeClock {
        pub t: u64,
        pub slept: VecDeque<u64>,
    }
    impl Clock for FakeClock {
        fn now(&self) -> u64 {
            self.t
        }
        fn sleep(&mut self, s: u64) {
            self.t += s;
            self.slept.push_back(s);
        }
    }

    const PASS: &str = "mx.example.net; dkim=pass header.d=example.org; spf=pass smtp.mailfrom=b@mailer.example.com; dmarc=pass header.from=example.org";
    const FAIL: &str = "mx.example.net; dkim=fail header.d=example.org; spf=none; dmarc=fail header.from=example.org";

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cmlv-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(d.join(FILE));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn cfg() -> Config {
        Config::parse(EXAMPLE).unwrap()
    }

    #[test]
    fn a_probe_that_arrives_late_and_passes_is_healthy() {
        let d = dir("run-healthy");
        let (mut t, mut c) = (
            Fake::new(Some(2), PASS),
            FakeClock {
                t: 1000,
                slept: VecDeque::new(),
            },
        );
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Healthy);
        let s = read_status(&d);
        assert_eq!((s.state.as_str(), s.reason.as_str()), ("healthy", ""));
        assert_eq!(
            (s.last_probe_at, s.last_success_at, s.latency_sec),
            (1000, 1030, Some(30))
        );
        assert_eq!(
            (
                s.spf.as_str(),
                s.dkim.as_str(),
                s.dmarc.as_str(),
                s.landed_in.as_str()
            ),
            ("pass", "pass", "pass", "INBOX")
        );
        assert_eq!((t.sent.len(), t.finds, t.deleted), (1, 3, 1));
        assert!(
            t.sent[0].contains("From: canary@example.org")
                && t.sent[0].contains("To: box@example.net")
        );
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        assert!(text.contains("\"lastCheckedAt\":1030") && !text.contains("password"));
    }

    #[test]
    fn a_failing_verdict_is_broken_with_the_reason_and_keeps_the_last_success() {
        let d = dir("run-fail");
        write_status(
            &d,
            &Status {
                state: "healthy".into(),
                last_success_at: 5,
                last_probe_at: 5,
                ..Status::default()
            },
        )
        .unwrap();
        let (mut t, mut c) = (
            Fake::new(Some(0), FAIL),
            FakeClock {
                t: 200_000,
                slept: VecDeque::new(),
            },
        );
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Broken);
        let s = read_status(&d);
        assert_eq!(s.state, "broken");
        assert!(
            s.reason.contains("dmarc=fail") && s.reason.contains("neither DKIM"),
            "{}",
            s.reason
        );
        assert_eq!(
            (s.last_success_at, s.dmarc.as_str(), t.deleted),
            (5, "fail", 1)
        );
    }

    #[test]
    fn a_probe_in_the_junk_folder_is_broken_even_when_authenticated() {
        let d = dir("run-junk");
        let mut t = Fake::new(Some(0), PASS);
        t.folder = "Junk".into();
        let mut c = FakeClock {
            t: 10,
            slept: VecDeque::new(),
        };
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Broken);
        let s = read_status(&d);
        assert!(
            s.reason.contains("filed in Junk") && s.dmarc == "pass" && s.last_success_at == 0,
            "{s:?}"
        );
    }

    #[test]
    fn a_probe_that_never_arrives_is_broken_after_the_deadline_and_no_later() {
        let d = dir("run-never");
        let (mut t, mut c) = (
            Fake::new(None, PASS),
            FakeClock {
                t: 0,
                slept: VecDeque::new(),
            },
        );
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Broken);
        let s = read_status(&d);
        assert!(
            s.reason.contains("did not arrive within 240s"),
            "{}",
            s.reason
        );
        assert_eq!(
            c.slept.iter().sum::<u64>(),
            240,
            "sleeps exactly to the deadline: {:?}",
            c.slept
        );
        assert_eq!((t.finds, t.deleted), (17, 0));
        assert!(c.slept.iter().all(|&s| s == 15));
    }

    #[test]
    fn a_refused_send_and_an_unreadable_mailbox_are_broken_with_their_own_reason() {
        let d = dir("run-send");
        let mut t = Fake::new(Some(0), PASS);
        t.send_err = Some("535 authentication failed".into());
        let mut c = FakeClock {
            t: 1,
            slept: VecDeque::new(),
        };
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Broken);
        assert!(read_status(&d)
            .reason
            .contains("not accepted by our sending path: 535"));
        assert_eq!(t.finds, 0);
        let d = dir("run-read");
        let mut t = Fake::new(Some(0), PASS);
        t.find_err = Some("login refused".into());
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Broken);
        assert!(read_status(&d)
            .reason
            .contains("cannot read the outside mailbox: login refused"));
    }

    #[test]
    fn the_gate_spends_no_probe_while_a_healthy_verdict_stands() {
        let d = dir("run-gate");
        let healthy = Status {
            state: "healthy".into(),
            last_success_at: 90_000,
            last_probe_at: 90_000,
            last_checked_at: 90_000,
            dmarc: "pass".into(),
            ..Status::default()
        };
        write_status(&d, &healthy).unwrap();
        // younger than probe_max_gap_sec (86400): skipped, only the check time moves
        let (mut t, mut c) = (
            Fake::new(Some(0), PASS),
            FakeClock {
                t: 90_000 + 86_399,
                slept: VecDeque::new(),
            },
        );
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Skipped);
        let s = read_status(&d);
        assert_eq!(
            (
                t.sent.len(),
                s.last_checked_at,
                s.last_probe_at,
                s.state.as_str()
            ),
            (0, 90_000 + 86_399, 90_000, "healthy")
        );
        // at the gap: probed
        c.t = 90_000 + 86_400;
        assert_eq!(run(&cfg(), &d, &mut t, &mut c).unwrap(), Outcome::Healthy);
        assert_eq!(t.sent.len(), 1);
        // a broken verdict is probed again at once
        write_status(
            &d,
            &Status {
                state: "broken".into(),
                last_probe_at: c.t,
                ..Status::default()
            },
        )
        .unwrap();
        let mut t2 = Fake::new(Some(0), PASS);
        assert_eq!(run(&cfg(), &d, &mut t2, &mut c).unwrap(), Outcome::Healthy);
        assert_eq!(t2.sent.len(), 1);
    }
}
