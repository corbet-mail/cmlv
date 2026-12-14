// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

use clap::{Parser, Subcommand};
use cmlv::{config::Config, curl::Curl, message, run, verdict};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "cmlv",
    version,
    about = "Mail verify: checks of our mail from outside"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// The outbound canary: send one probe through our sending path to an outside
    /// mailbox, read the receiving provider's SPF, DKIM and DMARC verdict, write
    /// `status.json` in the state directory. Exit 0 whenever a verdict was written
    /// (healthy, broken or skipped by the gate), 2 when none could be.
    Run {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "DIR")]
        state_dir: PathBuf,
    },
    /// Judge a received message from a file (or `-` for standard input): prints the
    /// verdict as JSON. Exit 0 = pass, 1 = not a pass.
    Verify {
        /// authserv-id suffix of the receiving provider (repeat for several)
        #[arg(long = "expect-authserv", required = true)]
        expect_authserv: Vec<String>,
        /// the domain the probe was sent from
        #[arg(long)]
        from_domain: String,
        file: PathBuf,
    },
    /// Print a probe message for the given addresses (a fresh token on standard error).
    Message {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
    },
}

fn go(cli: Cli) -> Result<u8, String> {
    match cli.cmd {
        Cmd::Run { config, state_dir } => {
            let cfg = Config::load(&config)?;
            let mut curl = Curl::new(&cfg, state_dir.join("tmp"))?;
            match run::run(&cfg, &state_dir, &mut curl, &mut run::SystemClock)? {
                run::Outcome::Skipped => println!("cmlv: a healthy verdict stands, no probe spent"),
                run::Outcome::Healthy => println!("cmlv: healthy"),
                run::Outcome::Broken => {
                    println!("cmlv: broken: {}", run::read_status(&state_dir).reason)
                }
            }
            Ok(0)
        }
        Cmd::Verify {
            expect_authserv,
            from_domain,
            file,
        } => {
            let mut raw = String::new();
            if file.as_os_str() == "-" {
                std::io::stdin()
                    .read_to_string(&mut raw)
                    .map_err(|e| e.to_string())?;
            } else {
                raw = std::fs::read_to_string(&file)
                    .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            }
            let v = verdict::judge(&raw, &from_domain, &expect_authserv);
            println!(
                "{}",
                serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
            );
            Ok(u8::from(!v.pass))
        }
        Cmd::Message { from, to } => {
            let token = message::new_token()?;
            eprintln!("token: {token}");
            print!("{}", message::probe(&from, &to, &token, message::now())?);
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    match go(Cli::parse()) {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("cmlv: {e}");
            ExitCode::from(2)
        }
    }
}
