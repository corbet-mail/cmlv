// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The command line on synthetic messages: exit codes and the printed verdict.

use std::process::Command;

fn verify(file: &str, extra: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cmlv"))
        .args(["verify", "--from-domain", "example.org"])
        .args(extra)
        .arg(format!(
            "{}/tests/fixtures/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[test]
fn verify_exit_codes_follow_the_verdict() {
    let (code, out) = verify("pass.eml", &["--expect-authserv", "example.net"]);
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (
            v["pass"].as_bool(),
            v["dkim_aligned"].as_bool(),
            v["spf_aligned"].as_bool()
        ),
        (Some(true), Some(true), Some(false))
    );
    assert_eq!(v["authserv"], "mx.example.net");
    let (code, out) = verify("fail.eml", &["--expect-authserv", "example.net"]);
    assert_eq!(code, 1);
    assert!(out.contains("dmarc=fail"), "{out}");
    // the forged header alone is not the provider's: a pass fixture read as another provider fails
    let (code, out) = verify("pass.eml", &["--expect-authserv", "forged.example"]);
    assert_eq!(code, 1, "{out}");
}

#[test]
fn a_missing_file_and_the_message_command_are_handled() {
    let o = Command::new(env!("CARGO_BIN_EXE_cmlv"))
        .args([
            "verify",
            "--from-domain",
            "example.org",
            "--expect-authserv",
            "x",
            "/nonexistent",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let o = Command::new(env!("CARGO_BIN_EXE_cmlv"))
        .args([
            "message",
            "--from",
            "a@example.org",
            "--to",
            "b@example.net",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success()
            && text.contains("X-Cmlv-Canary: ")
            && String::from_utf8_lossy(&o.stderr).starts_with("token: ")
    );
}
