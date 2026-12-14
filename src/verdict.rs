// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! What the receiving provider says about a message: its `Authentication-Results`
//! header (RFC 8601) turned into SPF, DKIM and DMARC results and one verdict.
//!
//! Only a header written by the RECEIVING provider counts: the sender controls every
//! header that is already in the message when it arrives, so a forged
//! `Authentication-Results` from the sending side must never pass. The receiving
//! provider is named by the authserv-id suffixes the configuration expects
//! (`expect_authserv`); no matching header is a failure, not a pass.

use serde::Serialize;

/// One `method=result` of a header with its properties (`header.d`, `smtp.mailfrom`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Result_ {
    pub method: String,
    pub result: String,
    pub props: Vec<(String, String)>,
}

/// A parsed `Authentication-Results` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResults {
    pub authserv_id: String,
    pub results: Vec<Result_>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub pass: bool,
    /// The authserv-id of the header that was read.
    pub authserv: Option<String>,
    pub spf: String,
    pub dkim: String,
    pub dmarc: String,
    /// A DKIM pass whose `header.d` is in the From domain's own organisation.
    pub dkim_aligned: bool,
    /// An SPF pass whose `smtp.mailfrom` domain is in the From domain's own organisation.
    pub spf_aligned: bool,
    /// One line for each reason the verdict is not a pass (empty on a pass).
    pub reasons: Vec<String>,
}

/// The header lines of a message, unfolded, up to the first blank line.
pub fn headers(raw: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((n, v)) = line.split_once(':') {
            out.push((n.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// Split at `;` outside parentheses (comments) and double quotes.
fn split_semicolons(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut quoted) = (Vec::new(), String::new(), 0usize, false);
    for c in s.chars() {
        match c {
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            ';' if !quoted && depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

/// Remove `(comments)` and keep quoted strings whole.
fn strip_comments(s: &str) -> String {
    let (mut out, mut depth, mut quoted) = (String::new(), 0usize, false);
    for c in s.chars() {
        match c {
            '"' if depth == 0 => {
                quoted = !quoted;
                out.push(c);
            }
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Words split at white space outside double quotes.
fn words(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted) = (Vec::new(), String::new(), false);
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Parse the value of one `Authentication-Results` header.
pub fn parse_auth_results(value: &str) -> Option<AuthResults> {
    let parts = split_semicolons(value);
    let first = strip_comments(parts.first()?);
    let authserv_id = first.split_whitespace().next()?.to_ascii_lowercase();
    let mut results = Vec::new();
    for part in &parts[1..] {
        let part = strip_comments(part);
        let ws = words(&part);
        let mut ws = ws.iter();
        let Some((method, result)) = ws.next().and_then(|w| w.split_once('=')) else {
            continue; // `none` (no results) or noise
        };
        let mut props = Vec::new();
        for w in ws {
            if let Some((k, v)) = w.split_once('=') {
                props.push((k.to_ascii_lowercase(), v.trim_matches('"').to_string()));
            }
        }
        results.push(Result_ {
            method: method.to_ascii_lowercase(),
            result: result.to_ascii_lowercase(),
            props,
        });
    }
    Some(AuthResults {
        authserv_id,
        results,
    })
}

/// Is `a` the same organisation as `b`: equal, or one a subdomain of the other
/// (relaxed alignment without a public-suffix list: the receiving provider's own
/// `dmarc=pass` is the verdict, this only reports which mechanism aligned).
pub fn same_org(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

fn domain_of(addr: &str) -> &str {
    addr.rsplit_once('@').map_or(addr, |(_, d)| d)
}

/// The verdict for a received message. `from_domain` is the domain of the address
/// the canary sent from; `expect_authserv` the authserv-id suffixes (for example
/// `google.com`) of the receiving provider.
pub fn judge(raw: &str, from_domain: &str, expect_authserv: &[String]) -> Verdict {
    let mut v = Verdict {
        pass: false,
        authserv: None,
        spf: "missing".into(),
        dkim: "missing".into(),
        dmarc: "missing".into(),
        dkim_aligned: false,
        spf_aligned: false,
        reasons: Vec::new(),
    };
    // the topmost header of an expected authserv-id: the receiving provider adds its own on top
    let found = headers(raw)
        .into_iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("authentication-results"))
        .filter_map(|(_, val)| parse_auth_results(&val))
        .find(|ar| {
            expect_authserv.iter().any(|s| {
                let s = s.to_ascii_lowercase();
                ar.authserv_id == s || ar.authserv_id.ends_with(&format!(".{s}"))
            })
        });
    let Some(ar) = found else {
        v.reasons.push(format!(
            "no Authentication-Results header from {} (a header the sender could have written does not count)",
            expect_authserv.join(" or ")
        ));
        return v;
    };
    v.authserv = Some(ar.authserv_id.clone());
    let get = |m: &str| ar.results.iter().find(|r| r.method == m);
    if let Some(r) = get("spf") {
        v.spf = r.result.clone();
        let mf = r
            .props
            .iter()
            .find(|(k, _)| k == "smtp.mailfrom" || k == "smtp.helo");
        v.spf_aligned =
            r.result == "pass" && mf.is_some_and(|(_, d)| same_org(domain_of(d), from_domain));
    }
    if let Some(r) = get("dkim") {
        v.dkim = r.result.clone();
        let d = r
            .props
            .iter()
            .find(|(k, _)| k == "header.d")
            .map(|(_, d)| d.as_str());
        let i = r
            .props
            .iter()
            .find(|(k, _)| k == "header.i")
            .map(|(_, d)| domain_of(d));
        v.dkim_aligned = r.result == "pass" && d.or(i).is_some_and(|d| same_org(d, from_domain));
    }
    if let Some(r) = get("dmarc") {
        v.dmarc = r.result.clone();
        let hf = r
            .props
            .iter()
            .find(|(k, _)| k == "header.from")
            .map(|(_, d)| d.as_str());
        if hf.is_some_and(|d| !same_org(d, from_domain)) {
            v.reasons.push(format!(
                "dmarc judged another From domain ({})",
                hf.unwrap_or("")
            ));
        }
    }
    if v.dmarc != "pass" {
        v.reasons.push(format!("dmarc={}", v.dmarc));
    }
    if !v.dkim_aligned && !v.spf_aligned {
        v.reasons.push(format!(
            "neither DKIM (dkim={}) nor SPF (spf={}) passes aligned with {from_domain}",
            v.dkim, v.spf
        ));
    }
    v.pass = v.reasons.is_empty();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(ar: &str) -> String {
        format!("Authentication-Results: {ar}\r\nFrom: canary@example.org\r\nSubject: x\r\n\r\nbody\r\n")
    }
    fn expect() -> Vec<String> {
        vec!["mx.example.net".into()]
    }

    #[test]
    fn a_full_pass_of_the_receiving_provider() {
        let m = msg("mx.example.net;\r\n dkim=pass header.i=@example.org header.s=sel1 header.b=abc;\r\n spf=pass (example.net: domain of bounce@send.example.org designates 192.0.2.1 as permitted sender) smtp.mailfrom=bounce@send.example.org;\r\n dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=example.org");
        let v = judge(&m, "example.org", &expect());
        assert!(v.pass, "{:?}", v.reasons);
        assert_eq!(
            (v.spf.as_str(), v.dkim.as_str(), v.dmarc.as_str()),
            ("pass", "pass", "pass")
        );
        assert!(v.dkim_aligned && v.spf_aligned);
        assert_eq!(v.authserv.as_deref(), Some("mx.example.net"));
    }

    #[test]
    fn dkim_alone_aligned_is_enough_when_spf_is_the_providers() {
        // the sending provider's own bounce domain: SPF passes for it but is not ours
        let m = msg("mx.example.net; dkim=pass header.d=example.org; spf=pass smtp.mailfrom=bounce@mailer.example.com; dmarc=pass header.from=example.org");
        let v = judge(&m, "example.org", &expect());
        assert!(v.pass && v.dkim_aligned && !v.spf_aligned, "{v:?}");
    }

    #[test]
    fn a_dmarc_failure_names_the_mechanisms() {
        let m = msg("mx.example.net; dkim=pass header.d=mailer.example.com; spf=pass smtp.mailfrom=b@mailer.example.com; dmarc=fail (p=QUARANTINE) header.from=example.org");
        let v = judge(&m, "example.org", &expect());
        assert!(!v.pass && !v.dkim_aligned && !v.spf_aligned);
        assert!(
            v.reasons.iter().any(|r| r == "dmarc=fail"),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons.iter().any(|r| r.contains("neither DKIM")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn a_header_the_sender_wrote_does_not_count() {
        // the forged header sits BELOW the receiving provider's real one in a real message; here only the forged one exists
        let m = msg("mx.forged.example; dkim=pass header.d=example.org; spf=pass smtp.mailfrom=a@example.org; dmarc=pass header.from=example.org");
        let v = judge(&m, "example.org", &expect());
        assert!(!v.pass && v.authserv.is_none());
        assert!(
            v.reasons[0].contains("no Authentication-Results"),
            "{:?}",
            v.reasons
        );
        // an id that merely ends in the expected text is not a subdomain of it
        let m = msg("evilmx.example.net; dmarc=pass header.from=example.org; dkim=pass header.d=example.org");
        assert!(!judge(&m, "example.org", &expect()).pass);
    }

    #[test]
    fn the_topmost_header_of_the_expected_provider_is_read() {
        let m = format!(
            "Authentication-Results: mx.example.net; dmarc=fail header.from=example.org; dkim=none; spf=fail smtp.mailfrom=a@example.org\r\n{}",
            msg("mx.example.net; dmarc=pass header.from=example.org; dkim=pass header.d=example.org; spf=pass smtp.mailfrom=a@example.org")
        );
        assert!(!judge(&m, "example.org", &expect()).pass);
    }

    #[test]
    fn dmarc_of_another_from_domain_and_odd_results_fail() {
        let m = msg(
            "mx.example.net; dkim=pass header.d=example.org; dmarc=pass header.from=other.example",
        );
        let v = judge(&m, "example.org", &expect());
        assert!(
            !v.pass && v.reasons.iter().any(|r| r.contains("another From domain")),
            "{:?}",
            v.reasons
        );
        let m = msg("mx.example.net; dkim=pass header.d=example.org; dmarc=bestguesspass header.from=example.org");
        assert!(!judge(&m, "example.org", &expect()).pass);
        let m = msg("mx.example.net; none");
        let v = judge(&m, "example.org", &expect());
        assert!(!v.pass && v.dmarc == "missing");
    }

    #[test]
    fn parsing_keeps_quotes_and_drops_comments() {
        let ar = parse_auth_results("MX.Example.NET 1; dkim=pass reason=\"a; b\" (comment; with semicolon) header.d=Example.ORG; spf=fail").unwrap();
        assert_eq!(ar.authserv_id, "mx.example.net");
        assert_eq!(ar.results.len(), 2);
        assert_eq!(
            ar.results[0].props,
            [
                ("reason".into(), "a; b".into()),
                ("header.d".into(), "Example.ORG".into())
            ]
        );
        assert!(
            same_org("send.Example.org", "example.ORG")
                && !same_org("example.org", "badexample.org")
        );
    }

    #[test]
    fn headers_unfold_and_stop_at_the_body() {
        let h = headers("A: one\r\n two\r\nB: x\r\n\r\nAuthentication-Results: in the body\r\n");
        assert_eq!(
            h,
            [("A".into(), "one two".into()), ("B".into(), "x".into())]
        );
    }
}
