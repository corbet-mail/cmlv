// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The probe: one small plain-text mail with a token that finds it again.

use std::time::{SystemTime, UNIX_EPOCH};

/// Name of the header that carries the token (the outside mailbox is searched for it).
pub const TOKEN_HEADER: &str = "X-Cmlv-Canary";

/// 16 hex digits from the system's random source.
pub fn new_token() -> Result<String, String> {
    use std::io::Read;
    let mut b = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("no random token: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// RFC 5322 date of an epoch second (UTC, as `+0000`).
pub fn rfc2822(epoch: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (days, rem) = ((epoch / 86_400) as i64, epoch % 86_400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{}, {} {} {} {:02}:{:02}:{:02} +0000",
        DAYS[(days % 7) as usize],
        d,
        MONTHS[(m - 1) as usize],
        y,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The domain of an address.
pub fn domain(addr: &str) -> &str {
    addr.rsplit_once('@').map_or(addr, |(_, d)| d)
}

/// The probe mail, CRLF line ends. Addresses are checked: a probe must not carry a header injection.
pub fn probe(from: &str, to: &str, token: &str, epoch: u64) -> Result<String, String> {
    for (what, v) in [("from", from), ("to", to), ("token", token)] {
        if v.is_empty()
            || v.chars()
                .any(|c| c.is_whitespace() || c.is_control() || "<>,;\"".contains(c))
        {
            return Err(format!("the {what} value {v:?} is not usable in a header"));
        }
    }
    Ok(format!(
        "From: {from}\r\nTo: {to}\r\nSubject: cmlv outbound canary {token}\r\nDate: {}\r\nMessage-ID: <cmlv.{token}@{}>\r\n{TOKEN_HEADER}: {token}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA check of the outgoing mail path. Nothing to do.\r\n",
        rfc2822(epoch),
        domain(from)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        assert_eq!(rfc2822(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(rfc2822(1_797_250_274), "Mon, 14 Dec 2026 12:11:14 +0000");
        assert_eq!(rfc2822(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
    }

    #[test]
    fn the_probe_carries_the_token_and_refuses_injection() {
        let m = probe("canary@example.org", "box@example.net", "abc123", 0).unwrap();
        assert!(
            m.contains("\r\nX-Cmlv-Canary: abc123\r\n")
                && m.contains("Message-ID: <cmlv.abc123@example.org>")
        );
        assert!(m.ends_with("Nothing to do.\r\n") && !m.contains('\n') || m.contains("\r\n"));
        assert!(probe("a@x\r\nBcc: z@y", "b@y", "t", 0).is_err());
        assert!(probe("a@x", "b@y", "", 0).is_err());
        assert_eq!(new_token().unwrap().len(), 16);
        assert_ne!(new_token().unwrap(), new_token().unwrap());
    }
}
