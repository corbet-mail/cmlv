// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! cmlv: mail verify, the checks of our mail from outside. Today one check:
//! the outbound canary. It sends ONE small mail through the normal sending path to a
//! mailbox at another provider that we control, reads the receiving provider's
//! `Authentication-Results` header of that mail and turns SPF, DKIM and DMARC
//! alignment into a verdict file. The logic is here; the two network legs (submission
//! and the outside IMAP mailbox) are one trait (`run::Transport`) whose real
//! implementation drives `curl`, so the whole run is tested with a fake.

pub mod config;
pub mod curl;
pub mod message;
pub mod run;
pub mod verdict;
