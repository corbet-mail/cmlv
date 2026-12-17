# cmlv

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

Mail verify: the checks of our mail from outside. The first check is the
outbound canary.

**What belongs here and what in `cmlc`:** `cmlv` holds the checks of how the rest of the world sees our mail (acceptance at another provider, SPF, DKIM, DMARC); the checks and tools that work on our own mail from the inside (our accounts, mailboxes and server) belong in [`cmlc`](https://git.corbet.ch/corbet-mail/cmlc).

## The outbound canary

It answers one question: is mail that leaves our system accepted as ours? A run

1. sends ONE small plain-text mail through the normal sending path (an
   authenticated submission to our server, so the same route, relay and signing as
   any mail we send) from a configured address to a mailbox at another provider
   that we control;
2. waits for it in that mailbox (a bounded look every `poll_sec`, up to
   `deadline_sec`);
3. reads the receiving provider's `Authentication-Results` header: the results of
   SPF, DKIM and DMARC, and which of DKIM or SPF passed aligned with the From
   domain;
4. removes the probe and writes `status.json`.

The verdict is a pass only when DMARC passes for the From domain and DKIM or SPF
passes aligned, and the probe is in the mailbox's first folder (a probe filed as junk
is a verdict of its own). Only a header written by the receiving provider counts:
`expect_authserv` names its authserv-id, and a header the sender could have put into
the message never does. A message without such a header fails; nothing passes by default.

### `status.json`

Same shape as the inbound canary's verdict file (`state` healthy or broken, `reason`,
`lastCheckedAt`, `lastSuccessAt`, `latencySec`, `lastProbeAt`) plus `spf`, `dkim`,
`dmarc` and `landedIn`. Every run ends with a verdict written (a run that dies leaves the
old file, which the reader's staleness rule turns into an alarm). The gate: a healthy
verdict younger than `probe_max_gap_sec` stands and only `lastCheckedAt` moves; a
broken one is probed again at every run.

### Commands

| Command | What it does |
|---|---|
| `cmlv run --config FILE --state-dir DIR` | one run as above; exit 0 whenever a verdict was written, 2 when none could be |
| `cmlv verify --from-domain D --expect-authserv S FILE` | judge a received message offline, print the verdict as JSON; exit 0 pass, 1 not |
| `cmlv message --from A --to B` | print a probe (the token on standard error) |

### Settings (`--config`, TOML)

No secret and no default for any number: the deployment's settings carry every
value (`from`, `to`, `submission_url` `smtps://...`, `outside_url` `imaps://...`,
`outside_folders` with the first one the inbox, `expect_authserv`, `deadline_sec`,
`poll_sec`, `probe_max_gap_sec`, `credentials_dir`). Only implicit TLS is accepted.
The four credentials are files in `credentials_dir`: `submit-user`,
`submit-password`, `outside-user`, `outside-password`. They are handed to `curl` through
a 0600 config file that is removed after the call, never on a command line.

### Transport

`curl` carries both legs (SMTP submission and IMAP search, fetch, delete), so the crate
has no mail protocol library; it must be on the PATH. The run is tested with a fake
transport (every path: late arrival, never arrives, failed verdict, junk folder, refused
send, unreadable mailbox, the gate), the verdict with synthetic headers, and the curl
command lines for the absence of any credential. The curl transport has not been run
against a live server by the tests.

## Build and test

```
cargo build --release
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## License

LGPL-3.0-or-later. See `COPYING.LESSER` and `COPYING`. Every source file carries an
SPDX header.
