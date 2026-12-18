# Changelog

All notable changes to this project are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The version covers the whole repo: the prompt (`AGENTS.md`) and both collectors.
Both collectors print it on their first line, so a saved inventory shows which version made it.

## [Unreleased]

## [0.4.0] - 2026-12-18

### Added

- Step 0 asks one more question: how many years the data sent over SSH, VPN or TLS must stay secret.
- "Data lifetime" reference point, after Mosca's theorem. Per link, 10 years or more, "not sure" or no answer: a key exchange that is not post-quantum is 🟠. Under 10 years: 🟡. The rubric's 🟠 key-exchange examples follow this rule. The 10-year line comes from the EU roadmap.
- EU timeline: start by the end of 2026, high-risk uses by the end of 2030, medium-risk by the end of 2035. New source [S64], the NIS Cooperation Group roadmap. The hand-off cites it for EU organizations.
- `tests/check-agents-md.sh`: offline checks. `AGENTS.md` stays under 32 KiB. Every cited source is defined once. The example report uses the same URLs. The plugin, both collectors and this changelog show the same version.
- `tests/check-facts.sh`: a maintainer check before a release. It compares the "Latest:" OpenSSH and OpenSSL versions in `AGENTS.md` with the upstream pages. It reports only, and checks version facts, never judgments.

### Changed

- Findings table: rows with the same severity and impact are sorted by ease, quick fixes first. Ease never changes a row's severity.
- Severity rubric: 🟠 harvest-now-decrypt-later points to the "Data lifetime" rule instead of "sensitive long-lived data".

## [0.3.0] - 2026-12-05

### Added

- Claude Code plugin. The repo itself is the plugin and its own marketplace (`.claude-plugin/`). Install with `/plugin install pqc-doctor --marketplace include/pqc-doctor`, then run the audit from any folder.
- `skills/pqc-doctor/SKILL.md`: a short skill that loads `AGENTS.md` and runs the collectors from the plugin folder. `AGENTS.md` stays the single source.
- `hooks/block-secret-reads.sh`: a skill hook that blocks the Read tool on private keys and credential files. It allows `~/.ssh/config`, `known_hosts`, `authorized_keys` and `*.pub`. It is on only in conversations where the skill loaded.
- `tests/test-block-secret-reads.sh`: checks which paths the hook blocks and allows, including Windows paths.
- README: plugin install, and a note that the plugin does not work in claude.ai or the Claude API (it would audit the cloud container).

## [0.2.0] - 2026-12-05

### Added

- Both collectors print the ML-DSA hybrid key types the local OpenSSH can create (`ssh -Q key`). The exact name shows the experimental 10.4–10.5 version (`...@openssh.com`) or the 10.6+ version.
- `AGENTS.md` reference points:
  - OpenSSH: 8.5 added `sntrup761x25519` (off by default); 10.4 added the experimental `mldsa44-ed25519`; 10.5 added `mlkem768nistp256-sha256` (not in the default list); 10.6 enabled `ssh-mldsa44-ed25519` under a new name.
  - Chrome intends to stop trusting ECDSA P-256 CA keys from 2027-03-15.
  - Google's quantum estimate for 256-bit elliptic curves, and the 2029 (Google) and 2027 (Cloudflare) targets.
  - Chromium's post-quantum certificate roadmap.
  - Chrome's `cnsa2` policy is a compliance setting, not a fix. Firefox has ML-DSA in TLS only in Nightly.
- SSH fix advice: suggest `mldsa44-ed25519` only when both ends run 10.6+; use `^` to put PQ algorithms first on the client; a PQ-only server list can lock out old clients; a shorter `RekeyLimit` does not help.
- 11 new references (S53–S63).

### Changed

- Sources rule: official vendor blogs count. Personal blogs, forums, social posts and news articles do not; they are only leads. For version and default-value questions, the source code at the release tag wins.
- Severity rubric: OpenSSH 8.5–8.9 can negotiate PQ with manual config (was "< 9.0 never"). A server whose certificate chain uses an ECDSA P-256 CA key is HIGH.
- The examples in `AGENTS.md` use new invented numbers.

## [0.1.0] - 2026-12-03

First public release.

### Added

- `AGENTS.md`: the agent prompt. It has safety rules, a writing style, a sources rule, a 6-step procedure (context, inventory, assess, report, fix, hand-off), a severity rubric, a fixed report layout and 52 checked references.
- `crypto-inventory.sh`: a read-only collector for macOS and Linux. It covers 13 areas: OS, crypto libraries, SSH client and server, GPG, VPNs, listening services, certificates, platform, browsers and long-lived secrets.
- `crypto-inventory.ps1`: a read-only collector for Windows (PowerShell 5.1 and 7+). It covers the same areas, plus Schannel, BitLocker, Secure Boot, TPM, RDP and SMBv1.
- Opt-in flags:
  - `--network` / `-Network`: one TLS handshake and one SSH handshake (no login) to test post-quantum key exchange.
  - `--deep` / `-Deep`: search the home folder for stray private keys and access-key CSV files.
  - `--library` (macOS): also search `~/Library`.
  - `-AppData` (Windows): also search `AppData`.
  - `--no-redact` / `-NoRedact`: show the real username and hostname.
- Setup for many agents: `CLAUDE.md`, `.gemini/settings.json` and `.aider.conf.yml` all point to `AGENTS.md`.
- `.claude/settings.json`: blocks Claude Code's file-reading tool on key and credential files.
- A `RESULT` section at the end of each collector. It says `INCOMPLETE` and lists each check that could not run (for example, blocked by a sandbox or missing permission).
- README sections: what the audit covers, what the AI model sees, supported agents, an optional sandbox for cautious users, and tested systems.
- `docs/example-report.md`: an example report with invented findings.

### Security

- The collectors never print key or credential contents. They read only key headers, sizes, fingerprints and permissions.
- Output hides the username, hostname and email addresses by default. Algorithm names such as `@openssh.com` stay visible.

### Known limits

- `crypto-inventory.ps1` has not run on a real Windows machine. It was tested in PowerShell 7 on Linux.
- There is no CI.
- Username redaction can also hide parts of plain words that contain the username.

[Unreleased]: https://github.com/include/pqc-doctor/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/include/pqc-doctor/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/include/pqc-doctor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/include/pqc-doctor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/include/pqc-doctor/releases/tag/v0.1.0
