# pqc-doctor

Read-only crypto & post-quantum readiness audit for your own computer.
Drop `AGENTS.md` + one script into Claude Code, Codex, opencode, pi, Qwen Code or any shell-capable AI agent.
Get a sourced report, then fix issues one at a time with your OK.

## What it checks

- **Quantum-vulnerable crypto:** RSA, ECDSA/ECDH, Ed25519/X25519, DSA and classic Diffie-Hellman.
- **"Harvest now, decrypt later" risk:** SSH, TLS and VPN key exchange that is not post-quantum (PQ).
- **Things broken today:** weak keys, old protocols, risky SSH config, a disabled firewall, untrusted root CAs, and secrets lying around.

It follows the NSA advisory steps: **Inventory → Assess risk → Triage & fix.**

## What it covers, and what it does not

pqc-doctor audits **your user account plus the machine's crypto settings**. It does not scan the whole disk.

**Covered, system-wide:**

- OS version and pending updates.
- Installed crypto tools and their versions (OpenSSH, OpenSSL, GnuTLS, GPG, Python, Node, Java).
- SSH server config and host keys.
- VPN software, VPN interfaces and VPN configs in the standard system folders.
- Every listening network port, from any process.
- System certificate trust (root stores and custom trust settings).
- Disk encryption, firewall, Secure Boot and browser versions.

**Covered, in your home folder:**

- `~/.ssh` and its subfolders: keys, config, and other files that may hold secrets.
- Known credential files, such as `~/.aws/credentials` and `~/.kube/config` (presence and permissions only).
- With `--deep`: a search of your home folder for stray private keys, and for cloud access-key exports in Downloads, Desktop and Documents.
- App data folders, where apps keep their own files, depend on the OS:

  | OS | App data folder | Searched by the deep search? |
  |---|---|---|
  | Linux | `~/.config`, `~/.local/share`, `~/.var/app`, `~/snap` | Yes, always |
  | macOS | `~/Library` | Only with `--deep --library` |
  | Windows | `AppData` | Only with `-Deep -AppData` |

  The macOS and Windows folders are large, so they are off by default. `~/.cache` is never searched.

**Not covered:**

| Not covered | Example |
|---|---|
| Other users' home folders | A second account on the same computer |
| Most of the disk outside your home | Keys in `/opt`, `/srv`, `/var` or on another volume |
| Files only root can read | Some configs under `/etc` |
| External drives and network shares | The deep search stays on one filesystem |
| Inside containers and virtual machines | Docker images, VM disks |
| Secrets in files without a key header | A password in a `.env` file or in shell history |
| Password manager and keychain contents | Only trust settings are checked, never stored secrets |

**Run it as a normal user, not with `sudo`.** As root, the script may scan root's home folder and miss yours. It also gives a script and an AI agent more access than a read-only inventory needs. If one check needs admin rights, the agent asks you first and runs only that check.

## Safety

- The inventory is **read-only**. The agent changes nothing until you approve each fix.
- It **never prints secrets.** It shows only fingerprints, algorithms, sizes, permissions and paths.
- Network use is **opt-in**. It makes one TLS handshake to `pq.cloudflareresearch.com` and one SSH handshake (no login) to `github.com`.
- Before each fix, the agent tells you what changes, how to undo it, and what could break. It backs up config files first.

## Quick start

```sh
git clone <this repo> pqc-doctor && cd pqc-doctor
# start your agent here (see the table), then type:
start the audit
```

You can also run the collector on its own:

```sh
bash crypto-inventory.sh                    # local facts only
bash crypto-inventory.sh --network --deep   # + PQ handshake test + home-folder key search
bash crypto-inventory.sh --deep --library   # macOS: the key search also covers ~/Library (much slower)
bash crypto-inventory.sh > inventory.txt    # save output (git-ignored)
```

On Windows (PowerShell 5.1 or 7+):

```powershell
powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1                  # local facts only
powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -Network -Deep   # + PQ handshake test + key search
powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -Deep -AppData    # the key search also covers AppData (much slower)
```

Run it from an elevated (Administrator) prompt to also see the BitLocker method, Secure Boot, TPM and SMBv1. It stays read-only either way.

## Supported agents

| Agent (harness) | Works out of the box? | Start with |
|---|---|---|
| Claude Code | Yes (`CLAUDE.md` imports `AGENTS.md`) | `claude` |
| OpenAI Codex CLI | Yes | `codex` |
| opencode | Yes | `opencode` |
| pi | Yes | `pi` |
| Qwen Code | Yes | `qwen` |
| Gemini CLI | Yes (`.gemini/settings.json` adds `AGENTS.md`) | `gemini` |
| GitHub Copilot CLI | Yes | `copilot` |
| DeepSeek Harness (`dsh`) | Yes (developer preview) | `dsh` |
| Grok Build (includes Cursor CLI) | Yes | — |
| Kimi Code CLI, goose, Crush, Amp, Codewhale | Yes | — |
| Aider | Yes (`.aider.conf.yml` adds `AGENTS.md`) | `aider` |
| Any other tool | Paste the part of `AGENTS.md` below the line as the system prompt | — |

Use a capable model with web access if you can. The agent cites official sources for each finding and fix.

## The report

The agent writes a fixed layout:

1. **Summary:** overall state, count by severity (🔴 🟠 🟡 🟢), and the single most important action.
2. **Findings table:** `# | Sev | Area | Finding | Why it matters | Fix | Who | Source`.
3. **Key points:** two or three lessons specific to your machine.
4. **Next step:** which fixes to start with.
5. **Limits:** what it did not check.
6. **References:** every cited source, with links.

See [`docs/example-report.md`](docs/example-report.md) for an example with invented findings. The layout is fixed. The wording varies by agent and model.

## Files

| File | Purpose |
|---|---|
| `AGENTS.md` | The agent prompt: safety rules, procedure, severity rubric, report format, references |
| `CLAUDE.md` | One line (`@AGENTS.md`) so Claude Code loads the prompt |
| `.gemini/settings.json` | Tells Gemini CLI to read `AGENTS.md` |
| `.aider.conf.yml` | Tells Aider to read `AGENTS.md` |
| `crypto-inventory.sh` | Read-only collector for macOS and Linux |
| `crypto-inventory.ps1` | Read-only collector for Windows |

## Status and limits

- `crypto-inventory.sh` was tested on:
  - macOS 27
  - MX Linux 23.6 (Debian 12 base), kernel 7.3.5-2-liquorix-amd64
  - Omarchy (Arch-based), kernel 7.2.15-4-omarchy
- `crypto-inventory.ps1`: syntax and key-detection logic tested in PowerShell 7. Not yet run on a real Windows machine.
- `--deep` lists every file that holds a private key header. Some are test or sample keys. The agent judges each one.
- On macOS, `--deep` may trigger a system prompt for access to Downloads, Desktop or Documents.
- Keep `AGENTS.md` under about 30 KB. Codex reads at most 32 KiB.

## Learn more

See the `# References` section at the end of [`AGENTS.md`](AGENTS.md). It lists NIST, NSA, NCSC, OpenSSH, OpenSSL, vendor and cloud sources.

## License

MIT. See [`LICENSE`](LICENSE).
