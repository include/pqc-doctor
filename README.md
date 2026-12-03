# pqc-doctor

Read-only crypto & post-quantum readiness audit for your own computer.
Drop `AGENTS.md` + one script into Claude Code, Codex, opencode, pi, Qwen Code or any shell-capable AI agent.
Get a sourced report, then fix issues one at a time with your OK.

## What it checks

- **Quantum-vulnerable crypto:** RSA, ECDSA/ECDH, Ed25519/X25519, DSA and classic Diffie-Hellman.
- **"Harvest now, decrypt later" risk:** SSH, TLS and VPN key exchange that is not post-quantum (PQ).
- **Things broken today:** weak keys, old protocols, risky SSH config, a disabled firewall, untrusted root CAs, and secrets lying around.

It follows the NSA advisory steps: **Inventory → Assess risk → Triage & fix.**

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
bash crypto-inventory.sh > inventory.txt    # save output (git-ignored)
```

On Windows (PowerShell 5.1 or 7+):

```powershell
powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1                  # local facts only
powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -Network -Deep   # + PQ handshake test + key search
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

- `crypto-inventory.sh`: tested on macOS 27. Linux code paths: one smoke run in a container only.
- `crypto-inventory.ps1`: syntax and key-detection logic tested in PowerShell 7. Not yet run on a real Windows machine.
- `--deep` lists every file that holds a private key header. Some are test or sample keys. The agent judges each one.
- On macOS, `--deep` may trigger a system prompt for access to Downloads, Desktop or Documents.
- Keep `AGENTS.md` under about 30 KB. Codex reads at most 32 KiB.

## Learn more

See the `# References` section at the end of [`AGENTS.md`](AGENTS.md). It lists NIST, NSA, NCSC, OpenSSH, OpenSSL, vendor and cloud sources.

## License

MIT. See [`LICENSE`](LICENSE).
