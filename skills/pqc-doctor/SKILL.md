---
name: pqc-doctor
description: Audit this computer for cryptographic and post-quantum risk (SSH and GPG keys, VPNs, TLS, certificates, disk encryption, stray secrets). Runs a read-only collector, then writes a report with severity, fixes and sources, and fixes items one at a time with consent. Use when the user asks for a crypto audit, a post-quantum or quantum-safe readiness check, or an inventory of keys and secrets on their machine.
license: MIT
hooks:
  PreToolUse:
    - matcher: "Read"
      hooks:
        - type: command
          command: bash "${CLAUDE_PLUGIN_ROOT}/hooks/block-secret-reads.sh"
---

# pqc-doctor

1. Read `${CLAUDE_PLUGIN_ROOT}/AGENTS.md` in full. Follow everything under "# Instructions for the agent": the safety rules, the procedure, the severity rubric and the report layout.
2. The collectors live in the plugin folder, not in the user's project. Where `AGENTS.md` says `bash crypto-inventory.sh`, run `bash "${CLAUDE_PLUGIN_ROOT}/crypto-inventory.sh"`. On Windows, run `powershell -ExecutionPolicy Bypass -File "${CLAUDE_PLUGIN_ROOT}/crypto-inventory.ps1"`. Add the flags `AGENTS.md` describes.
3. A hook in this skill blocks the Read tool on private keys and credential files. If it blocks a read, do not work around it with a shell command. Use a metadata-only command instead.
