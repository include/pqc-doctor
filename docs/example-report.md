# Example report

> **Example of the layout, with invented findings.** No real machine was audited for this page.
> The layout comes from `AGENTS.md`, so it stays the same. The wording and the number of rows vary by agent and model.

---

**SUMMARY:** Software is current: SSH and TLS already negotiate post-quantum key exchange. The real risk is on disk: 6 SSH keys without a passphrase and 1 plain-text cloud key file. Count: 🔴 1 · 🟠 2 · 🟡 2 · 🟢 2. **Most important:** delete the AWS access-key file in `~/Downloads` and rotate that key.

| # | Sev | Area | Finding | Why it matters | Fix | Who | Source |
|---|---|---|---|---|---|---|---|
| 1 | 🔴 | Secrets | **1 AWS access-key file** in `~/Downloads` (`admin_accessKeys.csv`), readable by other users (644). | Any program running as you can read it. The key works until it is rotated. | Rotate the key in AWS, then delete the file. | You | [S31] [S33] |
| 2 | 🟠 | SSH config | **`StrictHostKeyChecking no`** applies to every host (line 4). | A fake server can sit between you and the real one without a warning. | Delete the line. The default (`ask`) is safe. | You | [S10] |
| 3 | 🟠 | VPN | WireGuard tunnel `office` has **no PresharedKey**. | The key exchange is not post-quantum. Recorded traffic could be decrypted later. | Add a PSK (pre-shared key) on both ends. | IT | [S21] |
| 4 | 🟡 | SSH keys | **6 of 7 private keys** have no passphrase. Permissions are correct (600). | A stolen laptop backup or one bad package could copy them. | Add a passphrase with `ssh-keygen -p -f <key>`. | You | [S11] |
| 5 | 🟡 | Identities | **4 RSA-2048 keys** and 3 Ed25519 keys. | All are quantum-vulnerable signatures. No urgent action today. | Use Ed25519 for new keys. Plan rotation. | You | [S4] [S13] |
| 6 | 🟢 | Crypto | **OpenSSH 10.5** negotiated `mlkem768x25519-sha256`. OpenSSL 3.5 negotiated `X25519MLKEM768`. | Good. SSH and modern TLS are already safe from harvest now, decrypt later. | None. | none | [S8] [S14] |
| 7 | 🟢 | Platform | Disk encryption and firewall are on. No pending updates. SSH server is off. | Good. | None. | none | [S26] [S27] |

`★ Key points ─────────────────────────────────────`
- Your software is ahead of your key hygiene. Updates gave you post-quantum key exchange for free. The open risks are files you created yourself.
- Finding 1 is the only one that needs action today. The others are tidy-up work.
`─────────────────────────────────────────────────`

Which of these do you want to fix now? I will do one at a time and confirm each change. Good first steps: #2 (one line, easy to undo) and #4.

**Limits:** I did not search app data folders or check the VPN server's settings.

## References

- [S4] NIST — IR 8547 *Transition to Post-Quantum Cryptography Standards* — https://csrc.nist.gov/pubs/ir/8547/final
- [S8] OpenSSH — *Post-quantum cryptography* — https://www.openssh.org/pq.html
- [S10] `ssh_config(5)` man page — https://man.openbsd.org/ssh_config
- [S11] `ssh-keygen(1)` man page — https://man.openbsd.org/ssh-keygen
- [S13] GitHub — *Generating a new SSH key and adding it to the ssh-agent* — https://docs.github.com/en/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key-and-adding-it-to-the-ssh-agent
- [S14] OpenSSL — 3.5 release notes — https://openssl-library.org/news/openssl-3.5-notes/
- [S21] WireGuard — `wg(8)` man page — https://man7.org/linux/man-pages/man8/wg.8.html
- [S26] Apple — *Block connections to your Mac with a firewall* — https://support.apple.com/guide/mac-help/block-connections-to-your-mac-with-a-firewall-mh34041/mac
- [S27] Apple — *Protect data on your Mac with FileVault* — https://support.apple.com/guide/mac-help/protect-data-on-your-mac-with-filevault-mh11785/mac
- [S31] AWS — update (rotate) IAM access keys — https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html
- [S33] OWASP — *Secrets Management Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
