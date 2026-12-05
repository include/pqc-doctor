#!/usr/bin/env bash
# crypto-inventory.sh — READ-ONLY cryptography & exposure inventory for macOS / Linux
# Purpose: collect facts an LLM (or a human) can use to find quantum-vulnerable and
#          classically-weak crypto, risky keys, VPNs and exposed services.
#
# It NEVER prints private key material, passwords or tokens. It changes nothing.
# Usage:
#   bash crypto-inventory.sh              # local facts only, no network traffic
#   bash crypto-inventory.sh --network    # also test whether this machine can do hybrid post-quantum TLS
#   bash crypto-inventory.sh --deep       # also search your home folder for stray private key files (slower)
#   bash crypto-inventory.sh --deep --library   # macOS: the deep search also covers ~/Library (app data; much slower)
#   bash crypto-inventory.sh --no-redact  # keep your username/hostname/emails in the output
# Save output:  bash crypto-inventory.sh > inventory.txt 2>&1
set -u
NETWORK=0; DEEP=0; LIBRARY=0; REDACT=1
for a in "$@"; do
  case "$a" in
    --network) NETWORK=1 ;; --deep) DEEP=1 ;; --library) LIBRARY=1 ;; --no-redact) REDACT=0 ;;
    -h|--help) sed -n '2,/^# Save output/p' "$0"; exit 0 ;;
  esac
done

OS="$(uname -s)"
have() { command -v "$1" >/dev/null 2>&1; }
hdr()  { printf '\n===== %s =====\n' "$1"; }
# portable timeout (macOS has no `timeout` by default)
tmo() { local s=$1; shift; if have timeout; then timeout "$s" "$@"; elif have gtimeout; then gtimeout "$s" "$@"; else "$@"; fi; }
# Full path on macOS: Homebrew GNU stat can shadow BSD stat, and GNU '-f' means filesystem info.
perm() { if [ "$OS" = Darwin ]; then /usr/bin/stat -f '%Lp' "$1" 2>/dev/null; else stat -c '%a' "$1" 2>/dev/null; fi; }
# Same reason for the full path: GNU base64 has no -D.
b64d() { if [ "$OS" = Darwin ]; then /usr/bin/base64 -D 2>/dev/null; else base64 -d 2>/dev/null; fi; }

# Is a private key file encrypted? Reads the header only and never prints key data.
# It does not use "ssh-keygen -y": that also fails for DSA keys and for keys with loose permissions.
key_status() {
  local h c; h="$(head -c 400 "$1" 2>/dev/null | tr -d '\000')"
  case "$h" in
    *"BEGIN ENCRYPTED PRIVATE KEY"*|*"Proc-Type: 4,ENCRYPTED"*) echo "encrypted";;
    *"BEGIN OPENSSH PRIVATE KEY"*)
      # openssh-key-v1 layout: 15-byte magic, 4-byte length, then the cipher name ("none" = no passphrase)
      c="$(sed -n 2p "$1" | cut -c1-68 | b64d | dd bs=1 skip=19 count=4 2>/dev/null)"
      if [ "$c" = none ]; then echo "NO PASSPHRASE"; elif [ -n "$c" ]; then echo "passphrase-protected"; else echo "unknown"; fi;;
    *"PRIVATE KEY-----"*) echo "NOT encrypted";;
    *) echo "unknown format";;
  esac
}

# Type and size of a key, from public data only. Adds a WEAK flag for DSA and for RSA under 2048 bits.
key_info() {
  local f="$1" info="" bits hdr_line
  [ -f "$f.pub" ] && info="$(ssh-keygen -l -f "$f.pub" 2>/dev/null)"
  [ -n "$info" ] || info="$(ssh-keygen -l -f "$f" 2>/dev/null </dev/null)"
  if [ -z "$info" ]; then
    # grep -o prints the header text only, even if the whole key sits on one line
    hdr_line="$(grep -m1 -oE -- 'BEGIN [A-Z ]*PRIVATE KEY' "$f" 2>/dev/null | head -1)"
    bits=""; have openssl && bits="$(openssl pkey -in "$f" -noout -text_pub -passin pass: 2>/dev/null | head -1 | grep -oE '[0-9]+ bit')"
    info="${bits:-size unknown} (${hdr_line#BEGIN })"
  fi
  bits="$(printf '%s' "$info" | grep -oE '^[0-9]+')"
  case "$info" in
    *ECDSA*) ;;
    *DSA*) info="$info | WEAK: DSA";;
    *RSA*) if [ -n "$bits" ] && [ "$bits" -lt 2048 ]; then info="$info | WEAK: RSA under 2048 bits"; fi;;
  esac
  echo "$info"
}

# "Nothing found" and "could not look" must not look the same. Each blocked check is listed at the end.
INCOMPLETE=""
incomplete() { INCOMPLETE="${INCOMPLETE}   - $1
"; echo "WARNING: $1. Results are INCOMPLETE."; }

main() {
hdr "META"
echo "generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "script: crypto-inventory.sh v0.2.0 (read-only) network=$NETWORK deep=$DEEP library=$LIBRARY"
# Not an error, but the result is rarely what the user wants: HOME may now be root's home, not theirs.
[ "$(id -u)" = 0 ] && echo "WARNING: running as root. This script is made to run as a normal user. It is scanning HOME=$HOME."

hdr "1. OPERATING SYSTEM"
if [ "$OS" = Darwin ]; then
  sw_vers 2>/dev/null
  echo "-- pending software updates (may take a few seconds):"
  tmo 60 softwareupdate -l 2>&1 | grep -E '^\s*\*|No new software' | head -20
else
  [ -r /etc/os-release ] && grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
  uname -r
  if have apt; then echo "-- upgradable packages (count):"; apt list --upgradable 2>/dev/null | grep -c upgradable; fi
  if have dnf; then echo "-- dnf updates available (count):"; tmo 60 dnf -q check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]'; fi
fi

hdr "2. CRYPTO LIBRARIES & TOOLS (version decides post-quantum support)"
for t in ssh openssl gnutls-cli gpg curl git python3 java node; do
  if have "$t"; then
    case "$t" in
      ssh)        printf 'ssh: %s\n' "$(ssh -V 2>&1)";;
      openssl)    printf 'openssl: %s  [%s]\n' "$(openssl version 2>&1)" "$(command -v openssl)";;
      gnutls-cli) printf 'gnutls: %s\n' "$(gnutls-cli --version 2>&1 | head -1)";;
      gpg)        printf 'gpg: %s\n' "$(gpg --version 2>&1 | head -1)";;
      curl)       printf 'curl: %s\n' "$(curl --version 2>&1 | head -1)";;
      git)        printf 'git: %s\n' "$(git --version 2>&1)";;
      python3)    printf 'python3: %s ; ssl=%s\n' "$(python3 --version 2>&1)" "$(python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)' 2>&1)";;
      java)       printf 'java: %s\n' "$(java -version 2>&1 | grep -v 'Picked up' | head -1)";;
      node)       printf 'node: %s ; openssl=%s\n' "$(node --version 2>&1)" "$(node -p 'process.versions.openssl' 2>&1)";;
    esac
  fi
done
# all openssl binaries on PATH (Homebrew vs system often differ)
echo "-- every openssl on PATH:"; (type -a openssl 2>/dev/null || true) | sort -u
if have openssl; then
  echo "-- ML-KEM / ML-DSA available in this openssl? (lists matching algorithms if yes)"
  openssl list -kem-algorithms 2>/dev/null | grep -i mlkem | head -5 || true
  openssl list -signature-algorithms 2>/dev/null | grep -i ml-dsa | head -5 || true
  openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem || echo '   NONE: this openssl has no ML-KEM (OpenSSL 3.5+ is needed)'
fi
if have ssh; then
  echo "-- SSH key-exchange algorithms supported by this client (post-quantum ones contain mlkem or sntrup):"
  ssh -Q kex 2>/dev/null | tr '\n' ' '; echo
  # The exact name matters: "...@openssh.com" is the experimental 10.4-10.5 version, without it is 10.6+.
  echo "-- post-quantum key types this ssh-keygen can create (ML-DSA hybrids):"
  pq_keys="$(ssh -Q key 2>/dev/null | grep -i mldsa | tr '\n' ' ')"; echo "${pq_keys:-none}"
  echo "-- key exchange the client will actually OFFER to a host (after your config is applied):"
  ssh -G example.invalid 2>/dev/null | grep -Ei '^(kexalgorithms|hostkeyalgorithms|ciphers|macs) '
fi

hdr "3. SSH — YOUR KEYS (metadata only, never key contents)"
SSHD="$HOME/.ssh"
if [ -d "$SSHD" ]; then
  echo "~/.ssh permissions: $(perm "$SSHD") (should be 700)"
  ls -A "$SSHD" >/dev/null 2>&1 || incomplete "cannot read ~/.ssh (sandbox or permissions?)"
  n=0; nopass=0; loose=0; weak=0; unread=0
  while IFS= read -r f; do
    case "$(basename "$f")" in known_hosts*|config|authorized_keys*|*.pub|environment|rc) continue;; esac
    head -c 1 "$f" >/dev/null 2>&1 || { unread=$((unread+1)); continue; }
    head -c 200 "$f" 2>/dev/null | grep -q 'PRIVATE KEY' || continue
    p="$(perm "$f")"; st="$(key_status "$f")"; info="$(key_info "$f")"
    n=$((n+1))
    case "$st" in "NO PASSPHRASE"|"NOT encrypted") nopass=$((nopass+1));; esac
    case "$p" in ?00) ;; *) loose=$((loose+1));; esac
    case "$info" in *WEAK*) weak=$((weak+1));; esac
    echo "PRIVATE: ${f#"$SSHD"/} | perms=$p | $st | $info"
  done < <(find "$SSHD" -maxdepth 4 -type f -size -20k 2>/dev/null | sort)
  [ "$unread" -gt 0 ] && incomplete "$unread files in ~/.ssh could not be read"
  echo "-- private keys in ~/.ssh and its subfolders: total=$n | no passphrase or not encrypted=$nopass | loose permissions (not 600/400)=$loose | weak (DSA or RSA<2048)=$weak"
  find "$SSHD" -maxdepth 4 -type f -name '*.pub' 2>/dev/null | sort | while IFS= read -r f; do echo "PUBLIC:  ${f#"$SSHD"/} | $(ssh-keygen -l -f "$f" 2>/dev/null)"; done
  echo "-- other files in ~/.ssh that may hold secrets (names and permissions only; contents never read):"
  find "$SSHD" -maxdepth 4 -type f \( -iname '*.csv' -o -iname '*.tar' -o -iname '*.tgz' -o -iname '*.tar.gz' -o -iname '*.zip' -o -iname '*.ovpn' -o -iname '*.p12' -o -iname '*.pfx' -o -iname '*history*' -o -iname '*credential*' -o -iname '*accesskey*' \) 2>/dev/null \
    | sort | head -80 | while IFS= read -r f; do echo "   ${f#"$SSHD"/} | perms=$(perm "$f")"; done
  if [ -f "$SSHD/authorized_keys" ]; then
    echo "-- authorized_keys (who can log in AS YOU to this machine): $(grep -cvE '^\s*(#|$)' "$SSHD/authorized_keys") entries"
    ssh-keygen -l -f "$SSHD/authorized_keys" 2>/dev/null | awk '{print "   ",$1,$NF}'
  fi
  [ -f "$SSHD/known_hosts" ] && echo "-- known_hosts entries: $(grep -cvE '^\s*(#|$)' "$SSHD/known_hosts")"
  if [ -f "$SSHD/config" ]; then
    echo "-- risky or crypto-related lines in ~/.ssh/config:"
    grep -niE '^\s*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|ForwardAgent\s+yes|StrictHostKeyChecking\s+no|UserKnownHostsFile\s+/dev/null|Protocol)' "$SSHD/config" || echo "   (none)"
    echo "-- number of Host blocks: $(grep -ciE '^\s*Host\s' "$SSHD/config")"
  fi
else
  echo "no ~/.ssh directory"
fi
if have ssh-add; then
  echo "-- keys loaded in ssh-agent:"; agent_out="$(ssh-add -l 2>&1)"; printf '%s\n' "$agent_out" | head -20
  case "$agent_out" in *"not permitted"*) incomplete "cannot reach ssh-agent";; esac
fi

hdr "4. SSH SERVER (is this machine accepting SSH logins?)"
if [ -r /etc/ssh/sshd_config ]; then
  if have sshd; then
    echo "-- effective sshd settings (needs sudo for full view):"
    sshd -T 2>/dev/null | grep -E '^(kexalgorithms|ciphers|macs|passwordauthentication|permitrootlogin|pubkeyauthentication|hostkeyalgorithms|port|listenaddress) ' \
      || grep -nE '^\s*(KexAlgorithms|Ciphers|MACs|PasswordAuthentication|PermitRootLogin|Port|ListenAddress)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
  fi
  for k in /etc/ssh/ssh_host_*_key.pub; do [ -f "$k" ] && echo "host key: $(ssh-keygen -l -f "$k" 2>/dev/null)"; done
else
  echo "no readable /etc/ssh/sshd_config"
fi
[ "$OS" = Darwin ] && echo "macOS Remote Login: $(systemsetup -getremotelogin 2>/dev/null || echo 'needs sudo to check')"

hdr "5. GPG / PGP KEYS"
if have gpg; then gpg --list-secret-keys --keyid-format long 2>/dev/null | grep -E '^(sec|ssb|uid)' | head -40; else echo "gpg not installed"; fi

hdr "6. VPN"
echo "-- VPN-ish network interfaces:"
if have ip; then ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -Ei 'wg|tun|tap|ppp|ipsec|tailscale|utun|vpn' ; else ifconfig -l 2>/dev/null | tr ' ' '\n' | grep -Ei 'wg|tun|tap|ppp|ipsec|utun' ; fi
echo "-- VPN software found:"
for b in wg wg-quick openvpn ipsec swanctl charon tailscale nordvpn mullvad protonvpn expressvpn openconnect vpnc zerotier-cli warp-cli; do have "$b" && echo "   $b: $($b --version 2>&1 | head -1)"; done
if [ "$OS" = Darwin ]; then
  ls /Applications 2>/dev/null | grep -Ei 'vpn|anyconnect|cisco|globalprotect|forti|pulse|ivanti|zscaler|tunnelblick|viscosity|wireguard|tailscale|mullvad|nord|proton|cloudflare warp|netskope|palo' | sed 's/^/   app: /'
  echo "-- macOS VPN configurations:"; scutil --nc list 2>/dev/null | sed 's/^/   /'
fi
echo "-- WireGuard configs (keys hidden; PresharedKey presence matters for quantum resistance):"
for d in /etc/wireguard "$HOME/.config/wireguard" /usr/local/etc/wireguard /opt/homebrew/etc/wireguard; do
  for c in "$d"/*.conf; do
    [ -r "$c" ] || continue
    echo "   $c | peers=$(grep -c '^\[Peer\]' "$c") | presharedkeys=$(grep -ci '^PresharedKey' "$c")"
  done
done
have wg && (wg show all preshared-keys 2>/dev/null | awk '{print "   live peer psk:", ($3=="(none)"?"NONE":"set")}')
echo "-- OpenVPN configs (crypto lines only):"
{ printf '%s\n' /etc/openvpn/*.conf /etc/openvpn/*/*.conf "$HOME"/*.ovpn "$HOME"/Downloads/*.ovpn "$HOME"/.config/openvpn/*.ovpn
  find "$HOME/.ssh" -maxdepth 4 -type f -name '*.ovpn' 2>/dev/null; } | while IFS= read -r c; do
  [ -r "$c" ] || continue
  echo "   $c:"; grep -iE '^\s*(cipher|data-ciphers|auth|tls-version-min|tls-cipher|tls-auth|tls-crypt|comp-lzo|compress|dh|key-direction)\b|^<tls-(auth|crypt)>' "$c" | sed 's/^/      /'
done
echo "-- IPsec/strongSwan proposals:"
grep -rhiE '^\s*(ike|esp|proposals|esp_proposals)\s*=' /etc/ipsec.conf /etc/swanctl /etc/strongswan* 2>/dev/null | sort -u | sed 's/^/   /' | head -20
[ -d /etc/NetworkManager/system-connections ] && echo "-- NetworkManager VPN profiles: $(grep -l 'type=vpn\|type=wireguard' /etc/NetworkManager/system-connections/* 2>/dev/null | wc -l)"

hdr "7. LISTENING NETWORK SERVICES (what accepts connections)"
listening="$(if have ss; then ss -tulpnH 2>/dev/null | awk '{print $1, $5, $7}' | sort -u | head -60
elif have lsof; then lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $1, $9}' | sort -u | head -60
     lsof -nP -iUDP 2>/dev/null | awk 'NR>1{print "udp", $1, $9}' | sort -u | head -30
else netstat -an 2>/dev/null | grep -i listen | head -60; fi)"
if [ -n "$listening" ]; then printf '%s\n' "$listening"; else incomplete "no listening services could be listed (lsof/ss blocked?)"; fi
echo "(entries bound to 0.0.0.0, [::] or * are reachable from the network; 127.0.0.1 is local-only)"
if have openssl; then
  echo "-- TLS check of local listening TCP ports (what they negotiate):"
  ports="$( (ss -tlnH 2>/dev/null | awk '{print $4}'; lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}') | sed -E 's/.*[:.]([0-9]+)$/\1/' | sort -un | head -25)"
  for p in $ports; do
    out="$(echo | tmo 4 openssl s_client -connect 127.0.0.1:"$p" -brief 2>&1 </dev/null)"
    if echo "$out" | grep -qi 'Protocol version'; then
      echo "   port $p: $(echo "$out" | grep -iE 'Protocol version|Ciphersuite|Negotiated TLS1.3 group|Server Temp Key|Peer signature type|Signature type' | tr '\n' ';')"
    fi
  done
fi

hdr "8. CERTIFICATES & KEY FILES YOU MANAGE"
echo "-- certificate/key files in common places (name, algorithm, size, expiry):"
for d in "$HOME/.ssh" "$HOME/certs" "$HOME/.certs" "$HOME/.docker" "$HOME/.kube" "$HOME/.config" /etc/ssl/private /etc/pki/tls/private /etc/letsencrypt/live /usr/local/etc /opt/homebrew/etc; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 4 -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' -o -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.jks' -o -name '*.keystore' \) -size -200k 2>/dev/null | head -300 | while IFS= read -r c; do
    if have openssl && openssl x509 -in "$c" -noout 2>/dev/null; then
      alg="$(openssl x509 -in "$c" -noout -text 2>/dev/null | grep -m1 -E 'Public Key Algorithm' | sed 's/.*: //')"
      bits="$(openssl x509 -in "$c" -noout -text 2>/dev/null | grep -m1 -oE '\([0-9]+ bit\)')"
      sig="$(openssl x509 -in "$c" -noout -text 2>/dev/null | grep -m1 'Signature Algorithm' | sed 's/.*: //')"
      end="$(openssl x509 -in "$c" -noout -enddate 2>/dev/null | cut -d= -f2)"
      echo "   CERT $c | $alg $bits | sig=$sig | expires=$end"
    elif head -c 200 "$c" 2>/dev/null | grep -q 'PRIVATE KEY'; then
      case "$c" in "$HOME/.ssh"/*) continue;; esac   # already listed in section 3
      echo "   KEY  $c | perms=$(perm "$c") | $(key_status "$c") | $(key_info "$c")"
    else
      echo "   FILE $c (binary keystore or other)"
    fi
  done
done
if [ "$OS" = Darwin ]; then
  echo "-- certificates you added to the macOS System keychain (non-Apple roots are worth reviewing):"
  security find-certificate -a /Library/Keychains/System.keychain 2>/dev/null | grep -E '"labl"' | sed 's/.*="//;s/"$//' | head -30 | sed 's/^/   /'
  echo "-- certificates with custom trust settings (someone chose to trust these; review each):"
  security dump-trust-settings -d 2>/dev/null | grep -E '^Cert [0-9]+:' | sed 's/^/   admin-trusted /'
  security dump-trust-settings 2>/dev/null | grep -E '^Cert [0-9]+:' | sed 's/^/   user-trusted  /'
else
  echo "-- locally added CA certificates:"
  ls /usr/local/share/ca-certificates/ /etc/pki/ca-trust/source/anchors/ 2>/dev/null | sed 's/^/   /'
fi

hdr "9. PLATFORM PROTECTIONS"
if [ "$OS" = Darwin ]; then
  echo "FileVault: $(fdesetup status 2>/dev/null)"
  echo "Firewall: $(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)"
  echo "SIP: $(csrutil status 2>/dev/null)"
  echo "Gatekeeper: $(spctl --status 2>/dev/null)"
else
  echo "-- disk encryption (LUKS):"; lsblk -o NAME,TYPE,FSTYPE 2>/dev/null | grep -i crypt || echo "   no crypto_LUKS volumes seen"
  echo "-- firewall:"; (have ufw && ufw status 2>/dev/null | head -1) || (have firewall-cmd && firewall-cmd --state 2>/dev/null) || echo "   unknown (run with sudo to check)"
  have mokutil && echo "Secure Boot: $(mokutil --sb-state 2>/dev/null)"
  [ -e /sys/class/tpm/tpm0 ] && echo "TPM: present (version $(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null))"
  have fwupdmgr && { echo "-- firmware updates (fwupd):"; tmo 30 fwupdmgr get-updates --no-unreported-check 2>&1 | grep -E 'New version|No updatable|No updates' | head -10; }
fi

hdr "10. BROWSERS (current versions already use hybrid post-quantum TLS)"
if [ "$OS" = Darwin ]; then
  for app in "Google Chrome" "Firefox" "Microsoft Edge" "Brave Browser" "Safari" "Arc"; do
    pl="/Applications/$app.app/Contents/Info.plist"
    [ -f "$pl" ] && echo "   $app: $(defaults read "/Applications/$app.app/Contents/Info" CFBundleShortVersionString 2>/dev/null)"
  done
else
  for b in google-chrome chromium firefox microsoft-edge brave-browser; do have "$b" && echo "   $b: $($b --version 2>/dev/null | head -1)"; done
fi

hdr "11. LONG-LIVED SECRETS LYING AROUND (presence only, contents never read)"
blocked_secrets=0
for f in .aws/credentials .config/gcloud/credentials.db .azure/accessTokens.json .kube/config .docker/config.json .netrc .pgpass .git-credentials .npmrc .pypirc .config/gh/hosts.yml .vault-token; do
  # The grep in the elif reads the error message from ls, not file names.
  # shellcheck disable=SC2010
  if [ -f "$HOME/$f" ]; then echo "   ~/$f exists | perms=$(perm "$HOME/$f")"
  elif ls -d "$HOME/$f" 2>&1 | grep -q 'not permitted'; then echo "   ~/$f BLOCKED (cannot check)"; blocked_secrets=$((blocked_secrets+1)); fi
done
[ "$blocked_secrets" -gt 0 ] && incomplete "$blocked_secrets credential paths could not be checked"

if [ "$DEEP" = 1 ]; then
  hdr "12. DEEP SCAN: stray private key files in home (~/.ssh, library and test folders skipped)"
  # ~/Library (macOS app data) is skipped unless --library is given: it is large and macOS may ask for access.
  if [ "$LIBRARY" = 1 ]; then skip_lib="$HOME/.pqc-doctor-skip-nothing"; echo "(--library: ~/Library is included)"; else skip_lib="$HOME/Library"; fi
  find "$HOME" -xdev \( -path "$skip_lib" -o -path "$HOME/.ssh" -o -name .cache -o -name node_modules -o -name .git -o -name .Trash \
      -o -name site-packages -o -name venv -o -name .venv -o -name test -o -name tests -o -name testdata -o -name fixtures -o -name examples -o -name grammars \) -prune \
      -o -type f -size -20k -print0 2>/dev/null \
    | xargs -0 grep -l -- '-----BEGIN .*PRIVATE KEY-----' 2>/dev/null \
    | grep -vE '\.(py|rst|lua|md|js|ts|go|rb|java|c|h|txt|html|tf|sh|ps1)$' | head -300 | while IFS= read -r k; do
      st="$(key_status "$k")"; [ "$st" = "unknown format" ] && continue   # source code or binary that only mentions a key
      echo "   $k | perms=$(perm "$k") | $st"; done
  echo "-- cloud access-key exports in Downloads/Desktop/Documents (file names only):"
  find "$HOME/Downloads" "$HOME/Desktop" "$HOME/Documents" -maxdepth 3 -type f \( -iname '*accesskey*.csv' -o -iname '*credentials*.csv' -o -iname 'rootkey*.csv' \) 2>/dev/null \
    | head -30 | while IFS= read -r k; do echo "   $k | perms=$(perm "$k")"; done
fi

if [ "$NETWORK" = 1 ]; then
  hdr "13. NETWORK TEST: can this machine negotiate hybrid post-quantum TLS?"
  if have openssl; then
    out="$(echo | tmo 10 openssl s_client -connect pq.cloudflareresearch.com:443 -servername pq.cloudflareresearch.com -groups X25519MLKEM768 -brief 2>&1 </dev/null)"
    echo "$out" | grep -iE 'Protocol version|group|Temp Key|error|unknown' | head -5
    case "$out" in *BIO_lookup*|*"nodename nor servname"*|*"Name or service not known"*|*"Temporary failure in name resolution"*|*"Network is unreachable"*|*"not permitted"*)
      incomplete "the TLS network test could not reach the internet";; esac
    echo "(If you see X25519MLKEM768 above: this openssl can do post-quantum TLS. An 'unknown group' or 'cannot be set' error means it is too old.)"
  fi
  if have ssh; then
    echo "-- SSH key exchange negotiated with github.com (no login attempted):"
    ssh_out="$(tmo 10 ssh -v -o BatchMode=yes -o StrictHostKeyChecking=yes -T git@github.com 2>&1)"
    printf '%s\n' "$ssh_out" | grep -iE 'kex: algorithm|WARNING.*post-quantum' | head -3
    printf '%s' "$ssh_out" | grep -q 'kex: algorithm' || incomplete "the SSH network test could not reach github.com"
  fi
fi
hdr "RESULT"
if [ -n "$INCOMPLETE" ]; then printf 'INCOMPLETE. These checks could not run, so "nothing found" there means "not checked":\n%s' "$INCOMPLETE"
else echo "All checks ran."; fi
hdr "END"
}

if [ "$REDACT" = 1 ]; then
  U="$(id -un)"; H="$(hostname 2>/dev/null | cut -d. -f1)"
  # Algorithm names such as sntrup761x25519-sha512@openssh.com look like emails but are crypto data: keep them.
  ALG='openssh\.com|libssh\.org|tinyssh\.org|lysator\.liu\.se'
  SEDARGS=(-e "s#/(Users|home)/$U#~#g" -e "s/@($ALG)/__ALG_AT__\1/g" -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<email>/g')
  [ "${#U}" -ge 3 ] && SEDARGS+=(-e "s/$U/<user>/g")
  [ "${#H}" -ge 3 ] && SEDARGS+=(-e "s/$H/<host>/g")
  SEDARGS+=(-e 's/__ALG_AT__/@/g')
  main 2>&1 | sed -E "${SEDARGS[@]}"
else
  main 2>&1
fi
