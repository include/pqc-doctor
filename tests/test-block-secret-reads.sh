#!/usr/bin/env bash
# Checks hooks/block-secret-reads.sh: which paths it blocks (exit 2) and which it allows (exit 0).
# Run: bash tests/test-block-secret-reads.sh
cd "$(dirname "$0")/.." || exit 1
hook=hooks/block-secret-reads.sh
fails=0

check() { # $1 = expected exit code, $2 = file path
  code=0
  printf '{"tool_name":"Read","tool_input":{"file_path":"%s"}}' "$2" | bash "$hook" 2>/dev/null || code=$?
  if [ "$code" = "$1" ]; then echo "ok   $1 $2"; else echo "FAIL want $1 got $code: $2"; fails=$((fails + 1)); fi
}

# Blocked: private keys and credentials
check 2 "$HOME/.ssh/id_ed25519"
check 2 "$HOME/.ssh/work/deploy_key"
check 2 "$HOME/.gnupg/private-keys-v1.d/ABC.key"
check 2 "$HOME/.aws/credentials"
check 2 "$HOME/.config/gcloud/application_default_credentials.json"
check 2 "$HOME/.kube/config"
check 2 "$HOME/.netrc"
check 2 "/srv/tls/server.key"
check 2 "/tmp/cert.PEM"
check 2 "$HOME/Downloads/admin_accessKeys.csv"
check 2 "$HOME/Downloads/rootkey.csv"
check 2 'C:\\Users\\me\\Downloads\\bob_accessKeys.csv'
check 2 'C:\\Users\\me\\.ssh\\id_rsa'
check 2 '/c/Users/me/.aws/credentials'

# Allowed: what the audit and fixes need
check 0 "$HOME/.ssh/config"
check 0 "$HOME/.ssh/known_hosts"
check 0 "$HOME/.ssh/id_ed25519.pub"
check 0 "$HOME/.ssh/authorized_keys"
check 0 'C:\\Users\\me\\.ssh\\config'
check 0 "/etc/ssh/sshd_config"
check 0 "$PWD/AGENTS.md"
check 0 "$PWD/crypto-inventory.sh"

# No file_path at all (another tool's input): allow
code=0; echo '{"tool_name":"Read","tool_input":{}}' | bash "$hook" 2>/dev/null || code=$?
if [ "$code" = 0 ]; then echo "ok   0 (no file_path)"; else echo "FAIL no file_path got $code"; fails=$((fails + 1)); fi

echo "failures: $fails"
[ "$fails" = 0 ]
