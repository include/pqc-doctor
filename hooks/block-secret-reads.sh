#!/usr/bin/env bash
# pqc-doctor: PreToolUse hook for the Read tool.
# Blocks reads of private keys and credential files, so their contents never reach the model.
# Allows the SSH files the audit and fixes need: config, known_hosts, authorized_keys, *.pub.
# Input: the hook JSON on stdin. Exit 2 = block (stderr goes to the model). Exit 0 = allow.
# Limit: it guards the Read tool only, not shell commands such as `cat`. Use the sandbox for that.

input="$(cat)"
# Pull "file_path" without jq. Backslashes become slashes so Windows paths match too.
path="$(printf '%s' "$input" | tr -d '\n' | sed -n 's/.*"file_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sed 's#\\\\#/#g; s#\\#/#g')"
[ -n "$path" ] || exit 0

lower="$(printf '%s' "$path" | tr '[:upper:]' '[:lower:]')"
name="${lower##*/}"

block() {
  echo "pqc-doctor blocked reading $1: it may hold a private key or credential. Use the collector or a metadata-only command (ssh-keygen -l, openssl x509 -noout) instead." >&2
  exit 2
}

# Match on "/.ssh/" anywhere, not on $HOME: on Windows the path is C:/Users/x but Git Bash's HOME is /c/Users/x.
case "$lower" in
  */.ssh/*)
    case "$name" in
      config|known_hosts|known_hosts.old|authorized_keys|authorized_keys2|*.pub) exit 0 ;;
      *) block "$path" ;;
    esac ;;
  */.gnupg/*|*/.aws/*|*/.azure/*|*/.config/gcloud/*) block "$path" ;;
  */.kube/config|*/.docker/config.json|*/.netrc|*/.git-credentials|*/.pgpass|*/.vault-token) block "$path" ;;
esac

case "$name" in
  *.pem|*.key|*.p12|*.pfx|*accesskeys*.csv|*credentials*.csv|rootkey*.csv) block "$path" ;;
esac
exit 0
