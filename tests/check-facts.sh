#!/usr/bin/env bash
# Maintainer check before a release. Not part of the audit, and the collectors never run it.
# Compares the "Latest:" versions in AGENTS.md with the upstream pages. Needs network.
# It checks facts only (version numbers), never judgments (severity, advice). It never edits files:
# fix a drift by hand in AGENTS.md, with its source.
# Run: bash tests/check-facts.sh [--fail-on-drift]
cd "$(dirname "$0")/.." || exit 1
fail_on_drift=0
[ "$1" = "--fail-on-drift" ] && fail_on_drift=1
drift=0

claimed() { # $1 = bold product name that starts a bullet in AGENTS.md, e.g. OpenSSH
  grep -E "^- \*\*$1\.\*\*" AGENTS.md | grep -oE 'Latest: [^ ]+' | head -1 | cut -d' ' -f2
}
fetch() { curl -fsSL --max-time 20 "$1" 2>/dev/null; }
compare() { # $1 = product, $2 = claimed, $3 = upstream, $4 = url
  if [ -z "$2" ]; then echo "could not check $1: no 'Latest:' claim in AGENTS.md"
  elif [ -z "$3" ]; then echo "could not check $1: no version found at $4"
  elif [ "$2" = "$3" ]; then echo "ok    $1 $2"
  else echo "DRIFT $1: AGENTS.md says $2, upstream has $3 ($4)"; drift=$((drift + 1)); fi
}

# The release notes list the newest portable release first.
url=https://www.openssh.org/releasenotes.html
compare OpenSSH "$(claimed OpenSSH)" "$(fetch "$url" | grep -oE 'OpenSSH [0-9]+\.[0-9]+p[0-9]+' | head -1 | cut -d' ' -f2)" "$url"

# The source page lists tarballs of every supported branch; the highest version is the latest.
url=https://openssl-library.org/source/
compare OpenSSL "$(claimed OpenSSL)" "$(fetch "$url" | grep -oE 'openssl-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz' | sed -E 's/^openssl-//; s/\.tar\.gz$//' | sort -uV | tail -1)" "$url"

echo
echo "$drift drift(s). Version facts only: re-read the sources for everything else."
[ "$fail_on_drift" -eq 1 ] && [ "$drift" -gt 0 ] && exit 1
exit 0
