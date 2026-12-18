#!/usr/bin/env bash
# Offline consistency checks for the prompt, the sources and the version.
# Run: bash tests/check-agents-md.sh
cd "$(dirname "$0")/.." || exit 1
fails=0
ok()   { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }

# 1. Codex reads at most 32 KiB of AGENTS.md.
size=$(wc -c < AGENTS.md | tr -d ' ')
if [ "$size" -le 32768 ]; then ok "AGENTS.md is $size bytes (limit 32768)"; else fail "AGENTS.md is $size bytes (limit 32768)"; fi

# 2. Every [S#] cited in the text is defined once under "# References".
# Defined but uncited sources are allowed: they are further reading.
refs=$(grep -n '^# References' AGENTS.md | cut -d: -f1)
if [ -z "$refs" ]; then
  fail "AGENTS.md has no '# References' heading"
else
  defined=$(tail -n +"$refs" AGENTS.md | grep -oE '^- \[S[0-9]+\]' | grep -oE 'S[0-9]+' | sort)
  dupes=$(echo "$defined" | uniq -d | tr '\n' ' ')
  if [ -z "$dupes" ]; then ok "no source is defined twice"; else fail "defined twice: $dupes"; fi
  cited=$(head -n $((refs - 1)) AGENTS.md | grep -oE '\[S[0-9]+\]' | grep -oE 'S[0-9]+' | sort -u)
  missing=$(comm -13 <(echo "$defined" | sort -u) <(echo "$cited") | tr '\n' ' ')
  if [ -z "$missing" ]; then ok "every cited source is defined"; else fail "cited but not defined: $missing"; fi

  # 3. The example report uses the same URL as AGENTS.md for each source.
  while read -r id url; do
    want=$(tail -n +"$refs" AGENTS.md | grep -E "^- \[$id\] " | grep -oE 'https?://[^ ]+$')
    if [ "$url" = "$want" ]; then ok "example report $id matches AGENTS.md"; else fail "example report $id URL differs from AGENTS.md"; fi
  done < <(grep -E '^- \[S[0-9]+\] ' docs/example-report.md | sed -E 's/^- \[(S[0-9]+)\] .* (https?:\/\/[^ ]+)$/\1 \2/')
fi

# 4. One version everywhere: plugin manifest, both collectors, changelog.
version=$(grep -oE '"version": *"[^"]+"' .claude-plugin/plugin.json | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
if [ -z "$version" ]; then
  fail "no version in .claude-plugin/plugin.json"
else
  for f in crypto-inventory.sh crypto-inventory.ps1; do
    if grep -q "$f v$version (read-only)" "$f"; then ok "$f prints v$version"; else fail "$f does not print v$version"; fi
  done
  if grep -q "^## \[$version\] - " CHANGELOG.md; then ok "CHANGELOG.md has [$version]"; else fail "CHANGELOG.md has no [$version] entry"; fi
fi

echo
if [ "$fails" -eq 0 ]; then echo "All checks passed."; else echo "$fails check(s) failed."; exit 1; fi
