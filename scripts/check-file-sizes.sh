#!/usr/bin/env bash
# File size check (.claude/references/code-structure.md).
# Warns on tracked source files over the soft limit and fails on files over
# the hard limit, unless the allowlist names them. An allowlisted file fails
# when it grows past its recorded size; the allowlist only shrinks.
#   scripts/check-file-sizes.sh            check
#   scripts/check-file-sizes.sh --baseline print an allowlist of today's files
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

SOFT_LINES=800;  SOFT_BYTES=40960   # 40 KiB
HARD_LINES=1500; HARD_BYTES=65536   # 64 KiB
ALLOW=scripts/file-size-allowlist.txt
# Counted: hand-written source and docs. Exempt: generated, vendored, data.
INCLUDE='\.(rs|proto|md|ts|tsx|js|sh|py|toml|ya?ml|css)$'
EXEMPT='(^|/)(CHANGELOG\.md|pnpm-lock\.yaml|Cargo\.lock|openapi\.json|schema\.d\.ts)$|^licenses/|/fixtures/|/testdata/|/tests/data/|^\.claude/skills/|^spikes/'

cap_of() { [ -f "$ALLOW" ] && awk -v p="$1" '$1==p {print $2" "$3}' "$ALLOW"; true; }

baseline=0; [ "${1:-}" = "--baseline" ] && baseline=1
warn=0; fail=0
while IFS= read -r f; do
  [ -f "$f" ] || continue
  lines=$(wc -l <"$f" | tr -d ' '); bytes=$(wc -c <"$f" | tr -d ' ')
  if [ "$lines" -gt "$HARD_LINES" ] || [ "$bytes" -gt "$HARD_BYTES" ]; then
    if [ "$baseline" = 1 ]; then echo "$f $lines $bytes"; continue; fi
    cap=$(cap_of "$f")
    if [ -z "$cap" ]; then
      echo "error: $f: $lines lines, $bytes bytes: over the hard limit ($HARD_LINES lines / $HARD_BYTES bytes); split it"
      fail=1
    else
      set -- $cap
      if [ "$lines" -gt "$1" ] || [ "$bytes" -gt "$2" ]; then
        echo "error: $f grew past its allowlisted size ($1 lines / $2 bytes): split before adding"
        fail=1
      elif [ "$lines" -lt "$1" ] || [ "$bytes" -lt "$2" ]; then
        echo "note: $f shrank: lower its allowlist entry to $lines $bytes"
      fi
    fi
  elif [ "$lines" -gt "$SOFT_LINES" ] || [ "$bytes" -gt "$SOFT_BYTES" ]; then
    [ "$baseline" = 1 ] && continue
    echo "warning: $f: $lines lines, $bytes bytes: over the soft limit ($SOFT_LINES / $SOFT_BYTES)"
    warn=$((warn + 1))
  else
    [ "$baseline" = 0 ] && [ -n "$(cap_of "$f")" ] && echo "note: $f is under the hard limit now: drop it from $ALLOW"
  fi
done < <(git ls-files | grep -E "$INCLUDE" | grep -vE "$EXEMPT")
[ "$baseline" = 1 ] && exit 0
# Entries whose file is gone must be removed.
if [ -f "$ALLOW" ]; then
  while read -r p _; do
    case "$p" in ''|'#'*) continue ;; esac
    [ -f "$p" ] || { echo "error: $ALLOW names $p, which no longer exists: remove the line"; fail=1; }
  done <"$ALLOW"
fi
echo "file sizes: $warn file(s) over the soft limit$([ $fail = 1 ] && echo '; FAILED')"
exit $fail
