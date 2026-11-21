#!/usr/bin/env bash
# Run a wave of haiku-translator tasks headless and in parallel; print one compact summary.
# Usage: wave.sh ADDRFILE [JOBS]   (ADDRFILE: one lambda address per line). JOBS default 8. TIMEOUT env default 900.
# Known guard: an address already PASSing in translate/ADDR.md is skipped. The game must stay paused.
# Run with Bash run_in_background so the lead gets ONE notification per wave.
set -u
cd ~/tools/eu5re
jobs="${2:-8}"; log="$(mktemp /dev/shm/eu5wave.XXXXXX)"
export log TIMEOUT="${TIMEOUT:-900}"
todo=$(grep -v '^\s*$' "$1" | while read -r a; do a=${a#0x}; head -1 "translate/$a.md" 2>/dev/null | grep -q PASS || echo "$a"; done)
echo "wave: $(echo "$todo" | grep -c .) tasks"
echo "$todo" | grep -v '^\s*$' | xargs -P "$jobs" -I{} bash -c '
  r=$(timeout "$TIMEOUT" claude -p --agent haiku-translator --model haiku --permission-mode bypassPermissions \
      "Follow ~/tools/eu5re/briefs/lambda.md. Task: ADDR $1" 2>&1 | tail -1 | cut -c1-160)
  printf "%s %s\n" "$1" "${r:-NO REPLY}" >> "$log"' _ {}
echo "pass $(grep -c PASS "$log") / $(wc -l < "$log")"
grep -v PASS "$log"
rm -f "$log"
