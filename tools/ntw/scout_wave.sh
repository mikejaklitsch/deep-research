#!/usr/bin/env bash
# Run a wave of haiku-scout tasks headless, in parallel, and print one compact summary.
# Usage: tools/scout_wave.sh TASKFILE [JOBS]
#   TASKFILE: one scout prompt per line (e.g. "Follow ~/ntw-ai-bridge/re/briefs/small.md. Task: ...").
#   JOBS: parallel scouts (default 12). TIMEOUT env: seconds per scout (default 600).
#   AGENT env: agent name (default haiku-scout; haiku-translator for re/briefs/translate.md).
#   Known guard (lead 2026-11-17): every function address in the task file is looked up (ntw-nav known). Each task line
#   gets the lines already written about its addresses, and when any address has note lines the wave does NOT start:
#   the lines are printed; read them, then rerun with NTW_KNOWN_ACK=1 to launch.
# Run it with Bash run_in_background so the lead gets ONE notification per wave, not one per scout.
set -u
tasks="$1"; jobs="${2:-12}"
aug="$(mktemp /dev/shm/scout_tasks.XXXXXX)"
python3 ~/ntw-ai-bridge/tools/ntw_nav.py wave-known "$tasks" "$aug"; rc=$?
if [ "$rc" -eq 3 ] && [ "${NTW_KNOWN_ACK:-}" != "1" ]; then
  echo "scout_wave: NOT LAUNCHED. The lines above are already written about addresses in $tasks."
  echo "Quote them and narrow the tasks to what is missing, then rerun with NTW_KNOWN_ACK=1 (each task then carries its known lines)."
  rm -f "$aug"; exit 3
elif [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
  echo "scout_wave: known lookup failed (rc $rc); not launched"; rm -f "$aug"; exit 1
fi
tasks="$aug"
log="$(mktemp /dev/shm/scout_wave.XXXXXX)"
export log TIMEOUT="${TIMEOUT:-600}" AGENT="${AGENT:-haiku-scout}"
grep -v '^\s*$' "$tasks" | xargs -d '\n' -P "$jobs" -I{} bash -c '
  r=$(cd ~/ntw-ai-bridge && timeout "$TIMEOUT" claude -p --agent "$AGENT" --model haiku \
      --permission-mode bypassPermissions "$1" 2>&1 | tail -1 | cut -c1-200)
  printf "%s\n" "${r:-NO REPLY: $1}" >> "$log"' _ {}
n=$(wc -l < "$log"); bad=$(grep -vc -E "done" "$log")
echo "wave: $n replies, $bad without 'done'"
grep -E "LEAD|RULE" "$log" | sed -E "s/^(.{160}).*/\1/"
grep -v -E "done" "$log"
rm -f "$log" "$aug"
