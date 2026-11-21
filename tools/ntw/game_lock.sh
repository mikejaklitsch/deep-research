#!/bin/bash
# Run a command while holding the one-game lock (one lab or DLL staging at a time across all workstreams).
#   tools/game_lock.sh python3 tools/fire_lanes.py ...
exec flock "$HOME/ntw-ai-bridge/runs/game.lock" "$@"
