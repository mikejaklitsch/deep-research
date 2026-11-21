# Deep Research

Tools, workflows and rules for game executable work: Ghidra headless, capstone scans, Frida hooks, native DLL hooks and
unicorn emulation. Used on EU5 (x64, clang) and Napoleon: Total War (32-bit, MSVC).

| Path | Contents |
|---|---|
| `best-practices.md` | Rules and pitfalls. Read it before you hook a live game |
| `workflows/` | One file per task (list below) |
| `docs/rk.md` | The `rk` command line (rekit) and the rekit MCP server: every command and tool |
| `tools/` | Copies of the scripts, with a README. The live versions stay at their source paths |
| `projects/eu5.md`, `projects/ntw.md` | Per game: exe copies, Ghidra projects, decompile output, findings docs |

## Quick start for a new binary

1. Copy the exe into a new project folder, for example `~/ghidra_proj<ver>/`. Do not work on the install copy.
2. Import it headless (`workflows/ghidra-headless.md`). For a large x64 exe use `-noanalysis`.
3. Add the copy as a target: `rk target-add EXE NAME` writes `targets/NAME.toml`; `rk -t NAME pe info` checks it. List
   the defines with `rk -t NAME eu5 defines` when the game has defines.
4. Find the code from a string, a define or an RTTI class (`workflows/find-code.md`).
5. Decompile the call tree with `rk ghidra tree DEPTH MAX ADDR...`, then `rk annotate files OUT`, and read the `.ann.c`.
6. Check what you read on the live game with a Frida probe (`workflows/frida-hooks.md`), or for a pure function in the
   emulator (`workflows/emulate-pure-functions.md`). A function that reads game state: replay it on snapshots of
   game memory (`workflows/live-replay-judge.md`).
7. Write the findings into the project's notes with addresses and the check that confirmed them.

## Workflows

- `ghidra-headless.md`: import, decompile at / containing / tree, xrefs, typed views, locks
- `find-code.md`: from a string, define, RTTI class or struct field to the function
- `frida-hooks.md`: runner, probes, the debug breakdown trick, checking captured rows, timing
- `native-dll-hooks.md`: 32-bit inline patches, call retargets, coverage and call recording (NTW)
- `emulate-pure-functions.md`: run engine functions in unicorn to test a Python port
- `live-replay-judge.md`: run EU5 functions in unicorn on frozen game memory snapshots; judge agent-written kernels
- `port-fixed-point.md`: EU5 2^30 and 1e5 fixed point, rounding patterns
- `patch-migration.md`: move addresses and hooks to a new game build
- `agent-decoding.md`: haiku scouts, briefs, labels and machine checks for volume reads

## External things (not copied here)

| What | Where |
|---|---|
| Ghidra 12.1.4 | `~/tools/ghidra_12.1.4_PUBLIC` (`support/analyzeHeadless`; JDK set in `support/launch.properties`) |
| JDK 21 | `~/tools/jdk-21.0.12.1+1` |
| Zig 0.13 (Windows cross compiler) | `~/tools/zig-linux-x86_64-0.13.0/zig` |
| unluac (Lua 5.1 bytecode) | `~/tools/unluac/unluac.jar` |
| Python venv with unicorn (rekit, `rk`) | `~/.local/share/rekit/venv` |
| Frida 17.23 | Windows Python 3.12 user site (`C:\Python312\python.exe`) |
| Ghidra projects and exe copies | `~/ghidra_proj`, `~/ghidra_proj146`, `~/ghidra_proj149` (EU5); `~/ghidra_ntw`, `_a`, `_b` (NTW) |
