# Tools

Snapshots copied on 2026-11-20. The live versions stay at the source paths below. Edit the source, not the copy.
Many scripts have hard-coded exe and project paths. Change those paths for a new binary.

## eu5re/ (x64 PE helpers, from `~/tools/eu5re/`)

| File | What it does |
|---|---|
| `eupe.py` | PE reader: sections, RVA/offset maps, `.pdata` function starts (follows chained unwind info), C strings. `EXE` sets the binary |
| `xref.py` | RIP-relative references to addresses or strings in `.text`, with the containing function. About 9 s on eu5.exe |
| `disasm.py` | capstone disassembly around an address, RIP targets shown as strings |
| `defines.py` | Maps define globals to `NS.NAME` from the registration helper pattern; writes `defines_149.json`; looks up names or addresses |
| `annotate.py` | Writes `f_*.ann.c` next to Ghidra output: each global gets its define name or string inline |
| `decomp.sh` | `decomp.sh DEPTH MAX 0xaddr...`: headless call-tree decompile into `~/ghidra_proj149/tree`, then annotates |
| `emu.py` | unicorn emulator: maps the exe and runs one pure function with Win64 arguments. Run with `~/tools/eu5re/.venv/bin/python` |

Needs `capstone`, `numpy` (system Python) and `unicorn` (the venv, which also sees the system packages).

Live replay kit (copied 2026-11-20, see `workflows/live-replay-judge.md`):

| File | What it does |
|---|---|
| `win/live_emu.py` | unicorn over eu5.exe memory: live pages, or the pages of a snapshot (`Frozen`). Windows Python (`C:\Python312\python.exe`, unicorn 2.1.4) |
| `win/snap_handler.py` | Runner handler: runs the real lambda on the frozen game and saves the pages it read |
| `win/replay.py` | Judge: runs the real converter lambda per case (snapshot or live), then `kernels/k_<addr>.py`, and compares |
| `probes/p_lsnap.js` | Snapshot capture probe: freezes the worker until the handler is done, from `%TEMP%\mnt_cap\` |
| `probes/p_lcase.js` | Older live-case probe (stack only), from `%TEMP%\mnt_cap\` |
| `card.py`, `labels.tsv` | Compact card for one lambda; callee labels |
| `kernels/lib.py`, `kernels/k_148236e40.py` | Fixed-point helpers for kernels; example kernel |
| `briefs/lambda.md`, `agents/haiku-translator.md` | Translator brief; agent definition (live copy in `~/tools/eu5re/.claude/agents/`) |
| `wave.sh` | Runs a translator wave headless and in parallel; one summary |
| `modnames.py`, `modifier_globals.json` | Names the 731 modifier type globals from the registrar 0x144cca9c0; `annotate.py` reads the JSON |
| `probes/p_vsnap.js` | Snapshot probe for virtual calls (valuation weight and inherent functions) |
| `probes/decode_149/` | Every probe from the 1.4.9 building utility decode (`%TEMP%\mnt_cap\`, a folder Windows can clear) |
| `probes/aiprobe/` | Earlier AI probes and runners (`%TEMP%\mnt_aiprobe\`) |
| `win/tests/` | Emulator checks used while building `live_emu.py` (AVX, r14, one-function runs, version check) |

The 133 judged kernels from the 1.4.9 decode live in SUL `tools/ai_build_sim/lambdas/`. Their cards in
`~/tools/eu5re/translate/` are generated output: `card.py` rebuilds them.

## ghidra/

- `scripts/`: Ghidra headless Java scripts, from `~/tools/gscripts/`. Each file starts with its usage line.
  - `DecompileAt` (function at address, creates it when missing), `DecompileContaining` (function that holds an address),
    `DecompileTree` (function plus callees, breadth first, one JVM run, writes `calls.tsv`), `DecompileTyped` (applies
    struct layouts from TSV files in a read-only session).
  - `XrefsTo`, `FindRipRefs` (x64 RIP refs on an unanalyzed program), `FindStringRefs`, `FindVtable` (MSVC RTTI),
    `FuncAt`, `ExportFunctions` (every function with its callees), `BlockStarts` (basic blocks and call sites).
- `wrappers/`: shell wrappers, from `~/tools/`. `gdec` (EU5 1.4.0), `ndec`, `ndecc`, `ndec_a`, `ndec-typed`, `nblocks`,
  `nxref` (NTW), `ntw-nav` (runs `~/ntw-ai-bridge/tools/ntw_nav.py`).

## frida/ (EU5, Windows Python with frida 17)

| File | What it does |
|---|---|
| `run_hook.py` | Runner. Attaches once, streams `send()` rows to JSONL, polls `<out>.cmd`: `stop`, `pause`, `start`, `unload`, `load <probe.js>\|<out.jsonl>`. Includes the `\|<handler.py>` form that the snapshot judge uses (`frida-hooks.md`) |
| `scorer_hook.js` | Full example: forces the engine's debug breakdown string, picks RVAs by module size, frees engine strings |
| `templates/probe_onenter_flush.js` | onEnter-only probe: one entry hook per candidate, events at instruction addresses, per-thread flush on the next entry |
| `templates/probe_recursive_tree.js` | Recursive function: per-thread stack, logs one tree in 4, row cap, single onLeave |
| `templates/probe_count_calls.js` | Call and thread counts, and the value of two flags, every 3 s |
| `templates/live_disasm.js` + `_run.py` | Disassembles live game memory with `Instruction.parse` (check a hook site) |
| `templates/run_dump_on_command.py` | Runner variant: the probe aggregates; a command file triggers an RPC `dump()` |
| `bench/` | From SUL `tools/frida_bench/`: `timer.js` (QueryPerformanceCounter around engine calls), `counter.js`, `ctor.js` (caller backtraces), `sampler.js` + `stacks.py` (stack sampler), `count.py` (session holder), `rtti.py`, `vtname.py` (RVA to C++ class). The benchmark scripts (`bench4.py`, `prof_systems.py` and others) are listed in `bench/README.md` |

Sources: SUL `tools/ai_build_sim/hook/`, `%TEMP%\mnt_cap\`, `%TEMP%\mnt_aiprobe\`, SUL `tools/frida_bench/`.

## ntw/ (32-bit PE helpers for Napoleon.exe, from `~/ntw-ai-bridge/re/` and `tools/`)

| File | What it does |
|---|---|
| `strrefs.py` | Code that pushes a string's address (32-bit immediate) |
| `ntwdis.py`, `ctxdis.py` | Disassemble a range; the N instructions before an address |
| `callers.py`, `callers_ctx.py` | E8/E9 callers and absolute pointers; callers with the instructions before each call |
| `opsearch.py`, `bytescan.py` | Linear sweep: instructions whose operands hold a value (field offset); regex on disassembly |
| `entfield.py` | Reads of `[REG + field]` after a load of a pointer field |
| `lua_tables.py` | Dumps `luaL_Reg` `{name, fn}` tables |
| `vtdecomp.py` | Lists vtable entries and decompiles each one in one Ghidra run |
| `decomp.py` | Decompile by address, skips functions already in `out/` |
| `pe.py` | Tiny PE reader: `u32`, `f32`, `ptrs_to` |
| `scout_wave.sh` | Runs a file of haiku-scout prompts headless, in parallel, with the "already known" guard |
| `ntw_nav.py`, `typed_build.sh`, `fields_README.md` | Navigator and typed view (from `~/ntw-ai-bridge/tools/`, `re/fields/`) |
| `kloop.py`, `kfeed.py` | Kernel pipeline: decompiled function to Rust, checked against recordings |
| `game_lock.sh` | Lock so two agents do not drive the game at once |

## Not copied (reference by path)

- NTW native hook DLL: `~/ntw-ai-bridge/dll/ai_bridge.c` (patch sites, call retargets, vtable swaps), `hooks_cov.c`
  (int3 function coverage), `hooks_rec.c` (call recorder for replay checks). Build with Zig, see `workflows/native-dll-hooks.md`.
- EU5 fixed-point ports: SUL `tools/ai_build_sim/engine.py` (`mul_fx`, `div_fx`, `pow_fx`, `log2_fx`, `from_1e5`, `to_1e5`).
- Prosper or Perish research kit (separate private repo, not this user's own tools):
  `~/Documents/pp-engine-research-main/pp-engine-research-main/` (also `~/pp_ai_run`). `re/` has `any_refs.py`,
  `disp_scan.py`, `fn_owner.py`, `define_value_map_143.py`, `cmp145.py` (match functions across builds), `hook/agent_c.js`
  (Frida CModule hook). The frida_bench helpers import it with `EU5_EXE_TAG=146`.
