# Consolidation plan

Goal: Deep Research is the only home for reverse-engineering tooling. Fast, accurate, modular, works on any Windows PE
(x86 and x64), one Python package `rekit`, one CLI `rk`, one MCP server. No copies or shims elsewhere: consumers are
repointed here and old files are moved into one `mktemp -d /tmp/...` folder per task.

Status: FINAL (revision 3). Approved by the adversarial reviewer on 2026-11-20 after 2 rounds (7 blockers and 6
speedups adopted). Approved by the user 2026-11-20.

Progress: T0a, T1, T3, T4 done (14/14 tests). Haiku passed T3 first try in 2 min (84k tokens); the Haiku column
stands. T4 (Opus, 15 min, 124k tokens): decompiles byte-identical to the old wrappers on both targets; NTW session
6 to 7 s, EU5 session about 40 s. Found: the old wrappers' MAXMEM never applied (Ghidra 12 reads
GHIDRA_HEADLESS_MAXMEM), so old sessions ran with a 2G heap. T2 goldens partly captured (3 empty outputs to redo).

## Rules for every task

- Scope is the task text. Anything else you notice goes in your report as one line, not into code.
- Build on the modules your task names as inputs. Never reimplement them (duplicate code is reverted).
- Edit only the files your task lists as outputs. Never edit `tests/golden/`. Do not commit; the lead reviews
  (starting with `git diff --stat tests/`) and commits per task.
- A task is done when `tests/run.py` passes when the lead runs it, not when the agent says so.
- No em dashes in docs or comments.

## Boundary

Moves here: anything that reads, scans, decompiles, annotates, emulates, hooks or judges a binary, plus the agent
waves, briefs and agent definitions for that work, plus per-binary knowledge (labels, symbols, fields, defines).

Stays in the game projects: labs, simulators, the NTW commander and hook DLL, mod code, findings notes, SUL `engine.py`
(it imports `rekit.fixedpoint` instead of carrying a copy).

Large generated data stays on the Linux disk for speed and is named in the target file: Ghidra projects (`~/ghidra_*`),
decompile output, exe copies, the Python venv (`~/.local/share/rekit/venv`). Captures move from `%TEMP%` to
`work/<target>/captures/` (gitignored, reachable from Windows Python as a `C:\` path).

ntw-ai-bridge has another session's work in progress. Until it is idle: no edits there, and NTW data (labels, fields,
kernel status, lab notes, todo) is read where it lives through paths in the target file. Moving that data, T8b and T10b
form the deferred "NTW phase" (end of this file). Nothing else waits on it.

## Layout (fixed by T0a)

```
rekit/            package: pe, scan, disasm, ghidra, symbols, annotate, rtti, match, nav, typed, emu/, judge/,
                  frida/, waves, fixedpoint, cli (rk), plugins/ (eu5, ntw)
targets/<name>.toml          eu5-1.4.0, eu5-1.4.6, eu5-1.4.9, ntw-1.3.0; every data path comes from here
targets/<name>/              labels.tsv, symbols.tsv, defines.json, fields/, probes/, briefs/ (NTW ones after NTW phase)
ghidra_scripts/   the .java scripts
agents/, briefs/  shared agent definitions and briefs
mcp/server.py
tests/            golden/ (outputs + fixtures/ with frozen data inputs and hashes), run.py
work/             gitignored: captures, scratch
```

## Per-task cutover (replaces a big-bang cutover)

Each module task ends by repointing the consumers outside ntw-ai-bridge that it fully replaces, then moving the old
files to /tmp. Golden outputs for a script are captured (T0b) before its task starts, so retiring it loses nothing.
Consumers inside ntw-ai-bridge are repointed in the NTW phase. `rk` is on PATH from T0a.

Retire rule (every task's acceptance): a task may retire an old file only if a search of ntw-ai-bridge finds no
reference to it. Referenced files (for example `~/tools/ndec`, `nblocks`, `gscripts`, `ntw-nav`, `ntw-nav-blind`, used by
kfeed, scout_wave, scout_save, typed_build, retwidth, covtargets, rec_spec, the known hook and its test) stay until the
NTW phase. Each task's acceptance runs both searches: old paths outside ntw-ai-bridge, and the ntw-ai-bridge check
for anything it retires.

## Tasks

Size: S under 300 lines, M 300 to 800, L over 800. "Replaces" = golden references and files retired by the task.

### T0a  Contracts and skeleton (lead, S). Blocks everything
- Package skeleton, `rk` on PATH (`rk [-t TARGET] <module> <command>`), output conventions (0x-prefixed hex VAs,
  one result per line, errors to stderr with exit 1), every public function signature for T1 to T13 as stubs.
- Target file schema and 4 target files (exe copy, md5, image and module size, base, Ghidra project dir, project and
  program names, decompile dir, lock, MAXMEM, notes dirs, labels and data paths, plugin).
- Environments: one WSL venv (pefile, capstone, numpy, unicorn, mcp) and one requirements list for `C:\Python312`.
  `rekit/pe.py` and `rekit/emu/` must import under both.
- `tests/run.py` with the automatic duplicate check: fails any module outside `pe.py`, `disasm.py`, `ghidra.py`
  that imports pefile, builds `capstone.Cs(`, parses PE headers or calls `analyzeHeadless`.

### T0b  Golden capture (lead, background, per wave)
- Before each wave, capture outputs of the old scripts that wave replaces, on eu5_149.exe and Napoleon.exe.
- Freeze every data input those scripts read (notes, labels, status.tsv, defines) into `tests/golden/fixtures/` with
  hashes; tests point `rk` at the fixtures through a test target file.
- Decompile goldens are regenerated fresh with the current wrappers and `-readOnly`, never taken from old `f_*.c`.

### T1  PE core (lead, S). Needs T0a
- `rekit/pe.py`: one reader for x86 and x64: sections, VA/RVA/offset maps, typed reads, C strings, numpy byte search
  per section, pointers to a value, `.pdata` functions with chained unwind (x64) or the Ghidra export (x86), `func_of`.
- Replaces: `eupe.py`, `ntw/pe.py`, the parser in `vtdecomp.py`, pp `xref.py` use in frida_bench.
- Acceptance: golden `func_of`, `cstr`; eu5.exe loads in under 2 s.

### T2a  Scan core (Opus, M). Needs T1, T3
- `rekit/scan.py`: address and string references (RIP disp32 x64, imm32 x86), callers (E8/E9, optional context),
  absolute pointers, operand search by value or regex (byte prefilter then local decode; must find what a full sweep
  finds on the golden cases).
- Replaces: `xref.py`, `strrefs.py`, `callers.py` (x2), `callers_ctx.py`, `ptrrefs.py`, `opsearch.py`, `offscan.py`,
  `bytescan.py` (x2), pp `any_refs.py`, pp `disp_scan.py`.
- Acceptance: golden hit sets; each scan under 15 s on eu5.exe.

### T2b  Small scanners (Haiku, S). Needs T2a
- `entfield`, `luaL_Reg` tables (32 and 64 bit) on the T2a core. Replaces: `entfield.py`, `lua_tables.py`.

### T3  Disassembly (Haiku, S; the calibration task). Needs T1
- `rekit/disasm.py`: around, range, before with one resync routine; operand notes through a hook T5a fills.
- Replaces: `disasm.py`, `ntwdis.py`, `ctxdis.py`, `exedis.py`, `before()` in `callers_ctx.py`.

### T4  Ghidra runner and target add (Opus, M). Needs T0a only (target add also needs T1)
- Move `.java` to `ghidra_scripts/`. `rekit/ghidra.py`: one runner (target, script, args, read-only default, lock for
  writers, MAXMEM, timeout, log filter, one JVM per batch, skip existing outputs): decompile at, containing, tree,
  typed; xrefs; blocks; export; vtable. `rk target add EXE`: copy, fingerprint, import (`-noanalysis` above a size
  threshold), function export, writes the target file.
- Replaces: `gdec`, `ndec`, `ndecc`, `ndec_a`, `ndec_b`, `ndec-typed`, `nblocks`, `nxref`, `decomp.sh`, `decomp.py`
  (x2), `vtdecomp.py` (x2), `*.pre_lock`. (`ntw_nav decomp` goes with T7.)
- Acceptance: fresh-golden decompiles identical for 5 functions per target; `target add` on a small exe end to end.

### T5a  Symbols and annotator core (Opus, M). Needs T1, T3
- `rekit/symbols.py` (one labels and symbols format: address, name, confidence mark, anchors, verified-by) and
  `rekit/annotate.py` (symbol and string names on globals, typed pointer steps in bytes, plugin magic constants,
  labelled callees).
- Replaces: `annotate.py`, the annotation parts of `card.py` and `ntw_nav show`.
- Acceptance: `.ann.c` output equal to golden on the 1.4.9 tree.

### T5b  Plugin ports (Haiku, S each, can run as 2 agents). Needs T5a
- `plugins/eu5.py`: defines (1.4.3+ and pre-1.4.1 patterns), hidden defines, modifier id globals, GUI data names.
  `plugins/ntw.py`: kv maps and kv annotation, animation names.
- Replaces: `defines.py`, `modnames.py`, `kvmap.py`, `kvrefs.py`, `kvchain.py`, `kvtypes.py`, `kvannot.py`,
  `animnames.py`, pp `define_value.py`, `hidden_defines.py`, `gui_name.py`.
- Acceptance: golden JSON and listings.

### T6a  RTTI (Haiku, S). Needs T1, T2a
- `rekit/rtti.py`: MSVC RTTI, x86 and x64: class to vtables and slots, function to owning classes.
- Replaces: `bench/rtti.py`, `bench/vtname.py`, `bench/fnof.py`, pp `fn_owner.py`, the class listing in `vtables.py`
  (NTW file itself retired in the NTW phase).

### T6b  Cross-build matcher (Opus, S to M, timeboxed to cmp145 parity). Needs T1, T2a
- `rekit/match.py`: what `cmp145.py` did (size range plus mnemonic sequence, then operands ignoring RIP, call and jump
  targets), plus string anchors.
- Acceptance: 1.4.0 scorer 0x145671100 maps to 1.4.9 0x147ec6750.

### T7  Navigator and known guard (Opus, M). Needs T4, T5a
- `rekit/nav.py`: `ntw_nav` made target-generic (known, card, show with parts, tree, callers, refs, search, unread,
  label, wave-known, decomp). Index from the Ghidra export (x86) or `.pdata` plus decompile call lists (x64). The known
  hook made generic. EU5 lambda card as a plugin view. NTW data read in place via the target file.
- Replaces: `card.py`. The `~/tools/ntw-nav` and `ntw-nav-blind` wrappers, `ntw_nav.py`, `ntw_known_hook.py` and
  `test_ntw_known.py` are retired in the NTW phase (retire rule); the ntw-nav MCP server in T14.
- Acceptance: NTW card, show, tree, known equal to golden on frozen fixtures for 5 addresses; ported known tests pass;
  EU5 card works for the scorer.

### T8a  Field and signature merge (Haiku, S). Needs T4
- `rekit/typed.py` merge parts reading NTW field data in place. Replaces (logic only; files retired in NTW phase):
  `fields_merge.py`, `sigs_merge.py`. Acceptance: merged TSV equal to golden on fixtures.

### T9  Emulation (Opus, M). Needs T1
- `rekit/emu/`: one emulator, backends Image / Live / Frozen, x86 and x64 calls, the AVX shim, process name from the
  target; a WSL launcher hides `cmd.exe` and `wslpath`.
- Replaces: `emu.py`, `live_emu.py`, `win/tests/`. Acceptance: ported tests pass; a pure function matches `emu.py` on
  1,000 inputs.

### T10a  Snapshot judge, case files, fixed point (Opus, M). Needs T9
- `rekit/judge/`: case splitter (capture rows to `cases/<addr>.jsonl` and `index.json`), replay judge with plugin
  call-site adapters, one verdict format (PASS, FAIL, WEAK, missing_input). `rekit/fixedpoint.py`.
- Replaces: `replay.py`, `snap_handler.py`, `kernels/lib.py`, SUL `lambdas/lib.py` copy; repoints SUL `verify_emu.py`.
- Acceptance: 133 / 133 SUL kernels pass on the saved snapshot cases.

### T11  Frida (Opus, M). Needs T1, T6a
- `rekit/frida/`: one Windows-side runner (attach by target process name, optional base script, load, unload,
  handler, RPC dump, status) and a WSL control API. Templates, CModule template, bench tools on T1 and T6a. Probes
  deduplicated: active in `targets/eu5-1.4.9/probes/`, history in `probes/archive/`.
- Replaces: `run_hook.py` (SUL `hook/` and snapshot), `aiprobe/run*.py`, `run_dump_on_command.py`,
  `live_disasm_run.py`, SUL `tools/frida_bench/`. Acceptance: offline attach, load, unload, stop on a test process.
  Live game only with the user's OK.

### T12  Agent waves (Haiku, S). Needs T7
- `rekit/waves.py` (agent, brief, jobs, timeout, known guard for every target, one summary), `agents/` (haiku-scout,
  haiku-translator, haiku-coder), EU5 `briefs/lambda.md`. Replaces: `wave.sh` (`scout_wave.sh` and NTW briefs move in
  the NTW phase). Acceptance: 3-task dry wave with a stub agent; known guard blocks as before.

### T13  MCP server (Haiku, M, grows as modules land). Needs T2a to T7
- `mcp/server.py` (FastMCP, imports rekit in process). Registered globally; replaces the ntw-nav MCP server.
- Acceptance: every tool smoke-called through an MCP client.

### T14  Final config cutover (lead, S). Needs T1 to T13 (not the NTW phase)
- `~/.claude/settings.json` hook, `~/.claude.json` MCP entries (register rekit and retire the ntw-nav MCP server and
  `~/.local/share/ntw-nav-mcp/` in the same step), `~/.claude/CLAUDE.md`, remaining memories and notes outside
  ntw-ai-bridge. Acceptance: old-path search finds only ntw-ai-bridge files (listed for the NTW phase).

### T15  Docs (Haiku, S). With T14
- README, best-practices, workflows name `rk` commands and MCP tools; `projects/*.md` become `targets/*/README.md`;
  `tools/` snapshot moved to /tmp. Acceptance: every `rk` command in the docs parses (`--help`), and the EU5 and NTW
  smoke flows (find string, decompile, card) run.

## NTW phase (deferred until ntw-ai-bridge is idle; own small cutover)

- Move NTW data into `targets/ntw-1.3.0/` (labels, fields, kernels status, briefs); repoint and retire the
  ntw-ai-bridge RE scripts and briefs (27 tools files, 10 briefs, `re/*.py`).
- T8b typed view rest (Opus): `type_infer`, `type_prop`, `vtables` signatures, `fields_unknown`, `fields_fnwave`,
  `typed_build.sh`, `typed_loop.sh`, `field_match`. Acceptance: typed rebuild matches `out_typed/` on 50 functions.
- T10b recording judge and kernel loop (Opus, L): `rec_spec`, `rec_read`, `replay`, `spec_repair`, `mutate`, `seen`,
  `sentinel`, `retwidth`, `kloop`, `kfeed`, `haiku_stats`, `cov*`; labs stay as a data table. Acceptance: verdicts for
  every accepted kernel in `kernels/status.tsv` unchanged.
- `scout_wave.sh`, `scout_save.py`, `scout_labels.py`, `ntw_nav.py`, `ntw_known_hook.py`, NTW briefs.

## Order and waves

```
T0a -> T1 ------> T3 (Haiku calibration) -> T2a -> {T2b, T6a, T6b} -> T11
   \-> T4 (runner starts right after T0a)  -> T8a
       T9 (after T1) -> T10a
       T5a (after T3) -> T5b ; T4 + T5a -> T7 -> T12
T13 grows from T2a on.  T14, T15 last.  NTW phase whenever ntw-ai-bridge is idle.
T0b captures goldens in the background before each wave.
```

Waves: {T0a} {T1, T4} {T3, T9} {T2a, T5a, T10a} {T2b, T5b, T6a, T6b, T7, T8a} {T11, T12, T13} {T14, T15}.
At most 3 Opus agents at once.

## Who runs what

Haiku (`haiku-coder`, writes only the files its brief names): T2b, T3, T5b, T6a, T8a, T12, T13, T15.
Opus (`opus55`): T2a, T4, T5a, T6b, T7, T9, T10a, T11, NTW phase T8b and T10b. Lead: T0a, T0b, T1, T14, reviews.
No Sonnet. Calibration: T3 runs first on Haiku. Clean golden pass and review: the Haiku list stands. Heavy rework:
those tasks move to Opus.

## Consumers (found 2026-11-20)

- Per task, outside ntw-ai-bridge: `~/tools/eu5re/` (T1 to T12), `~/tools/gscripts/` and wrappers (T4, T7), SUL
  `tools/ai_build_sim/` README, report.py, verify_emu.py, lambdas/lib.py and the TDJ Merge copies (T10a, T11), SUL
  `tools/frida_bench/` (T6a, T11), `.dev-mods/references/eu5-game-systems.md`, `parallelization.md`, SUL
  `.claude/lint_manifest.json` (T11).
- T14: `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json`, `~/.local/share/ntw-nav-mcp/`, memories in
  MnT-EU5, SUL, NTW Research and Napoleon-Total-War projects, NTW Research notes (`CLAUDE.md`, `README.md`,
  `simulator-stages.md`, `todo.md`).
- NTW phase: ntw-ai-bridge `tools/` (27 files), `re/briefs/` (10), `re/*.py`, `re/fields/README.md`,
  `kernels/README.md`, `fastsim/BRIEF_FIRE2.md`, `re/reach/64f790.md`.

## Out of scope

ELF, Mach-O, ARM; features beyond what the replaced scripts and pp-engine-research pieces did; labs, simulators,
the hook DLL; a GUI.
